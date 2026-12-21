package seed

import (
	"context"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"sync"
	"unicode"
	"unicode/utf8"

	"github.com/TMHSDigital/spackle/internal/finding"
	"github.com/TMHSDigital/spackle/internal/redact"
	"github.com/TMHSDigital/spackle/internal/secretcheck"
	"github.com/TMHSDigital/spackle/internal/walk"
)

type secretsSeeder struct{}

func (secretsSeeder) Name() string { return "builtin-secrets" }

func (secretsSeeder) Available() (bool, string) { return true, "" }

// lockfiles hold long hashes and integrity strings that look like secrets
// and never are.
var lockfiles = map[string]bool{
	"package-lock.json": true, "npm-shrinkwrap.json": true, "yarn.lock": true,
	"pnpm-lock.yaml": true, "go.sum": true, "cargo.lock": true, "poetry.lock": true,
	"pipfile.lock": true, "composer.lock": true, "gemfile.lock": true, "uv.lock": true,
	"bun.lock": true, "flake.lock": true,
}

func skipForSecrets(rel string) bool {
	base := strings.ToLower(rel[strings.LastIndex(rel, "/")+1:])
	if lockfiles[base] {
		return true
	}
	for _, suf := range []string{".min.js", ".min.css", ".map"} {
		if strings.HasSuffix(base, suf) {
			return true
		}
	}
	return false
}

// criticalSecretRules are credentials that grant broad access on their own.
var criticalSecretRules = map[string]bool{
	"private-key-block": true, "aws-secret-access-key": true, "stripe-key": true,
}

func (s secretsSeeder) Run(ctx context.Context, _ string, files []walk.File) ([]Lead, error) {
	return runAlone(ctx, s, files)
}

func (secretsSeeder) label() string { return "built-in secret scan" }

func (secretsSeeder) checks(context.Context) func(walk.File) func(string) []Lead {
	return func(f walk.File) func(string) []Lead {
		if skipForSecrets(f.Rel) {
			return nil
		}
		return func(text string) []Lead { return secretLeads(f.Rel, text) }
	}
}

func secretLeads(rel, text string) []Lead {
	matches := redact.Scan(text)
	snippets := secretSnippets(text, matches)
	leads := make([]Lead, 0, len(matches))
	for i, m := range matches {
		sev := "high"
		if criticalSecretRules[m.Rule] {
			sev = "critical"
		}
		value := text[m.Start:m.End]
		kind := secretcheck.Classify(m.Rule, value)
		if kind.Test {
			// A test-mode key reaches no real money or data.
			sev = "medium"
		}
		l := Lead{
			RuleID:   m.Rule,
			Title:    "Hardcoded secret (" + m.Rule + ")",
			Class:    "hardcoded-secret",
			Surface:  finding.SurfaceCode,
			CWE:      []string{"CWE-798"},
			OWASP:    []string{owaspAuth},
			Severity: sev,
			File:     rel,
			Line:     m.Line,
			Snippet:  snippets[i],
			Detail:   fmt.Sprintf("Rule %s matched a value with fingerprint %s.%s A credential stored in the repository is readable by everyone with access to the code and its history.", m.Rule, m.Hash, kindNote(kind)),
			Fix:      "Revoke and rotate this credential, then load the new one from the environment or a secret manager. Removing the line is not enough because the value stays in version control history.",
		}
		if end := m.Line + strings.Count(text[m.Start:m.End], "\n"); end > m.Line {
			l.EndLine = end
		}
		holdSecret(rel, m.Line, m.Rule, value)
		leads = append(leads, l)
	}
	return leads
}

// secretSnippets returns the snippet of each match: the start of the line
// the match starts on, every match that touches the line replaced by its
// marker, trimmed and cut to maxSnippet runes. It works from the matches of
// the whole text rather than rescanning the line, because a multi-line
// secret cut down to one line would no longer match and would leak.
//
// One line of a data file can hold thousands of matches, so the work stays
// linear in the text: the start of each line is found once, the first match
// touching it by binary search, only the part of the line the snippet keeps
// is built, and matches on the same line share it.
func secretSnippets(text string, matches []redact.Match) []string {
	out := make([]string, len(matches))
	ls, prev := -1, 0
	for i, m := range matches {
		if ls >= 0 && strings.IndexByte(text[prev:m.Start], '\n') < 0 {
			out[i] = out[i-1]
			prev = m.Start
			continue
		}
		ls = strings.LastIndexByte(text[:m.Start], '\n') + 1
		prev = m.Start
		out[i] = lineSnippet(text, matches, ls)
	}
	return out
}

// lineSnippet builds the snippet of the line that starts at ls.
func lineSnippet(text string, matches []redact.Match, ls int) string {
	// The first match that touches the line; one from the line before may
	// run into it.
	k := sort.Search(len(matches), func(k int) bool { return matches[k].End > ls })
	pos := ls
	// Leading white space is trimmed, up to the first match.
	for pos < len(text) && (k == len(matches) || pos < matches[k].Start) {
		r, size := utf8.DecodeRuneInString(text[pos:])
		if r == '\n' || !unicode.IsSpace(r) {
			break
		}
		pos += size
	}
	var b strings.Builder
	runes := 0
	for runes <= maxSnippet && pos < len(text) {
		if k < len(matches) && matches[k].Start <= pos {
			o := matches[k]
			marker := redact.Marker(o.Rule, o.Hash)
			b.WriteString(marker)
			runes += utf8.RuneCountInString(marker)
			k++
			// A secret that runs past the end of the line ends the line.
			if strings.IndexByte(text[max(o.Start, ls):o.End], '\n') >= 0 {
				pos = len(text)
				break
			}
			pos = max(pos, o.End)
			continue
		}
		r, size := utf8.DecodeRuneInString(text[pos:])
		if r == '\n' {
			break
		}
		b.WriteString(text[pos : pos+size])
		runes++
		pos += size
	}
	snip := b.String()
	// White space at the end of the line is trimmed; white space where
	// the snippet is cut is kept when more of the line follows it.
	if runes <= maxSnippet || restIsBlank(text, matches, k, pos) {
		snip = strings.TrimRightFunc(snip, unicode.IsSpace)
	}
	return truncate(snip, maxSnippet)
}

// restIsBlank reports whether the line holds nothing but white space from
// pos on. k is the first match at or after pos.
func restIsBlank(text string, matches []redact.Match, k, pos int) bool {
	for pos < len(text) {
		if k < len(matches) && matches[k].Start <= pos {
			return false
		}
		r, size := utf8.DecodeRuneInString(text[pos:])
		if r == '\n' {
			return true
		}
		if !unicode.IsSpace(r) {
			return false
		}
		pos += size
	}
	return true
}

// kindNote says what the format shows the secret is.
func kindNote(k secretcheck.Kind) string {
	if k.Type == "" {
		return ""
	}
	note := " Its format is that of a " + k.Type + "."
	if k.Test {
		note += " A test-mode key reaches no live data, so this is housekeeping rather than an incident."
	}
	return note
}

// secretValues holds the value of each secret lead in memory only, for an
// identity check the operator asked for. It is never written anywhere.
var secretValues sync.Map

func secretKey(file string, line int, rule string) string {
	return file + "\x00" + strconv.Itoa(line) + "\x00" + rule
}

func holdSecret(file string, line int, rule, value string) {
	secretValues.Store(secretKey(file, line, rule), value)
}

// SecretValue returns the value of a built-in secret lead, held in memory
// since the scan found it.
func SecretValue(l Lead) (string, bool) {
	v, ok := secretValues.Load(secretKey(l.File, l.Line, l.RuleID))
	if !ok {
		return "", false
	}
	s, ok := v.(string)
	return s, ok
}
