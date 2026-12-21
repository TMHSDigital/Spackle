package seed

import (
	"context"
	"fmt"
	"regexp"
	"strings"
	"sync/atomic"

	"github.com/TMHSDigital/spackle/internal/finding"
	"github.com/TMHSDigital/spackle/internal/walk"
)

// Rule is one line-oriented source pattern. The engine is deliberately
// simple: a lead is a starting point for an investigation, so a rule only
// has to be precise enough that most of its hits deserve a look.
type Rule struct {
	ID    string
	Langs []string // walk.File.Lang values the rule applies to
	// Pattern must match the line.
	Pattern *regexp.Regexp
	// Exclude, when set, suppresses the rule if it matches the same line.
	// It expresses the safe variant of the pattern (a literal argument, a
	// safe loader) which RE2 cannot express as a negative lookahead.
	Exclude *regexp.Regexp
	// Require, when set, must also match the same line.
	Require *regexp.Regexp
	// Near, when set, must match some line within NearLines of the hit.
	// It is for settings that are only dangerous together.
	Near      *regexp.Regexp
	NearLines int

	Title    string
	Class    string
	CWE      string
	OWASP    string
	Severity string
	Detail   string
	Fix      string
}

type codeSeeder struct {
	rules []Rule
	// untraced, when set, counts the files of the last run with a line
	// too long to trace, for Note.
	untraced *atomic.Int64
}

func (codeSeeder) Name() string { return "builtin-code" }

// Note implements Noter.
func (s codeSeeder) Note() string {
	if s.untraced == nil || s.untraced.Load() == 0 {
		return ""
	}
	return fmt.Sprintf("%d file(s) have lines over %d bytes (minified or generated code), which were not traced: their leads carry no data-flow trace.", s.untraced.Load(), maxTraceLine)
}

func (codeSeeder) Available() (bool, string) { return true, "" }

// commentStyle says how a language writes comments.
type commentStyle struct {
	hash    bool // "#" starts a comment that runs to the end of the line
	slashes bool // "//" does, and "/* ... */" is a block comment
	// backtick strings may span lines: Go raw strings and JavaScript
	// template literals. rawBacktick says they have no escapes (Go).
	backtick, rawBacktick bool
	// triple quotes ("""...""" and '''...''') make strings that may span
	// lines (Python).
	triple bool
}

func commentStyleOf(lang string) commentStyle {
	switch lang {
	case "python":
		return commentStyle{hash: true, triple: true}
	case "go":
		return commentStyle{slashes: true, backtick: true, rawBacktick: true}
	case "javascript", "typescript":
		return commentStyle{slashes: true, backtick: true}
	case "ruby", "shell", "yaml", "toml", "dockerfile", "terraform":
		return commentStyle{hash: true}
	case "php":
		return commentStyle{hash: true, slashes: true}
	case "html", "xml":
		return commentStyle{}
	}
	return commentStyle{slashes: true}
}

// stripComments returns the code part of each line: the line with comments
// removed, in the comment syntax of the language. Rules are matched against
// it, so a word in a comment can neither hide a lead nor produce one, and a
// statement that starts with "*" (Go, Python) or "#" (a JavaScript private
// member) is still code. Comment markers inside string literals are kept.
// A string that can span lines (see commentStyle) is carried to the next
// line like a block comment, so a "/*" or "#" inside it is text and the
// code after it is still read as code. Other strings end with their line.
// It is a line scanner, not a parser: when in doubt it keeps the text.
func stripComments(lines []string, st commentStyle) []string {
	out := make([]string, len(lines))
	inBlock := false
	var quote byte // the open string's quote, carried only for multi-line kinds
	triple := false
	for n, line := range lines {
		var b strings.Builder
		for i := 0; i < len(line); i++ {
			c := line[i]
			next := byte(0)
			if i+1 < len(line) {
				next = line[i+1]
			}
			switch {
			case inBlock:
				if c == '*' && next == '/' {
					inBlock = false
					i++
				}
				continue
			case quote != 0:
				b.WriteByte(c)
				switch {
				case c == '\\' && next != 0 && (quote != '`' || !st.rawBacktick):
					b.WriteByte(next)
					i++
				case c == quote && triple:
					if strings.HasPrefix(line[i:], strings.Repeat(string(quote), 3)) {
						b.WriteString(line[i+1 : i+3])
						i += 2
						quote, triple = 0, false
					}
				case c == quote:
					quote = 0
				}
				continue
			case st.triple && (c == '"' || c == '\'') && strings.HasPrefix(line[i:], strings.Repeat(string(c), 3)):
				b.WriteString(line[i : i+3])
				i += 2
				quote, triple = c, true
				continue
			case c == '"' || c == '\'' || c == '`':
				quote = c
			case st.hash && c == '#':
				i = len(line)
				continue
			case st.slashes && c == '/' && next == '/':
				i = len(line)
				continue
			case st.slashes && c == '/' && next == '*' && !inRegexLiteral(line, i):
				inBlock = true
				i++
				continue
			}
			b.WriteByte(c)
		}
		out[n] = b.String()
		// Only a multi-line string stays open past its line.
		if !triple && (quote != '`' || !st.backtick) {
			quote = 0
		}
	}
	return out
}

// inRegexLiteral guesses whether the "/*" at i sits inside a regular
// expression literal such as /\/*$/ or /[/*]/, where it is not a comment.
// Reading it as one would hide every following line up to the next "*/".
func inRegexLiteral(line string, i int) bool {
	return i > 0 && (line[i-1] == '\\' || line[i-1] == '[')
}

func (s codeSeeder) Run(ctx context.Context, _ string, files []walk.File) ([]Lead, error) {
	return runAlone(ctx, s, files)
}

func (codeSeeder) label() string { return "built-in code rules" }

func (s codeSeeder) checks(ctx context.Context) func(walk.File) func(string) []Lead {
	byLang := map[string][]*Rule{}
	for i := range s.rules {
		for _, l := range s.rules[i].Langs {
			byLang[l] = append(byLang[l], &s.rules[i])
		}
	}
	if s.untraced != nil {
		s.untraced.Store(0)
	}
	return func(f walk.File) func(string) []Lead {
		rules := byLang[f.Lang]
		if len(rules) == 0 || walk.IsTestPath(f.Rel) {
			return nil
		}
		return func(text string) []Lead {
			leads, untraced := matchRulesTraced(ctx, rules, f.Lang, f.Rel, text)
			if untraced && s.untraced != nil {
				s.untraced.Add(1)
			}
			return leads
		}
	}
}

func matchRules(rules []*Rule, lang, rel, text string) []Lead {
	leads, _ := matchRulesTraced(context.Background(), rules, lang, rel, text)
	return leads
}

// matchRulesTraced is matchRules that also reports whether a line of the
// file was too long to trace.
func matchRulesTraced(ctx context.Context, rules []*Rule, lang, rel, text string) (leads []Lead, untraced bool) {
	lines := strings.Split(text, "\n")
	code := stripComments(lines, commentStyleOf(lang))
	// The parse is read only for a file with a hit, and only once.
	var pf *parsedFile
	parsed := false
	parse := func() *parsedFile {
		if !parsed {
			pf, parsed = parseForRules(ctx, lang, rel, text), true
		}
		return pf
	}
	for i, line := range lines {
		c := strings.TrimRight(code[i], " \t")
		if strings.TrimSpace(c) == "" {
			continue // blank, or nothing but a comment
		}
		for _, r := range rules {
			if !r.Pattern.MatchString(c) {
				continue
			}
			if r.Exclude != nil && r.Exclude.MatchString(c) {
				continue
			}
			if r.Require != nil && !r.Require.MatchString(c) {
				continue
			}
			if r.Near != nil && !nearMatch(r.Near, code, i, r.NearLines) {
				continue
			}
			p := parse()
			if p != nil && p.drop(i+1) {
				continue
			}
			l := Lead{
				RuleID:   r.ID,
				Title:    r.Title,
				Class:    r.Class,
				Surface:  finding.SurfaceCode,
				CWE:      []string{r.CWE},
				Severity: r.Severity,
				File:     rel,
				Line:     i + 1,
				Snippet:  snippet(line),
				Detail:   r.Detail,
				Fix:      r.Fix,
			}
			if p != nil {
				l.Trace = p.trace(i + 1)
			}
			// The OWASP categories come from the class table, so a finding
			// carries the same labels whether a rule or a model produced
			// it. The rule's own label is used only for a class that has
			// none there.
			if owasp := finding.Info(r.Class).OWASP; len(owasp) > 0 {
				l.OWASP = append([]string(nil), owasp...)
			} else if r.OWASP != "" {
				l.OWASP = []string{r.OWASP}
			}
			leads = append(leads, l)
		}
	}
	return leads, pf != nil && pf.untraced
}

// nearMatch looks for re in the code part of the lines around i.
func nearMatch(re *regexp.Regexp, code []string, i, window int) bool {
	lo, hi := max(i-window, 0), min(i+window, len(code)-1)
	for j := lo; j <= hi; j++ {
		if re.MatchString(code[j]) {
			return true
		}
	}
	return false
}
