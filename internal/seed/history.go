package seed

import (
	"crypto/sha256"
	"fmt"
	"strings"

	"github.com/TMHSDigital/spackle/internal/finding"
	"github.com/TMHSDigital/spackle/internal/gitx"
	"github.com/TMHSDigital/spackle/internal/redact"
)

// HistorySource is the Lead.Source of a secret that a commit added and the
// current tree no longer holds ([scan] secrets_history): a commit of the
// --since range, or of the whole history on a full scan.
const HistorySource = "builtin-secrets-history"

// HistorySecretLeads runs the built-in secret rules over the lines each
// commit added (gitx.AddedLinesSince or gitx.AddedLinesAll) and returns a
// lead for every value that the current tree no longer holds: a
// credential that was committed and later removed, which the scan of the
// current tree cannot see. A value that the current version of a file it
// was added to still holds is left to that scan. current returns the
// current content of a file and false when it is gone.
//
// A value (the same rule and the same secret) added by several commits is
// reported once, at the oldest commit that added it, and the detail says
// how many other commits added it. Values are told apart by a SHA-256 of
// the rule and the value, kept in memory only. The value itself is never
// in a lead: the snippet is redacted as in the tree scan, and the detail
// names the value by its fingerprint.
func HistorySecretLeads(hunks []gitx.AddedHunk, current func(rel string) (string, bool)) []Lead {
	type occurrence struct {
		h       gitx.AddedHunk
		text    string
		matches []redact.Match
		j       int
		snippet string
	}
	type leak struct {
		first   occurrence
		commits map[string]bool
		atHead  bool
	}
	leaks := map[[sha256.Size]byte]*leak{}
	var order []*leak
	type file struct {
		text   string
		exists bool
	}
	files := map[string]file{}
	// hunks are newest first; the oldest commit is the one that added it.
	for i := len(hunks) - 1; i >= 0; i-- {
		h := hunks[i]
		if skipForSecrets(h.Path) {
			continue
		}
		text := strings.Join(h.Lines, "\n")
		matches := redact.Scan(text)
		if len(matches) == 0 {
			continue
		}
		cur, ok := files[h.Path]
		if !ok {
			cur.text, cur.exists = current(h.Path)
			files[h.Path] = cur
		}
		var snippets []string // built once per hunk, when a leak needs one
		for j, m := range matches {
			value := text[m.Start:m.End]
			key := sha256.Sum256([]byte(m.Rule + "\x00" + value))
			lk := leaks[key]
			if lk == nil {
				if snippets == nil {
					snippets = secretSnippets(text, matches)
				}
				lk = &leak{first: occurrence{h: h, text: text, matches: matches, j: j, snippet: snippets[j]}, commits: map[string]bool{}}
				leaks[key] = lk
				order = append(order, lk)
			}
			lk.commits[h.Commit] = true
			if cur.exists && strings.Contains(cur.text, value) {
				// Still in the tree: the tree scan reports it.
				lk.atHead = true
			}
		}
	}
	var leads []Lead
	for _, lk := range order {
		if lk.atHead {
			continue
		}
		leads = append(leads, historyLead(lk.first.h, lk.first.text, lk.first.matches[lk.first.j], lk.first.snippet, len(lk.commits)-1))
	}
	return leads
}

// historyLead is the lead of match m of text, the lines hunk h added, with
// its snippet. others is how many other commits added the same value.
func historyLead(h gitx.AddedHunk, text string, m redact.Match, snippet string, others int) Lead {
	sev := "high"
	if criticalSecretRules[m.Rule] {
		sev = "critical"
	}
	line := h.Start + m.Line - 1
	short := h.Commit
	if len(short) > 12 {
		short = short[:12]
	}
	if h.Date != "" {
		short += " (" + h.Date + ")"
	}
	detail := fmt.Sprintf("Commit %s added a value that rule %s matched (fingerprint %s) at %s:%d, and the current version of the file no longer holds it.",
		short, m.Rule, m.Hash, h.Path, line)
	switch {
	case others == 1:
		detail += " 1 other commit added it later."
	case others > 1:
		detail += fmt.Sprintf(" %d other commits added it later.", others)
	}
	detail += " The value is still in the history of the pushed commits, readable by everyone who can fetch them."
	l := Lead{
		Source:   HistorySource,
		RuleID:   m.Rule,
		Title:    "Secret in git history (" + m.Rule + ")",
		Class:    "hardcoded-secret",
		Surface:  finding.SurfaceCode,
		CWE:      []string{"CWE-798"},
		OWASP:    []string{owaspAuth},
		Severity: sev,
		File:     h.Path,
		Line:     line,
		Snippet:  snippet,
		Detail:   detail,
		Fix: "Revoke and rotate this credential first. Removing the line did not remove it: the value stays in the history of every commit that was pushed. " +
			"Rewriting that history (with git filter-repo, for example) is optional, and it does not help once the value was pushed, because clones, forks and caches keep the old commits.",
	}
	if end := line + strings.Count(text[m.Start:m.End], "\n"); end > line {
		l.EndLine = end
	}
	l.Finalize()
	return l
}
