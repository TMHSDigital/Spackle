package seed

import (
	"fmt"
	"strings"

	"github.com/TMHSDigital/spackle/internal/finding"
	"github.com/TMHSDigital/spackle/internal/gitx"
	"github.com/TMHSDigital/spackle/internal/redact"
)

// HistorySource is the Lead.Source of a secret that a commit of a --since
// range added and the current tree no longer holds ([scan] secrets_history).
const HistorySource = "builtin-secrets-history"

// HistorySecretLeads runs the built-in secret rules over the lines each
// commit added (gitx.AddedLinesSince) and returns a lead for every value
// that the current version of its file no longer holds: a credential added
// and removed within the range, which the scan of the current tree cannot
// see. A value still in its file is left to that scan. current returns the
// current content of a file and false when it is gone. A value added more
// than once is reported once, at the oldest commit that added it.
//
// The lead is located at the path and line of the commit that added the
// value. The value itself is never in a lead: the snippet is redacted as
// in the tree scan, and the detail names the value by its fingerprint.
func HistorySecretLeads(hunks []gitx.AddedHunk, current func(rel string) (string, bool)) []Lead {
	seen := map[string]bool{}
	var leads []Lead
	// hunks are newest first; the oldest commit is the one that added it.
	for i := len(hunks) - 1; i >= 0; i-- {
		h := hunks[i]
		if skipForSecrets(h.Path) {
			continue
		}
		text := strings.Join(h.Lines, "\n")
		matches := redact.Scan(text)
		cur, exists := current(h.Path)
		for j, m := range matches {
			if seen[m.Hash] {
				continue
			}
			if exists && strings.Contains(cur, text[m.Start:m.End]) {
				// Still in the tree: the tree scan reports it.
				continue
			}
			seen[m.Hash] = true
			sev := "high"
			if criticalSecretRules[m.Rule] {
				sev = "critical"
			}
			line := h.Start + m.Line - 1
			short := h.Commit
			if len(short) > 12 {
				short = short[:12]
			}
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
				Snippet:  truncate(strings.TrimSpace(redactedLine(text, matches, j)), maxSnippet),
				Detail: fmt.Sprintf("Commit %s added a value that rule %s matched (fingerprint %s) at %s:%d, and the current version of the file no longer holds it. The value is still in the history of the pushed commits, readable by everyone who can fetch them.",
					short, m.Rule, m.Hash, h.Path, line),
				Fix: "Revoke and rotate this credential. Removing the line did not remove it: the value stays in the history of the commits that were pushed until that history is rewritten, and rotating is needed either way.",
			}
			if end := line + strings.Count(text[m.Start:m.End], "\n"); end > line {
				l.EndLine = end
			}
			l.Finalize()
			leads = append(leads, l)
		}
	}
	return leads
}
