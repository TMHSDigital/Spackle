package engagement

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/TMHSDigital/spackle/internal/report"
)

// Markdown renders the engagement report: a cover with the client, dates,
// authorization and scope, the runs that make up the method, a findings
// table with each finding's status across the engagement, the write-up of
// each class, and each finding in short with its evidence. Text that comes
// from scanned targets is escaped.
func Markdown(r Report) string {
	var b strings.Builder
	e := r.Engagement
	md, code := report.MarkdownInline, report.MarkdownCode
	fmt.Fprintf(&b, "# Engagement report: %s\n\n", md(e.Client))
	kv := func(k, v string) { fmt.Fprintf(&b, "- **%s:** %s\n", k, v) }
	kv("Engagement", code(e.Name))
	kv("Client", md(e.Client))
	if len(e.Contacts) > 0 {
		var cs []string
		for _, c := range e.Contacts {
			cs = append(cs, md(c))
		}
		kv("Contacts", strings.Join(cs, "; "))
	}
	if e.Start != "" || e.End != "" {
		kv("Dates", md(strings.TrimSpace(e.Start+" to "+e.End)))
	}
	kv("Report generated", r.Generated.Format(time.RFC3339))
	if e.Closed {
		kv("Closed", e.ClosedAt.UTC().Format(time.RFC3339))
	}
	fmt.Fprintf(&b, "\n## Authorization\n\nThe work was done under %s, SHA-256 %s. ", code(filepath.Base(filepath.FromSlash(e.Authorization.File))), code(e.Authorization.SHA256))
	switch r.AuthorizationCheck {
	case "matches":
		b.WriteString("The document still has this hash.\n")
	case "changed":
		b.WriteString("**The document no longer has this hash: it was changed after the engagement was created.**\n")
	default:
		b.WriteString("**The document could not be read when this report was made, so its hash was not checked.**\n")
	}

	b.WriteString("\n## Scope\n\n")
	if len(e.Directories) > 0 {
		b.WriteString("Code in these directories:\n\n")
		for _, d := range e.Directories {
			b.WriteString("- " + code(filepath.ToSlash(d)) + "\n")
		}
		b.WriteString("\n")
	}
	if len(e.Hosts) > 0 {
		b.WriteString("Running applications on these hosts, within the engagement's scope file:\n\n")
		for _, h := range e.Hosts {
			b.WriteString("- " + code(h) + "\n")
		}
		b.WriteString("\n")
	}

	b.WriteString("## Method\n\n")
	if len(r.Runs) == 0 {
		b.WriteString("No run has been made for this engagement yet. Scan with `spackle scan <target> --engagement " + e.Name + "`.\n")
	} else {
		b.WriteString("Each run below was made by Spackle and is kept with its ledger in the state directory. Its full report is `spackle report <run id>`.\n\n")
		b.WriteString("| Run | Kind | Target | Mode | Started | Outcome | Findings |\n| :--- | :--- | :--- | :--- | :--- | :--- | ---: |\n")
		for _, run := range r.Runs {
			if run.Error != "" {
				fmt.Fprintf(&b, "| %s | | %s | | | | |\n", code(run.RunID), md("cannot be read: "+run.Error))
				continue
			}
			fmt.Fprintf(&b, "| %s | %s | %s | %s | %s | %s | %d |\n", code(run.RunID), md(run.Kind), code(run.Target), md(run.Mode),
				run.Started.Format(time.DateOnly), md(run.Outcome), run.Findings)
		}
	}

	fmt.Fprintf(&b, "\n## Findings\n\n%d finding(s): %s. Dismissed findings are left out. A flaw found by several runs is one finding with the evidence of each.\n\n", len(r.Findings), md(r.StatusLine()))
	if len(r.Findings) > 0 {
		b.WriteString("| Finding | Severity | Status | Title | Location | Runs |\n| :--- | :--- | :--- | :--- | :--- | ---: |\n")
		for _, m := range r.Findings {
			f := m.Finding
			fmt.Fprintf(&b, "| %s | %s | %s | %s | %s | %d |\n", code(f.ID), md(severity(f.Severity.Label, f.Severity.Score)), md(m.Status),
				md(f.Title), code(f.Location.String()), len(m.Evidence))
		}
	}

	if len(r.WriteUps) > 0 {
		b.WriteString("\n## Finding classes\n\n")
		classes := make([]string, 0, len(r.WriteUps))
		for c := range r.WriteUps {
			classes = append(classes, c)
		}
		sort.Strings(classes)
		for _, c := range classes {
			w := r.WriteUps[c]
			fmt.Fprintf(&b, "### %s\n\n", md(w.Title))
			if w.Description != "" {
				b.WriteString(report.MarkdownPara(w.Description) + "\n\n")
			}
			if w.Remediation != "" {
				b.WriteString("**Remediation:** " + report.MarkdownPara(w.Remediation) + "\n\n")
			}
			for _, ref := range w.References {
				b.WriteString("- " + code(ref) + "\n")
			}
			if len(w.References) > 0 {
				b.WriteString("\n")
			}
		}
	}

	if len(r.Findings) > 0 {
		b.WriteString("## Finding details\n\n")
		for _, m := range r.Findings {
			f := m.Finding
			fmt.Fprintf(&b, "### %s %s\n\n", code(f.ID), md(f.Title))
			fmt.Fprintf(&b, "- **Class:** %s\n- **Severity:** %s\n- **Status:** %s", md(r.WriteUps[f.Class].Title), md(severity(f.Severity.Label, f.Severity.Score)), md(m.Status))
			if m.FixedIn != "" {
				b.WriteString(" (not found by run " + code(m.FixedIn) + ")")
			}
			b.WriteString("\n- **Location:** " + code(f.Location.String()) + "\n")
			b.WriteString("- **Evidence:** ")
			var ev []string
			for _, x := range m.Evidence {
				ev = append(ev, code(x.RunID)+" as "+code(x.FindingID)+" ("+md(x.Status)+")")
			}
			b.WriteString(strings.Join(ev, ", ") + "\n\n")
			if f.Flaw.Description != "" {
				b.WriteString(report.MarkdownPara(f.Flaw.Description) + "\n\n")
			}
			if f.Remediation.Summary != "" {
				b.WriteString("**Fix:** " + report.MarkdownPara(f.Remediation.Summary) + "\n\n")
			}
		}
	}
	return b.String()
}

func severity(label string, score float64) string {
	if label == "" {
		return ""
	}
	if score > 0 {
		return fmt.Sprintf("%s %.1f", label, score)
	}
	return label
}

// Close records the final state of the engagement in closeout.json and
// marks it closed, so no later run can be added to it.
func (e *Engagement) Close(r Report, now time.Time) (Closeout, error) {
	if e.Closed {
		return Closeout{}, fmt.Errorf("engagement %q was closed already, on %s", e.Name, e.ClosedAt.UTC().Format(time.DateOnly))
	}
	c := Closeout{ClosedAt: now.UTC().Truncate(time.Second), Counts: r.Counts, Runs: []string{}}
	for _, run := range r.Runs {
		c.Runs = append(c.Runs, run.RunID)
	}
	c.Findings = make([]struct {
		ID       string `json:"id"`
		Title    string `json:"title"`
		Severity string `json:"severity"`
		Status   string `json:"status"`
	}, 0, len(r.Findings))
	for _, m := range r.Findings {
		c.Findings = append(c.Findings, struct {
			ID       string `json:"id"`
			Title    string `json:"title"`
			Severity string `json:"severity"`
			Status   string `json:"status"`
		}{m.Finding.ID, m.Finding.Title, m.Finding.Severity.Label, m.Status})
	}
	raw, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		return Closeout{}, err
	}
	if err := os.WriteFile(filepath.Join(e.dir, closeoutFile), append(raw, '\n'), 0o600); err != nil {
		return Closeout{}, err
	}
	e.Closed, e.ClosedAt = true, c.ClosedAt
	return c, e.save()
}
