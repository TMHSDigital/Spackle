package report

import (
	"bytes"
	"encoding/json"
	"fmt"
	"html/template"
	"io"
	"path/filepath"
	"strings"
	"time"
)

// Changes is a change report: what differs between an earlier run and a
// newer one of the same target. It is what a scheduled rescan sends, so its
// reader sees only what is new, what is gone and what changed. It is built
// from Compare and holds no finding detail beyond a table row: the full
// report of the newer run has the rest.
type Changes struct {
	// Schema names the format, ChangesSchema, so a reader can tell
	// versions apart; docs/schema/changes.schema.json describes it.
	Schema string `json:"schema"`
	Target string `json:"target"`
	Older  string `json:"older"`
	Newer  string `json:"newer"`
	// OlderStarted and NewerStarted are when the two runs began (UTC).
	OlderStarted time.Time `json:"older_started"`
	NewerStarted time.Time `json:"newer_started"`
	// TargetsDiffer is true when the runs scanned different targets, in
	// which case most findings do not match and the report says so.
	TargetsDiffer bool `json:"targets_differ,omitempty"`
	// New findings are in the newer run only.
	New []ComparedFinding `json:"new"`
	// Fixed findings are in the older run only, and their flagged lines
	// are gone or changed in the newer run's code (or the newer run
	// checked their endpoint), or the newer scan dismissed them.
	Fixed []ComparedFinding `json:"fixed"`
	// NotFoundAgain findings are in the older run only, but their flagged
	// code is unchanged, their endpoint was not checked, or a budget cap
	// stopped the newer run: not a fix. Reason says which.
	NotFoundAgain []ComparedFinding `json:"not_found_again"`
	// OlderModel and NewerModel are each run's provider and model; when
	// ModelsDiffer, the groups read as found only by the newer model,
	// found only by the older model, and found by both.
	OlderModel   string `json:"older_model,omitempty"`
	NewerModel   string `json:"newer_model,omitempty"`
	ModelsDiffer bool   `json:"models_differ,omitempty"`
	// Changed findings are in both runs with another severity, status or
	// line; Change says which.
	Changed []ComparedFinding `json:"changed"`
	// StillOpen findings are in both runs as they were.
	StillOpen []ComparedFinding `json:"still_open"`
}

// ChangesSchema is the format of a change report. Its buckets relate to
// spackle runs compare as follows: new is new, fixed is gone,
// not_found_again is not_found_again, and changed plus still_open together
// are still_present. v2 added not_found_again: in v1, fixed held both.
const ChangesSchema = "spackle.changes/v2"

// NewChanges compares an earlier run with a newer one. read gives the
// newer run's code, so a finding the newer run did not report counts as
// fixed only when its code changed; nil when the code is not at hand.
func NewChanges(older, newer Run, read SourceReader) Changes {
	c := CompareCode(older, newer, read)
	ch := Changes{
		Schema: ChangesSchema, Target: newer.Target, Older: c.Older, Newer: c.Newer,
		OlderStarted: older.StartedAt.UTC(), NewerStarted: newer.StartedAt.UTC(),
		TargetsDiffer: older.Target != newer.Target,
		New:           c.New, Fixed: c.Gone, NotFoundAgain: c.NotFoundAgain,
		OlderModel: c.OlderModel, NewerModel: c.NewerModel, ModelsDiffer: c.ModelsDiffer,
		Changed: []ComparedFinding{}, StillOpen: []ComparedFinding{},
	}
	for _, r := range c.StillPresent {
		if r.Change != "" {
			ch.Changed = append(ch.Changed, r)
		} else {
			ch.StillOpen = append(ch.StillOpen, r)
		}
	}
	return ch
}

// Any reports whether anything differs between the two runs.
func (c Changes) Any() bool { return len(c.New)+len(c.Fixed)+len(c.NotFoundAgain)+len(c.Changed) > 0 }

// Headline is the change report in one line.
// "not found again" is named only when there are some.
func (c Changes) Headline() string {
	if len(c.NotFoundAgain) == 0 {
		return fmt.Sprintf("%d new, %d fixed, %d changed, %d still open", len(c.New), len(c.Fixed), len(c.Changed), len(c.StillOpen))
	}
	return fmt.Sprintf("%d new, %d fixed, %d not found again, %d changed, %d still open", len(c.New), len(c.Fixed), len(c.NotFoundAgain), len(c.Changed), len(c.StillOpen))
}

// ChangesFile is the change report of a run, by its extension: md, html or
// json. It sits beside the run's reports.
func ChangesFile(runDir, ext string) string {
	return filepath.Join(OutputDir(runDir), "changes."+ext)
}

// ChangesFormats are the extensions RenderChanges writes.
var ChangesFormats = []string{"md", "html", "json"}

// RenderChanges writes the change report in the format of the extension.
func RenderChanges(ext string, c Changes, w io.Writer) error {
	switch ext {
	case "md":
		_, err := io.WriteString(w, c.markdown())
		return err
	case "html":
		var buf bytes.Buffer
		if err := changesTemplate.Execute(&buf, c.view()); err != nil {
			return err
		}
		_, err := w.Write(buf.Bytes())
		return err
	case "json":
		enc := json.NewEncoder(w)
		enc.SetIndent("", "  ")
		return enc.Encode(c)
	}
	return fmt.Errorf("unknown change report format %q: choose one of %s", ext, strings.Join(ChangesFormats, ", "))
}

// changesGroup is one section of a change report.
type changesGroup struct {
	Title string
	// Lead says what being in the group means.
	Lead string
	Rows []ComparedFinding
	// ShowChange adds the column that says what changed (or, for the
	// findings of the earlier run alone, why), titled Column.
	ShowChange bool
	Column     string
}

func (c Changes) groups() []changesGroup {
	newTitle, nfTitle, bothNote := "New", "Not found again", ""
	if c.ModelsDiffer {
		newTitle = "New: found only by the newer model (" + orRules(c.NewerModel) + ")"
		nfTitle = "Not found again: found only by the older model (" + orRules(c.OlderModel) + ")"
		bothNote = " Found by both models."
	}
	return []changesGroup{
		{Title: newTitle, Lead: "Found by this scan and not by the earlier one.", Rows: c.New},
		{Title: "Fixed", Lead: "Found by the earlier scan; the flagged code is changed or gone, or this scan dismissed it.", Rows: withReason(c.Fixed), ShowChange: true, Column: "Why"},
		{Title: nfTitle, Lead: "Found by the earlier scan and not reported by this one, though the flagged code is unchanged, its endpoint was not checked, or a budget cap stopped this scan. Not a fix.", Rows: withReason(c.NotFoundAgain), ShowChange: true, Column: "Why"},
		{Title: "Changed", Lead: "In both scans, with another severity, status or line." + bothNote, Rows: c.Changed, ShowChange: true, Column: "Change"},
		{Title: "Still open", Lead: "In both scans, unchanged." + bothNote, Rows: c.StillOpen},
	}
}

// withReason shows each row's reason in the change column.
func withReason(rows []ComparedFinding) []ComparedFinding {
	out := make([]ComparedFinding, len(rows))
	for i, r := range rows {
		r.Change = r.Reason
		out[i] = r
	}
	return out
}

func orRules(m string) string {
	if m == "" {
		return "rules only"
	}
	return m
}

const changesTimeLayout = "2006-01-02 15:04 UTC"

func changesTime(t time.Time) string {
	if t.IsZero() {
		return "time not recorded"
	}
	return t.UTC().Format(changesTimeLayout)
}

// Text is the change report as plain lines, for a terminal or a message.
// Each group lists at most limit findings (all of them when limit is 0);
// still-open findings are counted, not listed. Text from the target is
// cleaned of control characters.
func (c Changes) Text(limit int) string {
	var b strings.Builder
	fmt.Fprintf(&b, "Spackle changes for %s: %s.\n", CleanText(c.Target), c.Headline())
	fmt.Fprintf(&b, "Run %s (%s) compared with run %s (%s).\n", c.Newer, changesTime(c.NewerStarted), c.Older, changesTime(c.OlderStarted))
	if c.TargetsDiffer {
		b.WriteString("The two runs scanned different targets, so most findings do not match.\n")
	}
	for _, g := range c.groups()[:4] {
		if len(g.Rows) == 0 {
			continue
		}
		fmt.Fprintf(&b, "\n%s: %d\n", g.Title, len(g.Rows))
		for i, r := range g.Rows {
			if limit > 0 && i == limit {
				fmt.Fprintf(&b, "  and %d more\n", len(g.Rows)-limit)
				break
			}
			line := fmt.Sprintf("  %s  %-8s %s (%s)", r.ID, r.Severity, r.Title, r.Location)
			if r.Change != "" {
				line += "  [" + r.Change + "]"
			}
			b.WriteString(CleanText(strings.Join(strings.Fields(line), " ")))
			b.WriteByte('\n')
		}
	}
	return b.String()
}

func (c Changes) markdown() string {
	var b strings.Builder
	b.WriteString("# Spackle change report\n\n")
	fmt.Fprintf(&b, "- Target: %s\n", mdCode(c.Target))
	fmt.Fprintf(&b, "- This run: %s (%s)\n", mdCode(c.Newer), changesTime(c.NewerStarted))
	fmt.Fprintf(&b, "- Compared with: %s (%s)\n", mdCode(c.Older), changesTime(c.OlderStarted))
	fmt.Fprintf(&b, "- Result: %s\n", c.Headline())
	if c.TargetsDiffer {
		b.WriteString("\nThe two runs scanned different targets, so most findings do not match.\n")
	}
	if !c.Any() {
		b.WriteString("\nNothing changed between the two runs.\n")
	}
	for _, g := range c.groups() {
		fmt.Fprintf(&b, "\n## %s (%d)\n\n", g.Title, len(g.Rows))
		if len(g.Rows) == 0 {
			b.WriteString("None.\n")
			continue
		}
		b.WriteString(g.Lead + "\n\n")
		if g.ShowChange {
			b.WriteString("| Finding | Severity | Title | Location | " + g.Column + " |\n| :--- | :--- | :--- | :--- | :--- |\n")
		} else {
			b.WriteString("| Finding | Severity | Title | Location |\n| :--- | :--- | :--- | :--- |\n")
		}
		for _, r := range g.Rows {
			fmt.Fprintf(&b, "| %s | %s | %s | %s |", mdCodeCell(r.ID), mdInline(r.Severity), mdInline(r.Title), mdCodeCell(r.Location))
			if g.ShowChange {
				fmt.Fprintf(&b, " %s |", mdInline(r.Change))
			}
			b.WriteByte('\n')
		}
	}
	b.WriteString("\nThe full report of this run has every finding in detail.\n")
	return b.String()
}

// changesView is what the HTML template reads.
type changesView struct {
	Changes
	Headline     string
	NewerStarted string
	OlderStarted string
	Any          bool
	Groups       []changesGroup
}

func (c Changes) view() changesView {
	return changesView{
		Changes: c, Headline: c.Headline(), Any: c.Any(), Groups: c.groups(),
		NewerStarted: changesTime(c.NewerStarted), OlderStarted: changesTime(c.OlderStarted),
	}
}

// changesTemplate renders the change report as one self-contained page: no
// script, no remote content, and every value through html/template's
// contextual escaping, as titles and locations come from the target.
var changesTemplate = template.Must(template.New("changes").Parse(changesHTMLSource))

const changesHTMLSource = `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="referrer" content="no-referrer">
<title>Spackle change report</title>
<style>
body { font: 16px/1.5 system-ui, sans-serif; color: #1b1b1b; background: #fff; max-width: 60rem; margin: 2rem auto; padding: 0 1rem; }
h1 { font-size: 1.6rem; }
h2 { font-size: 1.2rem; margin-top: 2rem; }
dl { display: grid; grid-template-columns: max-content 1fr; gap: 0.25rem 1rem; }
dt { color: #555; }
dd { margin: 0; }
code { font: 0.9em ui-monospace, monospace; overflow-wrap: anywhere; }
table { border-collapse: collapse; width: 100%; }
th, td { text-align: left; vertical-align: top; padding: 0.35rem 0.6rem; border-bottom: 1px solid #ddd; }
th { color: #555; font-weight: 600; }
.lead, .none { color: #555; }
</style>
</head>
<body>
<h1>Spackle change report</h1>
<dl>
<dt>Target</dt><dd><code>{{.Target}}</code></dd>
<dt>This run</dt><dd><code>{{.Newer}}</code> ({{.NewerStarted}})</dd>
<dt>Compared with</dt><dd><code>{{.Older}}</code> ({{.OlderStarted}})</dd>
<dt>Result</dt><dd>{{.Headline}}</dd>
</dl>
{{if .TargetsDiffer}}<p>The two runs scanned different targets, so most findings do not match.</p>{{end}}
{{if not .Any}}<p>Nothing changed between the two runs.</p>{{end}}
{{range .Groups}}
<h2>{{.Title}} ({{len .Rows}})</h2>
{{if .Rows}}{{$change := .ShowChange}}{{$column := .Column}}
<p class="lead">{{.Lead}}</p>
<table>
<thead><tr><th>Finding</th><th>Severity</th><th>Title</th><th>Location</th>{{if $change}}<th>{{$column}}</th>{{end}}</tr></thead>
<tbody>
{{range .Rows}}<tr><td><code>{{.ID}}</code></td><td>{{.Severity}}</td><td>{{.Title}}</td><td><code>{{.Location}}</code></td>{{if $change}}<td>{{.Change}}</td>{{end}}</tr>
{{end}}</tbody>
</table>
{{else}}<p class="none">None.</p>{{end}}
{{end}}
<p>The full report of this run has every finding in detail.</p>
</body>
</html>
`
