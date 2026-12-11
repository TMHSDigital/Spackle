package engine

import (
	"bytes"
	"context"
	"fmt"
	"html/template"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/TMHSDigital/spackle/internal/config"
	"github.com/TMHSDigital/spackle/internal/finding"
	"github.com/TMHSDigital/spackle/internal/ledger"
	"github.com/TMHSDigital/spackle/internal/report"
	"github.com/TMHSDigital/spackle/internal/textx"
)

// Retest methods, as the outcome and the retest report name them.
const (
	RetestProof  = "proof"  // the stored proof of concept, re-run in the sandbox
	RetestRescan = "rescan" // a deterministic rescan of the target, with the rule or check that found it
	RetestNone   = "none"   // nothing can retest it here; the note says why
)

// RetestDir is the folder of a run that holds its dated retest reports.
const RetestDir = "retests"

// rescanResult is what a deterministic rescan found.
type rescanResult struct {
	runID   string
	ids     map[string]bool
	fps     map[string]bool // class + "\x00" + fingerprint
	seeders map[string]ledger.SeederStatus
	capped  bool
}

// rescanFor runs a deterministic rescan of the run's target: no model, no
// fixes, no dismissals carried from earlier runs. A running target goes
// through the same scope gate as a scan, with the authorization given to
// verify. The rescan is stored as a run of its own, which is the retest's
// evidence.
func rescanFor(ctx context.Context, opts VerifyOptions, target string) (rescanResult, error) {
	cfg := opts.Config
	cfg.Model, cfg.Stages = config.Model{}, nil
	off := false
	cfg.Fix.Enabled, cfg.Fix.PR = &off, false
	cfg.Scan.IgnoreEarlierRuns = true
	scan := opts.Rescan
	if scan == nil {
		scan = Run
	}
	if opts.Progress != nil {
		fmt.Fprintf(opts.Progress, "Rescanning %s with the rules and checks of the scan, and no model, to retest the findings no proof covers\n", target)
	}
	res, err := scan(ctx, Options{Target: target, Config: cfg, Progress: opts.Progress, ScopeFile: opts.ScopeFile, Yes: opts.Yes,
		Interactive: opts.Interactive, Stdin: opts.Stdin, Clock: opts.Clock})
	if err != nil {
		return rescanResult{}, err
	}
	out := rescanResult{runID: res.RunID, ids: map[string]bool{}, fps: map[string]bool{}, seeders: map[string]ledger.SeederStatus{}}
	for _, f := range res.Run.Findings {
		out.ids[f.ID] = true
		for _, fp := range f.Fingerprints() {
			out.fps[f.Class+"\x00"+fp] = true
		}
	}
	for _, s := range res.Run.Seeders {
		out.seeders[s.Name] = s
	}
	for _, n := range res.Run.Notes {
		if strings.Contains(n, "request cap") {
			out.capped = true
		}
	}
	return out, nil
}

// ruleSources are the seeders a finding came from: the part of each origin
// before the colon. A model's own discovery ("investigator:...") is not a
// rule and is left out.
func ruleSources(f finding.Finding) []string {
	var out []string
	for _, o := range f.Origin {
		src, _, ok := strings.Cut(o, ":")
		if !ok || src == "" || src == "investigator" || src == "debug" {
			continue
		}
		out = append(out, src)
	}
	return out
}

// judgeRescan decides one finding against a rescan: found again, gone
// where the rescan looked, or not decidable.
func judgeRescan(f finding.Finding, rs rescanResult, live bool) (VerifyOutcome, bool) {
	out := VerifyOutcome{FindingID: f.ID, Title: f.Title, Method: RetestRescan, Evidence: "retest run " + rs.runID}
	found := rs.ids[f.ID]
	for _, fp := range f.Fingerprints() {
		found = found || rs.fps[f.Class+"\x00"+fp]
	}
	if found {
		out.Reproduces = true
		out.Note = fmt.Sprintf("The rescan (run %s) reports it again.", rs.runID)
		return out, true
	}
	var ran []string
	for _, src := range ruleSources(f) {
		if s, ok := rs.seeders[src]; ok && s.Available && s.Error == "" {
			ran = append(ran, src)
		}
	}
	if len(ran) == 0 {
		out.Inconclusive, out.Reproduces = true, f.Status != finding.StatusFixed
		why := "it did not run"
		for _, src := range ruleSources(f) {
			if s, ok := rs.seeders[src]; ok {
				why = textx.Clip(strings.TrimSpace(s.Error+" "+s.Note), 200)
				if why == "" {
					why = "it was not available"
				}
			}
		}
		out.Note = fmt.Sprintf("Not retested: the scanner that found it (%s) did not run in the rescan (run %s): %s.", strings.Join(ruleSources(f), ", "), rs.runID, why)
		return out, false
	}
	if live && rs.capped {
		out.Inconclusive, out.Reproduces = true, f.Status != finding.StatusFixed
		out.Note = fmt.Sprintf("Not retested: the rescan (run %s) reached the scope's request cap before it was done, so not finding it again shows nothing. Raise max_requests in the scope file and verify again.", rs.runID)
		return out, false
	}
	out.Note = fmt.Sprintf("The rescan (run %s) no longer reports it: %s ran and did not find it.", rs.runID, strings.Join(ran, ", "))
	return out, true
}

// RetestRow is one finding of a retest report.
type RetestRow struct {
	FindingID    string
	Title        string
	Severity     string
	StatusBefore string
	Outcome      string // fixed, still_reproduces or not_verified
	Method       string
	Evidence     string
	Note         string
}

// RetestReport is the dated record of one verify run.
type RetestReport struct {
	RunID    string
	Target   string
	Scanned  time.Time
	Retested time.Time
	Rows     []RetestRow
}

func (r RetestReport) counts() (fixed, still, notVerified int) {
	for _, row := range r.Rows {
		switch row.Outcome {
		case VerifyFixed:
			fixed++
		case VerifyStillReproduces:
			still++
		default:
			notVerified++
		}
	}
	return
}

var outcomeLabel = map[string]string{VerifyFixed: "fixed", VerifyStillReproduces: "still open", VerifyNotVerified: "not retested"}

// Markdown renders the retest report. Text from the target is escaped.
func (r RetestReport) Markdown() string {
	md, code := report.MarkdownInline, report.MarkdownCode
	fixed, still, nv := r.counts()
	var b strings.Builder
	b.WriteString("# Retest report\n\n")
	fmt.Fprintf(&b, "- **Run:** %s\n- **Target:** %s\n- **Scanned:** %s\n- **Retested:** %s\n\n", code(r.RunID), code(r.Target), r.Scanned.UTC().Format(time.RFC3339), r.Retested.UTC().Format(time.RFC3339))
	fmt.Fprintf(&b, "%d finding(s) retested: %d fixed, %d still open, %d not retested.\n\n", len(r.Rows), fixed, still, nv)
	b.WriteString("| Finding | Title | Severity | Before | Outcome | Method | Evidence |\n| :--- | :--- | :--- | :--- | :--- | :--- | :--- |\n")
	for _, row := range r.Rows {
		fmt.Fprintf(&b, "| %s | %s | %s | %s | %s | %s | %s |\n", code(row.FindingID), md(row.Title), md(row.Severity), md(row.StatusBefore),
			outcomeLabel[row.Outcome], row.Method, md(row.Evidence))
	}
	b.WriteString("\n## Notes\n\n")
	for _, row := range r.Rows {
		fmt.Fprintf(&b, "- %s: %s\n", code(row.FindingID), md(row.Note))
	}
	b.WriteString("\nA fixed finding was retested and no longer shows: its proof of concept no longer succeeds, or the rule or check that found it ran again and did not. A finding that was not retested keeps its status; its note says why.\n")
	return b.String()
}

var retestHTML = template.Must(template.New("retest").Funcs(template.FuncMap{
	"date":  func(t time.Time) string { return t.UTC().Format(time.RFC3339) },
	"label": func(s string) string { return outcomeLabel[s] },
}).Parse(`<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Retest report: {{.RunID}}</title>
<style>
body { font: 16px/1.5 system-ui, sans-serif; max-width: 72rem; margin: 2rem auto; padding: 0 1rem; color: #1b1b1b; }
table { border-collapse: collapse; width: 100%; margin: 1rem 0; }
th, td { border-bottom: 1px solid #ddd; padding: .4rem .6rem; text-align: left; vertical-align: top; }
th { background: #f4f4f4; }
.fixed { color: #1a6b2f; } .still_reproduces { color: #a4161a; font-weight: 600; } .not_verified { color: #8a5a00; }
</style>
</head>
<body>
<h1>Retest report</h1>
<ul>
<li><strong>Run:</strong> <code>{{.RunID}}</code></li>
<li><strong>Target:</strong> <code>{{.Target}}</code></li>
<li><strong>Scanned:</strong> {{date .Scanned}}</li>
<li><strong>Retested:</strong> {{date .Retested}}</li>
</ul>
<table>
<thead><tr><th>Finding</th><th>Title</th><th>Severity</th><th>Before</th><th>Outcome</th><th>Method</th><th>Evidence</th><th>Note</th></tr></thead>
<tbody>{{range .Rows}}
<tr><td><code>{{.FindingID}}</code></td><td>{{.Title}}</td><td>{{.Severity}}</td><td>{{.StatusBefore}}</td><td class="{{.Outcome}}">{{label .Outcome}}</td><td>{{.Method}}</td><td>{{.Evidence}}</td><td>{{.Note}}</td></tr>{{end}}
</tbody>
</table>
<p>A fixed finding was retested and no longer shows: its proof of concept no longer succeeds, or the rule or check that found it ran again and did not. A finding that was not retested keeps its status; its note says why.</p>
</body>
</html>
`))

// HTML renders the retest report as one page; every value is escaped.
func (r RetestReport) HTML() ([]byte, error) {
	var b bytes.Buffer
	if err := retestHTML.Execute(&b, r); err != nil {
		return nil, err
	}
	return b.Bytes(), nil
}

// writeRetest stores the retest report in the run's retests folder, named
// by its time, before the run's evidence is recorded, so the chain covers
// it. It returns the paths written.
func writeRetest(runDir string, r RetestReport) ([]string, error) {
	dir := filepath.Join(runDir, RetestDir)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	stamp := r.Retested.UTC().Format("20060102-150405")
	page, err := r.HTML()
	if err != nil {
		return nil, err
	}
	var paths []string
	for _, f := range []struct {
		ext  string
		body []byte
	}{{"md", []byte(r.Markdown())}, {"html", page}} {
		p := filepath.Join(dir, stamp+"."+f.ext)
		if err := os.WriteFile(p, f.body, 0o600); err != nil {
			return nil, err
		}
		paths = append(paths, p)
	}
	return paths, nil
}
