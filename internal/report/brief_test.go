package report

import (
	"reflect"
	"strings"
	"testing"

	"github.com/TMHSDigital/spackle/internal/finding"
	"github.com/TMHSDigital/spackle/internal/ledger"
)

// plainFinding is an open finding of a class that has plain-language text.
func plainFinding(class, label, confidence, file string) finding.Finding {
	loc := finding.Location{File: file, StartLine: 1}
	return finding.Finding{
		ID: finding.MakeID(class, loc), Title: "Technical title of " + class, Class: class,
		CWE: []string{"CWE-1"}, Location: loc,
		Severity:   finding.Severity{Label: label, Score: 5, Vector: "CVSS:4.0/AV:N"},
		Confidence: finding.Confidence{Level: confidence},
		Status:     finding.StatusOpen,
	}
}

func briefRun(fs ...finding.Finding) Run {
	run := fixtureRun()
	run.Findings = finding.Rank(fs)
	return run
}

func TestBriefRating(t *testing.T) {
	accepted := plainFinding("sql-injection", "critical", finding.ConfidenceDemonstrated, "a.py")
	accepted.Status = finding.StatusAccepted
	fixed := plainFinding("sql-injection", "critical", finding.ConfidenceDemonstrated, "b.py")
	fixed.Status = finding.StatusFixed
	dismissed := plainFinding("sql-injection", "critical", finding.ConfidenceDemonstrated, "c.py")
	dismissed.Status = finding.StatusDismissed
	patched := plainFinding("xss", "high", finding.ConfidenceHigh, "d.py")
	patched.Status = finding.StatusPatchAvailable

	for _, tc := range []struct {
		name   string
		run    Run
		rating string
		level  string
		tally  string
	}{
		{"the fixture", fixtureRun(), ratingUrgent, "urgent", "3 problems need action. 1 was already fixed. 1 possible problem was checked and ruled out."},
		{"a plausible critical", briefRun(plainFinding("hardcoded-secret", "critical", finding.ConfidencePlausible, "a.py")), ratingUrgent, "urgent", "1 problem needs action."},
		{"a traced high with a patch", briefRun(patched), ratingUrgent, "urgent", "1 problem needs action."},
		{"a plausible high", briefRun(plainFinding("xss", "high", finding.ConfidencePlausible, "a.py")), ratingAttention, "attention", "1 problem needs action."},
		{"a medium", briefRun(plainFinding("debug-enabled", "medium", finding.ConfidenceHigh, "a.py")), ratingAttention, "attention", "1 problem needs action."},
		{"a low", briefRun(plainFinding("insecure-cookie", "low", finding.ConfidenceHigh, "a.py")), ratingClear, "clear", "1 problem needs action."},
		{
			"accepted, fixed and dismissed criticals do not count", briefRun(accepted, fixed, dismissed), ratingClear, "clear",
			"No problems need action. 1 was already fixed. 1 was accepted earlier by your team in its baseline and is not counted in the rating. 1 possible problem was checked and ruled out.",
		},
	} {
		d := buildBrief(tc.run, "report.html")
		if d.Rating != tc.rating || d.Level != tc.level || d.Tally != tc.tally {
			t.Errorf("%s: got %q, %q, %q\nwant %q, %q, %q", tc.name, d.Rating, d.Level, d.Tally, tc.rating, tc.level, tc.tally)
		}
	}
	if d := buildBrief(briefRun(), "report.html"); !strings.Contains(d.Meaning, "not proof") || len(d.Actions) != 0 {
		t.Errorf("a run with nothing open: %q, %d actions", d.Meaning, len(d.Actions))
	}
}

// One action per class, in rank order, at most five, with the rest counted.
func TestBriefActions(t *testing.T) {
	fs := []finding.Finding{
		plainFinding("hardcoded-secret", "high", finding.ConfidencePlausible, "a.py"),
		plainFinding("hardcoded-secret", "high", finding.ConfidencePlausible, "b.py"),
		plainFinding("sql-injection", "critical", finding.ConfidenceDemonstrated, "c.py"),
		plainFinding("debug-enabled", "medium", finding.ConfidenceHigh, "d.py"),
		plainFinding("missing-security-header", "low", finding.ConfidenceHigh, "e.py"),
		plainFinding("weak-hash", "medium", finding.ConfidenceHigh, "f.py"),
		plainFinding("xss", "medium", finding.ConfidenceHigh, "g.py"),
		plainFinding("open-redirect", "low", finding.ConfidenceHigh, "h.py"),
		plainFinding("open-redirect", "low", finding.ConfidenceHigh, "i.py"),
	}
	// Distinct scores fix the rank order of the medium findings.
	fs[3].Severity.Score, fs[5].Severity.Score, fs[6].Severity.Score = 6.5, 6, 5.5
	d := buildBrief(briefRun(fs...), "report.html")
	var titles []string
	for _, a := range d.Actions {
		titles = append(titles, a.Title)
	}
	want := []string{
		finding.Info("sql-injection").Plain.Action,
		finding.Info("hardcoded-secret").Plain.Action,
		finding.Info("debug-enabled").Plain.Action,
		finding.Info("weak-hash").Plain.Action,
		finding.Info("xss").Plain.Action,
	}
	if !reflect.DeepEqual(titles, want) {
		t.Fatalf("actions\n got %q\nwant %q", titles, want)
	}
	if d.More != "2 more kinds of problem, in 3 places, are listed in the full report (report.html)." {
		t.Errorf("More = %q", d.More)
	}
	secret := d.Actions[1]
	if secret.Places != "Found in 2 places." || secret.Who != "your developer" || secret.Effort != "a few hours" || secret.Severity != "serious" {
		t.Errorf("the secret action: %+v", secret)
	}
	if len(secret.Notes) != 1 || !strings.HasPrefix(secret.Notes[0], "Not confirmed yet") {
		t.Errorf("an unconfirmed class must say so: %q", secret.Notes)
	}
	if n := d.Actions[0].Notes; len(n) != 1 || !strings.HasPrefix(n[0], "Confirmed") {
		t.Errorf("a demonstrated class must say so: %q", n)
	}

	for _, format := range []string{"brief", "brief-markdown"} {
		out := string(render(t, format, briefRun(fs...)))
		for _, banned := range []string{"CWE", "CVSS", "SPK-", "Technical title", "c.py"} {
			if strings.Contains(out, banned) {
				t.Errorf("%s output holds the technical detail %q", format, banned)
			}
		}
	}
}

// The glossary lists only the terms the page uses.
func TestBriefGlossary(t *testing.T) {
	terms := func(run Run) []string {
		var out []string
		for _, g := range buildBrief(run, "report.html").Glossary {
			out = append(out, g.Term)
		}
		return out
	}
	run := briefRun(plainFinding("missing-security-header", "low", finding.ConfidenceHigh, "a.py"))
	run.Mode, run.Seeders = ledger.ModeDeterministic, nil
	if got, want := terms(run), []string{"AI model", "Web host"}; !reflect.DeepEqual(got, want) {
		t.Errorf("glossary = %q, want %q", got, want)
	}
	run = briefRun(plainFinding("public-storage", "high", finding.ConfidenceHigh, "a.py"))
	if got, want := terms(run), []string{"AI model", "IT vendor"}; !reflect.DeepEqual(got, want) {
		t.Errorf("glossary = %q, want %q", got, want)
	}
	if !containsWord("close the ports now", "ports") || containsWord("the report", "port") || containsWord("supported", "port") {
		t.Error("containsWord does not respect word boundaries")
	}
}

// The brief says in words what the run did and did not look at.
func TestBriefCoverage(t *testing.T) {
	d := buildBrief(fixtureRun(), "report.html")
	checked := strings.Join(d.Checked, "\n")
	for _, want := range []string{
		"The code in examples/demo-app, and the running application at http://127.0.0.1:8080.",
		"Checked on 22 November 2026.",
		"An AI model (local-coder-14b) looked into each possible problem.",
		"48 files were looked at.",
		"Scanning tools used: semgrep, trivy.",
	} {
		if !strings.Contains(checked, want) {
			t.Errorf("what was checked is missing %q:\n%s", want, checked)
		}
	}
	not := strings.Join(d.NotChecked, "\n")
	for _, want := range []string{
		"The check stopped early at its time or cost limit.",
		"3 files were not read.",
		"Because of a time or cost limit, 2 parts were left unexamined.",
		"2 planned checks could not be completed.",
		"Not installed, so not used: gitleaks.",
		"1 of the problems that need action is not confirmed",
	} {
		if !strings.Contains(not, want) {
			t.Errorf("what was not checked is missing %q:\n%s", want, not)
		}
	}

	run := fixtureRun()
	run.Mode, run.Model, run.Scope, run.Outcome = ledger.ModeDeterministic, "", "", ledger.OutcomeCompleted
	d = buildBrief(run, "report.html")
	if !strings.Contains(strings.Join(d.Checked, "\n"), "No AI model was used") {
		t.Errorf("a run with no model must say so: %q", d.Checked)
	}
	if !strings.Contains(strings.Join(d.NotChecked, "\n"), "The running website or application was not tested, only its code.") {
		t.Errorf("a code-only run must say the running application was not tested: %q", d.NotChecked)
	}
}

func TestBriefHTMLIsSelfContained(t *testing.T) {
	out := string(render(t, "brief", fixtureRun()))
	lower := strings.ToLower(out)
	for _, banned := range []string{"<script", "<link", "<img", "<iframe", "src=", "url(", "@import", "javascript:", "onclick", "onload"} {
		if strings.Contains(lower, banned) {
			t.Errorf("brief output contains %q", banned)
		}
	}
	for _, want := range []string{
		`<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'">`,
		"@media print", "@page",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("brief output is missing %q", want)
		}
	}
}

// Text from the target reaches the brief escaped, in both forms.
func TestInjectionBrief(t *testing.T) {
	run := hostileRun()
	run.Target = "evil " + hostile
	run.Findings[0].Class = "not-a-known-class" // so the brief shows the finding's own title
	run.Seeders = []ledger.SeederStatus{{Name: "tool " + hostile, Available: true}}

	html := string(render(t, "brief", run))
	if strings.Contains(strings.ToLower(html), "<script") {
		t.Error("the brief holds an unescaped script tag")
	}
	if !strings.Contains(html, "&lt;/script&gt;&lt;script&gt;alert(1)") {
		t.Error("the brief does not show the hostile text escaped")
	}
	md := string(render(t, "brief-markdown", run))
	for _, out := range []string{html, md} {
		for _, r := range out {
			if (r < 0x20 && r != '\n' && r != '\t') || (r >= 0x7f && r <= 0x9f) || r == 0x202e {
				t.Fatalf("the brief holds the raw character %U", r)
			}
		}
	}
	for _, raw := range []string{"<script>", "```", " | pipe"} {
		if strings.Contains(md, raw) {
			t.Errorf("the markdown brief holds %q unescaped", raw)
		}
	}
}

func TestExpand(t *testing.T) {
	for _, tc := range []struct{ in, want []string }{
		{[]string{"brief"}, []string{"brief", "brief-markdown"}},
		{[]string{"json", "brief", "brief-md"}, []string{"json", "brief", "brief-markdown"}},
		{[]string{"brief-markdown"}, []string{"brief-markdown"}},
		{[]string{"markdown", "md", "pdf"}, []string{"markdown", "pdf"}},
	} {
		if got := Expand(tc.in); !reflect.DeepEqual(got, tc.want) {
			t.Errorf("Expand(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}
