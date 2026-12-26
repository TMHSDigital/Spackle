package report

import (
	"strings"
	"testing"

	"github.com/TMHSDigital/spackle/internal/finding"
	"github.com/TMHSDigital/spackle/internal/ledger"
)

// codeFinding is a finding on line 2 of app.py, fingerprinted against src.
func codeFinding(id string, src []string) finding.Finding {
	f := finding.Finding{ID: id, Class: "sql-injection", Title: "SQL built from a request", Status: finding.StatusOpen,
		Location: finding.Location{File: "app.py", StartLine: 2, EndLine: 2}, Severity: finding.Severity{Label: "high"}}
	f.Fingerprint, f.PriorFingerprints = finding.MakeFingerprints(f.Class, f.Location, src)
	return f
}

func reader(files map[string][]string) SourceReader {
	return func(file string) []string { return files[file] }
}

var appSrc = []string{"import db", "db.query(\"select * from t where id=\" + request.args[\"id\"])", "print(1)"}

// Two runs on the same code with different models: the finding only the
// first reported is not found again, not fixed, and the models are named.
func TestNotFoundAgainWithAnotherModelOnUnchangedCode(t *testing.T) {
	older := Run{ID: "a", Provider: "anthropic", Model: "model-one", Findings: []finding.Finding{codeFinding("SPK-0000000A", appSrc)}}
	newer := Run{ID: "b", Provider: "anthropic", Model: "model-two"}
	c := CompareCode(older, newer, reader(map[string][]string{"app.py": appSrc}))
	if len(c.Gone) != 0 || len(c.NotFoundAgain) != 1 || !strings.Contains(c.NotFoundAgain[0].Reason, "unchanged") {
		t.Fatalf("gone=%+v not_found_again=%+v", c.Gone, c.NotFoundAgain)
	}
	if !c.ModelsDiffer || c.OlderModel != "anthropic/model-one" || c.NewerModel != "anthropic/model-two" {
		t.Fatalf("models: %+v", c)
	}
	ch := NewChanges(older, newer, reader(map[string][]string{"app.py": appSrc}))
	if len(ch.Fixed) != 0 || len(ch.NotFoundAgain) != 1 || ch.Schema != "spackle.changes/v2" {
		t.Fatalf("changes: %+v", ch)
	}
	if md := ch.markdown(); !strings.Contains(md, "found only by the older model (anthropic/model-one)") {
		t.Fatalf("markdown:\n%s", md)
	}
}

// Same model, the flagged lines edited: fixed.
func TestFixedWhenTheFlaggedLinesChanged(t *testing.T) {
	older := Run{ID: "a", Model: "m", Findings: []finding.Finding{codeFinding("SPK-0000000A", appSrc)}}
	edited := []string{"import db", "db.query(\"select * from t where id=%s\", (request.args[\"id\"],))", "print(1)"}
	c := CompareCode(older, Run{ID: "b", Model: "m"}, reader(map[string][]string{"app.py": edited}))
	if len(c.Gone) != 1 || len(c.NotFoundAgain) != 0 || c.ModelsDiffer || !strings.Contains(c.Gone[0].Reason, "changed or gone") {
		t.Fatalf("gone=%+v not_found_again=%+v", c.Gone, c.NotFoundAgain)
	}
}

func TestNotFoundAgainCases(t *testing.T) {
	f := codeFinding("SPK-0000000A", appSrc)
	moved := append([]string{"# a comment added above", ""}, appSrc...)
	for name, tc := range map[string]struct {
		newer Run
		read  SourceReader
		fixed bool
		why   string
	}{
		"code moved down":     {Run{ID: "b"}, reader(map[string][]string{"app.py": moved}), false, "unchanged"},
		"file deleted":        {Run{ID: "b"}, reader(map[string][]string{}), true, "file is gone"},
		"no code, budget cap": {Run{ID: "b", Skipped: []ledger.BudgetSkip{{Cap: "max tokens"}}}, nil, false, "budget cap"},
		"no code, no cap":     {Run{ID: "b"}, nil, true, ""},
	} {
		c := CompareCode(Run{ID: "a", Findings: []finding.Finding{f}}, tc.newer, tc.read)
		got := c.NotFoundAgain
		if tc.fixed {
			got = c.Gone
		}
		if len(got) != 1 || !strings.Contains(got[0].Reason, tc.why) {
			t.Errorf("%s: gone=%+v not_found_again=%+v", name, c.Gone, c.NotFoundAgain)
		}
	}
}

// A running-target finding follows the newer run's coverage map.
func TestRunningTargetFindingFollowsCoverage(t *testing.T) {
	f := finding.Finding{ID: "SPK-0000000B", Class: "xss", Status: finding.StatusOpen, Severity: finding.Severity{Label: "medium"},
		Location: finding.Location{Method: "GET", Endpoint: "/search", Parameter: "q"}}
	cov := func(status string) *ledger.Coverage {
		return &ledger.Coverage{Endpoints: []ledger.EndpointCoverage{{Method: "GET", URL: "http://app.test/search", Status: status}}}
	}
	older := Run{ID: "a", Findings: []finding.Finding{f}}
	if c := CompareCode(older, Run{ID: "b", Coverage: cov(ledger.CoverageNotChecked)}, nil); len(c.NotFoundAgain) != 1 {
		t.Fatalf("not checked: %+v", c)
	}
	if c := CompareCode(older, Run{ID: "b", Coverage: cov(ledger.CoverageChecked)}, nil); len(c.Gone) != 1 {
		t.Fatalf("checked: %+v", c)
	}
}

// What the model did not do is reported as not tested, not as a cap.
func TestModelSkipIsNotReportedAsACap(t *testing.T) {
	run := Run{ID: "b", TargetKind: "url", Skipped: []ledger.BudgetSkip{{Cap: ledger.CapModel + "1 of 2 pentest task(s) were not tested", Skipped: []string{"Not tested, the model declined it: q"}}}}
	b := builder{clean: cleanControl}
	got := strings.Join(append(b.skipped(run), b.briefNotChecked(run, nil)...), "\n")
	for _, want := range []string{"Not a clean result: 1 of 2 pentest task(s) were not tested. Not examined: Not tested, the model declined it: q.", "The AI model did not do 1 planned part of the test"} {
		if !strings.Contains(got, want) {
			t.Errorf("report does not say %q:\n%s", want, got)
		}
	}
	if strings.Contains(got, "Cap reached") || strings.Contains(got, "cost limit") {
		t.Errorf("a declined task is reported as a cap:\n%s", got)
	}
}
