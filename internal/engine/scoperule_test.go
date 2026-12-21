package engine

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/TMHSDigital/spackle/internal/report"
)

func withRule(t *testing.T, scope, rule string) string {
	t.Helper()
	b, err := os.ReadFile(scope)
	if err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(t.TempDir(), "scope.toml")
	if err := os.WriteFile(file, append(b, []byte("\n"+rule)...), 0o600); err != nil {
		t.Fatal(err)
	}
	return file
}

const askSearch = `[[rule]]
id = "ask-search"
action = "ask"
path = "/search"
reason = "search hits the production index"
`

// With --yes nobody can be asked, so an ask rule blocks the request; the
// decision is in the ledger and the run notes, and /search is not
// probed.
func TestAskRuleUnderYesBlocksAndIsRecorded(t *testing.T) {
	outside, _ := outsideServer(t)
	app, _ := flawedApp(t, outside.URL)
	o := liveOpts(t, app.URL)
	o.ScopeFile = withRule(t, scopeFile(t, app.URL), askSearch)
	o.Yes = true
	res, err := Run(context.Background(), o)
	if err != nil {
		t.Fatal(err)
	}
	run, err := report.Load(res.RunDir)
	if err != nil {
		t.Fatal(err)
	}
	if len(run.RuleDecisions) == 0 {
		t.Fatal("no scope.rule event in the ledger")
	}
	for _, d := range run.RuleDecisions {
		if d.Rule != "ask-search" || d.Decision != "refused" || !strings.Contains(d.By, "nobody to ask") {
			t.Fatalf("decision = %+v", d)
		}
	}
	if !strings.Contains(strings.Join(run.Notes, "\n"), `Scope rule "ask-search"`) {
		t.Fatalf("notes = %q", run.Notes)
	}
	for _, f := range run.Findings {
		if f.Location.Endpoint == "/search" {
			t.Fatalf("a finding on the blocked endpoint: %s", f.Title)
		}
	}
}

// --approve-asks is written to the ledger as a bulk approval, and the ask
// rule's requests are sent.
func TestApproveAsksIsRecorded(t *testing.T) {
	outside, _ := outsideServer(t)
	app, _ := flawedApp(t, outside.URL)
	o := liveOpts(t, app.URL)
	o.ScopeFile = withRule(t, scopeFile(t, app.URL), askSearch)
	o.Yes = true
	o.ApproveAsks = true
	res, err := Run(context.Background(), o)
	if err != nil {
		t.Fatal(err)
	}
	run, err := report.Load(res.RunDir)
	if err != nil {
		t.Fatal(err)
	}
	if len(run.RuleDecisions) < 2 || run.RuleDecisions[0].By != "--approve-asks" || run.RuleDecisions[0].Rule != "" {
		t.Fatalf("decisions = %+v", run.RuleDecisions)
	}
	for _, d := range run.RuleDecisions[1:] {
		if d.Decision != "approved" {
			t.Fatalf("decision = %+v", d)
		}
	}
	if !strings.Contains(strings.Join(run.Notes, "\n"), "--approve-asks approved every ask rule") {
		t.Fatalf("notes = %q", run.Notes)
	}
}
