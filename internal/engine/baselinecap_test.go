package engine

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/TMHSDigital/spackle/internal/finding"
	"github.com/TMHSDigital/spackle/internal/seed"
)

// capLeads are two critical leads and one medium lead on the test target.
func capLeads() []seed.Lead {
	a := sqlLead()
	b := sqlLead()
	b.RuleID, b.Class, b.Title, b.CWE, b.Line = "py-cmd", "command-injection", "Command built from input", []string{"CWE-78"}, 3
	b.Snippet = "def find(q):"
	c := sqlLead()
	c.RuleID, c.Class, c.Title, c.CWE, c.Severity, c.Line = "dbg", "debug-enabled", "Debug mode on", []string{"CWE-489"}, "medium", 1
	c.Snippet = "import sqlite3"
	return []seed.Lead{a, b, c}
}

// baselineOf runs a scan without a cap and writes a baseline that accepts
// the findings keep selects.
func baselineOf(t *testing.T, o Options, keep func(finding.Finding) bool) string {
	t.Helper()
	res, err := Run(context.Background(), o)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Run.Findings) != 3 {
		t.Fatalf("first run: %d findings, want 3", len(res.Run.Findings))
	}
	var fs []finding.Finding
	for _, f := range res.Run.Findings {
		if keep(f) {
			fs = append(fs, f)
		}
	}
	b, err := json.Marshal(finding.NewBaseline(fs, "known"))
	if err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(t.TempDir(), "baseline.json")
	if err := os.WriteFile(file, b, 0o600); err != nil {
		t.Fatal(err)
	}
	return file
}

// Accepted findings do not take the places of the max-findings cap from an
// open finding of lower severity: the open one is kept, so it still counts
// toward fail_on.
func TestMaxFindingsKeepsAnOpenFindingOverAcceptedOnes(t *testing.T) {
	o := opts(t, fakeSeeder{name: "fake", leads: capLeads()})
	o.Config.Scan.Baseline = baselineOf(t, o, func(f finding.Finding) bool { return f.Severity.Label == "critical" })
	o.Config.Budget.MaxFindings = 2
	o.RunID = "20261122-130000-bbbbbb"
	res, err := Run(context.Background(), o)
	if err != nil {
		t.Fatal(err)
	}
	var open []string
	for _, f := range res.Run.Findings {
		if f.Status == finding.StatusOpen {
			open = append(open, f.Class)
		}
	}
	if len(open) != 1 || open[0] != "debug-enabled" {
		t.Fatalf("open findings kept = %v, want the medium debug-enabled one; findings = %d, skipped = %+v", open, len(res.Run.Findings), res.Run.Skipped)
	}
}

// A baseline entry whose finding is present but cut by the max-findings
// cap is not reported as stale.
func TestBaselineEntryCutByTheCapIsNotStale(t *testing.T) {
	o := opts(t, fakeSeeder{name: "fake", leads: capLeads()})
	o.Config.Scan.Baseline = baselineOf(t, o, func(f finding.Finding) bool { return f.Severity.Label == "medium" })
	o.Config.Budget.MaxFindings = 2
	o.RunID = "20261122-130000-cccccc"
	res, err := Run(context.Background(), o)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Run.Skipped) != 1 || len(res.Run.Skipped[0].Skipped) != 1 {
		t.Fatalf("skipped = %+v, want the accepted finding cut by the cap", res.Run.Skipped)
	}
	for _, n := range res.Run.Notes {
		if strings.Contains(n, "matched no finding") {
			t.Errorf("note = %q, but the entry's finding is present", n)
		}
	}
}
