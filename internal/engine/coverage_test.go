package engine

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/TMHSDigital/spackle/internal/report"
)

// A running-target run writes coverage.json, which is the same bytes when
// rebuilt from the ledger; its summary is in the reports; and a later run
// with a smaller cap shows the endpoints whose coverage dropped.
func TestCoverageMapIsWrittenRebuiltAndCompared(t *testing.T) {
	outside, _ := outsideServer(t)
	app, _ := flawedApp(t, outside.URL)
	o := liveOpts(t, app.URL)
	o.ScopeFile = scopeFile(t, app.URL)
	o.Yes = true
	res, err := Run(context.Background(), o)
	if err != nil {
		t.Fatal(err)
	}
	written, err := os.ReadFile(filepath.Join(res.RunDir, report.CoverageFile))
	if err != nil {
		t.Fatalf("coverage.json was not written: %v", err)
	}
	run, err := report.Load(res.RunDir)
	if err != nil {
		t.Fatal(err)
	}
	rebuilt, ok := report.CoverageJSON(run)
	if !ok || !bytes.Equal(written, rebuilt) {
		t.Fatal("coverage.json differs from the map rebuilt from the ledger")
	}
	sum := report.CoverageOf(run)
	if sum.Found == 0 || sum.Checked == 0 {
		t.Fatalf("summary: %+v", sum)
	}
	md, err := os.ReadFile(filepath.Join(res.RunDir, "reports", "report.md"))
	if err != nil || !strings.Contains(string(md), "Endpoint coverage") {
		t.Fatalf("the Markdown report has no coverage line: %v", err)
	}

	// The same target again with a cap too small to probe anything.
	small := filepath.Join(t.TempDir(), "scope.toml")
	scope, _ := os.ReadFile(o.ScopeFile)
	if err := os.WriteFile(small, append(scope, []byte("max_requests = 3\n")...), 0o600); err != nil {
		t.Fatal(err)
	}
	o2 := o
	o2.ScopeFile = small
	o2.RunID = "20261122-130000-abcdef"
	res2, err := Run(context.Background(), o2)
	if err != nil {
		t.Fatal(err)
	}
	c := report.Compare(run, res2.Run)
	if len(c.CoverageDropped) == 0 {
		t.Fatal("no coverage drop between the full run and the capped one")
	}
	for _, d := range c.CoverageDropped {
		if d.After != "absent" && d.Reason == "" {
			t.Errorf("drop without a reason: %+v", d)
		}
	}
}
