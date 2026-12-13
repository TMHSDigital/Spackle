package engine

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/TMHSDigital/spackle/internal/finding"
)

var scubaFixture = filepath.Join("..", "m365", "testdata", "ScubaResults-2.0.0.json")

func TestRunScuba(t *testing.T) {
	o := liveOpts(t, "")
	res, err := RunScuba(context.Background(), o, scubaFixture)
	if err != nil {
		t.Fatal(err)
	}
	if res.Run.Target != "m365:example.onmicrosoft.com" || res.Run.TargetKind != "m365" {
		t.Errorf("target %q %q", res.Run.Target, res.Run.TargetKind)
	}
	if len(res.Run.Findings) != 29 {
		t.Fatalf("%d findings, want one per failed control (29)", len(res.Run.Findings))
	}
	bySeverity := map[string]int{}
	for _, f := range res.Run.Findings {
		bySeverity[f.Severity.Label]++
		if f.Class != "tenant-configuration" || !strings.HasPrefix(f.Location.File, "MS.") || !strings.HasPrefix(f.Title, f.Location.File+": ") || f.Confidence.Level != finding.ConfidenceHigh {
			t.Errorf("finding %s: class %s file %s title %q confidence %s", f.ID, f.Class, f.Location.File, f.Title, f.Confidence.Level)
		}
		if !strings.Contains(f.Remediation.Summary, "https://github.com/cisagov/ScubaGear/") {
			t.Errorf("%s: fix %q does not link the baseline", f.ID, f.Remediation.Summary)
		}
	}
	if bySeverity["high"] != 15 || bySeverity["medium"] != 14 {
		t.Errorf("severities %v, want 15 high (SHALL) and 14 medium (SHOULD)", bySeverity)
	}

	// spackle baseline accepts them: the ids stay the same on the next
	// import, whatever the results file is called.
	b, err := json.Marshal(finding.NewBaseline(res.Run.Findings, "tracked in the tenant plan"))
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	bfile := filepath.Join(dir, "baseline.json")
	if err := os.WriteFile(bfile, b, 0o600); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(scubaFixture)
	if err != nil {
		t.Fatal(err)
	}
	renamed := filepath.Join(dir, "ScubaResults_another-run.json")
	if err := os.WriteFile(renamed, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	o = liveOpts(t, "")
	o.RunID = "20261122-120001-abcdef"
	o.Config.Scan.Baseline = bfile
	again, err := RunScuba(context.Background(), o, renamed)
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range again.Run.Findings {
		if f.Status != finding.StatusAccepted {
			t.Errorf("%s is %s after the baseline accepted it", f.ID, f.Status)
		}
	}
}

func TestRunScubaRefusesWhatIsNotAResultsFile(t *testing.T) {
	bad := filepath.Join(t.TempDir(), "x.json")
	if err := os.WriteFile(bad, []byte(`{"findings":[]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := RunScuba(context.Background(), liveOpts(t, ""), bad); !errors.Is(err, ErrRefused) {
		t.Errorf("err = %v", err)
	}
	o := liveOpts(t, "")
	o.Config.Scan.Baseline = filepath.Join(t.TempDir(), "missing.json")
	if _, err := RunScuba(context.Background(), o, scubaFixture); !errors.Is(err, ErrRefused) {
		t.Errorf("missing baseline: err = %v", err)
	}
}

func TestRunScubaStopsWhenCancelled(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := RunScuba(ctx, liveOpts(t, ""), scubaFixture); !errors.Is(err, context.Canceled) {
		t.Errorf("err = %v", err)
	}
}
