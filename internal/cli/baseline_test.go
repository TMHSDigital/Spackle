package cli

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/TMHSDigital/spackle/internal/finding"
)

// The baseline workflow end to end: a scan fails on a high finding,
// spackle baseline accepts it, and the next scan with --baseline still
// reports it, as accepted, but exits 0. An entry that matches nothing is
// listed, and a regenerated file keeps the reason it had.
func TestBaselineAcceptsFindingsWithoutHidingThem(t *testing.T) {
	cfg, stateDir := stateConfig(t, "none")
	target := plantedTarget(t, criticalFlaw)
	t.Setenv("PATH", t.TempDir()) // no external scanners
	file := filepath.Join(t.TempDir(), "baseline.json")

	if code, _, stderr := run("scan", target, "--config", cfg, "--format", "json", "--fail-on", "high"); code != ExitFindings {
		t.Fatalf("scan before the baseline: exit = %d, want %d\nstderr: %s", code, ExitFindings, stderr)
	}
	code, out, stderr := run("baseline", "--config", cfg, "--out", file, "--reason", "legacy code, tracked elsewhere")
	if code != ExitOK || !strings.Contains(out, "Wrote 1 entries") {
		t.Fatalf("baseline: exit = %d\nstdout: %s\nstderr: %s", code, out, stderr)
	}
	b, err := finding.LoadBaseline(file)
	if err != nil || len(b.Entries) != 1 || b.Entries[0].Fingerprint == "" || b.Entries[0].Reason != "legacy code, tracked elsewhere" {
		t.Fatalf("baseline file = %+v, err = %v", b, err)
	}

	for format, want := range map[string][]string{
		"json":     {`"status": "accepted"`, `"accept_reason": "legacy code, tracked elsewhere"`, `"accepted": 1`},
		"sarif":    {`"suppressions"`, `"kind": "external"`, `"justification": "legacy code, tracked elsewhere"`},
		"terminal": {"accepted", "Accepted because"},
	} {
		code, out, stderr := run("scan", target, "--config", cfg, "--format", format, "--fail-on", "high", "--baseline", file)
		if code != ExitOK {
			t.Fatalf("%s: scan with the baseline: exit = %d, want %d\nstderr: %s", format, code, ExitOK, stderr)
		}
		for _, w := range want {
			if !strings.Contains(out, w) {
				t.Errorf("%s output lacks %q:\n%s", format, w, out)
			}
		}
	}

	// An entry that matches nothing is listed in the run's notes.
	b.Entries = append(b.Entries, finding.BaselineEntry{ID: "SPK-00000000", Fingerprint: "ffffffffffffffff", Title: "Gone finding", Location: "old.py:1"})
	writeBaseline(t, file, b)
	// JSON, because the terminal report wraps long notes.
	if code, out, stderr := run("scan", target, "--config", cfg, "--format", "json", "--baseline", file); code != ExitOK || !strings.Contains(out, "1 baseline entries matched no finding") || !strings.Contains(out, "Gone finding") {
		t.Fatalf("stale entry: exit = %d\nstdout: %s\nstderr: %s", code, out, stderr)
	}

	// Regenerating from the latest run, where the finding is accepted,
	// keeps its entry and reason and drops the stale one.
	code, out, stderr = run("baseline", "--config", cfg, "--out", file, "--reason", "new reason")
	if code != ExitOK || !strings.Contains(out, "1 kept their reason") {
		t.Fatalf("regenerate: exit = %d\nstdout: %s\nstderr: %s", code, out, stderr)
	}
	if b, err = finding.LoadBaseline(file); err != nil || len(b.Entries) != 1 || b.Entries[0].Reason != "legacy code, tracked elsewhere" {
		t.Fatalf("regenerated baseline = %+v, err = %v", b, err)
	}

	// A baseline that cannot be read refuses the scan before a run exists.
	before := len(runDirs(t, stateDir))
	code, _, stderr = run("scan", target, "--config", cfg, "--baseline", filepath.Join(t.TempDir(), "missing.json"))
	if code != ExitUsage || !strings.Contains(stderr, "spackle baseline") {
		t.Fatalf("missing baseline: exit = %d\nstderr: %s", code, stderr)
	}
	if after := len(runDirs(t, stateDir)); after != before {
		t.Errorf("a refused scan left a run behind: %d runs, want %d", after, before)
	}
}

// --out - writes the baseline to stdout and no file.
func TestBaselineToStdout(t *testing.T) {
	cfg, _ := stateConfig(t, "none")
	target := plantedTarget(t, criticalFlaw)
	t.Setenv("PATH", t.TempDir())
	if code, _, stderr := run("scan", target, "--config", cfg, "--format", "json"); code != ExitFindings {
		t.Fatalf("scan: exit = %d\nstderr: %s", code, stderr)
	}
	code, out, stderr := run("baseline", "latest", "--config", cfg, "--out", "-")
	if code != ExitOK {
		t.Fatalf("exit = %d\nstderr: %s", code, stderr)
	}
	if _, err := finding.ParseBaseline([]byte(out)); err != nil {
		t.Fatalf("stdout is not a baseline: %v\n%s", err, out)
	}
}

// --finding accepts single findings: it adds or updates the named entries
// and leaves every other entry of the file as it was. --expires dates them.
func TestBaselineAcceptsOneFinding(t *testing.T) {
	cfg, _ := stateConfig(t, "none")
	target := plantedTarget(t, criticalFlaw)
	t.Setenv("PATH", t.TempDir())
	file := filepath.Join(t.TempDir(), "baseline.json")
	code, out, stderr := run("scan", target, "--config", cfg, "--format", "json")
	if code != ExitFindings {
		t.Fatalf("scan: exit = %d\nstderr: %s", code, stderr)
	}
	var rep struct {
		Findings []struct {
			ID string `json:"id"`
		} `json:"findings"`
	}
	if err := json.Unmarshal([]byte(out), &rep); err != nil || len(rep.Findings) == 0 {
		t.Fatalf("scan report: %v\n%s", err, out)
	}
	id := rep.Findings[0].ID

	// An entry for a finding that is not in this run stays in the file.
	other := finding.BaselineEntry{ID: "SPK-00000000", Fingerprint: "ffffffffffffffff", Class: "sql-injection", Title: "Elsewhere", Location: "other.py:1", Reason: "accepted last year"}
	writeBaseline(t, file, finding.Baseline{Version: finding.BaselineVersion, Entries: []finding.BaselineEntry{other}})

	code, out, stderr = run("baseline", "--config", cfg, "--out", file, "--finding", strings.ToLower(id), "--reason", "false positive", "--expires", "2099-03-01")
	if code != ExitOK || !strings.Contains(out, "Added 1 entry") || !strings.Contains(out, "2 entries") {
		t.Fatalf("baseline --finding: exit = %d\nstdout: %s\nstderr: %s", code, out, stderr)
	}
	b, err := finding.LoadBaseline(file)
	if err != nil || len(b.Entries) != 2 {
		t.Fatalf("baseline file = %+v, err = %v", b, err)
	}
	if b.Entries[0] != other {
		t.Errorf("the entry that was already in the file changed: %+v", b.Entries[0])
	}
	if e := b.Entries[1]; e.ID != id || e.Fingerprint == "" || e.Reason != "false positive" || e.Expires != "2099-03-01" {
		t.Errorf("new entry = %+v", e)
	}

	// Naming the finding again updates its entry: what is given replaces,
	// what is not given stays.
	code, out, stderr = run("baseline", "--config", cfg, "--out", file, "--finding", id, "--expires", "2099-06-01")
	if code != ExitOK || !strings.Contains(out, "Updated 1 entry") {
		t.Fatalf("update: exit = %d\nstdout: %s\nstderr: %s", code, out, stderr)
	}
	if b, err = finding.LoadBaseline(file); err != nil || len(b.Entries) != 2 || b.Entries[1].Reason != "false positive" || b.Entries[1].Expires != "2099-06-01" || b.Entries[0] != other {
		t.Fatalf("updated baseline = %+v, err = %v", b, err)
	}

	// The scan accepts the finding, and the other entry is still there to
	// be reported as matching nothing.
	if code, out, stderr = run("scan", target, "--config", cfg, "--format", "json", "--fail-on", "high", "--baseline", file); code != ExitOK || !strings.Contains(out, `"accept_reason": "false positive"`) {
		t.Fatalf("scan with the baseline: exit = %d\nstdout: %s\nstderr: %s", code, out, stderr)
	}

	for _, c := range []struct {
		name string
		args []string
		want string
	}{
		{"an id that is not in the run", []string{"--finding", "SPK-0BADF00D"}, "has no finding SPK-0BADF00D"},
		{"a malformed id", []string{"--finding", "nope"}, "is not a finding id"},
		{"a date that is not one", []string{"--finding", id, "--expires", "next month"}, "--expires"},
		{"a date in another order", []string{"--expires", "01-03-2099"}, "YYYY-MM-DD"},
	} {
		before, _ := os.ReadFile(file)
		code, _, stderr := run(append([]string{"baseline", "--config", cfg, "--out", file}, c.args...)...)
		if code != ExitUsage || !strings.Contains(stderr, c.want) {
			t.Errorf("%s: exit = %d, want %d and %q\nstderr: %s", c.name, code, ExitUsage, c.want, stderr)
		}
		if after, _ := os.ReadFile(file); string(after) != string(before) {
			t.Errorf("%s: the refused command changed the file", c.name)
		}
	}
}

// A diff scan holds only the findings of the changed files. Rewriting the
// whole file from it would drop the entries for everything else, so that
// is refused; single findings can still be accepted.
func TestBaselineFromADiffScanKeepsOtherEntries(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git is not installed; a diff scan needs it")
	}
	cfg, _ := stateConfig(t, "none")
	target := plantedTarget(t, mediumFlaw)
	// The target becomes a repository with one commit, and the flaw is an
	// uncommitted change on top of it.
	for _, args := range [][]string{{"init", "-q", "-b", "main"}, {"add", "-A"}, {"commit", "-q", "-m", "first"}} {
		cmd := exec.Command("git", append([]string{"-c", "user.name=t", "-c", "user.email=t@example.test", "-c", "commit.gpgsign=false", "-c", "core.autocrlf=false"}, args...)...)
		cmd.Dir = target
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
	}
	if err := os.WriteFile(filepath.Join(target, "app.py"), []byte(criticalFlaw), 0o600); err != nil {
		t.Fatal(err)
	}
	if code, _, stderr := run("scan", target, "--config", cfg, "--format", "json", "--changed"); code != ExitFindings {
		t.Fatalf("scan --changed: exit = %d, want %d\nstderr: %s", code, ExitFindings, stderr)
	}
	file := filepath.Join(t.TempDir(), "baseline.json")
	other := finding.BaselineEntry{ID: "SPK-00000000", Fingerprint: "ffffffffffffffff", Class: "sql-injection", Title: "Elsewhere", Location: "other.py:1"}
	writeBaseline(t, file, finding.Baseline{Version: finding.BaselineVersion, Entries: []finding.BaselineEntry{other}})
	before, _ := os.ReadFile(file)

	code, _, stderr := run("baseline", "--config", cfg, "--out", file)
	if code != ExitUsage || !strings.Contains(stderr, "--changed") || !strings.Contains(stderr, "would drop 1") || !strings.Contains(stderr, "--finding") {
		t.Fatalf("rewrite from a diff scan: exit = %d, want %d\nstderr: %s", code, ExitUsage, stderr)
	}
	if after, _ := os.ReadFile(file); string(after) != string(before) {
		t.Fatal("the refused rewrite changed the file")
	}
	// With no file to lose entries from, the diff scan is as good a source
	// as any.
	fresh := filepath.Join(t.TempDir(), "fresh.json")
	if code, _, stderr := run("baseline", "--config", cfg, "--out", fresh); code != ExitOK {
		t.Fatalf("a new file from a diff scan: exit = %d\nstderr: %s", code, stderr)
	}
}

func writeBaseline(t *testing.T, path string, b finding.Baseline) {
	t.Helper()
	data, err := json.MarshalIndent(b, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
}
