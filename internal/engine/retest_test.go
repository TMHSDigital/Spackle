package engine

import (
	"context"
	"fmt"
	"html"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/TMHSDigital/spackle/internal/config"
	"github.com/TMHSDigital/spackle/internal/finding"
	"github.com/TMHSDigital/spackle/internal/ledger"
	"github.com/TMHSDigital/spackle/internal/report"
)

// retestOutcome returns the outcome of one finding.
func retestOutcome(t *testing.T, out []VerifyOutcome, id string) VerifyOutcome {
	t.Helper()
	i := slices.IndexFunc(out, func(o VerifyOutcome) bool { return o.FindingID == id })
	if i < 0 {
		t.Fatalf("no outcome for %s: %+v", id, out)
	}
	return out[i]
}

// A running-target finding is marked fixed after the application is patched
// and verify replays its check within the same scope.
func TestVerifyRetestsARunningTargetFinding(t *testing.T) {
	var patched atomic.Bool
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprint(w, `<html><body><a href="/search?q=hello">search</a></body></html>`)
	})
	mux.HandleFunc("/search", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		q := r.URL.Query().Get("q")
		if patched.Load() {
			q = html.EscapeString(q)
		}
		fmt.Fprintf(w, "<html><body>Results for %s</body></html>", q)
	})
	app := httptest.NewServer(mux)
	t.Cleanup(app.Close)

	o := liveOpts(t, app.URL)
	o.ScopeFile = scopeFile(t, app.URL)
	o.Yes = true
	res, err := Run(context.Background(), o)
	if err != nil {
		t.Fatal(err)
	}
	i := slices.IndexFunc(res.Run.Findings, func(f finding.Finding) bool { return f.Class == "xss" })
	if i < 0 {
		t.Fatalf("the scan found no reflected XSS: %+v", res.Run.Findings)
	}
	xss := res.Run.Findings[i].ID

	vo := VerifyOptions{Config: o.Config, RunDir: res.RunDir, Retest: true, ScopeFile: o.ScopeFile, Yes: true}

	// Unpatched, the check finds it again.
	out, err := Verify(context.Background(), vo)
	if err != nil {
		t.Fatal(err)
	}
	if got := retestOutcome(t, out, xss); got.State() != VerifyStillReproduces || got.Method != RetestRescan {
		t.Fatalf("before the patch: %+v", got)
	}

	patched.Store(true)
	var paths []string
	vo.OnRetest = func(p []string) { paths = p }
	out, err = Verify(context.Background(), vo)
	if err != nil {
		t.Fatal(err)
	}
	got := retestOutcome(t, out, xss)
	if got.State() != VerifyFixed || !strings.Contains(got.Evidence, "retest run ") {
		t.Fatalf("after the patch: %+v", got)
	}
	if f := storedFinding(t, res.RunDir, xss); f.Status != finding.StatusFixed || !strings.Contains(f.Remediation.Verification, "verified by spackle verify") {
		t.Errorf("stored finding: status %s, verification %q", f.Status, f.Remediation.Verification)
	}
	if len(paths) != 2 {
		t.Fatalf("retest report paths = %v", paths)
	}
	md, err := os.ReadFile(paths[0])
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(md), "# Retest report") || !strings.Contains(string(md), "| fixed | rescan |") {
		t.Errorf("retest report:\n%s", md)
	}

	// The rescan of a running target needs the scope again.
	if _, err := Verify(context.Background(), VerifyOptions{Config: o.Config, RunDir: res.RunDir, Retest: true}); err == nil || !strings.Contains(err.Error(), "refused") {
		t.Errorf("a rescan without the scope: %v", err)
	}
}

// A Terraform finding is marked fixed after the file is changed and verify
// runs the rule again.
func TestVerifyRetestsATerraformFindingByRerunningTheRule(t *testing.T) {
	base := t.TempDir()
	t.Setenv("GIT_CEILING_DIRECTORIES", base)
	dir := filepath.Join(base, "infra")
	if err := os.Mkdir(dir, 0o750); err != nil {
		t.Fatal(err)
	}
	tf := filepath.Join(dir, "main.tf")
	write := func(encrypted string) {
		t.Helper()
		body := "resource \"aws_db_instance\" \"db\" {\n  engine            = \"postgres\"\n  storage_encrypted = " + encrypted + "\n}\n"
		if err := os.WriteFile(tf, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("false")
	cfg := config.Default()
	cfg.StateDir = filepath.Join(t.TempDir(), "state")
	cfg.Sandbox.Runtime = "none"
	res, err := Run(context.Background(), Options{Target: dir, Config: cfg})
	if err != nil {
		t.Fatal(err)
	}
	i := slices.IndexFunc(res.Run.Findings, func(f finding.Finding) bool { return f.Class == "unencrypted-storage" })
	if i < 0 {
		t.Fatalf("no unencrypted-storage finding: %+v", res.Run.Findings)
	}
	id := res.Run.Findings[i].ID

	write("true")
	out, err := Verify(context.Background(), VerifyOptions{Config: cfg, RunDir: res.RunDir, Retest: true, Dir: dir})
	if err != nil {
		t.Fatal(err)
	}
	got := retestOutcome(t, out, id)
	if got.State() != VerifyFixed || !strings.Contains(got.Note, "builtin-infra ran and did not find it") {
		t.Fatalf("outcome = %+v", got)
	}
	if f := storedFinding(t, res.RunDir, id); f.Status != finding.StatusFixed {
		t.Errorf("stored status %s", f.Status)
	}
	// The retest report is part of the run's evidence chain.
	chain, err := report.VerifyChain(res.RunDir)
	if err != nil || chain.Status != report.ChainIntact || len(chain.Unlisted) != 0 {
		t.Errorf("chain after verify: %+v %v", chain, err)
	}
}

// A finding nothing can retest says why, and so does one whose scanner did
// not run in the rescan.
func TestRetestSaysWhyAFindingCannotBeRetested(t *testing.T) {
	model := finding.Finding{ID: "SPK-00000001", Title: "IDOR found by the model", Class: "broken-access-control", Origin: []string{"investigator:endpoint"}, Status: finding.StatusOpen}
	if got := ruleSources(model); len(got) != 0 {
		t.Errorf("a model's finding has rule sources %v", got)
	}
	semgrep := finding.Finding{ID: "SPK-00000002", Title: "x", Class: "xss", Origin: []string{"semgrep:rule.x"}, Status: finding.StatusOpen}
	rs := rescanResult{runID: "r2", ids: map[string]bool{}, fps: map[string]bool{}}
	o, decided := judgeRescan(semgrep, rs, false)
	if decided || o.State() != VerifyNotVerified || !strings.Contains(o.Note, "semgrep") || !strings.Contains(o.Note, "did not run") {
		t.Errorf("semgrep not installed: %+v", o)
	}
	live := finding.Finding{ID: "SPK-00000003", Title: "x", Class: "xss", Origin: []string{"dast-baseline:reflected-xss"}, Status: finding.StatusOpen}
	rs.seeders = map[string]ledger.SeederStatus{"dast-baseline": {Name: "dast-baseline", Available: true}}
	rs.capped = true
	o, decided = judgeRescan(live, rs, true)
	if decided || !strings.Contains(o.Note, "request cap") {
		t.Errorf("capped rescan: %+v", o)
	}
	// Found again by its content fingerprint after the code moved.
	moved := finding.Finding{ID: "SPK-00000004", Class: "sql-injection", Fingerprint: "abc", Origin: []string{"builtin-code:py-sqli"}, Status: finding.StatusOpen}
	rs = rescanResult{runID: "r3", ids: map[string]bool{}, fps: map[string]bool{"sql-injection\x00abc": true}}
	if o, decided := judgeRescan(moved, rs, false); !decided || o.State() != VerifyStillReproduces {
		t.Errorf("moved code: %+v", o)
	}
}

func TestRetestReportEscapesTargetText(t *testing.T) {
	r := RetestReport{RunID: "r1", Target: "/app", Rows: []RetestRow{{FindingID: "SPK-00000001", Title: "<script>x</script> [a](http://evil)", Outcome: VerifyFixed, Method: RetestRescan, Note: "<img src=x>"}}}
	md := r.Markdown()
	if strings.Contains(md, "<script>") || strings.Contains(md, "[a](http") {
		t.Errorf("markdown:\n%s", md)
	}
	page, err := r.HTML()
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(page), "<script>x") || strings.Contains(string(page), "<img src") {
		t.Error("html is not escaped")
	}
}
