package cli

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/TMHSDigital/spackle/internal/config"
	"github.com/TMHSDigital/spackle/internal/llm"
)

func TestM365Hunt(t *testing.T) {
	dir := filepath.Join("..", "m365", "testdata", "hunt")
	out := filepath.Join(t.TempDir(), "hunt.md")
	if code, _, stderr := run("m365", "hunt", dir, "--out", out, "--country", "US"); code != ExitOK {
		t.Fatalf("exit %d\n%s", code, stderr)
	}
	if b, err := os.ReadFile(out); err != nil || !strings.Contains(string(b), "## Timeline") || strings.Contains(string(b), "## Summary") {
		t.Errorf("report: %v\n%.400s", err, b)
	}
	if code, _, _ := run("m365", "hunt"); code != ExitUsage {
		t.Errorf("no files: exit %d", code)
	}
	if code, _, _ := run("m365", "nope"); code != ExitUsage {
		t.Errorf("unknown subcommand: exit %d", code)
	}
	if code, _, _ := run("m365", "hunt", dir, "--format", "xml"); code != ExitUsage {
		t.Errorf("bad format: exit %d", code)
	}
}

// --summarize sends the model pseudonymized findings only, and the report
// gets the summary with the values restored.
func TestM365HuntSummaryIsPseudonymized(t *testing.T) {
	fake := llm.NewFake(llm.Say("USER-1 is compromised."))
	m365Provider = func(config.Model, llm.Options) (llm.Provider, error) { return fake, nil }
	t.Cleanup(func() { m365Provider = llm.New })
	code, stdout, stderr := run("m365", "hunt", filepath.Join("..", "m365", "testdata", "hunt"), "--summarize")
	if code != ExitOK {
		t.Fatalf("exit %d\n%s", code, stderr)
	}
	if len(fake.Requests) != 1 {
		t.Fatalf("%d model requests", len(fake.Requests))
	}
	req := fake.Requests[0]
	sent := strings.ToLower(req.System + req.Messages[0].Text)
	for _, s := range []string{"example.test", "attacker.example", "alice", "198.51.100.7", "lagos", "invoices"} {
		if strings.Contains(sent, s) {
			t.Errorf("the model was sent %q", s)
		}
	}
	if !strings.Contains(req.Messages[0].Text, "<<<UNTRUSTED") {
		t.Error("the findings are not enveloped")
	}
	if !strings.Contains(stdout, "## Summary") || strings.Contains(stdout, "USER-1 is") || !strings.Contains(stdout, "@example.test is compromised") {
		t.Errorf("summary not restored:\n%.800s", stdout)
	}
}

// Under --offline a remote model is refused before anything is sent.
func TestM365HuntSummaryOffline(t *testing.T) {
	code, _, stderr := run("m365", "hunt", filepath.Join("..", "m365", "testdata", "hunt"), "--summarize", "--offline", "--provider", "anthropic", "--model", "x")
	if code != ExitUsage || !strings.Contains(stderr, "--summarize") {
		t.Errorf("exit %d\n%s", code, stderr)
	}
}

// m365 scuba stores a run whose reports hold one finding per failed
// control, and exits by --fail-on like a scan.
func TestM365Scuba(t *testing.T) {
	dir := t.TempDir()
	cfgFile := filepath.Join(dir, "spackle.toml")
	if err := os.WriteFile(cfgFile, []byte("state_dir = "+strconv.Quote(filepath.ToSlash(filepath.Join(dir, "state")))+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	fixture := filepath.Join("..", "m365", "testdata", "ScubaResults-2.0.0.json")
	out := filepath.Join(dir, "reports")
	code, _, stderr := run("m365", "scuba", fixture, "--config", cfgFile, "--format", "json,sarif,brief-markdown", "--out", out, "--fail-on", "never")
	if code != ExitOK {
		t.Fatalf("exit %d\n%s", code, stderr)
	}
	b, err := os.ReadFile(filepath.Join(out, "report.json"))
	if err != nil || strings.Count(string(b), `"class": "tenant-configuration"`) != 29 {
		t.Errorf("report: %v, %d tenant findings", err, strings.Count(string(b), `"class": "tenant-configuration"`))
	}
	if _, err := os.Stat(filepath.Join(out, "report.sarif")); err != nil {
		t.Error(err)
	}
	if b, err := os.ReadFile(filepath.Join(out, "report.brief.md")); err != nil || !strings.Contains(string(b), "The Microsoft 365 tenant example.onmicrosoft.com, from a ScubaGear assessment") {
		t.Errorf("brief: %v\n%.600s", err, b)
	}
	if code, _, _ := run("m365", "scuba", fixture, "--config", cfgFile, "--format", "json", "--out", out, "--fail-on", "high"); code != ExitFindings {
		t.Errorf("--fail-on high: exit %d", code)
	}
	if code, _, _ := run("m365", "scuba"); code != ExitUsage {
		t.Errorf("no file: exit %d", code)
	}
	if code, _, _ := run("m365", "scuba", cfgFile, "--config", cfgFile); code != ExitUsage {
		t.Errorf("not a results file: exit %d", code)
	}
}
