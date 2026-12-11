package cli

import (
	"os"
	"path/filepath"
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
