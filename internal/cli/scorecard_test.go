package cli

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// A stored run and a questionnaire file make a CPG scorecard in Markdown,
// HTML and JSON.
func TestScorecardFromARunAndAQuestionnaire(t *testing.T) {
	cfg, _ := stateConfig(t, "none")
	target := plantedTarget(t, criticalFlaw)
	if code, _, stderr := run("scan", target, "--config", cfg); code != ExitFindings {
		t.Fatalf("scan: exit %d\n%s", code, stderr)
	}
	answers := filepath.Join(t.TempDir(), "answers.toml")
	if err := os.WriteFile(answers, []byte("[[answer]]\nid = \"mfa\"\nanswer = \"yes\"\nevidence = \"Conditional access policy, screenshot 3\"\n\n[[answer]]\nid = \"backups\"\nanswer = \"no\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	code, md, stderr := run("scorecard", "latest", "--answers", answers, "--config", cfg)
	if code != ExitOK {
		t.Fatalf("scorecard: exit %d\n%s", code, stderr)
	}
	for _, want := range []string{"# CPG scorecard", "3.F Implement Multi-factor Authentication | met", "3.O Maintain System Backups", "2.B Mitigate Known Vulnerabilities | not met", "Conditional access policy, screenshot 3", "4.A Establish Malicious Code Detection | not assessed"} {
		if !strings.Contains(md, want) {
			t.Errorf("markdown lacks %q:\n%s", want, md)
		}
	}

	code, page, _ := run("scorecard", "latest", "--answers", answers, "--format", "html", "--config", cfg)
	if code != ExitOK || !strings.HasPrefix(page, "<!DOCTYPE html>") || !strings.Contains(page, "Implement Multi-factor Authentication") {
		t.Errorf("html: exit %d\n%.300s", code, page)
	}

	code, raw, _ := run("scorecard", "latest", "--answers", answers, "--format", "json", "--config", cfg)
	var sc struct {
		Answered int
		Goals    []struct {
			ID     string
			Status string
		}
		Gaps []struct{ ID string }
	}
	if code != ExitOK || json.Unmarshal([]byte(raw), &sc) != nil {
		t.Fatalf("json: exit %d\n%s", code, raw)
	}
	status := map[string]string{}
	for _, g := range sc.Goals {
		status[g.ID] = g.Status
	}
	if sc.Answered != 2 || status["3.F"] != "met" || status["3.O"] != "not-met" || status["2.B"] != "not-met" || status["1.A"] != "not-assessed" {
		t.Errorf("statuses = %v, answered %d", status, sc.Answered)
	}
	if len(sc.Gaps) != 2 {
		t.Errorf("gaps = %v, want 2.B and 3.O", sc.Gaps)
	}

	// Without a questionnaire nothing is met.
	_, raw, _ = run("scorecard", "--format", "json", "--config", cfg)
	if strings.Contains(raw, `"status": "met"`) {
		t.Errorf("a goal is met without a questionnaire:\n%s", raw)
	}

	out := filepath.Join(t.TempDir(), "card.html")
	if code, stdout, _ := run("scorecard", "--answers", answers, "--format", "html", "--out", out, "--config", cfg); code != ExitOK || !strings.Contains(stdout, "Wrote the scorecard") {
		t.Errorf("--out: exit %d %s", code, stdout)
	}
	if b, err := os.ReadFile(out); err != nil || !strings.Contains(string(b), "CPG scorecard") {
		t.Errorf("--out wrote %.100q (%v)", b, err)
	}
}

func TestScorecardErrors(t *testing.T) {
	cfg, _ := stateConfig(t, "none")
	bad := filepath.Join(t.TempDir(), "bad.toml")
	if err := os.WriteFile(bad, []byte("[[answer]]\nid = \"mfa\"\nanswer = \"maybe\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for name, tc := range map[string]struct {
		args []string
		want string
	}{
		"no run":            {[]string{"scorecard", "--config", cfg}, "no runs found"},
		"bad answers":       {[]string{"scorecard", "--answers", bad, "--config", cfg}, "not yes, partly or no"},
		"missing answers":   {[]string{"scorecard", "--answers", bad + ".nope", "--config", cfg}, "cannot be read"},
		"bad format":        {[]string{"scorecard", "--format", "pdf", "--config", cfg}, "is not markdown, html or json"},
		"two runs":          {[]string{"scorecard", "a", "b", "--config", cfg}, "expected one run id"},
		"template with run": {[]string{"scorecard", "--questionnaire", "latest"}, "takes no run"},
	} {
		t.Run(name, func(t *testing.T) {
			code, _, stderr := run(tc.args...)
			if code != ExitUsage || !strings.Contains(stderr, tc.want) {
				t.Errorf("exit %d, want %d with %q\n%s", code, ExitUsage, tc.want, stderr)
			}
		})
	}
	code, stdout, _ := run("scorecard", "--questionnaire")
	if code != ExitOK || !strings.Contains(stdout, `id = "mfa"`) {
		t.Errorf("--questionnaire: exit %d\n%s", code, stdout)
	}
}
