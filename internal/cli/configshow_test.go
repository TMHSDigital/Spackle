package cli

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// spackle config shows each effective value with its origin, the keys of a
// found file that were not applied, and the key variables by name only
// (#317).
func TestConfigShowsOrigins(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)
	const secret = "sk-" + "Tq8Rw2Zp5Lm9"
	t.Setenv("ANTHROPIC_API_KEY", secret)
	if err := os.WriteFile(filepath.Join(dir, "spackle.toml"), []byte("[model]\nprovider = \"anthropic\"\nmodel = \"m\"\n[budget]\nusd = 50\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	code, stdout, stderr := run("config", "--fail-on", "low", "--json")
	if code != ExitOK {
		t.Fatalf("exit %d\nstderr: %s", code, stderr)
	}
	if strings.Contains(stdout+stderr, secret) {
		t.Fatal("the key's value was printed")
	}
	var doc struct {
		Result configResult `json:"result"`
	}
	if err := json.Unmarshal([]byte(stdout), &doc); err != nil {
		t.Fatal(err)
	}
	r := doc.Result
	origin := map[string]string{}
	for _, s := range r.Settings {
		origin[s.Key] = s.Origin + " " + s.Value
	}
	for key, want := range map[string]string{
		"model.provider":      `file "anthropic"`,
		"output.fail_on":      `flag "low"`,
		"budget.max_findings": "default 50",
	} {
		if origin[key] != want {
			t.Errorf("%s = %q, want %q", key, origin[key], want)
		}
	}
	if r.File != "spackle.toml" || r.Named || len(r.NotApplied) != 1 || r.NotApplied[0] != "budget.usd" {
		t.Errorf("file %q named %v not applied %v", r.File, r.Named, r.NotApplied)
	}
	found := false
	for _, e := range r.Env {
		if e.Name == "ANTHROPIC_API_KEY" && e.Set {
			found = true
		}
	}
	if !found {
		t.Errorf("env = %+v, want ANTHROPIC_API_KEY set", r.Env)
	}

	// The text form says the same, with the file's name as the origin.
	code, stdout, _ = run("config", "--fail-on", "low")
	for _, want := range []string{`model.provider = "anthropic"`, "# spackle.toml", `output.fail_on = "low"`, "# flag", "budget.usd", "ANTHROPIC_API_KEY (model, the default for anthropic): set"} {
		if code != ExitOK || !strings.Contains(stdout, want) {
			t.Errorf("text lacks %q (exit %d):\n%s", want, code, stdout)
		}
	}
	if strings.Contains(stdout, secret) {
		t.Fatal("the key's value was printed")
	}
}
