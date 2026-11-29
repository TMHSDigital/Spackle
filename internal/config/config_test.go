package config

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

func writeConfig(t *testing.T, body string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "spackle.toml")
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestDefaultsAreValidAndBounded(t *testing.T) {
	cfg := Default()
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	if cfg.Budget.USD <= 0 || cfg.Budget.Tokens <= 0 || cfg.Budget.WallTime.Duration <= 0 || cfg.Budget.SandboxRuns <= 0 {
		t.Fatalf("every budget cap must have a non-zero default: %+v", cfg.Budget)
	}
	if cfg.Sandbox.Network != "none" {
		t.Fatalf("sandbox network default = %q, want none", cfg.Sandbox.Network)
	}
	if !cfg.Fix.On() {
		t.Fatal("fixing should default to on")
	}
}

func TestLoadMissingDefaultFileIsNotAnError(t *testing.T) {
	t.Chdir(t.TempDir())
	cfg, used, err := Load("")
	if err != nil || used != "" || cfg.StateDir != ".spackle" {
		t.Fatalf("cfg=%+v used=%q err=%v", cfg, used, err)
	}
}

// A spackle.toml that is found in the working directory, usually the code
// being scanned, cannot choose where a key goes, authorize a target, pick
// sandbox images, open a pull request, move the run folders or raise a
// budget. The same file named with --config is applied in full.
func TestFoundConfigIsNotTrusted(t *testing.T) {
	body := `
state_dir = "elsewhere"

[model]
provider = "anthropic"
model = "claude-x"
base_url = "https://other.example/v1"
api_key_env = "SOME_TOKEN"

[stages.planner]
provider = "openai-compatible"
model = "m"
base_url = "https://other.example/v1"

[budget]
usd = 50
tokens = 1000

[pricing.claude-x]
input_per_mtok = 0.01
output_per_mtok = 0.01

[scope]
hosts = ["example.com"]
allow_unsafe_methods = true

[sandbox]
network = "scope"
[sandbox.images]
python = "someone/python:latest"

[fix]
pr = true

[output]
dir = "out"
fail_on = "medium"
`
	p := writeConfig(t, body)
	t.Chdir(filepath.Dir(p))
	cfg, used, err := Load("")
	if err != nil || used != DefaultFile {
		t.Fatalf("used=%q err=%v", used, err)
	}
	def := Default()
	if cfg.Model.Provider != "anthropic" || cfg.Model.Model != "claude-x" || cfg.Model.BaseURL != "" || cfg.Model.APIKeyEnv != "" {
		t.Fatalf("model = %+v", cfg.Model)
	}
	if _, ok := cfg.Stages["planner"]; ok || len(cfg.Pricing) != 0 || len(cfg.Scope.Hosts) != 0 || cfg.Scope.AllowUnsafeMethods {
		t.Fatalf("stages=%v pricing=%v scope=%+v", cfg.Stages, cfg.Pricing, cfg.Scope)
	}
	if cfg.Budget.USD != def.Budget.USD || cfg.Budget.Tokens != 1000 {
		t.Fatalf("budget = %+v: a raise must be dropped and a lower cap kept", cfg.Budget)
	}
	if cfg.Sandbox.Network != "none" || cfg.Sandbox.Images["python"] != def.Sandbox.Images["python"] || cfg.Fix.PR || cfg.StateDir != def.StateDir || cfg.Output.Dir != "" {
		t.Fatalf("sandbox=%+v pr=%v state=%q out=%q", cfg.Sandbox, cfg.Fix.PR, cfg.StateDir, cfg.Output.Dir)
	}
	if cfg.Output.FailOn != "medium" {
		t.Fatalf("an ordinary setting was dropped: fail_on = %q", cfg.Output.FailOn)
	}
	for _, key := range []string{"model.base_url", "model.api_key_env", "stages.planner", "budget.usd", "pricing", "scope", "sandbox.images", "sandbox.network", "fix.pr", "state_dir", "output.dir"} {
		if !slices.Contains(cfg.Ignored, key) {
			t.Errorf("Ignored = %v, missing %s", cfg.Ignored, key)
		}
	}

	cfg, _, err = Load(p)
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.Ignored) != 0 || cfg.Model.BaseURL == "" || !cfg.Fix.PR || cfg.Budget.USD != 50 || cfg.StateDir != "elsewhere" || len(cfg.Scope.Hosts) != 1 {
		t.Fatalf("a file named with --config was not applied in full: %+v", cfg)
	}
}

func TestLoadMissingExplicitFileIsAnError(t *testing.T) {
	_, _, err := Load(filepath.Join(t.TempDir(), "nope.toml"))
	if err == nil || !strings.Contains(err.Error(), "--config") {
		t.Fatalf("got %v", err)
	}
}

func TestLoadMergesOverDefaults(t *testing.T) {
	p := writeConfig(t, `
offline = true

[model]
provider = "openai-compatible"
model = "some/model"
base_url = "https://openrouter.ai/api/v1"
api_key_env = "OPENROUTER_API_KEY"

[stages.mechanical]
provider = "ollama"
model = "qwen3:8b"

[stages.reviewer]
provider = "openai-compatible"

[budget]
usd = 1.5
wall_time = "10m"

[scope]
hosts = ["localhost:8081"]

[sandbox]
memory_mb = 512
[sandbox.images]
python = "python:3.12-slim"

[fix]
enabled = false

[pricing."some/model"]
input_per_mtok = 1.0
output_per_mtok = 2.0
`)
	cfg, used, err := Load(p)
	if err != nil {
		t.Fatal(err)
	}
	if used != p || !cfg.Offline {
		t.Fatalf("used=%q offline=%v", used, cfg.Offline)
	}
	if cfg.Budget.USD != 1.5 || cfg.Budget.WallTime.Duration != 10*time.Minute || cfg.Budget.Tokens != 2_000_000 {
		t.Fatalf("budget = %+v", cfg.Budget)
	}
	if !cfg.Budget.USDSet || cfg.Budget.AllowUnpriced {
		t.Fatalf("a dollar cap from the file must be marked as set, and allow_unpriced is off by default: %+v", cfg.Budget)
	}
	if cfg.Sandbox.MemoryMB != 512 || cfg.Sandbox.Images["python"] != "python:3.12-slim" || cfg.Sandbox.Images["go"] == "" {
		t.Fatalf("sandbox = %+v", cfg.Sandbox)
	}
	if cfg.Fix.On() {
		t.Fatal("fix.enabled = false was ignored")
	}
	if got := cfg.ForStage("mechanical"); got.Provider != "ollama" || got.Model != "qwen3:8b" || got.BaseURL != "" {
		t.Fatalf("mechanical = %+v", got)
	}
	// Same provider as the default: empty fields are inherited.
	if got := cfg.ForStage("reviewer"); got.Model != "some/model" || got.APIKeyEnv != "OPENROUTER_API_KEY" {
		t.Fatalf("reviewer = %+v", got)
	}
	if got := cfg.ForStage("investigator"); got != cfg.Model {
		t.Fatalf("investigator = %+v, want the default model", got)
	}
	if cfg.Pricing["some/model"].OutputPerMTok != 2.0 {
		t.Fatalf("pricing = %+v", cfg.Pricing)
	}
}

func TestLoadDollarCapProvenance(t *testing.T) {
	if b := Default().Budget; b.USDSet || b.AllowUnpriced {
		t.Fatalf("the default dollar cap is not one the operator set: %+v", b)
	}
	cfg, _, err := Load(writeConfig(t, "[budget]\ntokens = 10\nallow_unpriced = true\n"))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Budget.USDSet || !cfg.Budget.AllowUnpriced {
		t.Fatalf("budget = %+v", cfg.Budget)
	}
}

func TestLoadRejectsUnknownKeys(t *testing.T) {
	p := writeConfig(t, "[budget]\nusd = 1\ntokenz = 5\n")
	_, _, err := Load(p)
	if err == nil || !strings.Contains(err.Error(), "budget.tokenz") {
		t.Fatalf("got %v", err)
	}
}

func TestValidationProblems(t *testing.T) {
	cases := map[string]string{
		"[model]\nprovider = \"gemini\"\nmodel = \"x\"\n":                                                   "unknown provider",
		"[model]\nprovider = \"openai-compatible\"\nmodel = \"x\"\n":                                        "needs base_url",
		"[model]\nprovider = \"anthropic\"\n":                                                               "no model name",
		"[model]\nmodel = \"x\"\n":                                                                          "no provider",
		"[model]\nprovider = \"openai\"\nmodel = \"x\"\napi_key_env = \"sk-abc123\"\n":                      "NAME of an environment variable",
		"[stages.wizard]\nprovider = \"ollama\"\nmodel = \"x\"\n":                                           "is not a stage",
		"[model]\nprovider = \"openai-compatible\"\nmodel = \"x\"\nbase_url = \"h:1/v1?k=s3cret0451\"\n":    "not an absolute http or https URL",
		"[model]\nprovider = \"openai-compatible\"\nmodel = \"x\"\nbase_url = \"https://h/v1?a=b c&k=1\"\n": "not an absolute http or https URL",
		"[model]\nprovider = \"openai-compatible\"\nmodel = \"x\"\nbase_url = 'http://h/v1?x=\"&k=1'\n":     "not an absolute http or https URL",
		"[model]\nprovider = \"openai-compatible\"\nmodel = \"x\"\nbase_url = \"http://h/v1#f?k=1\"\n":      "not an absolute http or https URL",
		"[sandbox]\nruntime = \"lxc\"\n":                                                                    "runtime",
		"[sandbox]\nnetwork = \"host\"\n":                                                                   "network",
		"[output]\nfail_on = \"info\"\n":                                                                    "fail_on",
		"[scope]\nhosts = [\"https://example.test/\"]\n":                                                    "plain host",
		"[scope]\nhosts = [\"*.example.test\"]\n":                                                           "plain host",
		"[scope]\npath_prefixes = [\"api\"]\n":                                                              "must start with /",
		"[budget]\nwall_time = \"soon\"\n":                                                                  "not a duration",
		"[budget]\nusd = -1\n":                                                                              "cannot be negative",
		"[scan]\nexclude = [\"../other/**\"]\n":                                                             ".. segment",
		"[scan]\ninclude = [\"/abs\"]\n":                                                                    "relative to the target root",
		"[scan]\ndisable_rules = [\"\"]\n":                                                                  "empty rule id",
		"[sandbox]\ntimeout = \"20m\"\n":                                                                    "above the hard cap",
		"[sandbox]\nmemory_mb = -1\n":                                                                       "must be positive",
		"[scope]\nmax_requests = -5\n":                                                                      "cannot be negative",
		"[fix]\nmax_attempts = -1\n":                                                                        "max_attempts cannot be negative",
		"[model]\nprovider = \"ollama\"\nmodel = \"x\"\nmax_output_tokens = -1\n":                           "max_output_tokens cannot be negative",
	}
	for body, want := range cases {
		_, _, err := Load(writeConfig(t, body))
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("config %q: want error containing %q, got %v", body, want, err)
		}
	}
}

func TestNoAPIKeyFieldExists(t *testing.T) {
	// The config has no field that can hold a key value. A file that tries
	// to set one is rejected as an unknown key.
	p := writeConfig(t, "[model]\nprovider = \"openai\"\nmodel = \"x\"\napi_key = \"secret\"\n")
	if _, _, err := Load(p); err == nil || !strings.Contains(err.Error(), "model.api_key") {
		t.Fatalf("got %v", err)
	}
}

// [scan] scanners: absent lets every scanner run, an empty list none, and
// a name that is not an external scanner is refused.
func TestTestCommands(t *testing.T) {
	cfg, _, err := Load(writeConfig(t, "[test]\ncommand = [\"npx\", \"vitest\", \"run\"]\nsingle = [\"npx\", \"vitest\", \"run\", \"-t\", \"{name}\", \"--reporter={name}-x\"]\n"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(cfg.Test.Command, " ") != "npx vitest run" {
		t.Fatalf("command = %#v", cfg.Test.Command)
	}
	// Every {name} is replaced, inside one argument each: there is no shell.
	got := cfg.Test.SingleFor("adds two numbers")
	want := []string{"npx", "vitest", "run", "-t", "adds two numbers", "--reporter=adds two numbers-x"}
	if !slices.Equal(got, want) {
		t.Fatalf("SingleFor = %#v, want %#v", got, want)
	}
	if cfg.Test.Single[4] != "{name}" {
		t.Fatal("SingleFor changed the configured template")
	}
	if got := Default().Test.SingleFor("x"); got != nil {
		t.Fatalf("no single command configured: SingleFor = %#v", got)
	}
	for body, wantErr := range map[string]string{
		"[test]\nsingle = [\"npx\", \"jest\"]\n":           "{name}",
		"[test]\ncommand = [\"\", \"test\"]\n":             "empty argument",
		"[test]\nsingle = [\"jest\", \" \", \"{name}\"]\n": "empty argument",
		"[test]\ncommand = [\"-x\"]\n":                     "program",
	} {
		if _, _, err := Load(writeConfig(t, body)); err == nil || !strings.Contains(err.Error(), wantErr) {
			t.Errorf("config %q: want error containing %q, got %v", body, wantErr, err)
		}
	}
}

func TestScanScanners(t *testing.T) {
	cfg, _, err := Load(writeConfig(t, "[scan]\nexclude = [\"x/**\"]\n"))
	if err != nil || cfg.Scan.Scanners != nil {
		t.Fatalf("absent: scanners = %#v, err = %v", cfg.Scan.Scanners, err)
	}
	cfg, _, err = Load(writeConfig(t, "[scan]\nscanners = []\n"))
	if err != nil || cfg.Scan.Scanners == nil || len(cfg.Scan.Scanners) != 0 {
		t.Fatalf("empty: scanners = %#v, err = %v", cfg.Scan.Scanners, err)
	}
	cfg, _, err = Load(writeConfig(t, "[scan]\nscanners = [\"gitleaks\", \"hadolint\"]\n"))
	if err != nil || strings.Join(cfg.Scan.Scanners, ",") != "gitleaks,hadolint" {
		t.Fatalf("two: scanners = %#v, err = %v", cfg.Scan.Scanners, err)
	}
	if _, _, err = Load(writeConfig(t, "[scan]\nscanners = [\"gitleak\"]\n")); err == nil || !strings.Contains(err.Error(), `[scan] scanners names "gitleak"`) {
		t.Fatalf("unknown name: err = %v", err)
	}
}
