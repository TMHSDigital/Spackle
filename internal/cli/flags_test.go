package cli

import (
	"flag"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/TMHSDigital/spackle/internal/config"
)

// --budget-usd takes a positive number. A value the flag package parses
// but that is not a finite number is refused like a negative one, and a
// valid value reaches the config.
func TestBudgetFlagTakesAPositiveNumber(t *testing.T) {
	t.Chdir(t.TempDir())
	for _, v := range []string{"NaN", "nan", "Inf", "+Inf", "-Inf", "-1"} {
		var g globalFlags
		fs := flag.NewFlagSet("scan", flag.ContinueOnError)
		fs.SetOutput(io.Discard)
		g.register(fs)
		if err := fs.Parse([]string{"--budget-usd", v}); err != nil {
			t.Fatalf("%s: parse: %v", v, err)
		}
		if _, err := g.load(io.Discard); err == nil || !strings.Contains(err.Error(), "[budget]") {
			t.Errorf("--budget-usd %s: err = %v, want a [budget] error", v, err)
		}
	}
	var g globalFlags
	fs := flag.NewFlagSet("scan", flag.ContinueOnError)
	g.register(fs)
	if err := fs.Parse([]string{"--budget-usd", "2.5"}); err != nil {
		t.Fatal(err)
	}
	if cfg, err := g.load(io.Discard); err != nil || cfg.Budget.USD != 2.5 {
		t.Errorf("--budget-usd 2.5: usd %v, err %v", cfg.Budget.USD, err)
	}
}

// A boolean flag given as false overrides true in the config file, and a
// flag not given leaves the file's value (#309).
func TestFalseBooleanFlagsOverrideTheConfig(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)
	cfgFile := filepath.Join(dir, "on.toml")
	if err := os.WriteFile(cfgFile, []byte("offline = true\n[fix]\npr = true\n[budget]\nallow_unpriced = true\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	load := func(args ...string) config.Config {
		t.Helper()
		var g globalFlags
		fs := flag.NewFlagSet("scan", flag.ContinueOnError)
		fs.SetOutput(io.Discard)
		g.register(fs)
		if err := fs.Parse(append([]string{"--config", cfgFile}, args...)); err != nil {
			t.Fatal(err)
		}
		cfg, err := g.load(io.Discard)
		if err != nil {
			t.Fatal(err)
		}
		return cfg
	}
	if cfg := load(); !cfg.Offline || !cfg.Fix.PR || !cfg.Budget.AllowUnpriced {
		t.Errorf("no flags: offline %v pr %v allow_unpriced %v, want the file's true", cfg.Offline, cfg.Fix.PR, cfg.Budget.AllowUnpriced)
	}
	cfg := load("--offline=false", "--pr=false", "--allow-unpriced=false", "--fix=false")
	if cfg.Offline || cfg.Fix.PR || cfg.Budget.AllowUnpriced || cfg.Fix.Enabled == nil || *cfg.Fix.Enabled {
		t.Errorf("false flags: offline %v pr %v allow_unpriced %v fix %v, want all off", cfg.Offline, cfg.Fix.PR, cfg.Budget.AllowUnpriced, cfg.Fix.Enabled)
	}
	// install_dependencies cannot be on with offline, so it is checked alone.
	if err := os.WriteFile(cfgFile, []byte("[sandbox]\ninstall_dependencies = true\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if cfg := load("--install-deps=false"); cfg.Sandbox.InstallDependencies {
		t.Error("--install-deps=false left install_dependencies on")
	}
	if cfg := load("--install-deps=false", "--offline"); cfg.Sandbox.InstallDependencies || !cfg.Offline {
		t.Error("--install-deps=false --offline was not honored")
	}
}

// The scan-only booleans work the same way.
func TestFalseScanFlagsOverrideTheConfig(t *testing.T) {
	for _, tc := range []struct {
		args       []string
		hist, ignr bool
	}{
		{nil, true, true},
		{[]string{"--secrets-history=false", "--ignore-earlier-runs=false"}, false, false},
		{[]string{"--secrets-history=false"}, false, true},
	} {
		fs := flag.NewFlagSet("scan", flag.ContinueOnError)
		hist := fs.Bool("secrets-history", false, "")
		ignr := fs.Bool("ignore-earlier-runs", false, "")
		if err := fs.Parse(tc.args); err != nil {
			t.Fatal(err)
		}
		var cfg config.Config
		cfg.Scan.SecretsHistory, cfg.Scan.IgnoreEarlierRuns = true, true
		applyScanFlags(&cfg, fs, *hist, *ignr)
		if cfg.Scan.SecretsHistory != tc.hist || cfg.Scan.IgnoreEarlierRuns != tc.ignr {
			t.Errorf("%v: secrets_history %v ignore_earlier_runs %v, want %v %v", tc.args, cfg.Scan.SecretsHistory, cfg.Scan.IgnoreEarlierRuns, tc.hist, tc.ignr)
		}
	}
}
