package cli

import (
	"flag"
	"io"
	"strings"
	"testing"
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
