package config

import (
	"math"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// A budget, rate or price must be a finite number. One that is not would
// make every comparison against it false.
func TestNumbersMustBeFinite(t *testing.T) {
	for body, want := range map[string]string{
		"[budget]\nusd = nan\n":                                    "[budget] usd",
		"[budget]\nusd = inf\n":                                    "[budget] usd",
		"[scope]\nrequests_per_second = nan\n":                     "requests_per_second",
		"[pricing.m]\ninput_per_mtok = nan\noutput_per_mtok = 1\n": "[pricing.m]",
		"[pricing.m]\ninput_per_mtok = 1\noutput_per_mtok = -2\n":  "[pricing.m]",
	} {
		_, _, err := Load(writeConfig(t, body))
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("config %q: want error containing %q, got %v", body, want, err)
		}
	}
}

// A spackle.toml found in the working directory cannot set a budget that
// is not a number below the default: it is dropped and named.
func TestFoundFileCannotSetANonFiniteBudget(t *testing.T) {
	for _, v := range []string{"nan", "inf", "+inf"} {
		p := writeConfig(t, "[budget]\nusd = "+v+"\n")
		t.Chdir(filepath.Dir(p))
		cfg, used, err := Load("")
		if err != nil || used != DefaultFile {
			t.Fatalf("%s: used=%q err=%v", v, used, err)
		}
		if math.IsNaN(cfg.Budget.USD) || math.IsInf(cfg.Budget.USD, 0) || cfg.Budget.USD != Default().Budget.USD {
			t.Errorf("%s: usd = %v", v, cfg.Budget.USD)
		}
		if !slices.Contains(cfg.Ignored, "budget.usd") {
			t.Errorf("%s: Ignored = %v", v, cfg.Ignored)
		}
	}
}
