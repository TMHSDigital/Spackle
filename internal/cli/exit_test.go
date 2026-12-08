package cli

import (
	"bytes"
	"io"
	"strings"
	"testing"

	"github.com/TMHSDigital/spackle/internal/config"
	"github.com/TMHSDigital/spackle/internal/finding"
	"github.com/TMHSDigital/spackle/internal/report"
)

// The exit code answers "is the scanned code still flawed". A patch that
// was written and checked is not applied, so it must not clear the gate.
func TestExitForCountsUnappliedPatches(t *testing.T) {
	cfg := config.Default()
	cfg.Output.FailOn = "high"
	high := func(status string) report.Run {
		return report.Run{Findings: []finding.Finding{{Status: status, Severity: finding.Severity{Label: "high"}}}}
	}
	cases := map[string]int{
		finding.StatusOpen:           ExitFindings,
		finding.StatusPatchAvailable: ExitFindings,
		finding.StatusFixed:          ExitOK,
		finding.StatusDismissed:      ExitOK,
	}
	for status, want := range cases {
		if got := exitFor(cfg, high(status)); got != want {
			t.Errorf("status %s: exit %d, want %d", status, got, want)
		}
	}
	low := report.Run{Findings: []finding.Finding{{Status: finding.StatusPatchAvailable, Severity: finding.Severity{Label: "low"}}}}
	if got := exitFor(cfg, low); got != ExitOK {
		t.Errorf("a finding below the threshold failed the run: exit %d", got)
	}
	cfg.Output.FailOn = "never"
	if got := exitFor(cfg, high(finding.StatusOpen)); got != ExitOK {
		t.Errorf("fail_on never: exit %d", got)
	}
}

// TestExitForEveryThresholdSeverityAndStatus walks the whole grid: each
// --fail-on value against each severity and each status. The expected code
// is derived from the order of the severities list, not from the ranking
// function under test.
func TestExitForEveryThresholdSeverityAndStatus(t *testing.T) {
	severities := []string{"low", "medium", "high", "critical"} // least to most severe
	unresolved := map[string]bool{
		finding.StatusOpen:           true,
		finding.StatusPatchAvailable: true,
		finding.StatusFixed:          false,
		finding.StatusDismissed:      false,
	}
	for _, failOn := range []string{"critical", "high", "medium", "low", "never"} {
		threshold := -1
		for i, s := range severities {
			if s == failOn {
				threshold = i
			}
		}
		cfg := config.Default()
		cfg.Output.FailOn = failOn
		if err := cfg.Validate(); err != nil {
			t.Fatalf("fail_on %s is not a valid setting: %v", failOn, err)
		}
		for rank, severity := range severities {
			for status, open := range unresolved {
				want := ExitOK
				if failOn != "never" && open && rank >= threshold {
					want = ExitFindings
				}
				run := report.Run{Findings: []finding.Finding{{Status: status, Severity: finding.Severity{Label: severity}}}}
				if got := exitFor(cfg, run); got != want {
					t.Errorf("fail_on %s, %s finding with status %s: exit %d, want %d", failOn, severity, status, got, want)
				}
			}
		}
		if got := exitFor(cfg, report.Run{}); got != ExitOK {
			t.Errorf("fail_on %s with no findings: exit %d, want %d", failOn, got, ExitOK)
		}
	}
}

// One finding over the threshold is enough, wherever it sits in the list,
// and resolved findings of any severity never count.
func TestExitForLooksAtEveryFinding(t *testing.T) {
	f := func(status, severity string) finding.Finding {
		return finding.Finding{Status: status, Severity: finding.Severity{Label: severity}}
	}
	cfg := config.Default()
	cfg.Output.FailOn = "high"
	cases := []struct {
		name     string
		findings []finding.Finding
		want     int
	}{
		{"resolved critical findings and an open low one", []finding.Finding{
			f(finding.StatusDismissed, "critical"), f(finding.StatusFixed, "critical"), f(finding.StatusOpen, "low"),
		}, ExitOK},
		{"the last finding is the one over the threshold", []finding.Finding{
			f(finding.StatusOpen, "low"), f(finding.StatusDismissed, "critical"), f(finding.StatusOpen, "medium"), f(finding.StatusPatchAvailable, "high"),
		}, ExitFindings},
		{"only fixed and dismissed findings", []finding.Finding{
			f(finding.StatusFixed, "high"), f(finding.StatusDismissed, "high"),
		}, ExitOK},
		{"a finding with no severity", []finding.Finding{f(finding.StatusOpen, "none")}, ExitOK},
	}
	for _, c := range cases {
		if got := exitFor(cfg, report.Run{Findings: c.findings}); got != c.want {
			t.Errorf("%s: exit %d, want %d", c.name, got, c.want)
		}
	}
}

// A flag a command would ignore is not registered for it, so it is refused
// as unknown instead of being accepted and doing nothing.
func TestCommandsRefuseFlagsTheyDoNotRead(t *testing.T) {
	cases := [][]string{
		{"report", "latest", "--fail-on", "low"},
		{"report", "latest", "--max-findings", "5"},
		{"report", "latest", "--provider", "ollama"},
		{"verify", "latest", "--pr"},
		{"verify", "latest", "--fail-on", "low"},
		{"doctor", "--fix"},
		{"doctor", "--authorize", "scope.toml"},
		{"debug", ".", "--test", "TestX", "--authorize", "scope.toml"},
		{"debug", ".", "--test", "TestX", "--pr"},
		{"debug", ".", "--test", "TestX", "--fail-on", "low"},
	}
	for _, args := range cases {
		var stdout, stderr bytes.Buffer
		code := Main(args, strings.NewReader(""), &stdout, &stderr)
		if code != ExitUsage || !strings.Contains(stderr.String(), "flag provided but not defined") {
			t.Errorf("%v: exit %d, stderr %q; want exit 2 and an unknown-flag message", args, code, stderr.String())
		}
	}
	// The flags a command does read are still there.
	for _, args := range [][]string{
		{"report", "--help"}, {"verify", "--help"}, {"doctor", "--help"}, {"debug", "--help"},
	} {
		var stdout, stderr bytes.Buffer
		Main(args, strings.NewReader(""), &stdout, &stderr)
		if !strings.Contains(stdout.String()+stderr.String(), "--config") {
			t.Errorf("%v: help does not list --config", args)
		}
	}
}

// fail_on kev fails on a known exploited finding that is still in the code,
// whatever its severity, and on nothing else.
func TestExitForKEV(t *testing.T) {
	kev := &finding.KEV{CVE: "CVE-2021-44228", DateAdded: "2021-12-10"}
	mk := func(label, status string, listed *finding.KEV) finding.Finding {
		return finding.Finding{Status: status, Severity: finding.Severity{Label: label}, KEV: listed,
			Confidence: finding.Confidence{Level: finding.ConfidencePlausible}}
	}
	cases := []struct {
		name string
		fs   []finding.Finding
		want int
	}{
		{"no findings", nil, ExitOK},
		{"critical, not listed", []finding.Finding{mk("critical", finding.StatusOpen, nil)}, ExitOK},
		{"low, listed, open", []finding.Finding{mk("low", finding.StatusOpen, kev)}, ExitFindings},
		{"listed, patch available", []finding.Finding{mk("medium", finding.StatusPatchAvailable, kev)}, ExitFindings},
		{"listed, fixed", []finding.Finding{mk("critical", finding.StatusFixed, kev)}, ExitOK},
		{"listed, accepted", []finding.Finding{mk("critical", finding.StatusAccepted, kev)}, ExitOK},
		{"listed, dismissed", []finding.Finding{mk("critical", finding.StatusDismissed, kev)}, ExitOK},
	}
	for _, c := range cases {
		cfg := config.Default()
		cfg.Output.FailOn = "kev"
		if err := cfg.Validate(); err != nil {
			t.Fatalf("fail_on kev is not a valid setting: %v", err)
		}
		if got := exitFor(cfg, report.Run{Findings: c.fs}); got != c.want {
			t.Errorf("%s: exit %d, want %d", c.name, got, c.want)
		}
	}
	// fail_on_confidence still applies: an unconfirmed listing does not
	// count when only traced findings should.
	cfg := config.Default()
	cfg.Output.FailOn, cfg.Output.FailOnConfidence = "kev", "high"
	if got := exitFor(cfg, report.Run{Findings: []finding.Finding{mk("low", finding.StatusOpen, kev)}}); got != ExitOK {
		t.Errorf("fail_on_confidence high, plausible KEV finding: exit %d, want %d", got, ExitOK)
	}
	// The flag reaches the config.
	g := globalFlags{failOn: "kev"}
	if cfg, err := g.load(io.Discard); err != nil || cfg.Output.FailOn != "kev" {
		t.Errorf("--fail-on kev: %q, %v", cfg.Output.FailOn, err)
	}
}

// fail_on_confidence keeps findings below a confidence out of the gate:
// unconfirmed leads can be reported without failing CI.
func TestExitForHonoursTheConfidenceThreshold(t *testing.T) {
	high := func(level string) report.Run {
		return report.Run{Findings: []finding.Finding{{Status: finding.StatusOpen, Severity: finding.Severity{Label: "high"}, Confidence: finding.Confidence{Level: level}}}}
	}
	cases := []struct {
		threshold, level string
		want             int
	}{
		{"plausible", finding.ConfidencePlausible, ExitFindings},
		{"high", finding.ConfidencePlausible, ExitOK},
		{"high", finding.ConfidenceHigh, ExitFindings},
		{"demonstrated", finding.ConfidencePlausible, ExitOK},
		{"demonstrated", finding.ConfidenceHigh, ExitOK},
		{"demonstrated", finding.ConfidenceDemonstrated, ExitFindings},
	}
	for _, c := range cases {
		cfg := config.Default()
		cfg.Output.FailOnConfidence = c.threshold
		if got := exitFor(cfg, high(c.level)); got != c.want {
			t.Errorf("fail_on_confidence %s, finding %s: exit %d, want %d", c.threshold, c.level, got, c.want)
		}
	}
	// The flag reaches the config, and a wrong value is refused.
	g := globalFlags{failOnConf: "demonstrated", configPath: ""}
	if cfg, err := g.load(io.Discard); err != nil || cfg.Output.FailOnConfidence != "demonstrated" {
		t.Errorf("--fail-on-confidence: %q, %v", cfg.Output.FailOnConfidence, err)
	}
	g.failOnConf = "certain"
	if _, err := g.load(io.Discard); err == nil {
		t.Error("--fail-on-confidence certain was accepted")
	}
}
