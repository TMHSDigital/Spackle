package report

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/TMHSDigital/spackle/internal/finding"
)

// Code scanning shows each result with its rule's security severity, so a
// rule holds only results of one severity label: a lower or unscored
// finding of a class is not shown with the class's worst score. The worst
// findings keep the class as their rule id.
func TestSARIFRuleSeverityMatchesEachResult(t *testing.T) {
	run := fixtureRun()
	base := run.Findings[0]
	mk := func(id, label string, score float64, unscored bool) finding.Finding {
		f := base
		f.ID, f.Class = id, "supply-chain"
		f.Severity = finding.Severity{Label: label, Score: score, Unscored: unscored}
		return f
	}
	run.Findings = []finding.Finding{
		mk("SPK-00000001", "critical", 9.2, false),
		mk("SPK-00000002", "critical", 9.0, false),
		mk("SPK-00000003", "low", 2.0, false),
		mk("SPK-00000004", "low", 0, true),
	}
	var b strings.Builder
	if err := Render("sarif", run, &b); err != nil {
		t.Fatal(err)
	}
	var log struct {
		Runs []struct {
			Tool struct {
				Driver struct {
					Rules []struct {
						ID         string `json:"id"`
						Properties struct {
							SecuritySeverity string `json:"security-severity"`
						} `json:"properties"`
					} `json:"rules"`
				} `json:"driver"`
			} `json:"tool"`
			Results []struct {
				RuleID     string `json:"ruleId"`
				RuleIndex  int    `json:"ruleIndex"`
				Properties struct {
					SecuritySeverity string `json:"security-severity"`
				} `json:"properties"`
			} `json:"results"`
		} `json:"runs"`
	}
	if err := json.Unmarshal([]byte(b.String()), &log); err != nil {
		t.Fatal(err)
	}
	r := log.Runs[0]
	want := map[string]string{"supply-chain": "9.2", "supply-chain/low": "2.0", "supply-chain/unscored": ""}
	if len(r.Tool.Driver.Rules) != len(want) {
		t.Fatalf("rules = %+v", r.Tool.Driver.Rules)
	}
	for _, rule := range r.Tool.Driver.Rules {
		if sev, ok := want[rule.ID]; !ok || rule.Properties.SecuritySeverity != sev {
			t.Errorf("rule %s security-severity %q", rule.ID, rule.Properties.SecuritySeverity)
		}
	}
	got := map[string]string{}
	for _, res := range r.Results {
		rule := r.Tool.Driver.Rules[res.RuleIndex]
		if rule.ID != res.RuleID {
			t.Errorf("result rule %s has the index of %s", res.RuleID, rule.ID)
		}
		got[res.Properties.SecuritySeverity] = rule.ID
	}
	if got["9.0"] != "supply-chain" || got["2.0"] != "supply-chain/low" || got[""] != "supply-chain/unscored" {
		t.Errorf("results by score: %v", got)
	}
}
