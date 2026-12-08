package engine

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/TMHSDigital/spackle/internal/finding"
	"github.com/TMHSDigital/spackle/internal/intel"
	"github.com/TMHSDigital/spackle/internal/seed"
)

// writeIntelCache puts the intel package's fixtures into the cache of a
// state directory, as "spackle intel update" leaves it, fetched on
// 2026-11-15 (a week before the fixed clock of these tests).
func writeIntelCache(t *testing.T, stateDir string) {
	t.Helper()
	dir := intel.Dir(stateDir)
	if err := os.MkdirAll(dir, 0o750); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"kev.json", "epss.csv"} {
		raw, err := os.ReadFile(filepath.Join("..", "intel", "testdata", name))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, name), raw, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	meta := `{"fetched_at":"2026-11-15T08:00:00Z","kev_catalog_version":"2026.12.01","kev_count":2,"epss_score_date":"2026-12-01","epss_count":5}`
	if err := os.WriteFile(filepath.Join(dir, "meta.json"), []byte(meta), 0o600); err != nil {
		t.Fatal(err)
	}
}

func depLead(id string, aliases []string, severity string) seed.Lead {
	return seed.Lead{
		RuleID: id + ":lodash", Title: "lodash 4.17.15 is affected by " + id, Class: "vulnerable-dependency",
		Surface: finding.SurfaceCode, CWE: []string{"CWE-1395"}, Severity: severity, File: "app.py",
		Advisories: append([]string{id}, aliases...), Detail: "lodash 4.17.15: a fixture advisory.", Fix: "Upgrade lodash.",
	}
}

func TestScanMarksAKnownExploitedDependencyAndRanksItFirst(t *testing.T) {
	leads := []seed.Lead{
		sqlLead(),
		depLead("GHSA-35jh-r3h4-6jhm", []string{"CVE-2021-23337"}, "low"),
		depLead("GHSA-aaaa-bbbb-cccc", []string{"CVE-2020-0001"}, "medium"),
	}
	o := opts(t, fakeSeeder{name: "osv-scanner", leads: leads})
	writeIntelCache(t, o.Config.StateDir)
	o.Config.Offline = true // the cache is read with no network at all
	res, err := Run(context.Background(), o)
	if err != nil {
		t.Fatal(err)
	}
	fs := res.Run.Findings
	if len(fs) != 3 {
		t.Fatalf("findings = %d, want 3", len(fs))
	}
	top := fs[0]
	if top.KEV == nil || top.KEV.CVE != "CVE-2021-23337" || top.KEV.DateAdded != "2024-03-05" || top.KEV.Ransomware {
		t.Fatalf("the KEV-listed dependency is not first with its listing: %s %+v", top.Title, top.KEV)
	}
	if top.EPSS == nil || top.EPSS.Score != 0.215 || top.EPSS.Percentile != 0.9561 {
		t.Errorf("EPSS of the top finding = %+v", top.EPSS)
	}
	if strings.Join(top.Advisories, " ") != "GHSA-35jh-r3h4-6jhm CVE-2021-23337" {
		t.Errorf("advisories = %v", top.Advisories)
	}
	if fs[1].Class != "sql-injection" || fs[2].KEV != nil || fs[2].EPSS == nil || fs[2].EPSS.Score != 0.00043 {
		t.Errorf("order after the KEV finding = %s, %s (KEV %+v, EPSS %+v)", fs[1].Class, fs[2].Class, fs[2].KEV, fs[2].EPSS)
	}
	for _, f := range fs {
		if err := f.Validate(); err != nil {
			t.Errorf("%s: %v", f.ID, err)
		}
	}
	note := strings.Join(res.Run.Notes, "\n")
	if !strings.Contains(note, "fetched 2026-11-15, 7 days before this run: 1 of the 2 findings that name a CVE is known exploited") ||
		!strings.Contains(note, intel.UpdateCommand) {
		t.Errorf("notes do not say how old the data is:\n%s", note)
	}
	// The stored run reads back with the listing.
	stored, err := os.ReadFile(filepath.Join(res.RunDir, "reports", "report.json"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(stored), `"date_added": "2024-03-05"`) {
		t.Error("the JSON report has no KEV listing")
	}
}

func TestScanWithNoCacheSaysHowToGetIt(t *testing.T) {
	o := opts(t, fakeSeeder{name: "osv-scanner", leads: []seed.Lead{depLead("GHSA-35jh-r3h4-6jhm", []string{"CVE-2021-23337"}, "low")}})
	res, err := Run(context.Background(), o)
	if err != nil {
		t.Fatal(err)
	}
	if f := res.Run.Findings[0]; f.KEV != nil || f.EPSS != nil {
		t.Fatalf("a finding got exploitation data with no cache: %+v %+v", f.KEV, f.EPSS)
	}
	note := strings.Join(res.Run.Notes, "\n")
	if !strings.Contains(note, "No exploitation data is cached, so the 1 finding that names a CVE was not checked") || !strings.Contains(note, intel.UpdateCommand) {
		t.Errorf("notes = %s", note)
	}
}

func TestScanWithNoCVESaysNothingAboutExploitationData(t *testing.T) {
	res, err := Run(context.Background(), opts(t, fakeSeeder{name: "fake", leads: []seed.Lead{sqlLead()}}))
	if err != nil {
		t.Fatal(err)
	}
	for _, n := range res.Run.Notes {
		if strings.Contains(n, "xploitation data") {
			t.Errorf("unexpected note: %s", n)
		}
	}
}

func TestAnnotateFindingsFollowsTheOrigin(t *testing.T) {
	lead := depLead("GHSA-35jh-r3h4-6jhm", []string{"CVE-2021-23337"}, "low")
	lead.Source = "osv-scanner"
	lead.KEV = &finding.KEV{CVE: "CVE-2021-23337", DateAdded: "2024-03-05"}
	lead.EPSS = &finding.EPSS{CVE: "CVE-2021-23337", Score: 0.2, Percentile: 0.9}
	fs := []finding.Finding{
		{ID: "A", Origin: []string{"investigator:I-01", "osv-scanner:GHSA-35jh-r3h4-6jhm:lodash"}},
		{ID: "B", Origin: []string{"investigator:I-02"}},
	}
	annotateFindings(fs, []seed.Lead{lead, sqlLead()})
	if fs[0].KEV == nil || fs[0].EPSS == nil || strings.Join(fs[0].Advisories, " ") != "GHSA-35jh-r3h4-6jhm CVE-2021-23337" {
		t.Errorf("drafted finding = %+v", fs[0])
	}
	if fs[1].KEV != nil || fs[1].Advisories != nil {
		t.Errorf("unrelated finding = %+v", fs[1])
	}
	fs[0].KEV.DateAdded = "changed"
	if lead.KEV.DateAdded != "2024-03-05" {
		t.Error("the finding shares its KEV listing with the lead")
	}
}
