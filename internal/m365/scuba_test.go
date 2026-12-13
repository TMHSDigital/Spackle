package m365

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The fixture is the sample results file of ScubaGear 2.0.0 (CC0, from the
// ScubaGear repository), without its Raw section and with the test
// tenant's id, name and domain replaced. It keeps the byte order mark
// ScubaGear writes.
func TestParseScuba(t *testing.T) {
	path := filepath.Join("testdata", "ScubaResults-2.0.0.json")
	rep, err := LoadScuba(path)
	if err != nil {
		t.Fatal(err)
	}
	if rep.Tool != "ScubaGear" || rep.ToolVersion != "2.0.0" || rep.Tenant != "example.onmicrosoft.com" || len(rep.Products) != 7 {
		t.Errorf("metadata %+v", rep)
	}
	if rep.Counts["Pass"] != 72 || rep.Counts["Fail"] != 15 || rep.Counts["Warning"] != 14 || rep.Counts["N/A"] != 8 {
		t.Errorf("counts %v", rep.Counts)
	}
	// One entry per failed control: every Fail and every Warning.
	if len(rep.Failed) != 29 {
		t.Fatalf("%d failed controls", len(rep.Failed))
	}
	shall := 0
	for _, c := range rep.Failed {
		if c.Shall() {
			shall++
			if c.Result != "Fail" {
				t.Errorf("%s: SHALL with result %s", c.ID, c.Result)
			}
		}
		for _, s := range []string{c.Requirement, c.Details, c.Group} {
			if strings.ContainsAny(s, "<>") || strings.Contains(s, "Automated Check") || strings.Contains(s, "BOD 25-01 Requirement") {
				t.Errorf("%s: markup left in %q", c.ID, s)
			}
		}
		if c.GroupURL != "" && !strings.HasPrefix(c.GroupURL, "https://github.com/cisagov/ScubaGear/") {
			t.Errorf("%s: group URL %q", c.ID, c.GroupURL)
		}
	}
	if shall != 15 {
		t.Errorf("%d SHALL controls failed, want 15", shall)
	}
	first := rep.Failed[0]
	if first.ID != "MS.AAD.1.1v1" || first.Product != "AAD" || first.Group != "Legacy Authentication" || first.Requirement != "Legacy authentication SHALL be blocked." {
		t.Errorf("first failed control %+v", first)
	}
}

func TestParseScubaRefusesOtherFiles(t *testing.T) {
	for name, body := range map[string]string{
		"not json":   "MetaData,Results\n",
		"no results": `{"MetaData":{"Tool":"ScubaGear"}}`,
		"other json": `{"findings":[]}`,
	} {
		if _, err := ParseScuba([]byte(body)); err == nil {
			t.Errorf("%s: read as a results file", name)
		}
	}
	// A control id that is not a SCuBA id is counted, not reported.
	rep, err := ParseScuba([]byte(`{"Results":{"AAD":[{"GroupName":"g","GroupReferenceURL":"https://evil.example/","Controls":[
		{"Control ID":"<script>","Result":"Fail","Criticality":"Shall","Requirement":"r","Details":"d"},
		{"Control ID":"MS.AAD.2.1v1","Result":"Fail","Criticality":"Shall","Requirement":"r","Details":"d"}]}]}}`))
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.Failed) != 1 || rep.Counts["unreadable"] != 1 || rep.Failed[0].GroupURL != "" {
		t.Errorf("report %+v", rep)
	}
	dir := t.TempDir()
	if _, err := LoadScuba(dir); err == nil {
		t.Error("a directory was read")
	}
	if _, err := LoadScuba(filepath.Join(dir, "missing.json")); err == nil {
		t.Error("a missing file was read")
	}
	if err := os.WriteFile(filepath.Join(dir, "x.json"), []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadScuba(filepath.Join(dir, "x.json")); err == nil {
		t.Error("a broken file was read")
	}
	if got := plain(strings.Repeat("é", 300), 5); !strings.HasSuffix(got, "...") || !strings.HasPrefix(got, "é") {
		t.Errorf("clipped %q", got)
	}
}
