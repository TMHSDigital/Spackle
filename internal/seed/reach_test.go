package seed

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/TMHSDigital/spackle/internal/finding"
)

// testdata/govulncheck-1.1.4-excerpt.json is real govulncheck -json output
// (protocol v1.0.0) for a module that requires golang.org/x/text v0.3.5 and
// calls language.Parse, cut down to three advisories: GO-2021-0113 is in
// language.Parse (called), GO-2022-1059 is in the language package but not
// in a function the module calls (imported), and GO-2026-5970 is in another
// package of the module (required). The osv messages keep only id, aliases
// and summary.
func govulncheckFixture(t *testing.T) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", "govulncheck-1.1.4-excerpt.json"))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func goDepLeads() []Lead {
	return []Lead{
		{RuleID: "GO-2021-0113:golang.org/x/text", Class: "vulnerable-dependency", File: "go.mod", Advisories: []string{"GO-2021-0113", "CVE-2021-38561"}},
		// Trivy gives the CVE only; the alias joins it.
		{RuleID: "CVE-2022-32149:golang.org/x/text", Class: "vulnerable-dependency", File: "go.mod", Advisories: []string{"CVE-2022-32149"}},
		{RuleID: "GO-2026-5970:golang.org/x/text", Class: "vulnerable-dependency", File: "go.mod", Advisories: []string{"GO-2026-5970"}},
		{RuleID: "GHSA-xxxx:golang.org/x/net", Class: "vulnerable-dependency", File: "go.mod", Advisories: []string{"GHSA-xxxx-yyyy-zzzz"}},
		// Not Go: left alone.
		{RuleID: "GHSA-1:lodash", Class: "vulnerable-dependency", File: "package-lock.json", Advisories: []string{"CVE-2021-23337"}},
	}
}

func TestGoReachabilityLevels(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "go.mod"), []byte("module example.test/fixture\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	call := stubTool(t, govulncheckFixture(t), "govulncheck")
	leads := goDepLeads()
	if note := GoReachability(context.Background(), root, leads, false); note != "" {
		t.Errorf("note = %q, want none", note)
	}
	want := []string{finding.ReachCalled, finding.ReachImported, finding.ReachRequired, finding.ReachNotChecked}
	for i, w := range want {
		r := leads[i].Reachability
		if r == nil || r.Level != w {
			t.Errorf("lead %s: reachability = %+v, want %s", leads[i].RuleID, r, w)
		}
	}
	if d := leads[0].Reachability.Detail; d != "golang.org/x/text/language.Parse, called from example.test/fixture.main (main.go:10)" {
		t.Errorf("called detail = %q", d)
	}
	if !strings.Contains(leads[1].Detail, "no call from the project's code") {
		t.Errorf("imported lead detail = %q", leads[1].Detail)
	}
	if leads[4].Reachability != nil {
		t.Error("a non-Go dependency got a reachability")
	}
	b, err := os.ReadFile(call)
	if err != nil {
		t.Fatal(err)
	}
	args, env, _ := strings.Cut(string(b), "\n--env--\n")
	if args != "-json\n./..." {
		t.Errorf("govulncheck was run as %q", args)
	}
	for _, kv := range []string{"CGO_ENABLED=0", "GOTOOLCHAIN=local", "GOWORK=off"} {
		if !strings.Contains("\n"+env+"\n", "\n"+kv+"\n") {
			t.Errorf("govulncheck environment lacks %s", kv)
		}
	}
}

func TestGoReachabilityNotChecked(t *testing.T) {
	t.Run("not installed", func(t *testing.T) {
		t.Setenv("PATH", t.TempDir())
		leads := goDepLeads()
		note := GoReachability(context.Background(), t.TempDir(), leads, false)
		if !strings.Contains(note, "Reachability of 4 Go dependency vulnerabilities was not checked: govulncheck is not installed") {
			t.Errorf("note = %q", note)
		}
		for _, l := range leads[:4] {
			if l.Reachability == nil || l.Reachability.Level != finding.ReachNotChecked || !strings.Contains(l.Detail, "Reachability was not checked") {
				t.Errorf("lead %s: %+v, detail %q", l.RuleID, l.Reachability, l.Detail)
			}
		}
	})
	t.Run("offline", func(t *testing.T) {
		call := stubTool(t, govulncheckFixture(t), "govulncheck")
		leads := goDepLeads()[:1]
		note := GoReachability(context.Background(), t.TempDir(), leads, true)
		if !strings.Contains(note, "offline mode") || leads[0].Reachability.Level != finding.ReachNotChecked {
			t.Errorf("note = %q, reachability = %+v", note, leads[0].Reachability)
		}
		if _, err := os.Stat(call); err == nil {
			t.Error("govulncheck ran in offline mode")
		}
	})
	t.Run("failed", func(t *testing.T) {
		stubTool(t, "", "govulncheck")
		t.Setenv("STUB_EXIT", "1")
		t.Setenv("STUB_STDERR", "go: go.mod requires go >= 1.99")
		leads := goDepLeads()[:1]
		note := GoReachability(context.Background(), t.TempDir(), leads, false)
		if !strings.Contains(note, "govulncheck failed") || !strings.Contains(leads[0].Reachability.Detail, "go.mod requires go") {
			t.Errorf("note = %q, reachability = %+v", note, leads[0].Reachability)
		}
	})
	t.Run("no Go leads", func(t *testing.T) {
		if note := GoReachability(context.Background(), t.TempDir(), goDepLeads()[4:], false); note != "" {
			t.Errorf("note = %q", note)
		}
	})
}

func TestParseGovulncheckRejectsGarbage(t *testing.T) {
	if _, err := parseGovulncheck([]byte("not json")); err == nil {
		t.Error("garbage parsed")
	}
	if _, err := parseGovulncheck(nil); err == nil {
		t.Error("empty output parsed")
	}
}
