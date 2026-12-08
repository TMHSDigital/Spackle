package engine

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/TMHSDigital/spackle/internal/seed"
)

// historyTarget makes the test target a repository whose branch adds a
// credential in one commit and removes it in the next. It returns the base
// commit and the value, which is assembled at run time.
func historyTarget(t *testing.T, root string) (base, value string) {
	t.Helper()
	base = diffTarget(t, root)
	value = "gh" + "p_" + strings.Repeat("Zq7x", 9)
	env := filepath.Join(root, "deploy.env")
	if err := os.WriteFile(env, []byte("REGION=eu\nGITHUB_TOKEN="+value+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	gitIn(t, root, "add", "-A")
	gitIn(t, root, "commit", "-q", "-m", "add deploy settings")
	if err := os.WriteFile(env, []byte("REGION=eu\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	gitIn(t, root, "add", "-A")
	gitIn(t, root, "commit", "-q", "-m", "drop the token")
	return base, value
}

// With [scan] secrets_history a --since scan reports a credential that a
// commit of the range added and a later one removed; without it, it does
// not; the value is in no output (#212).
func TestSecretsHistoryReportsASecretRemovedWithinTheRange(t *testing.T) {
	o := opts(t, seed.All()...)
	base, value := historyTarget(t, o.Target)
	o.Since = base
	o.Config.Scan.SecretsHistory = true
	res, err := Run(context.Background(), o)
	if err != nil {
		t.Fatal(err)
	}
	var found []string
	for _, f := range res.Run.Findings {
		if strings.HasPrefix(f.Title, "Secret in git history") {
			found = append(found, f.Location.File)
			if f.Location.StartLine != 2 || !strings.Contains(f.Remediation.Summary+f.Remediation.Why, "otate") {
				t.Errorf("finding = %+v", f)
			}
		}
	}
	if len(found) != 1 || found[0] != "deploy.env" {
		t.Fatalf("history findings = %v; all: %v", found, briefFindings(res.Run.Findings))
	}
	var ran bool
	for _, st := range res.Run.Seeders {
		if st.Name == seed.HistorySource {
			ran = st.Leads == 1 && st.Error == ""
		}
	}
	if !ran {
		t.Fatalf("seeders = %+v", res.Run.Seeders)
	}
	assertNotInRun(t, res.RunDir, value)

	// Off by default.
	o2 := opts(t, seed.All()...)
	o2.Since, _ = historyTarget(t, o2.Target)
	res, err = Run(context.Background(), o2)
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range res.Run.Findings {
		if strings.HasPrefix(f.Title, "Secret in git history") {
			t.Fatalf("a history finding without the option: %+v", f)
		}
	}

	// Without --since the option says why it did nothing.
	o3 := opts(t, seed.All()...)
	historyTarget(t, o3.Target)
	o3.Config.Scan.SecretsHistory = true
	res, err = Run(context.Background(), o3)
	if err != nil {
		t.Fatal(err)
	}
	if !containsNote(res.Run.Notes, "applies to --since scans only") {
		t.Fatalf("notes = %q", res.Run.Notes)
	}
}

// assertNotInRun fails when value appears in any file of the run directory.
func assertNotInRun(t *testing.T, runDir, value string) {
	t.Helper()
	err := filepath.WalkDir(runDir, func(p string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		b, rerr := os.ReadFile(p)
		if rerr != nil {
			return rerr
		}
		if strings.Contains(string(b), value) {
			t.Errorf("the secret value is in %s", p)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}
