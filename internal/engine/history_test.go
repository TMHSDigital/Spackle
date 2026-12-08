package engine

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/TMHSDigital/spackle/internal/finding"
	"github.com/TMHSDigital/spackle/internal/ledger"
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

	// A --changed scan says why it did nothing.
	o3 := opts(t, seed.All()...)
	historyTarget(t, o3.Target)
	if err := os.WriteFile(filepath.Join(o3.Target, "app.py"), []byte("x = 2\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	o3.Changed = true
	o3.Config.Scan.SecretsHistory = true
	res, err = Run(context.Background(), o3)
	if err != nil {
		t.Fatal(err)
	}
	if !containsNote(res.Run.Notes, "applies to --since scans and full scans") || historyStatus(res.Run.Seeders) != nil {
		t.Fatalf("notes = %q, seeders = %+v", res.Run.Notes, res.Run.Seeders)
	}
}

// historyStatus returns the status of the history scan, or nil when it did
// not run.
func historyStatus(sts []ledger.SeederStatus) *ledger.SeederStatus {
	for i := range sts {
		if sts[i].Name == seed.HistorySource {
			return &sts[i]
		}
	}
	return nil
}

// historyFindings returns the findings of the history scan.
func historyFindings(fs []finding.Finding) []finding.Finding {
	var out []finding.Finding
	for _, f := range fs {
		if strings.HasPrefix(f.Title, "Secret in git history") {
			out = append(out, f)
		}
	}
	return out
}

// With [scan] secrets_history a full scan of a repository reads its whole
// history: a credential added in one commit and removed in the next is one
// finding that names the commit and its date, and the value is in no file
// of the run. Without the option no history is read (#229).
func TestSecretsHistoryFullScan(t *testing.T) {
	o := opts(t, seed.All()...)
	_, value := historyTarget(t, o.Target)
	added := gitIn(t, o.Target, "rev-parse", "HEAD~1")
	date := gitIn(t, o.Target, "log", "-1", "--date=short", "--format=%ad", "HEAD~1")
	o.Config.Scan.SecretsHistory = true
	res, err := Run(context.Background(), o)
	if err != nil {
		t.Fatal(err)
	}
	found := historyFindings(res.Run.Findings)
	if len(found) != 1 {
		t.Fatalf("history findings = %d; all: %v", len(found), briefFindings(res.Run.Findings))
	}
	f := found[0]
	if f.Location.File != "deploy.env" || f.Location.StartLine != 2 || !strings.Contains(f.Flaw.Description, "Commit "+added[:12]+" ("+date+")") {
		t.Fatalf("finding at %s:%d: %q", f.Location.File, f.Location.StartLine, f.Flaw.Description)
	}
	if st := historyStatus(res.Run.Seeders); st == nil || st.Leads != 1 || st.Error != "" {
		t.Fatalf("seeders = %+v", res.Run.Seeders)
	}
	assertNotInRun(t, res.RunDir, value)

	o2 := opts(t, seed.All()...)
	historyTarget(t, o2.Target)
	res, err = Run(context.Background(), o2)
	if err != nil {
		t.Fatal(err)
	}
	if historyStatus(res.Run.Seeders) != nil || len(historyFindings(res.Run.Findings)) != 0 {
		t.Fatalf("history was read without the option: %+v", res.Run.Seeders)
	}
}

// A value added, removed, added again and removed again is one finding,
// at the older commit, that says one other commit added it.
func TestSecretsHistoryFullScanReportsAValueOnce(t *testing.T) {
	o := opts(t, seed.All()...)
	_, value := historyTarget(t, o.Target)
	first := gitIn(t, o.Target, "rev-parse", "HEAD~1")
	env := filepath.Join(o.Target, "deploy.env")
	if err := os.WriteFile(env, []byte("REGION=eu\nGITHUB_TOKEN="+value+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	gitIn(t, o.Target, "commit", "-q", "-am", "add it again")
	if err := os.WriteFile(env, []byte("REGION=eu\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	gitIn(t, o.Target, "commit", "-q", "-am", "drop it again")
	o.Config.Scan.SecretsHistory = true
	res, err := Run(context.Background(), o)
	if err != nil {
		t.Fatal(err)
	}
	found := historyFindings(res.Run.Findings)
	if len(found) != 1 || !strings.Contains(found[0].Flaw.Description, "Commit "+first[:12]) || !strings.Contains(found[0].Flaw.Description, "1 other commit added it") {
		t.Fatalf("history findings = %+v", found)
	}
	assertNotInRun(t, res.RunDir, value)
}

// A directory that is not a git repository has no history to read, and
// the note says so.
func TestSecretsHistoryNotARepository(t *testing.T) {
	o := opts(t, seed.All()...)
	// The temporary directory can sit inside a repository (a home
	// directory under version control); git must not look above it.
	t.Setenv("GIT_CEILING_DIRECTORIES", filepath.Dir(o.Target))
	o.Config.Scan.SecretsHistory = true
	res, err := Run(context.Background(), o)
	if err != nil {
		t.Fatal(err)
	}
	if !containsNote(res.Run.Notes, "not a git repository") || historyStatus(res.Run.Seeders) != nil {
		t.Fatalf("notes = %q, seeders = %+v", res.Run.Notes, res.Run.Seeders)
	}
}

// A git URL target is a shallow clone: the history scan runs on what was
// fetched and says that only that was read.
func TestSecretsHistoryGitURLIsShallow(t *testing.T) {
	src := t.TempDir()
	if err := os.WriteFile(filepath.Join(src, "app.py"), []byte("x = 1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	_, value := historyTarget(t, src)
	t.Setenv("GIT_CONFIG_COUNT", "1")
	t.Setenv("GIT_CONFIG_KEY_0", "url.file:///"+strings.TrimPrefix(filepath.ToSlash(src), "/")+".insteadOf")
	t.Setenv("GIT_CONFIG_VALUE_0", "https://spackle.invalid/owner/repo.git")
	o := opts(t, seed.All()...)
	o.Target = "https://spackle.invalid/owner/repo.git"
	o.Config.Scan.SecretsHistory = true
	res, err := Run(context.Background(), o)
	if err != nil {
		t.Fatal(err)
	}
	st := historyStatus(res.Run.Seeders)
	if st == nil || st.Error != "" || !strings.Contains(st.Note, "shallow") || !strings.Contains(st.Note, "only the history it fetched") {
		t.Fatalf("seeders = %+v", res.Run.Seeders)
	}
	if n := len(historyFindings(res.Run.Findings)); n != 0 {
		t.Fatalf("history findings = %d from a clone of one commit", n)
	}
	assertNotInRun(t, res.RunDir, value)
}

// A history lead reaches the model with its value redacted: the planner
// and the investigators see the fingerprint, never the value.
func TestSecretsHistoryValueNeverReachesTheModel(t *testing.T) {
	fake := script{plan: `{"intents":[]}`, investigate: `{"verdict":"no_finding","reason":"x"}`, review: `{"verdict":"confirmed","reason":"x"}`}.provider()
	o := agenticOpts(t, fake, seed.All()...)
	_, value := historyTarget(t, o.Target)
	o.Config.Scan.SecretsHistory = true
	res, err := Run(context.Background(), o)
	if err != nil {
		t.Fatal(err)
	}
	if len(historyFindings(res.Run.Findings)) != 1 {
		t.Fatalf("findings: %v", briefFindings(res.Run.Findings))
	}
	if len(fake.Requests) == 0 {
		t.Fatal("the model was not asked anything")
	}
	if strings.Contains(fake.Sent(), value) {
		t.Fatal("the secret value was sent to the model")
	}
	assertNotInRun(t, res.RunDir, value)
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
