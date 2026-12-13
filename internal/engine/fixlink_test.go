package engine

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// A fix is written only to a regular file of the fix worktree. A tracked
// link that points at a file of the operator's checkout must not carry the
// fix into the working tree.
func TestFixesAreNotWrittenThroughLinks(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git is not installed; fix branches need it")
	}
	rt := &fakeRuntime{fixClosesProof: true}
	o := labOpts(t, rt)
	app := filepath.Join(o.Target, "app.py")
	orig, err := os.ReadFile(app)
	if err != nil {
		t.Fatal(err)
	}
	abs, err := filepath.Abs(o.Target)
	if err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(abs, "real.py")
	if err := os.WriteFile(target, orig, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(app); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, app); err != nil {
		t.Skipf("symbolic links cannot be created here: %v", err)
	}
	git := func(args ...string) string {
		t.Helper()
		full := append([]string{"-c", "user.name=t", "-c", "user.email=t@example.test", "-c", "commit.gpgsign=false", "-c", "core.autocrlf=false"}, args...)
		cmd := exec.Command("git", full...)
		cmd.Dir = o.Target
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
		return strings.TrimSpace(string(out))
	}
	git("init", "-q", "-b", "main")
	git("config", "core.symlinks", "true")
	git("add", "-A")
	git("commit", "-q", "-m", "init")
	statusBefore := git("status", "--porcelain")

	res, err := Run(context.Background(), o)
	if err != nil {
		t.Fatal(err)
	}
	if after, _ := os.ReadFile(target); string(after) != string(orig) {
		t.Fatalf("a file of the working tree was changed through a link:\n%s", after)
	}
	if got := git("status", "--porcelain"); got != statusBefore {
		t.Fatalf("working tree changed:\nbefore %q\nafter  %q", statusBefore, got)
	}
	for _, f := range res.Run.Findings {
		if f.Remediation.Branch != "" {
			t.Errorf("a branch was made for a fix through a link: %s", f.Remediation.Branch)
		}
	}
}
