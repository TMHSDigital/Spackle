package gitx

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// gitx recognizes some failures by git's message, so git must print its
// messages untranslated whatever language the operator's shell uses.
func TestBaseEnvPinsTheMessageLanguage(t *testing.T) {
	t.Setenv("LANG", "de_DE.UTF-8")
	t.Setenv("LANGUAGE", "de")
	t.Setenv("LC_ALL", "de_DE.UTF-8")
	t.Setenv("LC_MESSAGES", "de_DE.UTF-8")
	// os/exec uses the last value of a variable that is set twice.
	last := map[string]string{}
	for _, kv := range baseEnv() {
		if k, v, ok := strings.Cut(kv, "="); ok {
			last[k] = v
		}
	}
	for _, k := range []string{"LC_ALL", "LANGUAGE"} {
		if last[k] != "C" {
			t.Errorf("%s = %q for git, want C", k, last[k])
		}
	}
	if !Available() {
		t.Skip("git is not installed")
	}
	// With the German catalog installed this message reads "Kein
	// Git-Repository"; where it is not installed the check below still
	// holds and the assertions above carry the test.
	dir := t.TempDir()
	t.Setenv("GIT_CEILING_DIRECTORIES", filepath.Dir(dir))
	if _, err := TopLevel(context.Background(), dir); !errors.Is(err, ErrNotRepo) {
		t.Fatalf("err = %v, want ErrNotRepo", err)
	}
}

// A git hook exports GIT_DIR and GIT_INDEX_FILE for the repository that
// started the hook. gitx must ignore those so a call aimed at another
// directory (a clone, worktree, or staged export) still reads that directory.
func TestBaseEnvIgnoresHookRepositoryVariables(t *testing.T) {
	hook := newRepo(t)
	target := newRepo(t)
	writeFile(t, hook, "hook-only.txt", "hook\n")
	hookSHA := commit(t, hook, "hook marker")
	targetSHA := git(t, target, "rev-parse", "HEAD")
	if hookSHA == targetSHA {
		t.Fatal("the two repositories need different commits for this test")
	}

	t.Setenv("GIT_DIR", filepath.Join(hook, ".git"))
	t.Setenv("GIT_INDEX_FILE", filepath.Join(hook, ".git", "index"))
	t.Setenv("GIT_WORK_TREE", hook)

	ctx := context.Background()
	sha, err := HeadSHA(ctx, target)
	if err != nil {
		t.Fatalf("HeadSHA(target): %v", err)
	}
	if sha != targetSHA {
		t.Fatalf("HeadSHA(target) = %s, want the target commit %s (hook was %s)", sha, targetSHA, hookSHA)
	}
	top, err := TopLevel(ctx, target)
	if err != nil {
		t.Fatalf("TopLevel(target): %v", err)
	}
	if !sameDir(t, top, target) {
		t.Fatalf("TopLevel(target) = %q, want %q", top, target)
	}
}

// gitIndex runs git in dir against the index file index, as git commit -a
// does when it builds the commit in a temporary index.
func gitIndex(t *testing.T, dir, index string, args ...string) {
	t.Helper()
	cmd := exec.Command("git", append([]string{"-c", "core.autocrlf=false"}, args...)...)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "GIT_INDEX_FILE="+index)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("git %v: %v\n%s", args, err, out)
	}
}

// git commit -a and git commit <path> stage the commit in a temporary index
// inside the git directory and name it to the pre-commit hook in
// GIT_INDEX_FILE. The staged reads must use it: the default index does not
// hold what is being committed.
func TestStagedReadsUseTheHookIndex(t *testing.T) {
	ctx := context.Background()
	dir := newRepo(t)
	writeFile(t, dir, "a.txt", "two\n") // edited, never added: what commit -a picks up
	alt := filepath.Join(dir, ".git", "index.lock")
	orig, err := os.ReadFile(filepath.Join(dir, ".git", "index"))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(alt, orig, 0o644); err != nil {
		t.Fatal(err)
	}
	gitIndex(t, dir, alt, "add", "a.txt")

	if got, err := ChangedStaged(ctx, dir); err != nil || len(got) != 0 {
		t.Fatalf("outside a hook nothing is staged: %q, err = %v", got, err)
	}

	t.Setenv("GIT_INDEX_FILE", alt)
	if got, err := ChangedStaged(ctx, dir); err != nil || !slices.Equal(got, []string{"a.txt"}) {
		t.Fatalf("ChangedStaged = %q, err = %v, want a.txt from the hook index", got, err)
	}
	lines, err := ChangedLinesStaged(ctx, dir)
	if err != nil || len(lines["a.txt"]) == 0 {
		t.Fatalf("ChangedLinesStaged = %v, err = %v, want lines of a.txt", lines, err)
	}
	if got, err := UnstagedFiles(ctx, dir); err != nil || len(got) != 0 {
		t.Fatalf("UnstagedFiles = %q, err = %v, want none: the hook index holds the edit", got, err)
	}
	dest := filepath.Join(t.TempDir(), "export")
	if err := ExportIndex(ctx, dir, dest); err != nil {
		t.Fatal(err)
	}
	if got, err := os.ReadFile(filepath.Join(dest, "a.txt")); err != nil || string(got) != "two\n" {
		t.Fatalf("exported a.txt = %q, err = %v, want the content in the hook index", got, err)
	}
}

// An index that is not in the repository's own git directory belongs to
// some other repository, and is never read.
func TestStagedReadsIgnoreAForeignIndex(t *testing.T) {
	ctx := context.Background()
	dir := newRepo(t)
	other := newRepo(t)
	writeFile(t, other, "a.txt", "other\n")
	writeFile(t, other, "other-only.txt", "other\n")
	git(t, other, "add", "-A")

	t.Setenv("GIT_INDEX_FILE", filepath.Join(other, ".git", "index"))
	if got, err := ChangedStaged(ctx, dir); err != nil || len(got) != 0 {
		t.Fatalf("ChangedStaged = %q, err = %v, want nothing: the index is another repository's", got, err)
	}
	dest := filepath.Join(t.TempDir(), "export")
	if err := ExportIndex(ctx, dir, dest); err != nil {
		t.Fatal(err)
	}
	if got, err := os.ReadFile(filepath.Join(dest, "a.txt")); err != nil || string(got) != "one\n" {
		t.Fatalf("exported a.txt = %q, err = %v, want the repository's own staged content", got, err)
	}
	if _, err := os.Stat(filepath.Join(dest, "other-only.txt")); err == nil {
		t.Fatal("a file of the other repository's index was exported")
	}
}
