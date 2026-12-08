package gitx

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"sort"
	"strings"
	"testing"
)

// newRepo creates a git repository with one commit and returns its path.
func newRepo(t *testing.T) string {
	t.Helper()
	if !Available() {
		t.Skip("git is not installed; skipping git plumbing tests")
	}
	dir := t.TempDir()
	git(t, dir, "init", "-q", "-b", "main")
	writeFile(t, dir, "a.txt", "one\n")
	commit(t, dir, "first")
	return dir
}

func git(t *testing.T, dir string, args ...string) string {
	t.Helper()
	full := append([]string{"-c", "user.name=t", "-c", "user.email=t@example.test", "-c", "commit.gpgsign=false", "-c", "core.autocrlf=false"}, args...)
	cmd := exec.Command("git", full...)
	cmd.Dir = dir
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v: %v\n%s", args, err, out)
	}
	return strings.TrimSpace(string(out))
}

func writeFile(t *testing.T, dir, rel, content string) {
	t.Helper()
	p := filepath.Join(dir, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func commit(t *testing.T, dir, msg string) string {
	t.Helper()
	git(t, dir, "add", "-A")
	git(t, dir, "commit", "-q", "-m", msg)
	return git(t, dir, "rev-parse", "HEAD")
}

func TestHeadSHAAndClean(t *testing.T) {
	dir := newRepo(t)
	ctx := context.Background()
	sha, err := HeadSHA(ctx, dir)
	if err != nil || len(sha) != 40 {
		t.Fatalf("sha=%q err=%v", sha, err)
	}
	if clean, err := IsClean(ctx, dir); err != nil || !clean {
		t.Fatalf("clean=%v err=%v", clean, err)
	}
	writeFile(t, dir, "b.txt", "x\n")
	if clean, _ := IsClean(ctx, dir); clean {
		t.Fatal("an untracked file must make the tree dirty")
	}
}

// A repository whose own configuration names a program for git to run is
// not handed to git: the program never starts, and the directory is
// treated as one that is not in git.
func TestRepositoryConfigThatRunsProgramsIsRefused(t *testing.T) {
	dir := newRepo(t)
	writeFile(t, dir, ".gitattributes", "* filter=x\n")
	commit(t, dir, "attributes")
	git(t, dir, "config", "filter.x.clean", "touch ran-filter")
	writeFile(t, dir, "a.txt", "changed\n")

	_, err := IsClean(context.Background(), dir)
	if !errors.Is(err, ErrUnsafeConfig) || !errors.Is(err, ErrNotRepo) || !strings.Contains(err.Error(), "filter.x.clean") {
		t.Fatalf("err = %v", err)
	}
	if err := Archive(context.Background(), dir, "HEAD", t.TempDir()); !errors.Is(err, ErrUnsafeConfig) {
		t.Fatalf("archive err = %v", err)
	}
	if _, serr := os.Stat(filepath.Join(dir, "ran-filter")); serr == nil {
		t.Fatal("the repository's filter program ran")
	}

	// A remote helper matters only to commands that reach a remote.
	clean := newRepo(t)
	git(t, clean, "config", "credential.helper", "touch ran-helper")
	if _, err := HeadSHA(context.Background(), clean); err != nil {
		t.Fatalf("a credential helper refused a local command: %v", err)
	}
	if _, err := run(context.Background(), clean, "push", "origin", "main"); !errors.Is(err, ErrUnsafeConfig) {
		t.Fatalf("push err = %v", err)
	}
	for key, want := range map[string]bool{
		"include.path": false, "includeIf.onbranch:spackle/**.path": false, "includeif.gitdir:**/worktrees/**.path": false,
		"filter.lfs.process": true, "diff.pdf.textconv": true, "diff.external": true, "merge.ours.driver": true,
		"core.sshCommand": false, "user.email": false, "diff.renames": false, "filter.x.required": false,
	} {
		if got := localCommandKey(key, false); got != want {
			t.Errorf("localCommandKey(%q) = %v, want %v", key, got, want)
		}
	}
	if !localCommandKey("core.sshCommand", true) || !localCommandKey("remote.origin.uploadpack", true) {
		t.Error("network keys are not checked for a network command")
	}
}

// A partial clone fetches missing objects from its remote on demand, from
// commands that only read (show, archive), which runs the remote's
// configured transport program. Neither the program nor a fetch may run.
func TestPartialCloneRunsNoRemoteProgram(t *testing.T) {
	src := newRepo(t)
	writeFile(t, src, "b.txt", "two\n")
	commit(t, src, "second")
	git(t, src, "config", "uploadpack.allowFilter", "true")
	parent := t.TempDir()
	clone := filepath.Join(parent, "c")
	git(t, parent, "clone", "-q", "--filter=blob:none", "file:///"+strings.TrimPrefix(filepath.ToSlash(src), "/"), clone)
	marker := filepath.ToSlash(filepath.Join(parent, "ran-uploadpack"))
	git(t, clone, "config", "remote.origin.uploadpack", "touch '"+marker+"'; git-upload-pack")

	if _, err := Show(context.Background(), clone, "HEAD~1", ""); !errors.Is(err, ErrUnsafeConfig) {
		t.Fatalf("show err = %v", err)
	}
	if err := Archive(context.Background(), clone, "HEAD~1", t.TempDir()); !errors.Is(err, ErrUnsafeConfig) {
		t.Fatalf("archive err = %v", err)
	}
	if _, err := os.Stat(filepath.FromSlash(marker)); err == nil {
		t.Fatal("the remote's upload-pack program ran")
	}
}

// A plain include is resolved in the listing: a shared config file is fine,
// one that names a program is refused like a key written directly. A
// boolean core.fsmonitor turns on git's built-in monitor and is fine.
func TestIncludesAndBooleanFsmonitor(t *testing.T) {
	dir := newRepo(t)
	shared := filepath.Join(t.TempDir(), "shared.gitconfig")
	writeFile(t, filepath.Dir(shared), "shared.gitconfig", "[core]\n\tautocrlf = false\n")
	git(t, dir, "config", "include.path", filepath.ToSlash(shared))
	git(t, dir, "config", "core.fsmonitor", "true")
	if _, err := HeadSHA(context.Background(), dir); err != nil {
		t.Fatalf("a shared include and a boolean fsmonitor were refused: %v", err)
	}
	if _, err := run(context.Background(), dir, "push", "origin", "main"); errors.Is(err, ErrUnsafeConfig) {
		t.Fatalf("a boolean fsmonitor refused a push: %v", err)
	}
	writeFile(t, filepath.Dir(shared), "shared.gitconfig", "[filter \"x\"]\n\tclean = touch ran\n")
	if _, err := HeadSHA(context.Background(), dir); !errors.Is(err, ErrUnsafeConfig) {
		t.Fatalf("a program named through an include was not refused: %v", err)
	}
	git(t, dir, "config", "--unset", "include.path")
	git(t, dir, "config", "core.fsmonitor", "touch ran")
	if _, err := run(context.Background(), dir, "push", "origin", "main"); !errors.Is(err, ErrUnsafeConfig) {
		t.Fatalf("an fsmonitor program was not refused before a push: %v", err)
	}
}

// A conditional include is judged by what the included file sets, under
// any condition: actions/checkout's credentials include (an extra header)
// is fine; one that adds a program on a branch Spackle creates is refused
// before that branch exists, and so is one nested in a plain include.
func TestConditionalIncludesAreReadWhateverTheCondition(t *testing.T) {
	ctx := context.Background()
	dir := newRepo(t)
	other := t.TempDir()
	writeFile(t, other, "creds.config", "[http \"https://github.com/\"]\n\textraheader = AUTHORIZATION: basic eA==\n")
	gitDir := filepath.ToSlash(filepath.Join(dir, ".git"))
	git(t, dir, "config", "includeIf.gitdir:"+gitDir+".path", filepath.ToSlash(filepath.Join(other, "creds.config")))
	git(t, dir, "config", "includeIf.gitdir:"+gitDir+"/worktrees/*.path", filepath.ToSlash(filepath.Join(other, "creds.config")))
	if err := checkLocalConfig(ctx, dir, true); err != nil {
		t.Fatalf("the checkout credentials include was refused: %v", err)
	}
	writeFile(t, other, "branch.config", "[filter \"x\"]\n\tclean = touch ran\n")
	git(t, dir, "config", "includeIf.onbranch:spackle/**.path", filepath.ToSlash(filepath.Join(other, "branch.config")))
	if err := checkLocalConfig(ctx, dir, false); !errors.Is(err, ErrUnsafeConfig) {
		t.Fatalf("a program behind a branch condition was not refused: %v", err)
	}
	git(t, dir, "config", "--unset", "includeIf.onbranch:spackle/**.path")
	writeFile(t, other, "outer.config", "[includeIf \"onbranch:spackle/**\"]\n\tpath = branch.config\n")
	git(t, dir, "config", "include.path", filepath.ToSlash(filepath.Join(other, "outer.config")))
	if err := checkLocalConfig(ctx, dir, false); !errors.Is(err, ErrUnsafeConfig) {
		t.Fatalf("a program in a nested conditional include was not refused: %v", err)
	}
}

// A boolean core.fsmonitor in .git/config does not hide a program set for
// the same key in an included file or in the worktree config.
func TestFsmonitorProgramBehindABooleanIsRefused(t *testing.T) {
	ctx := context.Background()
	dir := newRepo(t)
	git(t, dir, "config", "core.fsmonitor", "true")
	extra := filepath.Join(t.TempDir(), "extra.gitconfig")
	writeFile(t, filepath.Dir(extra), "extra.gitconfig", "[core]\n\tfsmonitor = touch ran\n")
	git(t, dir, "config", "include.path", filepath.ToSlash(extra))
	if err := checkLocalConfig(ctx, dir, true); !errors.Is(err, ErrUnsafeConfig) {
		t.Fatalf("a program in an included file was not refused: %v", err)
	}
	git(t, dir, "config", "--unset", "include.path")
	git(t, dir, "config", "extensions.worktreeConfig", "true")
	git(t, dir, "config", "--worktree", "core.fsmonitor", "touch ran")
	if err := checkLocalConfig(ctx, dir, true); !errors.Is(err, ErrUnsafeConfig) {
		t.Fatalf("a program in the worktree config was not refused: %v", err)
	}
}

func TestHeadSHAOutsideRepo(t *testing.T) {
	if !Available() {
		t.Skip("git is not installed")
	}
	// GIT_CEILING_DIRECTORIES stops git from finding a repository above
	// the temp dir on machines where the temp dir is inside one.
	dir := t.TempDir()
	t.Setenv("GIT_CEILING_DIRECTORIES", filepath.Dir(dir))
	if _, err := HeadSHA(context.Background(), dir); !errors.Is(err, ErrNotRepo) {
		t.Fatalf("err = %v, want ErrNotRepo", err)
	}
}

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

func TestWorktreeLeavesWorkingTreeUntouched(t *testing.T) {
	dir := newRepo(t)
	ctx := context.Background()
	writeFile(t, dir, "wip.txt", "uncommitted work\n")
	before, _ := Status(ctx, dir)

	wt := filepath.Join(t.TempDir(), "wt")
	if err := AddWorktree(ctx, dir, wt, "spackle/test-run"); err != nil {
		t.Fatal(err)
	}
	writeFile(t, wt, "a.txt", "fixed\n")
	if err := CommitAll(ctx, wt, "fix: something"); err != nil {
		t.Fatal(err)
	}

	after, _ := Status(ctx, dir)
	if before != after {
		t.Fatalf("working tree changed:\nbefore %q\nafter  %q", before, after)
	}
	if got, _ := os.ReadFile(filepath.Join(dir, "a.txt")); string(got) != "one\n" {
		t.Fatalf("a.txt in the working tree was modified: %q", got)
	}
	if branch := git(t, dir, "rev-parse", "--abbrev-ref", "HEAD"); branch != "main" {
		t.Fatalf("operator's branch changed to %s", branch)
	}
}

func TestArchiveExportsACommitWithoutTouchingTheIndex(t *testing.T) {
	dir := newRepo(t)
	ctx := context.Background()
	first, _ := HeadSHA(ctx, dir)
	writeFile(t, dir, "a.txt", "two\n")
	commit(t, dir, "second")
	writeFile(t, dir, "staged.txt", "staged\n")
	git(t, dir, "add", "staged.txt")
	before, _ := Status(ctx, dir)

	dest := t.TempDir()
	if err := Archive(ctx, dir, first, dest); err != nil {
		t.Fatal(err)
	}
	if got, _ := os.ReadFile(filepath.Join(dest, "a.txt")); string(got) != "one\n" {
		t.Fatalf("exported a.txt = %q, want the first commit's content", got)
	}
	if after, _ := Status(ctx, dir); after != before {
		t.Fatalf("Archive changed the operator's index:\nbefore %q\nafter  %q", before, after)
	}
}

// The export is bind-mounted into a container whose user is neither the
// owner nor in the group, so it must be readable and traversable by others.
func TestArchiveExportIsWorldReadable(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("permission bits are not meaningful on Windows")
	}
	dir := newRepo(t)
	ctx := context.Background()
	writeFile(t, dir, "pkg/sub/b.txt", "b\n")
	writeFile(t, dir, "run.sh", "#!/bin/sh\n")
	if err := os.Chmod(filepath.Join(dir, "run.sh"), 0o755); err != nil {
		t.Fatal(err)
	}
	head := commit(t, dir, "more")
	parent, err := os.MkdirTemp("", "spackle-export-test-")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = os.RemoveAll(parent) }()
	src, err := ExportDir(parent)
	if err != nil {
		t.Fatal(err)
	}
	if err := Archive(ctx, dir, head, src); err != nil {
		t.Fatal(err)
	}
	want := map[string]os.FileMode{".": 0o755, "pkg": 0o755, "pkg/sub": 0o755, "pkg/sub/b.txt": 0o644, "a.txt": 0o644, "run.sh": 0o755}
	for rel, mode := range want {
		st, err := os.Stat(filepath.Join(src, filepath.FromSlash(rel)))
		if err != nil {
			t.Fatal(err)
		}
		if got := st.Mode().Perm(); got != mode {
			t.Errorf("%s has mode %o, want %o", rel, got, mode)
		}
	}
}

func TestRevListAndLog(t *testing.T) {
	dir := newRepo(t)
	ctx := context.Background()
	first, _ := HeadSHA(ctx, dir)
	writeFile(t, dir, "a.txt", "two\n")
	second := commit(t, dir, "second")
	writeFile(t, dir, "a.txt", "three\n")
	third := commit(t, dir, "third")

	revs, err := RevList(ctx, dir, first, third)
	if err != nil || len(revs) != 2 || revs[0] != second || revs[1] != third {
		t.Fatalf("revs=%v err=%v", revs, err)
	}
	log, err := Log(ctx, dir, "a.txt", 2)
	if err != nil || !strings.Contains(log, "third") || !strings.Contains(log, "second") || strings.Contains(log, "first") {
		t.Fatalf("log=%q err=%v", log, err)
	}
}

// Show is read by a tool that returns a few kilobytes, so the patch of a
// huge commit is cut instead of being held and returned whole.
func TestShowIsBounded(t *testing.T) {
	dir := newRepo(t)
	line := strings.Repeat("x", 99) + "\n"
	writeFile(t, dir, "big.txt", strings.Repeat(line, MaxShow/len(line)+2000))
	writeFile(t, dir, "small.txt", "small\n")
	commit(t, dir, "big commit")
	ctx := context.Background()
	out, err := Show(ctx, dir, "HEAD", "")
	if err != nil {
		t.Fatal(err)
	}
	if len(out) > MaxShow+200 || !strings.Contains(out, "big commit") {
		t.Fatalf("Show returned %d bytes, want at most about %d, starting with the commit", len(out), MaxShow)
	}
	last := out[strings.LastIndexByte(out, '\n')+1:]
	if !strings.HasPrefix(last, "[git show output cut") {
		t.Fatalf("the cut is not announced; last line: %q", last)
	}
	if before := strings.TrimSuffix(out, "\n"+last); !strings.HasSuffix(before, strings.Repeat("x", 99)) {
		t.Fatalf("the output was not cut at a line end: ...%q", before[len(before)-20:])
	}
	// A patch under the bound is returned whole, without the note.
	out, err = Show(ctx, dir, "HEAD", "small.txt")
	if err != nil || !strings.HasSuffix(out, "+small") || strings.Contains(out, "output cut") {
		t.Fatalf("small patch: %q, err = %v", out, err)
	}
}

func TestOptionInjectionIsRefused(t *testing.T) {
	dir := newRepo(t)
	ctx := context.Background()
	if err := Clone(ctx, "--upload-pack=touch pwned", t.TempDir()); err == nil {
		t.Error("Clone accepted a remote that starts with a dash")
	}
	if _, err := Show(ctx, dir, "--output=pwned", ""); err == nil {
		t.Error("Show accepted a revision that starts with a dash")
	}
	if err := AddWorktree(ctx, dir, t.TempDir(), "-b"); err == nil {
		t.Error("AddWorktree accepted a branch that starts with a dash")
	}
}

func TestApplyPatch(t *testing.T) {
	dir := newRepo(t)
	ctx := context.Background()
	patch := "--- a/a.txt\n+++ b/a.txt\n@@ -1 +1 @@\n-one\n+patched\n"
	pf := filepath.Join(t.TempDir(), "fix.patch")
	if err := os.WriteFile(pf, []byte(patch), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := ApplyCheck(ctx, dir, pf); err != nil {
		t.Fatal(err)
	}
	if err := Apply(ctx, dir, pf); err != nil {
		t.Fatal(err)
	}
	if got, _ := os.ReadFile(filepath.Join(dir, "a.txt")); strings.TrimSpace(string(got)) != "patched" {
		t.Fatalf("a.txt = %q", got)
	}
	if err := ApplyCheck(ctx, dir, pf); err == nil {
		t.Fatal("a patch that no longer applies must fail the check")
	}
}

func TestDirtyAndResetWorktree(t *testing.T) {
	dir := newRepo(t)
	ctx := context.Background()
	if dirty, err := Dirty(ctx, dir, "a.txt"); err != nil || dirty {
		t.Fatalf("a clean file is dirty=%v err=%v", dirty, err)
	}
	writeFile(t, dir, "a.txt", "edited")
	writeFile(t, dir, "sub/new.txt", "new")
	if dirty, err := Dirty(ctx, dir, "a.txt"); err != nil || !dirty {
		t.Fatalf("an edited file is dirty=%v err=%v", dirty, err)
	}
	if err := ResetWorktree(ctx, dir); err != nil {
		t.Fatal(err)
	}
	if clean, err := IsClean(ctx, dir); err != nil || !clean {
		t.Fatalf("after a reset: clean=%v err=%v", clean, err)
	}
}

func TestChangedSince(t *testing.T) {
	dir := newRepo(t)
	writeFile(t, dir, "keep.txt", "one\n")
	writeFile(t, dir, "gone.txt", "one\n")
	commit(t, dir, "base")
	git(t, dir, "checkout", "-q", "-b", "feature")
	writeFile(t, dir, "a.txt", "two\n")
	writeFile(t, dir, "sub/new file.txt", "one\n")
	if err := os.Remove(filepath.Join(dir, "gone.txt")); err != nil {
		t.Fatal(err)
	}
	commit(t, dir, "feature work")
	// The base branch moves on after the fork: that is not part of the change.
	git(t, dir, "checkout", "-q", "main")
	writeFile(t, dir, "keep.txt", "two\n")
	commit(t, dir, "main moves on")
	git(t, dir, "checkout", "-q", "feature")
	// Work that is not committed is not part of the change either.
	writeFile(t, dir, "keep.txt", "wip\n")

	ctx := context.Background()
	got, err := ChangedSince(ctx, dir, "main")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(got, "|") != "a.txt|sub/new file.txt" {
		t.Fatalf("changed = %q, want the added and the modified file", got)
	}
	// From a subdirectory the paths are relative to it and limited to it.
	got, err = ChangedSince(ctx, filepath.Join(dir, "sub"), "main")
	if err != nil || strings.Join(got, "|") != "new file.txt" {
		t.Fatalf("changed under sub = %q, err = %v", got, err)
	}
	if got, err = ChangedSince(ctx, dir, "HEAD"); err != nil || len(got) != 0 {
		t.Fatalf("against HEAD itself: %q, err = %v", got, err)
	}
	for _, rev := range []string{"", "-x", "--output=/tmp/x", "no-such-rev"} {
		if _, err := ChangedSince(ctx, dir, rev); err == nil {
			t.Errorf("revision %q was accepted", rev)
		}
	}
}

func TestChangedUncommitted(t *testing.T) {
	ctx := context.Background()
	dir := newRepo(t)
	writeFile(t, dir, "staged.txt", "one\n")
	writeFile(t, dir, "gone.txt", "one\n")
	writeFile(t, dir, "old name.txt", "one\n")
	writeFile(t, dir, ".gitignore", "*.log\n")
	commit(t, dir, "base")
	if got, err := ChangedUncommitted(ctx, dir); err != nil || len(got) != 0 {
		t.Fatalf("clean tree: %q, err = %v", got, err)
	}

	writeFile(t, dir, "a.txt", "two\n") // unstaged edit
	writeFile(t, dir, "staged.txt", "two\n")
	git(t, dir, "add", "staged.txt") // staged edit
	if err := os.Remove(filepath.Join(dir, "gone.txt")); err != nil {
		t.Fatal(err)
	}
	writeFile(t, dir, "sub/naïve.txt", "new\n") // untracked
	git(t, dir, "mv", "old name.txt", "sub/new name.txt")
	writeFile(t, dir, "debug.log", "ignored\n")
	writeFile(t, dir, ".spackle/runs/r1/ledger.jsonl", "{}\n")
	writeFile(t, dir, ".spackle/cache/map.json", "{}\n")

	sorted := func(files []string) string {
		s := append([]string(nil), files...)
		sort.Strings(s)
		return strings.Join(s, "|")
	}
	got, err := ChangedUncommitted(ctx, dir, ".spackle")
	if err != nil {
		t.Fatal(err)
	}
	if want := "a.txt|staged.txt|sub/naïve.txt|sub/new name.txt"; sorted(got) != want {
		t.Fatalf("changed = %q, want %q", sorted(got), want)
	}
	// Without the exclusion the state directory would count.
	if got, _ = ChangedUncommitted(ctx, dir); !strings.Contains(sorted(got), ".spackle/") {
		t.Fatalf("changed without exclusion = %q", got)
	}
	// From a subdirectory the paths are relative to it and limited to it.
	if got, err = ChangedUncommitted(ctx, filepath.Join(dir, "sub")); err != nil || sorted(got) != "naïve.txt|new name.txt" {
		t.Fatalf("changed under sub = %q, err = %v", got, err)
	}

	// Before the first commit, staged and untracked files are all changed.
	fresh := t.TempDir()
	git(t, fresh, "init", "-q", "-b", "main")
	writeFile(t, fresh, "main.go", "package main\n")
	writeFile(t, fresh, "notes.txt", "x\n")
	writeFile(t, fresh, ".spackle/summary.json", "{}\n")
	git(t, fresh, "add", "main.go")
	if got, err = ChangedUncommitted(ctx, fresh, ".spackle"); err != nil || sorted(got) != "main.go|notes.txt" {
		t.Fatalf("no commit yet: %q, err = %v", got, err)
	}

	outside := t.TempDir()
	t.Setenv("GIT_CEILING_DIRECTORIES", filepath.Dir(outside))
	if _, err := ChangedUncommitted(ctx, outside); !errors.Is(err, ErrNotRepo) {
		t.Fatalf("outside a repository: err = %v, want ErrNotRepo", err)
	}
}

// ChangedStaged lists what the next commit would add or change: staged
// edits and staged new files, not unstaged edits, untracked files or
// deletions. UnstagedFiles lists the edits that are not staged.
func TestChangedStaged(t *testing.T) {
	ctx := context.Background()
	dir := newRepo(t)
	writeFile(t, dir, "both.txt", "one\n")
	writeFile(t, dir, "gone.txt", "one\n")
	commit(t, dir, "base")
	if got, err := ChangedStaged(ctx, dir); err != nil || len(got) != 0 {
		t.Fatalf("clean tree: %q, err = %v", got, err)
	}

	writeFile(t, dir, "a.txt", "two\n") // unstaged edit only
	writeFile(t, dir, "both.txt", "two\n")
	git(t, dir, "add", "both.txt")
	writeFile(t, dir, "both.txt", "three\n") // staged, then edited again
	writeFile(t, dir, "new.txt", "new\n")
	git(t, dir, "add", "new.txt")           // staged new file
	writeFile(t, dir, "scratch.txt", "x\n") // untracked
	git(t, dir, "rm", "-q", "gone.txt")     // staged deletion
	writeFile(t, dir, ".spackle/runs/r1/ledger.jsonl", "{}\n")
	git(t, dir, "add", "-f", ".spackle")

	sorted := func(files []string) string {
		s := append([]string(nil), files...)
		sort.Strings(s)
		return strings.Join(s, "|")
	}
	got, err := ChangedStaged(ctx, dir, ".spackle")
	if err != nil || sorted(got) != "both.txt|new.txt" {
		t.Fatalf("staged = %q, err = %v", sorted(got), err)
	}
	if got, err = UnstagedFiles(ctx, dir, ".spackle"); err != nil || sorted(got) != "a.txt|both.txt" {
		t.Fatalf("unstaged = %q, err = %v", sorted(got), err)
	}
	lines, err := ChangedLinesStaged(ctx, dir, ".spackle")
	if err != nil || len(lines) != 2 || len(lines["new.txt"]) != 1 || lines["new.txt"][0] != (LineRange{1, 1}) {
		t.Fatalf("staged lines = %v, err = %v", lines, err)
	}

	// Before the first commit every staged file counts, and an untracked
	// one does not.
	fresh := t.TempDir()
	git(t, fresh, "init", "-q", "-b", "main")
	writeFile(t, fresh, "main.go", "package main\n")
	writeFile(t, fresh, "notes.txt", "x\n")
	git(t, fresh, "add", "main.go")
	if got, err = ChangedStaged(ctx, fresh); err != nil || sorted(got) != "main.go" {
		t.Fatalf("no commit yet: %q, err = %v", got, err)
	}
}

// ExportIndex writes the staged version of every file under the directory,
// as git stores it: an unstaged edit, an untracked file and the excluded
// state directory stay out, and the repository's attributes do not convert
// the content. The export is a repository of its own, so tools that look
// for the enclosing one do not apply the outer repository's ignore rules.
func TestExportIndex(t *testing.T) {
	ctx := context.Background()
	dir := newRepo(t)
	writeFile(t, dir, ".gitattributes", "*.txt text eol=crlf\n")
	writeFile(t, dir, "both.txt", "one\n")
	writeFile(t, dir, "sub/deep.txt", "deep\n")
	writeFile(t, dir, "run.sh", "#!/bin/sh\n")
	commit(t, dir, "base")

	writeFile(t, dir, "a.txt", "unstaged\n") // unstaged edit only
	writeFile(t, dir, "both.txt", "staged\n")
	git(t, dir, "add", "both.txt")
	writeFile(t, dir, "both.txt", "working\n") // staged, then edited again
	writeFile(t, dir, "new.txt", "new\n")
	git(t, dir, "add", "new.txt")
	writeFile(t, dir, "scratch.txt", "x\n") // untracked
	writeFile(t, dir, ".spackle/runs/r1/ledger.jsonl", "{}\n")
	git(t, dir, "add", "-f", ".spackle")

	dest := filepath.Join(t.TempDir(), "export")
	if err := ExportIndex(ctx, dir, dest, ".spackle"); err != nil {
		t.Fatal(err)
	}
	want := map[string]string{
		"a.txt": "one\n", "both.txt": "staged\n", "new.txt": "new\n",
		"sub/deep.txt": "deep\n", "run.sh": "#!/bin/sh\n", ".gitattributes": "*.txt text eol=crlf\n",
	}
	for rel, content := range want {
		b, err := os.ReadFile(filepath.Join(dest, filepath.FromSlash(rel)))
		if err != nil || string(b) != content {
			t.Errorf("%s = %q, err = %v, want %q", rel, b, err, content)
		}
	}
	for _, rel := range []string{"scratch.txt", ".spackle"} {
		if _, err := os.Stat(filepath.Join(dest, rel)); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("%s was exported (err = %v)", rel, err)
		}
	}
	if top, err := TopLevel(ctx, dest); err != nil || !sameDir(t, top, dest) {
		t.Errorf("export top level = %q, err = %v, want the export itself", top, err)
	}

	// A subdirectory exports only its own files, relative to it.
	sub := filepath.Join(t.TempDir(), "sub")
	if err := ExportIndex(ctx, filepath.Join(dir, "sub"), sub); err != nil {
		t.Fatal(err)
	}
	if b, err := os.ReadFile(filepath.Join(sub, "deep.txt")); err != nil || string(b) != "deep\n" {
		t.Errorf("sub/deep.txt = %q, err = %v", b, err)
	}
	if _, err := os.Stat(filepath.Join(sub, "a.txt")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("a file outside the subdirectory was exported (err = %v)", err)
	}

	outside := t.TempDir()
	t.Setenv("GIT_CEILING_DIRECTORIES", filepath.Dir(outside))
	if err := ExportIndex(ctx, outside, filepath.Join(t.TempDir(), "x")); err == nil {
		t.Error("exporting a directory outside any repository succeeded")
	}
}

// A credential typed into a target URL is not repeated in an error and is
// not left in the clone's configuration.
func TestCloneKeepsURLCredentialsOutOfErrorsAndConfig(t *testing.T) {
	src := newRepo(t)
	secret := "pw-0451-" + "x"
	remote := "https://user:" + secret + "@spackle.invalid/owner/repo.git"
	t.Setenv("GIT_CONFIG_COUNT", "1")
	t.Setenv("GIT_CONFIG_KEY_0", "url.file:///"+strings.TrimPrefix(filepath.ToSlash(src), "/")+".insteadOf")
	t.Setenv("GIT_CONFIG_VALUE_0", "https://user:"+secret+"@spackle.invalid/owner/repo.git")

	dest := filepath.Join(t.TempDir(), "clone")
	if err := Clone(context.Background(), remote, dest); err != nil {
		t.Fatalf("clone: %v", err)
	}
	cfg, err := os.ReadFile(filepath.Join(dest, ".git", "config"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(cfg), secret) || !strings.Contains(string(cfg), "spackle.invalid/owner/repo.git") {
		t.Fatalf("clone config:\n%s", cfg)
	}

	err = Clone(context.Background(), "https://user:"+secret+"@127.0.0.1:1/missing.git", filepath.Join(t.TempDir(), "c2"))
	if err == nil || strings.Contains(err.Error(), secret) {
		t.Fatalf("err = %v", err)
	}
	if got := scrubURLCreds("x https://a:b@h/p and ssh://u@h2/r"); got != "x https://h/p and ssh://h2/r" {
		t.Fatalf("scrubURLCreds = %q", got)
	}
	// A password typed with a raw "@" or "/" is removed whole.
	for _, in := range []string{"http://user:p@ss" + secret + "@host/x.git", "http://user:a/b" + secret + "@host/x.git", "https://" + secret + "@host/x.git"} {
		if got := scrubURLCreds("clone " + in + ": failed"); strings.Contains(got, secret) || strings.Contains(got, "ss@") || !strings.Contains(got, "host/x.git") {
			t.Errorf("scrubURLCreds(%q) = %q", in, got)
		}
	}
	// A URL with a credential is cloned without asking a credential helper,
	// so none stores it; one without keeps the operator's helpers.
	if args := strings.Join(cloneArgs(remote, "", "d"), " "); !strings.HasPrefix(args, "-c credential.helper= clone ") {
		t.Errorf("clone args = %q", args)
	}
	for _, plain := range []string{"https://host/x.git", "https://user@bitbucket.org/o/r.git", "https://host/@scope/repo.git"} {
		if args := strings.Join(cloneArgs(plain, "", "d"), " "); strings.Contains(args, "credential.helper") {
			t.Errorf("clone args for %s = %q: a URL without a password keeps the operator's helpers", plain, args)
		}
	}
}

// The include directives come from the one listing of the config (#200).
// A conditional include in the worktree config is read whatever its
// condition, a relative include is resolved against the file that holds
// it, and a config that changes between two checks is read again.
func TestIncludesFromTheListing(t *testing.T) {
	ctx := context.Background()
	dir := newRepo(t)
	if err := checkLocalConfig(ctx, dir, false); err != nil {
		t.Fatalf("a plain repository was refused: %v", err)
	}

	git(t, dir, "config", "extensions.worktreeConfig", "true")
	other := t.TempDir()
	writeFile(t, other, "prog.config", "[filter \"x\"]\n\tclean = touch ran\n")
	git(t, dir, "config", "--worktree", "includeIf.onbranch:never/**.path", filepath.ToSlash(filepath.Join(other, "prog.config")))
	if err := checkLocalConfig(ctx, dir, false); !errors.Is(err, ErrUnsafeConfig) {
		t.Fatalf("a program behind a conditional include of the worktree config was not refused: %v", err)
	}
	git(t, dir, "config", "--worktree", "--unset", "includeIf.onbranch:never/**.path")
	if err := checkLocalConfig(ctx, dir, false); err != nil {
		t.Fatalf("the check did not read the changed config: %v", err)
	}

	// "rel.config" next to .git/config, named relatively there.
	writeFile(t, filepath.Join(dir, ".git"), "rel.config", "[filter \"x\"]\n\tsmudge = touch ran\n")
	git(t, dir, "config", "includeIf.onbranch:never/**.path", "rel.config")
	if err := checkLocalConfig(ctx, dir, false); !errors.Is(err, ErrUnsafeConfig) {
		t.Fatalf("a relative include was not refused: %v", err)
	}
}
