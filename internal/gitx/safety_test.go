package gitx

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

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

// core.fsmonitor in a conditional include, which git config --includes does
// not read until the condition holds, is judged by checkIncluded: a boolean
// is let through, a program is refused. core.sshCommand there is refused
// when the command can reach the network, and allowed when it cannot.
func TestFsmonitorInAConditionalInclude(t *testing.T) {
	ctx := context.Background()
	dir := newRepo(t)
	other := t.TempDir()
	writeFile(t, other, "branch.config", "[core]\n\tfsmonitor = true\n")
	git(t, dir, "config", "includeIf.onbranch:spackle/**.path", filepath.ToSlash(filepath.Join(other, "branch.config")))
	if err := checkLocalConfig(ctx, dir, true); err != nil {
		t.Fatalf("a boolean fsmonitor behind a branch condition was refused: %v", err)
	}
	writeFile(t, other, "branch.config", "[core]\n\tfsmonitor = touch ran\n")
	if err := checkLocalConfig(ctx, dir, true); !errors.Is(err, ErrUnsafeConfig) {
		t.Fatalf("an fsmonitor program behind a branch condition was not refused: %v", err)
	}
	writeFile(t, other, "branch.config", "[core]\n\tsshCommand = touch ran\n")
	if err := checkLocalConfig(ctx, dir, true); !errors.Is(err, ErrUnsafeConfig) {
		t.Fatalf("an sshCommand behind a branch condition was not refused with network: %v", err)
	}
	if err := checkLocalConfig(ctx, dir, false); err != nil {
		t.Fatalf("an sshCommand behind a branch condition was refused without network: %v", err)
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
