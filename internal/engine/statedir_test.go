package engine

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

func readIgnore(t *testing.T, stateDir string) (string, bool) {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(stateDir, ".gitignore"))
	if os.IsNotExist(err) {
		return "", false
	}
	if err != nil {
		t.Fatal(err)
	}
	return string(b), true
}

// A run writes .gitignore into the state directory it creates, so the
// directory ignores itself and git add -A does not commit the runs.
func TestRunMakesTheStateDirectoryIgnoreItself(t *testing.T) {
	o := opts(t, fakeSeeder{name: "fake"})
	if _, err := Run(context.Background(), o); err != nil {
		t.Fatal(err)
	}
	got, ok := readIgnore(t, o.Config.StateDir)
	if !ok || got != "*\n" {
		t.Fatalf(".gitignore = %q (present %v), want \"*\\n\"", got, ok)
	}
}

// A state directory the run creates under another name is the run's own,
// so it gets the file too.
func TestRunIgnoresANewStateDirectoryOfAnyName(t *testing.T) {
	o := opts(t, fakeSeeder{name: "fake"})
	o.Config.StateDir = filepath.Join(t.TempDir(), "scans")
	if _, err := Run(context.Background(), o); err != nil {
		t.Fatal(err)
	}
	if got, ok := readIgnore(t, o.Config.StateDir); !ok || got != "*\n" {
		t.Fatalf(".gitignore = %q (present %v)", got, ok)
	}
}

// A .spackle folder made by an earlier version gets the file on the next
// run.
func TestRunIgnoresAnExistingDotSpackleDirectory(t *testing.T) {
	o := opts(t, fakeSeeder{name: "fake"})
	if err := os.MkdirAll(filepath.Join(o.Config.StateDir, "runs"), 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := Run(context.Background(), o); err != nil {
		t.Fatal(err)
	}
	if got, ok := readIgnore(t, o.Config.StateDir); !ok || got != "*\n" {
		t.Fatalf(".gitignore = %q (present %v)", got, ok)
	}
}

// state_dir may name a folder the user already has and keeps other files
// in. Ignoring everything in it would hide those from git, so it is left
// alone.
func TestRunLeavesAnExistingFolderOfAnotherNameAlone(t *testing.T) {
	o := opts(t, fakeSeeder{name: "fake"})
	o.Config.StateDir = filepath.Join(t.TempDir(), "work")
	if err := os.MkdirAll(o.Config.StateDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(o.Config.StateDir, "notes.txt"), []byte("mine\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := Run(context.Background(), o); err != nil {
		t.Fatal(err)
	}
	if got, ok := readIgnore(t, o.Config.StateDir); ok {
		t.Fatalf("a .gitignore was written into the user's folder: %q", got)
	}
}

// A .gitignore the user wrote is never replaced.
func TestRunKeepsAnExistingGitignore(t *testing.T) {
	o := opts(t, fakeSeeder{name: "fake"})
	if err := os.MkdirAll(o.Config.StateDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(o.Config.StateDir, ".gitignore"), []byte("runs/\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Run(context.Background(), o); err != nil {
		t.Fatal(err)
	}
	if got, _ := readIgnore(t, o.Config.StateDir); got != "runs/\n" {
		t.Fatalf(".gitignore = %q, want the user's own", got)
	}
}

// In a repository, git status shows nothing of a run's state directory.
func TestGitStatusDoesNotShowTheRuns(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git is not installed")
	}
	o := opts(t, fakeSeeder{name: "fake", leads: nil})
	gitIn(t, o.Target, "init", "-q", "-b", "main")
	o.Config.StateDir = filepath.Join(o.Target, ".spackle")
	if _, err := Run(context.Background(), o); err != nil {
		t.Fatal(err)
	}
	if out := gitIn(t, o.Target, "status", "--porcelain", "--untracked-files=all", "--", ".spackle"); out != "" {
		t.Fatalf("git status shows the state directory:\n%s", out)
	}
}
