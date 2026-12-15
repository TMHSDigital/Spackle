package agent

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/TMHSDigital/spackle/internal/budget"
	"github.com/TMHSDigital/spackle/internal/walk"
)

func TestFixTargetsAreRegularFilesOutsideMetadata(t *testing.T) {
	root := t.TempDir()
	for rel, content := range map[string]string{"app.py": "x = 1\n", "pkg/mod.py": "y = 2\n", ".git/config": "[core]\n", ".spackle/runs/r/x.json": "{}\n"} {
		p := filepath.Join(root, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if _, _, err := targetFile(root, "pkg/mod.py"); err != nil {
		t.Fatalf("a plain file was refused: %v", err)
	}
	for _, name := range []string{".git/config", ".spackle/runs/r/x.json"} {
		if _, _, err := targetFile(root, name); err == nil {
			t.Errorf("%s was accepted", name)
		}
	}
	if LinkOnPath(root, "pkg/mod.py") != "" || LinkOnPath(root, "missing/file.py") != "" {
		t.Error("a path with no link was reported")
	}

	// Links to files and directories inside the target: the target-side
	// check passes them (they stay inside), but a fix may not use them.
	if err := os.Symlink(filepath.Join(root, "app.py"), filepath.Join(root, "link.py")); err != nil {
		t.Skipf("symbolic links cannot be created here: %v", err)
	}
	if err := os.Symlink(filepath.Join(root, "pkg"), filepath.Join(root, "alias")); err != nil {
		t.Fatal(err)
	}
	for name, link := range map[string]string{"link.py": "link.py", "alias/mod.py": "alias"} {
		if got := LinkOnPath(root, name); got != link {
			t.Errorf("LinkOnPath(%s) = %q, want %q", name, got, link)
		}
		if _, _, err := targetFile(root, name); err == nil || !strings.Contains(err.Error(), "link") {
			t.Errorf("%s: err = %v", name, err)
		}
	}
}

// A path the operator excluded is neither quoted by a finding nor changed
// by a fix.
func TestExcludedFilesAreNotQuotedOrFixed(t *testing.T) {
	root := t.TempDir()
	for rel, content := range map[string]string{"private/data.py": "x = 1\n", "app.py": "y = 2\n"} {
		p := filepath.Join(root, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	walk.SetExcluded(root, []string{"private/**"})
	if _, err := readLines(root, "private/data.py"); err == nil || !strings.Contains(err.Error(), "excluded") {
		t.Errorf("readLines: err = %v", err)
	}
	if _, _, err := targetFile(root, `private\data.py`); err == nil || !strings.Contains(err.Error(), "excluded") {
		t.Errorf("targetFile: err = %v", err)
	}
	if _, err := readLines(root, "app.py"); err != nil {
		t.Errorf("readLines of a file that is not excluded: %v", err)
	}
	if _, _, err := targetFile(root, "app.py"); err != nil {
		t.Errorf("targetFile of a file that is not excluded: %v", err)
	}
}

// The quote check and the fixer judge the file a path reaches, not the way
// the path is written: another spelling of version control data or of an
// excluded file (a different case, a trailing dot, a short name, where the
// file system allows them) is refused like the plain one.
func TestQuotesAndFixesJudgeTheFileAPathReaches(t *testing.T) {
	root := t.TempDir()
	for rel, content := range map[string]string{
		"private/data.py": "secret_value = 1\n",
		".git/config":     "[remote \"origin\"]\n\turl = https://git.example.test/team/repo.git\n",
		"app.py":          "y = 2\n",
	} {
		p := filepath.Join(root, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	walk.SetExcluded(root, []string{"private/**"})

	names := []string{".git/config", "private/data.py"}
	for _, name := range []string{"PRIVATE/data.py", "Private/DATA.py", ".GIT/config", ".git./config", "private./data.py", "GIT~1/config", "PRIVAT~1/data.py"} {
		// Only the spellings this file system resolves to the file.
		if _, err := os.Stat(filepath.Join(root, filepath.FromSlash(name))); err == nil {
			names = append(names, name)
		}
	}
	for _, name := range names {
		if _, err := readLines(root, name); err == nil {
			t.Errorf("readLines(%s) was accepted", name)
		}
		if _, _, err := targetFile(root, name); err == nil {
			t.Errorf("targetFile(%s) was accepted", name)
		}
	}
	if _, err := readLines(root, "app.py"); err != nil {
		t.Errorf("readLines(app.py): %v", err)
	}
	if _, _, err := targetFile(root, "app.py"); err != nil {
		t.Errorf("targetFile(app.py): %v", err)
	}
}

// A sandbox run is given the operator's exclude patterns for the target, so
// the copy it sees leaves out the same paths the scan does.
func TestSandboxRunsCarryTheExcludePatterns(t *testing.T) {
	root := t.TempDir()
	walk.SetExcluded(root, []string{"private/**"})
	bud, err := budget.New(budget.Caps{Tokens: 1000, USD: 1, Wall: time.Minute, SandboxRuns: 4}, nil)
	if err != nil {
		t.Fatal(err)
	}
	rt := &dbgRuntime{}
	box := &Box{Runtime: rt, Budget: bud, Root: root}
	for _, source := range []string{"", t.TempDir()} {
		if _, err := box.Exec(context.Background(), "proof", "python:3", []string{"true"}, nil, source); err != nil {
			t.Fatal(err)
		}
	}
	for _, spec := range rt.runs {
		if !slices.Equal(spec.Exclude, []string{"private/**"}) {
			t.Errorf("run of %s: Exclude = %q", spec.SourceDir, spec.Exclude)
		}
	}
}
