package agent

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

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
