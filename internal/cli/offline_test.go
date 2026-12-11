package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Under --offline, a found spackle.toml with a remote model runs the
// deterministic stages instead of failing; the same file named with
// --config is still refused.
func TestOfflineDropsAFoundRemoteModel(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "spackle.toml"), []byte("state_dir = \".state\"\n\n[model]\nprovider = \"anthropic\"\nmodel = \"claude-opus-5-5\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "app.py"), []byte("print('hi')\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Chdir(dir)
	code, _, stderr := run("scan", ".", "--offline", "--yes", "--format", "json", "--out", filepath.Join(t.TempDir(), "out"))
	if code == ExitUsage || !strings.Contains(stderr, "deterministic stages only") {
		t.Fatalf("exit %d\n%s", code, stderr)
	}
	if code, _, stderr := run("scan", ".", "--offline", "--yes", "--config", "spackle.toml", "--format", "json", "--out", filepath.Join(t.TempDir(), "out")); code != ExitUsage {
		t.Fatalf("an explicit config with a remote model must be refused offline: exit %d\n%s", code, stderr)
	}
}
