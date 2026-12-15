package walk

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

// For links that stay on this machine EvalLinks gives what
// filepath.EvalSymlinks gives.
func TestEvalLinksAgreesWithEvalSymlinksForLocalLinks(t *testing.T) {
	root := t.TempDir()
	write(t, root, "src/app/main.go", "package main\n")
	write(t, root, "other/x.go", "package x\n")
	links := []struct{ link, target string }{
		{"rel.go", filepath.Join("src", "app", "main.go")},
		{"abs.go", filepath.Join(root, "src", "app", "main.go")},
		{"chain.go", "rel.go"},
		{"dir", filepath.Join("src", "app")},
		{filepath.Join("src", "up"), filepath.Join("..", "other")},
	}
	for _, l := range links {
		if err := os.Symlink(l.target, filepath.Join(root, l.link)); err != nil {
			t.Skipf("symbolic links cannot be created here: %v", err)
		}
	}
	for _, rel := range []string{
		"rel.go", "abs.go", "chain.go",
		filepath.Join("dir", "main.go"),
		filepath.Join("dir", "..", "other", "x.go"),
		filepath.Join("src", "up", "x.go"),
		filepath.Join("src", "app", "..", "app", "main.go"),
		".",
	} {
		p := filepath.Join(root, rel)
		want, werr := filepath.EvalSymlinks(p)
		got, gerr := EvalLinks(p)
		if (werr == nil) != (gerr == nil) || got != want {
			t.Errorf("%s: EvalLinks = %q, %v; EvalSymlinks = %q, %v", rel, got, gerr, want, werr)
		}
	}
	for _, rel := range []string{"missing.go", filepath.Join("src", "app", "main.go", "x")} {
		if _, err := EvalLinks(filepath.Join(root, rel)); err == nil {
			t.Errorf("%s: resolved a path that does not exist", rel)
		}
	}
}

func TestEvalLinksStopsALinkLoop(t *testing.T) {
	root := t.TempDir()
	if err := os.Symlink("b", filepath.Join(root, "a")); err != nil {
		t.Skipf("symbolic links cannot be created here: %v", err)
	}
	if err := os.Symlink("a", filepath.Join(root, "b")); err != nil {
		t.Fatal(err)
	}
	if _, err := EvalLinks(filepath.Join(root, "a")); err == nil {
		t.Error("a link loop resolved")
	}
}

func TestNetworkPathIsWindowsOnly(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("covered by TestNetworkPathOnWindows")
	}
	for _, p := range []string{`//host/share/x`, `\\host\share\x`, "/srv/x", "x"} {
		if NetworkPath(p) {
			t.Errorf("NetworkPath(%q) = true on %s", p, runtime.GOOS)
		}
	}
}
