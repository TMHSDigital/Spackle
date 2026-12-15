package mcp

import (
	"path/filepath"
	"runtime"
	"testing"

	"github.com/TMHSDigital/spackle/internal/report"
)

// withResolver replaces the symlink resolver for one test and records the
// paths it was asked to resolve.
func withResolver(t *testing.T) *[]string {
	t.Helper()
	var asked []string
	orig := evalSymlinks
	evalSymlinks = func(p string) (string, error) {
		asked = append(asked, p)
		return orig(p)
	}
	t.Cleanup(func() { evalSymlinks = orig })
	return &asked
}

func TestScanTargetSpellingIsCheckedBeforeItIsResolved(t *testing.T) {
	fx := newFixture(t)
	s, err := newServer(fx.opts)
	if err != nil {
		t.Fatal(err)
	}
	asked := withResolver(t)

	refused := []string{
		fx.outside,
		filepath.Dir(fx.root),
		filepath.Join("..", "outside"),
		filepath.Join("app", "..", "..", "outside"),
	}
	if runtime.GOOS == "windows" {
		refused = append(refused,
			`\\192.0.2.1\share\x`,
			`//192.0.2.1/share/x`,
			`\\?\UNC\192.0.2.1\share\x`,
			`\\.\pipe\x`,
			`\\?\`+fx.root,
			`\\localhost\c$\x`,
		)
	}
	for _, p := range refused {
		*asked = nil
		if _, err := s.resolveTarget(p); err == nil {
			t.Errorf("%q: accepted", p)
		}
		if len(*asked) != 0 {
			t.Errorf("%q: the file system was asked to resolve %q before the path was refused", p, *asked)
		}
	}

	// A path inside a root is still resolved, by either spelling of the root.
	for _, p := range []string{"app", filepath.Join(fx.root, "app"), filepath.Join(s.roots[0], "app")} {
		*asked = nil
		if _, err := s.resolveTarget(p); err != nil {
			t.Errorf("%q: refused: %v", p, err)
		}
		if len(*asked) == 0 {
			t.Errorf("%q: not resolved", p)
		}
	}
}

func TestStoredRunTargetSpellingIsCheckedBeforeItIsResolved(t *testing.T) {
	fx := newFixture(t)
	s, err := newServer(fx.opts)
	if err != nil {
		t.Fatal(err)
	}
	asked := withResolver(t)
	targets := []string{fx.outside}
	if runtime.GOOS == "windows" {
		targets = append(targets, `\\192.0.2.1\share\x`, `\\?\UNC\192.0.2.1\share\x`)
	}
	for _, target := range targets {
		*asked = nil
		run := report.Run{ID: "20260101-000001-aaaaaa", TargetKind: "path", TargetPath: target}
		if _, _, err := s.localTarget("verify_run", "spackle verify", run); err == nil {
			t.Errorf("%q: accepted", target)
		}
		if len(*asked) != 0 {
			t.Errorf("%q: the file system was asked to resolve %q before the target was refused", target, *asked)
		}
	}
}
