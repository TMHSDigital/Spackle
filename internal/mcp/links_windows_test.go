package mcp

import (
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"github.com/TMHSDigital/spackle/internal/report"
)

// rawLink makes a symbolic link with the target stored as given, without
// looking at the target (os.Symlink does look).
func rawLink(t *testing.T, link, target string) {
	t.Helper()
	l, err := syscall.UTF16PtrFromString(link)
	if err != nil {
		t.Fatal(err)
	}
	tg, err := syscall.UTF16PtrFromString(target)
	if err != nil {
		t.Fatal(err)
	}
	const allowUnprivileged = 0x2 // SYMBOLIC_LINK_FLAG_ALLOW_UNPRIVILEGED_CREATE
	if err := syscall.CreateSymbolicLink(l, tg, allowUnprivileged|0x1); err != nil {
		t.Skipf("symbolic links cannot be created here: %v", err)
	}
}

// A link inside a root whose target is a network location is refused as a
// scan target without that location being resolved. The targets use the
// loopback address, so even a failing run reaches no other machine.
func TestScanTargetRefusesALinkToANetworkLocation(t *testing.T) {
	fx := newFixture(t)
	s, err := newServer(fx.opts)
	if err != nil {
		t.Fatal(err)
	}
	links := map[string]string{
		"share": `\\127.0.0.1\spk-no-such-share`,
		"long":  `\\?\UNC\127.0.0.1\spk-no-such-share`,
	}
	for name, target := range links {
		rawLink(t, filepath.Join(fx.root, name), target)
	}
	var reached []string
	orig := evalSymlinks
	evalSymlinks = func(p string) (string, error) {
		got, err := orig(p)
		if err == nil {
			reached = append(reached, got)
		}
		return got, err
	}
	t.Cleanup(func() { evalSymlinks = orig })
	for name := range links {
		if _, err := s.resolveTarget(name); err == nil || !strings.Contains(err.Error(), "network location") {
			t.Errorf("%s: err = %v, want a refusal that names the network location", name, err)
		}
	}
	if len(reached) != 0 {
		t.Errorf("a network location was resolved: %q", reached)
	}
	run := report.Run{ID: "r1", TargetKind: "path", TargetPath: filepath.Join(fx.root, "share")}
	if _, _, err := s.localTarget("verify_run", "spackle verify", run); err == nil || !strings.Contains(err.Error(), "network location") {
		t.Error("localTarget accepted a run target that is a link to a network location")
	}
}

// A junction inside a root that leads outside it is judged by where it
// leads, as a symbolic link is.
func TestScanTargetRefusesAJunctionThatLeavesTheRoot(t *testing.T) {
	fx := newFixture(t)
	s, err := newServer(fx.opts)
	if err != nil {
		t.Fatal(err)
	}
	inside := filepath.Join(fx.root, "app")
	for link, target := range map[string]string{"out": fx.outside, "in": inside} {
		if out, err := exec.Command("cmd", "/c", "mklink", "/J", filepath.Join(fx.root, link), target).CombinedOutput(); err != nil {
			t.Skipf("junctions cannot be created here: %v %s", err, out)
		}
	}
	if got, err := s.resolveTarget("out"); err == nil {
		t.Errorf("a junction to %s was accepted as %s", fx.outside, got)
	}
	if _, err := s.resolveTarget("in"); err != nil {
		t.Errorf("a junction that stays inside the root was refused: %v", err)
	}
}
