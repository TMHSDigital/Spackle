package walk

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

// rawLink makes a symbolic link with the target stored exactly as given.
// os.Symlink looks at the target to choose between a file and a directory
// link, so it cannot be used for a target that must never be opened.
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
	if err := syscall.CreateSymbolicLink(l, tg, allowUnprivileged); err != nil {
		t.Skipf("symbolic links cannot be created here: %v", err)
	}
}

// The targets use the loopback address or the device namespace, so even a
// failing run reaches no other machine.
var remoteTargets = map[string]string{
	"unc.go":    `\\127.0.0.1\spk-no-such-share\x.go`,
	"slash.go":  `//127.0.0.1/spk-no-such-share/x.go`,
	"long.go":   `\\?\UNC\127.0.0.1\spk-no-such-share\x.go`,
	"device.go": `\\.\pipe\spk-no-such-pipe`,
	"nested":    `\\127.0.0.1\spk-no-such-share`,
}

func TestEvalLinksRefusesARemoteTargetBeforeOpeningIt(t *testing.T) {
	root := t.TempDir()
	for name, target := range remoteTargets {
		rawLink(t, filepath.Join(root, name), target)
	}
	// A local link to a link that leaves the machine is refused too.
	rawLink(t, filepath.Join(root, "hop.go"), "unc.go")

	var opened []string
	orig := canonical
	canonical = func(p string) (string, error) {
		opened = append(opened, p)
		return orig(p)
	}
	t.Cleanup(func() { canonical = orig })

	for _, rel := range []string{"unc.go", "slash.go", "long.go", "device.go", "hop.go", `nested\x.go`} {
		_, err := EvalLinks(filepath.Join(root, rel))
		if !errors.Is(err, ErrNetworkLink) {
			t.Errorf("%s: err = %v, want ErrNetworkLink", rel, err)
		}
	}
	if len(opened) != 0 {
		t.Errorf("paths were handed on to be opened: %q", opened)
	}
}

func TestListAndResolveRefuseARemoteLinkTarget(t *testing.T) {
	root := t.TempDir()
	write(t, root, "a.go", "package a\n")
	for name, target := range remoteTargets {
		rawLink(t, filepath.Join(root, name), target)
	}
	res, err := List(root)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Files) != 1 || res.Files[0].Rel != "a.go" {
		t.Errorf("listed %v, want only a.go", res.Files)
	}
	for _, s := range res.Skipped {
		if _, ok := remoteTargets[s.Rel]; ok && s.Reason != SkipNetworkLink {
			t.Errorf("%s skipped as %q, want %q", s.Rel, s.Reason, SkipNetworkLink)
		}
	}
	for name := range remoteTargets {
		if _, err := Resolve(root, name); err == nil || !strings.Contains(err.Error(), "network") {
			t.Errorf("Resolve(%s) = %v, want a refusal naming the network location", name, err)
		}
	}
}

func TestNetworkPathOnWindows(t *testing.T) {
	orig := driveType
	t.Cleanup(func() { driveType = orig })
	driveType = func(root string) uint32 {
		switch strings.ToUpper(root) {
		case `C:\`:
			return driveFixed
		case `Z:\`:
			return driveRemote
		case `E:\`:
			return driveRemovable
		}
		return driveNoRootDir
	}
	for p, want := range map[string]bool{
		`\\host\share\x`:         true,
		`//host/share/x`:         true,
		`\\?\UNC\host\share\x`:   true,
		`\\.\pipe\x`:             true,
		`\??\UNC\host\share`:     true,
		`\\?\C:\x`:               true,
		`Z:\repo\x`:              true, // a mapped network drive
		`z:x`:                    true,
		`Q:\x`:                   true, // no such drive: it might be a mapping that reconnects
		`C:\src\x`:               false,
		`c:\src`:                 false,
		`E:\usb\x`:               false,
		`x.go`:                   false,
		`..\x`:                   false,
		`\rooted\on\this\volume`: false,
		``:                       false,
	} {
		if got := NetworkPath(p); got != want {
			t.Errorf("NetworkPath(%q) = %v, want %v", p, got, want)
		}
	}
}

// junction makes a directory junction, which needs no privilege.
func junction(t *testing.T, link, target string) {
	t.Helper()
	if out, err := exec.Command("cmd", "/c", "mklink", "/J", link, target).CombinedOutput(); err != nil {
		t.Skipf("junctions cannot be created here: %v %s", err, out)
	}
}

// filepath.EvalSymlinks leaves a junction in place, so a check on its
// result would see a path inside the root while the junction leads out.
func TestEvalLinksFollowsJunctions(t *testing.T) {
	base := t.TempDir()
	root := filepath.Join(base, "root")
	outside := filepath.Join(base, "outside")
	write(t, outside, "secret.go", "package s\n")
	write(t, root, "a.go", "package a\n")
	junction(t, filepath.Join(root, "j"), outside)

	got, err := EvalLinks(filepath.Join(root, "j", "secret.go"))
	if err != nil {
		t.Fatal(err)
	}
	want, err := filepath.EvalSymlinks(filepath.Join(outside, "secret.go"))
	if err != nil {
		t.Fatal(err)
	}
	if got != want {
		t.Errorf("EvalLinks = %q, want %q", got, want)
	}
	if _, err := Resolve(root, "j/secret.go"); err == nil {
		t.Error("Resolve read a file through a junction that leaves the root")
	}
	if _, err := os.Stat(filepath.Join(root, "j")); err != nil {
		t.Fatal(err)
	}
}
