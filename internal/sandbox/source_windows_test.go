package sandbox

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

// The copy a run sees holds no link to a network location, while a local
// link is still copied as a link.
func TestStageSourceLeavesOutNetworkLinks(t *testing.T) {
	src := t.TempDir()
	if err := os.WriteFile(filepath.Join(src, "app.py"), []byte("app"), 0o600); err != nil {
		t.Fatal(err)
	}
	links := map[string]string{
		"local.py": "app.py",
		"unc.py":   `\\127.0.0.1\spk-no-such-share\x.py`,
		"long.py":  `\\?\UNC\127.0.0.1\spk-no-such-share\x.py`,
	}
	for name, target := range links {
		l, _ := syscall.UTF16PtrFromString(filepath.Join(src, name))
		tg, _ := syscall.UTF16PtrFromString(target)
		const allowUnprivileged = 0x2 // SYMBOLIC_LINK_FLAG_ALLOW_UNPRIVILEGED_CREATE
		if err := syscall.CreateSymbolicLink(l, tg, allowUnprivileged); err != nil {
			t.Skipf("symbolic links cannot be created here: %v", err)
		}
	}
	dst := filepath.Join(t.TempDir(), "copy")
	if err := stageSource(src, dst, nil); err != nil {
		t.Fatal(err)
	}
	if fi, err := os.Lstat(filepath.Join(dst, "local.py")); err != nil || fi.Mode()&os.ModeSymlink == 0 {
		t.Errorf("the local link was not copied as a link: %v", err)
	}
	for _, name := range []string{"unc.py", "long.py"} {
		if _, err := os.Lstat(filepath.Join(dst, name)); !os.IsNotExist(err) {
			t.Errorf("%s: a link to a network location was copied (lstat error: %v)", name, err)
		}
	}
}
