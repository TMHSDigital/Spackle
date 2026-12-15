package sandbox

import (
	"fmt"
	"io"
	"io/fs"
	"os"

	"github.com/TMHSDigital/spackle/internal/walk"
)

// stageSource copies the files of src that a run may see into dst, which must not exist yet.
// It leaves out version control data and Spackle's own state at any depth, and every path
// the operator's [scan] exclude patterns match, so a program in the container cannot read
// what the scan itself does not read. Links are copied as links and never followed. Both
// sides are opened as roots, so no step can be carried outside either directory.
func stageSource(src, dst string, exclude []string) error {
	fail := func(what string, err error) error {
		return fmt.Errorf("sandbox: cannot copy %s of the source for the run: %w. Check that the source files are readable and the temp directory is writable", what, err)
	}
	if err := os.Mkdir(dst, 0o755); err != nil { //nolint:gosec // G301: the container user (65534) must be able to traverse it; the parent is 0700
		return fail("the root", err)
	}
	if err := os.Chmod(dst, 0o755); err != nil { //nolint:gosec // G302: as above, despite the umask
		return fail("the root", err)
	}
	from, err := os.OpenRoot(src)
	if err != nil {
		return fail("the root", err)
	}
	defer func() { _ = from.Close() }()
	to, err := os.OpenRoot(dst)
	if err != nil {
		return fail("the root", err)
	}
	defer func() { _ = to.Close() }()
	return fs.WalkDir(from.FS(), ".", func(rel string, d fs.DirEntry, err error) error {
		if err != nil {
			return fail(rel, err)
		}
		if rel == "." {
			return nil
		}
		if walk.IsMetaDir(d.Name()) || walk.ExcludedBy(exclude, rel) {
			if d.IsDir() {
				return fs.SkipDir
			}
			return nil
		}
		switch {
		case d.Type()&fs.ModeSymlink != 0:
			target, lerr := from.Readlink(rel)
			if lerr != nil {
				return fail(rel, lerr)
			}
			// A link to a network location is left out: nothing that walks the
			// copy may follow it there. A host that cannot create links
			// (Windows without the privilege) leaves every link out.
			if walk.NetworkPath(target) {
				return nil
			}
			_ = to.Symlink(target, rel)
		case d.IsDir():
			if err := to.Mkdir(rel, 0o755); err != nil {
				return fail(rel, err)
			}
			if err := to.Chmod(rel, 0o755); err != nil {
				return fail(rel, err)
			}
		case d.Type().IsRegular():
			if err := copyFile(from, to, rel); err != nil {
				return fail(rel, err)
			}
		}
		// Sockets, devices and pipes are not source.
		return nil
	})
}

// copyFile copies the regular file rel from one root to the other, readable by the
// container user, keeping its executable bit.
func copyFile(from, to *os.Root, rel string) error {
	in, err := from.Open(rel)
	if err != nil {
		return err
	}
	defer func() { _ = in.Close() }()
	st, err := in.Stat()
	if err != nil {
		return err
	}
	if !st.Mode().IsRegular() {
		return nil // replaced since it was listed
	}
	mode := fs.FileMode(0o644)
	if st.Mode()&0o111 != 0 {
		mode = 0o755
	}
	out, err := to.OpenFile(rel, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		_ = out.Close()
		return err
	}
	if err := out.Close(); err != nil {
		return err
	}
	return to.Chmod(rel, mode)
}
