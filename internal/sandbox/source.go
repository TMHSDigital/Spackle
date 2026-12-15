package sandbox

import (
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"

	"github.com/TMHSDigital/spackle/internal/walk"
)

// stageSource copies the files of src that a run may see into dst, which must not exist yet.
// It leaves out version control data and Spackle's own state at any depth, and every path
// the operator's [scan] exclude patterns match, so a program in the container cannot read
// what the scan itself does not read. Links are copied as links and never followed. A file
// is hard-linked when the host allows it and copied otherwise; the copy is mounted
// read-only, so neither form lets the run change the target.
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
	return filepath.WalkDir(src, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return fail(p, err)
		}
		r, rerr := filepath.Rel(src, p)
		if rerr != nil {
			return fail(p, rerr)
		}
		if r == "." {
			return nil
		}
		if walk.IsMetaDir(d.Name()) || walk.ExcludedBy(exclude, filepath.ToSlash(r)) {
			if d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		dest := filepath.Join(dst, r)
		switch {
		case d.Type()&fs.ModeSymlink != 0:
			target, lerr := os.Readlink(p)
			if lerr != nil {
				return fail(p, lerr)
			}
			// A host that cannot create links (Windows without the privilege) leaves it out.
			_ = os.Symlink(target, dest)
		case d.IsDir():
			if err := os.Mkdir(dest, 0o755); err != nil { //nolint:gosec // G301: readable by the unprivileged container user by design
				return fail(p, err)
			}
			if err := os.Chmod(dest, 0o755); err != nil { //nolint:gosec // G302: as above, despite the umask
				return fail(p, err)
			}
		case d.Type().IsRegular():
			if os.Link(p, dest) == nil {
				return nil
			}
			if err := copyFile(p, dest); err != nil {
				return fail(p, err)
			}
		}
		// Sockets, devices and pipes are not source.
		return nil
	})
}

// copyFile copies a regular file, readable by the container user, keeping its executable
// bit.
func copyFile(src, dst string) error {
	in, err := os.Open(src) //nolint:gosec // G304: src is a file of the directory being staged
	if err != nil {
		return err
	}
	defer func() { _ = in.Close() }()
	st, err := in.Stat()
	if err != nil {
		return err
	}
	mode := fs.FileMode(0o644)
	if st.Mode()&0o111 != 0 {
		mode = 0o755
	}
	out, err := os.OpenFile(dst, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode) //nolint:gosec // G302/G304: dst is inside the private stage directory; readable by the container user by design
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
	return os.Chmod(dst, mode)
}
