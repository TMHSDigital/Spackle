// Exporting a commit or the index into a directory the sandbox can read.

package gitx

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
)

// Archive exports the tree at rev into dest (which must exist), without any
// .git directory. It is how a specific commit is handed to the sandbox. Run
// in a subdirectory of a repository, it exports that subdirectory, at the
// paths relative to it, as git archive would.
//
// The tree is listed with ls-tree and its blobs read with cat-file, as
// ExportIndex reads the index: git archive would apply the export-ignore
// and export-subst attributes and leave out or rewrite committed files.
// Only the object database is read: the operator's index and working tree
// are not touched, and no filter or end-of-line conversion runs, so the
// export holds the bytes that were committed. Symlinks and submodules are
// left out, and each file is capped at maxExportFile.
func Archive(ctx context.Context, dir, rev, dest string) error {
	if strings.HasPrefix(rev, "-") {
		return fmt.Errorf("revision %q is not valid", rev)
	}
	out, err := run(ctx, dir, "ls-tree", "-r", "-z", rev)
	if err != nil {
		if errors.Is(err, ErrUnsafeConfig) {
			return err
		}
		return fmt.Errorf("export %s: %s", rev, strings.TrimPrefix(err.Error(), "git ls-tree -r -z "+rev+": "))
	}
	var entries []indexEntry
	for _, rec := range splitNUL(out) {
		meta, path, ok := strings.Cut(rec, "\t")
		f := strings.Fields(meta) // mode, type, object
		if !ok || len(f) != 3 || f[1] != "blob" {
			continue
		}
		switch f[0] {
		case "100644":
			entries = append(entries, indexEntry{oid: f[2], path: path})
		case "100755":
			entries = append(entries, indexEntry{oid: f[2], path: path, exec: true})
		}
	}
	root, err := filepath.Abs(dest)
	if err != nil {
		return err
	}
	if err := catBlobs(ctx, dir, root, entries); err != nil {
		return fmt.Errorf("export %s: %w", rev, err)
	}
	return nil
}

// mkdirAllReadable creates dir and any missing parents below root with mode
// 0755, whatever the umask is. made holds the directories already created
// or found during one export, so the files of one directory cost one
// Mkdir per path segment in all, not one per file.
func mkdirAllReadable(root, dir string, made map[string]bool) error {
	if made[dir] {
		return nil
	}
	rel, err := filepath.Rel(root, dir)
	if err != nil {
		return err
	}
	cur := root
	for _, seg := range strings.Split(rel, string(filepath.Separator)) {
		if seg == "." || seg == "" {
			continue
		}
		cur = filepath.Join(cur, seg)
		if made[cur] {
			continue
		}
		made[cur] = true
		err := os.Mkdir(cur, 0o755) //nolint:gosec // G301: readable by the unprivileged sandbox user by design
		if err != nil && !errors.Is(err, os.ErrExist) {
			return err
		}
		if err == nil {
			if cerr := os.Chmod(cur, 0o755); cerr != nil && runtime.GOOS != "windows" { //nolint:gosec // G302: see above
				return cerr
			}
		}
	}
	return nil
}

// ExportDir creates a world-readable directory named "src" inside parent
// (which stays private to the operator) for Archive to export into. The
// sandbox user must be able to traverse and read the export, and a
// directory made by os.MkdirTemp is mode 0700.
func ExportDir(parent string) (string, error) {
	dir := filepath.Join(parent, "src")
	if err := os.Mkdir(dir, 0o755); err != nil { //nolint:gosec // G301: readable by the unprivileged sandbox user by design
		return "", err
	}
	if err := os.Chmod(dir, 0o755); err != nil && runtime.GOOS != "windows" { //nolint:gosec // G302: see above
		return "", err
	}
	return dir, nil
}

// maxExportFile caps each file ExportIndex and Archive write, so a crafted
// index or commit cannot fill the disk.
const maxExportFile = 64 << 20

// indexEntry is one file of the index that ExportIndex writes.
type indexEntry struct {
	oid, path string
	exec      bool
}

// ExportIndex writes the staged version of every file under dir into
// dest, at its path relative to dir: what the next commit would contain.
// The bytes are the blobs git stores, read with cat-file, so no filter,
// textconv or end-of-line conversion runs. Symlinks, submodules and
// unmerged entries are left out, and so are the exclude directories
// under dir (relative to it). The operator's index and working tree are
// only read. dest is made an empty repository of its own, so a scanner
// that looks for the enclosing repository finds it and applies the
// exported ignore files, not the ones of a repository dest sits in.
func ExportIndex(ctx context.Context, dir, dest string, exclude ...string) error {
	out, err := runIndex(ctx, dir, append([]string{"ls-files", "--stage", "-z"}, excludeSpec(exclude)...)...)
	if err != nil {
		return err
	}
	var entries []indexEntry
	for _, rec := range splitNUL(out) {
		meta, path, ok := strings.Cut(rec, "\t")
		f := strings.Fields(meta) // mode, object, stage
		if !ok || len(f) != 3 || f[2] != "0" {
			continue
		}
		switch f[0] {
		case "100644":
			entries = append(entries, indexEntry{oid: f[1], path: path})
		case "100755":
			entries = append(entries, indexEntry{oid: f[1], path: path, exec: true})
		}
	}
	root, err := filepath.Abs(dest)
	if err != nil {
		return err
	}
	if err := initExport(ctx, root); err != nil {
		return err
	}
	if err := catBlobs(ctx, dir, root, entries); err != nil {
		return fmt.Errorf("export the index: %w", err)
	}
	return nil
}

// catBlobs reads the blobs of entries from the object database of the
// repository at dir with one cat-file process and writes each under root
// (see writeBlobs).
func catBlobs(ctx context.Context, dir, root string, entries []indexEntry) error {
	if len(entries) == 0 {
		return nil
	}
	cmd := exec.CommandContext(ctx, "git", append(append([]string{}, baseArgs...), "cat-file", "--batch")...) //nolint:gosec // fixed program, argument vector, no shell
	cmd.Dir = dir
	cmd.Env = baseEnv()
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	stdin, err := cmd.StdinPipe()
	if err != nil {
		return err
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return err
	}
	if err := cmd.Start(); err != nil {
		return err
	}
	go func() {
		w := bufio.NewWriter(stdin)
		for _, e := range entries {
			_, _ = w.WriteString(e.oid + "\n")
		}
		_ = w.Flush()
		_ = stdin.Close()
	}()
	rerr := writeBlobs(bufio.NewReader(stdout), root, entries)
	// Drain what is left, or git blocks on a full pipe and Wait never
	// returns.
	_, _ = io.Copy(io.Discard, stdout)
	werr := cmd.Wait()
	if rerr != nil {
		return rerr
	}
	if werr != nil {
		return errors.New(firstLine(strings.TrimSpace(stderr.String())))
	}
	return nil
}

// writeBlobs reads the cat-file --batch output for entries, in order, and
// writes each blob under root. A path that would leave root, or a blob over
// maxExportFile, is read and dropped.
func writeBlobs(r *bufio.Reader, root string, entries []indexEntry) error {
	made := map[string]bool{}
	for _, e := range entries {
		header, err := r.ReadString('\n')
		if err != nil {
			return err
		}
		f := strings.Fields(header) // object, type, size
		if len(f) != 3 || f[1] != "blob" {
			return fmt.Errorf("%s: the staged content is not available (%s)", e.path, strings.TrimSpace(header))
		}
		size, err := strconv.ParseInt(f[2], 10, 64)
		if err != nil || size < 0 {
			return fmt.Errorf("%s: unexpected cat-file header %q", e.path, strings.TrimSpace(header))
		}
		target := filepath.Join(root, filepath.FromSlash(e.path))
		rel, rerr := filepath.Rel(root, target)
		if rerr != nil || rel == "." || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) || size > maxExportFile {
			if _, err := io.CopyN(io.Discard, r, size+1); err != nil {
				return err
			}
			continue
		}
		if err := writeBlob(r, root, target, size, e.exec, made); err != nil {
			return err
		}
		// Each blob is followed by a newline.
		if _, err := r.Discard(1); err != nil {
			return err
		}
	}
	return nil
}

// writeBlob copies size bytes of r to target, a new file under root that
// the sandbox user can read.
func writeBlob(r io.Reader, root, target string, size int64, executable bool, made map[string]bool) error {
	if err := mkdirAllReadable(root, filepath.Dir(target), made); err != nil {
		return err
	}
	mode := os.FileMode(0o644)
	if executable {
		mode = 0o755
	}
	f, err := os.OpenFile(target, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, mode) //nolint:gosec // target is confined to root by the caller; world-readable for the sandbox user by design
	if err != nil {
		return err
	}
	if err := f.Chmod(mode); err != nil && runtime.GOOS != "windows" {
		_ = f.Close()
		return err
	}
	_, cerr := io.CopyN(f, r, size)
	if clerr := f.Close(); cerr == nil {
		cerr = clerr
	}
	return cerr
}

// initExport creates root, if needed, as an empty repository with no hook
// templates.
func initExport(ctx context.Context, root string) error {
	if err := os.MkdirAll(root, 0o755); err != nil { //nolint:gosec // G301: readable by the unprivileged sandbox user by design
		return err
	}
	cmd := exec.CommandContext(ctx, "git", append(append([]string{}, baseArgs...), "init", "-q", "--template=", root)...) //nolint:gosec // fixed program, argument vector, no shell
	cmd.Dir = root
	cmd.Env = baseEnv()
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("git init %s: %s", root, firstLine(strings.TrimSpace(string(out))))
	}
	return nil
}
