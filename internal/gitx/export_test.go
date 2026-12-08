package gitx

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"testing"
)

// exportDest returns an empty destination directory and its parent. The
// parent holds nothing else, so anything an archive writes next to the
// destination shows up in a listing of the parent.
func exportDest(t *testing.T) (parent, dest string) {
	t.Helper()
	parent = t.TempDir()
	dest = filepath.Join(parent, "dest")
	if err := os.Mkdir(dest, 0o755); err != nil {
		t.Fatal(err)
	}
	return parent, dest
}

// tree lists every entry below dir with forward slashes, sorted. Directories
// end with a slash. It uses Lstat semantics, so a symlink would be listed as
// an entry and not followed.
func tree(t *testing.T, dir string) []string {
	t.Helper()
	var out []string
	err := filepath.WalkDir(dir, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if p == dir {
			return nil
		}
		rel, err := filepath.Rel(dir, p)
		if err != nil {
			return err
		}
		rel = filepath.ToSlash(rel)
		if d.IsDir() {
			rel += "/"
		}
		out = append(out, rel)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	sort.Strings(out)
	return out
}

func assertTree(t *testing.T, dir string, want ...string) {
	t.Helper()
	got := tree(t, dir)
	sort.Strings(want)
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Fatalf("entries below %s:\ngot  %q\nwant %q", dir, got, want)
	}
}

func assertFile(t *testing.T, path, want string) {
	t.Helper()
	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != want {
		t.Fatalf("%s = %q, want %q", path, got, want)
	}
}

// stageBlob writes content into the object database of dir and stages it at
// path with the given git mode, without needing the file system to support
// that mode. It is how a symlink is committed on Windows.
func stageBlob(t *testing.T, dir, mode, path, content string) {
	t.Helper()
	src := filepath.Join(t.TempDir(), "blob")
	if err := os.WriteFile(src, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	sha := git(t, dir, "hash-object", "-w", "--", src)
	git(t, dir, "update-index", "--add", "--cacheinfo", mode+","+sha+","+path)
}

func TestArchiveSkipsCommittedSymlinks(t *testing.T) {
	dir := newRepo(t)
	ctx := context.Background()
	stageBlob(t, dir, "120000", "passwd", "/etc/passwd")
	stageBlob(t, dir, "120000", "up", "..")
	stageBlob(t, dir, "120000", "pkg/self", "../a.txt")
	stageBlob(t, dir, "100644", "pkg/sub/b.txt", "b\n")
	stageBlob(t, dir, "100755", "run.sh", "#!/bin/sh\n")
	// The index is committed as staged: "add -A" would drop the entries that
	// have no file in the work tree.
	git(t, dir, "commit", "-q", "-m", "links")
	head := git(t, dir, "rev-parse", "HEAD")
	if tracked := git(t, dir, "ls-tree", "-r", head); !strings.Contains(tracked, "120000 blob") {
		t.Fatalf("the commit holds no symlink, the test proves nothing:\n%s", tracked)
	}

	parent, dest := exportDest(t)
	if err := Archive(ctx, dir, head, dest); err != nil {
		t.Fatal(err)
	}
	assertTree(t, dest, "a.txt", "pkg/", "pkg/sub/", "pkg/sub/b.txt", "run.sh")
	assertTree(t, parent, "dest/", "dest/a.txt", "dest/pkg/", "dest/pkg/sub/", "dest/pkg/sub/b.txt", "dest/run.sh")
	assertFile(t, filepath.Join(dest, "pkg", "sub", "b.txt"), "b\n")
	if runtime.GOOS == "windows" {
		return // permission bits are not meaningful on Windows
	}
	for rel, want := range map[string]os.FileMode{"run.sh": 0o755, "a.txt": 0o644, "pkg/sub/b.txt": 0o644, "pkg": 0o755} {
		st, err := os.Stat(filepath.Join(dest, filepath.FromSlash(rel)))
		if err != nil {
			t.Fatal(err)
		}
		if got := st.Mode().Perm(); got != want {
			t.Errorf("%s has mode %o, want %o", rel, got, want)
		}
	}
}

func TestArchiveRefusesARevisionThatIsAnOption(t *testing.T) {
	dir := newRepo(t)
	_, dest := exportDest(t)
	err := Archive(context.Background(), dir, "--output=x", dest)
	if err == nil || !strings.Contains(err.Error(), "is not valid") {
		t.Fatalf("err = %v, want the revision refused", err)
	}
	// git would have written the archive to a file named x in the repository.
	if _, serr := os.Lstat(filepath.Join(dir, "x")); serr == nil {
		t.Fatal("git archive ran and wrote the file named by the option")
	}
	assertTree(t, dest)
}

func TestArchiveUnknownRevisionReportsGitsFirstLine(t *testing.T) {
	dir := newRepo(t)
	_, dest := exportDest(t)
	const rev = "no-such-revision"
	err := Archive(context.Background(), dir, rev, dest)
	if err == nil {
		t.Fatal("Archive accepted a revision that does not exist")
	}
	msg, ok := strings.CutPrefix(err.Error(), "export "+rev+": ")
	if !ok {
		t.Fatalf("err = %q, want it to start with %q", err, "export "+rev+": ")
	}
	// The wording is git's own, so only its shape is checked: one line that
	// is not empty.
	if strings.TrimSpace(msg) == "" || strings.ContainsAny(msg, "\r\n") {
		t.Fatalf("err = %q, want one line of git's message after the prefix", err)
	}
	assertTree(t, dest)
}

// The export holds every committed file, whatever the archive attributes
// say: export-ignore leaves nothing out and export-subst rewrites nothing
// (#194). CRLF content keeps its bytes.
func TestArchiveIgnoresArchiveAttributes(t *testing.T) {
	dir := newRepo(t)
	ctx := context.Background()
	writeFile(t, dir, ".gitattributes", "tests/ export-ignore\nfixtures/** export-ignore\nversion.txt export-subst\n")
	writeFile(t, dir, "tests/test_app.py", "def test_x():\n    assert False\n")
	writeFile(t, dir, "fixtures/data.json", "{}\n")
	writeFile(t, dir, "version.txt", "commit $Format:%H$\r\n")
	head := commit(t, dir, "attributes")

	_, dest := exportDest(t)
	if err := Archive(ctx, dir, head, dest); err != nil {
		t.Fatal(err)
	}
	assertTree(t, dest, ".gitattributes", "a.txt", "fixtures/", "fixtures/data.json", "tests/", "tests/test_app.py", "version.txt")
	assertFile(t, filepath.Join(dest, "version.txt"), "commit $Format:%H$\r\n")
	assertFile(t, filepath.Join(dest, "tests", "test_app.py"), "def test_x():\n    assert False\n")
}

// Run in a subdirectory of the repository, Archive exports that
// subdirectory at paths relative to it, as git archive does.
func TestArchiveOfASubdirectory(t *testing.T) {
	dir := newRepo(t)
	ctx := context.Background()
	writeFile(t, dir, "svc/api/main.go", "package main\n")
	writeFile(t, dir, "svc/README", "svc\n")
	head := commit(t, dir, "svc")

	_, dest := exportDest(t)
	if err := Archive(ctx, filepath.Join(dir, "svc"), head, dest); err != nil {
		t.Fatal(err)
	}
	assertTree(t, dest, "README", "api/", "api/main.go")
}

// Within one export a directory is created once: a directory already in
// made is not looked at again, so removing it from disk behind the
// export's back shows that no Mkdir ran for it (#183).
func TestMkdirAllReadableCreatesEachDirectoryOnce(t *testing.T) {
	root := t.TempDir()
	made := map[string]bool{}
	deep := filepath.Join(root, "a", "b", "c")
	if err := mkdirAllReadable(root, deep, made); err != nil {
		t.Fatal(err)
	}
	for _, d := range []string{filepath.Join(root, "a"), filepath.Join(root, "a", "b"), deep} {
		if !made[d] {
			t.Errorf("%s is not recorded as made", d)
		}
	}
	if err := os.RemoveAll(filepath.Join(root, "a")); err != nil {
		t.Fatal(err)
	}
	if err := mkdirAllReadable(root, deep, made); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(root, "a")); !os.IsNotExist(err) {
		t.Fatalf("a directory recorded as made was created again: %v", err)
	}
	// A sibling under a made parent creates only the new segment.
	if err := os.MkdirAll(filepath.Join(root, "a", "b"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := mkdirAllReadable(root, filepath.Join(root, "a", "b", "d"), made); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(root, "a", "b", "d")); err != nil {
		t.Fatal(err)
	}
}

func TestArchiveExportsACommitWithoutTouchingTheIndex(t *testing.T) {
	dir := newRepo(t)
	ctx := context.Background()
	first, _ := HeadSHA(ctx, dir)
	writeFile(t, dir, "a.txt", "two\n")
	commit(t, dir, "second")
	writeFile(t, dir, "staged.txt", "staged\n")
	git(t, dir, "add", "staged.txt")
	before, _ := Status(ctx, dir)

	dest := t.TempDir()
	if err := Archive(ctx, dir, first, dest); err != nil {
		t.Fatal(err)
	}
	if got, _ := os.ReadFile(filepath.Join(dest, "a.txt")); string(got) != "one\n" {
		t.Fatalf("exported a.txt = %q, want the first commit's content", got)
	}
	if after, _ := Status(ctx, dir); after != before {
		t.Fatalf("Archive changed the operator's index:\nbefore %q\nafter  %q", before, after)
	}
}

// The export is bind-mounted into a container whose user is neither the
// owner nor in the group, so it must be readable and traversable by others.
func TestArchiveExportIsWorldReadable(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("permission bits are not meaningful on Windows")
	}
	dir := newRepo(t)
	ctx := context.Background()
	writeFile(t, dir, "pkg/sub/b.txt", "b\n")
	writeFile(t, dir, "run.sh", "#!/bin/sh\n")
	if err := os.Chmod(filepath.Join(dir, "run.sh"), 0o755); err != nil {
		t.Fatal(err)
	}
	head := commit(t, dir, "more")
	parent, err := os.MkdirTemp("", "spackle-export-test-")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = os.RemoveAll(parent) }()
	src, err := ExportDir(parent)
	if err != nil {
		t.Fatal(err)
	}
	if err := Archive(ctx, dir, head, src); err != nil {
		t.Fatal(err)
	}
	want := map[string]os.FileMode{".": 0o755, "pkg": 0o755, "pkg/sub": 0o755, "pkg/sub/b.txt": 0o644, "a.txt": 0o644, "run.sh": 0o755}
	for rel, mode := range want {
		st, err := os.Stat(filepath.Join(src, filepath.FromSlash(rel)))
		if err != nil {
			t.Fatal(err)
		}
		if got := st.Mode().Perm(); got != mode {
			t.Errorf("%s has mode %o, want %o", rel, got, mode)
		}
	}
}

// ExportIndex writes the staged version of every file under the directory,
// as git stores it: an unstaged edit, an untracked file and the excluded
// state directory stay out, and the repository's attributes do not convert
// the content. The export is a repository of its own, so tools that look
// for the enclosing one do not apply the outer repository's ignore rules.
func TestExportIndex(t *testing.T) {
	ctx := context.Background()
	dir := newRepo(t)
	writeFile(t, dir, ".gitattributes", "*.txt text eol=crlf\n")
	writeFile(t, dir, "both.txt", "one\n")
	writeFile(t, dir, "sub/deep.txt", "deep\n")
	writeFile(t, dir, "run.sh", "#!/bin/sh\n")
	commit(t, dir, "base")

	writeFile(t, dir, "a.txt", "unstaged\n") // unstaged edit only
	writeFile(t, dir, "both.txt", "staged\n")
	git(t, dir, "add", "both.txt")
	writeFile(t, dir, "both.txt", "working\n") // staged, then edited again
	writeFile(t, dir, "new.txt", "new\n")
	git(t, dir, "add", "new.txt")
	writeFile(t, dir, "scratch.txt", "x\n") // untracked
	writeFile(t, dir, ".spackle/runs/r1/ledger.jsonl", "{}\n")
	git(t, dir, "add", "-f", ".spackle")

	dest := filepath.Join(t.TempDir(), "export")
	if err := ExportIndex(ctx, dir, dest, ".spackle"); err != nil {
		t.Fatal(err)
	}
	want := map[string]string{
		"a.txt": "one\n", "both.txt": "staged\n", "new.txt": "new\n",
		"sub/deep.txt": "deep\n", "run.sh": "#!/bin/sh\n", ".gitattributes": "*.txt text eol=crlf\n",
	}
	for rel, content := range want {
		b, err := os.ReadFile(filepath.Join(dest, filepath.FromSlash(rel)))
		if err != nil || string(b) != content {
			t.Errorf("%s = %q, err = %v, want %q", rel, b, err, content)
		}
	}
	for _, rel := range []string{"scratch.txt", ".spackle"} {
		if _, err := os.Stat(filepath.Join(dest, rel)); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("%s was exported (err = %v)", rel, err)
		}
	}
	if top, err := TopLevel(ctx, dest); err != nil || !sameDir(t, top, dest) {
		t.Errorf("export top level = %q, err = %v, want the export itself", top, err)
	}

	// A subdirectory exports only its own files, relative to it.
	sub := filepath.Join(t.TempDir(), "sub")
	if err := ExportIndex(ctx, filepath.Join(dir, "sub"), sub); err != nil {
		t.Fatal(err)
	}
	if b, err := os.ReadFile(filepath.Join(sub, "deep.txt")); err != nil || string(b) != "deep\n" {
		t.Errorf("sub/deep.txt = %q, err = %v", b, err)
	}
	if _, err := os.Stat(filepath.Join(sub, "a.txt")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("a file outside the subdirectory was exported (err = %v)", err)
	}

	outside := t.TempDir()
	t.Setenv("GIT_CEILING_DIRECTORIES", filepath.Dir(outside))
	if err := ExportIndex(ctx, outside, filepath.Join(t.TempDir(), "x")); err == nil {
		t.Error("exporting a directory outside any repository succeeded")
	}
}
