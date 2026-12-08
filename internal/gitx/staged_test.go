package gitx

import (
	"context"
	"os"
	"path/filepath"
	"testing"
)

// The staged content is read in place only when the working tree holds
// exactly it: no unstaged edit or deletion of a tracked file, and no staged
// file whose attributes make its checked-out bytes differ from the blob
// (#183).
func TestStagedReadableInPlace(t *testing.T) {
	ctx := context.Background()
	check := func(t *testing.T, dir string, want bool, staged ...string) {
		t.Helper()
		got, err := StagedReadableInPlace(ctx, dir, staged)
		if err != nil {
			t.Fatal(err)
		}
		if got != want {
			t.Fatalf("readable in place = %v, want %v", got, want)
		}
	}

	t.Run("staged edit, clean tree", func(t *testing.T) {
		dir := newRepo(t)
		writeFile(t, dir, "a.txt", "two\n")
		git(t, dir, "add", "a.txt")
		check(t, dir, true, "a.txt")
	})
	t.Run("an untracked file does not matter", func(t *testing.T) {
		dir := newRepo(t)
		writeFile(t, dir, "a.txt", "two\n")
		git(t, dir, "add", "a.txt")
		writeFile(t, dir, "scratch.txt", "x\n")
		check(t, dir, true, "a.txt")
	})
	t.Run("unstaged edit on top of a staged one", func(t *testing.T) {
		dir := newRepo(t)
		writeFile(t, dir, "a.txt", "staged\n")
		git(t, dir, "add", "a.txt")
		writeFile(t, dir, "a.txt", "fixed only in the working tree\n")
		check(t, dir, false, "a.txt")
	})
	t.Run("unstaged edit to another tracked file", func(t *testing.T) {
		dir := newRepo(t)
		writeFile(t, dir, "b.txt", "b\n")
		commit(t, dir, "b")
		writeFile(t, dir, "a.txt", "two\n")
		git(t, dir, "add", "a.txt")
		writeFile(t, dir, "b.txt", "edited\n")
		check(t, dir, false, "a.txt")
	})
	t.Run("tracked file deleted in the working tree", func(t *testing.T) {
		dir := newRepo(t)
		writeFile(t, dir, "b.txt", "b\n")
		commit(t, dir, "b")
		writeFile(t, dir, "a.txt", "two\n")
		git(t, dir, "add", "a.txt")
		if err := os.Remove(filepath.Join(dir, "b.txt")); err != nil {
			t.Fatal(err)
		}
		check(t, dir, false, "a.txt")
	})
	for _, attr := range []string{"filter=lfs", "ident", "working-tree-encoding=UTF-16"} {
		t.Run("attribute "+attr, func(t *testing.T) {
			dir := newRepo(t)
			writeFile(t, dir, "a.txt", "two\n")
			git(t, dir, "add", "a.txt")
			// Written after staging, so git add does not apply it; it is
			// in effect for the check all the same.
			writeFile(t, dir, ".gitattributes", "*.txt "+attr+"\n")
			check(t, dir, false, "a.txt")
		})
	}
	t.Run("attribute unset", func(t *testing.T) {
		dir := newRepo(t)
		writeFile(t, dir, ".gitattributes", "*.txt -filter -ident\n")
		commit(t, dir, "attributes")
		writeFile(t, dir, "a.txt", "two\n")
		git(t, dir, "add", "a.txt")
		check(t, dir, true, "a.txt")
	})
}
