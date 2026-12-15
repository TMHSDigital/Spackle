package walk

import (
	"os"
	"path/filepath"
	"testing"
)

func TestStoredRelSpellsEachSegmentAsStored(t *testing.T) {
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(root, "Dir", "File.txt")
	if err := os.MkdirAll(filepath.Dir(file), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(file, []byte("x\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got, err := StoredRel(root, file); err != nil || got != "Dir/File.txt" {
		t.Errorf("StoredRel = %q, %v; want Dir/File.txt", got, err)
	}
	if got, err := StoredRel(root, root); err != nil || got != "." {
		t.Errorf("StoredRel(root) = %q, %v; want .", got, err)
	}
	// Another spelling of the same file, where the file system accepts one.
	other := filepath.Join(root, "dir", "FILE.TXT")
	if _, err := os.Stat(other); err == nil {
		if got, err := StoredRel(root, other); err != nil || got != "Dir/File.txt" {
			t.Errorf("StoredRel(%s) = %q, %v; want Dir/File.txt", other, got, err)
		}
	}
	if _, err := StoredRel(root, filepath.Join(root, "missing")); err == nil {
		t.Error("a missing file was given a stored name")
	}
	if _, err := StoredRel(root, filepath.Dir(root)); err == nil {
		t.Error("a path outside the root was given a stored name")
	}
}

func TestExcludePatternsReturnsWhatWasRecorded(t *testing.T) {
	root := t.TempDir()
	if got := ExcludePatterns(root); got != nil {
		t.Errorf("before SetExcluded: %q", got)
	}
	SetExcluded(root, []string{"private/**"})
	got := ExcludePatterns(root)
	if len(got) != 1 || got[0] != "private/**" {
		t.Errorf("ExcludePatterns = %q", got)
	}
}
