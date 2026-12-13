package walk

import (
	"path/filepath"
	"testing"
)

func TestExcluded(t *testing.T) {
	root := t.TempDir()
	if Excluded(root, "a/b.txt") {
		t.Error("excluded with no patterns recorded")
	}
	SetExcluded(root, []string{"private/**", "*.min.js"})
	for rel, want := range map[string]bool{
		"private/x.txt": true, `private\x.txt`: true, "./private/../private/x": true, "private": true,
		"src/a.min.js": true, "src/a.js": false, ".": false, "": false, "privateer/x": false,
	} {
		if got := Excluded(root, rel); got != want {
			t.Errorf("Excluded(%q) = %v, want %v", rel, got, want)
		}
	}
	if !Excluded(filepath.Join(root, "."), "private/x") {
		t.Error("another form of the root is not recognized")
	}
}
