package walk

import (
	"os"
	"path/filepath"
	"slices"
	"testing"
)

// A link is listed only when its destination would be listed itself: not
// inside version control or Spackle state, not excluded, and not in a
// directory the walk prunes.
func TestListJudgesALinkByItsDestination(t *testing.T) {
	dir := t.TempDir()
	for rel, content := range map[string]string{
		".git/config":              "[core]\n",
		".spackle/runs/r/ledger.x": "{}\n",
		"private/prod.env":         "A=1\n",
		"node_modules/m/index.js":  "x\n",
		"src/app.py":               "print(1)\n",
	} {
		write(t, dir, rel, content)
	}
	links := map[string]string{
		"notes.ini": ".git/config", "run.json": ".spackle/runs/r/ledger.x",
		"copy.env": "private/prod.env", "dep.js": "node_modules/m/index.js", "alias.py": "src/app.py",
	}
	for link, dest := range links {
		if err := os.Symlink(filepath.Join(dir, filepath.FromSlash(dest)), filepath.Join(dir, link)); err != nil {
			t.Skipf("symbolic links cannot be created here: %v", err)
		}
	}
	res, err := ListWith(dir, Options{Exclude: []string{"private/**"}})
	if err != nil {
		t.Fatal(err)
	}
	var listed []string
	for _, f := range res.Files {
		listed = append(listed, f.Rel)
	}
	for _, link := range []string{"notes.ini", "run.json", "copy.env", "dep.js"} {
		if slices.Contains(listed, link) {
			t.Errorf("%s (to %s) was listed", link, links[link])
		}
		if !slices.ContainsFunc(res.Skipped, func(s Skip) bool { return s.Rel == link }) {
			t.Errorf("%s is not reported as skipped: %v", link, res.Skipped)
		}
	}
	if !slices.Contains(listed, "alias.py") || !slices.Contains(listed, "src/app.py") {
		t.Errorf("listed %v, want alias.py and src/app.py", listed)
	}
	// An included directory is read, and so is a link into it.
	res, err = ListWith(dir, Options{Exclude: []string{"private/**"}, Include: []string{"node_modules"}})
	if err != nil {
		t.Fatal(err)
	}
	if !slices.ContainsFunc(res.Files, func(f File) bool { return f.Rel == "dep.js" }) {
		t.Error("a link into an included directory was not listed")
	}
}
