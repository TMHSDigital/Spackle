package walk

import (
	"os"
	"path/filepath"
	"slices"
	"testing"
)

// A link is judged by the file it reaches under that file's stored name,
// whatever spelling the link's own target uses, where the file system
// accepts more than one.
func TestListJudgesALinkByTheStoredNameOfItsDestination(t *testing.T) {
	dir := t.TempDir()
	for rel, content := range map[string]string{
		".git/config":      "[core]\n",
		"private/prod.env": "A=1\n",
		"src/app.py":       "print(1)\n",
	} {
		write(t, dir, rel, content)
	}
	links := map[string]string{}
	for link, dest := range map[string]string{
		"upper.env": "PRIVATE/prod.env", "mixed.env": "Private/PROD.env", "dot.env": "private./prod.env",
		"short.env": "PRIVAT~1/prod.env", "vcs.ini": ".GIT/config", "vcsdot.ini": ".git./config",
	} {
		if _, err := os.Stat(filepath.Join(dir, filepath.FromSlash(dest))); err != nil {
			continue // this file system does not accept the spelling
		}
		if err := os.Symlink(filepath.Join(dir, filepath.FromSlash(dest)), filepath.Join(dir, link)); err != nil {
			t.Skipf("symbolic links cannot be created here: %v", err)
		}
		links[link] = dest
	}
	if len(links) == 0 {
		t.Skip("this file system accepts only one spelling of a name")
	}
	res, err := ListWith(dir, Options{Exclude: []string{"private/**"}})
	if err != nil {
		t.Fatal(err)
	}
	for link, dest := range links {
		if slices.ContainsFunc(res.Files, func(f File) bool { return f.Rel == link }) {
			t.Errorf("%s (to %s) was listed", link, dest)
		}
	}
}

// The resolved destination of a link keeps the spelling of the link's own
// target on some systems (macOS folds case but does not report the stored
// name). The destination check uses the stored name all the same.
func TestLinkDestinationIsJudgedByItsStoredName(t *testing.T) {
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	write(t, dir, "private/prod.env", "A=1\n")
	write(t, dir, ".git/config", "[core]\n")
	opts := Options{Exclude: []string{"private/**"}}
	checked := 0
	for _, spelled := range []string{"PRIVATE/prod.env", "Private/PROD.env", "private./prod.env", ".GIT/config", ".git./config"} {
		resolved := filepath.Join(dir, filepath.FromSlash(spelled))
		if _, err := os.Stat(resolved); err != nil {
			continue // this file system does not accept the spelling
		}
		checked++
		if why := linkDestinationSkipped(dir, resolved, opts); why == "" {
			t.Errorf("a link to %s would be listed", spelled)
		}
	}
	if checked == 0 {
		t.Skip("this file system accepts only one spelling of a name")
	}
}
