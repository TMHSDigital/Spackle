package tools

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/TMHSDigital/spackle/internal/envelope"
	"github.com/TMHSDigital/spackle/internal/walk"
)

// Paths the operator excluded are not read by any tool: the report says
// they were not read, and no tool may show them to the model.
func TestExcludedPathsAreNotRead(t *testing.T) {
	needGit(t)
	root, parent := newTarget(t)
	write(t, root, "private/notes.txt", "customer list\n")
	write(t, root, "src/keep.min.js", "minified\n")
	write(t, root, "src/app.py", "print(1)\n")
	git(t, parent, "init", "-q")
	git(t, parent, "add", "my target")
	git(t, parent, "commit", "-q", "-m", "all")
	rev := git(t, parent, "rev-parse", "HEAD")
	opts := walk.Options{Exclude: []string{"private/**", "*.min.js"}}
	r := NewRegistry(Env{Root: root, Sealer: envelope.NewWithNonce(nonce), Walk: opts})

	for _, p := range []string{"private/notes.txt", "private", "./private/../private/notes.txt", `private\notes.txt`, "src/keep.min.js"} {
		refused(t, call(r, "read_file", map[string]any{"path": p}), "excluded")
	}
	refused(t, call(r, "list_dir", map[string]any{"path": "private"}), "excluded")
	refused(t, call(r, "git_log", map[string]any{"path": "private"}), "excluded")
	refused(t, call(r, "git_show", map[string]any{"rev": rev, "path": "private/notes.txt"}), "excluded")

	for _, args := range []struct {
		tool string
		a    map[string]any
	}{{"list_dir", map[string]any{}}, {"list_dir", map[string]any{"path": "src"}}, {"git_show", map[string]any{"rev": rev}}} {
		body := sealed(t, call(r, args.tool, args.a))
		if strings.Contains(body, "private") || strings.Contains(body, "customer list") || strings.Contains(body, "keep.min.js") || strings.Contains(body, "minified") {
			t.Errorf("%s %v shows an excluded path:\n%s", args.tool, args.a, body)
		}
	}
	if body := sealed(t, call(r, "read_file", map[string]any{"path": "src/app.py"})); !strings.Contains(body, "print(1)") {
		t.Errorf("a file that is not excluded was not read:\n%s", body)
	}
	if body := sealed(t, call(r, "git_show", map[string]any{"rev": rev})); !strings.Contains(body, "+print(1)") {
		t.Errorf("git_show lost the file that is not excluded:\n%s", body)
	}
	// The readers outside the tools ask walk, which the registry told.
	if !walk.Excluded(root, "private/notes.txt") || !walk.Excluded(filepath.Join(root, "."), "src/keep.min.js") || walk.Excluded(root, "src/app.py") {
		t.Error("walk does not know the registry's exclusions")
	}
}
