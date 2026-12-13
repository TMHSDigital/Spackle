package gitx

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

// A file the repository's configuration includes by a relative path is
// checked wherever in the work tree the check runs: git resolves the path
// against the configuration file, not against the current directory.
func TestRelativeIncludeIsCheckedFromASubdirectory(t *testing.T) {
	dir := newRepo(t)
	sub := filepath.Join(dir, "pkg", "svc")
	if err := os.MkdirAll(sub, 0o755); err != nil {
		t.Fatal(err)
	}
	git(t, dir, "config", "includeIf.onbranch:never/**.path", "rel.config")
	if err := os.WriteFile(filepath.Join(dir, ".git", "rel.config"), []byte("[filter \"x\"]\n\tsmudge = touch ran\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	for _, at := range []string{dir, sub} {
		if err := checkLocalConfig(context.Background(), at, false); !errors.Is(err, ErrUnsafeConfig) {
			t.Errorf("check at %s: err = %v", at, err)
		}
	}
}
