package gitx

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

// When git cannot list a repository's configuration (a git too old for
// the options the check uses, or a configuration it cannot parse), the
// repository is refused: its configuration was not checked.
func TestUnlistableConfigIsRefused(t *testing.T) {
	dir := newRepo(t)
	writeFile(t, dir, ".gitattributes", "* filter=x\n")
	commit(t, dir, "attributes")
	marker := filepath.ToSlash(filepath.Join(t.TempDir(), "ran"))
	git(t, dir, "config", "filter.x.clean", "touch '"+marker+"'")
	writeFile(t, dir, "a.txt", "two\n")

	saved := configListArgs
	t.Cleanup(func() { configListArgs = saved })
	// The error an old git gives for --show-scope.
	configListArgs = []string{"config", "--list", "--no-such-option-in-this-git"}

	_, err := IsClean(context.Background(), dir)
	if !errors.Is(err, ErrUnsafeConfig) || !errors.Is(err, ErrNotRepo) {
		t.Fatalf("err = %v", err)
	}
	if _, serr := os.Stat(marker); serr == nil {
		t.Fatal("git ran on a repository whose configuration was not checked")
	}
	// Outside a repository the command itself still says so. The ceiling
	// keeps git from finding a repository above the temporary directory.
	outside := t.TempDir()
	t.Setenv("GIT_CEILING_DIRECTORIES", filepath.Dir(outside))
	if _, err := HeadSHA(context.Background(), outside); !errors.Is(err, ErrNotRepo) || errors.Is(err, ErrUnsafeConfig) {
		t.Fatalf("outside a repository: err = %v", err)
	}
}

func TestVersionAtLeast(t *testing.T) {
	for _, c := range []struct {
		v, floor string
		want     bool
	}{{"2.46.0", "2.26", true}, {"2.26", "2.26", true}, {"2.25.4", "2.26", false}, {"1.9", "2.26", false}, {"3.0", "2.26", true}, {"", "2.26", false}} {
		if got := VersionAtLeast(c.v, c.floor); got != c.want {
			t.Errorf("VersionAtLeast(%q, %q) = %v", c.v, c.floor, got)
		}
	}
	if v := Version(context.Background()); Available() && v == "" {
		t.Error("the installed git's version was not read")
	}
}
