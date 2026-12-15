package gitx

import (
	"context"
	"errors"
	"testing"
)

// A partial clone fetches missing objects on demand unless git can be told
// not to. When the installed git cannot, the repository is refused; when
// it can, the repository is checked as usual.
func TestPartialCloneNeedsGitThatFetchesNothingOnDemand(t *testing.T) {
	dir := newRepo(t)
	git(t, dir, "config", "remote.origin.url", "https://example.invalid/r.git")
	git(t, dir, "config", "remote.origin.promisor", "true")
	saved := canDisableLazyFetch
	t.Cleanup(func() { canDisableLazyFetch = saved })

	canDisableLazyFetch = func(context.Context) bool { return false }
	if err := checkLocalConfig(context.Background(), dir, false); !errors.Is(err, ErrUnsafeConfig) {
		t.Fatalf("git without the option: err = %v", err)
	}
	canDisableLazyFetch = func(context.Context) bool { return true }
	if err := checkLocalConfig(context.Background(), dir, false); err != nil {
		t.Fatalf("git with the option: err = %v", err)
	}
	// A repository that is not a partial clone never needs the option.
	plain := newRepo(t)
	canDisableLazyFetch = func(context.Context) bool { return false }
	if err := checkLocalConfig(context.Background(), plain, false); err != nil {
		t.Fatalf("plain repository: err = %v", err)
	}
	// The same in a file the configuration includes under a condition that
	// does not hold now.
	inc := newRepo(t)
	git(t, inc, "config", "includeIf.onbranch:never/**.path", "later.config")
	writeFile(t, inc, ".git/later.config", "[remote \"origin\"]\n\tpromisor = true\n")
	if err := checkLocalConfig(context.Background(), inc, false); !errors.Is(err, ErrUnsafeConfig) {
		t.Fatalf("included file, git without the option: err = %v", err)
	}
	// The installed git (2.46 or later in CI) has it.
	if Available() && !saved(context.Background()) {
		t.Logf("installed git %s cannot turn lazy fetching off", Version(context.Background()))
	}
}
