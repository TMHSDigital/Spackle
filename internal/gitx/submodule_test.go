package gitx

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// A populated submodule keeps its own configuration, which the check of the
// top repository's configuration does not read. Reading the work tree of
// the top repository must not start any program that configuration names.
func TestWorkTreeReadsLeaveSubmodulesAlone(t *testing.T) {
	top := newRepo(t)
	sub := filepath.Join(top, "sub")
	if err := os.MkdirAll(sub, 0o755); err != nil {
		t.Fatal(err)
	}
	git(t, sub, "init", "-q", "-b", "main")
	writeFile(t, sub, ".gitattributes", "* filter=x\n")
	writeFile(t, sub, "f.txt", "data\n")
	commit(t, sub, "sub")
	marker := filepath.ToSlash(filepath.Join(t.TempDir(), "ran"))
	git(t, sub, "config", "filter.x.clean", "touch '"+marker+"'")
	commit(t, top, "add the submodule")
	// A later, different file in the submodule: git re-reads it through
	// the clean filter when it looks at the submodule's work tree.
	time.Sleep(1100 * time.Millisecond)
	writeFile(t, sub, "f.txt", "datb\n")
	writeFile(t, top, "a.txt", "two\n")

	ctx := context.Background()
	calls := map[string]func() error{
		"Status":        func() error { _, err := Status(ctx, top); return err },
		"IsCleanExcept": func() error { _, err := IsCleanExcept(ctx, top, ".spackle"); return err },
		"Dirty":         func() error { _, err := Dirty(ctx, top, "sub", "a.txt"); return err },
		"ChangedUncommitted": func() error {
			_, err := ChangedUncommitted(ctx, top)
			return err
		},
		"UnstagedFiles": func() error { _, err := UnstagedFiles(ctx, top); return err },
		"ChangedSince":  func() error { _, err := ChangedSince(ctx, top, "HEAD"); return err },
		"ChangedLinesSince": func() error {
			_, err := ChangedLinesSince(ctx, top, "HEAD")
			return err
		},
		"ChangedLinesUncommitted": func() error {
			_, err := ChangedLinesUncommitted(ctx, top)
			return err
		},
		"StagedReadableInPlace": func() error {
			_, err := StagedReadableInPlace(ctx, top, nil)
			return err
		},
	}
	for name, call := range calls {
		if err := call(); err != nil {
			t.Errorf("%s: %v", name, err)
		}
		if _, err := os.Stat(marker); err == nil {
			t.Fatalf("%s started a program from the submodule's configuration", name)
		}
	}
	// The top repository's own change is still seen.
	if clean, err := IsCleanExcept(ctx, top, ".spackle"); err != nil || clean {
		t.Errorf("IsCleanExcept = %v, %v; the edit of a.txt was missed", clean, err)
	}
}
