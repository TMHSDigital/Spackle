package redact

import (
	"fmt"
	"testing"
)

// withMaxRemembered lowers the bound on remembered values for one test.
func withMaxRemembered(t *testing.T, n int) {
	t.Helper()
	old := maxRemembered
	maxRemembered = n
	t.Cleanup(func() { maxRemembered = old })
}

func countIn(file, text string) int { return len(MatchesIn(file, text)) }

// Past the bound the oldest file is forgotten: its values stop matching,
// in every text and under its alias, while a value it shared with a newer
// file is still redacted (#202).
func TestRememberedEvictsOldestFile(t *testing.T) {
	withFreshRemembered(t)
	withMaxRemembered(t, 8)

	const (
		oldToken = "zq7x9w2k4m1pold"   // token-like: hidden everywhere
		oldPlain = "correct-horse-pw"  // not token-like: hidden in its file only
		shared   = "zq7x9w2k4m1pshare" // token-like, held by both files
	)
	Remember("old.env", oldToken)
	Remember("old.env", oldPlain)
	Remember("old.env", shared)
	Alias("old.env", "link.env")
	Remember("new.env", shared)

	if countIn("", "x "+oldToken+" y") != 1 || countIn("old.env", oldPlain) != 1 || countIn("link.env", oldPlain) != 1 {
		t.Fatal("the old file's values are not redacted before the bound is reached")
	}

	// Four values are held (three in old.env, one in new.env). Each value
	// added to new.env at the bound forgets old.env first.
	for i := range 5 {
		Remember("new.env", fmt.Sprintf("zq7x9w2k4m1pnew%02d", i))
	}

	if _, ok := remembered.files["old.env"]; ok {
		t.Fatal("old.env is still remembered past the bound")
	}
	if n := countIn("", "x "+oldToken+" y"); n != 0 {
		t.Errorf("a token-like value of the forgotten file still matches %d times", n)
	}
	if n := countIn("old.env", oldPlain); n != 0 {
		t.Errorf("a value of the forgotten file still matches in that file %d times", n)
	}
	if n := countIn("link.env", oldPlain); n != 0 {
		t.Errorf("a value of the forgotten file still matches under its alias %d times", n)
	}
	if n := countIn("", "x "+shared+" y"); n != 1 {
		t.Errorf("a value shared with a newer file matches %d times, want 1", n)
	}
	if got := remembered.global[shared]; got != 1 {
		t.Errorf("reference count of the shared value = %d, want 1", got)
	}
	for i := range 5 {
		if v := fmt.Sprintf("zq7x9w2k4m1pnew%02d", i); countIn("", v) != 1 {
			t.Errorf("value %s of the newer file is not redacted", v)
		}
	}
	if remembered.n != 6 {
		t.Errorf("remembered.n = %d, want 6 (the values of new.env)", remembered.n)
	}
}

// A single file holding more values than the bound evicts nothing: there is
// no older file to forget, and its own values must stay hidden.
func TestRememberedSingleFileOverBoundKeepsValues(t *testing.T) {
	withFreshRemembered(t)
	withMaxRemembered(t, 8)

	var values []string
	for i := range 20 {
		v := fmt.Sprintf("zq7x9w2k4m1pone%02d", i)
		values = append(values, v)
		Remember("one.env", v)
	}
	if remembered.n != len(values) {
		t.Fatalf("remembered.n = %d, want %d", remembered.n, len(values))
	}
	for _, v := range values {
		if countIn("", "x "+v+" y") != 1 {
			t.Errorf("value %s was evicted from the only file", v)
		}
	}
}
