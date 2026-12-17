package pwaudit

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

func randomHashes(t *testing.T, n int) []string {
	t.Helper()
	out := make([]string, n)
	for i := range out {
		var b [16]byte
		if _, err := rand.Read(b[:]); err != nil {
			t.Fatal(err)
		}
		out[i] = strings.ToUpper(hex.EncodeToString(b[:]))
	}
	return out
}

func writeHIBP(t *testing.T, hashes []string) string {
	t.Helper()
	var b strings.Builder
	for i, h := range hashes {
		fmt.Fprintf(&b, "%s:%d\r\n", h, len(hashes)-i)
	}
	p := filepath.Join(t.TempDir(), "pwned.txt")
	if err := os.WriteFile(p, []byte(b.String()), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// The lookup is a binary search, so a list ordered by prevalence would
// miss hashes it holds and report them as not breached. It is refused.
func TestBreachedFileMustBeSortedByHash(t *testing.T) {
	hashes := randomHashes(t, 5000)
	target := hashes[2500]
	var a Account
	if _, err := hex.Decode(a.nt[:], []byte(target)); err != nil {
		t.Fatal(err)
	}
	a.Name = "pat"
	if _, err := searchBreached(writeHIBP(t, hashes), []Account{a}); err == nil || !strings.Contains(err.Error(), "not sorted by hash") {
		t.Fatalf("an unsorted file: err = %v, want a refusal", err)
	}
	sort.Strings(hashes)
	got, err := searchBreached(writeHIBP(t, hashes), []Account{a})
	if err != nil || len(got) != 1 {
		t.Fatalf("sorted file: %v, %v", got, err)
	}
}

// Sampling at open can miss a file that is sorted but for a few lines; the
// search itself notices a key out of order where it looks.
func TestBreachedSearchNoticesKeysOutOfOrder(t *testing.T) {
	hashes := randomHashes(t, 4096)
	sort.Strings(hashes)
	mid := len(hashes) / 2
	hashes[mid], hashes[mid+1] = hashes[mid+1], hashes[mid]
	var a Account
	if _, err := hex.Decode(a.nt[:], []byte(hashes[mid])); err != nil {
		t.Fatal(err)
	}
	f, err := os.Open(writeHIBP(t, hashes))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	fi, _ := f.Stat()
	_, err = sortedContains(f, fi.Size(), hashes[mid+1])
	_, err2 := sortedContains(f, fi.Size(), hashes[mid])
	if err == nil && err2 == nil {
		t.Fatal("two swapped neighbors were searched for without an error")
	}
}
