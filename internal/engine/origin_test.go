package engine

import (
	"bytes"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

// Several processes or goroutines that make the run key at once (bench
// jobs, two scans on first use) all get the same key, and none of them
// reads a key that is only partly written.
func TestRunKeyMadeConcurrentlyIsOneKey(t *testing.T) {
	p := filepath.Join(t.TempDir(), "spackle", "run-key")
	const n = 16
	keys := make([][]byte, n)
	errs := make([]error, n)
	var wg sync.WaitGroup
	for i := range n {
		wg.Add(1)
		go func() {
			defer wg.Done()
			keys[i], errs[i] = loadOrCreateKey(p)
		}()
	}
	wg.Wait()
	for i := range n {
		if errs[i] != nil {
			t.Fatalf("caller %d: %v", i, errs[i])
		}
		if !bytes.Equal(keys[i], keys[0]) {
			t.Fatalf("caller %d got another key", i)
		}
	}
	again, err := loadOrCreateKey(p)
	if err != nil || !bytes.Equal(again, keys[0]) {
		t.Fatalf("the stored key changed: %v", err)
	}
	left, _ := filepath.Glob(filepath.Join(filepath.Dir(p), "run-key-*.tmp"))
	if len(left) != 0 {
		t.Fatalf("temporary key files were left: %v", left)
	}
}

// A key file another process has created but not yet written is waited
// for; one that stays empty is reported, not replaced.
func TestRunKeyBeingWrittenIsWaitedFor(t *testing.T) {
	p := filepath.Join(t.TempDir(), "run-key")
	defer func(d time.Duration) { keyWait = d }(keyWait)
	keyWait = 100 * time.Millisecond
	if err := os.WriteFile(p, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := loadOrCreateKey(p); err == nil {
		t.Fatal("an empty key file was accepted")
	}
	want := bytes.Repeat([]byte{0xab}, 32)
	if err := os.WriteFile(p, []byte("abababababababababababababababababababababababababababababababab\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	k, err := loadOrCreateKey(p)
	if err != nil || !bytes.Equal(k, want) {
		t.Fatalf("key = %x, %v", k, err)
	}
}
