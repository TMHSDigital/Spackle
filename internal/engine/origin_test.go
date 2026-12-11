package engine

import (
	"bytes"
	"context"
	"github.com/TMHSDigital/spackle/internal/finding"
	"github.com/TMHSDigital/spackle/internal/seed"
	"os"
	"path/filepath"
	"strings"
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

// A run key that cannot be kept does not stop the scan: the run has no
// origin mark, the progress says so, and verify refuses the run.
func TestRunWithoutAWritableConfigDir(t *testing.T) {
	blocker := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(blocker, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	bad := filepath.Join(blocker, "config")
	for _, k := range []string{"APPDATA", "XDG_CONFIG_HOME", "HOME"} {
		t.Setenv(k, bad)
	}
	o := opts(t, fakeSeeder{name: "fake", leads: []seed.Lead{sqlLead()}})
	var progress strings.Builder
	o.Progress = &progress
	res, err := Run(context.Background(), o)
	if err != nil {
		t.Fatalf("the scan stopped: %v", err)
	}
	if !strings.Contains(progress.String(), "no origin mark") {
		t.Fatalf("progress:\n%s", progress.String())
	}
	if _, err := os.Stat(filepath.Join(RunsDir(o.Config.StateDir), res.RunID, originFile)); !os.IsNotExist(err) {
		t.Fatalf("origin file: %v", err)
	}
}

// A rescan and an earlier dismissal find a finding by either form of its
// fingerprint, so runs stored before 0.4.1 keep working with newer ones.
func TestPriorFingerprintsInRetestAndDismissals(t *testing.T) {
	stored := finding.Finding{ID: "SPK-00000001", Class: "hardcoded-secret", Fingerprint: "oldform"}
	rs := rescanResult{runID: "r2", ids: map[string]bool{}, fps: map[string]bool{"hardcoded-secret\x00newform": true, "hardcoded-secret\x00oldform": true}}
	if o, decided := judgeRescan(stored, rs, false); !decided || !o.Reproduces {
		t.Fatalf("a stored finding with the prior form was not found again: %+v", o)
	}
	r := &runner{earlier: map[string]earlierDismissal{"oldform": {runID: "r1", reason: "test fixture"}}}
	current := finding.Finding{Class: "hardcoded-secret", Fingerprint: "newform", PriorFingerprints: []string{"oldform"}}
	if d, ok := r.dismissalFor(current); !ok || d.runID != "r1" {
		t.Fatalf("the earlier dismissal was not found by the prior form: %+v %v", d, ok)
	}
}
