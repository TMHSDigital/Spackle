package main

import (
	"path/filepath"
	"testing"
	"time"
)

func TestSafeJoinKeepsNamesInsideTheRoot(t *testing.T) {
	root := t.TempDir()
	got, err := safeJoin(root, "reports/q1.txt")
	if err != nil || got != filepath.Join(root, "reports", "q1.txt") {
		t.Fatalf("safeJoin = %q, %v", got, err)
	}
	for _, bad := range []string{"../secret.txt", "a/../../b", ".."} {
		if _, err := safeJoin(root, bad); err == nil {
			t.Errorf("safeJoin accepted %q", bad)
		}
	}
}

func TestIssuedTokenParses(t *testing.T) {
	c, err := parseToken("Bearer " + issueToken("alice", time.Minute))
	if err != nil || c.Sub != "alice" {
		t.Fatalf("parseToken = %+v, %v", c, err)
	}
}
