package ledger

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

// The stream is the ledger: the same lines in the same order, with a
// buffer's events arriving when the buffer is committed.
func TestStreamToMatchesTheLedgerFile(t *testing.T) {
	dir := t.TempDir()
	w, err := Create(dir, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Append(0, TypeRunStart, map[string]string{"before": "observing"}); err != nil {
		t.Fatal(err)
	}
	var stream bytes.Buffer
	w.StreamTo(nil) // no writer: nothing changes
	w.StreamTo(&stream)

	buf := w.Buffer()
	first, err := buf.Append(0, TypeIntent, map[string]int{"n": 1})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := buf.Append(first, TypeNote, map[string]int{"n": 2}); err != nil {
		t.Fatal(err)
	}
	if stream.Len() != 0 {
		t.Fatalf("a buffered event reached the stream before its commit: %s", stream.String())
	}
	if _, err := w.Append(0, TypeLead, map[string]int{"n": 3}); err != nil {
		t.Fatal(err)
	}
	if err := w.Commit(buf); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}

	file, err := os.ReadFile(filepath.Join(dir, FileName))
	if err != nil {
		t.Fatal(err)
	}
	// The stream started after the first event.
	_, rest, _ := bytes.Cut(file, []byte("\n"))
	if !bytes.Equal(stream.Bytes(), rest) {
		t.Errorf("stream:\n%s\nledger after the first event:\n%s", stream.String(), rest)
	}
	if n := bytes.Count(stream.Bytes(), []byte("\n")); n != 3 {
		t.Errorf("the stream has %d lines, want 3", n)
	}
}
