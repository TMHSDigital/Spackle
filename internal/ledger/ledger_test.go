package ledger

import (
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func fixedClock() func() time.Time {
	t := time.Date(2026, 11, 22, 12, 0, 0, 0, time.UTC)
	return func() time.Time {
		t = t.Add(time.Second)
		return t
	}
}

func TestAppendAndReadRoundTrip(t *testing.T) {
	dir := t.TempDir()
	w, err := Create(dir, fixedClock())
	if err != nil {
		t.Fatal(err)
	}
	s1, err := w.Append(0, TypeRunStart, map[string]string{"target": "./app"})
	if err != nil {
		t.Fatal(err)
	}
	s2, err := w.Append(s1, TypeLead, map[string]int{"line": 7})
	if err != nil {
		t.Fatal(err)
	}
	if s1 != 1 || s2 != 2 {
		t.Fatalf("seq = %d, %d; want 1, 2", s1, s2)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}

	events, err := Read(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(events) != 2 || events[1].Parent != 1 || events[1].Type != TypeLead {
		t.Fatalf("events = %+v", events)
	}
	var data map[string]int
	if err := events[1].Decode(&data); err != nil || data["line"] != 7 {
		t.Fatalf("decode: %v %v", data, err)
	}
	if got := events[0].TS.Format(time.RFC3339); got != "2026-11-22T12:00:01Z" {
		t.Fatalf("timestamp = %s", got)
	}
}

func TestDeterministicBytesWithInjectedClock(t *testing.T) {
	write := func() []byte {
		dir := t.TempDir()
		w, err := Create(dir, fixedClock())
		if err != nil {
			t.Fatal(err)
		}
		for i := 0; i < 3; i++ {
			if _, err := w.Append(0, TypeNote, map[string]any{"b": 2, "a": i}); err != nil {
				t.Fatal(err)
			}
		}
		_ = w.Close()
		b, err := os.ReadFile(filepath.Join(dir, FileName))
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	if a, b := write(), write(); string(a) != string(b) {
		t.Fatalf("ledger bytes differ between identical runs:\n%s\n%s", a, b)
	}
}

func TestCreateRefusesToOverwrite(t *testing.T) {
	dir := t.TempDir()
	w, err := Create(dir, nil)
	if err != nil {
		t.Fatal(err)
	}
	_ = w.Close()
	if _, err := Create(dir, nil); err == nil {
		t.Fatal("Create over an existing ledger must fail")
	}
}

func TestOpenContinuesSequence(t *testing.T) {
	dir := t.TempDir()
	w, _ := Create(dir, nil)
	_, _ = w.Append(0, TypeNote, "one")
	_ = w.Close()
	w2, err := Open(dir, nil)
	if err != nil {
		t.Fatal(err)
	}
	seq, err := w2.Append(0, TypeNote, "two")
	_ = w2.Close()
	if err != nil || seq != 2 {
		t.Fatalf("seq=%d err=%v", seq, err)
	}
}

func TestReadReportsTruncatedLine(t *testing.T) {
	dir := t.TempDir()
	w, _ := Create(dir, nil)
	_, _ = w.Append(0, TypeNote, "ok")
	_ = w.Close()
	path := filepath.Join(dir, FileName)
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = f.WriteString(`{"seq":2,"ts":"2026-11-22T12:00:00Z","type":"no`)
	_ = f.Close()

	_, err = Read(dir)
	if err == nil || !strings.Contains(err.Error(), "line 2") || !strings.Contains(err.Error(), "re-run") {
		t.Fatalf("want an error naming line 2 and a next step, got %v", err)
	}
}

func TestReadDetectsMissingEvent(t *testing.T) {
	dir := t.TempDir()
	body := `{"seq":1,"ts":"2026-11-22T12:00:00Z","type":"note","data":1}` + "\n" +
		`{"seq":3,"ts":"2026-11-22T12:00:01Z","type":"note","data":2}` + "\n"
	if err := os.WriteFile(filepath.Join(dir, FileName), []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Read(dir); err == nil || !strings.Contains(err.Error(), "sequence 3, want 2") {
		t.Fatalf("got %v", err)
	}
}

func TestReadToleratesCRLF(t *testing.T) {
	dir := t.TempDir()
	body := `{"seq":1,"ts":"2026-11-22T12:00:00Z","type":"note","data":1}` + "\r\n"
	if err := os.WriteFile(filepath.Join(dir, FileName), []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	if events, err := Read(dir); err != nil || len(events) != 1 {
		t.Fatalf("events=%v err=%v", events, err)
	}
}

func TestConcurrentAppendKeepsSequenceDense(t *testing.T) {
	dir := t.TempDir()
	w, _ := Create(dir, nil)
	var wg sync.WaitGroup
	for i := 0; i < 50; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := w.Append(0, TypeNote, i); err != nil {
				t.Error(err)
			}
		}()
	}
	wg.Wait()
	_ = w.Close()
	events, err := Read(dir)
	if err != nil || len(events) != 50 {
		t.Fatalf("len=%d err=%v", len(events), err)
	}
}

func TestAppendAfterCloseFails(t *testing.T) {
	w, _ := Create(t.TempDir(), nil)
	_ = w.Close()
	if _, err := w.Append(0, TypeNote, 1); err == nil {
		t.Fatal("Append after Close must fail")
	}
}

// Work that runs alongside other work writes to a buffer, and the buffers
// are committed in a fixed order. The ledger then reads as if the work had
// run one piece after another: each buffer's events are contiguous, every
// provisional parent points at its event's real number, and the chain holds.
func TestBuffersCommitInOrderWithRealParents(t *testing.T) {
	dir := t.TempDir()
	w, err := Create(dir, fixedClock())
	if err != nil {
		t.Fatal(err)
	}
	root, err := w.Append(0, TypeRunStart, map[string]string{})
	if err != nil {
		t.Fatal(err)
	}
	a, b := w.Buffer(), w.Buffer()
	// b is written first, as a worker that finished first would.
	bCall, _ := b.Append(root, TypeModelCall, map[string]string{"who": "b"})
	if _, err := b.Append(bCall, TypeToolCall, map[string]string{"who": "b"}); err != nil {
		t.Fatal(err)
	}
	aCall, _ := a.Append(root, TypeModelCall, map[string]string{"who": "a"})
	if aCall >= 0 {
		t.Fatalf("a buffered event got the real-looking sequence %d", aCall)
	}
	if _, err := a.Append(aCall, TypeToolCall, map[string]string{"who": "a"}); err != nil {
		t.Fatal(err)
	}
	if seq, err := a.RecordEvidence(); seq != 0 || err != nil {
		t.Fatalf("a buffer recorded evidence: %d %v", seq, err)
	}
	for _, buf := range []*Writer{a, b} {
		if err := w.Commit(buf); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Commit(a); err != nil {
		t.Fatalf("committing an emptied buffer: %v", err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	events, err := Read(dir)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, ev := range events[1:] {
		var d map[string]string
		_ = ev.Decode(&d)
		got = append(got, d["who"]+" "+ev.Type)
	}
	if want := "a model.call|a tool.call|b model.call|b tool.call"; strings.Join(got, "|") != want {
		t.Fatalf("order = %q, want %q", strings.Join(got, "|"), want)
	}
	if events[1].Parent != root || events[2].Parent != events[1].Seq || events[3].Parent != root || events[4].Parent != events[3].Seq {
		t.Fatalf("parents = %d %d %d %d", events[1].Parent, events[2].Parent, events[3].Parent, events[4].Parent)
	}
	if rep, err := Verify(dir); err != nil || !rep.Intact() {
		t.Fatalf("the chain does not hold: %+v %v", rep, err)
	}
}

func TestBufferIsSafeForConcurrentUse(t *testing.T) {
	dir := t.TempDir()
	w, err := Create(dir, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = w.Close() }()
	bufs := make([]*Writer, 8)
	var wg sync.WaitGroup
	for i := range bufs {
		bufs[i] = w.Buffer()
		wg.Add(1)
		go func(buf *Writer) {
			defer wg.Done()
			parent := int64(0)
			for range 20 {
				parent, _ = buf.Append(parent, TypeNote, "x")
			}
		}(bufs[i])
	}
	wg.Wait()
	for _, buf := range bufs {
		if err := w.Commit(buf); err != nil {
			t.Fatal(err)
		}
	}
	events, err := Read(dir)
	if err != nil || len(events) != 160 {
		t.Fatalf("%d events, %v", len(events), err)
	}
}
