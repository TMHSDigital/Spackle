// Package ledger implements the append-only evidence ledger that every run
// writes and every report is rendered from.
//
// The ledger is a JSON Lines file. Each line is one Event. Events are only
// ever appended: nothing in Spackle rewrites or truncates a ledger.
//
// The ledger is hash-chained: every event carries in Prev the SHA-256 of
// the line before it, so an edited, removed or inserted line breaks the
// chain at the next event. Evidence files in the run directory are listed
// with their SHA-256 in evidence events. Verify checks both.
package ledger

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// FileName is the ledger file inside a run directory.
const FileName = "ledger.jsonl"

// SigName is the SSH signature of the ledger file, written next to it when
// signing is on.
const SigName = "ledger.sig"

// Event types. Data shapes are defined by the packages that emit them.
const (
	TypeRunStart     = "run.start"
	TypeMap          = "map"
	TypeLead         = "lead"
	TypeSeeder       = "seeder"
	TypeModelCall    = "model.call"
	TypeToolCall     = "tool.call"
	TypeIntent       = "intent"
	TypeSandboxRun   = "sandbox.run"
	TypeHTTPExchange = "http.exchange"
	// TypeCoverage records what a running-target scan checked, endpoint
	// by endpoint.
	TypeCoverage = "coverage"
	// TypeScopeRule records a decision a scope rule took on a request.
	TypeScopeRule  = "scope.rule"
	TypeFinding    = "finding.upsert"
	TypeVerdict    = "verdict"
	TypeReject     = "draft.reject"
	TypeBudgetSkip = "budget.skip"
	TypeNote       = "note"
	TypeEvidence   = "evidence"
	TypeRunEnd     = "run.end"
)

// Event is one ledger line.
type Event struct {
	Seq int64 `json:"seq"`
	// Prev is the lowercase hex SHA-256 of the previous line exactly as it
	// was written, without its newline; for the first event, the SHA-256
	// of nothing. It is empty in a ledger written before the chain.
	Prev   string          `json:"prev,omitempty"`
	TS     time.Time       `json:"ts"`
	Parent int64           `json:"parent,omitempty"`
	Type   string          `json:"type"`
	Data   json.RawMessage `json:"data"`
}

// Decode unmarshals the event data into v.
func (e Event) Decode(v any) error {
	if err := json.Unmarshal(e.Data, v); err != nil {
		return fmt.Errorf("ledger event %d (%s): %w", e.Seq, e.Type, err)
	}
	return nil
}

// Chain describes the end of a ledger: the hash of its last line, and
// whether its events are chained at all.
type Chain struct {
	// Head is the lowercase hex SHA-256 of the last line, or of nothing
	// for an empty ledger.
	Head string
	// Chained is false for a ledger written before the chain.
	Chained bool
}

// EmptyHash is the SHA-256 of nothing, the Prev of a ledger's first event.
var EmptyHash = hashLine(nil)

func hashLine(line []byte) string {
	sum := sha256.Sum256(line)
	return hex.EncodeToString(sum[:])
}

// Writer appends events to a ledger. It is safe for concurrent use.
type Writer struct {
	mu    sync.Mutex
	f     *os.File
	dir   string
	seq   int64
	clock func() time.Time
	// prev is the hash of the last line written. chained is false when
	// the writer continues a ledger from before the chain, which it keeps
	// unchained: a chain that starts halfway would read as a break.
	prev    string
	chained bool
	// listed holds the evidence files the ledger lists, newest hash per path.
	listed map[string]string
	// buffered marks a writer made by Buffer: its events wait in pending
	// until Commit writes them to the ledger.
	buffered bool
	pending  []pendingEvent
	// observe, when set, gets every line as it is written (see Observe).
	observe func(line []byte)
}

// pendingEvent is an event a buffer holds. Its parent may be provisional.
type pendingEvent struct {
	ts     time.Time
	parent int64
	typ    string
	data   json.RawMessage
}

// Create starts a new ledger in dir, which must not already contain one.
// clock supplies event timestamps; nil means time.Now.
func Create(dir string, clock func() time.Time) (*Writer, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("create run directory %s: %w", dir, err)
	}
	path := filepath.Join(dir, FileName)
	// O_EXCL: a ledger is never overwritten. O_APPEND: every write lands at
	// the end even if something else holds the file open.
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL|os.O_APPEND, 0o600) //nolint:gosec // path is built from the run directory
	if err != nil {
		return nil, fmt.Errorf("create ledger %s: %w", path, err)
	}
	return &Writer{f: f, dir: dir, clock: orNow(clock), prev: EmptyHash, chained: true, listed: map[string]string{}}, nil
}

// Open reopens an existing ledger for appending, continuing its sequence
// and its chain. It is used by commands that add to a finished run, such
// as verify.
func Open(dir string, clock func() time.Time) (*Writer, error) {
	events, chain, err := ReadChain(dir)
	if err != nil {
		return nil, err
	}
	path := filepath.Join(dir, FileName)
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_APPEND, 0o600) //nolint:gosec // path is built from the run directory
	if err != nil {
		return nil, fmt.Errorf("open ledger %s: %w", path, err)
	}
	w := &Writer{f: f, dir: dir, clock: orNow(clock), prev: chain.Head, chained: chain.Chained || len(events) == 0, listed: map[string]string{}}
	if n := len(events); n > 0 {
		w.seq = events[n-1].Seq
	}
	for _, ev := range events {
		if ev.Type != TypeEvidence {
			continue
		}
		var d Evidence
		if ev.Decode(&d) == nil {
			for _, f := range d.Files {
				w.listed[f.Path] = f.SHA256
			}
		}
	}
	return w, nil
}

func orNow(clock func() time.Time) func() time.Time {
	if clock == nil {
		return time.Now
	}
	return clock
}

// Append writes one event and returns its sequence number. parent is the
// sequence number of the event that caused this one, or 0 for none.
func (w *Writer) Append(parent int64, typ string, data any) (int64, error) {
	raw, err := json.Marshal(data)
	if err != nil {
		return 0, fmt.Errorf("encode %s event: %w", typ, err)
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.appendLocked(parent, typ, raw)
}

func (w *Writer) appendLocked(parent int64, typ string, raw json.RawMessage) (int64, error) {
	if w.buffered {
		w.pending = append(w.pending, pendingEvent{ts: w.clock().UTC(), parent: parent, typ: typ, data: raw})
		return -int64(len(w.pending)), nil
	}
	return w.writeLocked(w.clock().UTC(), parent, typ, raw)
}

// writeLocked writes one event at the end of the ledger file.
func (w *Writer) writeLocked(ts time.Time, parent int64, typ string, raw json.RawMessage) (int64, error) {
	if w.f == nil {
		return 0, errors.New("ledger is closed")
	}
	ev := Event{Seq: w.seq + 1, TS: ts, Parent: parent, Type: typ, Data: raw}
	if w.chained {
		ev.Prev = w.prev
	}
	line, err := json.Marshal(ev)
	if err != nil {
		return 0, fmt.Errorf("encode %s event: %w", typ, err)
	}
	// A write that fails part way would leave a partial line, and a
	// ledger with one is rejected as damaged: cut the file back to the
	// last whole line before reporting the error.
	var size int64 = -1
	if fi, serr := w.f.Stat(); serr == nil {
		size = fi.Size()
	}
	if _, err := w.f.Write(append(line, '\n')); err != nil {
		if size >= 0 {
			_ = w.f.Truncate(size)
		}
		return 0, fmt.Errorf("append to ledger: %w", err)
	}
	w.seq = ev.Seq
	w.prev = hashLine(line)
	if w.observe != nil {
		w.observe(line)
	}
	return ev.Seq, nil
}

// Observe has fn called with every event from now on, as the line that was
// written to the ledger, without its newline. It is called after the line
// is in the file and in ledger order, under the writer's lock, so it must
// not call the writer and should return quickly. Events of a buffer reach
// it when the buffer is committed. It is how a caller follows a run live.
func (w *Writer) Observe(fn func(line []byte)) {
	w.mu.Lock()
	w.observe = fn
	w.mu.Unlock()
}

// StreamTo observes the ledger by writing each event to out as one line.
// A nil out does nothing. A failed write is dropped: a reader that went
// away must not stop the run.
func (w *Writer) StreamTo(out io.Writer) {
	if out == nil {
		return
	}
	w.Observe(func(line []byte) {
		buf := make([]byte, 0, len(line)+1)
		_, _ = out.Write(append(append(buf, line...), '\n'))
	})
}

// Buffer returns a writer for work that runs alongside other work: its
// events wait in memory, stamped with the time they happened, until Commit
// writes them to w. Pieces of work committed in a fixed order then leave
// the same ledger whatever order they finished in. The sequence numbers a
// buffer returns are provisional (negative): they are only for use as the
// parent of a later event in the same buffer, and Commit replaces them.
func (w *Writer) Buffer() *Writer {
	return &Writer{clock: w.clock, buffered: true}
}

// Commit appends the events held by buf to the end of w, in the order they
// were written, and empties buf. A provisional parent becomes the sequence
// number its event received.
func (w *Writer) Commit(buf *Writer) error {
	buf.mu.Lock()
	pending := buf.pending
	buf.pending = nil
	buf.mu.Unlock()
	w.mu.Lock()
	defer w.mu.Unlock()
	written := make([]int64, 0, len(pending))
	for _, ev := range pending {
		parent := ev.parent
		if parent < 0 {
			i := -parent - 1
			if i >= int64(len(written)) {
				return fmt.Errorf("commit %s event: its parent %d is not an earlier event of the same buffer", ev.typ, parent)
			}
			parent = written[i]
		}
		seq, err := w.writeLocked(ev.ts, parent, ev.typ, ev.data)
		if err != nil {
			return err
		}
		written = append(written, seq)
	}
	return nil
}

// RecordEvidence appends an evidence event listing every evidence file in
// the run directory that the ledger does not list yet, or lists with
// another hash. It appends nothing when there is no such file, and nothing
// to a ledger from before the chain, or to a buffer. It returns the
// event's sequence number, or 0.
func (w *Writer) RecordEvidence() (int64, error) {
	if w.buffered {
		return 0, nil
	}
	current, err := HashEvidence(w.dir)
	if err != nil {
		return 0, err
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if !w.chained {
		return 0, nil
	}
	var files []EvidenceFile
	for _, path := range sortedKeys(current) {
		if w.listed[path] != current[path] {
			files = append(files, EvidenceFile{Path: path, SHA256: current[path]})
		}
	}
	if len(files) == 0 {
		return 0, nil
	}
	raw, err := json.Marshal(Evidence{Files: files})
	if err != nil {
		return 0, fmt.Errorf("encode %s event: %w", TypeEvidence, err)
	}
	seq, err := w.appendLocked(0, TypeEvidence, raw)
	if err != nil {
		return 0, err
	}
	for _, f := range files {
		w.listed[f.Path] = f.SHA256
	}
	return seq, nil
}

// Close flushes and closes the ledger.
func (w *Writer) Close() error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.f == nil {
		return nil
	}
	err := w.f.Sync()
	if cerr := w.f.Close(); err == nil {
		err = cerr
	}
	w.f = nil
	return err
}

// Read loads every event from the ledger in dir, in order. A malformed or
// out-of-sequence line is an error that names the line, because a damaged
// ledger must not render a report silently. It reads ledgers written
// before the chain as well.
func Read(dir string) ([]Event, error) {
	events, _, err := ReadChain(dir)
	return events, err
}

// ReadChain is Read that also returns the end of the chain. It does not
// check the chain: Verify does.
func ReadChain(dir string) ([]Event, Chain, error) {
	path := filepath.Join(dir, FileName)
	raw, err := os.ReadFile(path) //nolint:gosec // path is built from the run directory
	if err != nil {
		return nil, Chain{}, fmt.Errorf("read ledger %s: %w", path, err)
	}
	var events []Event
	chain := Chain{Head: EmptyHash}
	sc := bufio.NewScanner(bytes.NewReader(raw))
	sc.Buffer(make([]byte, 0, 1<<20), 64<<20)
	lineNo := 0
	for sc.Scan() {
		lineNo++
		line := bytes.TrimSpace(sc.Bytes())
		if len(line) == 0 {
			continue
		}
		var ev Event
		if err := json.Unmarshal(line, &ev); err != nil {
			return nil, Chain{}, fmt.Errorf("ledger %s line %d is not valid JSON (%w): the file is truncated or was edited; re-run the scan to produce a clean ledger", path, lineNo, err)
		}
		if want := int64(len(events) + 1); ev.Seq != want {
			return nil, Chain{}, fmt.Errorf("ledger %s line %d has sequence %d, want %d: events are missing or reordered", path, lineNo, ev.Seq, want)
		}
		events = append(events, ev)
		chain.Head = hashLine(sc.Bytes())
		if ev.Prev != "" {
			chain.Chained = true
		}
	}
	if err := sc.Err(); err != nil {
		return nil, Chain{}, fmt.Errorf("read ledger %s: %w", path, err)
	}
	return events, chain, nil
}
