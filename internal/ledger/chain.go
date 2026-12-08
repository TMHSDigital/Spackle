package ledger

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// Kinds of chain break that Verify reports.
const (
	// BreakEvent: an event's prev is not the hash of the line before it.
	BreakEvent = "event"
	// BreakMalformed: a line is not a valid event.
	BreakMalformed = "malformed"
	// BreakChanged: a listed evidence file has another hash.
	BreakChanged = "changed"
	// BreakMissing: a listed evidence file is gone.
	BreakMissing = "missing"
	// BreakHead: the ledger does not reach a chain head recorded elsewhere,
	// such as in a rendered report. Verify does not report it; callers
	// that compare a recorded head with Heads do.
	BreakHead = "head"
)

// Break is the first place where a ledger or its evidence no longer matches.
type Break struct {
	Kind string `json:"kind"`
	// Line is the ledger line (counted from 1) of the event or line at
	// fault, for an event or malformed break.
	Line int `json:"line,omitempty"`
	// Seq and Type name the event whose prev does not match, or the
	// evidence event that lists a changed or missing file.
	Seq  int64  `json:"seq,omitempty"`
	Type string `json:"type,omitempty"`
	// EditedSeq is the event whose line was edited, when it can be told:
	// the one just before an event whose prev does not match.
	EditedSeq int64 `json:"edited_seq,omitempty"`
	// Path is the evidence file, for a changed or missing file.
	Path    string `json:"path,omitempty"`
	Message string `json:"message"`
}

// Result is what Verify found.
type Result struct {
	// Chained is false for a ledger written before the chain; nothing else
	// is checked then.
	Chained       bool   `json:"chained"`
	Events        int    `json:"events"`
	EvidenceFiles int    `json:"evidence_files"`
	Head          string `json:"head"`
	Break         *Break `json:"break,omitempty"`
	// Unlisted holds files in the run directory that no evidence event
	// lists, such as the output of a run that was interrupted. They are
	// not a break: nothing claimed them.
	Unlisted []string `json:"unlisted"`
	// Heads holds the hash of every line, in order: Heads[i] is the chain
	// head as it was after line i+1 was written.
	Heads []string `json:"-"`
}

// Intact reports whether the ledger is chained and nothing is broken.
func (r Result) Intact() bool { return r.Chained && r.Break == nil }

// Verify walks the raw lines of the ledger in dir, checks the prev of
// every event, then the hash of every listed evidence file, and returns
// the first break. An error means the ledger could not be read at all.
func Verify(dir string) (Result, error) {
	path := filepath.Join(dir, FileName)
	raw, err := os.ReadFile(path) //nolint:gosec // path is built from the run directory
	if err != nil {
		return Result{}, fmt.Errorf("read ledger %s: %w", path, err)
	}
	lines := bytes.Split(raw, []byte("\n"))
	if len(lines[len(lines)-1]) == 0 {
		lines = lines[:len(lines)-1]
	}
	res := Result{Events: len(lines), Head: EmptyHash, Unlisted: []string{}}
	for _, line := range lines {
		res.Heads = append(res.Heads, hashLine(line))
	}
	if n := len(lines); n > 0 {
		res.Head = res.Heads[n-1]
	}
	for _, line := range lines {
		var ev struct {
			Prev string `json:"prev"`
		}
		if json.Unmarshal(line, &ev) == nil && ev.Prev != "" {
			res.Chained = true
			break
		}
	}
	if !res.Chained {
		return res, nil
	}

	listed := map[string]string{}
	listedBy := map[string]Event{}
	prev, prevSeq, prevType := EmptyHash, int64(0), ""
	for i, line := range lines {
		lineNo := i + 1
		var ev Event
		if len(bytes.TrimSpace(line)) == 0 || json.Unmarshal(line, &ev) != nil {
			after := "it is the first line"
			if prevSeq > 0 {
				after = fmt.Sprintf("the last valid event before it is seq %d (%s)", prevSeq, prevType)
			}
			res.Break = &Break{Kind: BreakMalformed, Line: lineNo, Message: fmt.Sprintf("ledger line %d is not a valid event, so it was edited or damaged; %s", lineNo, after)}
			return res, nil
		}
		if ev.Prev != prev {
			b := &Break{Kind: BreakEvent, Line: lineNo, Seq: ev.Seq, Type: ev.Type}
			switch {
			case i == 0:
				b.Message = fmt.Sprintf("event seq %d (%s) on the first line does not start the chain: the events before it were removed, or its prev was edited", ev.Seq, ev.Type)
			case ev.Seq != prevSeq+1:
				b.Message = fmt.Sprintf("event seq %d (%s) does not follow the line before it, seq %d (%s): events between them were removed, or lines were reordered or inserted", ev.Seq, ev.Type, prevSeq, prevType)
			default:
				b.EditedSeq = prevSeq
				b.Message = fmt.Sprintf("event seq %d (%s) does not follow the line before it: the line of event seq %d (%s) was edited, or the prev of seq %d was", ev.Seq, ev.Type, prevSeq, prevType, ev.Seq)
			}
			res.Break = b
			return res, nil
		}
		if want := int64(lineNo); ev.Seq != want {
			res.Break = &Break{Kind: BreakEvent, Line: lineNo, Seq: ev.Seq, Type: ev.Type,
				Message: fmt.Sprintf("ledger line %d holds event seq %d, want %d: the sequence was rewritten", lineNo, ev.Seq, want)}
			return res, nil
		}
		if ev.Type == TypeEvidence {
			var d Evidence
			if err := json.Unmarshal(ev.Data, &d); err != nil {
				res.Break = &Break{Kind: BreakMalformed, Line: lineNo, Seq: ev.Seq, Type: ev.Type,
					Message: fmt.Sprintf("evidence event seq %d does not list files in the expected form: %v", ev.Seq, err)}
				return res, nil
			}
			for _, f := range d.Files {
				listed[f.Path] = f.SHA256
				listedBy[f.Path] = ev
			}
		}
		prev, prevSeq, prevType = hashLine(line), ev.Seq, ev.Type
	}
	res.EvidenceFiles = len(listed)

	for _, rel := range sortedKeys(listed) {
		ev := listedBy[rel]
		brk := func(kind, msg string) {
			res.Break = &Break{Kind: kind, Seq: ev.Seq, Type: ev.Type, Path: rel, Message: msg}
		}
		if !filepath.IsLocal(filepath.FromSlash(rel)) || !evidential(rel) {
			brk(BreakChanged, fmt.Sprintf("evidence event seq %d lists %q, which is not an evidence file of the run directory", ev.Seq, rel))
			return res, nil
		}
		sum, err := hashFile(filepath.Join(dir, filepath.FromSlash(rel)))
		switch {
		case errors.Is(err, fs.ErrNotExist):
			brk(BreakMissing, fmt.Sprintf("evidence file %s, listed by event seq %d, is missing", rel, ev.Seq))
			return res, nil
		case err != nil:
			brk(BreakChanged, fmt.Sprintf("evidence file %s, listed by event seq %d, cannot be read: %v", rel, ev.Seq, err))
			return res, nil
		case sum != listed[rel]:
			brk(BreakChanged, fmt.Sprintf("evidence file %s does not match the hash event seq %d lists: it was edited after it was recorded", rel, ev.Seq))
			return res, nil
		}
	}
	current, err := HashEvidence(dir)
	if err != nil {
		return res, err
	}
	for _, rel := range sortedKeys(current) {
		if _, ok := listed[rel]; !ok {
			res.Unlisted = append(res.Unlisted, rel)
		}
	}
	return res, nil
}

// HashEvidence returns the SHA-256 of every evidence file in the run
// directory dir, by its forward-slash path relative to dir.
func HashEvidence(dir string) (map[string]string, error) {
	out := map[string]string{}
	err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if !d.Type().IsRegular() {
			return nil
		}
		rel, err := filepath.Rel(dir, p)
		if err != nil {
			return err
		}
		rel = filepath.ToSlash(rel)
		if !evidential(rel) {
			return nil
		}
		sum, err := hashFile(p)
		if err != nil {
			return err
		}
		out[rel] = sum
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("hash the evidence of %s: %w", dir, err)
	}
	return out, nil
}

// evidential reports whether a file of the run directory is evidence the
// ledger lists. The ledger and its signature are not, and neither are the
// files that are rebuilt from the ledger whenever the run is rendered: the
// reports (covered by their signatures instead), the run summary, and each
// finding's finding.json, fix.patch and review.md. The names follow the
// layout in internal/report (layout.go and summary.go).
func evidential(rel string) bool {
	switch rel {
	case FileName, SigName, "summary.json":
		return false
	}
	if strings.HasPrefix(rel, "reports/") {
		return false
	}
	if parts := strings.Split(rel, "/"); len(parts) == 3 && parts[0] == "findings" {
		switch parts[2] {
		case "finding.json", "fix.patch", "review.md":
			return false
		}
	}
	return true
}

func hashFile(path string) (string, error) {
	f, err := os.Open(path) //nolint:gosec // a file of the run directory
	if err != nil {
		return "", err
	}
	defer func() { _ = f.Close() }()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func sortedKeys(m map[string]string) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}
