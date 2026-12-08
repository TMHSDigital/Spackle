package ledger

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// chainedRun writes a run directory with a chained ledger of five events,
// two evidence files listed in an evidence event before run.end, and a
// report and summary that are not evidence.
func chainedRun(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	w, err := Create(dir, fixedClock())
	if err != nil {
		t.Fatal(err)
	}
	mustAppend := func(typ string, data any) {
		t.Helper()
		if _, err := w.Append(0, typ, data); err != nil {
			t.Fatal(err)
		}
	}
	mustAppend(TypeRunStart, RunStart{RunID: "r1"})
	mustAppend(TypeLead, map[string]int{"line": 7})
	writeFile(t, dir, "origin", "mark\n")
	writeFile(t, dir, "findings/SPK-00000001/evidence/01-prove.txt", "exit code: 0\n")
	mustAppend(TypeNote, map[string]string{"text": "x"})
	if seq, err := w.RecordEvidence(); err != nil || seq != 4 {
		t.Fatalf("RecordEvidence = %d, %v; want 4", seq, err)
	}
	mustAppend(TypeRunEnd, RunEnd{Outcome: OutcomeCompleted})
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	// Rebuilt from the ledger, so not evidence.
	writeFile(t, dir, "reports/report.md", "# report\n")
	writeFile(t, dir, "summary.json", "{}\n")
	writeFile(t, dir, "findings/SPK-00000001/finding.json", "{}\n")
	return dir
}

func writeFile(t *testing.T, dir, rel, content string) {
	t.Helper()
	p := filepath.Join(dir, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

func ledgerLines(t *testing.T, dir string) [][]byte {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(dir, FileName))
	if err != nil {
		t.Fatal(err)
	}
	return bytes.Split(bytes.TrimSuffix(raw, []byte("\n")), []byte("\n"))
}

func writeLines(t *testing.T, dir string, lines [][]byte) {
	t.Helper()
	raw := append(bytes.Join(lines, []byte("\n")), '\n')
	if err := os.WriteFile(filepath.Join(dir, FileName), raw, 0o600); err != nil {
		t.Fatal(err)
	}
}

func mustVerify(t *testing.T, dir string) Result {
	t.Helper()
	res, err := Verify(dir)
	if err != nil {
		t.Fatal(err)
	}
	return res
}

func TestChainLinksEveryLine(t *testing.T) {
	dir := chainedRun(t)
	lines := ledgerLines(t, dir)
	prev := sha256.Sum256(nil)
	want := hex.EncodeToString(prev[:])
	for i, line := range lines {
		var ev Event
		if err := json.Unmarshal(line, &ev); err != nil {
			t.Fatal(err)
		}
		if ev.Prev != want {
			t.Fatalf("line %d prev = %s, want %s", i+1, ev.Prev, want)
		}
		sum := sha256.Sum256(line)
		want = hex.EncodeToString(sum[:])
	}
	res := mustVerify(t, dir)
	if !res.Intact() || res.Events != 5 || res.EvidenceFiles != 2 || res.Head != want {
		t.Fatalf("Verify = %+v, want intact, 5 events, 2 files, head %s", res, want)
	}
	if len(res.Unlisted) != 0 {
		t.Fatalf("unlisted = %v, want none: reports, summary and finding.json are not evidence", res.Unlisted)
	}
	_, chain, err := ReadChain(dir)
	if err != nil || chain.Head != want || !chain.Chained {
		t.Fatalf("ReadChain = %+v, %v", chain, err)
	}
}

func TestVerifyNamesEveryEditedLine(t *testing.T) {
	// The last line has no successor to carry its hash: the head printed
	// in reports and the ledger signature pin it instead.
	for i := 0; i < 4; i++ {
		orig := chainedRun(t)
		lines := ledgerLines(t, orig)
		var ev Event
		if err := json.Unmarshal(lines[i], &ev); err != nil {
			t.Fatal(err)
		}
		// Every byte: flip one inside the timestamp, which keeps the JSON valid.
		at := bytes.Index(lines[i], []byte(`"ts":"20`)) + len(`"ts":"20`)
		lines[i][at] = '3'
		writeLines(t, orig, lines)
		res := mustVerify(t, orig)
		if res.Break == nil || res.Break.Kind != BreakEvent || res.Break.Seq != int64(i+2) || res.Break.EditedSeq != ev.Seq {
			t.Fatalf("edit of line %d: break = %+v, want event seq %d naming seq %d as edited", i+1, res.Break, i+2, ev.Seq)
		}
		if !strings.Contains(res.Break.Message, ev.Type) {
			t.Errorf("message %q does not name the edited event's type %s", res.Break.Message, ev.Type)
		}
	}
}

func TestVerifyFindsBrokenJSONAndRemovedLines(t *testing.T) {
	dir := chainedRun(t)
	lines := ledgerLines(t, dir)
	lines[2] = lines[2][:len(lines[2])-3]
	writeLines(t, dir, lines)
	if b := mustVerify(t, dir).Break; b == nil || b.Kind != BreakMalformed || b.Line != 3 {
		t.Fatalf("truncated line: break = %+v", b)
	}

	dir = chainedRun(t)
	lines = ledgerLines(t, dir)
	writeLines(t, dir, append(lines[:2:2], lines[3:]...))
	if b := mustVerify(t, dir).Break; b == nil || b.Kind != BreakEvent || b.Seq != 4 || !strings.Contains(b.Message, "removed") {
		t.Fatalf("removed line: break = %+v", b)
	}

	dir = chainedRun(t)
	writeLines(t, dir, ledgerLines(t, dir)[1:])
	if b := mustVerify(t, dir).Break; b == nil || b.Seq != 2 || !strings.Contains(b.Message, "first line") {
		t.Fatalf("removed first line: break = %+v", b)
	}
}

func TestVerifyChecksEvidenceFiles(t *testing.T) {
	dir := chainedRun(t)
	writeFile(t, dir, "findings/SPK-00000001/evidence/01-prove.txt", "exit code: 1\n")
	b := mustVerify(t, dir).Break
	if b == nil || b.Kind != BreakChanged || b.Path != "findings/SPK-00000001/evidence/01-prove.txt" || b.Seq != 4 {
		t.Fatalf("edited evidence: break = %+v", b)
	}

	dir = chainedRun(t)
	if err := os.Remove(filepath.Join(dir, "origin")); err != nil {
		t.Fatal(err)
	}
	if b := mustVerify(t, dir).Break; b == nil || b.Kind != BreakMissing || b.Path != "origin" {
		t.Fatalf("deleted evidence: break = %+v", b)
	}

	dir = chainedRun(t)
	writeFile(t, dir, "evidence/late.txt", "x")
	res := mustVerify(t, dir)
	if !res.Intact() || len(res.Unlisted) != 1 || res.Unlisted[0] != "evidence/late.txt" {
		t.Fatalf("extra file: %+v, want intact with one unlisted file", res)
	}
}

func TestOpenContinuesTheChain(t *testing.T) {
	dir := chainedRun(t)
	w, err := Open(dir, fixedClock())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Append(0, TypeVerdict, map[string]string{"outcome": "x"}); err != nil {
		t.Fatal(err)
	}
	// verify rewrites nothing that is listed and adds a new file: only it
	// is listed again.
	writeFile(t, dir, "findings/SPK-00000001/evidence/02-verify.txt", "exit code: 1\n")
	if _, err := w.RecordEvidence(); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	res := mustVerify(t, dir)
	if !res.Intact() || res.Events != 7 || res.EvidenceFiles != 3 {
		t.Fatalf("after Open: %+v", res)
	}
	events, err := Read(dir)
	if err != nil {
		t.Fatal(err)
	}
	var d Evidence
	if err := events[6].Decode(&d); err != nil || len(d.Files) != 1 || d.Files[0].Path != "findings/SPK-00000001/evidence/02-verify.txt" {
		t.Fatalf("second evidence event = %+v, %v", d, err)
	}

	// Nothing new: no event.
	w, err = Open(dir, fixedClock())
	if err != nil {
		t.Fatal(err)
	}
	if seq, err := w.RecordEvidence(); err != nil || seq != 0 {
		t.Fatalf("RecordEvidence with nothing new = %d, %v", seq, err)
	}
	_ = w.Close()
}

// unchainedRun writes a ledger as Spackle wrote it before the chain.
func unchainedRun(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	writeFile(t, dir, FileName,
		`{"seq":1,"ts":"2026-11-22T12:00:01Z","type":"run.start","data":{"run_id":"old"}}`+"\n"+
			`{"seq":2,"ts":"2026-11-22T12:00:02Z","type":"run.end","data":{"outcome":"completed"}}`+"\n")
	writeFile(t, dir, "origin", "mark\n")
	return dir
}

func TestUnchainedLedgerStaysReadableAndUnchained(t *testing.T) {
	dir := unchainedRun(t)
	events, chain, err := ReadChain(dir)
	if err != nil || len(events) != 2 || chain.Chained {
		t.Fatalf("ReadChain = %d events, %+v, %v", len(events), chain, err)
	}
	res := mustVerify(t, dir)
	if res.Chained || res.Break != nil || res.Events != 2 || res.Intact() {
		t.Fatalf("Verify = %+v, want not chained and no break", res)
	}
	// Appending through Open keeps it unchained, so it does not read as a
	// chain that starts halfway.
	w, err := Open(dir, fixedClock())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Append(0, TypeNote, map[string]string{"text": "x"}); err != nil {
		t.Fatal(err)
	}
	if seq, err := w.RecordEvidence(); err != nil || seq != 0 {
		t.Fatalf("RecordEvidence on an unchained ledger = %d, %v", seq, err)
	}
	_ = w.Close()
	if res := mustVerify(t, dir); res.Chained || res.Break != nil {
		t.Fatalf("after Open: %+v", res)
	}
}

func TestPartlyChainedLedgerIsABreak(t *testing.T) {
	dir := chainedRun(t)
	lines := ledgerLines(t, dir)
	var ev map[string]any
	if err := json.Unmarshal(lines[0], &ev); err != nil {
		t.Fatal(err)
	}
	delete(ev, "prev")
	first, err := json.Marshal(ev)
	if err != nil {
		t.Fatal(err)
	}
	lines[0] = first
	writeLines(t, dir, lines)
	if b := mustVerify(t, dir).Break; b == nil || b.Kind != BreakEvent || b.Seq != 1 {
		t.Fatalf("break = %+v, want the first event", b)
	}
}
