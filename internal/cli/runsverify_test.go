package cli

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/TMHSDigital/spackle/internal/ledger"
	"github.com/TMHSDigital/spackle/internal/report"
	"github.com/TMHSDigital/spackle/internal/sshsig/sshsigtest"
)

func runsVerify(t *testing.T, cfg string, extra ...string) (int, string) {
	t.Helper()
	var out, errb bytes.Buffer
	code := Main(append([]string{"runs", "verify", "latest", "--config", cfg}, extra...), strings.NewReader(""), &out, &errb)
	return code, out.String() + errb.String()
}

func latestRunDir(t *testing.T, state string) string {
	t.Helper()
	names := runsIn(t, state)
	return filepath.Join(state, "runs", names[len(names)-1])
}

func editLedgerLine(t *testing.T, runDir string, i int, edit func([]byte) []byte) {
	t.Helper()
	path := filepath.Join(runDir, ledger.FileName)
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	lines := bytes.Split(bytes.TrimSuffix(raw, []byte("\n")), []byte("\n"))
	if i < 0 {
		i += len(lines)
	}
	lines[i] = edit(lines[i])
	if err := os.WriteFile(path, append(bytes.Join(lines, []byte("\n")), '\n'), 0o600); err != nil {
		t.Fatal(err)
	}
}

// bumpYear changes one byte of the event's timestamp; the line stays valid.
func bumpYear(line []byte) []byte {
	out := bytes.Clone(line)
	at := bytes.Index(out, []byte(`"ts":"20`)) + len(`"ts":"20`)
	out[at]++
	return out
}

func TestRunsVerifyIntactRun(t *testing.T) {
	cfg, _ := runsFixture(t, 1)
	code, out := runsVerify(t, cfg)
	if code != ExitOK || !strings.HasPrefix(out, "chain intact: ") || !strings.Contains(out, " evidence files, head ") {
		t.Fatalf("exit %d: %s", code, out)
	}
	code, out = runsVerify(t, cfg, "--format", "json")
	var rep report.ChainReport
	if err := json.Unmarshal([]byte(out), &rep); err != nil || code != ExitOK || rep.Status != "intact" || len(rep.Head) != 64 {
		t.Fatalf("exit %d, %+v, %v: %s", code, rep, err, out)
	}
}

func TestRunsVerifyNamesTheEditedEvent(t *testing.T) {
	cfg, state := runsFixture(t, 1)
	editLedgerLine(t, latestRunDir(t, state), 1, bumpYear)
	code, out := runsVerify(t, cfg)
	if code != ExitFindings || !strings.Contains(out, "chain broken") || !strings.Contains(out, "event seq 2 ") {
		t.Fatalf("exit %d: %s", code, out)
	}
}

func TestRunsVerifyCatchesAnEditedLastLine(t *testing.T) {
	cfg, state := runsFixture(t, 1)
	editLedgerLine(t, latestRunDir(t, state), -1, bumpYear)
	code, out := runsVerify(t, cfg)
	if code != ExitFindings || !strings.Contains(out, "last line") {
		t.Fatalf("exit %d: %s", code, out)
	}
}

func TestRunsVerifyNamesAnEditedEvidenceFile(t *testing.T) {
	cfg, state := runsFixture(t, 1)
	if err := os.WriteFile(filepath.Join(latestRunDir(t, state), "origin"), []byte("forged\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	code, out := runsVerify(t, cfg)
	if code != ExitFindings || !strings.Contains(out, "evidence file origin") {
		t.Fatalf("exit %d: %s", code, out)
	}
}

// A run stored before the chain: its ledger has no prev fields. It still
// renders, with a note, and runs verify says it is not chained.
func TestRunsVerifyAndReportOfAnUnchainedRun(t *testing.T) {
	cfg, state := runsFixture(t, 1)
	runDir := latestRunDir(t, state)
	path := filepath.Join(runDir, ledger.FileName)
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	// Drop the evidence events and every prev, and number the rest again.
	var fixed bytes.Buffer
	seq := 0
	for _, line := range bytes.Split(bytes.TrimSuffix(raw, []byte("\n")), []byte("\n")) {
		var ev map[string]json.RawMessage
		if err := json.Unmarshal(line, &ev); err != nil {
			t.Fatal(err)
		}
		if string(ev["type"]) == `"`+ledger.TypeEvidence+`"` {
			continue
		}
		seq++
		delete(ev, "prev")
		ev["seq"] = json.RawMessage(strconv.Itoa(seq))
		b, err := json.Marshal(ev)
		if err != nil {
			t.Fatal(err)
		}
		fixed.Write(append(b, '\n'))
	}
	if err := os.WriteFile(path, fixed.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	code, out := runsVerify(t, cfg)
	if code != ExitOK || !strings.Contains(out, "predates the evidence chain") {
		t.Fatalf("exit %d: %s", code, out)
	}
	var stdout, errb bytes.Buffer
	if code := Main([]string{"report", "latest", "--config", cfg, "--format", "markdown"}, strings.NewReader(""), &stdout, &errb); code != ExitOK {
		t.Fatalf("report exited %d: %s", code, errb.String())
	}
	if !strings.Contains(stdout.String(), "predates the evidence chain") {
		t.Fatalf("the report of an unchained run has no note:\n%s", stdout.String())
	}
}

func TestSigningKeyEnv(t *testing.T) {
	cfg, state := runsFixture(t, 1)
	body, err := os.ReadFile(cfg)
	if err != nil {
		t.Fatal(err)
	}
	body = append(body, []byte("[output]\nsigning_key_env = \"SPACKLE_TEST_SIGNING_KEY\"\n")...)
	if err := os.WriteFile(cfg, body, 0o600); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(filepath.Dir(cfg), "app")

	// Named but unset: the scan does not start.
	t.Setenv("SPACKLE_TEST_SIGNING_KEY", "")
	before := len(runsIn(t, state))
	var out, errb bytes.Buffer
	if code := Main([]string{"scan", target, "--config", cfg, "--fail-on", "never"}, strings.NewReader(""), &out, &errb); code != ExitUsage || !strings.Contains(errb.String(), "SPACKLE_TEST_SIGNING_KEY") {
		t.Fatalf("scan with an unset key variable exited %d: %s", code, errb.String())
	}
	if n := len(runsIn(t, state)); n != before {
		t.Fatalf("a refused scan stored a run (%d runs, want %d)", n, before)
	}

	// With a key, report signs what it writes.
	key, _ := sshsigtest.WriteKey(t)
	t.Setenv("SPACKLE_TEST_SIGNING_KEY", key)
	dir := filepath.Join(t.TempDir(), "out")
	out.Reset()
	errb.Reset()
	if code := Main([]string{"report", "latest", "--config", cfg, "--format", "markdown,json", "--out", dir}, strings.NewReader(""), &out, &errb); code != ExitOK {
		t.Fatalf("report exited %d: %s", code, errb.String())
	}
	for _, name := range []string{"report.md.sig", "report.json.sig"} {
		b, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil || !strings.HasPrefix(string(b), "-----BEGIN SSH SIGNATURE-----") {
			t.Errorf("%s = %q, %v", name, b, err)
		}
	}
}
