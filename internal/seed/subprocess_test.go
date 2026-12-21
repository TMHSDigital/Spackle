package seed

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/TMHSDigital/spackle/internal/walk"
)

// TestMain lets the test binary stand in for an external scanner: started
// with SPACKLE_STUB_SCANNER set, it prints what the STUB_* variables say
// and exits with STUB_EXIT, instead of running the tests.
func TestMain(m *testing.M) {
	if d := os.Getenv("SPACKLE_STUB_SLEEP"); d != "" {
		// A process a stub left behind, holding its output open.
		wait, _ := time.ParseDuration(d)
		time.Sleep(wait)
		os.Exit(0)
	}
	if os.Getenv("SPACKLE_STUB_SCANNER") != "" {
		if d := os.Getenv("STUB_LINGER"); d != "" {
			// Start a child that inherits stdout and stderr and outlives
			// this process, as a tool that forks a helper can.
			self, _ := os.Executable()
			child := exec.Command(self) //nolint:gosec // the test binary itself
			child.Env = append(os.Environ(), "SPACKLE_STUB_SLEEP="+d)
			child.Stdout, child.Stderr = os.Stdout, os.Stderr
			if child.Start() == nil {
				if p := os.Getenv("STUB_LINGER_PID"); p != "" {
					_ = os.WriteFile(p, []byte(strconv.Itoa(child.Process.Pid)), 0o600)
				}
			}
		}
		if p := os.Getenv("STUB_CWD_FILE"); p != "" {
			wd, _ := os.Getwd()
			_ = os.WriteFile(p, []byte(wd), 0o600)
		}
		if p := os.Getenv("STUB_CALL_FILE"); p != "" {
			call := strings.Join(os.Args[1:], "\n") + "\n--env--\n" + strings.Join(os.Environ(), "\n")
			_ = os.WriteFile(p, []byte(call), 0o600)
		}
		_, _ = io.WriteString(os.Stdout, os.Getenv("STUB_STDOUT"))
		_, _ = io.WriteString(os.Stderr, os.Getenv("STUB_STDERR"))
		code, _ := strconv.Atoi(os.Getenv("STUB_EXIT"))
		os.Exit(code)
	}
	os.Exit(m.Run())
}

// stubScanner puts a copy of the test binary on PATH under a scanner's
// name and returns an adapter that runs it. Its report is a JSON list of
// file names, one lead per name.
func stubScanner(t *testing.T, stdout, stderr string, exit int) *external {
	t.Helper()
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	name := "spackle-stub-scanner"
	exe := name
	if runtime.GOOS == "windows" {
		exe += ".exe"
	}
	b, err := os.ReadFile(self)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, exe), b, 0o755); err != nil { //nolint:gosec // a test binary must be executable
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	t.Setenv("SPACKLE_STUB_SCANNER", "1")
	t.Setenv("STUB_STDOUT", stdout)
	t.Setenv("STUB_STDERR", stderr)
	t.Setenv("STUB_EXIT", strconv.Itoa(exit))
	return &external{
		name: "stub", bin: name, site: "example.test", quietExit: []int{3}, okExit: []int{0, 1},
		args: func(string, []walk.File, string) ([]string, bool, error) { return nil, true, nil },
		leads: func(data []byte, _ string, _ *parseStats) ([]Lead, error) {
			var files []string
			if err := json.Unmarshal(data, &files); err != nil {
				return nil, fmt.Errorf("stub report: %w", err)
			}
			var leads []Lead
			for _, f := range files {
				leads = append(leads, Lead{RuleID: "stub", File: f, Line: 1})
			}
			return leads, nil
		},
	}
}

// Every adapter says which exit codes mean its scanner ran to the end, and
// a clean run (0) is always one of them. An adapter that left the list out
// would have its findings exit code treated as a failure.
func TestEveryScannerNamesItsFinishedExitCodes(t *testing.T) {
	for _, s := range External() {
		x := s.(*external)
		if !slices.Contains(x.okExit, 0) {
			t.Errorf("%s: okExit = %v, want it to hold 0", x.name, x.okExit)
		}
		for _, code := range x.quietExit {
			if !slices.Contains(x.okExit, code) {
				t.Errorf("%s: exit code %d means nothing to scan and is not in okExit %v", x.name, code, x.okExit)
			}
		}
	}
}

// Semgrep lists what went wrong during a scan in the "errors" array of its
// report. They are counted in the seeder's note, so a scan with rules that
// did not load does not read like a scan that found nothing.
func TestSemgrepErrorsReachTheNote(t *testing.T) {
	report := `{"results":[],"errors":[` +
		`{"code":2,"level":"error","type":"SemgrepError","message":"invalid configuration file found (1 configs were invalid)"},` +
		`{"code":3,"level":"warn","type":["PartialParsing",[]],"message":"Syntax error at line 3"},` +
		`"an entry of a shape nobody expected"]}`
	var st parseStats
	leads, err := semgrepLeads([]byte(report), t.TempDir(), &st)
	if err != nil || len(leads) != 0 {
		t.Fatalf("leads = %v, err = %v", leads, err)
	}
	note := st.note()
	for _, want := range []string{"the scanner listed 3 error(s) in its report", "its results can be incomplete", "invalid configuration file found"} {
		if !strings.Contains(note, want) {
			t.Errorf("note = %q, want it to say %q", note, want)
		}
	}
	// A report with no errors says nothing about them.
	st = parseStats{}
	if _, err := semgrepLeads([]byte(`{"results":[],"errors":[]}`), t.TempDir(), &st); err != nil || st.note() != "" {
		t.Fatalf("note = %q, err = %v", st.note(), err)
	}
}

func TestExternalScannerSubprocess(t *testing.T) {
	root := t.TempDir()
	for _, c := range []struct {
		name           string
		stdout, stderr string
		exit           int
		leads          int
		wantErr        []string
	}{
		{name: "exit 0, no output", exit: 0},
		{name: "quiet exit code, no output", exit: 3},
		{name: "failure without a report", stderr: "boom", exit: 2, wantErr: []string{"failed without producing a report", "boom"}},
		{name: "findings exit with a report", stdout: `["a.py","b.py"]`, exit: 1, leads: 2},
		{name: "failure with output that is not a report", stdout: "not json", exit: 1, wantErr: []string{"not a readable report"}},
		// A scanner can fail and still print a report that decodes, often
		// an empty one. That is not a clean scan.
		{name: "failure exit with an empty report", stdout: `[]`, stderr: "the rules could not be loaded", exit: 2, wantErr: []string{"stub exited with status 2", "not a finished scan", "the rules could not be loaded"}},
		{name: "failure exit with a report that has results", stdout: `["a.py"]`, exit: 7, wantErr: []string{"stub exited with status 7", "1 result(s)"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			e := stubScanner(t, c.stdout, c.stderr, c.exit)
			leads, err := e.Run(context.Background(), root, nil)
			if len(c.wantErr) == 0 && err != nil {
				t.Fatalf("err = %v", err)
			}
			for _, want := range c.wantErr {
				if err == nil || !strings.Contains(err.Error(), want) {
					t.Fatalf("err = %v, want it to mention %q", err, want)
				}
			}
			if len(leads) != c.leads {
				t.Fatalf("leads = %d, want %d", len(leads), c.leads)
			}
		})
	}

	// The scanner runs in an empty directory of its own, not in the
	// target, so it reads no configuration file the target holds.
	t.Run("runs outside the target", func(t *testing.T) {
		e := stubScanner(t, "", "", 0)
		cwdFile := filepath.Join(t.TempDir(), "cwd")
		t.Setenv("STUB_CWD_FILE", cwdFile)
		if _, err := e.Run(context.Background(), root, nil); err != nil {
			t.Fatal(err)
		}
		wd, err := os.ReadFile(cwdFile)
		if err != nil {
			t.Fatal(err)
		}
		if got := string(wd); got == "" || walk.Inside(root, got) || strings.EqualFold(filepath.Clean(got), filepath.Clean(root)) {
			t.Fatalf("the scanner ran in %q, inside the target %q", got, root)
		}
	})

	// The raw report hook sees the exact argument vector and the bytes the
	// scanner printed, also when they are not a readable report, so the
	// scanners job can save real output for the parser tests.
	t.Run("raw report hook", func(t *testing.T) {
		for _, out := range []string{`["a.py"]`, "not json"} {
			e := stubScanner(t, out, "", 1)
			e.args = func(string, []walk.File, string) ([]string, bool, error) { return []string{"--x", "y"}, true, nil }
			var gotArgv []string
			var gotOut string
			e.rawReport = func(argv []string, stdout []byte) { gotArgv, gotOut = argv, string(stdout) }
			_, _ = e.Run(context.Background(), root, nil)
			if strings.Join(gotArgv, " ") != "--x y" || gotOut != out {
				t.Fatalf("hook saw argv %v and output %q, want [--x y] and %q", gotArgv, gotOut, out)
			}
		}
	})

	t.Run("report larger than the limit", func(t *testing.T) {
		old := maxScannerOutput
		maxScannerOutput = 16
		t.Cleanup(func() { maxScannerOutput = old })
		e := stubScanner(t, `["a.py","b.py","c.py","d.py"]`, "", 1)
		leads, err := e.Run(context.Background(), root, nil)
		if err == nil || !strings.Contains(err.Error(), "larger than") {
			t.Fatalf("err = %v, want it to mention %q", err, "larger than")
		}
		if leads != nil {
			t.Fatalf("leads = %v, want none", leads)
		}
	})

	t.Run("cancelled", func(t *testing.T) {
		e := stubScanner(t, `["a.py"]`, "", 0)
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		_, err := e.Run(ctx, root, nil)
		if err == nil || !strings.Contains(err.Error(), "did not finish") || !errors.Is(err, context.Canceled) {
			t.Fatalf("err = %v", err)
		}
	})
}
