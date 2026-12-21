package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/TMHSDigital/spackle/internal/config"
	"github.com/TMHSDigital/spackle/internal/engine"
	"github.com/TMHSDigital/spackle/internal/report"
	"github.com/TMHSDigital/spackle/internal/seed"
)

// scanOnce stores one deterministic run of a planted critical flaw and
// returns the config that points at it and the run directory.
func scanOnce(t *testing.T, runtime string) (cfg, runDir string) {
	t.Helper()
	cfg, stateDir := stateConfig(t, runtime)
	target := plantedTarget(t, criticalFlaw)
	if code, _, stderr := run("scan", target, "--config", cfg, "--offline", "--format", "json"); code != ExitFindings {
		t.Fatalf("scan: exit = %d, want %d\nstderr: %s", code, ExitFindings, stderr)
	}
	return cfg, onlyRunDir(t, stateDir)
}

// chdirToTarget runs the rest of the test from the directory the run
// scanned: verify re-runs proofs only from there.
func chdirToTarget(t *testing.T, runDir string) {
	t.Helper()
	r, err := report.Load(runDir)
	if err != nil {
		t.Fatal(err)
	}
	t.Chdir(r.TargetPath)
}

func TestReportReproducesTheStoredReport(t *testing.T) {
	cfg, runDir := scanOnce(t, "none")
	id := filepath.Base(runDir)

	for format, file := range map[string]string{
		"markdown": "report.md", "json": "report.json", "sarif": "report.sarif", "html": "report.html", "terminal": "report.txt",
		"gitlab-sast": "report.gl-sast.json", "github": "report.github.txt", "brief-markdown": "report.brief.md",
	} {
		code, stdout, stderr := run("report", "latest", "--config", cfg, "--format", format)
		// A report is a rendering, not a gate: it exits 0 whatever the run found.
		if code != ExitOK {
			t.Errorf("%s: exit = %d, want %d\nstderr: %s", format, code, ExitOK, stderr)
			continue
		}
		if stdout != string(mustRead(t, filepath.Join(runDir, "reports", file))) {
			t.Errorf("report --format %s differs from %s in the run directory", format, file)
		}
		if stderr != "" {
			t.Errorf("%s: unexpected stderr: %s", format, stderr)
		}
	}

	want := string(mustRead(t, filepath.Join(runDir, "reports", "report.md")))
	for name, args := range map[string][]string{
		"no id means latest": {"report", "--config", cfg, "--format", "markdown"},
		"the full id":        {"report", id, "--config", cfg, "--format", "markdown"},
		"a unique prefix":    {"report", "--format", "markdown", id[:len(id)-3], "--config", cfg},
	} {
		if code, stdout, stderr := run(args...); code != ExitOK || stdout != want {
			t.Errorf("%s: code=%d, same bytes=%v\nstderr: %s", name, code, stdout == want, stderr)
		}
	}
}

// --format brief writes the one-page brief in both forms, with no model:
// into the run directory, where a scan keeps them, or under --out. A run
// stored before the brief existed gets it written from its ledger.
func TestReportBriefWritesBothForms(t *testing.T) {
	cfg, runDir := scanOnce(t, "none")
	reports := filepath.Join(runDir, "reports")
	html := mustRead(t, filepath.Join(reports, "report.brief.html"))
	md := mustRead(t, filepath.Join(reports, "report.brief.md"))
	if !strings.Contains(string(html), "Security check summary") || !strings.Contains(string(md), "No AI model was used") {
		t.Fatalf("the scan did not keep the brief:\n%s", md)
	}

	code, stdout, stderr := run("report", "latest", "--config", cfg, "--format", "brief")
	if code != ExitOK || stdout != "" {
		t.Fatalf("report --format brief: code=%d\nstdout: %s\nstderr: %s", code, stdout, stderr)
	}
	for _, file := range []string{"report.brief.html", "report.brief.md"} {
		if !strings.Contains(stderr, "Wrote "+filepath.Join(reports, file)) {
			t.Errorf("report --format brief did not name %s:\n%s", file, stderr)
		}
	}

	// A run stored before the brief existed has no brief files.
	for _, file := range []string{"report.brief.html", "report.brief.md"} {
		if err := os.Remove(filepath.Join(reports, file)); err != nil {
			t.Fatal(err)
		}
	}
	if code, _, stderr := run("report", "latest", "--config", cfg, "--format", "brief"); code != ExitOK {
		t.Fatalf("report --format brief of an older run: code=%d\nstderr: %s", code, stderr)
	}
	if !bytes.Equal(mustRead(t, filepath.Join(reports, "report.brief.html")), html) || !bytes.Equal(mustRead(t, filepath.Join(reports, "report.brief.md")), md) {
		t.Error("the brief written for an older run differs from the one the scan kept")
	}

	out := filepath.Join(t.TempDir(), "out")
	if code, _, stderr := run("report", "latest", "--config", cfg, "--format", "brief", "--out", out); code != ExitOK {
		t.Fatalf("report --format brief --out: code=%d\nstderr: %s", code, stderr)
	}
	if !bytes.Equal(mustRead(t, filepath.Join(out, "report.brief.html")), html) || !bytes.Equal(mustRead(t, filepath.Join(out, "report.brief.md")), md) {
		t.Error("--out did not get the same brief as the run directory")
	}
}

// --finding renders only the named findings, in every format, and an id
// that is not in the run is a usage error.
func TestReportFindingRendersOnlyThatFinding(t *testing.T) {
	cfg, stateDir := stateConfig(t, "none")
	target := plantedTarget(t, criticalFlaw+"\nimport hashlib\n\ndef digest(data):\n    return hashlib.md5(data).hexdigest()\n")
	if code, _, stderr := run("scan", target, "--config", cfg, "--offline", "--format", "json"); code != ExitFindings {
		t.Fatalf("scan: exit = %d\nstderr: %s", code, stderr)
	}
	runDir := onlyRunDir(t, stateDir)
	var all struct {
		Findings []struct {
			ID string `json:"id"`
		} `json:"findings"`
	}
	if err := json.Unmarshal(mustRead(t, filepath.Join(runDir, "reports", "report.json")), &all); err != nil || len(all.Findings) < 2 {
		t.Fatalf("the run needs at least two findings: %d, %v", len(all.Findings), err)
	}
	keep, other := all.Findings[1].ID, all.Findings[0].ID
	for _, format := range []string{"terminal", "markdown", "json", "sarif", "html"} {
		code, stdout, stderr := run("report", "latest", "--config", cfg, "--format", format, "--finding", strings.ToLower(keep))
		if code != ExitOK || !strings.Contains(stdout, keep) || strings.Contains(stdout, other) {
			t.Errorf("%s: code=%d, has %s=%v, has %s=%v\nstderr: %s", format, code, keep, strings.Contains(stdout, keep), other, strings.Contains(stdout, other), stderr)
		}
	}
	// With no --format, the selection is printed for the terminal.
	if code, stdout, _ := run("report", "latest", "--config", cfg, "--finding", keep); code != ExitOK || !strings.Contains(stdout, keep) || strings.Contains(stdout, other) {
		t.Errorf("default format: code=%d", code)
	}
	// With --out and no --format, a file format is needed, and a configured
	// one is written there with only the selection.
	out := filepath.Join(t.TempDir(), "out")
	if code, _, stderr := run("report", "latest", "--config", cfg, "--finding", keep, "--out", out); code != ExitUsage || !strings.Contains(stderr, "--format") {
		t.Errorf("--out with only the terminal format: code=%d\nstderr: %s", code, stderr)
	}
	withJSON := filepath.Join(filepath.Dir(cfg), "json.toml")
	if err := os.WriteFile(withJSON, append(mustRead(t, cfg), []byte("\n[output]\nformats = [\"json\"]\n")...), 0o600); err != nil {
		t.Fatal(err)
	}
	if code, _, stderr := run("report", "latest", "--config", withJSON, "--finding", keep, "--out", out); code != ExitOK {
		t.Fatalf("--out with a configured file format: code=%d\nstderr: %s", code, stderr)
	}
	if b := string(mustRead(t, filepath.Join(out, "report.json"))); !strings.Contains(b, keep) || strings.Contains(b, other) {
		t.Errorf("report.json under --out does not hold only the selection")
	}
	for _, bad := range []string{"SPK-00000000", "not-an-id"} {
		if code, _, stderr := run("report", "latest", "--config", cfg, "--format", "json", "--finding", bad); code != ExitUsage || stderr == "" {
			t.Errorf("--finding %s: code=%d, want usage", bad, code)
		}
	}
}

func TestReportOutWritesFiles(t *testing.T) {
	cfg, runDir := scanOnce(t, "none")
	out := filepath.Join(t.TempDir(), "out")

	code, stdout, stderr := run("report", "latest", "--config", cfg, "--format", "sarif,markdown", "--out", out)
	if code != ExitOK || stdout != "" {
		t.Fatalf("code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}
	for _, name := range []string{"report.sarif", "report.md"} {
		path := filepath.Join(out, name)
		if !bytes.Equal(mustRead(t, path), mustRead(t, filepath.Join(runDir, "reports", name))) {
			t.Errorf("%s differs from the copy in the run directory", name)
		}
		if !strings.Contains(stderr, "Wrote "+path+"\n") {
			t.Errorf("stderr has no \"Wrote\" line for %s:\n%s", path, stderr)
		}
	}
}

func TestReportUsageErrors(t *testing.T) {
	cfg, runDir := scanOnce(t, "none")
	emptyState, _ := stateConfig(t, "none")

	cases := []struct {
		name string
		args []string
		want []string
	}{
		{"unknown run id", []string{"report", "nosuchid", "--config", cfg}, []string{`run "nosuchid" not found`, "the most recent run is " + filepath.Base(runDir)}},
		{"two run ids", []string{"report", "latest", "latest", "--config", cfg}, []string{"expected one run id, got 2"}},
		{"no runs stored", []string{"report", "latest", "--config", emptyState}, []string{"no runs found", "spackle scan"}},
		{"unknown format", []string{"report", "latest", "--config", cfg, "--format", "pdf"}, []string{`unknown report format "pdf"`}},
		{"unknown flag", []string{"report", "--no-such-flag"}, []string{"no-such-flag"}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			code, stdout, stderr := run(c.args...)
			if code != ExitUsage || stdout != "" {
				t.Errorf("code=%d (want %d) stdout=%q\nstderr: %s", code, ExitUsage, stdout, stderr)
			}
			for _, want := range c.want {
				if !strings.Contains(stderr, want) {
					t.Errorf("stderr lacks %q:\n%s", want, stderr)
				}
			}
		})
	}
}

// A deterministic run stores no proofs. Verify retests its findings by
// rescanning the directory with the rules that found them, writes a dated
// retest report, and says the finding is still there.
func TestVerifyRetestsADeterministicRunByRescanning(t *testing.T) {
	cfg, runDir := scanOnce(t, "auto")
	chdirToTarget(t, runDir)

	code, stdout, stderr := run("verify", "latest", "--config", cfg)
	if code != ExitFindings {
		t.Fatalf("exit = %d, want %d\nstderr: %s", code, ExitFindings, stderr)
	}
	for _, want := range []string{"STILL REPRODUCES", "The rescan (run", "1 still open, 0 fixed, 0 could not be retested"} {
		if !strings.Contains(stdout, want) {
			t.Errorf("stdout lacks %q:\n%s", want, stdout)
		}
	}
	reports, _ := filepath.Glob(filepath.Join(runDir, "retests", "*"))
	if len(reports) != 2 || !strings.Contains(stderr, "Retest report: ") {
		t.Errorf("retest reports = %v\nstderr: %s", reports, stderr)
	}
}

// verify on a run with no findings succeeds with an empty result: a clean
// scan is not a usage error (#310).
func TestVerifyOfACleanRunExitsZero(t *testing.T) {
	cfg, stateDir := stateConfig(t, "none")
	target := plantedTarget(t, "package main\n\nfunc main() {}\n")
	if code, _, stderr := run("scan", target, "--config", cfg, "--offline", "--format", "json"); code != ExitOK {
		t.Fatalf("scan: exit = %d, want %d\nstderr: %s", code, ExitOK, stderr)
	}
	chdirToTarget(t, onlyRunDir(t, stateDir))

	code, stdout, stderr := run("verify", "latest", "--config", cfg, "--offline", "--json")
	if code != ExitOK {
		t.Fatalf("exit = %d, want %d\nstdout: %s\nstderr: %s", code, ExitOK, stdout, stderr)
	}
	var env struct {
		ExitCode int `json:"exit_code"`
		Result   struct {
			Outcomes []any `json:"outcomes"`
			Still    *int  `json:"still"`
		} `json:"result"`
		Error any `json:"error"`
	}
	if err := json.Unmarshal([]byte(stdout), &env); err != nil {
		t.Fatalf("stdout is not JSON: %v\n%s", err, stdout)
	}
	if env.ExitCode != 0 || env.Error != nil || env.Result.Outcomes == nil || len(env.Result.Outcomes) != 0 || env.Result.Still == nil || *env.Result.Still != 0 {
		t.Errorf("result = %+v\n%s", env, stdout)
	}
	if !strings.Contains(stderr, "has no findings to retest.") {
		t.Errorf("stderr: %s", stderr)
	}
	code, _, stderr = run("verify", "latest", "--config", cfg, "--offline")
	if code != ExitOK || !strings.Contains(stderr, "0 finding(s) retested") && !strings.Contains(stderr, "no findings to retest") {
		t.Errorf("text: exit %d, stderr: %s", code, stderr)
	}
}

// The command hands the engine the directory it is run from, and the engine
// refuses a run whose target is not that directory or inside it. This goes
// through the real engine, with no stub, from a directory that has nothing
// to do with the scan.
func TestVerifyFromAnotherDirectoryIsRefused(t *testing.T) {
	cfg, _ := scanOnce(t, "none")
	t.Chdir(t.TempDir())

	code, stdout, stderr := run("verify", "latest", "--config", cfg)
	if code != ExitUsage || stdout != "" {
		t.Fatalf("code=%d (want %d) stdout=%q\nstderr: %s", code, ExitUsage, stdout, stderr)
	}
	for _, want := range []string{"spackle verify: run refused", "which is not the current directory or inside it", "Run verify from the scanned directory"} {
		if !strings.Contains(stderr, want) {
			t.Errorf("stderr lacks %q:\n%s", want, stderr)
		}
	}
}

// With the sandbox turned off, a finding no proof covers is still retested
// by a rescan, which runs nothing from the target.
func TestVerifyWithTheSandboxDisabledRetestsByRescanning(t *testing.T) {
	cfg, runDir := scanOnce(t, "none")
	chdirToTarget(t, runDir)

	code, stdout, stderr := run("verify", "--config", cfg) // no id: latest
	if code != ExitFindings || !strings.Contains(stdout, "STILL REPRODUCES") || strings.Contains(stderr, "no container runtime") {
		t.Fatalf("code=%d (want %d) stdout=%q\nstderr: %s", code, ExitFindings, stdout, stderr)
	}
}

func TestVerifyUsageErrors(t *testing.T) {
	cfg, _ := scanOnce(t, "none")
	emptyState, _ := stateConfig(t, "none")

	cases := []struct {
		name string
		args []string
		want string
	}{
		{"unknown run id", []string{"verify", "nosuchid", "--config", cfg}, `run "nosuchid" not found`},
		{"two run ids", []string{"verify", "a", "b", "--config", cfg}, "expected one run id, got 2"},
		{"no runs stored", []string{"verify", "latest", "--config", emptyState}, "no runs found"},
		{"a flag verify does not read", []string{"verify", "--config", cfg, "--fix"}, "flag provided but not defined: -fix"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			code, stdout, stderr := run(c.args...)
			if code != ExitUsage || stdout != "" || !strings.Contains(stderr, c.want) {
				t.Errorf("code=%d (want %d) stdout=%q, stderr should contain %q:\n%s", code, ExitUsage, stdout, c.want, stderr)
			}
		})
	}
}

func TestReadIssue(t *testing.T) {
	dir := t.TempDir()
	write := func(name, body string) string {
		t.Helper()
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	read := func(arg string) (text, stderr string, err error) {
		var errb bytes.Buffer
		text, err = readIssue(Env{Stderr: &errb}, arg)
		return text, errb.String(), err
	}

	t.Run("text is returned as it is", func(t *testing.T) {
		const issue = "  Login fails with a 500 when the name has a quote in it.\n"
		text, stderr, err := read(issue)
		if err != nil || text != issue || stderr != "" {
			t.Fatalf("text=%q stderr=%q err=%v", text, stderr, err)
		}
	})

	t.Run("a file is read", func(t *testing.T) {
		const body = "Title: crash on save\r\n\r\nSteps:\r\n1. open\r\n2. save\r\n"
		text, stderr, err := read(write("issue.md", body))
		if err != nil || text != body || stderr != "" {
			t.Fatalf("text=%q stderr=%q err=%v", text, stderr, err)
		}
	})

	t.Run("a directory is not a file to read", func(t *testing.T) {
		text, stderr, err := read(dir)
		if err != nil || text != dir || stderr != "" {
			t.Fatalf("text=%q stderr=%q err=%v", text, stderr, err)
		}
	})

	for name, body := range map[string]string{"an empty file": "", "a file of white space": " \r\n\t\n"} {
		t.Run(name+" is an error", func(t *testing.T) {
			path := write("blank.txt", body)
			text, _, err := read(path)
			if err == nil || text != "" {
				t.Fatalf("text=%q err=%v, want an error", text, err)
			}
			if !strings.Contains(err.Error(), path) || !strings.Contains(err.Error(), "is empty") {
				t.Errorf("the error does not name the file and the problem: %v", err)
			}
		})
	}

	t.Run("a file at the limit is used whole", func(t *testing.T) {
		body := strings.Repeat("a", maxIssueFile)
		text, stderr, err := read(write("limit.txt", body))
		if err != nil || text != body || stderr != "" {
			t.Fatalf("len=%d stderr=%q err=%v", len(text), stderr, err)
		}
	})

	t.Run("a file over the limit is cut with a warning", func(t *testing.T) {
		path := write("big.txt", strings.Repeat("a", maxIssueFile)+"TAIL")
		text, stderr, err := read(path)
		if err != nil {
			t.Fatal(err)
		}
		if len(text) != maxIssueFile || strings.Contains(text, "T") {
			t.Errorf("len=%d, want the first %d bytes only", len(text), maxIssueFile)
		}
		if !strings.Contains(stderr, path) || !strings.Contains(stderr, "larger than 64 KiB") || !strings.Contains(stderr, "only the first 64 KiB are used") {
			t.Errorf("no warning about the cut: %q", stderr)
		}
	})
}

func TestDebugUsageErrors(t *testing.T) {
	cfg, stateDir := stateConfig(t, "none")
	target := plantedTarget(t, criticalFlaw)
	blank := filepath.Join(t.TempDir(), "issue.txt")
	if err := os.WriteFile(blank, nil, 0o600); err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		name string
		args []string
		want []string
	}{
		{"nothing to debug", []string{"debug", target, "--config", cfg}, []string{"nothing to debug was given", "--test <name>", "--issue <file|text>"}},
		{"test and issue", []string{"debug", target, "--config", cfg, "--test", "TestX", "--issue", "it breaks"}, []string{"--test and --issue were both given"}},
		{"two paths", []string{"debug", target, target, "--config", cfg, "--test", "TestX"}, []string{"expected one path, got 2"}},
		{"fix and no-fix", []string{"debug", target, "--config", cfg, "--test", "TestX", "--fix", "--no-fix"}, []string{"--fix and --no-fix"}},
		{"empty issue file", []string{"debug", target, "--config", cfg, "--issue", blank}, []string{"the issue file", "is empty"}},
		{"unknown flag", []string{"debug", "--no-such-flag"}, []string{"no-such-flag"}},
		// No model and no runtime: the engine refuses, and that is exit 2.
		{"no model and no runtime", []string{"debug", target, "--config", cfg, "--issue", "it breaks"}, []string{"spackle debug: run refused", "needs both a model and a container runtime", "Nothing was run"}},
		{"missing directory", []string{"debug", filepath.Join(target, "nope"), "--config", cfg, "--test", "TestX"}, []string{"spackle debug: run refused"}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			code, stdout, stderr := run(c.args...)
			if code != ExitUsage || stdout != "" {
				t.Errorf("code=%d (want %d) stdout=%q\nstderr: %s", code, ExitUsage, stdout, stderr)
			}
			for _, want := range c.want {
				if !strings.Contains(stderr, want) {
					t.Errorf("stderr lacks %q:\n%s", want, stderr)
				}
			}
		})
	}
	if dirs := runDirs(t, stateDir); len(dirs) != 0 {
		t.Errorf("a refused debug run left a run directory behind: %v", dirs)
	}
}

func TestMCPUsageErrors(t *testing.T) {
	cfg, _ := stateConfig(t, "none")
	root := t.TempDir()

	cases := []struct {
		name string
		args []string
		want []string
	}{
		{"positional argument", []string{"mcp", "extra-arg", "--config", cfg}, []string{`unexpected argument "extra-arg"`, "--root"}},
		{"empty root", []string{"mcp", "--config", cfg, "--root", ""}, []string{"a root cannot be empty"}},
		{"blank root", []string{"mcp", "--config", cfg, "--root", "  "}, []string{"a root cannot be empty"}},
		{"root that does not exist", []string{"mcp", "--config", cfg, "--root", filepath.Join(root, "nope")}, []string{"spackle mcp:", "--root"}},
		{"config file that does not exist", []string{"mcp", "--config", filepath.Join(root, "absent.toml"), "--root", root}, []string{"read config"}},
		// The server has its own short flag list: scan flags mean nothing to it.
		{"scan flag", []string{"mcp", "--config", cfg, "--root", root, "--yes"}, []string{"yes"}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			code, stdout, stderr := run(c.args...)
			if code != ExitUsage {
				t.Errorf("exit = %d, want %d\nstderr: %s", code, ExitUsage, stderr)
			}
			// Standard output carries protocol messages only.
			if stdout != "" {
				t.Errorf("stdout = %q, want nothing", stdout)
			}
			for _, want := range c.want {
				if !strings.Contains(stderr, want) {
					t.Errorf("stderr lacks %q:\n%s", want, stderr)
				}
			}
		})
	}
}

// A client that closes standard input ends the server cleanly.
func TestMCPStdinAtEOFExitsCleanly(t *testing.T) {
	cfg, _ := stateConfig(t, "none")
	first, second := t.TempDir(), t.TempDir()

	code, stdout, stderr := run("mcp", "--config", cfg, "--root", first, "--root", second, "--offline")
	if code != ExitOK {
		t.Fatalf("exit = %d, want %d\nstderr: %s", code, ExitOK, stderr)
	}
	if stdout != "" {
		t.Errorf("stdout = %q, want no protocol message without a request", stdout)
	}
	if !strings.Contains(stderr, "spackle mcp: serving on standard input and output") {
		t.Errorf("no status line on stderr:\n%s", stderr)
	}
}

// --allow-write is what offers baseline_accept, the one tool that writes
// into a scanned directory.
func TestMCPAllowWriteOffersBaselineAccept(t *testing.T) {
	cfg, _ := stateConfig(t, "none")
	root := t.TempDir()
	session := `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"t","version":"1"}}}` + "\n" +
		`{"jsonrpc":"2.0","method":"notifications/initialized"}` + "\n" +
		`{"jsonrpc":"2.0","id":2,"method":"tools/list"}` + "\n"
	for _, allow := range []bool{false, true} {
		args := []string{"mcp", "--config", cfg, "--root", root, "--offline"}
		if allow {
			args = append(args, "--allow-write")
		}
		var out, errb bytes.Buffer
		if code := Main(args, strings.NewReader(session), &out, &errb); code != ExitOK {
			t.Fatalf("allow-write=%v: exit = %d\nstderr: %s", allow, code, errb.String())
		}
		if got := strings.Contains(out.String(), `"name":"baseline_accept"`); got != allow {
			t.Errorf("allow-write=%v: baseline_accept listed = %v\n%s", allow, got, out.String())
		}
	}
}

func TestRootListCollectsEveryRoot(t *testing.T) {
	var roots rootList
	for _, v := range []string{"a", "b c"} {
		if err := roots.Set(v); err != nil {
			t.Fatal(err)
		}
	}
	if err := roots.Set(" \t"); err == nil {
		t.Error("a blank root was accepted")
	}
	if len(roots) != 2 || roots[0] != "a" || roots[1] != "b c" || roots.String() != "a, b c" {
		t.Errorf("roots = %q (%s)", []string(roots), roots.String())
	}
}

// doctorRows returns the check lines of doctor output: the ones that start
// with a status in brackets.
func doctorRows(stdout string) []string {
	var rows []string
	for _, line := range strings.Split(stdout, "\n") {
		if strings.HasPrefix(line, "  [") {
			rows = append(rows, line)
		}
	}
	return rows
}

func TestDoctorPrintsOneRowPerCheckAndIsReadyWithoutAModel(t *testing.T) {
	cfg, _ := stateConfig(t, "none")

	code, stdout, stderr := run("doctor", "--config", cfg)
	if code != ExitOK {
		t.Fatalf("exit = %d, want %d\nstdout: %s\nstderr: %s", code, ExitOK, stdout, stderr)
	}
	if stderr != "" {
		t.Errorf("unexpected stderr: %s", stderr)
	}
	if !strings.HasPrefix(stdout, "spackle ") {
		t.Errorf("the output does not lead with the version:\n%s", stdout)
	}
	// One row for git, one for the browser, one for the disabled sandbox,
	// one per seeder, one for nuclei, one for the exploitation data, one for
	// the model.
	rows := doctorRows(stdout)
	if want := 1 + 1 + 1 + len(seed.Builtin()) + len(seed.External()) + 1 + 1 + 1; len(rows) != want {
		t.Errorf("%d rows, want %d:\n%s", len(rows), want, stdout)
	}
	for _, s := range append(seed.Builtin(), seed.External()...) {
		n := 0
		for _, row := range rows {
			if fields := strings.Fields(row); len(fields) > 1 && fields[1] == s.Name() {
				n++
			}
		}
		if n != 1 {
			t.Errorf("seeder %s has %d rows, want 1:\n%s", s.Name(), n, stdout)
		}
	}
	// The areas come as headings, in this order.
	at := -1
	for _, area := range []string{"\nTools\n", "\nSandbox\n", "\nSeeders\n", "\nModel\n"} {
		i := strings.Index(stdout, area)
		if i <= at {
			t.Errorf("area heading %q is missing or out of order:\n%s", strings.TrimSpace(area), stdout)
		}
		at = i
	}
	for _, want := range []string{
		"[warn]     runtime            disabled in config",
		"[warn]     provider           none configured",
		"Result: ready.",
	} {
		if !strings.Contains(stdout, want) {
			t.Errorf("output lacks %q:\n%s", want, stdout)
		}
	}
	for _, row := range rows {
		if strings.HasPrefix(row, "  [fail]") {
			t.Errorf("a failed check did not fail the command: %s", row)
		}
		if row != strings.TrimRight(row, " ") {
			t.Errorf("trailing spaces in %q", row)
		}
	}
}

// A model that cannot be used is a failed required check: exit 2. Neither
// case reaches a provider: the first has no key, the second is refused by
// offline mode before any request.
func TestDoctorFailsWhenTheModelCannotBeUsed(t *testing.T) {
	cfg, _ := stateConfig(t, "none")

	t.Run("no API key", func(t *testing.T) {
		t.Setenv("ANTHROPIC_API_KEY", "")
		code, stdout, _ := run("doctor", "--config", cfg, "--provider", "anthropic", "--model", "some-model")
		if code != ExitUsage {
			t.Fatalf("exit = %d, want %d\n%s", code, ExitUsage, stdout)
		}
		for _, want := range []string{"[fail]     model (default)", "anthropic some-model", "ANTHROPIC_API_KEY", "Result: a required check failed."} {
			if !strings.Contains(stdout, want) {
				t.Errorf("output lacks %q:\n%s", want, stdout)
			}
		}
		if strings.Contains(stdout, "Result: ready") {
			t.Errorf("a failed check was reported as ready:\n%s", stdout)
		}
	})

	t.Run("remote provider in offline mode", func(t *testing.T) {
		t.Setenv("ANTHROPIC_API_KEY", "placeholder-"+"not-a-key")
		code, stdout, _ := run("doctor", "--config", cfg, "--provider", "anthropic", "--model", "some-model", "--offline")
		if code != ExitUsage {
			t.Fatalf("exit = %d, want %d\n%s", code, ExitUsage, stdout)
		}
		for _, want := range []string{"[fail]     model (default)", "offline mode", "Result: a required check failed."} {
			if !strings.Contains(stdout, want) {
				t.Errorf("output lacks %q:\n%s", want, stdout)
			}
		}
		if strings.Contains(stdout, "placeholder-") {
			t.Error("the key value was printed")
		}
	})
}

func TestDoctorUsageErrors(t *testing.T) {
	if code, stdout, stderr := run("doctor", "--config", filepath.Join(t.TempDir(), "absent.toml")); code != ExitUsage || stdout != "" || !strings.Contains(stderr, "spackle doctor: read config") {
		t.Errorf("missing config: code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}
	if code, _, stderr := run("doctor", "--no-such-flag"); code != ExitUsage || !strings.Contains(stderr, "no-such-flag") {
		t.Errorf("unknown flag: code=%d stderr=%q", code, stderr)
	}
	if code, stdout, stderr := run("doctor", "--help"); code != ExitOK || stderr != "" || !strings.Contains(stdout, "spackle doctor [flags]") {
		t.Errorf("help: code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}
}

// Without --allow-model the MCP doctor tool must not look at the configured
// model at all: its rows are replaced by one that says why no model is used.
func TestMCPDoctorHidesTheModelWithoutAllowModel(t *testing.T) {
	cfg := config.Default()
	cfg.Sandbox.Runtime = "none"

	modelRows := func(allowModel bool) (rows []string, total int) {
		checks := mcpDoctor(cfg, allowModel)(context.Background())
		for _, c := range checks {
			if c.Area == "Model" {
				rows = append(rows, c.Status+" "+c.Name+": "+c.Note)
			}
		}
		return rows, len(checks)
	}
	// git, the browser, the runtime, the seeders, nuclei, the exploitation
	// data and the model.
	want := 1 + 1 + 1 + len(seed.Builtin()) + len(seed.External()) + 1 + 1 + 1

	// No model configured: the plain "none configured" row, either way.
	for _, allow := range []bool{false, true} {
		rows, total := modelRows(allow)
		if len(rows) != 1 || !strings.HasPrefix(rows[0], "warn provider: none configured") || total != want {
			t.Errorf("no model, allow-model=%v: %d checks (want %d), model rows %q", allow, total, want, rows)
		}
	}

	// A model is configured but the server may not use it. The key is
	// absent, so a probe would show as a "fail" row if one were attempted.
	t.Setenv("ANTHROPIC_API_KEY", "")
	cfg.Model = config.Model{Provider: "anthropic", Model: "some-model"}
	rows, total := modelRows(false)
	if len(rows) != 1 || !strings.HasPrefix(rows[0], "warn provider: ") || !strings.Contains(rows[0], "without --allow-model") || total != want {
		t.Errorf("model held back: %d checks (want %d), model rows %q", total, want, rows)
	}

	// With --allow-model the model is checked, and the missing key shows.
	rows, _ = modelRows(true)
	if len(rows) != 1 || !strings.HasPrefix(rows[0], "fail model (default): ") || !strings.Contains(rows[0], "ANTHROPIC_API_KEY") {
		t.Errorf("model allowed: model rows %q", rows)
	}
}

func TestSplitList(t *testing.T) {
	cases := map[string][]string{
		"":                   nil,
		" , ,":               nil,
		"json":               {"json"},
		"sarif,markdown":     {"sarif", "markdown"},
		" sarif , markdown,": {"sarif", "markdown"},
	}
	for in, want := range cases {
		got := splitList(in)
		if strings.Join(got, "|") != strings.Join(want, "|") || len(got) != len(want) {
			t.Errorf("splitList(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestWantColorOnlyOnATerminal(t *testing.T) {
	t.Setenv("NO_COLOR", "")
	t.Setenv("TERM", "xterm")
	if wantColor(&bytes.Buffer{}) {
		t.Error("color for a writer that is not a file")
	}
	path := filepath.Join(t.TempDir(), "out.txt")
	f, err := os.Create(path) //nolint:gosec // a file the test itself names
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	if wantColor(f) {
		t.Error("color for a regular file")
	}

	// The null device is a character device, like a terminal, so it shows
	// that NO_COLOR and TERM=dumb win even there.
	null, err := os.OpenFile(os.DevNull, os.O_WRONLY, 0)
	if err != nil {
		t.Skipf("the null device cannot be opened: %v", err)
	}
	defer func() { _ = null.Close() }()
	t.Setenv("NO_COLOR", "1")
	if wantColor(null) {
		t.Error("color although NO_COLOR is set")
	}
	t.Setenv("NO_COLOR", "")
	t.Setenv("TERM", "dumb")
	if wantColor(null) {
		t.Error("color although TERM is dumb")
	}
}

// spackle rules lists every built-in rule, and a scan warns about a
// disable_rules entry that looks like a built-in id but names none.
func TestRulesListAndDisableRulesTypo(t *testing.T) {
	code, stdout, _ := run("rules", "--format", "json")
	var got struct {
		Rules []seed.RuleInfo `json:"rules"`
	}
	if code != ExitOK || json.Unmarshal([]byte(stdout), &got) != nil || len(got.Rules) != len(seed.BuiltinRules()) {
		t.Fatalf("rules: code=%d, %d rules", code, len(got.Rules))
	}
	if code, stdout, _ := run("rules"); code != ExitOK || !strings.Contains(stdout, "py-sql-fstring") {
		t.Fatalf("rules text: code=%d", code)
	}
	cfg, _ := stateConfig(t, "none")
	body, err := os.ReadFile(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cfg, append(body, []byte("\n[scan]\ndisable_rules = [\"py-sql-fstrng\", \"semgrep:some.rule\"]\n")...), 0o600); err != nil {
		t.Fatal(err)
	}
	_, _, stderr := run("scan", plantedTarget(t, criticalFlaw), "--config", cfg, "--offline", "--format", "json")
	if !strings.Contains(stderr, "py-sql-fstrng") || strings.Contains(stderr, "semgrep:some.rule") {
		t.Fatalf("stderr = %s", stderr)
	}
}

// verify --format json prints every outcome as one document, and --finding
// passes only the named, existing ids to the engine.
func TestVerifyJSONAndFinding(t *testing.T) {
	cfg, stateDir := stateConfig(t, "none")
	target := plantedTarget(t, criticalFlaw)
	if code, _, stderr := run("scan", target, "--config", cfg, "--offline", "--format", "json"); code != ExitFindings {
		t.Fatalf("scan: exit = %d\nstderr: %s", code, stderr)
	}
	var stored struct {
		Findings []struct {
			ID string `json:"id"`
		} `json:"findings"`
	}
	if err := json.Unmarshal(mustRead(t, filepath.Join(onlyRunDir(t, stateDir), "reports", "report.json")), &stored); err != nil || len(stored.Findings) == 0 {
		t.Fatalf("stored findings: %v", err)
	}
	id := stored.Findings[0].ID

	var asked []string
	old := verifyEngine
	verifyEngine = func(_ context.Context, o engine.VerifyOptions) ([]engine.VerifyOutcome, error) {
		asked = o.Findings
		return []engine.VerifyOutcome{
			{FindingID: id, Title: "t1", Note: "no longer succeeds"},
			{FindingID: "SPK-00000002", Title: "t2", Reproduces: true, Note: "still prints the marker"},
			{FindingID: "SPK-00000003", Title: "t3", Inconclusive: true, Note: "timed out"},
		}, nil
	}
	t.Cleanup(func() { verifyEngine = old })

	code, stdout, stderr := run("verify", "latest", "--config", cfg, "--format", "json", "--finding", strings.ToLower(id))
	var got struct {
		Outcomes []struct {
			FindingID string `json:"finding_id"`
			State     string `json:"state"`
		} `json:"outcomes"`
		Still       int `json:"still"`
		Fixed       int `json:"fixed"`
		NotVerified int `json:"not_verified"`
	}
	if code != ExitFindings || json.Unmarshal([]byte(stdout), &got) != nil {
		t.Fatalf("exit = %d\nstdout: %s\nstderr: %s", code, stdout, stderr)
	}
	if len(got.Outcomes) != 3 || got.Outcomes[0].State != "fixed" || got.Outcomes[1].State != "still_reproduces" || got.Outcomes[2].State != "not_verified" || got.Still != 1 || got.Fixed != 1 || got.NotVerified != 1 {
		t.Fatalf("json = %+v", got)
	}
	if len(asked) != 1 || asked[0] != id {
		t.Fatalf("the engine was asked for %v, want only %s", asked, id)
	}
	for _, bad := range []string{"SPK-00000000", "not-an-id"} {
		if code, _, stderr := run("verify", "latest", "--config", cfg, "--finding", bad); code != ExitUsage || stderr == "" {
			t.Errorf("--finding %s: exit = %d", bad, code)
		}
	}
	if code, _, _ := run("verify", "latest", "--config", cfg, "--format", "xml"); code != ExitUsage {
		t.Errorf("--format xml: exit = %d", code)
	}
}

// A finding accepted in a baseline that still reproduces is reported but
// does not make verify exit 1, as it does not fail scan.
func TestVerifyAcceptedFindingDoesNotFail(t *testing.T) {
	cfg, stateDir := stateConfig(t, "none")
	target := plantedTarget(t, criticalFlaw)
	if code, _, stderr := run("scan", target, "--config", cfg, "--offline", "--format", "json"); code != ExitFindings {
		t.Fatalf("scan: exit = %d\nstderr: %s", code, stderr)
	}
	bl := filepath.Join(t.TempDir(), "baseline.json")
	if code, _, stderr := run("baseline", "latest", "--config", cfg, "--out", bl, "--reason", "known and tracked"); code != ExitOK {
		t.Fatalf("baseline: exit = %d\nstderr: %s", code, stderr)
	}
	if code, _, stderr := run("scan", target, "--config", cfg, "--offline", "--format", "json", "--baseline", bl); code != ExitOK {
		t.Fatalf("rescan: exit = %d\nstderr: %s", code, stderr)
	}
	runs, _ := os.ReadDir(filepath.Join(stateDir, "runs"))
	var stored struct {
		Findings []struct {
			ID     string `json:"id"`
			Status string `json:"status"`
		} `json:"findings"`
	}
	latest := filepath.Join(stateDir, "runs", runs[len(runs)-1].Name())
	if err := json.Unmarshal(mustRead(t, filepath.Join(latest, "reports", "report.json")), &stored); err != nil || len(stored.Findings) == 0 {
		t.Fatalf("stored findings %+v (%v)", stored.Findings, err)
	}
	var outcomes []engine.VerifyOutcome
	for _, f := range stored.Findings {
		if f.Status != "accepted" {
			t.Fatalf("finding %s is %s after the baseline", f.ID, f.Status)
		}
		outcomes = append(outcomes, engine.VerifyOutcome{FindingID: f.ID, Title: "t", Reproduces: true, Note: "the rescan found it again"})
	}
	old := verifyEngine
	verifyEngine = func(context.Context, engine.VerifyOptions) ([]engine.VerifyOutcome, error) {
		return outcomes, nil
	}
	t.Cleanup(func() { verifyEngine = old })
	code, stdout, stderr := run("verify", "latest", "--config", cfg)
	if code != ExitOK || !strings.Contains(stdout+stderr, "accepted in a baseline") {
		t.Fatalf("exit = %d\nstdout: %s\nstderr: %s", code, stdout, stderr)
	}
}
