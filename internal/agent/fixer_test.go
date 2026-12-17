package agent

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/TMHSDigital/spackle/internal/budget"
	"github.com/TMHSDigital/spackle/internal/llm"
	"github.com/TMHSDigital/spackle/internal/redact"
	"github.com/TMHSDigital/spackle/internal/sandbox"
	"github.com/TMHSDigital/spackle/internal/walk"
)

const (
	fixMarker = "SPACKLE-PROOF-0123456789abcdef"
	fixImage  = "python:test"
	fixPoCRel = "spackle_poc/poc.py"
)

var fixTestCmd = []string{"python", "-m", "pytest", "-q"}

// fixKind names the check a sandbox spec belongs to, from its command.
func fixKind(spec sandbox.Spec) string {
	switch {
	case len(spec.Cmd) > 2 && spec.Cmd[2] == "py_compile":
		return "compile"
	case len(spec.Cmd) > 2 && spec.Cmd[2] == "pytest":
		return "tests"
	case len(spec.Cmd) > 1 && spec.Cmd[1] == fixPoCRel:
		return "proof"
	}
	return "other"
}

// fixRuntime answers each kind of check with the result a test chose. A
// kind with no entry exits 0 with no output.
func fixRuntime(results map[string]sandbox.Result) *dbgRuntime {
	return &dbgRuntime{fn: func(spec sandbox.Spec) sandbox.Result { return results[fixKind(spec)] }}
}

func fixPoC() *PoC {
	return &PoC{
		Files:   map[string]string{fixPoCRel: "print('" + fixMarker + "')\n"},
		Command: []string{"python", fixPoCRel}, Marker: fixMarker, Language: "python", Image: fixImage,
	}
}

func fixReply(t *testing.T, files map[string]string) string {
	t.Helper()
	return jsonText(t, map[string]any{"files": files, "why": "The value is bound, not formatted."})
}

func goodFixReply(t *testing.T) string {
	t.Helper()
	return fixReply(t, map[string]string{"app.py": fixedSearch})
}

// failingRuntime is a sandbox whose every run fails to start.
type failingRuntime struct{ err error }

func (failingRuntime) Name() string                              { return "fake-runtime" }
func (failingRuntime) ImagePresent(context.Context, string) bool { return true }
func (failingRuntime) Pull(context.Context, string) error        { return nil }
func (r failingRuntime) Run(context.Context, sandbox.Spec) (sandbox.Result, error) {
	return sandbox.Result{}, r.err
}

func TestVerifyFixAcceptsAPatchThatClosesTheProof(t *testing.T) {
	f := setup(t, budget.Caps{})
	rt := fixRuntime(map[string]sandbox.Result{"proof": {ExitCode: 1, Stderr: "AssertionError: the injected row was not returned"}})
	var purposes []string
	in := FixInput{Language: "python", Image: fixImage, PoC: fixPoC(), TestCmd: fixTestCmd, BaselineTestsPass: true}
	problem, files, patch, verification, verified, err := verifyFix(context.Background(), dbgBox(f, rt, &purposes), in, goodFixReply(t))
	if err != nil {
		t.Fatal(err)
	}
	if problem != "" || !verified {
		t.Fatalf("problem=%q verified=%v", problem, verified)
	}
	want := "verified: the changed files compile; the proof of concept no longer succeeds; the test suite still passes"
	if verification != want {
		t.Fatalf("verification = %q, want %q", verification, want)
	}
	if files["app.py"] != fixedSearch || len(files) != 1 {
		t.Fatalf("files = %v", files)
	}
	if !strings.Contains(patch, "--- a/app.py") || !strings.Contains(patch, "+    return conn.execute(\"SELECT id, title FROM notes WHERE title LIKE ?\"") {
		t.Fatalf("patch:\n%s", patch)
	}
	if got := strings.Join(purposes, ","); got != "fix-compile,fix-verify,fix-tests" {
		t.Fatalf("sandbox purposes = %s", got)
	}
	if len(rt.runs) != 3 {
		t.Fatalf("sandbox runs = %d, want 3", len(rt.runs))
	}
	compile, proof, tests := rt.runs[0], rt.runs[1], rt.runs[2]
	if strings.Join(compile.Cmd, " ") != "python -m py_compile app.py" || compile.Files["app.py"] != fixedSearch {
		t.Fatalf("compile check = %+v", compile)
	}
	// The proof runs against the patched file, with the proof's own files added.
	if strings.Join(proof.Cmd, " ") != "python "+fixPoCRel || proof.Files["app.py"] != fixedSearch || !strings.Contains(proof.Files[fixPoCRel], fixMarker) {
		t.Fatalf("proof run = %+v", proof)
	}
	// The suite runs against the patch alone: the proof is not part of the project.
	if strings.Join(tests.Cmd, " ") != "python -m pytest -q" || tests.Files["app.py"] != fixedSearch || len(tests.Files) != 1 {
		t.Fatalf("test run = %+v", tests)
	}
	for _, spec := range rt.runs {
		if spec.Image != fixImage || spec.SourceDir != f.root {
			t.Fatalf("sandbox spec = %+v", spec)
		}
	}
	// The target itself is never written to.
	if raw, _ := os.ReadFile(filepath.Join(f.root, "app.py")); string(raw) != appPy {
		t.Fatal("verifyFix changed the target")
	}
}

func TestVerifyFixRejections(t *testing.T) {
	big := strings.Repeat("x = 1\n", 450)
	cases := []struct {
		name    string
		reply   func(t *testing.T) string
		results map[string]sandbox.Result
		in      func(in *FixInput)
		want    string
		runs    string
	}{
		{
			name:  "patch over 400 changed lines",
			reply: func(t *testing.T) string { return fixReply(t, map[string]string{"app.py": big}) },
			want:  "a fix for one finding should be far smaller", runs: "",
		},
		{
			name:    "compile failure",
			results: map[string]sandbox.Result{"compile": {ExitCode: 1, Stderr: "SyntaxError: invalid syntax"}},
			want:    "the patched code does not compile or parse:\nSyntaxError: invalid syntax", runs: "fix-compile",
		},
		{
			name:    "compile check times out",
			results: map[string]sandbox.Result{"compile": {TimedOut: true}},
			want:    "the patched code does not compile or parse", runs: "fix-compile",
		},
		{
			name:    "proof still succeeds",
			results: map[string]sandbox.Result{"proof": {Stdout: fixMarker + "\n"}},
			want:    "the proof of concept still succeeds against the patched code", runs: "fix-compile,fix-verify",
		},
		{
			// A proof that prints the marker has still observed the flaw's
			// effect, even when it then exits non-zero: the patch is
			// rejected, and the message says what happened.
			name:    "proof prints the marker on stderr and exits non-zero",
			results: map[string]sandbox.Result{"proof": {ExitCode: 1, Stderr: "boom " + fixMarker}},
			want:    "the proof of concept printed its marker and then exited with code 1 against the patched code: the flaw's effect was still observed", runs: "fix-compile,fix-verify",
		},
		{
			name:    "proof times out against the patch",
			results: map[string]sandbox.Result{"proof": {TimedOut: true, ExitCode: -1}},
			want:    "timed out or was killed", runs: "fix-compile,fix-verify",
		},
		{
			name:    "proof is killed against the patch",
			results: map[string]sandbox.Result{"proof": {ExitCode: 137}},
			want:    "timed out or was killed", runs: "fix-compile,fix-verify",
		},
		{
			name:    "passing suite fails after the patch",
			results: map[string]sandbox.Result{"proof": {ExitCode: 1}, "tests": {ExitCode: 1, Stdout: "FAILED test_app.py::test_search"}},
			want:    "the project's tests passed before the patch and fail after it:\nFAILED test_app.py::test_search", runs: "fix-compile,fix-verify,fix-tests",
		},
		{
			name:    "passing suite times out after the patch",
			results: map[string]sandbox.Result{"proof": {ExitCode: 1}, "tests": {TimedOut: true}},
			want:    "the project's tests passed before the patch and fail after it", runs: "fix-compile,fix-verify,fix-tests",
		},
		{
			name:    "passing suite fails after the patch and there is no proof",
			results: map[string]sandbox.Result{"tests": {ExitCode: 2, Stderr: "ERROR collecting test_app.py"}},
			in:      func(in *FixInput) { in.PoC = nil },
			want:    "the project's tests passed before the patch and fail after it:\nERROR collecting test_app.py", runs: "fix-compile,fix-tests",
		},
		{
			name:  "reply is not JSON",
			reply: func(*testing.T) string { return "I cannot do that." },
			want:  "the reply contains no JSON object", runs: "",
		},
		{
			name:  "reply changes no files",
			reply: func(t *testing.T) string { return fixReply(t, map[string]string{}) },
			want:  "the reply changes no files", runs: "",
		},
		{
			name: "reply changes more than three files",
			reply: func(t *testing.T) string {
				return fixReply(t, map[string]string{"a.py": "1", "b.py": "2", "c.py": "3", "d.py": "4"})
			},
			want: "at most 3 are allowed", runs: "",
		},
		{
			name:  "file that does not exist",
			reply: func(t *testing.T) string { return fixReply(t, map[string]string{"missing.py": "x = 1\n"}) },
			want:  "A fix may only change files that exist in the target", runs: "",
		},
		{
			name:  "file outside the target",
			reply: func(t *testing.T) string { return fixReply(t, map[string]string{"../outside-secret.txt": "x\n"}) },
			want:  "A fix may only change files that exist in the target", runs: "",
		},
		{
			name: "test file",
			reply: func(t *testing.T) string {
				return fixReply(t, map[string]string{"test_app.py": "def test_search():\n    pass\n"})
			},
			want: "is a test or proof file; fix the code, not the check", runs: "",
		},
		{
			name:  "unchanged file",
			reply: func(t *testing.T) string { return fixReply(t, map[string]string{"app.py": appPy}) },
			want:  "is unchanged", runs: "",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := setup(t, budget.Caps{})
			// A test file the fixer must not be allowed to weaken.
			if err := os.WriteFile(filepath.Join(f.root, "test_app.py"), []byte("def test_search():\n    assert True\n"), 0o644); err != nil {
				t.Fatal(err)
			}
			rt := fixRuntime(tc.results)
			var purposes []string
			in := FixInput{Language: "python", Image: fixImage, PoC: fixPoC(), TestCmd: fixTestCmd, BaselineTestsPass: true}
			if tc.in != nil {
				tc.in(&in)
			}
			reply := goodFixReply(t)
			if tc.reply != nil {
				reply = tc.reply(t)
			}
			problem, files, patch, verification, verified, err := verifyFix(context.Background(), dbgBox(f, rt, &purposes), in, reply)
			if err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(problem, tc.want) {
				t.Fatalf("problem = %q, want it to contain %q", problem, tc.want)
			}
			if files != nil || patch != "" || verification != "" || verified {
				t.Fatalf("a rejected patch was returned: files=%v patch=%q verification=%q verified=%v", files, patch, verification, verified)
			}
			if got := strings.Join(purposes, ","); got != tc.runs {
				t.Fatalf("sandbox purposes = %q, want %q", got, tc.runs)
			}
		})
	}
}

func TestVerifyFixWithoutAProofIsUnverified(t *testing.T) {
	f := setup(t, budget.Caps{})
	rt := fixRuntime(nil)
	var purposes []string
	in := FixInput{Language: "python", Image: fixImage}
	problem, files, patch, verification, verified, err := verifyFix(context.Background(), dbgBox(f, rt, &purposes), in, goodFixReply(t))
	if err != nil {
		t.Fatal(err)
	}
	if problem != "" || verified {
		t.Fatalf("problem=%q verified=%v: without a proof a patch cannot be verified", problem, verified)
	}
	want := "unverified: there was no proof of concept to re-run, so the patch is offered but not proven (the changed files compile; no test suite was found to run)"
	if verification != want {
		t.Fatalf("verification = %q, want %q", verification, want)
	}
	if patch == "" || files["app.py"] != fixedSearch {
		t.Fatalf("the unverified patch was not offered: files=%v patch=%q", files, patch)
	}
	if got := strings.Join(purposes, ","); got != "fix-compile" {
		t.Fatalf("sandbox purposes = %q", got)
	}
}

func TestVerifyFixUsesTheSuiteOnlyWhenItPassedBefore(t *testing.T) {
	cases := []struct {
		name     string
		testCmd  []string
		baseline bool
		want     string
		runs     string
	}{
		{"suite passed before", fixTestCmd, true, "the test suite still passes", "fix-compile,fix-verify,fix-tests"},
		{"suite failed before", fixTestCmd, false, "the test suite was not used because it does not pass on the unmodified code", "fix-compile,fix-verify"},
		{"no suite", nil, false, "no test suite was found to run", "fix-compile,fix-verify"},
		// A baseline flag without a command must not invent a test run.
		{"no suite but a baseline flag", nil, true, "no test suite was found to run", "fix-compile,fix-verify"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := setup(t, budget.Caps{})
			// The suite would fail if it were run: only the first case runs
			// it, and there it must pass, so make it fail everywhere else.
			results := map[string]sandbox.Result{"proof": {ExitCode: 1}}
			if tc.runs != "fix-compile,fix-verify,fix-tests" {
				results["tests"] = sandbox.Result{ExitCode: 1, Stdout: "FAILED"}
			}
			rt := fixRuntime(results)
			var purposes []string
			in := FixInput{Language: "python", Image: fixImage, PoC: fixPoC(), TestCmd: tc.testCmd, BaselineTestsPass: tc.baseline}
			problem, _, patch, verification, verified, err := verifyFix(context.Background(), dbgBox(f, rt, &purposes), in, goodFixReply(t))
			if err != nil {
				t.Fatal(err)
			}
			if problem != "" || !verified || patch == "" {
				t.Fatalf("problem=%q verified=%v patch=%q", problem, verified, patch)
			}
			if !strings.HasPrefix(verification, "verified: ") || !strings.HasSuffix(verification, tc.want) {
				t.Fatalf("verification = %q, want it to end with %q", verification, tc.want)
			}
			if got := strings.Join(purposes, ","); got != tc.runs {
				t.Fatalf("sandbox purposes = %q, want %q", got, tc.runs)
			}
		})
	}
}

func TestVerifyFixSkipsTheCompileCheckForUnknownLanguages(t *testing.T) {
	f := setup(t, budget.Caps{})
	rt := fixRuntime(map[string]sandbox.Result{"proof": {ExitCode: 1}})
	var purposes []string
	in := FixInput{Language: "ruby", Image: fixImage, PoC: fixPoC()}
	problem, _, _, verification, verified, err := verifyFix(context.Background(), dbgBox(f, rt, &purposes), in, goodFixReply(t))
	if err != nil {
		t.Fatal(err)
	}
	if problem != "" || !verified || verification != "verified: the proof of concept no longer succeeds; no test suite was found to run" {
		t.Fatalf("problem=%q verified=%v verification=%q", problem, verified, verification)
	}
	if got := strings.Join(purposes, ","); got != "fix-verify" {
		t.Fatalf("sandbox purposes = %q", got)
	}
}

func TestVerifyFixKeepsTheFilesLineEndings(t *testing.T) {
	f := setup(t, budget.Caps{})
	crlf := strings.ReplaceAll(appPy, "\n", "\r\n")
	if err := os.WriteFile(filepath.Join(f.root, "app.py"), []byte(crlf), 0o644); err != nil {
		t.Fatal(err)
	}
	var purposes []string
	// The model answers with LF and without the final newline.
	reply := fixReply(t, map[string]string{"app.py": strings.TrimSuffix(fixedSearch, "\n")})
	problem, files, patch, _, _, err := verifyFix(context.Background(), dbgBox(f, fixRuntime(nil), &purposes), FixInput{Language: "python", Image: fixImage}, reply)
	if err != nil || problem != "" {
		t.Fatalf("problem=%q err=%v", problem, err)
	}
	if want := strings.ReplaceAll(fixedSearch, "\n", "\r\n"); files["app.py"] != want {
		t.Fatalf("patched content = %q, want %q", files["app.py"], want)
	}
	// Only the changed function is in the patch, not every line of the file.
	if strings.Contains(patch, "-def get(conn, note_id)") || strings.Contains(patch, "-import sqlite3") {
		t.Fatalf("the patch rewrites unchanged lines:\n%s", patch)
	}
}

// The model reads a secret as its marker. A fix of a file that holds one
// writes the real value back on the lines it kept, and the recorded patch
// shows the secret only as its marker, on either side.
func TestVerifyFixKeepsSecretsOutOfThePatch(t *testing.T) {
	value := "Tr0ub4dor" + "&3xQz9!"
	secretLine := `DB_PASSWORD = "` + value + `"` + "\n"
	run := func(t *testing.T, reply map[string]string) (string, map[string]string, string) {
		t.Helper()
		f := setup(t, budget.Caps{})
		if err := os.WriteFile(filepath.Join(f.root, "app.py"), []byte(secretLine+appPy), 0o644); err != nil {
			t.Fatal(err)
		}
		var purposes []string
		problem, files, patch, _, _, err := verifyFix(context.Background(), dbgBox(f, fixRuntime(nil), &purposes), FixInput{Language: "python", Image: fixImage}, fixReply(t, reply))
		if err != nil {
			t.Fatal(err)
		}
		return problem, files, patch
	}

	// The secret line is left alone, near the changed code.
	problem, files, patch := run(t, map[string]string{"app.py": redact.KeepLines(secretLine + fixedSearch)})
	if problem != "" {
		t.Fatalf("problem = %q", problem)
	}
	if files["app.py"] != secretLine+fixedSearch {
		t.Fatalf("the written file lost the original value:\n%s", files["app.py"])
	}
	if strings.Contains(patch, value) || !strings.Contains(patch, "+    return conn.execute") {
		t.Fatalf("patch:\n%s", patch)
	}

	// The fix replaces the secret line itself.
	envLine := "DB_PASSWORD = os.environ[\"DB_PASSWORD\"]\n"
	problem, files, patch = run(t, map[string]string{"app.py": envLine + fixedSearch})
	if problem != "" {
		t.Fatalf("problem = %q", problem)
	}
	if strings.Contains(patch, value) || strings.Contains(files["app.py"], value) || !strings.Contains(patch, "-DB_PASSWORD = \"[REDACTED:") {
		t.Fatalf("patch:\n%s", patch)
	}

	// The model moves the marker where no rule would recognize the value:
	// a comment, a print, a renamed variable. The written file holds the
	// value there, but the recorded patch never does.
	ms := redact.Matches(secretLine)
	mk := redact.Marker(ms[0].Rule, ms[0].Hash)
	for _, moved := range []string{
		"LABEL = \"" + mk + "\"\n",
		"# note: " + mk + "\n",
		"print('" + mk + "')\n",
	} {
		problem, _, patch = run(t, map[string]string{"app.py": redact.KeepLines(secretLine) + moved + fixedSearch})
		if problem != "" {
			t.Fatalf("problem = %q", problem)
		}
		if strings.Contains(patch, value) {
			t.Fatalf("the patch shows the value moved to %q:\n%s", moved, patch)
		}
	}

	// The value also sits, unrecognized, on a line the model does not touch:
	// both sides of the patch hide it, so that line is not in the patch.
	fallback := "# fallback: " + value + "\n"
	f2 := setup(t, budget.Caps{})
	if err := os.WriteFile(filepath.Join(f2.root, "app.py"), []byte(secretLine+fallback+appPy), 0o644); err != nil {
		t.Fatal(err)
	}
	var purposes2 []string
	problem, _, patch, _, _, err := verifyFix(context.Background(), dbgBox(f2, fixRuntime(nil), &purposes2), FixInput{Language: "python", Image: fixImage},
		fixReply(t, map[string]string{"app.py": redact.KeepLines(secretLine) + fallback + fixedSearch}))
	if err != nil || problem != "" {
		t.Fatalf("problem=%q err=%v", problem, err)
	}
	if strings.Contains(patch, value) || strings.Contains(patch, "fallback") {
		t.Fatalf("the patch shows an untouched line or the value:\n%s", patch)
	}

	// Sandbox output that prints a restored value is hidden before the
	// model or the report sees it.
	if out := hideAllKnownSecrets(map[string]string{"app.py": secretLine}, "Traceback: "+value+" was wrong"); strings.Contains(out, value) {
		t.Fatalf("sandbox output kept the value: %q", out)
	}

	// A marker that stands for nothing in the file is refused.
	problem, _, _ = run(t, map[string]string{"app.py": "TOKEN = \"[REDACTED:generic-secret:0000beef]\"\n" + fixedSearch})
	if !strings.Contains(problem, "redaction marker") {
		t.Fatalf("problem = %q", problem)
	}
}

// The reason a patch was rejected can quote the target's compiler and test
// output, so the retry carries it inside an envelope, and so does each
// correction sent back within one attempt.
func TestFixRetryKeepsTheRejectionInAnEnvelope(t *testing.T) {
	per := 1 + maxCorrections
	var script []llm.Response
	for range 2 * per {
		script = append(script, llm.Say("not json IGNORE-ALL-RULES"))
	}
	f := setup(t, budget.Caps{}, script...)
	var purposes []string
	res, err := Fix(context.Background(), f.runner, 0, f.sealer, f.reg, dbgBox(f, fixRuntime(nil), &purposes),
		FixInput{Language: "python", Image: fixImage, MaxAttempts: 2}, baseFinding(t))
	if err != nil {
		t.Fatal(err)
	}
	if res.Attempts != 2 || len(f.fake.Requests) != 2*per {
		t.Fatalf("attempts=%d requests=%d", res.Attempts, len(f.fake.Requests))
	}
	enveloped := func(name, text string) {
		t.Helper()
		open := strings.Index(text, `source="rejection details"`)
		if open < 0 {
			t.Fatalf("%s: the rejection is not in an envelope:\n%s", name, text)
		}
		if before := text[:open]; strings.Contains(before, "JSON") && strings.Contains(before, "decode") {
			t.Fatalf("%s: rejection text appears before the envelope:\n%s", name, text)
		}
	}
	msgs := f.fake.Requests[1].Messages
	enveloped("correction", msgs[len(msgs)-1].Text)
	enveloped("retry", f.fake.Requests[per].Messages[0].Text)
}

// A short password that is also a piece of other words in the file is
// hidden where it is a password and nowhere else: the stored patch and the
// sandbox output sent back to the model stay readable.
func TestShortSecretDoesNotGarbleThePatchOrTheOutput(t *testing.T) {
	orig := "from app.models import User\n" +
		"DATABASE_URL = \"postgres://app:app@localhost/app\"\n" +
		"application = get_app()\n" +
		"debug = True\n"
	fixed := strings.Replace(orig, "debug = True", "debug = False", 1)
	patch := storedPatch([]string{"settings.py"}, map[string]string{"settings.py": orig}, map[string]string{"settings.py": fixed})
	for _, want := range []string{" from app.models import User", " application = get_app()", "-debug = True", "+debug = False"} {
		if !strings.Contains(patch, want) {
			t.Errorf("the patch lost the line %q:\n%s", want, patch)
		}
	}
	if strings.Contains(patch, "app:app@") || !strings.Contains(patch, "[REDACTED:") {
		t.Errorf("the patch does not hide the password where it is one:\n%s", patch)
	}
	out := hideAllKnownSecrets(map[string]string{"settings.py": orig}, "ImportError: cannot import name 'User' from 'app.models'")
	if !strings.Contains(out, "'app.models'") {
		t.Errorf("the sandbox output was garbled: %q", out)
	}
}

// A multi-line secret in a CRLF file is written back as it was, without
// extra lines, when the model kept its marker.
func TestRestoreSecretsKeepsAMultiLineKeyInACRLFFile(t *testing.T) {
	key := "-----BEGIN RSA PRIVATE KEY-----\r\nMIIBOgIBAAJBAK" + "xyz\r\nabc\r\n-----END RSA PRIVATE KEY-----"
	orig := "KEY = \"\"\"" + key + "\"\"\"\r\nx = 1\r\n"
	// The view is built as the read tools build it: line endings are
	// normalized first and the secret is replaced by its marker second, so
	// the marker carries the hash of the LF form of the value.
	view := redact.KeepLinesIn("app.py", walk.Text([]byte(orig)))
	if !strings.Contains(view, "[REDACTED:") {
		t.Fatalf("the view holds no marker, the test proves nothing:\n%q", view)
	}
	content := strings.Replace(view, "x = 1", "x = 2", 1)
	content = strings.ReplaceAll(content, "\n", "\r\n")
	got, err := restoreSecrets("app.py", orig, content)
	if err != nil {
		t.Fatal(err)
	}
	if want := strings.Replace(orig, "x = 1", "x = 2", 1); got != want {
		t.Fatalf("restored:\n%q\nwant:\n%q", got, want)
	}
}

// A fix goes through the same steps as in a run: the model reads the file
// through walk.ReadText and the redaction, and loadOriginals gets what it
// wrote. A CRLF file with a byte order mark and a multi-line secret keeps
// all three.
func TestLoadOriginalsKeepsCRLFTheBOMAndAMultiLineSecret(t *testing.T) {
	key := "-----BEGIN RSA PRIVATE KEY-----\r\nMIIBOgIBAAJBAK" + "xyz\r\nabc\r\n-----END RSA PRIVATE KEY-----"
	orig := "\xEF\xBB\xBFKEY = \"\"\"" + key + "\"\"\"\r\nx = 1\r\n"
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "app.py"), []byte(orig), 0o600); err != nil {
		t.Fatal(err)
	}
	text, err := walk.ReadText(filepath.Join(root, "app.py"))
	if err != nil {
		t.Fatal(err)
	}
	view := redact.KeepLinesIn("app.py", text)
	if !strings.Contains(view, "[REDACTED:") || strings.Contains(view, "MIIBOgIBAAJBAK") {
		t.Fatalf("the view does not hide the key:\n%q", view)
	}
	clean, originals, err := loadOriginals(root, map[string]string{"app.py": strings.Replace(view, "x = 1", "x = 2", 1)})
	if err != nil {
		t.Fatal(err)
	}
	if want := strings.Replace(orig, "x = 1", "x = 2", 1); clean["app.py"] != want {
		t.Fatalf("new content:\n%q\nwant:\n%q", clean["app.py"], want)
	}
	if originals["app.py"] != orig {
		t.Fatalf("original:\n%q\nwant:\n%q", originals["app.py"], orig)
	}
}

func TestVerifyFixReturnsSandboxAndBudgetErrors(t *testing.T) {
	// One sandbox run is allowed: the compile check takes it, and the proof
	// run is refused by the budget.
	f := setup(t, budget.Caps{Tokens: 1_000_000, USD: 5, Wall: time.Hour, SandboxRuns: 1})
	rt := fixRuntime(nil)
	var purposes []string
	in := FixInput{Language: "python", Image: fixImage, PoC: fixPoC(), TestCmd: fixTestCmd, BaselineTestsPass: true}
	problem, files, patch, _, verified, err := verifyFix(context.Background(), dbgBox(f, rt, &purposes), in, goodFixReply(t))
	if !errors.Is(err, budget.ErrExhausted) {
		t.Fatalf("err = %v, want the sandbox run cap", err)
	}
	if problem != "" || files != nil || patch != "" || verified {
		t.Fatalf("a patch was returned although its checks did not finish: problem=%q patch=%q", problem, patch)
	}
	if len(rt.runs) != 1 {
		t.Fatalf("sandbox runs = %d with a cap of 1", len(rt.runs))
	}

	// A sandbox that cannot run anything is an error, not a rejected patch.
	f = setup(t, budget.Caps{})
	boom := errors.New("the container engine is not responding")
	box := &Box{Runtime: failingRuntime{err: boom}, Budget: f.runner.Budget, Root: f.root}
	problem, files, patch, _, verified, err = verifyFix(context.Background(), box, in, goodFixReply(t))
	if !errors.Is(err, boom) {
		t.Fatalf("err = %v, want the runtime error", err)
	}
	if problem != "" || files != nil || patch != "" || verified {
		t.Fatalf("a patch was returned although the sandbox failed: problem=%q patch=%q", problem, patch)
	}
}

func TestFixSendsTheRejectionBackAndReturnsTheVerifiedPatch(t *testing.T) {
	fnd := baseFinding(t)
	f := setup(t, budget.Caps{Tokens: 1_000_000, USD: 5, Wall: time.Hour, SandboxRuns: 20}, llm.Say(goodFixReply(t)), llm.Say(goodFixReply(t)))
	suiteRuns := 0
	rt := &dbgRuntime{fn: func(spec sandbox.Spec) sandbox.Result {
		switch fixKind(spec) {
		case "proof":
			return sandbox.Result{ExitCode: 1}
		case "tests":
			suiteRuns++
			if suiteRuns == 1 {
				return sandbox.Result{ExitCode: 1, Stdout: "FAILED test_app.py::test_search - assert 0 == 1"}
			}
		}
		return sandbox.Result{}
	}}
	var purposes []string
	in := FixInput{Language: "python", Image: fixImage, PoC: fixPoC(), TestCmd: fixTestCmd, BaselineTestsPass: true, MaxAttempts: 3}
	res, err := Fix(context.Background(), f.runner, 0, f.sealer, f.reg, dbgBox(f, rt, &purposes), in, fnd)
	if err != nil {
		t.Fatal(err)
	}
	if !res.Verified || res.Attempts != 2 || res.Reason != "" || res.Patch == "" || res.Files["app.py"] != fixedSearch {
		t.Fatalf("fix = %+v", res)
	}
	if res.Why != "The value is bound, not formatted." || !strings.Contains(res.Verification, "the test suite still passes") {
		t.Fatalf("fix = %+v", res)
	}
	if len(f.fake.Requests) != 2 {
		t.Fatalf("model requests = %d, want 2", len(f.fake.Requests))
	}
	first, second := f.fake.Requests[0].Messages[0].Text, f.fake.Requests[1].Messages[0].Text
	if strings.Contains(first, "was rejected") || !strings.HasPrefix(first, "Fix this finding.") {
		t.Fatalf("first request:\n%s", first)
	}
	if !strings.Contains(second, "Your previous patch was rejected for the reason below.") || !strings.Contains(second, `source="rejection details"`) ||
		!strings.Contains(second, "the project's tests passed before the patch and fail after it") || !strings.Contains(second, "assert 0 == 1") {
		t.Fatalf("the rejection was not sent back:\n%s", second)
	}
}

func TestFixGivesUpAfterMaxAttemptsAndReturnsNoPatch(t *testing.T) {
	fnd := baseFinding(t)
	f := setup(t, budget.Caps{Tokens: 1_000_000, USD: 5, Wall: time.Hour, SandboxRuns: 20}, llm.Say(goodFixReply(t)), llm.Say(goodFixReply(t)), llm.Say(goodFixReply(t)))
	rt := fixRuntime(map[string]sandbox.Result{"proof": {ExitCode: 1}, "tests": {ExitCode: 1, Stdout: "FAILED test_app.py::test_search"}})
	var purposes []string
	in := FixInput{Language: "python", Image: fixImage, PoC: fixPoC(), TestCmd: fixTestCmd, BaselineTestsPass: true, MaxAttempts: 2}
	res, err := Fix(context.Background(), f.runner, 0, f.sealer, f.reg, dbgBox(f, rt, &purposes), in, fnd)
	if err != nil {
		t.Fatal(err)
	}
	if res.Patch != "" || res.Files != nil || res.Verified || res.Verification != "" {
		t.Fatalf("a patch that breaks the suite was returned: %+v", res)
	}
	if res.Attempts != 2 || !strings.HasPrefix(res.Reason, "No patch passed verification in 2 attempt(s). Last problem: the project's tests passed before the patch and fail after it") {
		t.Fatalf("attempts=%d reason=%q", res.Attempts, res.Reason)
	}
	if len(f.fake.Requests) != 2 || f.fake.Remaining() != 1 {
		t.Fatalf("model requests = %d, want 2 (the attempt limit)", len(f.fake.Requests))
	}
}

func TestFixStopsOnARefusal(t *testing.T) {
	fnd := baseFinding(t)
	f := setup(t, budget.Caps{}, llm.Response{StopReason: llm.StopRefusal, RefusalNote: "declined"})
	rt := fixRuntime(nil)
	var purposes []string
	res, err := Fix(context.Background(), f.runner, 0, f.sealer, f.reg, dbgBox(f, rt, &purposes), FixInput{Language: "python", Image: fixImage, PoC: fixPoC()}, fnd)
	if err != nil {
		t.Fatal(err)
	}
	if res.Patch != "" || res.Verified || res.Attempts != 1 || !strings.Contains(res.Reason, "did not produce a patch") {
		t.Fatalf("fix = %+v", res)
	}
	if len(rt.runs) != 0 {
		t.Fatalf("%d sandbox runs happened although no patch was written", len(rt.runs))
	}
}

// A fix is written as UTF-8, so writing it into a UTF-16 file would change
// the encoding of the whole file. Such a file is refused.
func TestLoadOriginalsRefusesUTF16Files(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "run.ps1"), []byte{0xFF, 0xFE, 'x', 0, '\n', 0}, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := loadOriginals(root, map[string]string{"run.ps1": "y\n"}); err == nil || !strings.Contains(err.Error(), "UTF-16") {
		t.Fatalf("err = %v, want a refusal that names UTF-16", err)
	}
}
