package agent

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/TMHSDigital/spackle/internal/budget"
	"github.com/TMHSDigital/spackle/internal/llm"
	"github.com/TMHSDigital/spackle/internal/redact"
	"github.com/TMHSDigital/spackle/internal/sandbox"
)

const (
	searchOld = "    sql = f\"SELECT id, title FROM notes WHERE title LIKE '%{q}%'\"\n    return conn.execute(sql).fetchall()"
	searchNew = "    return conn.execute(\"SELECT id, title FROM notes WHERE title LIKE ?\", (\"%\" + q + \"%\",)).fetchall()"
)

func editReply(t *testing.T, edits ...FileEdit) string {
	t.Helper()
	return jsonText(t, map[string]any{"edits": edits, "why": "The value is bound, not formatted."})
}

func goodEditReply(t *testing.T) string {
	t.Helper()
	return editReply(t, FileEdit{Path: "app.py", Old: searchOld, New: searchNew})
}

// verifyStatic runs verifyFix with a sandbox that passes every check.
func verifyStatic(t *testing.T, f *fixture, reply string) (problem string, files map[string]string, patch string) {
	t.Helper()
	var purposes []string
	problem, files, patch, _, _, err := verifyFix(context.Background(), dbgBox(f, fixRuntime(nil), &purposes), FixInput{Language: "python", Image: fixImage}, reply)
	if err != nil {
		t.Fatal(err)
	}
	return problem, files, patch
}

func writeApp(t *testing.T, f *fixture, content string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(f.root, "app.py"), []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

// An edit reply and a whole-file reply for the same change produce the same
// files and the same stored patch.
func TestVerifyFixWithEditsMatchesTheWholeFileReply(t *testing.T) {
	f := setup(t, budget.Caps{})
	wantProblem, wantFiles, wantPatch := verifyStatic(t, f, goodFixReply(t))
	problem, files, patch := verifyStatic(t, f, goodEditReply(t))
	if wantProblem != "" || problem != "" {
		t.Fatalf("problems: whole file %q, edits %q", wantProblem, problem)
	}
	if files["app.py"] != fixedSearch || len(files) != 1 || files["app.py"] != wantFiles["app.py"] {
		t.Fatalf("files = %v", files)
	}
	if patch != wantPatch {
		t.Fatalf("edit patch:\n%s\nwhole-file patch:\n%s", patch, wantPatch)
	}
}

func TestVerifyFixAppliesEditsInOrder(t *testing.T) {
	f := setup(t, budget.Caps{})
	// The second edit matches only the text the first one wrote.
	problem, files, _ := verifyStatic(t, f, editReply(t,
		FileEdit{Path: "app.py", Old: searchOld, New: "    return run(q)"},
		FileEdit{Path: "./app.py", Old: "    return run(q)", New: searchNew},
	))
	if problem != "" || files["app.py"] != fixedSearch {
		t.Fatalf("problem=%q files=%v", problem, files)
	}
}

func TestVerifyFixRejectsBadEdits(t *testing.T) {
	cases := []struct {
		name  string
		edits []FileEdit
		files map[string]string
		want  string
	}{
		{"no match", []FileEdit{{Path: "app.py", Old: "sql = format(q)", New: "x"}}, nil,
			"edit 1: its old text was not found in app.py"},
		{"match after an earlier edit removed it", []FileEdit{
			{Path: "app.py", Old: searchOld, New: searchNew},
			{Path: "app.py", Old: "sql = f\"SELECT", New: "x"},
		}, nil, "edit 2: its old text was not found in app.py"},
		{"several matches", []FileEdit{{Path: "app.py", Old: "return conn.execute(", New: "return db.execute("}}, nil,
			"edit 1: its old text occurs 2 times in app.py"},
		{"empty old", []FileEdit{{Path: "app.py", Old: "", New: "x = 1\n"}}, nil, "edit 1 for app.py has an empty old"},
		{"no change", []FileEdit{{Path: "app.py", Old: "import sqlite3", New: "import sqlite3"}}, nil, "edit 1 for app.py changes nothing"},
		{"no path", []FileEdit{{Old: "import sqlite3", New: "import os"}}, nil, "edit 1 has no path"},
		{"file outside the target", []FileEdit{{Path: "../outside-secret.txt", Old: "TOP", New: "x"}}, nil,
			"A fix may only change files that exist in the target"},
		{"file that does not exist", []FileEdit{{Path: "missing.py", Old: "x", New: "y"}}, nil,
			"A fix may only change files that exist in the target"},
		{"test file", []FileEdit{{Path: "test_app.py", Old: "assert True", New: "pass"}}, nil,
			"is a test or proof file; fix the code, not the check"},
		{"edits and whole content for one file", []FileEdit{{Path: "app.py", Old: searchOld, New: searchNew}},
			map[string]string{"app.py": fixedSearch}, "app.py is given both as edits and as whole content"},
		{"more than three files", []FileEdit{{Path: "a.py", Old: "1", New: "2"}, {Path: "b.py", Old: "1", New: "2"}},
			map[string]string{"c.py": "3", "d.py": "4"}, "the reply changes 4 files; at most 3 are allowed"},
		{"edits that end where they began", []FileEdit{
			{Path: "app.py", Old: "import sqlite3", New: "import os"},
			{Path: "app.py", Old: "import os", New: "import sqlite3"},
		}, nil, "is unchanged"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := setup(t, budget.Caps{})
			if err := os.WriteFile(filepath.Join(f.root, "test_app.py"), []byte("def test_search():\n    assert True\n"), 0o644); err != nil {
				t.Fatal(err)
			}
			reply := jsonText(t, map[string]any{"edits": tc.edits, "files": tc.files, "why": "x"})
			problem, files, patch := verifyStatic(t, f, reply)
			if !strings.Contains(problem, tc.want) {
				t.Fatalf("problem = %q, want it to contain %q", problem, tc.want)
			}
			if files != nil || patch != "" {
				t.Fatalf("a rejected patch was returned: files=%v patch=%q", files, patch)
			}
		})
	}
}

// The model reads a CRLF file with LF line endings and sends its edits that
// way. The written file keeps CRLF, and the patch holds only the change.
func TestVerifyFixEditsKeepACRLFFile(t *testing.T) {
	f := setup(t, budget.Caps{})
	writeApp(t, f, "\xEF\xBB\xBF"+strings.ReplaceAll(appPy, "\n", "\r\n"))
	// The model may also send CRLF itself; either way the edit matches.
	for _, old := range []string{searchOld, strings.ReplaceAll(searchOld, "\n", "\r\n")} {
		problem, files, patch := verifyStatic(t, f, editReply(t, FileEdit{Path: "app.py", Old: old, New: searchNew}))
		if problem != "" {
			t.Fatalf("problem = %q", problem)
		}
		if want := "\xEF\xBB\xBF" + strings.ReplaceAll(fixedSearch, "\n", "\r\n"); files["app.py"] != want {
			t.Fatalf("patched content = %q, want %q", files["app.py"], want)
		}
		if strings.Contains(patch, "-import sqlite3") || strings.Contains(patch, "-def get(conn, note_id)") {
			t.Fatalf("the patch rewrites unchanged lines:\n%s", patch)
		}
	}
}

// A file with a secret is edited as the model read it, with the marker in
// place of the value. The value is written back where the marker is kept,
// it never shows in the patch, and a marker that stands for no secret in
// the file is refused, exactly as for a whole-file reply.
func TestVerifyFixEditsKeepSecrets(t *testing.T) {
	value := "Tr0ub4dor" + "&3xQz9!"
	secretLine := `DB_PASSWORD = "` + value + `"`
	ms := redact.Matches(secretLine + "\n")
	if len(ms) == 0 {
		t.Fatal("the test secret is not recognized, the test proves nothing")
	}
	mk := redact.Marker(ms[0].Rule, ms[0].Hash)
	shown := `DB_PASSWORD = "` + mk + `"`

	cases := []struct {
		name    string
		edits   []FileEdit
		want    string // the written file
		problem string
	}{
		{"edit next to the secret", []FileEdit{{Path: "app.py", Old: searchOld, New: searchNew}}, secretLine + "\n" + fixedSearch, ""},
		{"edit whose old and new keep the marker", []FileEdit{{Path: "app.py", Old: shown + "\nimport sqlite3", New: shown + "\nimport sqlite3, os"}},
			secretLine + "\n" + strings.Replace(appPy, "import sqlite3", "import sqlite3, os", 1), ""},
		{"edit that replaces the secret", []FileEdit{{Path: "app.py", Old: shown, New: `DB_PASSWORD = os.environ["DB_PASSWORD"]`}},
			`DB_PASSWORD = os.environ["DB_PASSWORD"]` + "\n" + appPy, ""},
		{"edit that writes a marker for no secret", []FileEdit{{Path: "app.py", Old: "import sqlite3", New: "import sqlite3\nTOKEN = \"[REDACTED:generic-secret:0000beef]\""}},
			"", "redaction marker"},
		{"edit whose old holds the real value", []FileEdit{{Path: "app.py", Old: secretLine, New: "DB_PASSWORD = None"}},
			"", "edit 1: its old text was not found in app.py"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := setup(t, budget.Caps{})
			writeApp(t, f, secretLine+"\n"+appPy)
			problem, files, patch := verifyStatic(t, f, editReply(t, tc.edits...))
			if tc.problem != "" {
				if !strings.Contains(problem, tc.problem) || files != nil {
					t.Fatalf("problem = %q, want it to contain %q", problem, tc.problem)
				}
				return
			}
			if problem != "" {
				t.Fatalf("problem = %q", problem)
			}
			if files["app.py"] != tc.want {
				t.Fatalf("written file:\n%s\nwant:\n%s", files["app.py"], tc.want)
			}
			if strings.Contains(patch, value) {
				t.Fatalf("the patch shows the secret:\n%s", patch)
			}
		})
	}
}

// A reply that fails the static checks is sent back in the same
// conversation, inside an envelope, and does not use up an attempt.
func TestFixCorrectsABadReplyInTheSameConversation(t *testing.T) {
	bad := editReply(t, FileEdit{Path: "app.py", Old: "sql = format(q)", New: "x"})
	f := setup(t, budget.Caps{Tokens: 1_000_000, USD: 5, Wall: time.Hour, SandboxRuns: 20}, llm.Say(bad), llm.Say(goodEditReply(t)))
	rt := fixRuntime(map[string]sandbox.Result{"proof": {ExitCode: 1}})
	var purposes []string
	in := FixInput{Language: "python", Image: fixImage, PoC: fixPoC(), MaxAttempts: 1}
	res, err := Fix(context.Background(), f.runner, 0, f.sealer, f.reg, dbgBox(f, rt, &purposes), in, baseFinding(t))
	if err != nil {
		t.Fatal(err)
	}
	if !res.Verified || res.Attempts != 1 || res.Files["app.py"] != fixedSearch {
		t.Fatalf("fix = %+v", res)
	}
	if len(f.fake.Requests) != 2 {
		t.Fatalf("model requests = %d, want 2", len(f.fake.Requests))
	}
	msgs := f.fake.Requests[1].Messages
	if len(msgs) != 3 || msgs[1].Text != bad {
		t.Fatalf("the correction did not continue the conversation: %+v", msgs)
	}
	last := msgs[2].Text
	if !strings.Contains(last, `source="rejection details"`) || !strings.Contains(last, "its old text was not found in app.py") {
		t.Fatalf("correction:\n%s", last)
	}
	// Only the corrected reply reached the sandbox.
	if got := strings.Join(purposes, ","); got != "fix-compile,fix-verify" {
		t.Fatalf("sandbox purposes = %q", got)
	}
}

// The corrections stop after a few rounds, and then the attempt fails as
// before, with the last problem as its reason.
func TestFixStopsCorrectingAfterALimit(t *testing.T) {
	bad := llm.Say("not JSON")
	f := setup(t, budget.Caps{}, bad, bad, bad, bad)
	var purposes []string
	res, err := Fix(context.Background(), f.runner, 0, f.sealer, f.reg, dbgBox(f, fixRuntime(nil), &purposes),
		FixInput{Language: "python", Image: fixImage, MaxAttempts: 1}, baseFinding(t))
	if err != nil {
		t.Fatal(err)
	}
	if res.Verified || res.Patch != "" || !strings.Contains(res.Reason, "no JSON object") {
		t.Fatalf("fix = %+v", res)
	}
	if n := len(f.fake.Requests); n != 1+maxCorrections {
		t.Fatalf("model requests = %d, want %d", n, 1+maxCorrections)
	}
}

func TestFixerPromptAsksForEdits(t *testing.T) {
	p := fixerSystem(setup(t, budget.Caps{}).sealer)
	for _, want := range []string{`"edits":[{"path":`, `"old":`, `"new":`, "exactly once", `"files"`} {
		if !strings.Contains(p, want) {
			t.Errorf("the fixer prompt does not contain %q", want)
		}
	}
}
