package agent

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/TMHSDigital/spackle/internal/budget"
	"github.com/TMHSDigital/spackle/internal/finding"
	"github.com/TMHSDigital/spackle/internal/llm"
	"github.com/TMHSDigital/spackle/internal/sandbox"
)

// validatePoC is what stands between a model-written proof and the sandbox.
// Every rule has a row that is refused and, where there is a limit, the
// neighbouring value that is accepted.
func TestValidatePoC(t *testing.T) {
	root := t.TempDir()
	for _, existing := range []string{"spackle_poc/existing.py", "pkg/spackle_poc_test.go", "app.py"} {
		p := filepath.Join(root, filepath.FromSlash(existing))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte("owner's code\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	py := []string{"python", "spackle_poc/p.py"}
	one := func(name string) map[string]string { return map[string]string{name: "print(1)\n"} }
	many := func(n int) map[string]string {
		files := map[string]string{}
		for i := range n {
			files[fmt.Sprintf("spackle_poc/p%d.py", i)] = "print(1)\n"
		}
		return files
	}
	args := func(n int) []string {
		cmd := []string{"python"}
		for len(cmd) < n {
			cmd = append(cmd, "x")
		}
		return cmd
	}
	for _, c := range []struct {
		name     string
		language string
		files    map[string]string
		command  []string
		refused  string // part of the error; empty when the proof is accepted
	}{
		{"one new file", "python", one("spackle_poc/p.py"), py, ""},
		{"no files", "python", nil, py, "the proof has no files"},
		{"four files", "python", many(4), py, ""},
		{"five files", "python", many(5), py, "at most 4 are allowed"},
		{"a file of 64 KiB", "python", map[string]string{"spackle_poc/p.py": strings.Repeat("#", 64<<10)}, py, ""},
		{"a file one byte over 64 KiB", "python", map[string]string{"spackle_poc/p.py": strings.Repeat("#", 64<<10+1)}, py, "larger than 64 KiB"},
		{"a proof file that exists in the target", "python", one("spackle_poc/existing.py"), py, "already exists in the target; a proof may only add files"},
		{"a Go proof test that exists in the target", "go", one("pkg/spackle_poc_test.go"), []string{"go", "test", "./pkg"}, "already exists in the target"},
		{"a new Go proof test", "go", one("other/spackle_poc_test.go"), []string{"go", "test", "./other"}, ""},
		{"the owner's file", "python", one("app.py"), py, "must be inside spackle_poc/ or be named spackle_poc_test.go"},
		{"an absolute path", "python", one("/etc/x"), py, "not a relative path inside the project"},
		{"a drive letter", "python", one(`C:\x\spackle_poc\p.py`), py, "not a relative path inside the project"},
		{"out of the proof directory", "python", one("spackle_poc/../app.py"), py, "must be inside spackle_poc/"},
		{"out of the target with backslashes", "python", one(`spackle_poc\..\..\x`), py, "not a relative path inside the project"},
		{"a name with spaces around it", "python", one("  spackle_poc/p.py  "), py, ""},
		{"no command", "python", one("spackle_poc/p.py"), nil, "between 1 and 16 arguments"},
		{"16 arguments", "python", one("spackle_poc/p.py"), args(16), ""},
		{"17 arguments", "python", one("spackle_poc/p.py"), args(17), "between 1 and 16 arguments"},
		{"a newline in an argument", "python", one("spackle_poc/p.py"), []string{"python", "a\nb"}, "control character or is too long"},
		{"a carriage return in an argument", "python", one("spackle_poc/p.py"), []string{"python", "a\rb"}, "control character or is too long"},
		{"a NUL in an argument", "python", one("spackle_poc/p.py"), []string{"python", "a\x00"}, "control character or is too long"},
		{"an argument of 400 bytes", "python", one("spackle_poc/p.py"), []string{"python", strings.Repeat("a", 400)}, ""},
		{"an argument of 401 bytes", "python", one("spackle_poc/p.py"), []string{"python", strings.Repeat("a", 401)}, "control character or is too long"},
		{"a shell", "python", one("spackle_poc/p.py"), []string{"bash", "-c", "id"}, "the command must start with one of"},
		{"another language's program", "go", one("spackle_poc/p.py"), py, "the command must start with one of"},
	} {
		files, command, err := validatePoC(root, c.language, proverReply{Files: c.files, Command: c.command})
		if c.refused != "" {
			if err == nil || !strings.Contains(err.Error(), c.refused) {
				t.Errorf("%s: err = %v, want a refusal that says %q", c.name, err, c.refused)
			}
			continue
		}
		if err != nil {
			t.Errorf("%s: refused: %v", c.name, err)
			continue
		}
		if len(files) != len(c.files) || strings.Join(command, " ") != strings.Join(c.command, " ") {
			t.Errorf("%s: files = %d, command = %q", c.name, len(files), command)
		}
		for name := range files {
			if name != strings.TrimSpace(name) || strings.Contains(name, `\`) {
				t.Errorf("%s: file name %q was not cleaned", c.name, name)
			}
		}
	}
}

// A proof that would replace a file of the target is sent back to the model
// with the reason, and nothing is run in the sandbox.
func TestProofThatReplacesAFileIsNotRun(t *testing.T) {
	bad := jsonText(t, map[string]any{"can_prove": true, "files": map[string]string{"spackle_poc/conftest.py": "print(1)\n"}, "command": []string{"python", "spackle_poc/conftest.py"}})
	giveUp := jsonText(t, map[string]any{"can_prove": false, "reason": "the proof needs that file name"})
	f := setup(t, budget.Caps{}, llm.Say(bad), llm.Say(giveUp))
	if err := os.MkdirAll(filepath.Join(f.root, "spackle_poc"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(f.root, "spackle_poc", "conftest.py"), []byte("# the owner's\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	rt := &dbgRuntime{fn: func(sandbox.Spec) sandbox.Result { return sandbox.Result{} }}
	var purposes []string
	res, err := Prove(context.Background(), f.runner, 0, f.sealer, f.reg, dbgBox(f, rt, &purposes), "python", "img", finding.Finding{Title: "SQL injection in search", Class: "sql-injection"})
	if err != nil {
		t.Fatal(err)
	}
	if res.Demonstrated || len(purposes) != 0 || len(rt.runs) != 0 {
		t.Fatalf("a proof that replaces a file of the target reached the sandbox: demonstrated=%v runs=%v", res.Demonstrated, purposes)
	}
	if len(f.fake.Requests) != 2 {
		t.Fatalf("%d model calls, want the rejection to be sent back once", len(f.fake.Requests))
	}
	if second := f.fake.Requests[1].Messages[0].Text; !strings.Contains(second, "already exists in the target; a proof may only add files") {
		t.Fatalf("the model was not told why its proof was rejected:\n%s", second)
	}
}
