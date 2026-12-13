package syntax

import (
	"reflect"
	"strings"
	"testing"
)

const pySrc = `import subprocess

# run_job is mentioned in a comment
LIMIT = 10
a, b = 1, 2


class Jobs:
    def run_job(self, name, *args, retries=3, **kw):
        cmd = "make " + name
        subprocess.run(cmd, shell=True)
        return helper(name)

    @staticmethod
    def static(x):
        def inner(y):
            eval(y)
        return inner(x)


def helper(v: str) -> str:
    """run_job in a docstring"""
    with open(v) as fh:
        return fh.read()


user = input()
eval(user)
`

func TestPythonLowering(t *testing.T) {
	idx := build(t, map[string]string{"jobs.py": pySrc})
	if !idx.Parsed("jobs.py") {
		t.Fatalf("not parsed: %v", idx.Unparsed)
	}
	for name, want := range map[string][]string{
		"run_job": {"jobs.py:9"}, "Jobs": {"jobs.py:8"}, "LIMIT": {"jobs.py:4"}, "a": {"jobs.py:5"},
		"inner": {"jobs.py:16"}, "cmd": nil, "user": {"jobs.py:27"},
	} {
		if got := hitLines(idx.Definitions(name)); !reflect.DeepEqual(got, want) {
			t.Errorf("definitions of %s: %v, want %v", name, got, want)
		}
	}
	// The comment and the docstring are not references.
	if got := hitLines(idx.References("run_job")); len(got) != 0 {
		t.Errorf("references of run_job: %v", got)
	}
	fn := idx.Funcs["run_job"][0]
	if fn.Label != "Jobs.run_job" || fn.Start != 9 || fn.End != 12 {
		t.Errorf("run_job: %+v", fn)
	}
	if fn.Signature != "def run_job(self, name, *args, retries=3, **kw)" {
		t.Errorf("signature: %q", fn.Signature)
	}
	if !reflect.DeepEqual(fn.Params, []string{"name", "args", "retries", "kw"}) {
		t.Errorf("params (self dropped): %v", fn.Params)
	}
	if st := idx.Funcs["static"][0]; !reflect.DeepEqual(st.Params, []string{"x"}) || len(st.Calls) != 1 {
		t.Errorf("static: params %v, calls %d (inner's eval is inner's own)", st.Params, len(st.Calls))
	}
	if in := idx.Funcs["inner"][0]; in.Label != "Jobs.static.inner" {
		t.Errorf("inner label %q", in.Label)
	}
	f := idx.File("jobs.py")
	if e := f.Enclosing(17); e == nil || e.Name != "inner" {
		t.Errorf("enclosing 17: %v", e)
	}
	if e := f.Enclosing(4); e == nil || e.Name != ModuleFunc {
		t.Errorf("enclosing 4: %v", e)
	}
	h := idx.Funcs["helper"][0]
	if !reflect.DeepEqual(h.Params, []string{"v"}) || h.Signature != "def helper(v: str) -> str" {
		t.Errorf("helper: %v %q", h.Params, h.Signature)
	}
	if len(h.Assigns) != 1 || h.Assigns[0].Defs[0].Name != "fh" {
		t.Errorf("with ... as: %+v", h.Assigns)
	}
}

func TestTracePython(t *testing.T) {
	idx := build(t, map[string]string{"jobs.py": pySrc})
	fn := idx.Funcs["run_job"][0]
	trails := idx.Trace(fn, Seeds(fn, fn.Start))
	var all []string
	for _, tr := range trails {
		all = append(all, strings.Join(tr, "\n"))
	}
	got := strings.Join(all, "\n--\n")
	for _, want := range []string{
		"jobs.py:10: name flows into cmd",
		"SINK (command execution): subprocess.run receives cmd",
		"name is passed to helper as v",
		"SINK (file path): open receives v",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("lacks %q:\n%s", want, got)
		}
	}
	// Top-level code is traced too.
	mod := idx.File("jobs.py").Enclosing(27)
	trails = idx.Trace(mod, Seeds(mod, 27))
	if len(trails) != 1 || !strings.Contains(trails[0][0], "SINK (code evaluation): eval receives user") {
		t.Errorf("module trace: %v", trails)
	}
}

// A file that is mostly errors is not parsed; one small error is.
func TestPythonErrors(t *testing.T) {
	idx := build(t, map[string]string{
		"bad.py":  "def (((:\n  ]]]] }}}\n",
		"some.py": "def ok(x):\n    return x\n\n\ndef broken(:\n    pass\n\n\ndef fine(y):\n    return y\n\n\ndef also(z):\n    return z\n",
	})
	if idx.Parsed("bad.py") || !idx.Unparsed["bad.py"] {
		t.Error("bad.py should not parse")
	}
	if !idx.Parsed("some.py") || len(idx.Funcs["fine"]) != 1 {
		t.Errorf("some.py: %v %v", idx.Unparsed, idx.Funcs["fine"])
	}
}
