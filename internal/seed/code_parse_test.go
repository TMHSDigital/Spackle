package seed

import (
	"context"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// minified is a bundle on one line: n functions that pass their argument
// to eval, then one that reads the request.
func minified(n int) string {
	return strings.Repeat("var a=function(b){return eval(b)};", n) + "var r=function(req){var q=req.query.x;return eval(q)};"
}

// The rules read a minified file, where every assignment is on one long
// line, in time that grows with the file and not with its square.
func TestMinifiedFileIsLinear(t *testing.T) {
	n, bound := 6000, 15*time.Second
	if testing.Short() {
		n, bound = 3000, 5*time.Second
	}
	src := minified(n)
	done := make(chan []Lead, 1)
	start := time.Now()
	go func() { done <- leadsFor(t, "bundle.min.js", "javascript", src) }()
	select {
	case leads := <-done:
		t.Logf("%d bytes: %v", len(src), time.Since(start))
		if got := ruleLines(leads, "js-eval"); len(got) != 1 || got[0] != 1 {
			t.Errorf("js-eval lines = %v, want [1]", got)
		}
		for _, l := range leads {
			if len(l.Trace) != 0 {
				t.Errorf("a lead on a %d-byte line has a trace: %v", len(src), l.Trace)
			}
		}
	case <-time.After(bound):
		t.Fatalf("rules on a %d-byte minified line still running after %v", len(src), bound)
	}
}

// A line just under the limit is still traced, and the seeder says when
// it left a file's long lines untraced.
func TestLongLinesAreNotTraced(t *testing.T) {
	short := "function h(req){var q=req.query.x;return eval(q)}"
	long := short + ";" + strings.Repeat(" ", maxTraceLine)
	under := short + ";" + strings.Repeat(" ", maxTraceLine-len(short)-1)
	if len(under) != maxTraceLine {
		t.Fatalf("len(under) = %d", len(under))
	}
	for name, tc := range map[string]struct {
		src    string
		traced bool
	}{"short": {short, true}, "under": {under, true}, "long": {long, false}} {
		leads := leadsFor(t, "a.js", "javascript", tc.src+"\n")
		if got := ruleLines(leads, "js-eval"); len(got) != 1 {
			t.Fatalf("%s: js-eval lines = %v", name, got)
		}
		for _, l := range leads {
			if (len(l.Trace) > 0) != tc.traced {
				t.Errorf("%s: trace = %v, want traced %v", name, l.Trace, tc.traced)
			}
		}
	}
	root, files := writeTree(t, map[string]string{"web/a.js": short + "\n", "web/b.min.js": long + "\n", "web/c.min.js": long + "\n"})
	s := codeSeeder{rules: codeRules, untraced: new(atomic.Int64)}
	if _, err := s.Run(context.Background(), root, files); err != nil {
		t.Fatal(err)
	}
	note := s.Note()
	if !strings.Contains(note, "2 file(s)") || !strings.Contains(note, "not traced") {
		t.Errorf("note = %q", note)
	}
	if _, err := s.Run(context.Background(), root, files[:1]); err != nil {
		t.Fatal(err)
	}
	if note := s.Note(); note != "" {
		t.Errorf("note after a run with no long line = %q", note)
	}
}

// The built-in code seeder's status says when it left long lines untraced.
func TestBuiltinStatusNamesUntracedLines(t *testing.T) {
	long := "function h(req){var q=req.query.x;return eval(q)};" + strings.Repeat(" ", maxTraceLine) + "\n"
	root, files := writeTree(t, map[string]string{"web/a.js": "eval(x)\n", "web/b.min.js": long})
	_, statuses := RunAll(context.Background(), Builtin(), root, files, nil)
	for _, st := range statuses {
		if st.Name != "builtin-code" {
			continue
		}
		if !strings.Contains(st.Note, "1 file(s) have lines over 4096 bytes") {
			t.Errorf("builtin-code note = %q", st.Note)
		}
		return
	}
	t.Fatalf("no builtin-code status in %+v", statuses)
}

func BenchmarkMinifiedRules(b *testing.B) {
	var rules []*Rule
	for i := range codeRules {
		for _, l := range codeRules[i].Langs {
			if l == "javascript" {
				rules = append(rules, &codeRules[i])
			}
		}
	}
	src := minified(5000)
	b.SetBytes(int64(len(src)))
	for b.Loop() {
		matchRules(rules, "javascript", "bundle.min.js", src)
	}
}

func leadsFor(t *testing.T, rel, lang, src string) []Lead {
	t.Helper()
	var rules []*Rule
	for i := range codeRules {
		for _, l := range codeRules[i].Langs {
			if l == lang {
				rules = append(rules, &codeRules[i])
			}
		}
	}
	return matchRules(rules, lang, rel, src)
}

func ruleLines(leads []Lead, id string) []int {
	var out []int
	for _, l := range leads {
		if l.RuleID == id {
			out = append(out, l.Line)
		}
	}
	return out
}

// A hit inside a multi-line docstring, which the line scanner reads as
// code, is dropped by the parse.
func TestParsedRulesSkipDocstrings(t *testing.T) {
	src := "def helper(user_input):\n    \"\"\"\n    Never do this:\n        eval(user_input)\n    \"\"\"\n    return eval(user_input)\n"
	got := ruleLines(leadsFor(t, "h.py", "python", src), "py-eval-exec")
	if len(got) != 1 || got[0] != 6 {
		t.Errorf("py-eval-exec lines = %v, want [6]", got)
	}
}

// A sink called only with literals is the safe form, even where the regex
// cannot tell: an f-string with nothing interpolated, a sum of literals.
func TestParsedRulesDropLiteralSinks(t *testing.T) {
	src := "def f(cursor, name):\n    cursor.execute(f\"SELECT 1\")\n    cursor.execute(f\"SELECT * FROM t WHERE n = '{name}'\")\n    eval(\"1\" + \"2\")\n"
	leads := leadsFor(t, "f.py", "python", src)
	if got := ruleLines(leads, "py-sql-fstring"); len(got) != 1 || got[0] != 3 {
		t.Errorf("py-sql-fstring lines = %v, want [3]", got)
	}
	if got := ruleLines(leads, "py-eval-exec"); len(got) != 0 {
		t.Errorf("py-eval-exec lines = %v, want none", got)
	}
	// A file that does not parse keeps every regex hit.
	broken := src + "def (((:\n" + strings.Repeat("]]]] }}} \n", 40)
	if got := ruleLines(leadsFor(t, "b.py", "python", broken), "py-sql-fstring"); len(got) != 2 {
		t.Errorf("unparsed file: py-sql-fstring lines = %v, want two", got)
	}
}

// A hit that a request value reaches carries the path, from the request
// read to the sink, including when the hit is the line that builds the
// query rather than the call.
func TestParsedRulesAttachTraces(t *testing.T) {
	src := `from flask import request

def search(cursor):
    q = request.args.get("q")
    sql = f"SELECT * FROM items WHERE name = '{q}'"
    cursor.execute(sql)
`
	leads := leadsFor(t, "app.py", "python", src)
	var traced *Lead
	for i := range leads {
		if leads[i].Line == 5 && len(leads[i].Trace) > 0 {
			traced = &leads[i]
		}
	}
	if traced == nil {
		t.Fatalf("no traced lead on line 5: %+v", leads)
	}
	got := strings.Join(traced.Trace, "\n")
	for _, want := range []string{"app.py:4: request value read here", "app.py:5: q flows into sql", "app.py:6: SINK (SQL statement): cursor.execute receives sql"} {
		if !strings.Contains(got, want) {
			t.Errorf("trace lacks %q:\n%s", want, got)
		}
	}
}
