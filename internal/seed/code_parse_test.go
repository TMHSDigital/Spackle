package seed

import (
	"strings"
	"testing"
)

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
