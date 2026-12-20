package finding

import (
	"strconv"
	"strings"
	"testing"
)

// The directive is read in the comment syntax of the file's language, and
// a comment must name one rule or class and give a reason (#320).
func TestParseInline(t *testing.T) {
	for _, c := range []struct {
		file, text     string
		target, reason string
		problem        string // a substring, or "" for a valid comment
		none           bool   // no comment found at all
	}{
		{file: "a.go", text: "x := q // spackle:ignore sql-injection -- bound by the caller", target: "sql-injection", reason: "bound by the caller"},
		{file: "a.go", text: "/* spackle:ignore go-sql -- fixed input */", target: "go-sql", reason: "fixed input"},
		{file: "a.py", text: "    # spackle:ignore hardcoded-secret -- test fixture", target: "hardcoded-secret", reason: "test fixture"},
		{file: "q.sql", text: "-- spackle:ignore sql-injection -- migration only", target: "sql-injection", reason: "migration only"},
		{file: "i.html", text: "<!-- spackle:ignore xss -- static page -->", target: "xss", reason: "static page"},
		{file: "Dockerfile", text: "# spackle:ignore container-root -- build stage", target: "container-root", reason: "build stage"},
		{file: "a.go", text: "// spackle:ignore sql-injection", target: "sql-injection", problem: "no reason"},
		{file: "a.go", text: "// spackle:ignore sql-injection --   ", target: "sql-injection", problem: "no reason"},
		{file: "a.go", text: "// spackle:ignore -- everything here is fine", problem: "no single rule or class"},
		{file: "a.go", text: "// spackle:ignore * -- all", target: "*", problem: "wildcard"},
		{file: "a.go", text: "// spackle:ignore sql-injection xss -- two", problem: "no single rule or class"},
		// Not a comment of the language, or inside a string literal.
		{file: "a.py", text: "x = 1 // spackle:ignore sql-injection -- reason", none: true},
		{file: "a.go", text: `s := "// spackle:ignore sql-injection -- reason"`, none: true},
		{file: "README.md", text: "// spackle:ignore sql-injection -- reason", none: true},
	} {
		got := ParseInline(c.file, "package x\n"+c.text+"\n")
		if c.none {
			if len(got) != 0 {
				t.Errorf("%s %q: read %+v, want nothing", c.file, c.text, got)
			}
			continue
		}
		if len(got) != 1 {
			t.Errorf("%s %q: %d comments, want 1", c.file, c.text, len(got))
			continue
		}
		s := got[0]
		if s.Line != 2 || s.File != c.file {
			t.Errorf("%s %q: at %s", c.file, c.text, s.Where())
		}
		if c.problem == "" && (s.Problem != "" || s.Target != c.target || s.Reason != c.reason) {
			t.Errorf("%s %q: %+v, want target %q reason %q", c.file, c.text, s, c.target, c.reason)
		}
		if c.problem != "" && !strings.Contains(s.Problem, c.problem) {
			t.Errorf("%s %q: problem %q, want %q", c.file, c.text, s.Problem, c.problem)
		}
	}
}

func inlineFinding(class string, line int) Finding {
	return Finding{ID: class + "-" + strconv.Itoa(line), Class: class, Status: StatusOpen, Location: Location{File: "app.go", StartLine: line}}
}

// A comment accepts a finding of its class, or of a lead rule found there,
// on its own line or the line below, and nothing else (#320).
func TestInlineMatcherApply(t *testing.T) {
	src := "package x\n" + // 1
		"// spackle:ignore sql-injection -- the id is an integer\n" + // 2
		"q := query(id)\n" + // 3
		"run(cmd) // spackle:ignore go-exec -- fixed command\n" + // 4
		"// spackle:ignore xss -- unused\n" + // 5
		"// spackle:ignore path-traversal\n" // 6
	m := NewInlineMatcher(ParseInline("app.go", src))
	m.NoteRule("app.go", 4, "command-injection", "go-exec")

	f := inlineFinding("sql-injection", 3)
	if !m.Apply(&f) || f.Status != StatusAccepted || f.AcceptReason != "the id is an integer" || f.AcceptedInSource != "app.go:2" {
		t.Errorf("line below the comment: %+v", f)
	}
	f = inlineFinding("command-injection", 4)
	if !m.Apply(&f) || f.AcceptedInSource != "app.go:4" {
		t.Errorf("rule named on the same line: %+v", f)
	}
	for _, f := range []Finding{
		inlineFinding("xss", 3),            // another class under the comment
		inlineFinding("sql-injection", 4),  // two lines below the comment
		inlineFinding("path-traversal", 7), // the comment gives no reason
		{ID: "o", Class: "sql-injection", Status: StatusOpen, Location: Location{File: "other.go", StartLine: 3}},
	} {
		if m.Apply(&f) || f.Status != StatusOpen {
			t.Errorf("accepted %+v", f)
		}
	}
	d := inlineFinding("sql-injection", 3)
	d.Status = StatusDismissed
	if m.Apply(&d) || d.Status != StatusDismissed {
		t.Errorf("a dismissed finding changed: %+v", d)
	}

	notes := strings.Join(m.Notes(), "\n")
	for _, want := range []string{
		"2 spackle:ignore comment(s) in the scanned code accepted findings",
		"app.go:2 sql-injection accepts sql-injection-3: the id is an integer",
		"1 spackle:ignore comment(s) matched no finding", "app.go:5 xss",
		"1 spackle:ignore comment(s) accept nothing", "app.go:6 (it gives no reason after --)",
	} {
		if !strings.Contains(notes, want) {
			t.Errorf("notes lack %q:\n%s", want, notes)
		}
	}
	var nilM *InlineMatcher
	if nilM.Apply(&f) || nilM.Notes() != nil {
		t.Error("a nil matcher did something")
	}
}

// A scan reads at most maxInline comments and says how many it left.
func TestInlineMatcherCap(t *testing.T) {
	var b strings.Builder
	for range maxInline + 3 {
		b.WriteString("// spackle:ignore xss -- r\n")
	}
	m := NewInlineMatcher(ParseInline("a.go", b.String()))
	if m.Len() != maxInline || !strings.Contains(strings.Join(m.Notes(), " "), "3 more spackle:ignore comment(s) were not read") {
		t.Errorf("len %d notes %v", m.Len(), m.Notes())
	}
}
