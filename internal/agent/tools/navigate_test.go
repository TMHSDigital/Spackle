package tools

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func fixture(t *testing.T, name string) string {
	t.Helper()
	root, err := filepath.Abs(filepath.Join("..", "..", "..", "bench", "corpus", name))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(root); err != nil {
		t.Skipf("bench fixture %s is not here: %v", name, err)
	}
	return root
}

func lineOfText(t *testing.T, root, rel, needle string) int {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(root, rel))
	if err != nil {
		t.Fatal(err)
	}
	for i, l := range strings.Split(string(b), "\n") {
		if strings.Contains(l, needle) {
			return i + 1
		}
	}
	t.Fatalf("%s has no line with %q", rel, needle)
	return 0
}

func TestCallersAndCalleesOnABenchFixture(t *testing.T) {
	root := fixture(t, "go-sql-injection-01")
	r := newReg(t, root, 0)
	body := sealed(t, call(r, "callers_of", map[string]any{"name": "clampLimit"}))
	if !strings.Contains(body, "main.go:") || !strings.Contains(body, "in (*server).listProducts:") {
		t.Errorf("callers_of clampLimit:\n%s", body)
	}
	body = sealed(t, call(r, "callees_of", map[string]any{"name": "listProducts"}))
	for _, want := range []string{"s.db.Query", "clampLimit", "fmt.Sprintf"} {
		if !strings.Contains(body, want) {
			t.Errorf("callees_of listProducts lacks %s:\n%s", want, body)
		}
	}
	body = sealed(t, call(r, "callers_of", map[string]any{"name": "nothingCallsThis"}))
	if !strings.Contains(body, "[no call of nothingCallsThis") {
		t.Errorf("no callers:\n%s", body)
	}
}

func TestSymbolAt(t *testing.T) {
	root := fixture(t, "go-sql-injection-01")
	r := newReg(t, root, 0)
	line := lineOfText(t, root, "main.go", "s.db.Query(query)")
	body := sealed(t, call(r, "symbol_at", map[string]any{"file": "main.go", "line": line}))
	if !strings.Contains(body, "func (s *server) listProducts(w http.ResponseWriter, r *http.Request)") {
		t.Errorf("symbol_at:\n%s", body)
	}
	body = sealed(t, call(r, "symbol_at", map[string]any{"file": "main.go", "line": 1}))
	if !strings.Contains(body, "not inside a function") {
		t.Errorf("line 1:\n%s", body)
	}
	for args, want := range map[string]map[string]any{
		"is not a Go, Python, JavaScript or TypeScript file": {"file": "README.md", "line": 1},
		"are required": {"file": "main.go"},
	} {
		if res := call(r, "symbol_at", want); !res.IsError || !strings.Contains(res.Content, args) {
			t.Errorf("%v: %s", want, res.Content)
		}
	}
}

// The traced request parameter reaches the SQL query within the function.
func TestTraceToSinkWithinAFunction(t *testing.T) {
	root := fixture(t, "go-sql-injection-01")
	r := newReg(t, root, 0)
	line := lineOfText(t, root, "main.go", `category := r.URL.Query().Get("category")`)
	body := sealed(t, call(r, "trace_to_sink", map[string]any{"file": "main.go", "line": line}))
	for _, want := range []string{"Values traced from main.go:", "category flows into query", "SINK (SQL query): s.db.Query receives query"} {
		if !strings.Contains(body, want) {
			t.Errorf("lacks %q:\n%s", want, body)
		}
	}
	// The limit is clamped to an int and never reaches a sink by itself.
	line = lineOfText(t, root, "main.go", "n, err := strconv.Atoi(raw)")
	body = sealed(t, call(r, "trace_to_sink", map[string]any{"file": "main.go", "line": line}))
	if !strings.Contains(body, "no known sink is reached") {
		t.Errorf("clampLimit:\n%s", body)
	}
}

// The traced parameter is followed into a function of the target.
func TestTraceToSinkAcrossACall(t *testing.T) {
	root := fixture(t, "go-command-injection-01")
	r := newReg(t, root, 0)
	line := lineOfText(t, root, "main.go", `host := r.URL.Query().Get("host")`)
	body := sealed(t, call(r, "trace_to_sink", map[string]any{"file": "main.go", "line": line}))
	for _, want := range []string{"host is passed to resolve as host", "SINK (command execution): exec.Command receives host"} {
		if !strings.Contains(body, want) {
			t.Errorf("lacks %q:\n%s", want, body)
		}
	}
}

// For Go, references are identifiers: a word in a comment or a string is
// not one. A file that does not parse falls back to the regex path.
func TestGoReferencesAreParsed(t *testing.T) {
	root := t.TempDir()
	files := map[string]string{
		"a.go":      "package a\n\n// Lookup is mentioned here\nfunc Lookup() {}\n\nfunc use() {\n\tLookup()\n\t_ = \"Lookup in a string\"\n}\n",
		"broken.go": "package a\n\nfunc broken( {\n\tLookup()\n",
		"notes.txt": "call Lookup first\n",
		"lib/b.go":  "package lib\n\nfunc Other() { a.Lookup() }\n",
	}
	for rel, body := range files {
		p := filepath.Join(root, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(p), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	r := newReg(t, root, 0)
	body := sealed(t, call(r, "find_references", map[string]any{"name": "Lookup"}))
	for _, want := range []string{"a.go:7:", "lib/b.go:3:", "broken.go:4:", "notes.txt:1:"} {
		if !strings.Contains(body, want) {
			t.Errorf("lacks %s:\n%s", want, body)
		}
	}
	for _, not := range []string{"a.go:3:", "a.go:8:", "a.go:4:"} {
		if strings.Contains(body, not) {
			t.Errorf("has %s (a comment, a string or the definition):\n%s", not, body)
		}
	}
	body = sealed(t, call(r, "find_symbol", map[string]any{"name": "Lookup"}))
	if !strings.Contains(body, "a.go:4: func Lookup() {}") || strings.Contains(body, "a.go:3") {
		t.Errorf("find_symbol:\n%s", body)
	}
	if res := call(r, "symbol_at", map[string]any{"file": "broken.go", "line": 3}); !res.IsError || !strings.Contains(res.Content, "does not parse") {
		t.Errorf("unparsed file: %s", res.Content)
	}
}

// Python: a request parameter is followed through two modules into the
// shell command, and callers_of and symbol_at read the parse.
func TestPythonNavigationOnABenchFixture(t *testing.T) {
	root := fixture(t, "py-command-injection-01")
	r := newReg(t, root, 0)
	line := lineOfText(t, root, "views.py", `project = params.get("project", [""])[0]`)
	body := sealed(t, call(r, "trace_to_sink", map[string]any{"file": "views.py", "line": line}))
	for _, want := range []string{
		"project flows into command",
		"command is passed to run as command",
		"runner.py:", "SINK (command execution): subprocess.run receives command",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("lacks %q:\n%s", want, body)
		}
	}
	body = sealed(t, call(r, "callers_of", map[string]any{"name": "build_archive_command"}))
	if !strings.Contains(body, "views.py:") || !strings.Contains(body, "in export_project:") {
		t.Errorf("callers_of:\n%s", body)
	}
	line = lineOfText(t, root, "runner.py", "proc = subprocess.run(")
	body = sealed(t, call(r, "symbol_at", map[string]any{"file": "runner.py", "line": line}))
	if !strings.Contains(body, "def run(command, cwd=None, timeout=30)") {
		t.Errorf("symbol_at:\n%s", body)
	}
	body = sealed(t, call(r, "find_symbol", map[string]any{"name": "CommandFailed"}))
	if !strings.Contains(body, "runner.py:") {
		t.Errorf("find_symbol:\n%s", body)
	}
}

func TestPythonSQLTraceOnABenchFixture(t *testing.T) {
	root := fixture(t, "py-sql-injection-01")
	r := newReg(t, root, 0)
	line := lineOfText(t, root, "app.py", `q = params.get("q", [""])[0]`)
	body := sealed(t, call(r, "trace_to_sink", map[string]any{"file": "app.py", "line": line}))
	for _, want := range []string{"q is passed to find_items as q", "q flows into sql", "SINK (SQL statement): cursor.execute receives sql"} {
		if !strings.Contains(body, want) {
			t.Errorf("lacks %q:\n%s", want, body)
		}
	}
}

// The clean fixture binds its search term as a query parameter: the term
// reaches the call, but not its SQL text, so no sink is reported.
func TestPythonCleanFixtureBindsParameters(t *testing.T) {
	root := fixture(t, "py-clean-01")
	r := newReg(t, root, 0)
	line := lineOfText(t, root, "service.py", "def search_users(conn, term, limit=20):")
	body := sealed(t, call(r, "trace_to_sink", map[string]any{"file": "service.py", "line": line}))
	if !strings.Contains(body, "no known sink is reached") {
		t.Errorf("parameterized query reported:\n%s", body)
	}
}

// JavaScript: a query parameter is followed across modules (routes,
// filters, db) to the prepared SQL; a callback is named after its call.
func TestJavaScriptNavigationOnABenchFixture(t *testing.T) {
	root := fixture(t, "js-sql-injection-01")
	r := newReg(t, root, 0)
	line := lineOfText(t, root, "routes.js", "const params = url.searchParams;")
	body := sealed(t, call(r, "trace_to_sink", map[string]any{"file": "routes.js", "line": line}))
	for _, want := range []string{"params flows into where", "where is passed to listOrders as where", "db.js:", "SINK (SQL statement): database.prepare receives sql"} {
		if !strings.Contains(body, want) {
			t.Errorf("lacks %q:\n%s", want, body)
		}
	}
	body = sealed(t, call(r, "callers_of", map[string]any{"name": "handleList"}))
	if !strings.Contains(body, "routes.js:") || !strings.Contains(body, "in http.createServer callback:") {
		t.Errorf("callers_of:\n%s", body)
	}
	body = sealed(t, call(r, "find_symbol", map[string]any{"name": "buildWhere"}))
	if !strings.Contains(body, "filters.js:") {
		t.Errorf("find_symbol:\n%s", body)
	}
}

func TestJavaScriptCodeInjectionTrace(t *testing.T) {
	root := fixture(t, "js-code-injection-01")
	r := newReg(t, root, 0)
	line := lineOfText(t, root, "server.js", "const body = await readJson(req);")
	body := sealed(t, call(r, "trace_to_sink", map[string]any{"file": "server.js", "line": line}))
	for _, want := range []string{"body flows into formula", "formula is passed to priceOrder as formula", "SINK (code evaluation): Function receives formula"} {
		if !strings.Contains(body, want) {
			t.Errorf("lacks %q:\n%s", want, body)
		}
	}
	body = sealed(t, call(r, "symbol_at", map[string]any{"file": "server.js", "line": line}))
	if !strings.Contains(body, "async (req, res) =>") {
		t.Errorf("symbol_at:\n%s", body)
	}
}

func TestTypeScriptXSSTrace(t *testing.T) {
	root := fixture(t, "ts-xss-01")
	r := newReg(t, root, 0)
	line := lineOfText(t, root, "server.ts", `const q = url.searchParams.get("q") ?? "";`)
	body := sealed(t, call(r, "trace_to_sink", map[string]any{"file": "server.ts", "line": line}))
	if !strings.Contains(body, "SINK (HTTP response body, an XSS sink when it is HTML): res.end receives q") {
		t.Errorf("trace:\n%s", body)
	}
	body = sealed(t, call(r, "find_symbol", map[string]any{"name": "Profile"}))
	if !strings.Contains(body, "server.ts:3:") {
		t.Errorf("find_symbol of an interface:\n%s", body)
	}
}

// The clean twin of ts-xss-01 escapes the term before it writes it, so the
// walk stops at escapeHtml and reports no sink.
func TestTypeScriptCleanFixtureEscapes(t *testing.T) {
	root := fixture(t, "ts-clean-01")
	r := newReg(t, root, 0)
	line := lineOfText(t, root, "server.ts", `const q = url.searchParams.get("q") ?? "";`)
	body := sealed(t, call(r, "trace_to_sink", map[string]any{"file": "server.ts", "line": line}))
	if !strings.Contains(body, "no known sink is reached") {
		t.Errorf("escaped value reported:\n%s", body)
	}
}
