package syntax

import (
	"fmt"
	"sort"
	"strings"
)

// MaxTraceHops bounds how far Trace follows a value into callees.
const MaxTraceHops = 2

// traceRounds bounds the fixed point of the def-use walk in one function.
const traceRounds = 5

// Seeds returns the names line defines in fn: the parameters when line is
// the first line of the declaration, otherwise the names the statements
// starting on that line assign.
func Seeds(fn *Func, line int) []string {
	set := map[string]bool{}
	if fn.Start == line {
		for _, p := range fn.Params {
			if p != "_" {
				set[p] = true
			}
		}
		return sortedKeys(set)
	}
	for _, a := range fn.Assigns {
		if a.Line == line {
			for _, d := range a.Defs {
				set[d.Name] = true
			}
		}
	}
	return sortedKeys(set)
}

// Trace follows the seeds through fn and up to MaxTraceHops calls deep
// into the target's own functions, and returns one trail per sink reached.
// Each trail is a list of steps ending with the sink, as lines such as
// "main.go:12: category flows into query: ...".
//
// It is a def-use walk by variable name, not a data-flow analysis: it does
// not see through fields, closures, channels or interfaces.
func (idx *Index) Trace(fn *Func, seeds []string) [][]string {
	var out [][]string
	for _, tr := range idx.TraceSteps(fn, seeds) {
		lines := make([]string, len(tr))
		for i, s := range tr {
			f := idx.File(s.Rel)
			lines[i] = fmt.Sprintf("%s:%d: %s: %s", s.Rel, s.Line, s.Text, strings.TrimSpace(f.Text(s.Line)))
		}
		out = append(out, lines)
	}
	return out
}

// Step is one step of a trail: the line and what happens there, as
// "category flows into query" or "SINK (SQL query): s.db.Query receives
// query". The last step of a trail is its sink.
type Step struct {
	Rel  string
	Line int
	Text string
}

// TraceSteps is Trace with the steps as values.
func (idx *Index) TraceSteps(fn *Func, seeds []string) [][]Step {
	t := &tracer{idx: idx, seen: map[string]bool{}}
	tainted := map[string]bool{}
	for _, s := range seeds {
		tainted[s] = true
	}
	t.walk(fn, tainted, 0, nil)
	return t.trails
}

type tracer struct {
	idx    *Index
	seen   map[string]bool
	trails [][]Step
}

// first returns the first name in names that is tainted, or "".
func first(names []string, tainted map[string]bool) string {
	for _, n := range names {
		if tainted[n] {
			return n
		}
	}
	return ""
}

// walk follows the tainted names through one function body, in source
// order and to a fixed point, and into the target's own callees.
func (t *tracer) walk(fn *Func, tainted map[string]bool, hop int, path []Step) {
	f := fn.File
	key := fmt.Sprintf("%s:%d:%s", f.Rel, fn.Start, strings.Join(sortedKeys(tainted), ","))
	if t.seen[key] {
		return
	}
	t.seen[key] = true
	var steps []Step
	for changed, rounds := true, 0; changed && rounds < traceRounds; rounds++ {
		changed = false
		for _, a := range fn.Assigns {
			from := first(a.Uses, tainted)
			if from == "" {
				continue
			}
			for _, d := range a.Defs {
				if tainted[d.Name] {
					continue
				}
				tainted[d.Name] = true
				changed = true
				steps = append(steps, Step{f.Rel, d.Line, from + " flows into " + d.Name})
			}
		}
	}
	for _, c := range fn.Calls {
		for i, arg := range c.Args {
			v := first(arg, tainted)
			if v == "" {
				continue
			}
			if s, ok := sinkOf(f.Lang, c.Callee, c.Full); ok {
				if s.arg != 0 && s.arg != i+1 {
					continue // a bound parameter, not the statement
				}
				trail := append(append(append([]Step{}, path...), steps...), Step{f.Rel, c.Line, "SINK (" + s.what + "): " + c.Full + " receives " + v})
				t.trails = append(t.trails, trail)
				break
			}
			if hop >= MaxTraceHops {
				continue
			}
			for _, callee := range t.idx.Funcs[c.Callee] {
				if i >= len(callee.Params) || !callee.HasBody || family(callee.File.Lang) != family(f.Lang) {
					continue
				}
				next := append(append(append([]Step{}, path...), steps...), Step{f.Rel, c.Line, v + " is passed to " + callee.Label + " as " + callee.Params[i]})
				t.walk(callee, map[string]bool{callee.Params[i]: true}, hop+1, next)
			}
		}
	}
}

// family groups the languages whose code can call each other directly.
func family(lang string) string {
	if lang == "typescript" {
		return "javascript"
	}
	return lang
}

func sortedKeys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// sink is a call a traced value should not reach unchecked. qual is the
// qualifier the call needs: a package or module name, bare for a call of
// the plain name (eval(x)), or "" for a method on any receiver that is not
// one of the language's package names.
type sink struct {
	qual, what string
	// arg is the 1-based position of the only argument that matters (the
	// SQL text of a query, not its bound parameters), or 0 for any.
	arg int
}

// bare is the qualifier of a sink called by its plain name.
const bare = "()"

// jsBody is what reaching a Node or Express response body means.
const jsBody = "HTTP response body, an XSS sink when it is HTML"

// sinkTable holds, per language, the sinks by called name, and the
// qualifiers that are packages or modules rather than receivers.
type sinkTable struct {
	byName   map[string][]sink
	packages map[string]bool
}

var sinkTables = map[string]sinkTable{
	"go": {
		byName: map[string][]sink{
			"Query": {{"", "SQL query", 1}}, "QueryRow": {{"", "SQL query", 1}}, "QueryContext": {{"", "SQL query", 2}}, "QueryRowContext": {{"", "SQL query", 2}},
			"Exec": {{"", "SQL statement", 1}, {"syscall", "program execution", 0}}, "ExecContext": {{"", "SQL statement", 2}}, "Prepare": {{"", "SQL statement", 1}}, "Raw": {{"", "SQL query", 1}},
			"Command": {{"exec", "command execution", 0}}, "CommandContext": {{"exec", "command execution", 0}},
			"Open": {{"os", "file path", 0}}, "OpenFile": {{"os", "file path", 0}}, "ReadFile": {{"os", "file path", 0}, {"ioutil", "file path", 0}},
			"WriteFile": {{"os", "file path", 0}, {"ioutil", "file path", 0}}, "Create": {{"os", "file path", 0}}, "Remove": {{"os", "file path", 0}}, "RemoveAll": {{"os", "file path", 0}},
			"ServeFile": {{"http", "file path", 0}}, "Get": {{"http", "outbound HTTP request", 0}}, "Post": {{"http", "outbound HTTP request", 0}}, "Head": {{"http", "outbound HTTP request", 0}},
			"NewRequest": {{"http", "outbound HTTP request", 0}}, "NewRequestWithContext": {{"http", "outbound HTTP request", 0}}, "Redirect": {{"http", "redirect", 0}},
			"HTML": {{"template", "unescaped HTML", 0}}, "JS": {{"template", "unescaped JavaScript", 0}}, "URL": {{"template", "unescaped URL", 0}},
		},
		packages: map[string]bool{"syscall": true, "exec": true, "os": true, "ioutil": true, "http": true, "template": true},
	},
	"python": {
		byName: map[string][]sink{
			"execute": {{"", "SQL statement", 1}}, "executemany": {{"", "SQL statement", 1}}, "executescript": {{"", "SQL statement", 1}}, "raw": {{"", "SQL query", 1}},
			"text":   {{"sqlalchemy", "SQL text", 1}},
			"system": {{"os", "command execution", 0}}, "popen": {{"os", "command execution", 0}},
			"run": {{"subprocess", "command execution", 0}}, "call": {{"subprocess", "command execution", 0}}, "Popen": {{"subprocess", "command execution", 0}},
			"check_output": {{"subprocess", "command execution", 0}}, "check_call": {{"subprocess", "command execution", 0}},
			"getoutput": {{"subprocess", "command execution", 0}}, "getstatusoutput": {{"subprocess", "command execution", 0}},
			"eval": {{bare, "code evaluation", 0}}, "exec": {{bare, "code evaluation", 0}},
			"loads": {{"pickle", "deserialization", 0}, {"marshal", "deserialization", 0}}, "load": {{"pickle", "deserialization", 0}, {"marshal", "deserialization", 0}, {"yaml", "deserialization (check the loader)", 0}},
			"unsafe_load": {{"yaml", "deserialization", 0}},
			"open":        {{bare, "file path", 0}}, "send_file": {{bare, "file path", 0}, {"flask", "file path", 0}}, "remove": {{"os", "file path", 0}}, "unlink": {{"os", "file path", 0}}, "rmtree": {{"shutil", "file path", 0}},
			"get": {{"requests", "outbound HTTP request", 0}, {"httpx", "outbound HTTP request", 0}}, "post": {{"requests", "outbound HTTP request", 0}, {"httpx", "outbound HTTP request", 0}},
			"put": {{"requests", "outbound HTTP request", 0}, {"httpx", "outbound HTTP request", 0}}, "delete": {{"requests", "outbound HTTP request", 0}, {"httpx", "outbound HTTP request", 0}},
			"request": {{"requests", "outbound HTTP request", 0}, {"httpx", "outbound HTTP request", 0}}, "urlopen": {{bare, "outbound HTTP request", 0}, {"request", "outbound HTTP request", 0}},
			"redirect": {{bare, "redirect", 0}, {"flask", "redirect", 0}}, "HttpResponseRedirect": {{bare, "redirect", 0}},
			"render_template_string": {{bare, "template from data", 0}, {"flask", "template from data", 0}}, "Template": {{"jinja2", "template from data", 0}},
			"Markup": {{bare, "unescaped HTML", 0}}, "mark_safe": {{bare, "unescaped HTML", 0}},
		},
		packages: map[string]bool{"os": true, "subprocess": true, "pickle": true, "marshal": true, "yaml": true, "requests": true, "httpx": true,
			"shutil": true, "request": true, "flask": true, "sqlalchemy": true, "jinja2": true},
	}, "javascript": {
		byName: map[string][]sink{
			"query": {{"", "SQL query", 1}}, "execute": {{"", "SQL statement", 1}}, "raw": {{"", "SQL query", 1}}, "prepare": {{"", "SQL statement", 1}},
			"$queryRawUnsafe": {{"", "SQL query", 1}}, "$executeRawUnsafe": {{"", "SQL statement", 1}},
			"exec": {{bare, "command execution", 1}, {"child_process", "command execution", 1}}, "execSync": {{bare, "command execution", 1}, {"child_process", "command execution", 1}},
			"spawn": {{bare, "command execution", 0}, {"child_process", "command execution", 0}}, "spawnSync": {{bare, "command execution", 0}, {"child_process", "command execution", 0}},
			"execFile": {{bare, "command execution", 0}, {"child_process", "command execution", 0}}, "execFileSync": {{bare, "command execution", 0}, {"child_process", "command execution", 0}},
			"eval": {{bare, "code evaluation", 0}}, "Function": {{bare, "code evaluation", 0}},
			"runInNewContext": {{"vm", "code evaluation", 1}}, "runInThisContext": {{"vm", "code evaluation", 1}}, "runInContext": {{"vm", "code evaluation", 1}},
			"unserialize": {{bare, "deserialization", 0}, {"serialize", "deserialization", 0}}, "load": {{"yaml", "deserialization (check the schema)", 1}},
			"readFile": {{"fs", "file path", 1}, {"promises", "file path", 1}, {"fsp", "file path", 1}}, "readFileSync": {{"fs", "file path", 1}},
			"writeFile": {{"fs", "file path", 1}, {"promises", "file path", 1}, {"fsp", "file path", 1}}, "writeFileSync": {{"fs", "file path", 1}},
			"createReadStream": {{"fs", "file path", 1}}, "createWriteStream": {{"fs", "file path", 1}},
			"unlink": {{"fs", "file path", 1}, {"promises", "file path", 1}}, "unlinkSync": {{"fs", "file path", 1}}, "rm": {{"fs", "file path", 1}, {"promises", "file path", 1}}, "rmSync": {{"fs", "file path", 1}},
			"sendFile": {{"", "file path", 1}}, "download": {{"", "file path", 1}},
			"fetch": {{bare, "outbound HTTP request", 1}}, "axios": {{bare, "outbound HTTP request", 0}}, "got": {{bare, "outbound HTTP request", 1}},
			"get":      {{"axios", "outbound HTTP request", 1}, {"http", "outbound HTTP request", 1}, {"https", "outbound HTTP request", 1}, {"got", "outbound HTTP request", 1}},
			"post":     {{"axios", "outbound HTTP request", 1}, {"got", "outbound HTTP request", 1}},
			"request":  {{"axios", "outbound HTTP request", 0}, {"http", "outbound HTTP request", 1}, {"https", "outbound HTTP request", 1}},
			"redirect": {{"", "redirect", 0}},
			"write":    {{"document", "unescaped HTML", 0}, {"res", jsBody, 1}, {"response", jsBody, 1}}, "writeln": {{"document", "unescaped HTML", 0}},
			"end": {{"res", jsBody, 1}, {"response", jsBody, 1}}, "send": {{"res", jsBody, 1}, {"response", jsBody, 1}},
			"innerHTML": {{"", "unescaped HTML", 0}}, "outerHTML": {{"", "unescaped HTML", 0}},
			"insertAdjacentHTML": {{"", "unescaped HTML", 2}},
		},
		packages: map[string]bool{"child_process": true, "vm": true, "serialize": true, "yaml": true, "fs": true, "promises": true, "fsp": true,
			"axios": true, "http": true, "https": true, "got": true, "document": true},
	},
}

// sinkOf reports what reaching a call means, when the call is a sink of
// the language. A sink with a qualifier matches only that qualifier (the
// last part of what precedes the name); one without matches a method call
// on a receiver that is not a package of the table.
func sinkOf(lang, name, full string) (sink, bool) {
	tbl, ok := sinkTables[family(lang)]
	if !ok {
		return sink{}, false
	}
	qual := ""
	if i := strings.LastIndex(full, "."); i > 0 {
		qual = full[:i]
		if j := strings.LastIndex(qual, "."); j >= 0 {
			qual = qual[j+1:]
		}
	}
	for _, s := range tbl.byName[name] {
		if (s.qual == bare && full == name) || (s.qual != "" && s.qual != bare && s.qual == qual) {
			return s, true
		}
	}
	for _, s := range tbl.byName[name] {
		if s.qual == "" && qual != "" && !tbl.packages[qual] {
			return s, true
		}
	}
	return sink{}, false
}

// sanitizers are calls whose result no longer carries the value's taint
// for these sinks: escaping and encoding functions and conversions to a
// number or a bare file name. A value used only inside one is not followed.
// It is a name test, so a function of the target with one of these names
// counts too.
var sanitizers = map[string]bool{
	// numbers and booleans
	"Number": true, "parseInt": true, "parseFloat": true, "Boolean": true, "int": true, "float": true, "bool": true,
	"Atoi": true, "ParseInt": true, "ParseUint": true, "ParseFloat": true, "ParseBool": true,
	// encoding and escaping
	"encodeURIComponent": true, "encodeURI": true, "quote": true, "escape": true, "QueryEscape": true, "PathEscape": true,
	"EscapeString": true, "HTMLEscapeString": true, "JSEscapeString": true, "quote_plus": true,
	// bare file names
	"Base": true, "basename": true,
}

// isSanitizer reports whether a called name is a sanitizer: one of the
// list, or a name that starts with escape or sanitize (escapeHtml,
// sanitize_input).
func isSanitizer(name string) bool {
	if sanitizers[name] {
		return true
	}
	l := strings.ToLower(name)
	return strings.HasPrefix(l, "escape") || strings.HasPrefix(l, "sanitize")
}

// LiteralSink reports, for a call that is a known sink of the language,
// whether the argument that matters (every argument, for a sink that does
// not name one) is a literal: an expression with no identifier at all.
// ok is false when the call is not a sink.
func LiteralSink(lang string, c *Call) (literal, ok bool) {
	s, ok := sinkOf(lang, c.Callee, c.Full)
	if !ok {
		return false, false
	}
	if s.arg > 0 {
		if s.arg > len(c.ArgLiteral) {
			return false, true
		}
		return c.ArgLiteral[s.arg-1], true
	}
	for _, lit := range c.ArgLiteral {
		if !lit {
			return false, true
		}
	}
	return true, true
}
