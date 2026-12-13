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
	trails [][]string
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
func (t *tracer) walk(fn *Func, tainted map[string]bool, hop int, path []string) {
	f := fn.File
	key := fmt.Sprintf("%s:%d:%s", f.Rel, fn.Start, strings.Join(sortedKeys(tainted), ","))
	if t.seen[key] {
		return
	}
	t.seen[key] = true
	var steps []string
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
				steps = append(steps, fmt.Sprintf("%s:%d: %s flows into %s: %s", f.Rel, d.Line, from, d.Name, strings.TrimSpace(f.Text(d.Line))))
			}
		}
	}
	for _, c := range fn.Calls {
		for i, arg := range c.Args {
			v := first(arg, tainted)
			if v == "" {
				continue
			}
			if what, ok := sinkOf(f.Lang, c.Callee, c.Full); ok {
				trail := append(append(append([]string{}, path...), steps...), fmt.Sprintf("%s:%d: SINK (%s): %s receives %s: %s", f.Rel, c.Line, what, c.Full, v, strings.TrimSpace(f.Text(c.Line))))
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
				next := append(append(append([]string{}, path...), steps...), fmt.Sprintf("%s:%d: %s is passed to %s as %s", f.Rel, c.Line, v, callee.Label, callee.Params[i]))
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
// qualifier the call needs: a package or module name, or "" for a method
// on any receiver that is not one of the language's package names.
type sink struct{ qual, what string }

// sinkTable holds, per language, the sinks by called name, and the
// qualifiers that are packages or modules rather than receivers.
type sinkTable struct {
	byName   map[string][]sink
	packages map[string]bool
}

var sinkTables = map[string]sinkTable{
	"go": {
		byName: map[string][]sink{
			"Query": {{"", "SQL query"}}, "QueryRow": {{"", "SQL query"}}, "QueryContext": {{"", "SQL query"}}, "QueryRowContext": {{"", "SQL query"}},
			"Exec": {{"", "SQL statement"}, {"syscall", "program execution"}}, "ExecContext": {{"", "SQL statement"}}, "Prepare": {{"", "SQL statement"}}, "Raw": {{"", "SQL query"}},
			"Command": {{"exec", "command execution"}}, "CommandContext": {{"exec", "command execution"}},
			"Open": {{"os", "file path"}}, "OpenFile": {{"os", "file path"}}, "ReadFile": {{"os", "file path"}, {"ioutil", "file path"}},
			"WriteFile": {{"os", "file path"}, {"ioutil", "file path"}}, "Create": {{"os", "file path"}}, "Remove": {{"os", "file path"}}, "RemoveAll": {{"os", "file path"}},
			"ServeFile": {{"http", "file path"}}, "Get": {{"http", "outbound HTTP request"}}, "Post": {{"http", "outbound HTTP request"}}, "Head": {{"http", "outbound HTTP request"}},
			"NewRequest": {{"http", "outbound HTTP request"}}, "NewRequestWithContext": {{"http", "outbound HTTP request"}}, "Redirect": {{"http", "redirect"}},
			"HTML": {{"template", "unescaped HTML"}}, "JS": {{"template", "unescaped JavaScript"}}, "URL": {{"template", "unescaped URL"}},
		},
		packages: map[string]bool{"syscall": true, "exec": true, "os": true, "ioutil": true, "http": true, "template": true},
	},
}

// sinkOf reports what reaching a call means, when the call is a sink of
// the language. A sink with a qualifier matches only that qualifier (the
// last part of what precedes the name); one without matches a method call
// on a receiver that is not a package of the table.
func sinkOf(lang, name, full string) (string, bool) {
	tbl, ok := sinkTables[lang]
	if !ok {
		return "", false
	}
	qual := ""
	if i := strings.LastIndex(full, "."); i > 0 {
		qual = full[:i]
		if j := strings.LastIndex(qual, "."); j >= 0 {
			qual = qual[j+1:]
		}
	}
	for _, s := range tbl.byName[name] {
		if s.qual != "" && s.qual == qual {
			return s.what, true
		}
	}
	for _, s := range tbl.byName[name] {
		if s.qual == "" && qual != "" && !tbl.packages[qual] {
			return s.what, true
		}
	}
	return "", false
}
