package tools

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/printer"
	"go/token"
	"sort"
	"strings"
	"sync"

	"github.com/TMHSDigital/spackle/internal/llm"
)

// Go code navigation from the standard library's parser: definitions and
// references by identifier, a call graph by callee name, the enclosing
// function of a line, and an intraprocedural def-use walk with up to two
// hops into the target's own functions. Every file is parsed as the tools
// show it (redacted), and a file that does not parse falls back to the
// regex path of find_symbol and find_references.

// maxTraceHops bounds how far trace_to_sink follows a value into callees.
const maxTraceHops = 2

// goFile is one parsed Go file.
type goFile struct {
	rel   string
	lines []string
	fset  *token.FileSet
	file  *ast.File
}

func (g *goFile) line(pos token.Pos) int { return g.fset.Position(pos).Line }

func (g *goFile) text(line int) string {
	if line < 1 || line > len(g.lines) {
		return ""
	}
	return strings.TrimRight(g.lines[line-1], "\r")
}

// goCall is one call in the body of a function of the target.
type goCall struct {
	file   *goFile
	line   int
	caller string // the enclosing function, as "Name" or "(Recv).Name"
	callee string // the called name: Query in s.db.Query
	full   string // the call as written: s.db.Query
}

// goIndex is the parsed Go code of the target.
type goIndex struct {
	files    []*goFile
	unparsed map[string]bool // Go files that did not parse
	calls    []goCall
	funcs    map[string][]*goFunc // by bare name
}

type goFunc struct {
	file *goFile
	decl *ast.FuncDecl
}

// goIdx holds the index of a Cache. It is built once per run, outside the
// cache's own lock, which the reads it does take.
type goIdx struct {
	once sync.Once
	idx  *goIndex
	err  error
}

func (r *Registry) goIndex(ctx context.Context) (*goIndex, error) {
	gi := &r.cache.goIdx
	gi.once.Do(func() { gi.idx, gi.err = r.buildGoIndex(ctx) })
	return gi.idx, gi.err
}

func (r *Registry) buildGoIndex(ctx context.Context) (*goIndex, error) {
	files, err := r.files()
	if err != nil {
		return nil, err
	}
	idx := &goIndex{unparsed: map[string]bool{}, funcs: map[string][]*goFunc{}}
	for _, f := range files {
		if f.Lang != "go" {
			continue
		}
		if err := ctx.Err(); err != nil {
			return nil, errors.New("the Go index was cancelled before it finished; try again")
		}
		content, err := r.text(f.Abs)
		if err != nil {
			continue
		}
		fset := token.NewFileSet()
		af, err := parser.ParseFile(fset, f.Rel, content, parser.SkipObjectResolution)
		if err != nil {
			idx.unparsed[f.Rel] = true
			continue
		}
		g := &goFile{rel: f.Rel, lines: strings.Split(content, "\n"), fset: fset, file: af}
		idx.files = append(idx.files, g)
		for _, d := range af.Decls {
			fd, ok := d.(*ast.FuncDecl)
			if !ok {
				continue
			}
			idx.funcs[fd.Name.Name] = append(idx.funcs[fd.Name.Name], &goFunc{file: g, decl: fd})
			if fd.Body == nil {
				continue
			}
			caller := funcLabel(fd)
			ast.Inspect(fd.Body, func(n ast.Node) bool {
				ce, ok := n.(*ast.CallExpr)
				if !ok {
					return true
				}
				name, full := calleeName(ce.Fun)
				if name != "" {
					idx.calls = append(idx.calls, goCall{file: g, line: g.line(ce.Pos()), caller: caller, callee: name, full: full})
				}
				return true
			})
		}
	}
	return idx, nil
}

func funcLabel(fd *ast.FuncDecl) string {
	if fd.Recv == nil || len(fd.Recv.List) == 0 {
		return fd.Name.Name
	}
	return "(" + exprString(fd.Recv.List[0].Type) + ")." + fd.Name.Name
}

// calleeName returns the called name and the call as written, for a plain
// or selector call; "" for anything else (a call of a call result).
func calleeName(fun ast.Expr) (string, string) {
	switch f := fun.(type) {
	case *ast.Ident:
		return f.Name, f.Name
	case *ast.SelectorExpr:
		return f.Sel.Name, exprString(f)
	case *ast.IndexExpr: // a generic instantiation: F[T](x)
		return calleeName(f.X)
	case *ast.ParenExpr:
		return calleeName(f.X)
	}
	return "", ""
}

func exprString(e ast.Expr) string {
	var b bytes.Buffer
	if err := printer.Fprint(&b, token.NewFileSet(), e); err != nil {
		return ""
	}
	return b.String()
}

// definitionsOf returns the Go definitions of name: functions, methods,
// types, and package-level variables and constants.
func (idx *goIndex) definitionsOf(name string) []hit {
	var out []hit
	for _, g := range idx.files {
		for _, d := range g.file.Decls {
			switch d := d.(type) {
			case *ast.FuncDecl:
				if d.Name.Name == name {
					l := g.line(d.Name.Pos())
					out = append(out, hit{rel: g.rel, line: l, text: g.text(l)})
				}
			case *ast.GenDecl:
				for _, s := range d.Specs {
					switch s := s.(type) {
					case *ast.TypeSpec:
						if s.Name.Name == name {
							l := g.line(s.Name.Pos())
							out = append(out, hit{rel: g.rel, line: l, text: g.text(l)})
						}
					case *ast.ValueSpec:
						for _, n := range s.Names {
							if n.Name == name {
								l := g.line(n.Pos())
								out = append(out, hit{rel: g.rel, line: l, text: g.text(l)})
							}
						}
					}
				}
			}
		}
	}
	return out
}

// referencesOf returns the lines where name is used as an identifier, not
// where it is defined. Comments and strings are not identifiers.
func (idx *goIndex) referencesOf(name string) []hit {
	defs := map[string]bool{}
	for _, d := range idx.definitionsOf(name) {
		defs[fmt.Sprintf("%s:%d", d.rel, d.line)] = true
	}
	var out []hit
	for _, g := range idx.files {
		seen := map[int]bool{}
		ast.Inspect(g.file, func(n ast.Node) bool {
			id, ok := n.(*ast.Ident)
			if !ok || id.Name != name {
				return true
			}
			l := g.line(id.Pos())
			if seen[l] || defs[fmt.Sprintf("%s:%d", g.rel, l)] {
				return true
			}
			seen[l] = true
			out = append(out, hit{rel: g.rel, line: l, text: g.text(l)})
			return true
		})
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].rel != out[j].rel {
			return out[i].rel < out[j].rel
		}
		return out[i].line < out[j].line
	})
	return out
}

// parsedSet is the set of Go files the index holds.
func (idx *goIndex) parsedSet() map[string]bool {
	out := map[string]bool{}
	for _, g := range idx.files {
		out[g.rel] = true
	}
	return out
}

// file returns the parsed file at rel.
func (idx *goIndex) file(rel string) *goFile {
	for _, g := range idx.files {
		if g.rel == rel {
			return g
		}
	}
	return nil
}

// enclosing returns the function declaration that contains line.
func (g *goFile) enclosing(line int) *ast.FuncDecl {
	for _, d := range g.file.Decls {
		fd, ok := d.(*ast.FuncDecl)
		if ok && g.line(fd.Pos()) <= line && line <= g.line(fd.End()) {
			return fd
		}
	}
	return nil
}

func signature(fd *ast.FuncDecl) string {
	sig := &ast.FuncDecl{Recv: fd.Recv, Name: fd.Name, Type: fd.Type}
	var b bytes.Buffer
	if err := printer.Fprint(&b, token.NewFileSet(), sig); err != nil {
		return fd.Name.Name
	}
	return b.String()
}

// --- Tools -------------------------------------------------------------------

func checkFileLine(raw json.RawMessage) (string, int, error) {
	var a struct {
		File *string `json:"file"`
		Line *int    `json:"line"`
	}
	if err := decode(raw, &a); err != nil {
		return "", 0, err
	}
	if a.File == nil || *a.File == "" || a.Line == nil || *a.Line < 1 {
		return "", 0, errors.New("file and line are required; pass a Go file path relative to the target root and a line number, such as {\"file\":\"cmd/main.go\",\"line\":42}")
	}
	return *a.File, *a.Line, nil
}

// goFileAt resolves a file argument to its parsed Go file.
func (r *Registry) goFileAt(ctx context.Context, path string) (*goIndex, *goFile, error) {
	_, rel, err := r.resolve(path)
	if err != nil {
		return nil, nil, err
	}
	idx, err := r.goIndex(ctx)
	if err != nil {
		return nil, nil, err
	}
	if !strings.HasSuffix(rel, ".go") {
		return nil, nil, fmt.Errorf("%s is not a Go file: this tool reads Go only. For other languages, use read_file and find_references", rel)
	}
	g := idx.file(rel)
	if g == nil {
		if idx.unparsed[rel] {
			return nil, nil, fmt.Errorf("%s does not parse as Go, so it cannot be navigated; use read_file", rel)
		}
		return nil, nil, fmt.Errorf("%s is not a Go file of the target; check the path with list_dir", rel)
	}
	return idx, g, nil
}

func (r *Registry) callersOfTool() builtin {
	return builtin{
		def: llm.ToolDef{
			Name:        "callers_of",
			Description: "Go only: list every call of a function or method by its name, from the parsed code of the target, with the function each call is in. Matches by name, so a method and a function of the same name are both found. Output is file:line: in <caller>: text, at most 100 results.",
			Schema:      schema(`"name":{"type":"string","description":"Exact function or method name, for example listProducts. Not a pattern."}`, "name"),
		},
		fn: func(ctx context.Context, raw json.RawMessage) (string, string, error) {
			name, err := checkName(raw)
			if err != nil {
				return "", "", err
			}
			idx, err := r.goIndex(ctx)
			if err != nil {
				return "", "", err
			}
			var b strings.Builder
			n := 0
			for _, c := range idx.calls {
				if c.callee != name {
					continue
				}
				if n == maxRefResults {
					b.WriteString("[more calls not shown]\n")
					break
				}
				n++
				fmt.Fprintf(&b, "%s:%d: in %s: %s\n", c.file.rel, c.line, c.caller, strings.TrimSpace(c.file.text(c.line)))
			}
			if n == 0 {
				fmt.Fprintf(&b, "[no call of %s found in the parsed Go files; callers_of reads Go only, for other languages use find_references]\n", name)
			}
			return "callers_of " + name, b.String(), nil
		},
	}
}

func (r *Registry) calleesOfTool() builtin {
	return builtin{
		def: llm.ToolDef{
			Name:        "callees_of",
			Description: "Go only: list the calls made in the body of every function or method with this name, from the parsed code of the target. Output is file:line: call as written, at most 100 results.",
			Schema:      schema(`"name":{"type":"string","description":"Exact function or method name, for example listProducts. Not a pattern."}`, "name"),
		},
		fn: func(ctx context.Context, raw json.RawMessage) (string, string, error) {
			name, err := checkName(raw)
			if err != nil {
				return "", "", err
			}
			idx, err := r.goIndex(ctx)
			if err != nil {
				return "", "", err
			}
			var b strings.Builder
			n := 0
			for _, c := range idx.calls {
				if !strings.HasSuffix(c.caller, name) || (c.caller != name && !strings.HasSuffix(c.caller, ")."+name)) {
					continue
				}
				if n == maxRefResults {
					b.WriteString("[more calls not shown]\n")
					break
				}
				n++
				fmt.Fprintf(&b, "%s:%d: %s\n", c.file.rel, c.line, c.full)
			}
			if n == 0 {
				fmt.Fprintf(&b, "[no Go function named %s makes a call; callees_of reads Go only]\n", name)
			}
			return "callees_of " + name, b.String(), nil
		},
	}
}

func (r *Registry) symbolAtTool() builtin {
	return builtin{
		def: llm.ToolDef{
			Name:        "symbol_at",
			Description: "Go only: name the function or method that encloses a line of a Go file, with its signature and line range.",
			Schema: schema(`"file":{"type":"string","description":"Go file path relative to the target root"},`+
				`"line":{"type":"integer","minimum":1,"description":"A line of the file"}`, "file", "line"),
		},
		fn: func(ctx context.Context, raw json.RawMessage) (string, string, error) {
			path, line, err := checkFileLine(raw)
			if err != nil {
				return "", "", err
			}
			_, g, err := r.goFileAt(ctx, path)
			if err != nil {
				return "", "", err
			}
			label := fmt.Sprintf("symbol_at %s:%d", g.rel, line)
			fd := g.enclosing(line)
			if fd == nil {
				return label, fmt.Sprintf("[line %d of %s is not inside a function]\n", line, g.rel), nil
			}
			return label, fmt.Sprintf("%s:%d-%d: %s\n", g.rel, g.line(fd.Pos()), g.line(fd.End()), signature(fd)), nil
		},
	}
}

func (r *Registry) traceToSinkTool() builtin {
	return builtin{
		def: llm.ToolDef{
			Name: "trace_to_sink",
			Description: "Go only: follow the values defined on a line (an assignment, or the parameters when the line is a function's first) forward through the function, and up to two calls deep into the target's own functions, and report every known sink they reach: SQL queries, commands, file paths, outbound HTTP, redirects and unescaped templates. " +
				"It is a def-use walk by variable name, not a full data-flow analysis: it does not see through fields, closures, channels or interfaces, so a path it does not find may still exist, and a path it finds still needs checking for sanitizers.",
			Schema: schema(`"file":{"type":"string","description":"Go file path relative to the target root"},`+
				`"line":{"type":"integer","minimum":1,"description":"The line where the value enters, for example where a request parameter is read"}`, "file", "line"),
		},
		fn: func(ctx context.Context, raw json.RawMessage) (string, string, error) {
			path, line, err := checkFileLine(raw)
			if err != nil {
				return "", "", err
			}
			idx, g, err := r.goFileAt(ctx, path)
			if err != nil {
				return "", "", err
			}
			label := fmt.Sprintf("trace_to_sink %s:%d", g.rel, line)
			fd := g.enclosing(line)
			if fd == nil || fd.Body == nil {
				return label, fmt.Sprintf("[line %d of %s is not inside a function body]\n", line, g.rel), nil
			}
			seeds := seedsAt(g, fd, line)
			if len(seeds) == 0 {
				return label, fmt.Sprintf("[no variable is defined on line %d of %s; give the line of an assignment or of the function's signature]\n", line, g.rel), nil
			}
			t := &tracer{idx: idx, seen: map[string]bool{}}
			t.walk(g, fd, seeds, 0, nil)
			var b strings.Builder
			fmt.Fprintf(&b, "Values traced from %s:%d: %s\n", g.rel, line, strings.Join(sortedKeys(seeds), ", "))
			if len(t.sinks) == 0 {
				b.WriteString("[no known sink is reached by these values in the code this walk follows]\n")
			}
			for _, s := range t.sinks {
				b.WriteString(s + "\n")
			}
			return label, b.String(), nil
		},
	}
}

func sortedKeys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// seedsAt returns the variables a line defines: the left side of an
// assignment or declaration, or the parameters on the signature's line.
func seedsAt(g *goFile, fd *ast.FuncDecl, line int) map[string]bool {
	seeds := map[string]bool{}
	if g.line(fd.Pos()) == line {
		for _, f := range fd.Type.Params.List {
			for _, n := range f.Names {
				seeds[n.Name] = true
			}
		}
		return seeds
	}
	ast.Inspect(fd.Body, func(n ast.Node) bool {
		switch s := n.(type) {
		case *ast.AssignStmt:
			if g.line(s.Pos()) == line {
				for _, l := range s.Lhs {
					if id, ok := l.(*ast.Ident); ok && id.Name != "_" {
						seeds[id.Name] = true
					}
				}
			}
		case *ast.ValueSpec:
			if g.line(s.Pos()) == line {
				for _, id := range s.Names {
					seeds[id.Name] = true
				}
			}
		case *ast.RangeStmt:
			if g.line(s.Pos()) == line {
				for _, e := range []ast.Expr{s.Key, s.Value} {
					if id, ok := e.(*ast.Ident); ok && id.Name != "_" {
						seeds[id.Name] = true
					}
				}
			}
		}
		return true
	})
	return seeds
}

// sinks are the calls a traced value should not reach unchecked. The key
// is the called name; the value names the package qualifier it needs ("" for
// a method on any receiver) and what reaching it means.
var sinks = map[string][]struct{ qual, what string }{
	"Query": {{"", "SQL query"}}, "QueryRow": {{"", "SQL query"}}, "QueryContext": {{"", "SQL query"}}, "QueryRowContext": {{"", "SQL query"}},
	"Exec": {{"", "SQL statement"}, {"syscall", "program execution"}}, "ExecContext": {{"", "SQL statement"}}, "Prepare": {{"", "SQL statement"}}, "Raw": {{"", "SQL query"}},
	"Command": {{"exec", "command execution"}}, "CommandContext": {{"exec", "command execution"}},
	"Open": {{"os", "file path"}}, "OpenFile": {{"os", "file path"}}, "ReadFile": {{"os", "file path"}, {"ioutil", "file path"}},
	"WriteFile": {{"os", "file path"}, {"ioutil", "file path"}}, "Create": {{"os", "file path"}}, "Remove": {{"os", "file path"}}, "RemoveAll": {{"os", "file path"}},
	"ServeFile": {{"http", "file path"}}, "Get": {{"http", "outbound HTTP request"}}, "Post": {{"http", "outbound HTTP request"}}, "Head": {{"http", "outbound HTTP request"}},
	"NewRequest": {{"http", "outbound HTTP request"}}, "NewRequestWithContext": {{"http", "outbound HTTP request"}}, "Redirect": {{"http", "redirect"}},
	"HTML": {{"template", "unescaped HTML"}}, "JS": {{"template", "unescaped JavaScript"}}, "URL": {{"template", "unescaped URL"}},
}

type tracer struct {
	idx   *goIndex
	seen  map[string]bool
	sinks []string
}

// walk follows the tainted names through one function body, in source
// order and to a fixed point, and into the target's own callees.
func (t *tracer) walk(g *goFile, fd *ast.FuncDecl, tainted map[string]bool, hop int, path []string) {
	key := fmt.Sprintf("%s:%d:%s", g.rel, g.line(fd.Pos()), strings.Join(sortedKeys(tainted), ","))
	if t.seen[key] {
		return
	}
	t.seen[key] = true
	uses := func(e ast.Node) string {
		found := ""
		ast.Inspect(e, func(n ast.Node) bool {
			if id, ok := n.(*ast.Ident); ok && tainted[id.Name] && found == "" {
				found = id.Name
			}
			return found == ""
		})
		return found
	}
	var steps []string
	for changed, rounds := true, 0; changed && rounds < 5; rounds++ {
		changed = false
		ast.Inspect(fd.Body, func(n ast.Node) bool {
			var lhs []ast.Expr
			var rhs []ast.Expr
			switch s := n.(type) {
			case *ast.AssignStmt:
				lhs, rhs = s.Lhs, s.Rhs
			case *ast.ValueSpec:
				for _, id := range s.Names {
					lhs = append(lhs, id)
				}
				rhs = s.Values
			case *ast.RangeStmt:
				lhs, rhs = []ast.Expr{s.Key, s.Value}, []ast.Expr{s.X}
			default:
				return true
			}
			from := ""
			for _, e := range rhs {
				if v := uses(e); v != "" {
					from = v
					break
				}
			}
			if from == "" {
				return true
			}
			for _, e := range lhs {
				if id, ok := e.(*ast.Ident); ok && id.Name != "_" && !tainted[id.Name] {
					tainted[id.Name] = true
					changed = true
					l := g.line(id.Pos())
					steps = append(steps, fmt.Sprintf("%s:%d: %s flows into %s: %s", g.rel, l, from, id.Name, strings.TrimSpace(g.text(l))))
				}
			}
			return true
		})
	}
	ast.Inspect(fd.Body, func(n ast.Node) bool {
		ce, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		name, full := calleeName(ce.Fun)
		for i, arg := range ce.Args {
			v := uses(arg)
			if v == "" {
				continue
			}
			l := g.line(ce.Pos())
			if what, ok := sinkOf(name, full); ok {
				trail := append(append(append([]string{}, path...), steps...), fmt.Sprintf("%s:%d: SINK (%s): %s receives %s: %s", g.rel, l, what, full, v, strings.TrimSpace(g.text(l))))
				t.sinks = append(t.sinks, strings.Join(trail, "\n  "))
				break
			}
			if hop >= maxTraceHops {
				continue
			}
			for _, callee := range t.idx.funcs[name] {
				params := paramNames(callee.decl)
				if i >= len(params) || callee.decl.Body == nil {
					continue
				}
				next := append(append(append([]string{}, path...), steps...), fmt.Sprintf("%s:%d: %s is passed to %s as %s", g.rel, l, v, funcLabel(callee.decl), params[i]))
				t.walk(callee.file, callee.decl, map[string]bool{params[i]: true}, hop+1, next)
			}
		}
		return true
	})
}

func paramNames(fd *ast.FuncDecl) []string {
	var out []string
	for _, f := range fd.Type.Params.List {
		if len(f.Names) == 0 {
			out = append(out, "_")
		}
		for _, n := range f.Names {
			out = append(out, n.Name)
		}
	}
	return out
}

func sinkOf(name, full string) (string, bool) {
	qual := ""
	if i := strings.LastIndex(full, "."); i > 0 {
		qual = full[:i]
		if j := strings.LastIndex(qual, "."); j >= 0 {
			qual = qual[j+1:]
		}
	}
	for _, s := range sinks[name] {
		if s.qual != "" && s.qual == qual {
			return s.what, true
		}
	}
	for _, s := range sinks[name] {
		if s.qual == "" && qual != "" && !isPackageName(qual) {
			return s.what, true
		}
	}
	return "", false
}

// isPackageName reports whether a qualifier is a standard library package
// that has a sink name with another meaning (syscall.Exec).
func isPackageName(q string) bool {
	switch q {
	case "syscall", "exec", "os", "ioutil", "http", "template":
		return true
	}
	return false
}
