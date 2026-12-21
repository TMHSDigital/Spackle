// Package syntax is the parsed view of a target's source code: definitions,
// identifier references, functions with a small def-use IR, a call graph by
// callee name, and a def-use walk from a line to known sinks. The agent's
// navigation tools, the mapper and the seed rules read it.
//
// Each supported language has a backend that parses a file and lowers it to
// the same model, so the queries and the tracer do not know which language
// they read. A file whose language has no backend, or that does not parse,
// is not in the index: callers fall back to their regex path for it.
package syntax

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"

	"github.com/TMHSDigital/spackle/internal/walk"
)

// File is one parsed source file.
type File struct {
	Rel   string // forward-slash path relative to the target root
	Lang  string // walk language: go, python, javascript, typescript
	Lines []string
	// Funcs are the functions and methods of the file, in source order.
	// A nested function is listed after the function that contains it.
	Funcs []*Func
	// Defs are the definitions find_symbol reports: functions, methods,
	// types and classes, and top-level variables and constants.
	Defs []Def
	// Routes are the HTTP routes the file registers.
	Routes []Route
	// nonCode holds the lines that are only comment, or a Python
	// docstring.
	nonCode map[int]bool
	// refs holds, per identifier, the lines it occurs on as an identifier
	// (not in a comment or a string), ascending and without repeats.
	refs map[string][]int
}

// Text returns line n (1-based) without its line ending, or "" when the
// file has no such line.
func (f *File) Text(n int) string {
	if n < 1 || n > len(f.Lines) {
		return ""
	}
	return strings.TrimRight(f.Lines[n-1], "\r")
}

// Def is one definition of a name.
type Def struct {
	Name string
	Line int
}

// Func is one function or method with its def-use IR.
type Func struct {
	File *File
	// Name is the bare name, "" for an anonymous function (a callback);
	// Label names it with its receiver or class, as
	// "(*server).listProducts" or "UserService.find", or says where an
	// anonymous one is passed, as "app.get callback".
	Name, Label string
	// Signature is the declaration line as written, without the body.
	Signature string
	// Start and End are the first and last lines of the declaration.
	Start, End int
	// HasBody is false for a declaration without a body (a Go function
	// implemented elsewhere, a TypeScript overload).
	HasBody bool
	Params  []string // parameter names in order; "_" for an unnamed one
	// Assigns are the statements that define names from other values, in
	// source order; Calls are the calls in the body, in source order.
	// Both include the statements of closures written in the body, except
	// in Python, where a nested def is a function of its own.
	Assigns []Assign
	Calls   []*Call

	defLine int // the line of the name, where a backend reports it
}

// Assign defines names from the identifiers an expression uses.
type Assign struct {
	Line int    // the line of the statement
	Defs []Name // the names defined, with the line of each
	Uses []string
}

// Name is an identifier at a line.
type Name struct {
	Name string
	Line int
}

// Call is one call in the body of a function.
type Call struct {
	Caller *Func
	Line   int
	// Callee is the called name (Query in s.db.Query); Full is the call
	// as written (s.db.Query).
	Callee, Full string
	// Args holds, per argument, the identifiers it uses in source order,
	// leaving out the arguments of sanitizer calls.
	Args [][]string
	// ArgLiteral says, per argument, whether it holds no identifier at
	// all: a literal, or an expression of literals.
	ArgLiteral []bool
}

// Hit is one line of a file that a query found.
type Hit struct {
	Rel  string
	Line int
	Text string
}

// Index is the parsed code of a target. It is not changed after Build, so
// it is safe for concurrent reads.
type Index struct {
	Files []*File
	// Unparsed holds the files of a supported language that did not parse.
	Unparsed map[string]bool
	// Funcs holds every function by bare name.
	Funcs map[string][]*Func
	// Calls is every call in every function, in file then source order.
	Calls  []*Call
	byPath map[string]*File
}

// backend parses one file of its language and lowers it to a File. It
// returns an error when the file does not parse.
type backend func(ctx context.Context, rel, content string) (*File, error)

// backends holds the backend of each supported walk language.
var backends = map[string]backend{
	"go": parseGo,
}

// Supported reports whether files of a walk language are parsed.
func Supported(lang string) bool {
	_, ok := backends[lang]
	return ok
}

// Build parses every file of a supported language. read returns the text
// of a file as the caller wants it seen (the agent tools pass the redacted
// text); a file it cannot read is left out without being marked unparsed.
func Build(ctx context.Context, files []walk.File, read func(walk.File) (string, error)) (*Index, error) {
	idx := &Index{Unparsed: map[string]bool{}, Funcs: map[string][]*Func{}, byPath: map[string]*File{}}
	for _, wf := range files {
		parse, ok := backends[wf.Lang]
		if !ok {
			continue
		}
		if err := ctx.Err(); err != nil {
			return nil, errors.New("the code index was cancelled before it finished; try again")
		}
		content, err := read(wf)
		if err != nil {
			continue
		}
		f, err := parse(ctx, wf.Rel, content)
		if err != nil {
			idx.Unparsed[wf.Rel] = true
			continue
		}
		idx.add(f)
	}
	return idx, nil
}

func (idx *Index) add(f *File) {
	idx.Files = append(idx.Files, f)
	idx.byPath[f.Rel] = f
	for _, fn := range f.Funcs {
		fn.File = f
		if fn.Name != "" {
			idx.Funcs[fn.Name] = append(idx.Funcs[fn.Name], fn)
		}
		// A call in a closure is in the IR of the closure and of the
		// functions around it; it is listed once, under the function the
		// backend made its caller (the innermost one).
		for _, c := range fn.Calls {
			if c.Caller == nil {
				c.Caller = fn
			}
			if c.Caller == fn {
				idx.Calls = append(idx.Calls, c)
			}
		}
	}
}

// NewIndex indexes files already parsed, for a caller that parses one
// file at a time (the seed rules).
func NewIndex(files ...*File) *Index {
	idx := &Index{Unparsed: map[string]bool{}, Funcs: map[string][]*Func{}, byPath: map[string]*File{}}
	for _, f := range files {
		idx.add(f)
	}
	return idx
}

// NonCodeLines returns the lines of the file that hold only a comment or
// a docstring, which a line rule must not read as code.
func (f *File) NonCodeLines() map[int]bool { return f.nonCode }

// CallsAt returns the calls of f that start on line.
func (idx *Index) CallsAt(f *File, line int) []*Call {
	var out []*Call
	for _, c := range idx.Calls {
		if c.Caller.File == f && c.Line == line {
			out = append(out, c)
		}
	}
	return out
}

// nonCodeLines returns the lines whose every non-blank byte lies inside one
// of the ranges (byte offsets, end exclusive).
func nonCodeLines(content string, ranges [][2]int) map[int]bool {
	if len(ranges) == 0 {
		return nil
	}
	masked := make([]bool, len(content))
	for _, r := range ranges {
		for i := max(r[0], 0); i < r[1] && i < len(content); i++ {
			masked[i] = true
		}
	}
	out := map[int]bool{}
	line, code, text := 1, false, false
	for i := 0; i <= len(content); i++ {
		if i == len(content) || content[i] == '\n' {
			if text && !code {
				out[line] = true
			}
			line, code, text = line+1, false, false
			continue
		}
		switch content[i] {
		case ' ', '\t', '\r':
			continue
		}
		text = true
		if !masked[i] {
			code = true
		}
	}
	return out
}

// File returns the parsed file at rel, or nil.
func (idx *Index) File(rel string) *File { return idx.byPath[rel] }

// Parsed reports whether the file at rel is in the index.
func (idx *Index) Parsed(rel string) bool { return idx.byPath[rel] != nil }

// Definitions returns the definitions of name, by file and line.
func (idx *Index) Definitions(name string) []Hit {
	var out []Hit
	for _, f := range idx.Files {
		for _, d := range f.Defs {
			if d.Name == name {
				out = append(out, Hit{Rel: f.Rel, Line: d.Line, Text: f.Text(d.Line)})
			}
		}
	}
	return SortHits(out)
}

// References returns the lines where name is used as an identifier, not
// the lines where it is defined, by file and line.
func (idx *Index) References(name string) []Hit {
	var out []Hit
	for _, f := range idx.Files {
		lines := f.refs[name]
		if len(lines) == 0 {
			continue
		}
		defs := map[int]bool{}
		for _, d := range f.Defs {
			if d.Name == name {
				defs[d.Line] = true
			}
		}
		for _, l := range lines {
			if !defs[l] {
				out = append(out, Hit{Rel: f.Rel, Line: l, Text: f.Text(l)})
			}
		}
	}
	return SortHits(out)
}

// SortHits orders hits by file, then line, keeping the order of equal ones.
func SortHits(h []Hit) []Hit {
	sort.SliceStable(h, func(i, j int) bool {
		if h[i].Rel != h[j].Rel {
			return h[i].Rel < h[j].Rel
		}
		return h[i].Line < h[j].Line
	})
	return h
}

// Enclosing returns the innermost function whose declaration spans line.
func (f *File) Enclosing(line int) *Func {
	var best *Func
	for _, fn := range f.Funcs {
		if fn.Start <= line && line <= fn.End && (best == nil || fn.End-fn.Start <= best.End-best.Start) {
			best = fn
		}
	}
	return best
}

// refSet collects identifier lines while a file is lowered.
type refSet map[string][]int

func (s refSet) add(name string, line int) {
	l := s[name]
	if n := len(l); n > 0 && l[n-1] == line {
		return
	}
	s[name] = append(l, line)
}

// finish sorts and deduplicates the lines of each name, for backends that
// do not visit identifiers in line order.
func (s refSet) finish() map[string][]int {
	for k, l := range s {
		sort.Ints(l)
		out := l[:0]
		for i, v := range l {
			if i == 0 || v != l[i-1] {
				out = append(out, v)
			}
		}
		s[k] = out
	}
	return s
}

func splitLines(content string) []string { return strings.Split(content, "\n") }

// errUnsupported is returned for a file of a language with no backend.
var errUnsupported = errors.New("language not supported")

// ParseFile parses one file of a supported language. When the context
// carries a Parses that holds this file's parse for the same text (an
// earlier stage parsed it with ParseFileToShare), that parse is taken
// instead. The returned File may then be one an earlier stage read: treat it
// as read-only, apart from NewIndex, which sets the same values every time.
func ParseFile(ctx context.Context, rel, lang, content string) (*File, error) {
	parse, ok := backends[lang]
	if !ok {
		return nil, fmt.Errorf("%s: %w", lang, errUnsupported)
	}
	p := parsesFrom(ctx)
	if p != nil {
		if e, ok := p.take(rel, lang, content); ok {
			return e.f, e.err
		}
	}
	f, err := parse(ctx, rel, content)
	if p != nil {
		p.parsed.Add(1)
	}
	return f, err
}

// ParseFileToShare is ParseFile for a stage whose files a later stage parses
// again (the mapper's route files, which the code rules read too): the
// parse is also kept in the context's Parses for that stage to take. A
// parse cut short by a cancelled context is not kept.
func ParseFileToShare(ctx context.Context, rel, lang, content string) (*File, error) {
	parse, ok := backends[lang]
	if !ok {
		return nil, fmt.Errorf("%s: %w", lang, errUnsupported)
	}
	f, err := parse(ctx, rel, content)
	if p := parsesFrom(ctx); p != nil {
		p.parsed.Add(1)
		if ctx.Err() == nil {
			p.put(rel, lang, content, f, err)
		}
	}
	return f, err
}
