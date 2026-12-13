package tools

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"

	"github.com/TMHSDigital/spackle/internal/llm"
	"github.com/TMHSDigital/spackle/internal/syntax"
	"github.com/TMHSDigital/spackle/internal/walk"
)

// Code navigation from the parsed code of the target (package syntax):
// definitions and references by identifier, a call graph by callee name,
// the enclosing function of a line, and a def-use walk with up to two hops
// into the target's own functions. Every file is parsed as the tools show
// it (redacted), and a file that does not parse, or whose language has no
// parser, falls back to the regex path of find_symbol and find_references.

// codeIdx holds the index of a Cache. It is built once per run, outside
// the cache's own lock, which the reads it does take.
type codeIdx struct {
	once sync.Once
	idx  *syntax.Index
	err  error
}

func (r *Registry) codeIndex(ctx context.Context) (*syntax.Index, error) {
	ci := &r.cache.codeIdx
	ci.once.Do(func() {
		files, err := r.files()
		if err != nil {
			ci.err = err
			return
		}
		ci.idx, ci.err = syntax.Build(ctx, files, func(f walk.File) (string, error) { return r.text(f.Abs) })
	})
	return ci.idx, ci.err
}

// parsedLangs and parsedLangsOr name the languages the index parses, for
// tool text.
const (
	parsedLangs   = "Go, Python, JavaScript and TypeScript"
	parsedLangsOr = "Go, Python, JavaScript or TypeScript"
)

func toHits(in []syntax.Hit) []hit {
	out := make([]hit, len(in))
	for i, h := range in {
		out[i] = hit{rel: h.Rel, line: h.Line, text: h.Text}
	}
	return out
}

func checkFileLine(raw json.RawMessage) (string, int, error) {
	var a struct {
		File *string `json:"file"`
		Line *int    `json:"line"`
	}
	if err := decode(raw, &a); err != nil {
		return "", 0, err
	}
	if a.File == nil || *a.File == "" || a.Line == nil || *a.Line < 1 {
		return "", 0, errors.New("file and line are required; pass a source file path relative to the target root and a line number, such as {\"file\":\"cmd/main.go\",\"line\":42}")
	}
	return *a.File, *a.Line, nil
}

// parsedFileAt resolves a file argument to its parsed file.
func (r *Registry) parsedFileAt(ctx context.Context, path string) (*syntax.Index, *syntax.File, error) {
	_, rel, err := r.resolve(path)
	if err != nil {
		return nil, nil, err
	}
	idx, err := r.codeIndex(ctx)
	if err != nil {
		return nil, nil, err
	}
	lang := walk.LangOf(rel)
	if !syntax.Supported(lang) {
		return nil, nil, fmt.Errorf("%s is not a %s file: this tool reads those languages only. For others, use read_file and find_references", rel, parsedLangsOr)
	}
	f := idx.File(rel)
	if f == nil {
		if idx.Unparsed[rel] {
			return nil, nil, fmt.Errorf("%s does not parse, so it cannot be navigated; use read_file", rel)
		}
		return nil, nil, fmt.Errorf("%s is not a source file of the target; check the path with list_dir", rel)
	}
	return idx, f, nil
}

func (r *Registry) callersOfTool() builtin {
	return builtin{
		def: llm.ToolDef{
			Name:        "callers_of",
			Description: "List every call of a function or method by its name, from the parsed " + parsedLangs + " code of the target, with the function each call is in (<module> for top-level code). Matches by name, so a method and a function of the same name are both found. Output is file:line: in <caller>: text, at most 100 results.",
			Schema:      schema(`"name":{"type":"string","description":"Exact function or method name, for example listProducts. Not a pattern."}`, "name"),
		},
		fn: func(ctx context.Context, raw json.RawMessage) (string, string, error) {
			name, err := checkName(raw)
			if err != nil {
				return "", "", err
			}
			idx, err := r.codeIndex(ctx)
			if err != nil {
				return "", "", err
			}
			var b strings.Builder
			n := 0
			for _, c := range idx.Calls {
				if c.Callee != name {
					continue
				}
				if n == maxRefResults {
					b.WriteString("[more calls not shown]\n")
					break
				}
				n++
				f := c.Caller.File
				fmt.Fprintf(&b, "%s:%d: in %s: %s\n", f.Rel, c.Line, c.Caller.Label, strings.TrimSpace(f.Text(c.Line)))
			}
			if n == 0 {
				fmt.Fprintf(&b, "[no call of %s found in the parsed files; callers_of reads %s only, for other languages use find_references]\n", name, parsedLangs)
			}
			return "callers_of " + name, b.String(), nil
		},
	}
}

func (r *Registry) calleesOfTool() builtin {
	return builtin{
		def: llm.ToolDef{
			Name:        "callees_of",
			Description: "List the calls made in the body of every function or method with this name, from the parsed " + parsedLangs + " code of the target. Output is file:line: call as written, at most 100 results.",
			Schema:      schema(`"name":{"type":"string","description":"Exact function or method name, for example listProducts. Not a pattern."}`, "name"),
		},
		fn: func(ctx context.Context, raw json.RawMessage) (string, string, error) {
			name, err := checkName(raw)
			if err != nil {
				return "", "", err
			}
			idx, err := r.codeIndex(ctx)
			if err != nil {
				return "", "", err
			}
			var b strings.Builder
			n := 0
			for _, c := range idx.Calls {
				if c.Caller.Name != name {
					continue
				}
				if n == maxRefResults {
					b.WriteString("[more calls not shown]\n")
					break
				}
				n++
				fmt.Fprintf(&b, "%s:%d: %s\n", c.Caller.File.Rel, c.Line, c.Full)
			}
			if n == 0 {
				fmt.Fprintf(&b, "[no function named %s makes a call; callees_of reads %s only]\n", name, parsedLangs)
			}
			return "callees_of " + name, b.String(), nil
		},
	}
}

func (r *Registry) symbolAtTool() builtin {
	return builtin{
		def: llm.ToolDef{
			Name:        "symbol_at",
			Description: "Name the function or method that encloses a line of a " + parsedLangs + " file, with its signature and line range.",
			Schema: schema(`"file":{"type":"string","description":"Source file path relative to the target root"},`+
				`"line":{"type":"integer","minimum":1,"description":"A line of the file"}`, "file", "line"),
		},
		fn: func(ctx context.Context, raw json.RawMessage) (string, string, error) {
			path, line, err := checkFileLine(raw)
			if err != nil {
				return "", "", err
			}
			_, f, err := r.parsedFileAt(ctx, path)
			if err != nil {
				return "", "", err
			}
			label := fmt.Sprintf("symbol_at %s:%d", f.Rel, line)
			fn := f.Enclosing(line)
			if fn == nil || fn.Name == syntax.ModuleFunc {
				return label, fmt.Sprintf("[line %d of %s is not inside a function]\n", line, f.Rel), nil
			}
			return label, fmt.Sprintf("%s:%d-%d: %s\n", f.Rel, fn.Start, fn.End, fn.Signature), nil
		},
	}
}

func (r *Registry) traceToSinkTool() builtin {
	return builtin{
		def: llm.ToolDef{
			Name: "trace_to_sink",
			Description: "For " + parsedLangs + ": follow the values defined on a line (an assignment, or the parameters when the line is a function's first) forward through the function (or the top-level code of a module), and up to two calls deep into the target's own functions, and report every known sink they reach: SQL queries, commands, code evaluation, deserialization, file paths, outbound HTTP, redirects and unescaped templates. " +
				"It is a def-use walk by variable name, not a full data-flow analysis: it does not see through fields, channels or interfaces, so a path it does not find may still exist. It stops at escaping, encoding and numeric conversion calls by name (escapeHtml, encodeURIComponent, int, Number, strconv.Atoi), but recognizes no other sanitizer, so a path it finds still needs checking.",
			Schema: schema(`"file":{"type":"string","description":"Source file path relative to the target root"},`+
				`"line":{"type":"integer","minimum":1,"description":"The line where the value enters, for example where a request parameter is read"}`, "file", "line"),
		},
		fn: func(ctx context.Context, raw json.RawMessage) (string, string, error) {
			path, line, err := checkFileLine(raw)
			if err != nil {
				return "", "", err
			}
			idx, f, err := r.parsedFileAt(ctx, path)
			if err != nil {
				return "", "", err
			}
			label := fmt.Sprintf("trace_to_sink %s:%d", f.Rel, line)
			fn := f.Enclosing(line)
			if fn == nil || !fn.HasBody {
				return label, fmt.Sprintf("[line %d of %s is not inside a function body]\n", line, f.Rel), nil
			}
			seeds := syntax.Seeds(fn, line)
			if len(seeds) == 0 {
				return label, fmt.Sprintf("[no variable is defined on line %d of %s; give the line of an assignment or of the function's signature]\n", line, f.Rel), nil
			}
			var b strings.Builder
			fmt.Fprintf(&b, "Values traced from %s:%d: %s\n", f.Rel, line, strings.Join(seeds, ", "))
			trails := idx.Trace(fn, seeds)
			if len(trails) == 0 {
				b.WriteString("[no known sink is reached by these values in the code this walk follows]\n")
			}
			for _, t := range trails {
				b.WriteString(strings.Join(t, "\n  ") + "\n")
			}
			return label, b.String(), nil
		},
	}
}
