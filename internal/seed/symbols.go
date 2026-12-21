package seed

import (
	"context"
	"encoding/json"
	"fmt"
	"regexp"
	"slices"
	"strings"

	"github.com/TMHSDigital/spackle/internal/finding"
	"github.com/TMHSDigital/spackle/internal/syntax"
)

// VulnSymbol is a function an advisory names as the vulnerable code of a
// package: Module is the module or import path it is in, when the advisory
// says ("orjson"), and Name the function, or the dotted path to it
// ("loads", "Presence.syncState", "smallvec::SmallVec::insert_many").
type VulnSymbol struct {
	Module string `json:"module,omitempty"`
	Name   string `json:"name"`
}

func (s VulnSymbol) String() string {
	if s.Module == "" {
		return s.Name
	}
	return s.Module + "." + s.Name
}

// maxSymbols bounds the symbols kept for one lead.
const maxSymbols = 50

// symbolOK accepts what a function name or a dotted path to one looks like
// in the ecosystems OSV covers. Anything else in a report, which the target
// can influence, is dropped.
var symbolOK = regexp.MustCompile(`^[A-Za-z_$][\w$.:<>/-]{0,199}$`)

// osvSymbolFields are the places OSV records name vulnerable functions:
// imports with a module and attribute (PyPI, from the Python advisory
// database), imports with a path and symbols (Go), affects.functions
// (RustSec), affected_functions, and program_routines (the Erlang
// ecosystem's CNA).
type osvSymbolFields struct {
	Imports []struct {
		Path      string   `json:"path"`
		Symbols   []string `json:"symbols"`
		Modules   []string `json:"modules"`
		Attribute string   `json:"attribute"`
	} `json:"imports"`
	Affects struct {
		Functions []string `json:"functions"`
	} `json:"affects"`
	AffectedFunctions []string `json:"affected_functions"`
	ProgramRoutines   []string `json:"program_routines"`
}

// osvSymbols reads the vulnerable functions from the ecosystem_specific
// and database_specific objects of an OSV affected entry. A field of an
// unexpected shape is ignored.
func osvSymbols(raws ...json.RawMessage) []VulnSymbol {
	var out []VulnSymbol
	add := func(module, name string) {
		module, name = strings.TrimSpace(module), strings.TrimSpace(name)
		if len(out) == maxSymbols || !symbolOK.MatchString(name) || (module != "" && !symbolOK.MatchString(module)) {
			return
		}
		s := VulnSymbol{Module: module, Name: name}
		if !slices.Contains(out, s) {
			out = append(out, s)
		}
	}
	for _, raw := range raws {
		if len(raw) == 0 {
			continue
		}
		var f osvSymbolFields
		if json.Unmarshal(raw, &f) != nil {
			continue
		}
		for _, imp := range f.Imports {
			if imp.Attribute != "" {
				for _, m := range imp.Modules {
					add(m, imp.Attribute)
				}
			}
			for _, s := range imp.Symbols {
				add(imp.Path, s)
			}
		}
		for _, list := range [][]string{f.Affects.Functions, f.AffectedFunctions, f.ProgramRoutines} {
			for _, s := range list {
				add("", s)
			}
		}
	}
	return out
}

// symbolTargets are the dotted names a call resolves to when it calls sym
// in package pkg (an npm package, or a Python import name).
func symbolTargets(eco, pkg string, sym VulnSymbol) []string {
	name := strings.ReplaceAll(sym.Name, "::", ".")
	if eco == "pypi" {
		if sym.Module != "" {
			return []string{strings.ToLower(sym.Module + "." + name)}
		}
		// A bare dotted path names its module itself; a bare name is in
		// the package's top-level module.
		if strings.Contains(name, ".") {
			return []string{strings.ToLower(name), strings.ToLower(pkg + "." + name)}
		}
		return []string{strings.ToLower(pkg + "." + name)}
	}
	out := []string{strings.ToLower(pkg + "." + name)}
	if sym.Module != "" && sym.Module != pkg {
		out = append(out, strings.ToLower(pkg+"."+sym.Module+"."+name))
	}
	return out
}

// lastSegment is the function name at the end of a dotted path.
func lastSegment(name string) string {
	name = strings.ReplaceAll(name, "::", ".")
	if i := strings.LastIndexByte(name, '.'); i >= 0 {
		return name[i+1:]
	}
	return name
}

var (
	pyImportAsRe   = regexp.MustCompile(`^\s*import\s+(.+)$`)
	pyFromImportRe = regexp.MustCompile(`^\s*from\s+([A-Za-z_][\w.]*)\s+import\s+\(?([^)#]+)`)
	jsDefaultRe    = regexp.MustCompile(`\bimport\s+([A-Za-z_$][\w$]*)\s*(?:,\s*\{[^}]*\}\s*)?from\s*['"]([^'"]+)['"]`)
	jsNamespaceRe  = regexp.MustCompile(`\bimport\s+\*\s+as\s+([A-Za-z_$][\w$]*)\s+from\s*['"]([^'"]+)['"]`)
	jsNamedRe      = regexp.MustCompile(`\bimport\s+(?:[A-Za-z_$][\w$]*\s*,\s*)?\{([^}]*)\}\s*from\s*['"]([^'"]+)['"]`)
	jsRequireVarRe = regexp.MustCompile(`\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*require\s*\(\s*['"]([^'"]+)['"]\s*\)`)
	jsRequireObjRe = regexp.MustCompile(`\b(?:const|let|var)\s+\{([^}]*)\}\s*=\s*require\s*\(\s*['"]([^'"]+)['"]\s*\)`)
)

// bindingsOf maps each name a file binds by an import to the dotted name
// it stands for, lower case: "oj" -> "orjson" for import orjson as oj,
// "loads" -> "orjson.loads" for from orjson import loads, "_" -> "lodash"
// for const _ = require('lodash'). A module imported by its own name is
// bound to itself.
func bindingsOf(lang, text string) map[string]string {
	b := map[string]string{}
	bind := func(local, target string) {
		local, target = strings.TrimSpace(local), strings.TrimSpace(target)
		if local != "" && target != "" {
			b[local] = strings.ToLower(target)
		}
	}
	for _, line := range strings.Split(text, "\n") {
		if commentLine(lang, line) {
			continue
		}
		if lang == "python" {
			line, _, _ = strings.Cut(line, "#")
			if m := pyFromImportRe.FindStringSubmatch(line); m != nil {
				for _, part := range strings.Split(m[2], ",") {
					f := strings.Fields(part)
					switch {
					case len(f) == 1 && f[0] != "*":
						bind(f[0], m[1]+"."+f[0])
					case len(f) == 3 && f[1] == "as":
						bind(f[2], m[1]+"."+f[0])
					}
				}
				continue
			}
			if m := pyImportAsRe.FindStringSubmatch(line); m != nil {
				for _, part := range strings.Split(m[1], ",") {
					f := strings.Fields(part)
					switch {
					case len(f) == 1:
						// import a.b binds a, which stands for a.
						top := strings.Split(f[0], ".")[0]
						bind(top, top)
					case len(f) == 3 && f[1] == "as":
						bind(f[2], f[0])
					}
				}
			}
			continue
		}
		for _, m := range jsDefaultRe.FindAllStringSubmatch(line, -1) {
			if p := npmPackage(m[2]); p != "" {
				bind(m[1], p)
			}
		}
		for _, m := range jsNamespaceRe.FindAllStringSubmatch(line, -1) {
			if p := npmPackage(m[2]); p != "" {
				bind(m[1], p)
			}
		}
		for _, m := range jsRequireVarRe.FindAllStringSubmatch(line, -1) {
			if p := npmPackage(m[2]); p != "" {
				bind(m[1], p)
			}
		}
		for _, re := range []*regexp.Regexp{jsNamedRe, jsRequireObjRe} {
			for _, m := range re.FindAllStringSubmatch(line, -1) {
				p := npmPackage(m[2])
				if p == "" {
					continue
				}
				for _, part := range strings.Split(m[1], ",") {
					// { a, b as c } in an import; { a, b: c } in a require.
					part = strings.ReplaceAll(part, ":", " as ")
					f := strings.Fields(part)
					switch {
					case len(f) == 1:
						bind(f[0], p+"."+f[0])
					case len(f) == 3 && f[1] == "as":
						bind(f[2], p+"."+f[0])
					}
				}
			}
		}
	}
	return b
}

// resolveCall expands the first name of a call as written ("oj.loads",
// "template") through the file's import bindings, lower case.
func resolveCall(full string, b map[string]string) string {
	head, rest, dotted := strings.Cut(full, ".")
	if t, ok := b[head]; ok {
		if dotted {
			return t + "." + strings.ToLower(rest)
		}
		return t
	}
	return strings.ToLower(full)
}

// symbolUse is the outcome of checking one lead's vulnerable functions.
type symbolUse struct {
	called    bool
	symbol    string // the function called
	site      string // file:line of the call
	mentioned bool   // a vulnerable function's name appears in an importing file
}

// identifierRe matches name as a whole identifier.
func identifierRe(name string) *regexp.Regexp {
	return regexp.MustCompile(`(^|[^\w$])` + regexp.QuoteMeta(name) + `($|[^\w$])`)
}

// checkSymbols looks for calls to a lead's vulnerable functions in the
// files that import its package. A call whose name, expanded through the
// file's imports, is the vulnerable function counts as called. Otherwise,
// a file that so much as mentions the function's name (a call through a
// variable, a method on an object of the package) keeps the question open.
func checkSymbols(ctx context.Context, eco string, syms []VulnSymbol, importers []importerFile) symbolUse {
	var use symbolUse
	for _, f := range importers {
		b := bindingsOf(f.lang, f.text)
		pf, err := syntax.ParseFile(ctx, f.rel, f.lang, f.text)
		if err == nil {
			for _, fn := range pf.Funcs {
				for _, c := range fn.Calls {
					got := resolveCall(c.Full, b)
					for _, s := range syms {
						if slices.Contains(symbolTargets(eco, f.name, s), got) {
							return symbolUse{called: true, symbol: s.String(), site: fmt.Sprintf("%s:%d", f.rel, c.Line)}
						}
					}
				}
			}
		}
		if use.mentioned {
			continue
		}
		code := codeLines(f.lang, f.text)
		for _, s := range syms {
			if identifierRe(lastSegment(s.Name)).MatchString(code) {
				use.mentioned = true
				break
			}
		}
	}
	return use
}

// codeLines returns text without its comment-only lines.
func codeLines(lang, text string) string {
	var keep []string
	for _, l := range strings.Split(text, "\n") {
		if !commentLine(lang, l) {
			keep = append(keep, l)
		}
	}
	return strings.Join(keep, "\n")
}

// importerFile is a file that imports a vulnerable package, under name:
// the npm package, or the Python module the distribution is imported as.
type importerFile struct {
	rel, lang, text, name string
}

// symbolNames lists the symbols for a message, at most three.
func symbolNames(syms []VulnSymbol) string {
	var names []string
	for i, s := range syms {
		if i == 3 {
			names = append(names, fmt.Sprintf("and %d more", len(syms)-3))
			break
		}
		names = append(names, scrub(s.String(), 100))
	}
	return strings.Join(names, ", ")
}

// applySymbols sets the reachability of a lead whose advisory names its
// vulnerable functions and whose package the project imports. It returns
// false when the functions decide nothing, so the import level applies.
func applySymbols(ctx context.Context, l *Lead, eco, pkg string, importers []importerFile, where string) (string, bool) {
	use := checkSymbols(ctx, eco, l.Symbols, importers)
	switch {
	case use.called:
		setReachBy(l, finding.ReachCalled, finding.ReachByAdvisorySymbols,
			fmt.Sprintf("the project's code calls %s (%s), which the advisory names as vulnerable", scrub(use.symbol, 120), use.site))
		return finding.ReachCalled, true
	case !use.mentioned:
		setReachBy(l, finding.ReachImported, finding.ReachByAdvisorySymbols,
			fmt.Sprintf("the project's code imports %s (%s) but never refers to %s, which the advisory names as the vulnerable code; a package that depends on %s could still call it", scrub(pkg, 100), where, symbolNames(l.Symbols), scrub(pkg, 100)))
		return finding.ReachImported, true
	}
	return "", false
}
