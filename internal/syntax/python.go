package syntax

import (
	"context"
	"strings"
)

func init() { backends["python"] = parsePython }

// parsePython parses a Python file with the tree-sitter grammar and lowers
// it. Definitions are functions, methods and classes at any depth, and the
// names assigned at module level. Each function's IR leaves out nested
// functions and classes, which are functions of their own; the top-level
// statements form the module pseudo-function.
func parsePython(ctx context.Context, rel, content string) (*File, error) {
	t, err := parseTS(ctx, tsPython, content)
	if err != nil {
		return nil, err
	}
	isIdent := func(k string) bool { return k == "identifier" }
	lo := newLowerer(t, rel, "python", isIdent, isIdent)
	nodes := t.nodes
	for i, n := range nodes {
		switch n.kind {
		case "function_definition":
			name := t.child(i, "name")
			if name < 0 {
				continue
			}
			lo.f.Defs = append(lo.f.Defs, Def{Name: t.text(name), Line: t.startLine(name)})
			lo.f.Funcs = append(lo.f.Funcs, lo.pyFunc(i, name))
		case "class_definition":
			if name := t.child(i, "name"); name >= 0 {
				lo.f.Defs = append(lo.f.Defs, Def{Name: t.text(name), Line: t.startLine(name)})
			}
		case "assignment":
			// module > expression_statement > assignment
			p := n.parent
			if p >= 0 && nodes[p].kind == "expression_statement" && nodes[p].parent == 0 {
				for _, d := range lo.pyTargets(t.child(i, "left")) {
					lo.f.Defs = append(lo.f.Defs, Def(d))
				}
			}
		}
	}
	mod := lo.moduleFunc()
	lo.pyBody(mod, 0)
	lo.f.Funcs = append([]*Func{mod}, lo.f.Funcs...)
	return lo.finish(), nil
}

// pyScope reports whether a node starts a scope of its own, whose
// statements are not part of the enclosing function's IR.
func pyScope(kind string) bool { return kind == "function_definition" || kind == "class_definition" }

func (lo *lowerer) pyFunc(i, name int) *Func {
	t := lo.t
	fn := &Func{Name: t.text(name), Start: t.startLine(i), End: t.endLine(i), HasBody: true}
	// The label names the enclosing classes and functions.
	parts := []string{fn.Name}
	method := false
	for n, a := range lo.ancestors(i) {
		k := t.nodes[a].kind
		if !pyScope(k) {
			continue
		}
		if nm := t.child(a, "name"); nm >= 0 {
			parts = append([]string{t.text(nm)}, parts...)
		}
		// block > class_definition, possibly through a decorated_definition
		if k == "class_definition" && n <= 3 && len(parts) == 2 {
			method = true
		}
	}
	fn.Label = strings.Join(parts, ".")
	if body := t.child(i, "body"); body >= 0 {
		fn.Signature = strings.TrimSuffix(compactSpace(t.src[t.nodes[i].start:t.nodes[body].start]), ":")
		fn.Signature = strings.TrimSpace(strings.TrimSuffix(fn.Signature, ":"))
	} else {
		fn.Signature = lo.compact(i)
	}
	if ps := t.child(i, "parameters"); ps >= 0 {
		for _, p := range lo.namedChildren(ps) {
			if n := lo.pyParam(p); n != "" {
				fn.Params = append(fn.Params, n)
			}
		}
	}
	// A method's receiver is not an argument at a call such as obj.m(x).
	if method && len(fn.Params) > 0 && (fn.Params[0] == "self" || fn.Params[0] == "cls") {
		fn.Params = fn.Params[1:]
	}
	if body := t.child(i, "body"); body >= 0 {
		lo.pyBody(fn, body)
	}
	return fn
}

// pyParam returns the name a parameter binds, or "" for a separator.
func (lo *lowerer) pyParam(p int) string {
	t := lo.t
	switch t.nodes[p].kind {
	case "identifier":
		return t.text(p)
	case "default_parameter", "typed_default_parameter":
		if n := t.child(p, "name"); n >= 0 && t.nodes[n].kind == "identifier" {
			return t.text(n)
		}
		return "_"
	case "typed_parameter", "list_splat_pattern", "dictionary_splat_pattern":
		for _, c := range lo.namedChildren(p) {
			switch t.nodes[c].kind {
			case "identifier":
				return t.text(c)
			case "list_splat_pattern", "dictionary_splat_pattern":
				return lo.pyParam(c)
			}
		}
		return "_"
	}
	return ""
}

// pyTargets returns the names an assignment target binds: identifiers,
// alone or in a tuple or list pattern. An attribute or a subscript binds
// no name.
func (lo *lowerer) pyTargets(i int) []Name {
	if i < 0 {
		return nil
	}
	t := lo.t
	switch t.nodes[i].kind {
	case "identifier":
		return []Name{{Name: t.text(i), Line: t.startLine(i)}}
	case "pattern_list", "tuple_pattern", "list_pattern", "list_splat_pattern", "parenthesized_expression", "as_pattern_target":
		var out []Name
		for _, c := range lo.namedChildren(i) {
			out = append(out, lo.pyTargets(c)...)
		}
		return out
	}
	return nil
}

// pyBody lowers the statements under node i into fn, leaving out nested
// scopes.
func (lo *lowerer) pyBody(fn *Func, i int) {
	t := lo.t
	lo.within(i, func(k int) bool { return pyScope(t.nodes[k].kind) }, func(k int) {
		var defs []Name
		var uses []string
		switch t.nodes[k].kind {
		case "assignment", "augmented_assignment", "for_statement", "for_in_clause":
			defs, uses = lo.pyTargets(t.child(k, "left")), lo.idents(t.child(k, "right"))
		case "named_expression":
			defs, uses = lo.pyTargets(t.child(k, "name")), lo.idents(t.child(k, "value"))
		case "as_pattern":
			// with open(p) as f, except E as e
			if ch := lo.namedChildren(k); len(ch) > 0 {
				defs, uses = lo.pyTargets(t.child(k, "alias")), lo.idents(ch[0])
			}
		case "call":
			if c := lo.pyCall(k); c != nil {
				fn.Calls = append(fn.Calls, c)
			}
			return
		default:
			return
		}
		if len(defs) > 0 {
			fn.Assigns = append(fn.Assigns, Assign{Line: t.startLine(k), Defs: defs, Uses: uses})
		}
	})
}

// pyCall lowers a call with a plain or attribute callee.
func (lo *lowerer) pyCall(k int) *Call {
	t := lo.t
	fnNode := t.child(k, "function")
	if fnNode < 0 {
		return nil
	}
	var name string
	switch t.nodes[fnNode].kind {
	case "identifier":
		name = t.text(fnNode)
	case "attribute":
		a := t.child(fnNode, "attribute")
		if a < 0 {
			return nil
		}
		name = t.text(a)
	default:
		return nil
	}
	c := &Call{Line: t.startLine(k), Callee: name, Full: strings.ReplaceAll(lo.compact(fnNode), " ", "")}
	args := t.child(k, "arguments")
	if args < 0 {
		return c
	}
	if t.nodes[args].kind != "argument_list" {
		c.Args = append(c.Args, lo.idents(args)) // a generator expression
		return c
	}
	for _, a := range lo.namedChildren(args) {
		switch t.nodes[a].kind {
		case "comment":
			continue
		case "keyword_argument":
			c.Args = append(c.Args, lo.idents(t.child(a, "value")))
		default:
			c.Args = append(c.Args, lo.idents(a))
		}
	}
	return c
}
