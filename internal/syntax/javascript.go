package syntax

import (
	"context"
	"strings"
)

func init() {
	backends["javascript"] = parseJavaScript
	backends["typescript"] = parseTypeScript
}

func parseJavaScript(ctx context.Context, rel, content string) (*File, error) {
	return parseScript(ctx, tsJavaScript, "javascript", rel, content)
}

// parseTypeScript parses .ts, .mts and .cts with the TypeScript grammar and
// .tsx with the TSX one, which differ in how they read "<".
func parseTypeScript(ctx context.Context, rel, content string) (*File, error) {
	l := tsTypeScript
	if strings.HasSuffix(strings.ToLower(rel), ".tsx") {
		l = tsTSX
	}
	return parseScript(ctx, l, "typescript", rel, content)
}

// jsFuncKinds are the nodes that define a function.
var jsFuncKinds = map[string]bool{
	"function_declaration": true, "generator_function_declaration": true, "function_expression": true,
	"generator_function": true, "arrow_function": true, "method_definition": true, "function_signature": true,
}

// jsClassKinds are the nodes whose bodies hold methods, which are functions
// of their own and not closures of the code around them.
var jsClassKinds = map[string]bool{"class_declaration": true, "abstract_class_declaration": true, "class": true}

// jsTypeDefs are TypeScript declarations find_symbol reports.
var jsTypeDefs = map[string]bool{
	"class_declaration": true, "abstract_class_declaration": true, "interface_declaration": true,
	"type_alias_declaration": true, "enum_declaration": true,
}

func jsUse(k string) bool {
	switch k {
	case "identifier", "property_identifier", "shorthand_property_identifier", "private_property_identifier":
		return true
	}
	return false
}

func jsRef(k string) bool {
	return jsUse(k) || k == "type_identifier" || k == "shorthand_property_identifier_pattern"
}

// parseScript lowers a JavaScript or TypeScript file. Definitions are
// functions, classes, methods, TypeScript types, the variables declared at
// the top level, and any variable or exported property assigned a
// function. Every function, named or not, is a Func: a callback passed to
// app.get is one, labeled "app.get callback". A closure's statements are
// also part of the IR of the functions around it, as in Go; the module
// pseudo-function holds the top-level statements only.
func parseScript(ctx context.Context, l tsLang, lang, rel, content string) (*File, error) {
	t, err := parseTS(ctx, l, content)
	if err != nil {
		return nil, err
	}
	lo := newLowerer(t, rel, lang, jsUse, jsRef)
	owner := map[int]*Func{} // function node -> Func
	var order []int
	for i, n := range t.nodes {
		switch {
		case jsFuncKinds[n.kind]:
			fn := lo.jsFunc(i)
			owner[i] = fn
			order = append(order, i)
			if fn.Name != "" && lo.jsNamedDef(i) {
				lo.f.Defs = append(lo.f.Defs, Def{Name: fn.Name, Line: fn.defLine})
			}
		case jsTypeDefs[n.kind]:
			if nm := t.child(i, "name"); nm >= 0 {
				lo.f.Defs = append(lo.f.Defs, Def{Name: t.text(nm), Line: t.startLine(nm)})
			}
		case n.kind == "variable_declarator":
			if lo.jsTopLevel(i) {
				for _, d := range lo.jsTargets(t.child(i, "name")) {
					lo.f.Defs = append(lo.f.Defs, Def(d))
				}
			}
		}
	}
	mod := lo.moduleFunc()
	// Lower each function's body, closures included; a call belongs to
	// the innermost function around it.
	for _, i := range order {
		fn := owner[i]
		if body := t.child(i, "body"); body >= 0 {
			lo.jsBody(fn, body, func(k int) bool { return jsClassKinds[t.nodes[k].kind] }, owner)
		}
	}
	lo.jsBody(mod, 0, func(k int) bool { return jsFuncKinds[t.nodes[k].kind] || jsClassKinds[t.nodes[k].kind] }, owner)
	lo.f.Funcs = append(lo.f.Funcs, mod)
	for _, i := range order {
		lo.f.Funcs = append(lo.f.Funcs, owner[i])
	}
	return lo.finish(), nil
}

// jsTopLevel reports whether a declarator is declared at the top level of
// the module, exported or not.
func (lo *lowerer) jsTopLevel(i int) bool {
	t := lo.t
	p := t.nodes[i].parent // lexical_declaration or variable_declaration
	if p < 0 {
		return false
	}
	gp := t.nodes[p].parent
	if gp >= 0 && t.nodes[gp].kind == "export_statement" {
		gp = t.nodes[gp].parent
	}
	return gp == 0
}

// jsNamedDef reports whether a function node is a definition find_symbol
// reports: a declaration, a method, or a function assigned to a variable
// or a property. A named function expression passed as an argument is not.
func (lo *lowerer) jsNamedDef(i int) bool {
	switch lo.t.nodes[i].kind {
	case "function_expression", "generator_function", "arrow_function":
		p := lo.t.nodes[i].parent
		if p < 0 {
			return false
		}
		switch lo.t.nodes[p].kind {
		case "variable_declarator", "assignment_expression", "pair", "public_field_definition", "field_definition":
			return true
		}
		return false
	}
	return true
}

// jsFunc builds the Func of a function node, without its body.
func (lo *lowerer) jsFunc(i int) *Func {
	t := lo.t
	kind := t.nodes[i].kind
	fn := &Func{Start: t.startLine(i), End: t.endLine(i), HasBody: t.child(i, "body") >= 0}
	fn.defLine = fn.Start
	if nm := t.child(i, "name"); nm >= 0 && t.nodes[nm].kind != "computed_property_name" {
		fn.Name, fn.defLine = strings.Trim(t.text(nm), `"'`), t.startLine(nm)
	}
	sigStart := t.nodes[i].start
	if p := t.nodes[i].parent; p >= 0 && fn.Name == "" {
		// An anonymous function takes the name it is assigned to.
		switch t.nodes[p].kind {
		case "variable_declarator":
			if nm := t.child(p, "name"); nm >= 0 && t.nodes[nm].kind == "identifier" {
				fn.Name, fn.defLine = t.text(nm), t.startLine(nm)
				if d := t.nodes[p].parent; d >= 0 {
					sigStart = t.nodes[d].start
				}
			}
		case "assignment_expression":
			if left := t.child(p, "left"); left >= 0 {
				switch t.nodes[left].kind {
				case "identifier":
					fn.Name, fn.defLine = t.text(left), t.startLine(left)
				case "member_expression":
					if prop := t.child(left, "property"); prop >= 0 {
						fn.Name, fn.defLine = t.text(prop), t.startLine(prop)
					}
				}
				sigStart = t.nodes[p].start
			}
		case "pair", "public_field_definition", "field_definition":
			key := t.child(p, "key")
			if key < 0 {
				key = t.child(p, "name")
			}
			if key < 0 {
				key = t.child(p, "property")
			}
			if key >= 0 && t.nodes[key].kind != "computed_property_name" {
				fn.Name, fn.defLine = strings.Trim(t.text(key), `"'`), t.startLine(key)
				sigStart = t.nodes[p].start
			}
		}
	}
	// The label names the class around a method, or the call a callback
	// is passed to.
	fn.Label = fn.Name
	if fn.Name != "" {
		for _, a := range lo.ancestors(i) {
			if jsClassKinds[t.nodes[a].kind] {
				if nm := t.child(a, "name"); nm >= 0 {
					fn.Label = t.text(nm) + "." + fn.Name
				}
				break
			}
		}
	} else {
		fn.Label = "<anonymous>"
		if p := t.nodes[i].parent; p >= 0 && t.nodes[p].kind == "arguments" {
			if c := t.nodes[p].parent; c >= 0 {
				if f := t.child(c, "function"); f >= 0 {
					fn.Label = jsCallText(lo.compact(f)) + " callback"
				}
			}
		}
	}
	if body := t.child(i, "body"); body >= 0 {
		sig := compactSpace(t.src[sigStart:t.nodes[body].start])
		fn.Signature = strings.TrimSpace(strings.TrimSuffix(sig, "=>"))
		if kind == "arrow_function" {
			fn.Signature = sig
		}
	} else {
		fn.Signature = strings.TrimSuffix(compactSpace(t.src[sigStart:t.nodes[i].end]), ";")
	}
	if p := t.child(i, "parameter"); p >= 0 { // x => ...
		fn.Params = []string{t.text(p)}
	} else if ps := t.child(i, "parameters"); ps >= 0 {
		for _, p := range lo.namedChildren(ps) {
			if name, ok := lo.jsParam(p); ok {
				fn.Params = append(fn.Params, name)
			}
		}
	}
	return fn
}

// jsParam returns the name a parameter binds: its identifier, or the first
// name of a destructuring pattern. A TypeScript "this" parameter is not an
// argument.
func (lo *lowerer) jsParam(p int) (string, bool) {
	t := lo.t
	switch t.nodes[p].kind {
	case "comment", "decorator":
		return "", false
	case "required_parameter", "optional_parameter":
		pat := t.child(p, "pattern")
		if pat < 0 {
			pat = t.child(p, "name")
		}
		if pat < 0 || t.nodes[pat].kind == "this" {
			return "", false
		}
		p = pat
	}
	if names := lo.jsTargets(p); len(names) > 0 {
		return names[0].Name, true
	}
	return "_", true
}

// jsTargets returns the names a binding pattern binds.
func (lo *lowerer) jsTargets(i int) []Name {
	if i < 0 {
		return nil
	}
	t := lo.t
	switch t.nodes[i].kind {
	case "identifier", "shorthand_property_identifier_pattern":
		return []Name{{Name: t.text(i), Line: t.startLine(i)}}
	case "object_pattern", "array_pattern", "rest_pattern", "parenthesized_expression":
		var out []Name
		for _, c := range lo.namedChildren(i) {
			out = append(out, lo.jsTargets(c)...)
		}
		return out
	case "pair_pattern":
		return lo.jsTargets(t.child(i, "value"))
	case "assignment_pattern", "object_assignment_pattern":
		return lo.jsTargets(t.child(i, "left"))
	}
	return nil
}

// jsSinkProps are properties whose assignment is a sink, lowered as a call
// of the property so the tracer sees it: el.innerHTML = v.
var jsSinkProps = map[string]bool{"innerHTML": true, "outerHTML": true}

// jsBody lowers the statements under node i into fn. skip names the
// subtrees left out. A call is created once, owned by the innermost
// function around it, and shared by the IR of every function around that.
func (lo *lowerer) jsBody(fn *Func, i int, skip func(int) bool, owner map[int]*Func) {
	t := lo.t
	lo.within(i, skip, func(k int) {
		var defs []Name
		var uses []string
		switch t.nodes[k].kind {
		case "variable_declarator":
			defs, uses = lo.jsTargets(t.child(k, "name")), lo.idents(t.child(k, "value"))
		case "assignment_expression", "augmented_assignment_expression":
			left := t.child(k, "left")
			uses = lo.idents(t.child(k, "right"))
			if left >= 0 && t.nodes[left].kind == "member_expression" {
				if prop := t.child(left, "property"); prop >= 0 && jsSinkProps[t.text(prop)] {
					fn.Calls = append(fn.Calls, lo.jsCallOf(k, owner, func() *Call {
						return &Call{Line: t.startLine(k), Callee: t.text(prop), Full: jsCallText(lo.compact(left)), Args: [][]string{uses}}
					}))
				}
				return
			}
			defs = lo.jsTargets(left)
		case "for_in_statement":
			defs, uses = lo.jsTargets(t.child(k, "left")), lo.idents(t.child(k, "right"))
		case "call_expression", "new_expression":
			if c := lo.jsCallOf(k, owner, func() *Call { return lo.jsCall(k) }); c != nil {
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

// jsCalls caches the Call made for a node, so a call inside a closure is
// one Call in the IR of every function around it.
func (lo *lowerer) jsCallOf(k int, owner map[int]*Func, mk func() *Call) *Call {
	if lo.calls == nil {
		lo.calls = map[int]*Call{}
	}
	if c, ok := lo.calls[k]; ok {
		return c
	}
	c := mk()
	if c != nil {
		for _, a := range lo.ancestors(k) {
			if fn, ok := owner[a]; ok {
				c.Caller = fn
				break
			}
		}
	}
	lo.calls[k] = c
	return c
}

// jsCallText is a callee as written, without optional chaining or white
// space, so its qualifier reads the same either way.
func jsCallText(s string) string {
	return strings.ReplaceAll(strings.ReplaceAll(s, "?.", "."), " ", "")
}

func (lo *lowerer) jsCall(k int) *Call {
	t := lo.t
	fnNode := t.child(k, "function")
	if fnNode < 0 {
		fnNode = t.child(k, "constructor") // new X(...)
	}
	if fnNode < 0 {
		return nil
	}
	var name string
	switch t.nodes[fnNode].kind {
	case "identifier":
		name = t.text(fnNode)
	case "member_expression":
		p := t.child(fnNode, "property")
		if p < 0 {
			return nil
		}
		name = t.text(p)
	default:
		return nil
	}
	c := &Call{Line: t.startLine(k), Callee: name, Full: jsCallText(lo.compact(fnNode))}
	args := t.child(k, "arguments")
	if args < 0 {
		return c
	}
	if t.nodes[args].kind != "arguments" { // a tagged template: sql`...${x}`
		c.Args = append(c.Args, lo.idents(args))
		return c
	}
	for _, a := range lo.namedChildren(args) {
		if t.nodes[a].kind != "comment" {
			c.Args = append(c.Args, lo.idents(a))
		}
	}
	return c
}
