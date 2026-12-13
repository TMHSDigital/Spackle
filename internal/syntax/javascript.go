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
	lo.f.Routes = lo.jsRoutes()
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
						return &Call{Line: t.startLine(k), Callee: t.text(prop), Full: jsCallText(lo.compact(left)), Args: [][]string{uses}, ArgLiteral: []bool{!lo.hasIdent(t.child(k, "right"))}}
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
		c.ArgLiteral = append(c.ArgLiteral, !lo.hasIdent(args))
		return c
	}
	for _, a := range lo.namedChildren(args) {
		if t.nodes[a].kind != "comment" {
			c.Args = append(c.Args, lo.idents(a))
			c.ArgLiteral = append(c.ArgLiteral, !lo.hasIdent(a))
		}
	}
	return c
}

// jsString returns the text of a string literal, a template literal with
// no substitution, or a top-level constant bound to one.
func (lo *lowerer) jsString(i int, consts map[string]string) (string, bool) {
	t := lo.t
	switch t.nodes[i].kind {
	case "string":
		var b strings.Builder
		for _, c := range t.nodes[i].children {
			if t.nodes[c].kind == "string_fragment" || t.nodes[c].kind == "escape_sequence" {
				b.WriteString(t.text(c))
			}
		}
		return b.String(), true
	case "template_string":
		for _, c := range t.nodes[i].children {
			if t.nodes[c].kind == "template_substitution" {
				return "", false
			}
		}
		s := t.text(i)
		return strings.Trim(s, "`"), true
	case "identifier":
		s, ok := consts[t.text(i)]
		return s, ok
	}
	return "", false
}

// jsRouterMakers are the calls and constructors that make an application
// or a router: a variable bound to one registers routes.
var jsRouterMakers = map[string]bool{
	"express": true, "Router": true, "express.Router": true, "fastify": true, "Fastify": true,
	"Koa": true, "KoaRouter": true, "Hono": true, "polka": true, "restify.createServer": true,
}

// jsRouterNames are receiver names taken for a router even when the file
// does not show where it was made.
var jsRouterNames = map[string]bool{"app": true, "router": true, "server": true, "api": true, "fastify": true}

// jsRoutes finds the routes of a JavaScript or TypeScript file: router
// calls (app.get("/x", h)) on a variable made by a router factory or with
// a router's usual name, with the prefix a router is mounted under in the
// same file (app.use("/api", router)); Fastify's route({method, url}); and
// Next.js route handlers and API routes, by file path.
func (lo *lowerer) jsRoutes() []Route {
	t := lo.t
	consts := map[string]string{}
	routers := map[string]bool{}
	for i, n := range t.nodes {
		if n.kind != "variable_declarator" {
			continue
		}
		name, val := t.child(i, "name"), t.child(i, "value")
		if name < 0 || val < 0 || t.nodes[name].kind != "identifier" {
			continue
		}
		if v := t.nodes[val].kind; v == "await_expression" {
			if ch := lo.namedChildren(val); len(ch) > 0 {
				val = ch[0]
			}
		}
		switch t.nodes[val].kind {
		case "call_expression", "new_expression":
			f := t.child(val, "function")
			if f < 0 {
				f = t.child(val, "constructor")
			}
			if f >= 0 && jsRouterMakers[jsCallText(lo.compact(f))] {
				routers[t.text(name)] = true
			}
		default:
			if lo.jsTopLevel(i) {
				if s, ok := lo.jsString(val, nil); ok {
					consts[t.text(name)] = s
				}
			}
		}
	}
	type reg struct {
		recv, name string
		call, args int
	}
	var regs []reg
	mounts := map[string]string{}
	for i, n := range t.nodes {
		if n.kind != "call_expression" {
			continue
		}
		f, args := t.child(i, "function"), t.child(i, "arguments")
		if f < 0 || args < 0 || t.nodes[f].kind != "member_expression" || t.nodes[args].kind != "arguments" {
			continue
		}
		obj, prop := t.child(f, "object"), t.child(f, "property")
		if obj < 0 || prop < 0 || t.nodes[obj].kind != "identifier" {
			continue
		}
		recv := t.text(obj)
		if !routers[recv] && !jsRouterNames[recv] {
			continue
		}
		name := t.text(prop)
		if _, ok := routeMethod(name); !ok {
			continue
		}
		a := lo.namedChildren(args)
		if name == "use" && len(a) >= 2 && t.nodes[a[1]].kind == "identifier" {
			if p, ok := lo.jsString(a[0], consts); ok {
				mounts[t.text(a[1])] = p
				continue
			}
		}
		regs = append(regs, reg{recv: recv, name: name, call: i, args: args})
	}
	var routes []Route
	for _, r := range regs {
		a := lo.namedChildren(r.args)
		if len(a) == 0 {
			continue
		}
		method, _ := routeMethod(r.name)
		p, ok := lo.jsString(a[0], consts)
		if !ok && r.name == "route" && t.nodes[a[0]].kind == "object" {
			// fastify.route({ method: "GET", url: "/x", handler })
			for _, pair := range lo.namedChildren(a[0]) {
				k, v := t.child(pair, "key"), t.child(pair, "value")
				if k < 0 || v < 0 {
					continue
				}
				s, sok := lo.jsString(v, consts)
				switch strings.Trim(t.text(k), `"'`) {
				case "url", "path":
					p, ok = s, sok
				case "method":
					if sok {
						method = strings.ToUpper(s)
					}
				}
			}
		}
		if !ok || (!strings.HasPrefix(p, "/") && p != "*") {
			continue
		}
		rt := Route{Method: method, Path: joinRoute(mounts[r.recv], p), Line: t.startLine(r.call), From: "router-call"}
		if mounts[r.recv] != "" {
			rt.From = "group"
		}
		if len(a) > 1 {
			h := a[len(a)-1]
			rt.Handler = "<inline>"
			if !jsFuncKinds[t.nodes[h].kind] {
				rt.Handler = jsCallText(lo.compact(h))
			}
		}
		routes = append(routes, rt)
	}
	if np := nextRoute(lo.f.Rel); np != "" {
		for i, n := range t.nodes {
			if n.kind == "export_statement" {
				if r, ok := lo.nextHandler(i, np); ok {
					routes = append(routes, r)
				}
			}
		}
	}
	return routes
}

// nextHandler reads one export of a Next.js route file: "export function
// GET" (or a const) in an app router route.ts, "export default" in a
// pages/api file.
func (lo *lowerer) nextHandler(i int, np string) (Route, bool) {
	t := lo.t
	for _, c := range t.nodes[i].children {
		if t.nodes[c].kind == "default" && strings.Contains("/"+lo.f.Rel, "/pages/api/") {
			return Route{Path: np, Handler: "default", Line: t.startLine(i), From: "file-convention"}, true
		}
	}
	d := t.child(i, "declaration")
	if d < 0 {
		return Route{}, false
	}
	name := t.child(d, "name")
	if t.nodes[d].kind == "lexical_declaration" {
		if ds := lo.namedChildren(d); len(ds) > 0 {
			name = t.child(ds[0], "name")
		}
	}
	if name < 0 {
		return Route{}, false
	}
	m := t.text(name)
	if mm, ok := routeMethod(m); ok && mm != "" && m == mm {
		return Route{Method: m, Path: np, Handler: m, Line: t.startLine(i), From: "file-convention"}, true
	}
	return Route{}, false
}
