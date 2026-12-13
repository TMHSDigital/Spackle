package syntax

import (
	"bytes"
	"context"
	"go/ast"
	"go/parser"
	"go/printer"
	"go/token"
	"strconv"
	"strings"
)

// parseGo parses a Go file with the standard library and lowers it.
func parseGo(_ context.Context, rel, content string) (*File, error) {
	fset := token.NewFileSet()
	af, err := parser.ParseFile(fset, rel, content, parser.SkipObjectResolution)
	if err != nil {
		return nil, err
	}
	line := func(p token.Pos) int { return fset.Position(p).Line }
	f := &File{Rel: rel, Lang: "go", Lines: splitLines(content)}
	for _, d := range af.Decls {
		switch d := d.(type) {
		case *ast.FuncDecl:
			f.Defs = append(f.Defs, Def{Name: d.Name.Name, Line: line(d.Name.Pos())})
			f.Funcs = append(f.Funcs, lowerGoFunc(d, line))
		case *ast.GenDecl:
			for _, s := range d.Specs {
				switch s := s.(type) {
				case *ast.TypeSpec:
					f.Defs = append(f.Defs, Def{Name: s.Name.Name, Line: line(s.Name.Pos())})
				case *ast.ValueSpec:
					for _, n := range s.Names {
						f.Defs = append(f.Defs, Def{Name: n.Name, Line: line(n.Pos())})
					}
				}
			}
		}
	}
	refs := refSet{}
	ast.Inspect(af, func(n ast.Node) bool {
		if id, ok := n.(*ast.Ident); ok {
			refs.add(id.Name, line(id.Pos()))
		}
		return true
	})
	f.refs = refs.finish()
	f.Routes = goRoutes(af, line)
	var comments [][2]int
	for _, cg := range af.Comments {
		comments = append(comments, [2]int{fset.Position(cg.Pos()).Offset, fset.Position(cg.End()).Offset})
	}
	f.nonCode = nonCodeLines(content, comments)
	return f, nil
}

func lowerGoFunc(fd *ast.FuncDecl, line func(token.Pos) int) *Func {
	fn := &Func{
		Name:      fd.Name.Name,
		Label:     goFuncLabel(fd),
		Signature: goSignature(fd),
		Start:     line(fd.Pos()),
		End:       line(fd.End()),
		HasBody:   fd.Body != nil,
	}
	for _, p := range fd.Type.Params.List {
		if len(p.Names) == 0 {
			fn.Params = append(fn.Params, "_")
		}
		for _, n := range p.Names {
			fn.Params = append(fn.Params, n.Name)
		}
	}
	if fd.Body == nil {
		return fn
	}
	ast.Inspect(fd.Body, func(n ast.Node) bool {
		var lhs, rhs []ast.Expr
		var at token.Pos
		switch s := n.(type) {
		case *ast.AssignStmt:
			lhs, rhs, at = s.Lhs, s.Rhs, s.Pos()
		case *ast.ValueSpec:
			for _, id := range s.Names {
				lhs = append(lhs, id)
			}
			rhs, at = s.Values, s.Pos()
		case *ast.RangeStmt:
			lhs, rhs, at = []ast.Expr{s.Key, s.Value}, []ast.Expr{s.X}, s.Pos()
		case *ast.CallExpr:
			name, full := goCallee(s.Fun)
			if name == "" {
				return true
			}
			c := &Call{Line: line(s.Pos()), Callee: name, Full: full}
			for _, a := range s.Args {
				c.Args = append(c.Args, goIdents(a))
				c.ArgLiteral = append(c.ArgLiteral, !goHasIdent(a))
			}
			fn.Calls = append(fn.Calls, c)
			return true
		default:
			return true
		}
		a := Assign{Line: line(at)}
		for _, e := range lhs {
			if id, ok := e.(*ast.Ident); ok && id.Name != "_" {
				a.Defs = append(a.Defs, Name{Name: id.Name, Line: line(id.Pos())})
			}
		}
		for _, e := range rhs {
			a.Uses = append(a.Uses, goIdents(e)...)
		}
		fn.Assigns = append(fn.Assigns, a)
		return true
	})
	return fn
}

// goIdents returns the identifiers an expression uses, in source order,
// leaving out the arguments of a sanitizer call (strconv.Atoi(x)).
func goIdents(e ast.Node) []string {
	if e == nil {
		return nil
	}
	var out []string
	ast.Inspect(e, func(n ast.Node) bool {
		switch n := n.(type) {
		case *ast.CallExpr:
			if name, _ := goCallee(n.Fun); isSanitizer(name) {
				return false
			}
		case *ast.Ident:
			out = append(out, n.Name)
		}
		return true
	})
	return out
}

// goHasIdent reports whether an expression names anything: a variable, a
// function or a constant. A literal, or an expression of literals, does
// not.
func goHasIdent(e ast.Node) bool {
	found := false
	ast.Inspect(e, func(n ast.Node) bool {
		if _, ok := n.(*ast.Ident); ok {
			found = true
		}
		return !found
	})
	return found
}

func goFuncLabel(fd *ast.FuncDecl) string {
	if fd.Recv == nil || len(fd.Recv.List) == 0 {
		return fd.Name.Name
	}
	return "(" + goExprString(fd.Recv.List[0].Type) + ")." + fd.Name.Name
}

// goCallee returns the called name and the call as written, for a plain
// or selector call; "" for anything else (a call of a call result).
func goCallee(fun ast.Expr) (string, string) {
	switch f := fun.(type) {
	case *ast.Ident:
		return f.Name, f.Name
	case *ast.SelectorExpr:
		return f.Sel.Name, goExprString(f)
	case *ast.IndexExpr: // a generic instantiation: F[T](x)
		return goCallee(f.X)
	case *ast.ParenExpr:
		return goCallee(f.X)
	}
	return "", ""
}

func goExprString(e ast.Expr) string {
	var b bytes.Buffer
	if err := printer.Fprint(&b, token.NewFileSet(), e); err != nil {
		return ""
	}
	return b.String()
}

func goSignature(fd *ast.FuncDecl) string {
	sig := &ast.FuncDecl{Recv: fd.Recv, Name: fd.Name, Type: fd.Type}
	var b bytes.Buffer
	if err := printer.Fprint(&b, token.NewFileSet(), sig); err != nil {
		return fd.Name.Name
	}
	return b.String()
}

// goRouteNames are the Go registration calls that take a path first:
// net/http and gorilla (Handle, HandleFunc), chi (Get, Post, ...), gin and
// echo (GET, POST, ..., Any).
func goRouteName(name string) (string, bool) {
	switch name {
	case "Handle", "HandleFunc", "Any":
		return "", true
	}
	if m, ok := routeMethod(name); ok && m != "" {
		return m, true
	}
	return "", false
}

// goRoutes finds the routes a Go file registers. A path is a string
// literal or a constant of the file. A gin or echo group assigned to a
// variable (api := r.Group("/api")) and a chi sub-router written in place
// (r.Route("/api", func(r chi.Router) {...})) give their routes a prefix.
func goRoutes(af *ast.File, line func(token.Pos) int) []Route {
	consts := map[string]string{}
	ast.Inspect(af, func(n ast.Node) bool {
		if vs, ok := n.(*ast.ValueSpec); ok && len(vs.Names) == len(vs.Values) {
			for i, nm := range vs.Names {
				if s, ok := goString(vs.Values[i], nil); ok {
					consts[nm.Name] = s
				}
			}
		}
		return true
	})
	var routes []Route
	var walk func(root ast.Node, prefixes map[string]string)
	walk = func(root ast.Node, prefixes map[string]string) {
		ast.Inspect(root, func(n ast.Node) bool {
			switch x := n.(type) {
			case *ast.AssignStmt:
				if len(x.Lhs) != 1 || len(x.Rhs) != 1 {
					return true
				}
				id, ok := x.Lhs[0].(*ast.Ident)
				call, ok2 := x.Rhs[0].(*ast.CallExpr)
				if !ok || !ok2 || len(call.Args) == 0 {
					return true
				}
				if sel, ok := call.Fun.(*ast.SelectorExpr); ok && sel.Sel.Name == "Group" {
					if p, ok := goString(call.Args[0], consts); ok {
						prefixes[id.Name] = joinRoute(prefixes[goRecv(sel.X)], p)
					}
				}
			case *ast.CallExpr:
				sel, ok := x.Fun.(*ast.SelectorExpr)
				if !ok || len(x.Args) == 0 {
					return true
				}
				recv := goRecv(sel.X)
				p, ok := goString(x.Args[0], consts)
				if !ok {
					return true
				}
				if (sel.Sel.Name == "Route" || sel.Sel.Name == "Group") && len(x.Args) == 2 {
					if fl, ok := x.Args[1].(*ast.FuncLit); ok {
						inner := map[string]string{}
						for k, v := range prefixes {
							inner[k] = v
						}
						if ps := fl.Type.Params.List; len(ps) > 0 && len(ps[0].Names) > 0 {
							inner[ps[0].Names[0].Name] = joinRoute(prefixes[recv], p)
						}
						walk(fl.Body, inner)
						return false
					}
				}
				method, ok := goRouteName(sel.Sel.Name)
				if !ok {
					return true
				}
				if m, rest := splitPattern(p); method == "" {
					method, p = m, rest
				}
				if !strings.HasPrefix(p, "/") {
					return true
				}
				r := Route{Method: method, Path: joinRoute(prefixes[recv], p), Line: line(x.Pos()), From: "router-call"}
				if prefixes[recv] != "" {
					r.From = "group"
				}
				if len(x.Args) > 1 {
					r.Handler = "<inline>"
					if _, lit := x.Args[len(x.Args)-1].(*ast.FuncLit); !lit {
						r.Handler = goExprString(x.Args[len(x.Args)-1])
					}
				}
				routes = append(routes, r)
			}
			return true
		})
	}
	walk(af, map[string]string{})
	return routes
}

// goRecv names the receiver of a call when it is a plain variable.
func goRecv(e ast.Expr) string {
	if id, ok := e.(*ast.Ident); ok {
		return id.Name
	}
	return ""
}

// goString returns the value of a string literal, or of a constant the
// file declares.
func goString(e ast.Expr, consts map[string]string) (string, bool) {
	switch x := e.(type) {
	case *ast.BasicLit:
		if x.Kind != token.STRING {
			return "", false
		}
		s, err := strconv.Unquote(x.Value)
		return s, err == nil
	case *ast.Ident:
		s, ok := consts[x.Name]
		return s, ok
	}
	return "", false
}
