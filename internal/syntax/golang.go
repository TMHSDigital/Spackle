package syntax

import (
	"bytes"
	"context"
	"go/ast"
	"go/parser"
	"go/printer"
	"go/token"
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
