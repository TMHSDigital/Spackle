package syntax

import "strings"

// Helpers the tree-sitter backends share for lowering a tree to the model.

// ModuleFunc is the name of the pseudo-function that holds the top-level
// statements of a Python, JavaScript or TypeScript file, which run when
// the module loads. It is not an identifier, so no query by name finds it.
const ModuleFunc = "<module>"

// lowerer walks one tree for a backend.
type lowerer struct {
	t *tsTree
	f *File
	// last[i] is the index of the last node in the subtree of i: the
	// subtree of i is the contiguous block i..last[i] of the preorder.
	last []int
	refs refSet
	// isIdent reports whether a node kind is an identifier a def-use
	// walk follows: a variable, a parameter, or a field name, as Go's
	// selectors count.
	isIdent func(kind string) bool
	// calls holds the Call made for each call node (JavaScript, where a
	// closure's calls belong to every function around it).
	calls map[int]*Call
}

// newLowerer prepares a lowering. isRef says which node kinds count as
// references for find_references; isIdent, which the def-use walk reads.
func newLowerer(t *tsTree, rel, lang string, isIdent, isRef func(string) bool) *lowerer {
	lo := &lowerer{t: t, f: &File{Rel: rel, Lang: lang, Lines: splitLines(t.src)}, refs: refSet{}, isIdent: isIdent}
	lo.last = make([]int, len(t.nodes))
	for i := len(t.nodes) - 1; i >= 0; i-- {
		lo.last[i] = i
		if ch := t.nodes[i].children; len(ch) > 0 {
			lo.last[i] = lo.last[ch[len(ch)-1]]
		}
	}
	for i, n := range t.nodes {
		if isRef(n.kind) {
			lo.refs.add(t.text(i), t.startLine(i))
		}
	}
	return lo
}

// finish completes the file.
func (lo *lowerer) finish() *File {
	lo.f.refs = lo.refs.finish()
	// Comments, and in Python a string that is a statement of its own (a
	// docstring), are not code.
	var ranges [][2]int
	for i, n := range lo.t.nodes {
		switch {
		case n.kind == "comment" || n.kind == "html_comment":
			ranges = append(ranges, [2]int{n.start, n.end})
		case lo.f.Lang == "python" && n.kind == "expression_statement":
			if ch := lo.namedChildren(i); len(ch) == 1 && lo.t.nodes[ch[0]].kind == "string" {
				ranges = append(ranges, [2]int{n.start, n.end})
			}
		}
	}
	lo.f.nonCode = nonCodeLines(lo.t.src, ranges)
	// A name can be reported twice (a top-level const that holds a
	// function is a variable and a function): keep one per line.
	seen := map[Def]bool{}
	defs := lo.f.Defs[:0]
	for _, d := range lo.f.Defs {
		if !seen[d] {
			seen[d] = true
			defs = append(defs, d)
		}
	}
	lo.f.Defs = defs
	return lo.f
}

// idents returns the identifiers in the subtree of i, in source order,
// leaving out the arguments of a sanitizer call (escapeHtml(x), int(x)).
func (lo *lowerer) idents(i int) []string {
	if i < 0 {
		return nil
	}
	var out []string
	for k := i; k <= lo.last[i]; k++ {
		if lo.sanitizerCall(k) {
			k = lo.last[k]
			continue
		}
		if lo.isIdent(lo.t.nodes[k].kind) {
			out = append(out, lo.t.text(k))
		}
	}
	return out
}

// hasIdent reports whether the subtree of i holds any identifier, sanitizer
// calls included: false for a literal or an expression of literals.
func (lo *lowerer) hasIdent(i int) bool {
	if i < 0 {
		return false
	}
	for k := i; k <= lo.last[i]; k++ {
		if lo.isIdent(lo.t.nodes[k].kind) {
			return true
		}
	}
	return false
}

// sanitizerCall reports whether node k calls a sanitizer by name.
func (lo *lowerer) sanitizerCall(k int) bool {
	t := lo.t
	switch t.nodes[k].kind {
	case "call", "call_expression", "new_expression":
	default:
		return false
	}
	f := t.child(k, "function")
	if f < 0 {
		f = t.child(k, "constructor")
	}
	if f < 0 {
		return false
	}
	switch t.nodes[f].kind {
	case "identifier":
		return isSanitizer(t.text(f))
	case "attribute":
		a := t.child(f, "attribute")
		return a >= 0 && isSanitizer(t.text(a))
	case "member_expression":
		p := t.child(f, "property")
		return p >= 0 && isSanitizer(t.text(p))
	}
	return false
}

// within visits the nodes of the subtree of i in preorder, without
// descending into a node for which skip is true (other than i itself).
func (lo *lowerer) within(i int, skip func(k int) bool, visit func(k int)) {
	for k := i; k <= lo.last[i]; k++ {
		if k != i && skip(k) {
			k = lo.last[k]
			continue
		}
		visit(k)
	}
}

// ancestors returns the parents of i, nearest first.
func (lo *lowerer) ancestors(i int) []int {
	var out []int
	for p := lo.t.nodes[i].parent; p >= 0; p = lo.t.nodes[p].parent {
		out = append(out, p)
	}
	return out
}

// namedChildren returns the named children of i.
func (lo *lowerer) namedChildren(i int) []int {
	var out []int
	for _, c := range lo.t.nodes[i].children {
		if lo.t.nodes[c].named {
			out = append(out, c)
		}
	}
	return out
}

// compact returns the source of i on one line, with runs of white space
// collapsed, for a call as written or a signature.
func (lo *lowerer) compact(i int) string {
	return compactSpace(lo.t.text(i))
}

func compactSpace(s string) string { return strings.Join(strings.Fields(s), " ") }

// moduleFunc is the pseudo-function of the top-level statements.
func (lo *lowerer) moduleFunc() *Func {
	return &Func{Name: ModuleFunc, Label: ModuleFunc, Signature: "module " + lo.f.Rel, Start: 1, End: len(lo.f.Lines), HasBody: true}
}
