package redact

// multi finds every occurrence of many fixed strings in a text in one pass
// over the text (the Aho-Corasick construction). The remembered values are
// looked for in every text that is redacted, and a scanned tree decides how
// many there are: one strings.Index pass per value makes each redaction
// cost values times text.
type multi struct {
	nodes  []multiNode
	root   [256]int32 // the edges out of node 0
	values []string
}

type multiNode struct {
	edges []multiEdge // a handful at most below the first levels; node 0 uses multi.root
	fail  int32       // the node of the longest proper suffix that is in the trie
	out   int32       // index of the value that ends here, or -1
	next  int32       // the nearest node on the fail chain where a value ends, or 0
}

type multiEdge struct {
	c  byte
	to int32
}

// newMulti builds the matcher for values, which must be distinct and not
// empty.
func newMulti(values []string) *multi {
	m := &multi{nodes: []multiNode{{out: -1}}, values: values}
	for vi, v := range values {
		s := int32(0)
		for i := 0; i < len(v); i++ {
			c := v[i]
			to := m.step(s, c)
			if to == 0 {
				m.nodes = append(m.nodes, multiNode{out: -1})
				to = int32(len(m.nodes) - 1) //nolint:gosec // bounded by the size of the remembered values
				m.link(s, c, to)
			}
			s = to
		}
		m.nodes[s].out = int32(vi) //nolint:gosec // bounded by maxRemembered
	}
	// Breadth first: a node's fail link points to a shallower node, which
	// is complete by the time it is needed.
	queue := make([]int32, 0, len(m.nodes))
	for _, to := range m.root {
		if to != 0 {
			queue = append(queue, to)
		}
	}
	for len(queue) > 0 {
		s := queue[0]
		queue = queue[1:]
		for _, e := range m.nodes[s].edges {
			f := m.nodes[s].fail
			for f != 0 && m.step(f, e.c) == 0 {
				f = m.nodes[f].fail
			}
			f = m.step(f, e.c)
			if f == e.to {
				f = 0
			}
			n := &m.nodes[e.to]
			n.fail = f
			if m.nodes[f].out >= 0 {
				n.next = f
			} else {
				n.next = m.nodes[f].next
			}
			queue = append(queue, e.to)
		}
	}
	return m
}

// step returns the node reached from s over c, or 0 when there is none.
func (m *multi) step(s int32, c byte) int32 {
	if s == 0 {
		return m.root[c]
	}
	for _, e := range m.nodes[s].edges {
		if e.c == c {
			return e.to
		}
	}
	return 0
}

func (m *multi) link(s int32, c byte, to int32) {
	if s == 0 {
		m.root[c] = to
		return
	}
	m.nodes[s].edges = append(m.nodes[s].edges, multiEdge{c, to})
}

// contains reports whether v is one of the values.
func (m *multi) contains(v string) bool {
	s := int32(0)
	for i := 0; i < len(v); i++ {
		if s = m.step(s, v[i]); s == 0 {
			return false
		}
	}
	return len(v) > 0 && m.nodes[s].out >= 0
}

// find calls found for every occurrence of a value in text, with the index
// of the value and the offset just past the occurrence, in the order of
// those offsets.
func (m *multi) find(text string, found func(value int32, end int)) {
	s := int32(0)
	for i := 0; i < len(text); i++ {
		c := text[i]
		for s != 0 && m.step(s, c) == 0 {
			s = m.nodes[s].fail
		}
		s = m.step(s, c)
		if s == 0 {
			continue
		}
		t := s
		if m.nodes[t].out < 0 {
			t = m.nodes[t].next
		}
		for ; t != 0; t = m.nodes[t].next {
			found(m.nodes[t].out, i+1)
		}
	}
}
