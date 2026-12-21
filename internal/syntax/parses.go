package syntax

import (
	"context"
	"sync"
	"sync/atomic"
)

// Parses hands the parse of a file from one stage of a scan to the next, the
// way walk.Texts hands over its text: the mapper parses a file that may
// register routes, and the code rules, which parse the files they have a
// hit in, take that parse instead of parsing the file again. It is carried
// in the context (WithParses), so ParseFile consults it wherever a scan
// parses.
//
// A parse is kept only for the exact text it was made from, and is handed
// out once: the second stage takes it and the memory goes with it. A
// failed parse is kept too, so a file that does not parse is not tried
// twice. What is kept is bounded by the size of the texts.
type Parses struct {
	mu   sync.Mutex
	held map[parseKey]parseEntry
	size int
	// parsed and reused count the parses made and the ones handed over
	// instead of made again.
	parsed, reused atomic.Int64
}

type parseKey struct{ rel, lang string }

type parseEntry struct {
	text string
	f    *File
	err  error
}

// MaxHeldParseText bounds the total size of the texts whose parses a
// Parses keeps. A parse takes several times its text in memory.
const MaxHeldParseText = 64 << 20

// NewParses returns an empty Parses.
func NewParses() *Parses { return &Parses{held: map[parseKey]parseEntry{}} }

type parsesKey struct{}

// WithParses returns a context whose ParseFile calls share p.
func WithParses(ctx context.Context, p *Parses) context.Context {
	return context.WithValue(ctx, parsesKey{}, p)
}

func parsesFrom(ctx context.Context) *Parses {
	p, _ := ctx.Value(parsesKey{}).(*Parses)
	return p
}

// Stats returns how many files were parsed and how many parses were handed
// to a later stage instead of being made again.
func (p *Parses) Stats() (parsed, reused int64) {
	if p == nil {
		return 0, 0
	}
	return p.parsed.Load(), p.reused.Load()
}

// take returns and forgets the parse kept for this file and text.
func (p *Parses) take(rel, lang, text string) (entry parseEntry, ok bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	k := parseKey{rel, lang}
	e, ok := p.held[k]
	if !ok || e.text != text {
		return parseEntry{}, false
	}
	delete(p.held, k)
	p.size -= len(e.text)
	p.reused.Add(1)
	return e, true
}

// put keeps a parse while there is room for its text.
func (p *Parses) put(rel, lang, text string, f *File, err error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	k := parseKey{rel, lang}
	if _, ok := p.held[k]; ok || p.size+len(text) > MaxHeldParseText {
		return
	}
	p.held[k] = parseEntry{text: text, f: f, err: err}
	p.size += len(text)
}
