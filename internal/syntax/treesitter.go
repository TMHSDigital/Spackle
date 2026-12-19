package syntax

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	_ "embed"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"

	"github.com/tetratelabs/wazero"
	"github.com/tetratelabs/wazero/api"
	"github.com/tetratelabs/wazero/imports/wasi_snapshot_preview1"
)

// The tree-sitter runtime and the grammars of Python, JavaScript,
// TypeScript and TSX, compiled to one WASI reactor module by tools/tsbuild
// and run by wazero, so the binary stays pure Go. The module has no file
// system, no environment and no clock: it reads the bytes it is given and
// returns the tree as a flat node table (tools/tsbuild/shim.c).

//go:embed parsers.wasm.gz
var parsersGz []byte

// parsersSHA256 is the digest of the uncompressed module, as
// tools/tsbuild/PROVENANCE.md records it. The module is refused if it
// differs, so a damaged or swapped blob is never run.
const parsersSHA256 = "efb3c8a83d614a353873d9d7865fb9fe37c5194cc431ffe7fb67e766a734371f"

// tsLang is a grammar of the module, by the index shim.c uses.
type tsLang uint32

const (
	tsPython tsLang = iota
	tsJavaScript
	tsTypeScript
	tsTSX
	tsLangs
)

// memoryLimitPages caps the module's memory at 512 MiB (64 KiB pages). A
// file that needs more does not parse and falls back to the regex path.
const memoryLimitPages = 8192

// maxParseBytes is the largest file handed to the module.
const maxParseBytes = 8 << 20

// tsNode is one node of a parsed tree.
type tsNode struct {
	kind, field string
	start, end  int
	parent      int // -1 for the root
	named, err  bool
	missing     bool
	children    []int
}

// tsTree is a parsed file: the nodes in preorder, the root first.
type tsTree struct {
	src   string
	nodes []tsNode
	lines []int // byte offset of the start of each line
}

// text is the source of node i.
func (t *tsTree) text(i int) string { return t.src[t.nodes[i].start:t.nodes[i].end] }

// line is the 1-based line of a byte offset.
func (t *tsTree) line(off int) int {
	return sort.Search(len(t.lines), func(i int) bool { return t.lines[i] > off })
}

func (t *tsTree) startLine(i int) int { return t.line(t.nodes[i].start) }

// endLine is the line of the last byte of node i.
func (t *tsTree) endLine(i int) int {
	n := t.nodes[i]
	if n.end > n.start {
		return t.line(n.end - 1)
	}
	return t.line(n.start)
}

// child returns the first child of node i with the given field, or -1.
func (t *tsTree) child(i int, field string) int {
	for _, c := range t.nodes[i].children {
		if t.nodes[c].field == field {
			return c
		}
	}
	return -1
}

// errorShare is the share of the source that error nodes cover.
func (t *tsTree) errorShare() float64 {
	if len(t.src) == 0 {
		return 0
	}
	// A node is inside an error when it or an ancestor is one; only the
	// outermost error node of a region is counted. Parents come before
	// their children, so one pass in order sees every parent first.
	covered := 0
	inErr := make([]bool, len(t.nodes))
	for i, n := range t.nodes {
		parentErr := n.parent >= 0 && inErr[n.parent]
		inErr[i] = n.err || parentErr
		if n.err && !parentErr {
			covered += n.end - n.start
		}
	}
	return float64(covered) / float64(len(t.src))
}

// tsEngine is the compiled module and a pool of instances of it. One
// instance is single threaded and keeps the last node table, so each parse
// takes an instance to itself; several instances, each with its own
// memory, let parses run side by side (#365).
type tsEngine struct {
	rt       wazero.Runtime
	compiled wazero.CompiledModule
	kinds    [tsLangs][]string
	fields   [tsLangs][]string
	// slots holds one token per instance that may exist; idle holds the
	// instances not in use.
	slots chan struct{}
	idle  chan *tsInstance
}

// tsInstance is one instance of the module.
type tsInstance struct {
	mod api.Module
}

// maxInstances bounds the instances, and so the memory they may take: each
// can grow to memoryLimitPages.
var maxInstances = min(runtime.GOMAXPROCS(0), 4)

var (
	engineOnce sync.Once
	engine     *tsEngine
	engineErr  error
)

// tsParser returns the shared engine, compiling the module on first use.
func tsParser() (*tsEngine, error) {
	engineOnce.Do(func() { engine, engineErr = newEngine(context.Background()) })
	return engine, engineErr
}

// loadModule returns the uncompressed module after checking its digest.
func loadModule() ([]byte, error) {
	zr, err := gzip.NewReader(bytes.NewReader(parsersGz))
	if err != nil {
		return nil, fmt.Errorf("the embedded parser module is damaged: %w", err)
	}
	wasm, err := io.ReadAll(zr)
	if err != nil {
		return nil, fmt.Errorf("the embedded parser module is damaged: %w", err)
	}
	sum := sha256.Sum256(wasm)
	if hex.EncodeToString(sum[:]) != parsersSHA256 {
		return nil, errors.New("the embedded parser module does not match its recorded digest")
	}
	return wasm, nil
}

// compilationCache keeps the machine code wazero compiles from the module
// in the user's cache directory, so only the first run pays for it. When
// the directory cannot be used the code is compiled per run.
func compilationCache() wazero.CompilationCache {
	dir, err := os.UserCacheDir()
	if err != nil {
		return nil
	}
	c, err := wazero.NewCompilationCacheWithDir(filepath.Join(dir, "spackle", "wazero"))
	if err != nil {
		return nil
	}
	return c
}

func newEngine(ctx context.Context) (*tsEngine, error) {
	wasm, err := loadModule()
	if err != nil {
		return nil, err
	}
	cfg := wazero.NewRuntimeConfig().WithMemoryLimitPages(memoryLimitPages).WithCloseOnContextDone(true)
	if c := compilationCache(); c != nil {
		cfg = cfg.WithCompilationCache(c)
	}
	rt := wazero.NewRuntimeWithConfig(ctx, cfg)
	if _, err := wasi_snapshot_preview1.Instantiate(ctx, rt); err != nil {
		_ = rt.Close(ctx)
		return nil, fmt.Errorf("the parser runtime cannot start: %w", err)
	}
	compiled, err := rt.CompileModule(ctx, wasm)
	if err != nil {
		_ = rt.Close(ctx)
		return nil, fmt.Errorf("the parser module does not compile: %w", err)
	}
	e := &tsEngine{rt: rt, compiled: compiled, slots: make(chan struct{}, maxInstances), idle: make(chan *tsInstance, maxInstances)}
	in, err := e.instantiate(ctx)
	if err != nil {
		_ = rt.Close(ctx)
		return nil, err
	}
	for l := tsLang(0); l < tsLangs; l++ {
		if e.kinds[l], err = in.names(ctx, "spk_symbol_count", "spk_symbol_name", l); err != nil {
			return nil, err
		}
		if e.fields[l], err = in.names(ctx, "spk_field_count", "spk_field_name", l); err != nil {
			return nil, err
		}
	}
	e.slots <- struct{}{}
	e.idle <- in
	return e, nil
}

// instantiate starts a fresh instance of the compiled module. Instances
// have no name, so the runtime keeps any number of them apart.
func (e *tsEngine) instantiate(ctx context.Context) (*tsInstance, error) {
	cfg := wazero.NewModuleConfig().WithName("").WithStartFunctions("_initialize")
	mod, err := e.rt.InstantiateModule(ctx, e.compiled, cfg)
	if err != nil {
		return nil, fmt.Errorf("the parser module cannot start: %w", err)
	}
	return &tsInstance{mod: mod}, nil
}

// acquire takes an idle instance, or starts one while fewer than
// maxInstances exist, or waits for one to be released.
func (e *tsEngine) acquire(ctx context.Context) (*tsInstance, error) {
	select {
	case in := <-e.idle:
		return in, nil
	default:
	}
	select {
	case in := <-e.idle:
		return in, nil
	case e.slots <- struct{}{}:
		in, err := e.instantiate(ctx)
		if err != nil {
			<-e.slots
			return nil, err
		}
		return in, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// release returns an instance to the pool, or, after a failed call (a
// trap, the memory cap, a cancellation), closes it and frees its slot, so
// a later parse starts a new one.
func (e *tsEngine) release(in *tsInstance, failed bool) {
	if !failed {
		e.idle <- in
		return
	}
	_ = in.mod.Close(context.Background())
	<-e.slots
}

// call calls an export of the module. Every export takes and returns
// 32-bit values (wasm32 pointers, counts and indices).
func (e *tsInstance) call(ctx context.Context, fn string, args ...uint32) (uint32, error) {
	f := e.mod.ExportedFunction(fn)
	if f == nil {
		return 0, fmt.Errorf("the parser module has no function %s", fn)
	}
	wide := make([]uint64, len(args))
	for i, a := range args {
		wide[i] = api.EncodeU32(a)
	}
	res, err := f.Call(ctx, wide...)
	if err != nil {
		return 0, err
	}
	if len(res) == 0 {
		return 0, nil
	}
	return api.DecodeU32(res[0]), nil
}

// names reads a table of names (node kinds or fields) of a grammar. Index
// 0 of the field table has no name.
func (e *tsInstance) names(ctx context.Context, countFn, nameFn string, l tsLang) ([]string, error) {
	n, err := e.call(ctx, countFn, uint32(l))
	if err != nil {
		return nil, err
	}
	out := make([]string, n+1)
	for i := uint32(0); i <= n; i++ {
		p, err := e.call(ctx, nameFn, uint32(l), i)
		if err != nil {
			return nil, err
		}
		if p != 0 {
			out[i] = e.cstring(p)
		}
	}
	return out, nil
}

func (e *tsInstance) cstring(p uint32) string {
	mem := e.mod.Memory()
	var b strings.Builder
	for i := p; ; i++ {
		c, ok := mem.ReadByte(i)
		if !ok || c == 0 || b.Len() > 256 {
			return b.String()
		}
		b.WriteByte(c)
	}
}

// parse parses src with grammar l on an instance of its own. A failed call
// (a trap, the memory cap, a cancelled context) closes the instance, so a
// later parse starts a new one.
func (e *tsEngine) parse(ctx context.Context, l tsLang, src string) (*tsTree, error) {
	if len(src) > maxParseBytes {
		return nil, errors.New("file too large to parse")
	}
	in, err := e.acquire(ctx)
	if err != nil {
		return nil, err
	}
	words, err := in.parse(ctx, l, src)
	e.release(in, err != nil)
	if err != nil {
		return nil, err
	}
	return e.tree(l, src, words)
}

func (e *tsInstance) parse(ctx context.Context, l tsLang, src string) ([]byte, error) {
	// len(src) is at most maxParseBytes, checked by parse.
	size := uint32(len(src)) //nolint:gosec // bounded by maxParseBytes
	alloc := max(size, 1)
	buf, err := e.call(ctx, "spk_malloc", alloc)
	if err != nil {
		return nil, err
	}
	if buf == 0 {
		return nil, errors.New("the parser module is out of memory")
	}
	defer func() {
		if e.mod != nil {
			_, _ = e.call(context.Background(), "spk_free", buf)
		}
	}()
	mem := e.mod.Memory()
	if !mem.WriteString(buf, src) {
		return nil, errors.New("the parser module's memory is too small for the file")
	}
	res, err := e.call(ctx, "spk_parse", uint32(l), buf, size)
	if err != nil {
		return nil, err
	}
	if res == 0 {
		return nil, errors.New("the parser module could not parse the file")
	}
	count, ok := mem.ReadUint32Le(res)
	if !ok || uint64(count)*24 > uint64(mem.Size()) {
		return nil, errors.New("the parser module returned a bad table")
	}
	raw, ok := mem.Read(res+4, count*24)
	if !ok {
		return nil, errors.New("the parser module returned a bad table")
	}
	return bytes.Clone(raw), nil
}

// tree decodes a node table into a tree, checking every index and offset
// the module returned against the source and the table itself.
func (e *tsEngine) tree(l tsLang, src string, raw []byte) (*tsTree, error) {
	n := len(raw) / 24
	t := &tsTree{src: src, nodes: make([]tsNode, n), lines: []int{0}}
	for i := 0; i < len(src); i++ {
		if src[i] == '\n' {
			t.lines = append(t.lines, i+1)
		}
	}
	kinds, fields := e.kinds[l], e.fields[l]
	for i := 0; i < n; i++ {
		w := func(k int) uint32 { return binary.LittleEndian.Uint32(raw[i*24+k*4:]) }
		sym, field, start, end, parent, flags := w(0), w(1), int(w(2)), int(w(3)), w(4), w(5)
		if start > end || end > len(src) || int(sym) >= len(kinds) || int(field) >= len(fields) {
			return nil, errors.New("the parser module returned a node outside the file")
		}
		nd := tsNode{kind: kinds[sym], field: fields[field], start: start, end: end, parent: -1,
			named: flags&1 != 0, err: flags&2 != 0, missing: flags&4 != 0}
		if parent != 0xFFFFFFFF {
			if int(parent) >= i {
				return nil, errors.New("the parser module returned a node before its parent")
			}
			nd.parent = int(parent)
			t.nodes[parent].children = append(t.nodes[parent].children, i)
		} else if i != 0 {
			return nil, errors.New("the parser module returned a second root")
		}
		t.nodes[i] = nd
	}
	if n == 0 {
		return nil, errors.New("the parser module returned no tree")
	}
	return t, nil
}

// maxErrorShare is the share of a file that error nodes may cover before
// the file counts as not parsed. Tree-sitter recovers from errors, so a
// file with a small error keeps the rest of its structure.
const maxErrorShare = 0.2

// parseTS parses content with grammar l for a backend. It fails when the
// engine cannot run or the file is mostly errors.
func parseTS(ctx context.Context, l tsLang, content string) (*tsTree, error) {
	e, err := tsParser()
	if err != nil {
		return nil, err
	}
	t, err := e.parse(ctx, l, content)
	if err != nil {
		return nil, err
	}
	if t.errorShare() > maxErrorShare {
		return nil, errors.New("the file is mostly syntax errors")
	}
	return t, nil
}
