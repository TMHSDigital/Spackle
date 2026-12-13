package syntax

import (
	"context"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"testing"

	"github.com/TMHSDigital/spackle/internal/walk"
)

// build indexes in-memory files, keyed by path; the language comes from
// the walk's own table.
func build(t *testing.T, files map[string]string) *Index {
	t.Helper()
	var list []walk.File
	for rel := range files {
		list = append(list, walk.File{Rel: rel, Lang: walk.LangOf(rel)})
	}
	idx, err := Build(context.Background(), list, func(f walk.File) (string, error) { return files[f.Rel], nil })
	if err != nil {
		t.Fatal(err)
	}
	return idx
}

func hitLines(h []Hit) []string {
	var out []string
	for _, x := range h {
		out = append(out, x.Rel+":"+strconv.Itoa(x.Line))
	}
	return out
}

const goSrc = `package a

// Lookup is mentioned here
func Lookup(id string) string {
	q := "SELECT " + id
	rows, _ := db.Query(q)
	_ = rows
	return helper(id)
}

type Store struct{}

func (s *Store) Find(name string) {
	go func() { exec.Command(name) }()
}

func helper(v string) string { return v }

var Version = "1"
`

func TestGoLowering(t *testing.T) {
	idx := build(t, map[string]string{"a.go": goSrc, "broken.go": "package a\nfunc ( {\n", "x.txt": "Lookup"})
	if !idx.Unparsed["broken.go"] || idx.Parsed("broken.go") || idx.Parsed("x.txt") {
		t.Fatalf("unparsed: %v", idx.Unparsed)
	}
	if got := hitLines(idx.Definitions("Lookup")); !reflect.DeepEqual(got, []string{"a.go:4"}) {
		t.Errorf("definitions of Lookup: %v", got)
	}
	for _, name := range []string{"Store", "Find", "Version"} {
		if len(idx.Definitions(name)) != 1 {
			t.Errorf("no definition of %s", name)
		}
	}
	// The comment on line 3 is not a reference; the parameter on line 4 is.
	if got := hitLines(idx.References("id")); !reflect.DeepEqual(got, []string{"a.go:4", "a.go:5", "a.go:8"}) {
		t.Errorf("references of id: %v", got)
	}
	fn := idx.Funcs["Find"][0]
	if fn.Label != "(*Store).Find" || fn.Signature != "func (s *Store) Find(name string)" || fn.Start != 13 || fn.End != 15 {
		t.Errorf("Find: %+v", fn)
	}
	if len(fn.Calls) != 1 || fn.Calls[0].Full != "exec.Command" || fn.Calls[0].Caller != fn {
		t.Errorf("calls in a closure: %+v", fn.Calls)
	}
	f := idx.File("a.go")
	if e := f.Enclosing(6); e == nil || e.Name != "Lookup" {
		t.Errorf("enclosing line 6: %v", e)
	}
	if e := f.Enclosing(11); e != nil {
		t.Errorf("line 11 is in no function: %v", e.Name)
	}
}

func TestTraceGo(t *testing.T) {
	idx := build(t, map[string]string{"a.go": goSrc})
	lookup := idx.Funcs["Lookup"][0]
	seeds := Seeds(lookup, lookup.Start)
	if !reflect.DeepEqual(seeds, []string{"id"}) {
		t.Fatalf("seeds: %v", seeds)
	}
	trails := idx.Trace(lookup, seeds)
	if len(trails) != 1 {
		t.Fatalf("trails: %v", trails)
	}
	got := strings.Join(trails[0], "\n")
	for _, want := range []string{"a.go:5: id flows into q", "a.go:6: SINK (SQL query): db.Query receives q"} {
		if !strings.Contains(got, want) {
			t.Errorf("lacks %q:\n%s", want, got)
		}
	}
	find := idx.Funcs["Find"][0]
	trails = idx.Trace(find, Seeds(find, find.Start))
	if len(trails) != 1 || !strings.Contains(trails[0][0], "SINK (command execution): exec.Command receives name") {
		t.Errorf("closure sink: %v", trails)
	}
	if s := Seeds(lookup, 6); !reflect.DeepEqual(s, []string{"rows"}) {
		t.Errorf("seeds of line 6: %v", s)
	}
}

func TestSinkQualifiers(t *testing.T) {
	for _, c := range []struct {
		name, full string
		want       bool
	}{
		{"Query", "s.db.Query", true},
		{"Query", "Query", false},             // a bare call needs a receiver
		{"Exec", "syscall.Exec", true},        // the qualified sink
		{"Open", "os.Open", true},             // a package sink
		{"Open", "zip.Open", false},           // another package
		{"Command", "exec.Command", true},     // a package sink
		{"Get", "client.cache.Get", false},    // Get needs http
		{"ReadFile", "ioutil.ReadFile", true}, // the second qualifier
	} {
		if _, ok := sinkOf("go", c.name, c.full); ok != c.want {
			t.Errorf("sinkOf(%s, %s) = %v", c.name, c.full, ok)
		}
	}
	if _, ok := sinkOf("cobol", "Query", "a.Query"); ok {
		t.Error("a language with no table has no sinks")
	}
}

// Every Go file of the bench corpus and of this repository parses; a
// lowering bug that panics or rejects valid code shows up here.
func TestGoCorpusParses(t *testing.T) {
	root := filepath.Join("..", "..")
	n := 0
	err := filepath.WalkDir(root, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() && (d.Name() == ".git" || d.Name() == "node_modules") {
			return filepath.SkipDir
		}
		if d.IsDir() || !strings.HasSuffix(p, ".go") {
			return nil
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		if _, err := ParseFile(context.Background(), filepath.ToSlash(p), "go", string(b)); err != nil {
			t.Errorf("%s: %v", p, err)
		}
		n++
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if n < 100 {
		t.Errorf("only %d Go files parsed", n)
	}
}

// BenchmarkIndexCorpus indexes the whole benchmark corpus: every Go,
// Python, JavaScript and TypeScript file of every fixture.
func BenchmarkIndexCorpus(b *testing.B) {
	root := filepath.Join("..", "..", "bench", "corpus")
	var files []walk.File
	_ = filepath.WalkDir(root, func(p string, d os.DirEntry, err error) error {
		if err == nil && !d.IsDir() && Supported(walk.LangOf(p)) {
			files = append(files, walk.File{Rel: filepath.ToSlash(p), Abs: p, Lang: walk.LangOf(p)})
		}
		return nil
	})
	read := func(f walk.File) (string, error) {
		b, err := os.ReadFile(f.Abs)
		return string(b), err
	}
	b.ReportAllocs()
	for b.Loop() {
		if _, err := Build(context.Background(), files, read); err != nil {
			b.Fatal(err)
		}
	}
	b.ReportMetric(float64(len(files)), "files")
}

func TestSanitizersStopTheWalk(t *testing.T) {
	idx := build(t, map[string]string{
		"a.py": "def f(x):\n    n = int(x)\n    cursor.execute('SELECT %d' % n)\n    y = html.escape(x)\n    eval(y)\n    eval(x)\n",
		"a.go": "package a\n\nfunc g(x string) {\n\tn, _ := strconv.Atoi(x)\n\tdb.Query(fmt.Sprint(n))\n\tdb.Query(url.QueryEscape(x))\n}\n",
	})
	for _, name := range []string{"f", "g"} {
		fn := idx.Funcs[name][0]
		trails := idx.Trace(fn, Seeds(fn, fn.Start))
		var all []string
		for _, tr := range trails {
			all = append(all, tr[len(tr)-1])
		}
		switch name {
		case "f":
			if len(all) != 1 || !strings.Contains(all[0], "a.py:6: SINK (code evaluation): eval receives x") {
				t.Errorf("python: %v", all)
			}
		case "g":
			if len(all) != 0 {
				t.Errorf("go: %v", all)
			}
		}
	}
	for name, want := range map[string]bool{"escapeHtml": true, "sanitize_input": true, "Atoi": true, "Sprintf": false, "escaped": true, "unescape": false} {
		if isSanitizer(name) != want {
			t.Errorf("isSanitizer(%s) = %v", name, !want)
		}
	}
}
