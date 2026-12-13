package syntax

import (
	"context"
	"strings"
	"testing"
	"time"
)

func TestModuleDigest(t *testing.T) {
	if _, err := loadModule(); err != nil {
		t.Fatal(err)
	}
	saved := parsersGz
	defer func() { parsersGz = saved }()
	parsersGz = []byte("not gzip")
	if _, err := loadModule(); err == nil {
		t.Error("a damaged module was accepted")
	}
}

// Hostile input: deep nesting, a file over the size cap, and a cancelled
// parse. None may panic or hang, and the engine keeps working afterwards.
func TestParserLimits(t *testing.T) {
	ctx := context.Background()
	deep := strings.Repeat("(", 200000) + strings.Repeat(")", 200000)
	if _, err := parseTS(ctx, tsPython, "x = "+deep+"\n"); err != nil {
		t.Logf("deep nesting: %v", err) // an error is fine; a crash is not
	}
	if _, err := parseTS(ctx, tsPython, strings.Repeat("x = 1\n", maxParseBytes/6+10)); err == nil {
		t.Error("a file over the cap was parsed")
	}
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := parseTS(cancelled, tsPython, strings.Repeat("def f(x):\n    return x\n", 20000)); err == nil {
		t.Error("a cancelled parse succeeded")
	}
	start := time.Now()
	tr, err := parseTS(ctx, tsPython, "def ok():\n    pass\n")
	if err != nil || len(tr.nodes) == 0 {
		t.Fatalf("the engine did not recover: %v", err)
	}
	t.Logf("parse after recovery: %v", time.Since(start))
}

func FuzzParsePython(f *testing.F) {
	for _, s := range []string{pySrc, "", "def", "\x00\xff", "class A:\n  def b(self): (", "f'{x!r:{y}}'"} {
		f.Add(s)
	}
	f.Fuzz(func(_ *testing.T, src string) {
		_, _ = ParseFile(context.Background(), "f.py", "python", src)
	})
}

func FuzzParseScript(f *testing.F) {
	for _, s := range []string{jsSrc, tsxSrc, "", "a => b => c", "class { #x = 1 }", "<T,>(x: T) => x", "`${`${a}`}`", "/[/]/.test(x)"} {
		f.Add(s, false)
		f.Add(s, true)
	}
	f.Fuzz(func(_ *testing.T, src string, ts bool) {
		if ts {
			_, _ = ParseFile(context.Background(), "f.tsx", "typescript", src)
			return
		}
		_, _ = ParseFile(context.Background(), "f.js", "javascript", src)
	})
}
