package syntax

import (
	"context"
	"strings"
	"testing"
)

func TestParsesHandOverOnce(t *testing.T) {
	src := "package p\n\nfunc F() { g() }\n"
	p := NewParses()
	ctx := WithParses(context.Background(), p)
	first, err := ParseFileToShare(ctx, "a.go", "go", src)
	if err != nil {
		t.Fatal(err)
	}
	second, err := ParseFile(ctx, "a.go", "go", src)
	if err != nil || second != first {
		t.Fatalf("the kept parse was not handed over: %p, %p, %v", first, second, err)
	}
	if third, _ := ParseFile(ctx, "a.go", "go", src); third == first {
		t.Fatal("a parse was handed over twice")
	}
	if parsed, reused := p.Stats(); parsed != 2 || reused != 1 {
		t.Fatalf("stats %d parsed, %d reused; want 2 and 1", parsed, reused)
	}
}

func TestParsesKeepOnlyWhatMatches(t *testing.T) {
	p := NewParses()
	ctx := WithParses(context.Background(), p)
	src := "package p\n\nfunc F() {}\n"
	kept, _ := ParseFileToShare(ctx, "a.go", "go", src)
	// Another text under the same name (the file changed) is parsed anew,
	// and so is another file.
	if f, _ := ParseFile(ctx, "a.go", "go", src+"// edit\n"); f == kept {
		t.Fatal("a parse was handed over for a different text")
	}
	if f, _ := ParseFile(ctx, "b.go", "go", src); f == kept {
		t.Fatal("a parse was handed over for another file")
	}
	// ParseFile alone keeps nothing.
	plain := NewParses()
	pctx := WithParses(context.Background(), plain)
	one, _ := ParseFile(pctx, "c.go", "go", src)
	if two, _ := ParseFile(pctx, "c.go", "go", src); two == one {
		t.Fatal("ParseFile kept its parse")
	}
	// Without a Parses in the context nothing is shared.
	a, _ := ParseFileToShare(context.Background(), "d.go", "go", src)
	if b, _ := ParseFile(context.Background(), "d.go", "go", src); a == b {
		t.Fatal("a parse was shared without a Parses")
	}
}

func TestParsesKeepFailuresAndRespectTheBudget(t *testing.T) {
	p := NewParses()
	ctx := WithParses(context.Background(), p)
	bad := "package p\n\nfunc F( {\n"
	_, err1 := ParseFileToShare(ctx, "bad.go", "go", bad)
	if err1 == nil {
		t.Fatal("the broken file parsed")
	}
	if _, err2 := ParseFile(ctx, "bad.go", "go", bad); err2 == nil || err2.Error() != err1.Error() {
		t.Fatalf("the failed parse was not handed over: %v", err2)
	}
	if parsed, reused := p.Stats(); parsed != 1 || reused != 1 {
		t.Fatalf("the broken file was parsed again: %d parsed, %d reused", parsed, reused)
	}

	huge := "package p\n\n// " + strings.Repeat("x", MaxHeldParseText) + "\n"
	big, _ := ParseFileToShare(ctx, "big.go", "go", huge)
	if again, _ := ParseFile(ctx, "big.go", "go", huge); again == big {
		t.Fatal("a parse over the budget was kept")
	}

	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	c1, _ := ParseFileToShare(cancelled, "c.go", "go", "package p\n")
	if c2, _ := ParseFile(ctx, "c.go", "go", "package p\n"); c1 != nil && c2 == c1 {
		t.Fatal("a parse made under a cancelled context was kept")
	}
}
