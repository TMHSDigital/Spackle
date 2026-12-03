package redact

import (
	"fmt"
	"math/rand"
	"sort"
	"strings"
	"testing"
)

// withFreshRemembered gives a test its own remembered values and puts the
// ones the process had back afterwards.
func withFreshRemembered(t testing.TB) {
	t.Helper()
	remembered.Lock()
	n, order, files, global, alias, index, pending := remembered.n, remembered.order, remembered.files, remembered.global, remembered.alias, remembered.index, remembered.pending
	remembered.n, remembered.order, remembered.files, remembered.global, remembered.alias, remembered.index, remembered.pending = 0, nil, nil, nil, nil, nil, nil
	remembered.Unlock()
	t.Cleanup(func() {
		remembered.Lock()
		remembered.n, remembered.order, remembered.files, remembered.global, remembered.alias, remembered.index, remembered.pending = n, order, files, global, alias, index, pending
		remembered.Unlock()
	})
}

// referenceMatches is the search rememberedMatches replaced: one pass over
// the text for every value. The index must find exactly what it found.
func referenceMatches(file, text string, markers [][]int) []string {
	remembered.RLock()
	defer remembered.RUnlock()
	values := map[string]bool{}
	for v := range remembered.global {
		values[v] = true
	}
	if key := fileKey(file); key != "" {
		for _, k := range append([]string{key}, remembered.alias[key]...) {
			for v := range remembered.files[k] {
				values[v] = true
			}
		}
	}
	var out []string
	for value := range values {
		for from := 0; ; {
			i := strings.Index(text[from:], value)
			if i < 0 {
				break
			}
			start, end := from+i, from+i+len(value)
			if !overlapsAny(markers, start, end) {
				out = append(out, fmt.Sprintf("%d-%d %s", start, end, Hash(value)))
			}
			from = end
		}
	}
	sort.Strings(out)
	return out
}

func foundMatches(file, text string, markers [][]int) []string {
	var out []string
	for _, c := range rememberedMatches(file, text, markers, 0) {
		if c.Rule != "config-secret" {
			panic("unexpected rule " + c.Rule)
		}
		out = append(out, fmt.Sprintf("%d-%d %s", c.Start, c.End, c.Hash))
	}
	sort.Strings(out)
	return out
}

// token returns a token-like value over a small alphabet, so that values
// share prefixes, contain one another and overlap themselves in a text.
func token(rng *rand.Rand, n int) string {
	const letters = "ab1"
	b := make([]byte, n)
	for i := range b {
		b[i] = letters[rng.Intn(len(letters))]
	}
	b[0], b[1] = 'a', '1' // a letter and a digit, as tokenLike asks
	return string(b)
}

// The index finds what a pass per value finds: with values that are
// prefixes and substrings of one another, occurrences that overlap, markers
// that cover some of them, values added after the index was built, and
// values forgotten since.
func TestIndexedSearchFindsWhatAPassPerValueFinds(t *testing.T) {
	withFreshRemembered(t)
	rng := rand.New(rand.NewSource(7))
	var all []string
	remember := func(file string, n int) {
		for range n {
			v := token(rng, 12+rng.Intn(6))
			Remember(file, v)
			all = append(all, v)
		}
	}
	text := func() string {
		var b strings.Builder
		for b.Len() < 6000 {
			switch rng.Intn(4) {
			case 0:
				b.WriteString(token(rng, 5+rng.Intn(30)))
			case 1:
				b.WriteString(" key = ")
			default:
				v := all[rng.Intn(len(all))]
				b.WriteString(v)
				if rng.Intn(3) == 0 {
					b.WriteString(v[:len(v)/2]) // the start of the value again
				}
			}
		}
		return b.String()
	}
	check := func(stage string) {
		t.Helper()
		for i := range 20 {
			tx := text()
			var markers [][]int
			if i%2 == 1 {
				markers = [][]int{{100, 400}, {2000, 2100}}
			}
			file := []string{"", "svc/a.yaml", "other.yaml"}[i%3]
			got, want := foundMatches(file, tx, markers), referenceMatches(file, tx, markers)
			if strings.Join(got, "\n") != strings.Join(want, "\n") {
				t.Fatalf("%s, text %d (file %q): found %d matches, a pass per value finds %d\n got %v\nwant %v", stage, i, file, len(got), len(want), got, want)
			}
			if len(want) == 0 {
				t.Fatalf("%s, text %d: nothing to find, the test proves nothing", stage, i)
			}
		}
	}

	remember("svc/a.yaml", indexFrom/2)
	// A value that is not token-like is hidden in its own file only.
	Remember("svc/a.yaml", "plain-word!")
	all = append(all, "plain-word!")
	check("few values, no index")
	if remembered.index != nil {
		t.Fatalf("an index was built for %d values, below indexFrom", len(remembered.global))
	}

	remember("svc/b.yaml", indexFrom*2)
	check("with an index")
	if remembered.index == nil {
		t.Fatal("no index was built")
	}

	// A few values more than the index holds: they wait in pending.
	built := len(remembered.index.values)
	remember("svc/c.yaml", 5)
	check("values added since the index was built")
	if len(remembered.index.values) != built || len(remembered.pending) == 0 {
		t.Fatalf("index holds %d values (was %d), pending %d: want the new ones in pending", len(remembered.index.values), built, len(remembered.pending))
	}

	// Many more: the index is built again and pending is empty.
	remember("svc/d.yaml", indexFrom*2)
	check("after the index was built again")
	if len(remembered.index.values) == built || len(remembered.pending) > max(indexFrom/2, len(remembered.index.values)/8) {
		t.Fatalf("the index was not built again: %d values, pending %d", len(remembered.index.values), len(remembered.pending))
	}

	// The values of the oldest file are forgotten; the index still holds
	// them and must not report them.
	remembered.Lock()
	forgetOldest("")
	remembered.Unlock()
	check("after the oldest file was forgotten")
	gone := all[0]
	if got := foundMatches("", "x "+gone+" y", nil); len(got) != 0 {
		t.Fatalf("a forgotten value is still found: %v", got)
	}
	// Remembered again, it is found again.
	Remember("svc/e.yaml", gone)
	if got := foundMatches("", "x "+gone+" y", nil); len(got) != 1 {
		t.Fatalf("a value remembered again is found %d times, want once", len(got))
	}
}

func TestMulti(t *testing.T) {
	m := newMulti([]string{"he", "she", "his", "hers", "abab"})
	var got []string
	m.find("ushers ababab", func(v int32, end int) {
		got = append(got, fmt.Sprintf("%s@%d", m.values[v], end))
	})
	if want := "she@4 he@4 hers@6 abab@11 abab@13"; strings.Join(got, " ") != want {
		t.Fatalf("found %v, want %s", got, want)
	}
	for v, want := range map[string]bool{"he": true, "hers": true, "her": false, "h": false, "": false, "hersx": false} {
		if m.contains(v) != want {
			t.Errorf("contains(%q) = %v", v, !want)
		}
	}
	// No values: nothing is found and nothing breaks.
	newMulti(nil).find("anything", func(int32, int) { t.Fatal("found a value in an empty set") })
}

// The cost of hiding the remembered values in one megabyte of text, with a
// few values and with many.
func BenchmarkRememberedMatches(b *testing.B) {
	for _, n := range []int{10, 1000, 10000} {
		b.Run(fmt.Sprintf("%d values", n), func(b *testing.B) {
			withFreshRemembered(b)
			rng := rand.New(rand.NewSource(1))
			const letters = "abcdefghijklmnopqrstuvwxyz0123456789"
			for i := range n {
				v := make([]byte, 24)
				for j := range v {
					v[j] = letters[rng.Intn(len(letters))]
				}
				Remember(fmt.Sprintf("f%d.tf", i%50), "a1"+string(v))
			}
			text := strings.Repeat("resource \"aws_instance\" \"web\" { ami = var.ami, tags = local.tags }\n", 1<<20/68)
			b.SetBytes(int64(len(text)))
			b.ResetTimer()
			for range b.N {
				rememberedMatches("", text, nil, 0)
			}
		})
	}
}
