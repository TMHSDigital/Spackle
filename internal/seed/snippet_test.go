package seed

import (
	"fmt"
	"math/rand"
	"strings"
	"testing"
	"time"

	"github.com/TMHSDigital/spackle/internal/redact"
)

// referenceSnippet is the snippet as it was built before #361: the whole
// line rebuilt with every match on it replaced by its marker, trimmed and
// cut to maxSnippet runes. secretSnippet must give the same text.
func referenceSnippet(text string, matches []redact.Match, idx int) string {
	m := matches[idx]
	ls := strings.LastIndexByte(text[:m.Start], '\n') + 1
	le := len(text)
	if i := strings.IndexByte(text[m.Start:], '\n'); i >= 0 {
		le = m.Start + i
	}
	var b strings.Builder
	pos := ls
	for _, o := range matches {
		if o.End <= ls || o.Start >= le {
			continue
		}
		if o.Start > pos {
			b.WriteString(text[pos:o.Start])
		}
		b.WriteString(redact.Marker(o.Rule, o.Hash))
		pos = max(pos, o.End)
	}
	if pos < le {
		b.WriteString(text[pos:le])
	}
	return truncate(strings.TrimSpace(b.String()), maxSnippet)
}

// The snippet is the same text the old whole-line build gave, on lines of
// every shape: short and long, leading whitespace, CRLF, several matches,
// non-ASCII, a secret that spans lines.
func TestSecretSnippetMatchesTheWholeLineBuild(t *testing.T) {
	rng := rand.New(rand.NewSource(361))
	key := func() string { return fmt.Sprintf("AKIA%016d", rng.Intn(1e9)) }
	pem := "-----BEGIN RSA PRIVATE KEY-----\nMIIBOgIBAAJBAKj34GkxFhD90vcNLYLInFEX6Ppy1tPf9Cnzj4p4WGeKLs1Pt8Qu\n-----END RSA PRIVATE KEY-----"
	pieces := []func() string{
		func() string { return "x = \"" + key() + "\"" },
		func() string { return strings.Repeat(" ", rng.Intn(300)) },
		func() string { return strings.Repeat("é", rng.Intn(150)) },
		func() string { return strings.Repeat("a", rng.Intn(400)) },
		func() string { return "\r\n" },
		func() string { return "\n" },
		func() string { return "\t" },
		func() string { return pem },
	}
	for n := 0; n < 300; n++ {
		var b strings.Builder
		for i := rng.Intn(30); i >= 0; i-- {
			b.WriteString(pieces[rng.Intn(len(pieces))]())
		}
		text := b.String()
		matches := redact.Scan(text)
		got := secretSnippets(text, matches)
		for i := range matches {
			if want := referenceSnippet(text, matches, i); got[i] != want {
				t.Fatalf("text %q, match %d:\n got %q\nwant %q", text, i, got[i], want)
			}
		}
	}
}

// One line holding thousands of key-shaped values (a JSON fixture of about
// 1 MB) is read in well under a second per thousand matches, not minutes.
func TestSecretLeadsOnOneHugeLine(t *testing.T) {
	var b strings.Builder
	for i := 0; i < 32000; i++ {
		fmt.Fprintf(&b, "\"k%d\":\"AKIA%016d\",", i, i)
	}
	start := time.Now()
	leads := secretLeads("data/blob.json", b.String())
	if took := time.Since(start); took > 5*time.Second {
		t.Fatalf("32,000 matches on one line took %v", took)
	}
	if len(leads) != 32000 || strings.Contains(leads[31999].Snippet, "AKIA") {
		t.Fatalf("leads = %d, last snippet %q", len(leads), leads[len(leads)-1].Snippet)
	}
}
