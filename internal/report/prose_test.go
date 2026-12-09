package report

import (
	"regexp"
	"strings"
	"testing"
	"time"
)

func TestProseHTML(t *testing.T) {
	cases := []struct {
		name, in, want string
	}{
		{"plain", "One sentence.", "<p>One sentence.</p>"},
		{"empty", "", ""},
		{"blank only", "\n  \n", ""},
		{"paragraphs", "First.\n\nSecond.", "<p>First.</p><p>Second.</p>"},
		{"line break", "First line\nsecond line", "<p>First line<br>second line</p>"},
		{"bold", "**Root cause:** the check", "<p><strong>Root cause:</strong> the check</p>"},
		{"code", "run `go test` now", "<p>run <code>go test</code> now</p>"},
		{"bullets", "- one\n* two", "<ul><li>one</li><li>two</li></ul>"},
		{"numbered", "1. one\n2. two\n10. ten", "<ol><li>one</li><li>two</li><li>ten</li></ol>"},
		{"loose list", "- one\n\n- two", "<ul><li>one</li><li>two</li></ul>"},
		{"list after paragraph", "**Controls:**\n- Source IP 8.8.8.8 must return 403.",
			"<p><strong>Controls:</strong></p><ul><li>Source IP 8.8.8.8 must return 403.</li></ul>"},
		{"paragraph after list", "- one\n\nAfter.", "<ul><li>one</li></ul><p>After.</p>"},
		{"continuation", "- one\n  more", "<ul><li>one more</li></ul>"},
		{"list kinds switch", "- a\n1. b", "<ul><li>a</li></ul><ol><li>b</li></ol>"},
		{"indented item", "   - a", "<ul><li>a</li></ul>"},
		{"not a list", "-a and 1.5 and *b*", "<p>-a and 1.5 and *b*</p>"},
		{"long number", "1234567890. x", "<p>1234567890. x</p>"},
		{"bold in item", "- **a** and `b`", "<ul><li><strong>a</strong> and <code>b</code></li></ul>"},
	}
	for _, c := range cases {
		if got := string(proseHTML(c.in)); got != c.want {
			t.Errorf("%s: proseHTML(%q)\n got %q\nwant %q", c.name, c.in, got, c.want)
		}
	}
}

func TestInlineHTML(t *testing.T) {
	cases := []struct {
		in, want string
	}{
		{"plain", "plain"},
		{"**a** b **c**", "<strong>a</strong> b <strong>c</strong>"},
		{"`**not bold**`", "<code>**not bold**</code>"},
		{"**bold `code` bold**", "**bold <code>code</code> bold**"},
		{"`a` and `b`", "<code>a</code> and <code>b</code>"},
		{"unbalanced ** marker", "unbalanced ** marker"},
		{"**a", "**a"},
		{"a`b", "a`b"},
		{"``", "``"},
		{"`` `x`", "`` <code>x</code>"},
		{"****", "****"},
		{"** spaced **", "** spaced **"},
		{"** x **y**", "** x <strong>y</strong>"},
		{"2 * 3 * 4", "2 * 3 * 4"},
		{"line\nbreak", "line\nbreak"},
	}
	for _, c := range cases {
		if got := string(inlineHTML(c.in)); got != c.want {
			t.Errorf("inlineHTML(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}

// Every case is hostile: whatever the markers around it, the markup comes
// out escaped and the only tags are the subset's own.
func TestProseHTMLEscapesFirst(t *testing.T) {
	cases := []string{
		"<script>alert(1)</script>",
		"**<script>alert(1)</script>**",
		"`<script>alert(1)</script>`",
		"- <img src=x onerror=alert(1)>",
		"1. <img src=x onerror=alert(1)>",
		"**<b>** `</code><script>` **",
		"`a **b` c**",
		"**a `b** c`",
		"<a href=\"javascript:alert(1)\">x</a>",
		"[x](javascript:alert(1)) ![y](http://example.test/y.png)",
		"&lt;script&gt; &amp; \"quoted\" 'single'",
		"</p></li></ul><script>",
	}
	allowed := map[string]bool{
		"<p>": true, "</p>": true, "<br>": true, "<ul>": true, "</ul>": true, "<ol>": true, "</ol>": true,
		"<li>": true, "</li>": true, "<strong>": true, "</strong>": true, "<code>": true, "</code>": true,
	}
	for _, in := range cases {
		for name, out := range map[string]string{"prose": string(proseHTML(in)), "inline": string(inlineHTML(in))} {
			for _, tag := range tagRe.FindAllString(out, -1) {
				if !allowed[tag] {
					t.Errorf("%s(%q) holds the tag %q: %s", name, in, tag, out)
				}
			}
			if strings.Contains(out, "<script") || strings.Contains(out, "<img") || strings.Contains(out, "<a ") {
				t.Errorf("%s(%q) passed markup through: %s", name, in, out)
			}
			if strings.Contains(in, "&lt;") && !strings.Contains(out, "&amp;lt;") {
				t.Errorf("%s(%q) did not escape an existing entity: %s", name, in, out)
			}
			if !balanced(out) {
				t.Errorf("%s(%q) has unbalanced tags: %s", name, in, out)
			}
		}
	}
}

var tagRe = regexp.MustCompile(`<[^>]*>`)

// balanced reports whether the subset's tags in s open and close in order.
func balanced(s string) bool {
	var stack []string
	for _, tag := range tagRe.FindAllString(s, -1) {
		switch {
		case tag == "<br>":
		case strings.HasPrefix(tag, "</"):
			name := tag[2 : len(tag)-1]
			if len(stack) == 0 || stack[len(stack)-1] != name {
				return false
			}
			stack = stack[:len(stack)-1]
		default:
			stack = append(stack, tag[1:len(tag)-1])
		}
	}
	return len(stack) == 0
}

// Long and adversarial input renders in linear time and keeps its length.
func TestProseHTMLLongInput(t *testing.T) {
	for _, unit := range []string{"**", "`", "** x ", "`a` **b** ", "- item\n", "1. <x>\n\n", "*"} {
		in := strings.Repeat(unit, 200000)
		begin := time.Now()
		out := string(proseHTML(in))
		if d := time.Since(begin); d > 2*time.Second {
			t.Errorf("proseHTML on %d bytes of %q took %v", len(in), unit, d)
		}
		if !balanced(out) {
			t.Errorf("proseHTML on repeated %q has unbalanced tags", unit)
		}
		if strings.Contains(out, "<x>") {
			t.Errorf("proseHTML on repeated %q passed markup through", unit)
		}
	}
}

// The HTML report renders the subset in a model-written summary and keeps
// the markup a model or a target tried to slip in escaped. Code, commands
// and captured output stay as written.
func TestHTMLRendersProseSubset(t *testing.T) {
	run := fixtureRun()
	f := fixtureFindings()[fxCritical]
	f.Proof.Summary = "**Root cause:** the id is `formatted` into SQL.\n\n" +
		"**Controls:**\n- A numeric id returns one row.\n* A quote returns 400.\n\n" +
		"1. Send the payload.\n2. Read the email back.\n\n" +
		"<script>alert(1)</script> <img src=x onerror=alert(1)> `**kept**` **open"
	f.Proof.Command = "python poc.py --flag **raw** `raw`"
	f.Exploitation.Steps = []string{"Send **one** request with `id=1 UNION`."}
	run.Findings = append(run.Findings, f)
	run.Findings[len(run.Findings)-1].ID = "SPK-PROSE"
	out := string(render(t, "html", run))
	for _, want := range []string{
		`<div class="prose"><p><strong>Root cause:</strong> the id is <code>formatted</code> into SQL.</p>` +
			`<p><strong>Controls:</strong></p><ul><li>A numeric id returns one row.</li><li>A quote returns 400.</li></ul>` +
			`<ol><li>Send the payload.</li><li>Read the email back.</li></ol>` +
			`<p>&lt;script&gt;alert(1)&lt;/script&gt; &lt;img src=x onerror=alert(1)&gt; <code>**kept**</code> **open</p></div>`,
		`<li>Send <strong>one</strong> request with <code>id=1 UNION</code>.</li>`,
		"<pre><code>python poc.py --flag **raw** `raw`</code></pre>",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("html report is missing %q", want)
		}
	}
	lower := strings.ToLower(out)
	for _, banned := range []string{"<script", "<img"} {
		if strings.Contains(lower, banned) {
			t.Errorf("html report holds %q", banned)
		}
	}
}
