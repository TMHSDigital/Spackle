package main

import (
	"strings"
	"testing"
)

const (
	testProgress = "Mapping ./examples/demo-app\nRunning 10 seeders\nRun abc123 stored in C:\\Users\\someone\\runs\n"
	testReport   = `Findings summary
  1. SPK-023301CD [CRITICAL 9.5] confidence plausible
     pull_request_target workflow checks out the pull request's code
     .github/workflows/ci.yml:17
  2. SPK-01A1662F [HIGH 7.3] confidence demonstrated
     subprocess called with shell=True & a <non-literal> command
     api/admin.py:27
  3. SPK-AD1F944E [LOW 2.0] confidence plausible
     SQL statement built with an f-string
     api/db.py:54

Summary: 3 findings (1 critical, 1 high, 0 medium, 1 low), 1 demonstrated, 0 fixed, 0 dismissed
`
)

func TestHTMLTranscript(t *testing.T) {
	lines, alt, err := build("spackle scan ./examples/demo-app", testProgress, testReport, 2)
	if err != nil {
		t.Fatal(err)
	}
	got := renderHTML(alt, lines)

	for _, want := range []string{
		`<pre class="term" tabindex="0" aria-label="spackle in a terminal: spackle scan ./examples/demo-app.`,
		`<span class="t-ok">$ </span>spackle scan ./examples/demo-app`,
		// note 1 follows the first progress line only
		`<span class="t-dim">Mapping ./examples/demo-app</span><span class="n" aria-hidden="true">1</span>` + "\n" + `<span class="t-dim">Running 10 seeders</span>` + "\n",
		// notes 2 and 3 follow the first finding's id and its confidence
		`<span class="t-mid">SPK-023301CD</span><span class="n" aria-hidden="true">2</span><span class="t-mid"> </span><span class="t-crit">[CRITICAL 9.5]</span><span class="t-mid">  plausible</span><span class="n" aria-hidden="true">3</span>`,
		`<span class="t-high">[HIGH 7.3]</span><span class="t-ok">  demonstrated</span>` + "\n",
		// target text is escaped
		`shell=True &amp; a &lt;non-literal&gt; command`,
		`<span class="t-dim">  ... and 1 more</span>`,
		// note 4 follows the summary line
		"1 demonstrated, 0 fixed, 0 dismissed<span class=\"n\" aria-hidden=\"true\">4</span></code></pre>\n",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("transcript lacks %q:\n%s", want, got)
		}
	}
	if strings.Contains(got, "someone") {
		t.Errorf("the run directory line, with its local path, is shown:\n%s", got)
	}
	if n := strings.Count(got, `class="n"`); n != 4 {
		t.Errorf("transcript has %d notes, want 4:\n%s", n, got)
	}
}

// The SVG keeps one tspan per color run, as it did before the HTML notes
// split the first finding's line.
func TestSVGMergesSpansOfOneColor(t *testing.T) {
	lines, alt, err := build("spackle scan ./examples/demo-app", testProgress, testReport, 2)
	if err != nil {
		t.Fatal(err)
	}
	got := render("spackle", alt, lines)
	want := `<tspan fill="` + muted + `">SPK-023301CD </tspan><tspan fill="` + crit + `">[CRITICAL 9.5]</tspan><tspan fill="` + muted + `">  plausible</tspan>`
	if !strings.Contains(got, want) {
		t.Errorf("SVG lacks %q:\n%s", want, got)
	}
}
