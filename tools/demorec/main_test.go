package main

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The test binary doubles as a command to record: with DEMOREC_HELPER set it
// prints to both streams and exits with the code named there.
func TestMain(m *testing.M) {
	if code := os.Getenv("DEMOREC_HELPER"); code != "" {
		fmt.Println("\x1b[1mfirst\x1b[0m line")
		fmt.Fprintln(os.Stderr, "progress")
		fmt.Println("second line")
		if code == "1" {
			os.Exit(1)
		}
		os.Exit(0)
	}
	os.Exit(m.Run())
}

func TestRecordTimestampsAndStripsColor(t *testing.T) {
	t.Setenv("DEMOREC_HELPER", "1")
	var echo bytes.Buffer
	events, err := record([]string{os.Args[0]}, "spackle scan ./demo", 10, &echo)
	if err == nil {
		t.Fatal("want the exit error of a command that exits 1")
	}
	if events[0] != (Event{T: 10, Kind: "cmd", Text: "spackle scan ./demo"}) {
		t.Fatalf("first event = %+v", events[0])
	}
	var outs, errs []string
	for _, e := range events[1:] {
		if e.T < 10.6 {
			t.Errorf("event %q at %v, before the command was shown", e.Text, e.T)
		}
		switch e.Kind {
		case "out":
			outs = append(outs, e.Text)
		case "err":
			errs = append(errs, e.Text)
		}
	}
	// Standard error may carry a line of the Go toolchain's own (a coverage
	// build warns that the helper was not built with -cover), so look for
	// the helper's line among them.
	if strings.Join(outs, "|") != "first line|second line" || !strings.Contains("|"+strings.Join(errs, "|")+"|", "|progress|") {
		t.Fatalf("out %q err %q", outs, errs)
	}
	if !strings.Contains(echo.String(), "second line") {
		t.Fatal("output was not echoed")
	}
}

func TestRecordMainWritesAndAppends(t *testing.T) {
	t.Setenv("DEMOREC_HELPER", "1")
	cast := filepath.Join(t.TempDir(), "demo.cast")
	if err := recordMain([]string{"-cast", cast, "-show", "spackle scan", "--", os.Args[0]}); err != nil {
		t.Fatalf("a non-zero exit is still recorded: %v", err)
	}
	if err := recordMain([]string{"-cast", cast, "-append", "--", os.Args[0]}); err != nil {
		t.Fatal(err)
	}
	events, err := readCast(cast)
	if err != nil {
		t.Fatal(err)
	}
	var cmds []Event
	for _, e := range events {
		if e.Kind == "cmd" {
			cmds = append(cmds, e)
		}
	}
	if len(cmds) != 2 || cmds[0].Text != "spackle scan" || cmds[1].T <= cmds[0].T {
		t.Fatalf("commands = %+v", cmds)
	}
	if err := recordMain([]string{"-cast", cast}); err == nil {
		t.Fatal("want an error without a command")
	}
}

func TestParseCast(t *testing.T) {
	if _, err := parseCast([]byte("")); err == nil {
		t.Error("empty cast accepted")
	}
	if _, err := parseCast([]byte(`{"t":0,"k":"what","s":"x"}`)); err == nil {
		t.Error("unknown kind accepted")
	}
	if _, err := parseCast([]byte(`not json`)); err == nil {
		t.Error("bad JSON accepted")
	}
	ev, err := parseCast([]byte("{\"t\":0,\"k\":\"cmd\",\"s\":\"a\"}\n\n{\"t\":1,\"k\":\"out\",\"s\":\"b\"}\n"))
	if err != nil || len(ev) != 2 {
		t.Fatalf("%v %v", ev, err)
	}
}

func TestTimelineShortensLongWaits(t *testing.T) {
	opt := defaultOptions()
	events := []Event{{0, "cmd", "spackle scan ."}, {1, "err", "Mapping"}, {300, "err", "Investigating"}, {300.2, "out", "done"}}
	rows, total := timeline(events, opt)
	if len(rows) != 4 {
		t.Fatalf("rows = %d", len(rows))
	}
	if gap := rows[2].at - rows[1].at; gap > opt.MaxIdle+1e-9 {
		t.Errorf("a five-minute wait is shown as %.2fs", gap)
	}
	if gap := rows[3].at - rows[2].at; gap < 0.19 || gap > 0.21 {
		t.Errorf("a short gap was changed to %.2fs", gap)
	}
	if !rows[0].cmd || rows[0].typeEnd <= rows[0].at || total <= rows[3].at {
		t.Errorf("command typing or total wrong: %+v total %v", rows[0], total)
	}
}

func TestTimelineStaggersABurst(t *testing.T) {
	opt := defaultOptions()
	events := []Event{{0, "cmd", "spackle report latest"}}
	for i := 0; i < 5; i++ {
		events = append(events, Event{2, "out", fmt.Sprintf("line %d", i)})
	}
	rows, _ := timeline(events, opt)
	for i := 2; i < len(rows); i++ {
		if gap := rows[i].at - rows[i-1].at; gap < opt.Stagger-1e-9 {
			t.Fatalf("rows %d and %d appear %.3fs apart; a burst should be paced", i-1, i, gap)
		}
	}
}

func TestElideKeepsHeadedBlocks(t *testing.T) {
	events := []Event{
		{0, "cmd", "spackle scan ."},
		{1, "err", "Investigating 1/2"},
		{2, "out", "Spackle report"},
		{2, "out", "Run summary"},
		{2, "out", "  Run id: x"},
		{2, "out", ""},
		{2, "out", "SPK-1 detail"},
		{2, "out", "  Summary: an indented one is not a heading"},
		{2, "out", "Summary: 1 finding"},
		{3, "cmd", "spackle report"},
		{4, "out", "kept for this command too? no"},
	}
	if got := elide(events, nil); len(got) != len(events) {
		t.Fatal("no headings must change nothing")
	}
	got := elide(events, [][]string{{"Run summary", "Summary:"}, {"nothing"}})
	var texts []string
	for _, e := range got {
		texts = append(texts, e.Kind+":"+e.Text)
	}
	want := "cmd:spackle scan .|err:Investigating 1/2|skip:  ... 1 line left out here ...|out:Run summary|out:  Run id: x|out:|skip:  ... 2 lines left out here ...|out:Summary: 1 finding|cmd:spackle report|skip:  ... 1 line left out here ..."
	if strings.Join(texts, "|") != want {
		t.Fatalf("got\n%s\nwant\n%s", strings.Join(texts, "|"), want)
	}
	if lines(4021) != "4,021 lines" {
		t.Errorf("lines(4021) = %q", lines(4021))
	}
	if s := colorize("  ... 3 lines left out here ...", "skip"); s[0].color != dim {
		t.Error("a left-out marker is not dim")
	}
}

func TestWrapAndColorize(t *testing.T) {
	if got := wrap("abcdefgh", 3); strings.Join(got, "|") != "abc|def|gh" {
		t.Errorf("wrap = %q", got)
	}
	if got := wrap("abc", 3); len(got) != 1 {
		t.Errorf("wrap = %q", got)
	}
	spans := colorize("SPK-0123ABCD [CRITICAL 9.3] confidence demonstrated", "out")
	want := map[string]string{"SPK-0123ABCD": violet, "[CRITICAL 9.3]": crit, "demonstrated": okGreen}
	for _, s := range spans {
		if c, ok := want[s.text]; ok && s.color != c {
			t.Errorf("%q colored %s, want %s", s.text, s.color, c)
		}
		delete(want, s.text)
	}
	if len(want) != 0 {
		t.Errorf("not colored: %v", want)
	}
	if s := colorize("Mapping ./demo", "err"); s[0].color != muted {
		t.Errorf("progress line colored %s", s[0].color)
	}
	if s := colorize("Summary: 3 findings", "out"); s[0].weight != "700" {
		t.Error("summary line not bold")
	}
}

func TestRenderScrollsEscapesAndIsStable(t *testing.T) {
	opt := defaultOptions()
	opt.Rows = 3
	events := []Event{{0, "cmd", "spackle scan <dir> & more"}}
	for i := 0; i < 6; i++ {
		events = append(events, Event{float64(i + 1), "out", fmt.Sprintf("line %d", i)})
	}
	svg := Render(events, opt)
	if svg != Render(events, opt) {
		t.Fatal("rendering is not deterministic")
	}
	if !strings.Contains(svg, "&lt;dir&gt; &amp; more") || strings.Contains(svg, "<dir>") {
		t.Error("text not escaped")
	}
	if !strings.Contains(svg, "translateY(-72.0px)") {
		t.Error("seven rows in a three-row screen should end scrolled by four lines")
	}
	if !strings.Contains(svg, "prefers-reduced-motion") || !strings.Contains(svg, "steps(") {
		t.Error("missing reduced-motion rule or typing animation")
	}
	if !strings.Contains(svg, `aria-label="A terminal recording of: spackle scan &lt;dir&gt; &amp; more"`) {
		t.Error("missing alt text")
	}
}

func TestSnapSurvivesRounding(t *testing.T) {
	// A row's off and on keyframes must land on different percentages even
	// in a long recording, or the row fades in over seconds.
	for _, total := range []float64{30, 120, 600} {
		for _, at := range []float64{1, total / 3, total - 1} {
			if pct(at, total) == pct(at+snap, total) {
				t.Errorf("total %v at %v: on and off keyframes collide at %s", total, at, pct(at, total))
			}
		}
	}
}

func TestRenderMainCheck(t *testing.T) {
	dir := t.TempDir()
	cast := filepath.Join(dir, "c.cast")
	out := filepath.Join(dir, "c.svg")
	if err := os.WriteFile(cast, []byte(`{"t":0,"k":"cmd","s":"spackle"}`+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := renderMain([]string{"-cast", cast, "-out", out, "-check"}); !errors.Is(err, errStale) {
		t.Fatalf("missing SVG: %v", err)
	}
	if err := renderMain([]string{"-cast", cast, "-out", out}); err != nil {
		t.Fatal(err)
	}
	if err := renderMain([]string{"-cast", cast, "-out", out, "-check"}); err != nil {
		t.Fatalf("fresh SVG reported stale: %v", err)
	}
	if err := renderMain([]string{"-out", out}); err == nil {
		t.Fatal("want an error without -cast")
	}
}
