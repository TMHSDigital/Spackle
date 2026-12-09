package main

import (
	"fmt"
	"math"
	"regexp"
	"strings"
)

// Palette shared with tools/demosvg, the wordmark and the report HTML.
const (
	bg      = "#1B1714"
	bar     = "#26201B"
	border  = "#3A3029"
	fg      = "#F3EDE4"
	muted   = "#B5A999"
	dim     = "#7F7466"
	accent  = "#FF8A4C"
	violet  = "#C4A1FF"
	crit    = "#FF5D5D"
	medium  = "#F2C14E"
	low     = "#8FB8DE"
	okGreen = "#7BD389"
	mono    = "ui-monospace, SFMono-Regular, 'SF Mono', Menlo, Consolas, 'Liberation Mono', monospace"
	sans    = "ui-sans-serif, -apple-system, 'Segoe UI', Helvetica, Arial, sans-serif"
)

// Options shape the picture and its timing.
type Options struct {
	Title      string
	Cols, Rows int
	// MaxIdle is the longest pause shown between two lines, in seconds.
	MaxIdle float64
	// CharDelay is the time to type one character of a command.
	CharDelay float64
	// Hold is how long the last frame stays before the loop restarts.
	Hold float64
	// Stagger spaces out lines that arrived together, so a burst of output
	// scrolls past at a pace a reader can follow instead of all at once.
	Stagger float64
	// Keep lists, per command, the headings of the standard output blocks to
	// show; the rest of a command's output is left out with a line that says
	// so. The last list serves every later command.
	Keep [][]string
}

func defaultOptions() Options {
	return Options{Title: "spackle", Cols: 104, Rows: 30, MaxIdle: 1.2, CharDelay: 0.035, Hold: 6, Stagger: 0.045}
}

const (
	fontSize   = 13
	charW      = 7.85
	lineH      = 18.0
	padX       = 20.0
	barH       = 30.0
	padTop     = 14.0
	typingCap  = 2.4 // seconds: long commands type faster
	beforeCmd  = 0.9
	afterCmd   = 0.35
	firstDelay = 0.5
)

type span struct{ text, color, weight string }

// row is one line of the picture: a wrapped part of an event's text.
type row struct {
	spans []span
	at    float64 // seconds into the loop when the row appears
	// For a command row: typing runs from at to typeEnd over n characters.
	cmd     bool
	n       int
	typeEnd float64
}

// timeline turns the cast into rows with display times. Real gaps longer
// than MaxIdle are shortened to it, so a model that thought for a minute
// costs the viewer a second.
func timeline(events []Event, opt Options) ([]row, float64) {
	var rows []row
	d := firstDelay
	prev := events[0].T
	for i, e := range events {
		if e.Kind == "cmd" {
			if i > 0 {
				d += beforeCmd
			}
			text := e.Text
			typing := math.Min(float64(len([]rune(text)))*opt.CharDelay, typingCap)
			parts := wrap("$ "+text, opt.Cols)
			for j, p := range parts {
				r := row{at: d, cmd: true, typeEnd: d + typing}
				if j == 0 {
					r.spans = []span{{"$ ", accent, "700"}, {strings.TrimPrefix(p, "$ "), fg, "600"}}
					r.n = len([]rune(p)) - 2
				} else {
					r.spans = []span{{p, fg, "600"}}
					r.n = len([]rune(p))
					r.at = d + typing*float64(j)/float64(len(parts))
				}
				rows = append(rows, r)
			}
			d += typing + afterCmd
			prev = e.T
			continue
		}
		gap := e.T - prev
		if gap < 0 {
			gap = 0
		}
		d += math.Max(math.Min(gap, opt.MaxIdle), opt.Stagger)
		prev = e.T
		for j, p := range wrap(e.Text, opt.Cols) {
			if j > 0 {
				d += opt.Stagger
			}
			rows = append(rows, row{spans: colorize(p, e.Kind), at: d})
		}
	}
	return rows, d + opt.Hold
}

// wrap splits a line at the column width, keeping it whole when it fits.
func wrap(s string, cols int) []string {
	r := []rune(s)
	if len(r) <= cols {
		return []string{s}
	}
	var out []string
	for len(r) > cols {
		out = append(out, string(r[:cols]))
		r = r[cols:]
	}
	return append(out, string(r))
}

var (
	sevRe  = regexp.MustCompile(`\[(CRITICAL|HIGH|MEDIUM|LOW|NONE)\b[^\]]*\]`)
	confRe = regexp.MustCompile(`\b(demonstrated|plausible|reasoned|refuted|verified|fixed|unverified)\b`)
	idRe   = regexp.MustCompile(`\bSPK-[0-9A-F]{8}\b`)
	sevCol = map[string]string{"CRITICAL": crit, "HIGH": accent, "MEDIUM": medium, "LOW": low, "NONE": dim}
	confCo = map[string]string{"demonstrated": okGreen, "verified": okGreen, "fixed": okGreen, "plausible": dim, "reasoned": muted, "refuted": dim, "unverified": medium}
)

// colorize picks colors by fixed rules: progress on standard error is muted;
// severities, finding ids and confidence words in the report are colored the
// way the terminal report and the site color them.
func colorize(s, kind string) []span {
	base, weight := fg, "400"
	switch kind {
	case "err":
		base = muted
	case "skip":
		return []span{{s, dim, "400"}}
	}
	if strings.HasPrefix(strings.TrimSpace(s), "Summary:") {
		weight = "700"
	}
	type mark struct {
		a, b  int
		color string
	}
	var marks []mark
	for _, m := range sevRe.FindAllStringSubmatchIndex(s, -1) {
		marks = append(marks, mark{m[0], m[1], sevCol[s[m[2]:m[3]]]})
	}
	for _, m := range idRe.FindAllStringIndex(s, -1) {
		marks = append(marks, mark{m[0], m[1], violet})
	}
	for _, m := range confRe.FindAllStringIndex(s, -1) {
		marks = append(marks, mark{m[0], m[1], confCo[s[m[0]:m[1]]]})
	}
	// Keep marks in order and drop any that overlap an earlier one.
	for i := 1; i < len(marks); i++ {
		for j := i; j > 0 && marks[j].a < marks[j-1].a; j-- {
			marks[j], marks[j-1] = marks[j-1], marks[j]
		}
	}
	var out []span
	at := 0
	for _, m := range marks {
		if m.a < at {
			continue
		}
		if m.a > at {
			out = append(out, span{s[at:m.a], base, weight})
		}
		out = append(out, span{s[m.a:m.b], m.color, "700"})
		at = m.b
	}
	if at < len(s) || len(out) == 0 {
		out = append(out, span{s[at:], base, weight})
	}
	return out
}

// snap is the time between a keyframe and the next one that changes state at
// once. It must survive the rounding of pct, or the two keyframes land on the
// same percentage and the browser fades between their neighbours instead.
const snap = 0.01

func pct(t, total float64) string { return fmt.Sprintf("%.4f%%", 100*t/total) }

// Render draws the cast as a looping animated SVG terminal. The same cast
// always gives the same bytes.
func Render(events []Event, opt Options) string {
	rows, total := timeline(elide(events, opt.Keep), opt)
	width := padX*2 + float64(opt.Cols)*charW
	screenH := float64(opt.Rows)*lineH + padTop*2
	height := barH + screenH

	var b strings.Builder
	fmt.Fprintf(&b, `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 %.0f %.0f" width="%.0f" height="%.0f" role="img" aria-label="%s">`+"\n",
		width, height, width, height, esc(alt(events)))
	b.WriteString("<style>\n")
	fmt.Fprintf(&b, "text{font:%dpx %s;white-space:pre}\n", fontSize, mono)
	fmt.Fprintf(&b, ".l,.cv,.sc{animation-duration:%.3fs;animation-iteration-count:infinite;animation-timing-function:linear}\n", total)
	b.WriteString(".l{opacity:0}\n")

	// Each row fades in at its time and stays until the loop restarts.
	for i, r := range rows {
		on := pct(r.at, total)
		fmt.Fprintf(&b, "@keyframes l%d{0%%,%s{opacity:0}%s{opacity:1}100%%{opacity:1}}\n", i, on, pct(r.at+snap, total))
		if r.cmd && r.n > 0 {
			// The cover over a command slides right one character at a time,
			// with the cursor on its left edge, then disappears.
			w := float64(r.n) * charW
			fmt.Fprintf(&b, "@keyframes c%d{0%%,%s{transform:translateX(0);opacity:0}%s{transform:translateX(0);opacity:1;animation-timing-function:steps(%d,end)}%s{transform:translateX(%.1fpx);opacity:1}%s{opacity:0}100%%{transform:translateX(%.1fpx);opacity:0}}\n",
				i, on, pct(r.at+snap, total), r.n, pct(r.typeEnd, total), w, pct(math.Min(r.typeEnd+0.4, total), total), w)
		}
	}

	// The screen scrolls when a row appears below the last visible line.
	var steps []string
	top := 0
	steps = append(steps, "0%{transform:translateY(0)}")
	for i, r := range rows {
		if i-top >= opt.Rows {
			nt := i - opt.Rows + 1
			steps = append(steps, fmt.Sprintf("%s{transform:translateY(%.1fpx)}", pct(r.at, total), -float64(top)*lineH))
			steps = append(steps, fmt.Sprintf("%s{transform:translateY(%.1fpx)}", pct(r.at+snap, total), -float64(nt)*lineH))
			top = nt
		}
	}
	steps = append(steps, fmt.Sprintf("100%%{transform:translateY(%.1fpx)}", -float64(top)*lineH))
	fmt.Fprintf(&b, "@keyframes sc{%s}\n.sc{animation-name:sc}\n", strings.Join(steps, ""))
	fmt.Fprintf(&b, "@media (prefers-reduced-motion:reduce){.l{animation:none!important;opacity:1}.cv{display:none}.sc{animation:none!important;transform:translateY(%.1fpx)}}\n", -float64(top)*lineH)
	b.WriteString("</style>\n")

	// Window.
	fmt.Fprintf(&b, `<rect width="%.0f" height="%.0f" rx="10" fill="%s" stroke="%s"/>`+"\n", width, height, bg, border)
	fmt.Fprintf(&b, `<path d="M0 10a10 10 0 0 1 10-10h%.0fa10 10 0 0 1 10 10v%.0fh-%.0fz" fill="%s"/>`+"\n", width-20, barH-10, width, bar)
	for i, c := range []string{"#FF6159", "#FFBD2E", "#28C941"} {
		fmt.Fprintf(&b, `<circle cx="%d" cy="15" r="5.5" fill="%s" opacity="0.85"/>`+"\n", 22+i*18, c)
	}
	fmt.Fprintf(&b, `<text x="%.0f" y="19.5" text-anchor="middle" style="font:600 12px %s;fill:%s">%s</text>`+"\n", width/2, sans, muted, esc(opt.Title))
	fmt.Fprintf(&b, `<clipPath id="screen"><rect x="0" y="%.0f" width="%.0f" height="%.0f"/></clipPath>`+"\n", barH, width, screenH)
	fmt.Fprintf(&b, `<g clip-path="url(#screen)"><g class="sc">`+"\n")
	for i, r := range rows {
		y := barH + padTop + float64(i)*lineH + fontSize
		fmt.Fprintf(&b, `<text class="l" x="%.0f" y="%.1f" style="animation-name:l%d">`, padX, y, i)
		for _, s := range r.spans {
			if s.text == "" {
				continue
			}
			w := ""
			if s.weight != "400" {
				w = fmt.Sprintf(` font-weight="%s"`, s.weight)
			}
			fmt.Fprintf(&b, `<tspan fill="%s"%s>%s</tspan>`, s.color, w, esc(s.text))
		}
		b.WriteString("</text>\n")
		if r.cmd && r.n > 0 {
			x := padX
			if len(r.spans) == 2 {
				x += 2 * charW
			}
			fmt.Fprintf(&b, `<g class="cv" style="animation-name:c%d"><rect x="%.1f" y="%.1f" width="%.1f" height="%.0f" fill="%s"/><rect x="%.1f" y="%.1f" width="%.1f" height="%.0f" fill="%s"/></g>`+"\n",
				i, x, y-fontSize, float64(r.n)*charW+charW, lineH, bg, x, y-fontSize+1, charW*0.7, fontSize+3.0, accent)
		}
	}
	b.WriteString("</g></g>\n</svg>\n")
	return b.String()
}

// alt describes the recording for screen readers: the commands it shows.
func alt(events []Event) string {
	var cmds []string
	for _, e := range events {
		if e.Kind == "cmd" {
			cmds = append(cmds, e.Text)
		}
	}
	return "A terminal recording of: " + strings.Join(cmds, "; then ")
}

func esc(s string) string {
	return strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;", `"`, "&quot;").Replace(s)
}
