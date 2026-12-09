package main

import (
	"fmt"
	"strings"
)

// elide keeps a command's standard output only in blocks that start with one
// of that command's headings (headings[i] for the i-th command; the last list
// serves any command after it) and run to the next blank line, and replaces each
// stretch of output it leaves out with one line that says how many lines
// were left out. Standard error (the progress lines) is always kept. With no
// headings the events are returned unchanged.
//
// A scan's terminal report runs to thousands of lines; the recording shows
// its summary blocks and says plainly where the rest was.
func elide(events []Event, headings [][]string) []Event {
	if len(headings) == 0 {
		return events
	}
	var out []Event
	var cur []string
	cmds := 0
	inBlock := false
	skipped := 0
	var skipAt float64
	flush := func() {
		if skipped > 0 {
			out = append(out, Event{T: skipAt, Kind: "skip", Text: fmt.Sprintf("  ... %s left out here ...", lines(skipped))})
			skipped = 0
		}
	}
	for _, e := range events {
		if e.Kind != "out" {
			if e.Kind == "cmd" {
				flush()
				inBlock = false
				cur = headings[min(cmds, len(headings)-1)]
				cmds++
			}
			out = append(out, e)
			continue
		}
		if !inBlock {
			for _, h := range cur {
				// Headings start a line: an indented "Summary:" inside a
				// finding's proof is not the report's summary.
				if strings.HasPrefix(e.Text, h) {
					inBlock = true
					break
				}
			}
		}
		if inBlock {
			flush()
			out = append(out, e)
			if strings.TrimSpace(e.Text) == "" {
				inBlock = false
			}
			continue
		}
		if skipped == 0 {
			skipAt = e.T
		}
		skipped++
	}
	flush()
	return out
}

func lines(n int) string {
	if n == 1 {
		return "1 line"
	}
	s := fmt.Sprint(n)
	if n >= 1000 {
		s = s[:len(s)-3] + "," + s[len(s)-3:]
	}
	return s + " lines"
}
