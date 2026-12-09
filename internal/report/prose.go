package report

import (
	"html"
	"html/template"
	"strings"
)

// Model-written prose (a proof of concept summary, a flaw description, a
// remediation, the reasoning behind a score) often carries a little
// Markdown. The HTML report renders a small subset of it: paragraphs split
// by blank lines, line breaks inside a paragraph, **bold**, `inline code`,
// and list items that start with "- ", "* " or a number and a dot. Nothing
// else is interpreted: links, images, headings, raw HTML and italics stay
// as written.
//
// The text is escaped first and the subset is applied to the escaped text.
// Every tag in the result is one this file writes, always as a complete
// pair, so nothing the model or the target wrote can add markup. Fields that
// hold code, commands, paths or captured output never come here.

// proseHTML renders s as paragraphs and lists with inline formatting.
func proseHTML(s string) template.HTML {
	var b strings.Builder
	b.Grow(len(s) + len(s)/4 + 16)
	open := ""     // "p", "ul" or "ol": the element being written, if any
	blank := false // a blank line came after the last line written
	closeOpen := func() {
		switch open {
		case "p":
			b.WriteString("</p>")
		case "ul", "ol":
			b.WriteString("</li></" + open + ">")
		}
		open = ""
	}
	for _, line := range strings.Split(html.EscapeString(s), "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			blank = true
			continue
		}
		if kind, rest, ok := listItem(trimmed); ok {
			if open == kind {
				// Another item of the same list, a blank line between
				// items included.
				b.WriteString("</li><li>")
			} else {
				closeOpen()
				b.WriteString("<" + kind + "><li>")
				open = kind
			}
			b.WriteString(inline(rest))
			blank = false
			continue
		}
		switch {
		case open == "p" && !blank:
			b.WriteString("<br>")
		case (open == "ul" || open == "ol") && !blank:
			// A line under an item without a marker continues the item.
			b.WriteString(" ")
		default:
			closeOpen()
			b.WriteString("<p>")
			open = "p"
		}
		b.WriteString(inline(trimmed))
		blank = false
	}
	closeOpen()
	return template.HTML(b.String()) //nolint:gosec // built from escaped text; see the comment above
}

// inlineHTML renders s on one line with bold and inline code, for list
// items and values that are not identifiers.
func inlineHTML(s string) template.HTML {
	return template.HTML(inline(html.EscapeString(s))) //nolint:gosec // built from escaped text; see the comment above
}

// listItem reports whether the escaped, trimmed line is a list item, which
// list it belongs to, and the text after its marker.
func listItem(line string) (kind, rest string, ok bool) {
	if strings.HasPrefix(line, "- ") || strings.HasPrefix(line, "* ") {
		return "ul", strings.TrimSpace(line[2:]), true
	}
	i := 0
	for i < len(line) && i < 9 && line[i] >= '0' && line[i] <= '9' {
		i++
	}
	if i > 0 && strings.HasPrefix(line[i:], ". ") {
		return "ol", strings.TrimSpace(line[i+2:]), true
	}
	return "", "", false
}

// inline applies code spans and then bold to escaped text. A backtick with
// no partner and a ** with no partner stay as written. Nothing inside a code
// span is formatted.
func inline(s string) string {
	if !strings.ContainsAny(s, "`*") {
		return s
	}
	var b strings.Builder
	b.Grow(len(s) + 16)
	for {
		start := strings.IndexByte(s, '`')
		if start < 0 {
			break
		}
		end := strings.IndexByte(s[start+1:], '`')
		if end < 0 {
			break
		}
		end += start + 1
		if end == start+1 {
			// An empty pair is not a code span.
			b.WriteString(bold(s[:end+1]))
			s = s[end+1:]
			continue
		}
		b.WriteString(bold(s[:start]))
		b.WriteString("<code>" + s[start+1:end] + "</code>")
		s = s[end+1:]
	}
	b.WriteString(bold(s))
	return b.String()
}

// bold turns **text** into <strong>text</strong> where text is not empty
// and neither starts nor ends with a space.
func bold(s string) string {
	if !strings.Contains(s, "**") {
		return s
	}
	var b strings.Builder
	b.Grow(len(s) + 16)
	for {
		start := strings.Index(s, "**")
		if start < 0 {
			break
		}
		end := strings.Index(s[start+2:], "**")
		if end < 0 {
			break
		}
		end += start + 2
		inner := s[start+2 : end]
		if inner == "" || inner[0] == ' ' || inner[len(inner)-1] == ' ' {
			// Not a pair: keep the opening marker and look again after it.
			b.WriteString(s[:start+2])
			s = s[start+2:]
			continue
		}
		b.WriteString(s[:start] + "<strong>" + inner + "</strong>")
		s = s[end+2:]
	}
	b.WriteString(s)
	return b.String()
}
