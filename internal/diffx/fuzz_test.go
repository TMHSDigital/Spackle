package diffx

import (
	"fmt"
	"strings"
	"testing"
)

// FuzzUnified checks that the computed diff turns before into after when
// it is applied, for LF and CRLF text, with and without a last newline,
// and that Stat counts exactly its changed lines (#203).
func FuzzUnified(f *testing.F) {
	for _, s := range [][2]string{
		{"", "a\n"},
		{"a\n", ""},
		{"a\nb\nc\n", "a\nB\nc\n"},
		{"a\r\nb\r\n", "a\r\nb\r\nc\r\n"},
		{"x", "x\n"},
		{"x\n", "x"},
		{"-- one\n-- two\nSELECT 1;\n", "SELECT 1;\n"},
		{"x\n", "x\n++i;\n"},
		{"1\n2\n3\n4\n5\n6\n7\n8\n9\n10\n", "1\n2\nthree\n4\n5\n6\n7\n8\nnine\n10\n"},
		{"\n\n\n", "\n"},
	} {
		f.Add(s[0], s[1])
	}
	f.Fuzz(func(t *testing.T, before, after string) {
		if len(before) > 4096 || len(after) > 4096 || strings.Contains(before+after, "\x00no-eol") {
			return // keep each run fast; the marker is the diff's own sentinel
		}
		for _, edit := range []bool{false, true} {
			d := unified("f.txt", before, after, edit)
			if before == after {
				if d != "" {
					t.Fatalf("equal contents gave a diff:\n%s", d)
				}
				continue
			}
			got, err := applyUnified(before, d)
			if err != nil {
				t.Fatalf("the diff does not apply (%v):\nbefore %q\nafter  %q\n%s", err, before, after, d)
			}
			if got != after {
				t.Fatalf("applying the diff gives %q, want %q:\n%s", got, after, d)
			}
			added, removed := Stat(d)
			wantAdded, wantRemoved := bodyCounts(d)
			if added != wantAdded || removed != wantRemoved {
				t.Fatalf("Stat = (%d, %d), want (%d, %d):\n%s", added, removed, wantAdded, wantRemoved, d)
			}
		}
	})
}

// bodyCounts counts the + and - lines inside the hunks of a one-file diff.
func bodyCounts(d string) (added, removed int) {
	inHunk := false
	for _, l := range strings.Split(d, "\n") {
		switch {
		case strings.HasPrefix(l, "@@ "):
			inHunk = true
		case inHunk && strings.HasPrefix(l, "+"):
			added++
		case inHunk && strings.HasPrefix(l, "-"):
			removed++
		}
	}
	return added, removed
}

// applyUnified applies a one-file unified diff, as Unified writes one, to
// before. It checks every context and removed line against before.
func applyUnified(before, d string) (string, error) {
	old, oldNoEOL := splitLines(before)
	lines := strings.Split(strings.TrimSuffix(d, "\n"), "\n")
	i := 0
	for i < len(lines) && !strings.HasPrefix(lines[i], "@@ ") {
		i++
	}
	var out []string
	newNoEOL := false
	pos := 0
	last := byte(0)
	for i < len(lines) {
		var aStart, aLen, bStart, bLen int
		if _, err := fmt.Sscanf(lines[i], "@@ -%d,%d +%d,%d @@", &aStart, &aLen, &bStart, &bLen); err != nil {
			return "", fmt.Errorf("hunk header %q: %w", lines[i], err)
		}
		start := aStart - 1
		if aLen == 0 {
			start = aStart
		}
		if start < pos || start > len(old) {
			return "", fmt.Errorf("hunk %q starts at %d, before %d or past the end", lines[i], start, pos)
		}
		out = append(out, old[pos:start]...)
		pos = start
		for i++; i < len(lines) && !strings.HasPrefix(lines[i], "@@ "); i++ {
			l := lines[i]
			if l == "" {
				return "", fmt.Errorf("empty line in a hunk")
			}
			switch l[0] {
			case ' ', '-':
				if pos >= len(old) || old[pos] != l[1:] {
					return "", fmt.Errorf("line %q does not match the old line %d", l, pos+1)
				}
				pos++
				if l[0] == ' ' {
					out = append(out, l[1:])
				}
			case '+':
				out = append(out, l[1:])
			case '\\':
				if last == ' ' || last == '+' {
					newNoEOL = true
				}
			default:
				return "", fmt.Errorf("unexpected line %q", l)
			}
			last = l[0]
		}
	}
	if pos < len(old) {
		out = append(out, old[pos:]...)
		newNoEOL = oldNoEOL
	}
	if len(out) == 0 {
		return "", nil
	}
	s := strings.Join(out, "\n")
	if !newNoEOL {
		s += "\n"
	}
	return s, nil
}
