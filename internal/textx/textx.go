// Package textx holds small text helpers: bounding a string before it goes
// into a ledger event, a prompt, a report field or an error message, and
// decoding a file that has a byte order mark.
package textx

import (
	"strings"
	"unicode/utf8"
)

// Clip returns s cut to at most maxBytes bytes, with "..." appended when
// anything was cut. The cut never falls inside a UTF-8 sequence, so clipped
// model output or program output stays valid text.
func Clip(s string, maxBytes int) string {
	if len(s) <= maxBytes {
		return s
	}
	return Cut(s, maxBytes) + "..."
}

// Cut returns the longest prefix of s that is at most maxBytes bytes long
// and does not end inside a UTF-8 sequence. It adds nothing: it is for a
// caller that says in its own words that text was cut.
func Cut(s string, maxBytes int) string {
	if len(s) <= maxBytes {
		return s
	}
	if maxBytes < 0 {
		maxBytes = 0
	}
	for maxBytes > 0 && !utf8.RuneStart(s[maxBytes]) {
		maxBytes--
	}
	return s[:maxBytes]
}

// TrimSuffixPeriod wraps err so its message has a single trailing period
// removed, for a caller that appends its own sentence after the wrapped
// error without producing a doubled "..". A message that ends in an
// ellipsis is left as it is, and a nil error stays nil. The returned error
// unwraps to err, so errors.Is and errors.As keep reaching it.
func TrimSuffixPeriod(err error) error {
	if err == nil {
		return nil
	}
	return periodTrimmed{err}
}

type periodTrimmed struct{ err error }

func (p periodTrimmed) Error() string {
	s := p.err.Error()
	if strings.HasSuffix(s, "...") {
		return s
	}
	return strings.TrimSuffix(s, ".")
}

func (p periodTrimmed) Unwrap() error { return p.err }
