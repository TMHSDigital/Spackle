package textx

import (
	"unicode/utf16"
	"unicode/utf8"
)

// HasUTF16BOM reports whether b starts with a UTF-16 byte order mark, little
// or big endian.
func HasUTF16BOM(b []byte) bool {
	return len(b) >= 2 && (b[0] == 0xFF && b[1] == 0xFE || b[0] == 0xFE && b[1] == 0xFF)
}

// DecodeBOM returns b as UTF-8 text: UTF-16 with a byte order mark (little
// or big endian, as Windows PowerShell 5.1 writes with > and Out-File) is
// decoded, and a UTF-8 byte order mark is dropped. Anything else is
// returned as it is.
func DecodeBOM(b []byte) []byte {
	switch {
	case len(b) >= 3 && b[0] == 0xEF && b[1] == 0xBB && b[2] == 0xBF:
		return b[3:]
	case HasUTF16BOM(b):
		le := b[0] == 0xFF
		u := make([]uint16, 0, len(b)/2)
		for i := 2; i+1 < len(b); i += 2 {
			if le {
				u = append(u, uint16(b[i])|uint16(b[i+1])<<8)
			} else {
				u = append(u, uint16(b[i])<<8|uint16(b[i+1]))
			}
		}
		out := make([]byte, 0, len(u))
		for _, r := range utf16.Decode(u) {
			out = utf8.AppendRune(out, r)
		}
		return out
	}
	return b
}
