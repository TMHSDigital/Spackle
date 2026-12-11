package textx

import (
	"bytes"
	"testing"
	"unicode/utf16"
)

func utf16Bytes(s string, little bool) []byte {
	var b bytes.Buffer
	if little {
		b.Write([]byte{0xFF, 0xFE})
	} else {
		b.Write([]byte{0xFE, 0xFF})
	}
	for _, u := range utf16.Encode([]rune(s)) {
		if little {
			b.Write([]byte{byte(u), byte(u >> 8)})
		} else {
			b.Write([]byte{byte(u >> 8), byte(u)})
		}
	}
	return b.Bytes()
}

func TestDecodeBOM(t *testing.T) {
	want := "CORP\\jos\u00e9:1104:aad3b435:31d6cfe0:::\r\n"
	for name, in := range map[string][]byte{
		"utf-16le":  utf16Bytes(want, true),
		"utf-16be":  utf16Bytes(want, false),
		"utf-8 bom": append([]byte{0xEF, 0xBB, 0xBF}, want...),
		"plain":     []byte(want),
	} {
		if got := string(DecodeBOM(in)); got != want {
			t.Errorf("%s: %q", name, got)
		}
	}
}
