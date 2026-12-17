package walk

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"unicode/utf16"
)

func utf16File(s string, bigEndian bool) []byte {
	out := []byte{0xFF, 0xFE}
	if bigEndian {
		out = []byte{0xFE, 0xFF}
	}
	for _, u := range utf16.Encode([]rune(s)) {
		if bigEndian {
			out = append(out, byte(u>>8), byte(u))
		} else {
			out = append(out, byte(u), byte(u>>8))
		}
	}
	return out
}

// Windows saves PowerShell scripts, .reg exports and some configuration as
// UTF-16 with a byte order mark. Such a file has a NUL in every ASCII
// character, but it is text: it is listed and read decoded, with LF line
// endings. A file with NULs and no such mark is still binary.
func TestUTF16FilesAreListedAndReadAsText(t *testing.T) {
	root := t.TempDir()
	src := "$k = 'x'\r\nInvoke-Expression $k\r\n"
	for name, b := range map[string][]byte{
		"le.ps1":  utf16File(src, false),
		"be.ps1":  utf16File(src, true),
		"bin.dat": {0x89, 'P', 'N', 'G', 0, 0, 0, 0x0d},
	} {
		if err := os.WriteFile(filepath.Join(root, name), b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	res, err := List(root)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, f := range res.Files {
		got = append(got, f.Rel)
	}
	if strings.Join(got, ",") != "be.ps1,le.ps1" {
		t.Fatalf("listed %v, want the two UTF-16 files and not the binary one", got)
	}
	for _, f := range res.Files {
		text, err := ReadText(f.Abs)
		if err != nil || text != "$k = 'x'\nInvoke-Expression $k\n" {
			t.Errorf("%s read as %q (%v)", f.Rel, text, err)
		}
	}
}
