package mailtest

import (
	"encoding/binary"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"unicode/utf16"
)

func utf16Of(s string, big bool) []byte {
	var b []byte
	for _, u := range utf16.Encode([]rune(s)) {
		if big {
			b = binary.BigEndian.AppendUint16(b, u)
		} else {
			b = binary.LittleEndian.AppendUint16(b, u)
		}
	}
	return b
}

func writeRaw(t *testing.T, dir, name string, b []byte) {
	t.Helper()
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, name), b, 0o600); err != nil {
		t.Fatal(err)
	}
}

// A delivered message exported in UTF-16 is read as delivered: a "Unicode
// text" save with a byte order mark, an Outlook .msg (UTF-16LE strings in
// a binary file, no byte order mark, at either alignment), and UTF-16BE.
// A file with no marker of this test is named in the summary.
func TestJudgeReadsUTF16Exports(t *testing.T) {
	inbox := filepath.Join(t.TempDir(), "inbox")
	writeEML(t, inbox, "control.eml", Marker("0a1b2c3d", "control"))
	headers := func(test string) string {
		return "From: x@y.example\r\nX-Spackle-Test: " + Marker("0a1b2c3d", test) + "\r\nSubject: t\r\n\r\nbody\r\n"
	}
	writeRaw(t, inbox, "eicar.txt", append([]byte{0xFF, 0xFE}, utf16Of(headers("eicar-attachment"), false)...))
	// An OLE compound file: a binary header, then a UTF-16LE property
	// stream starting at an odd offset.
	msg := append([]byte{0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1, 0, 0, 0}, utf16Of(headers("eicar-zip"), false)...)
	writeRaw(t, inbox, "eicar-zip.msg", msg)
	msg2 := append([]byte{0xD0, 0xCF, 0x11, 0xE0, 0, 0}, utf16Of(headers("phishing-link"), false)...)
	writeRaw(t, inbox, "phishing.msg", msg2)
	writeRaw(t, inbox, "spoof.txt", append([]byte{0xFE, 0xFF}, utf16Of(headers("spoof-own-domain"), true)...))
	writeRaw(t, inbox, "newsletter.msg", append([]byte{0xD0, 0xCF, 0x11, 0xE0, 0}, utf16Of("Subject: weekly news\r\n", false)...))
	r, err := Judge(manifest(), []string{inbox}, nil)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for _, x := range r.Results {
		got[x.Test] = x.Outcome
	}
	for _, test := range []string{"control", "eicar-attachment", "eicar-zip", "phishing-link", "spoof-own-domain"} {
		if got[test] != Delivered {
			t.Errorf("%s: %s, want delivered", test, got[test])
		}
	}
	if !slices.Equal(r.NoMarker, []string{"newsletter.msg"}) || !strings.Contains(r.Summary, "held no test marker (newsletter.msg)") {
		t.Errorf("no marker %v, summary %q", r.NoMarker, r.Summary)
	}
}
