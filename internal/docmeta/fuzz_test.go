package docmeta

import "testing"

// Documents come from public archives for a domain: untrusted bytes (#357).
func FuzzExtract(f *testing.F) {
	f.Add([]byte("%PDF-1.4 /Author (a\\(b) /Producer <FEFF0041>"))
	f.Add([]byte("PK\x03\x04"))
	f.Add([]byte(""))
	f.Fuzz(func(_ *testing.T, b []byte) { _, _ = Extract(b) })
}
