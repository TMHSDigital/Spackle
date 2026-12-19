package exposure

import (
	"os"
	"path/filepath"
	"testing"
)

// DMARC aggregate reports are written by third-party mail receivers: gzip,
// zip and XML in single-byte encodings, all untrusted (#357).
func FuzzDMARCReport(f *testing.F) {
	for _, name := range []string{"google.xml", "microsoft.xml"} {
		raw, err := os.ReadFile(filepath.Join("testdata", "dmarc", name))
		if err != nil {
			f.Fatal(err)
		}
		f.Add(raw)
	}
	f.Add([]byte("<?xml version=\"1.0\" encoding=\"windows-1252\"?><feedback><report_metadata><org_name>\x80</org_name></report_metadata></feedback>"))
	f.Add([]byte{0x1f, 0x8b, 0x08})
	f.Add([]byte("PK\x03\x04"))
	f.Fuzz(func(_ *testing.T, b []byte) {
		docs, err := readReport(b)
		if err != nil {
			return
		}
		for _, d := range docs {
			_, _ = decodeAggregate(d)
		}
	})
}
