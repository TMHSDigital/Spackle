package m365

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/TMHSDigital/spackle/internal/textx"
)

// Tenant exports carry values an attacker controls: user agents, rule and
// display names (#357).
func FuzzLoadExport(f *testing.F) {
	for _, name := range []string{"ual.csv", "signins.json", "audit.json", "inboxrules.csv", "mailboxes.csv"} {
		raw, err := os.ReadFile(filepath.Join("testdata", "hunt", name))
		if err != nil {
			f.Fatal(err)
		}
		f.Add(raw)
	}
	f.Add([]byte{0xff, 0xfe, 'a', 0})
	f.Fuzz(func(_ *testing.T, b []byte) {
		d := &Data{}
		_, _ = d.loadOne(textx.DecodeBOM(b))
	})
}

// ScubaGear results files are imported as stored runs (#357).
func FuzzParseScuba(f *testing.F) {
	raw, err := os.ReadFile(filepath.Join("testdata", "ScubaResults-2.0.0.json"))
	if err != nil {
		f.Fatal(err)
	}
	f.Add(raw)
	f.Add([]byte(`{"Results":{}}`))
	f.Fuzz(func(_ *testing.T, b []byte) { _, _ = ParseScuba(b) })
}
