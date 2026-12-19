package ad

import (
	"os"
	"path/filepath"
	"testing"
)

// Active Directory exports (LDIF and BloodHound JSON, UTF-16 included) are
// read as given (#357).
func FuzzLoad(f *testing.F) {
	for _, name := range []string{filepath.Join("ldif", "domain.ldf"), filepath.Join("bloodhound", "20270301_users.json"), filepath.Join("bloodhound", "20270301_groups.json")} {
		raw, err := os.ReadFile(filepath.Join("testdata", name))
		if err != nil {
			f.Fatal(err)
		}
		f.Add(raw)
	}
	f.Add([]byte("\xff\xfed\x00n\x00:\x00"))
	f.Fuzz(func(_ *testing.T, b []byte) { _, _ = loadOne(newDirectory(), b) })
}
