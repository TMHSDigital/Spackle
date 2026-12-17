package seed

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"unicode/utf16"

	"github.com/TMHSDigital/spackle/internal/walk"
)

// A credential in a UTF-16 file (a PowerShell script as Windows saves it)
// is found like one in a UTF-8 file.
func TestSecretInUTF16FileIsFound(t *testing.T) {
	root := t.TempDir()
	b := []byte{0xFF, 0xFE}
	for _, u := range utf16.Encode([]rune("$id = '" + testAWSKeyID + "'\r\n")) {
		b = append(b, byte(u), byte(u>>8))
	}
	if err := os.WriteFile(filepath.Join(root, "deploy.ps1"), b, 0o600); err != nil {
		t.Fatal(err)
	}
	res, err := walk.List(root)
	if err != nil {
		t.Fatal(err)
	}
	leads, err := secretsSeeder{}.Run(context.Background(), root, res.Files)
	if err != nil {
		t.Fatal(err)
	}
	if len(leads) == 0 || leads[0].File != "deploy.ps1" || leads[0].Line != 1 {
		t.Fatalf("leads = %+v, want the access key id in deploy.ps1 at line 1", leads)
	}
}
