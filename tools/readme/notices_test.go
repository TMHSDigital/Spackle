package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// Every third-party module linked into the spackle binary has its notice in
// THIRD_PARTY_NOTICES, which the release archives and the image ship.
func TestThirdPartyNoticesCoverTheBinary(t *testing.T) {
	if _, err := exec.LookPath("go"); err != nil {
		t.Skip("go is not on PATH")
	}
	root := filepath.Join("..", "..")
	cmd := exec.Command("go", "list", "-deps", "-f", "{{if .Module}}{{.Module.Path}} {{.Module.Version}}{{end}}", "./cmd/spackle")
	cmd.Dir = root
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("go list: %v", err)
	}
	notices, err := os.ReadFile(filepath.Join(root, "THIRD_PARTY_NOTICES"))
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for _, line := range strings.Split(strings.TrimSpace(string(out)), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.Fields(line)[0] == "github.com/TMHSDigital/spackle" || seen[line] {
			continue
		}
		seen[line] = true
		if !strings.Contains(string(notices), "\n"+line+"\n") {
			t.Errorf("THIRD_PARTY_NOTICES has no entry for %s", line)
		}
	}
	if len(seen) == 0 {
		t.Fatal("go list named no third-party module")
	}
	for _, f := range []string{"../../.goreleaser.yaml", "../../Dockerfile"} {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(b), "THIRD_PARTY_NOTICES") {
			t.Errorf("%s does not ship THIRD_PARTY_NOTICES", f)
		}
	}
}
