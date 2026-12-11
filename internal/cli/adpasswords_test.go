package cli

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

var hex32 = regexp.MustCompile(`(?i)[0-9a-f]{32}`)

// The audit refuses without the consent record, and writes nothing then.
func TestADPasswordsNeedsConsent(t *testing.T) {
	cfg, state := stateConfig(t, "none")
	export := filepath.Join("..", "pwaudit", "testdata", "sample.txt")
	for _, args := range [][]string{
		{"--domain", "corp.example.test", "--authorization-date", "2026-01-01"},
		{"--authorized-by", "Pat", "--domain", "corp.example.test"},
		{"--authorized-by", "Pat", "--authorization-date", "2026-01-01"},
	} {
		code, _, stderr := run(append([]string{"ad", "passwords", export, "--config", cfg}, args...)...)
		if code != ExitUsage || !strings.Contains(stderr, "consent record") {
			t.Errorf("%v: exit %d\n%s", args, code, stderr)
		}
	}
	if _, err := os.Stat(filepath.Join(state, "password-audits")); !os.IsNotExist(err) {
		t.Errorf("a refused audit wrote: %v", err)
	}
}

// No hash reaches the report, standard output, or anything under the state
// directory; the consent record is kept.
func TestADPasswordsWritesNoHash(t *testing.T) {
	cfg, state := stateConfig(t, "none")
	out := filepath.Join(t.TempDir(), "audit.md")
	export := filepath.Join("..", "pwaudit", "testdata", "sample.txt")
	code, stdout, stderr := run("ad", "passwords", export, "--config", cfg, "--out", out,
		"--authorized-by", "Pat Example", "--authorization-date", "2026-01-01", "--domain", "corp.example.test")
	if code != ExitOK {
		t.Fatalf("exit %d\n%s", code, stderr)
	}
	body, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(body), "| Empty password | 1 |") || !strings.Contains(string(body), "`lee`, `pat`") {
		t.Errorf("report:\n%s", body)
	}
	texts := map[string]string{"stdout": stdout, "stderr": stderr, "report": string(body)}
	records := 0
	err = filepath.WalkDir(state, func(p string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		b, rerr := os.ReadFile(p)
		if strings.HasSuffix(p, "consent.json") {
			records++
			if !strings.Contains(string(b), "Pat Example") {
				t.Errorf("consent record: %s", b)
			}
		}
		texts[p] = string(b)
		return rerr
	})
	if err != nil {
		t.Fatal(err)
	}
	if records != 1 {
		t.Errorf("%d consent records", records)
	}
	for name, s := range texts {
		if m := hex32.FindString(s); m != "" {
			t.Errorf("%s holds a hash-like value %s", name, m)
		}
	}
}
