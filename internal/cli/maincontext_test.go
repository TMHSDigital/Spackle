package cli

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// A program that runs the CLI in process can stop a command by cancelling
// the context it passes, as an interrupt stops it on the command line.
func TestMainContextCancelStopsAScan(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "app.py"), []byte("import os\nos.system(input())\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	state := filepath.Join(t.TempDir(), "state")
	cfg := filepath.Join(t.TempDir(), "spackle.toml")
	if err := os.WriteFile(cfg, []byte("state_dir = "+strconvQuote(filepath.ToSlash(state))+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("ANTHROPIC_API_KEY", "")
	t.Setenv("OPENAI_API_KEY", "")

	var out, errb bytes.Buffer
	args := []string{"--json", "scan", dir, "--offline", "--config", cfg}
	if code := MainContext(context.Background(), args, strings.NewReader(""), &out, &errb); code == ExitUsage || code == ExitError {
		t.Fatalf("the scan failed with a live context: %d\n%s\n%s", code, out.String(), errb.String())
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	out.Reset()
	errb.Reset()
	code := MainContext(ctx, args, strings.NewReader(""), &out, &errb)
	// Cancelled before mapping, the run is refused, as an interrupt at
	// that moment refuses it on the command line.
	if code == ExitOK || code == ExitFindings {
		t.Fatalf("a cancelled scan exited %d\n%s", code, out.String())
	}
	if !strings.Contains(out.String(), "context canceled") {
		t.Fatalf("the machine document does not say the scan was cancelled:\n%s", out.String())
	}
}

func strconvQuote(s string) string { return `"` + strings.ReplaceAll(s, `"`, `\"`) + `"` }
