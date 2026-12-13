package cli

import (
	"strings"
	"testing"
)

// --install-deps downloads packages, which offline mode promises not to do.
func TestInstallDepsRefusedOffline(t *testing.T) {
	dir := t.TempDir()
	code, _, stderr := run("scan", dir, "--offline", "--install-deps", "--config", emptyConfig(t))
	if code == ExitOK || !strings.Contains(stderr, "--install-deps") {
		t.Fatalf("code = %d, stderr = %q", code, stderr)
	}
}

// bench results must stay comparable, so bench does not take the flag.
func TestBenchHasNoInstallDepsFlag(t *testing.T) {
	code, _, stderr := run("bench", "--install-deps")
	if code != ExitUsage || !strings.Contains(stderr, "install-deps") {
		t.Fatalf("code = %d, stderr = %q", code, stderr)
	}
}
