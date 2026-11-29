package engine

import (
	"os"
	"testing"
)

// TestMain points the user configuration directory, which holds the run
// key (see origin.go), at a temporary directory, so tests never write to the
// real one. macOS has no variable for it; there the key goes to the CI
// runner's home.
func TestMain(m *testing.M) {
	dir, err := os.MkdirTemp("", "spackle-engine-config-")
	if err != nil {
		panic(err)
	}
	_ = os.Setenv("XDG_CONFIG_HOME", dir)
	_ = os.Setenv("AppData", dir)
	code := m.Run()
	_ = os.RemoveAll(dir)
	os.Exit(code)
}
