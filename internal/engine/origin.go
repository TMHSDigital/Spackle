package engine

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// A run folder can reach the working directory from somewhere else: a
// repository, an archive, a CI artifact. Spackle reads such folders for
// reports, but it runs a stored proof only from a run this user made on
// this machine. Each run gets an origin file holding an HMAC of its id
// under a key kept in the user's configuration directory, outside any
// project; a folder from elsewhere cannot carry a valid one.

const originFile = "origin"

// originKeyPath is where the key lives. The configuration directory is the
// operator's own (%AppData% on Windows, ~/.config or $XDG_CONFIG_HOME on
// Linux, ~/Library/Application Support on macOS).
func originKeyPath() (string, error) {
	dir, err := os.UserConfigDir()
	if err != nil {
		return "", fmt.Errorf("no user configuration directory for the run key: %w", err)
	}
	return filepath.Join(dir, "spackle", "run-key"), nil
}

// originKey returns the key, creating it with owner-only permissions on
// first use.
func originKey() ([]byte, error) {
	p, err := originKeyPath()
	if err != nil {
		return nil, err
	}
	if b, rerr := os.ReadFile(p); rerr == nil { //nolint:gosec // fixed path under the user's config directory
		if k, derr := hex.DecodeString(strings.TrimSpace(string(b))); derr == nil && len(k) == 32 {
			return k, nil
		}
		return nil, fmt.Errorf("the run key %s is not 64 hex digits; delete it and Spackle makes a new one (runs made with the old key can then no longer be verified)", p)
	}
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		return nil, fmt.Errorf("create the run key: %w", err)
	}
	k := make([]byte, 32)
	if _, err := rand.Read(k); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(p, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600) //nolint:gosec // fixed path under the user's config directory
	if err != nil {
		if errors.Is(err, os.ErrExist) {
			return originKey() // another process made it first
		}
		return nil, fmt.Errorf("create the run key: %w", err)
	}
	_, werr := f.WriteString(hex.EncodeToString(k) + "\n")
	if cerr := f.Close(); werr == nil {
		werr = cerr
	}
	if werr != nil {
		return nil, fmt.Errorf("write the run key: %w", werr)
	}
	return k, nil
}

func originMAC(key []byte, runID string) string {
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte("spackle run " + runID))
	return hex.EncodeToString(mac.Sum(nil))
}

// markOrigin writes the origin file of a new run.
func markOrigin(runDir, runID string) error {
	key, err := originKey()
	if err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(runDir, originFile), []byte(originMAC(key, runID)+"\n"), 0o600)
}

// checkOrigin refuses a run folder that was not made by this user on this
// machine.
func checkOrigin(runDir, runID string) error {
	refused := fmt.Errorf("%w: run %s was not made by a scan of this user on this machine (it has no valid origin mark), so its stored proofs are not run. It may have come with the repository or an archive, or it was made before v0.2.1: scan again and verify that run", ErrRefused, runID)
	b, err := os.ReadFile(filepath.Join(runDir, originFile)) //nolint:gosec // inside the run directory
	if err != nil {
		return refused
	}
	key, err := originKey()
	if err != nil {
		return err
	}
	if !hmac.Equal([]byte(strings.TrimSpace(string(b))), []byte(originMAC(key, runID))) {
		return refused
	}
	return nil
}
