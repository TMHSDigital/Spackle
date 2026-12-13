package browser

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

// fakeExe writes an executable file named name (plus .exe on Windows).
func fakeExe(t *testing.T, dir, name string) string {
	t.Helper()
	if runtime.GOOS == "windows" {
		name += ".exe"
	}
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, []byte("#!/bin/sh\n"), 0o755); err != nil { //nolint:gosec // G306: it has to be executable
		t.Fatal(err)
	}
	return p
}

func TestFindSettings(t *testing.T) {
	if _, err := Find(Off); !errors.Is(err, ErrNotFound) {
		t.Errorf("off: %v, want ErrNotFound", err)
	}
	if _, err := Find("chrome"); err == nil || !strings.Contains(err.Error(), "absolute") {
		t.Errorf("a relative path: %v", err)
	}
	dir := t.TempDir()
	if _, err := Find(filepath.Join(dir, "missing")); err == nil {
		t.Error("a missing file was accepted")
	}
	if _, err := Find(dir); err == nil {
		t.Error("a directory was accepted")
	}
	exe := fakeExe(t, dir, "mybrowser")
	if got, err := Find(exe); err != nil || got != exe {
		t.Errorf("Find(%q) = %q, %v", exe, got, err)
	}
}

func TestFindAutoSearchesPathFirst(t *testing.T) {
	dir := t.TempDir()
	exe := fakeExe(t, dir, "chromium")
	t.Setenv("PATH", dir)
	got, err := Find(Auto)
	if err != nil || !strings.EqualFold(got, exe) {
		t.Fatalf("Find(auto) = %q, %v; want %q", got, err, exe)
	}
}

// TestIntegrationLaunchRealBrowser starts the browser on this machine, if
// there is one, and checks it answers and is gone after Close.
func TestIntegrationLaunchRealBrowser(t *testing.T) {
	if testing.Short() {
		t.Skip("skipped in short mode: this test starts a browser")
	}
	path, err := Find(Auto)
	if err != nil {
		t.Skip(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	b, err := Launch(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	v, err := b.Version(ctx)
	if err != nil || v == "" {
		t.Fatalf("version = %q, %v", v, err)
	}
	profile := b.profile
	b.Close()
	b.Close()
	select {
	case <-b.exited:
	default:
		t.Fatal("the browser process is still running after Close")
	}
	if _, err := os.Stat(profile); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the profile %s was not removed: %v", profile, err)
	}
}
