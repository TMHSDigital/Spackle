// Package browser drives a locally installed Chrome, Chromium or Edge over
// the DevTools protocol, for crawling running targets whose pages are built
// by JavaScript (#243).
//
// No browser is bundled. Spackle starts the browser headless with a fresh
// profile and talks to it over the DevTools WebSocket on the loopback
// address the browser itself opens; Spackle opens no listener. Every request
// a page makes is paused by the DevTools Fetch domain and answered by the
// caller (the scope-bound dast client), so the browser never reaches the
// network on its own. See intercept.go.
package browser

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
)

// ErrNotFound reports that no usable browser was found.
var ErrNotFound = errors.New("no Chrome, Chromium or Edge found")

// Setting values for [crawl] browser.
const (
	Auto = "auto"
	Off  = "off"
)

// names are the executables looked up on PATH, in order.
var names = []string{
	"google-chrome", "google-chrome-stable", "chromium", "chromium-browser",
	"chrome", "microsoft-edge", "microsoft-edge-stable", "msedge",
}

// installPaths are the usual install locations that are not on PATH.
func installPaths() []string {
	switch runtime.GOOS {
	case "windows":
		var out []string
		for _, env := range []string{"ProgramFiles", "ProgramFiles(x86)", "LocalAppData"} {
			base := os.Getenv(env)
			if base == "" {
				continue
			}
			out = append(out,
				filepath.Join(base, "Google", "Chrome", "Application", "chrome.exe"),
				filepath.Join(base, "Chromium", "Application", "chrome.exe"),
				filepath.Join(base, "Microsoft", "Edge", "Application", "msedge.exe"),
			)
		}
		return out
	case "darwin":
		var out []string
		for _, app := range []string{
			"Google Chrome.app/Contents/MacOS/Google Chrome",
			"Chromium.app/Contents/MacOS/Chromium",
			"Microsoft Edge.app/Contents/MacOS/Microsoft Edge",
		} {
			out = append(out, filepath.Join("/Applications", app))
			if home, err := os.UserHomeDir(); err == nil {
				out = append(out, filepath.Join(home, "Applications", app))
			}
		}
		return out
	}
	return []string{"/usr/bin/google-chrome", "/usr/bin/chromium", "/usr/bin/chromium-browser", "/snap/bin/chromium", "/usr/bin/microsoft-edge"}
}

// Find returns the browser to use for setting: Auto searches PATH and the
// usual install locations, Off returns ErrNotFound, and anything else is
// the path of a browser executable, which must exist.
func Find(setting string) (string, error) {
	switch setting {
	case Off:
		return "", fmt.Errorf("%w: the browser crawler is off ([crawl] browser = \"off\")", ErrNotFound)
	case "", Auto:
	default:
		if !filepath.IsAbs(setting) {
			return "", fmt.Errorf("browser: %q is not an absolute path. Set [crawl] browser to auto, off or the full path of chrome, chromium or msedge", setting)
		}
		if !executable(setting) {
			return "", fmt.Errorf("browser: %s is not an executable file. Set [crawl] browser to auto, off or the full path of chrome, chromium or msedge", setting)
		}
		return setting, nil
	}
	for _, n := range names {
		if p, err := exec.LookPath(n); err == nil && executable(p) {
			return p, nil
		}
	}
	for _, p := range installPaths() {
		if executable(p) {
			return p, nil
		}
	}
	return "", fmt.Errorf("%w on PATH or in the usual install locations. Install Chrome or Chromium, or set [crawl] browser to its path", ErrNotFound)
}

// executable reports whether p is a regular file this process could run.
func executable(p string) bool {
	info, err := os.Stat(p)
	if err != nil || !info.Mode().IsRegular() {
		return false
	}
	if runtime.GOOS == "windows" {
		return strings.EqualFold(filepath.Ext(p), ".exe")
	}
	return info.Mode().Perm()&0o111 != 0
}
