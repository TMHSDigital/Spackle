package cli

import (
	"fmt"
	"strings"
	"testing"

	"github.com/TMHSDigital/spackle/internal/browser"
	"github.com/TMHSDigital/spackle/internal/config"
)

func TestDoctorReportsTheBrowser(t *testing.T) {
	old := findBrowser
	t.Cleanup(func() { findBrowser = old })
	cfg := config.Default()

	asked := ""
	findBrowser = func(setting string) (string, error) {
		asked = setting
		return "/usr/bin/chromium", nil
	}
	if c := browserCheck(cfg); c.status != "ok" || !strings.Contains(c.note, "/usr/bin/chromium") || asked != "auto" {
		t.Fatalf("found: %+v, asked %q", c, asked)
	}
	findBrowser = func(string) (string, error) {
		return "", fmt.Errorf("%w on PATH", browser.ErrNotFound)
	}
	if c := browserCheck(cfg); c.status != "missing" || !strings.Contains(c.note, "raw HTML only") {
		t.Fatalf("missing: %+v", c)
	}
	cfg.Crawl.Browser = "off"
	findBrowser = func(string) (string, error) {
		t.Fatal("the browser was looked up although the crawler is off")
		return "", nil
	}
	if c := browserCheck(cfg); c.status != "off" {
		t.Fatalf("off: %+v", c)
	}
}
