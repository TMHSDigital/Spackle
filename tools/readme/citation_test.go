package main

import (
	"os"
	"path/filepath"
	"regexp"
	"testing"
)

// GitHub's "Cite this repository" reads CITATION.cff, so its version and
// release date must be those of the newest release in CHANGELOG.md (#334).
func TestCitationNamesTheLatestRelease(t *testing.T) {
	root := filepath.Join("..", "..")
	changelog, err := os.ReadFile(filepath.Join(root, "CHANGELOG.md"))
	if err != nil {
		t.Fatal(err)
	}
	m := regexp.MustCompile(`(?m)^## \[(\d+\.\d+\.\d+)\] - (\d{4}-\d{2}-\d{2})`).FindSubmatch(changelog)
	if m == nil {
		t.Fatal("CHANGELOG.md has no release heading like ## [1.2.3] - 2026-01-02")
	}
	cff, err := os.ReadFile(filepath.Join(root, "CITATION.cff"))
	if err != nil {
		t.Fatal(err)
	}
	version := regexp.MustCompile(`(?m)^version: (\S+)$`).FindSubmatch(cff)
	date := regexp.MustCompile(`(?m)^date-released: "(\d{4}-\d{2}-\d{2})"$`).FindSubmatch(cff)
	if version == nil || date == nil {
		t.Fatalf("CITATION.cff has no version or no quoted date-released line")
	}
	if string(version[1]) != string(m[1]) || string(date[1]) != string(m[2]) {
		t.Errorf("CITATION.cff names %s of %s; the latest release in CHANGELOG.md is %s of %s. Update CITATION.cff in the release commit",
			version[1], date[1], m[1], m[2])
	}
}
