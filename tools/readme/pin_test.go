package main

import (
	"os"
	"path/filepath"
	"regexp"
	"testing"
)

// The README, docs/ci.md and the site show workflow and hook snippets that pin
// a Spackle release. Copied as they stand, they should install the latest
// release, so each pin has to name the newest version in CHANGELOG.md.

var (
	releaseHeading = regexp.MustCompile(`(?m)^## \[(\d+\.\d+\.\d+)\]`)
	// uses: TMHSDigital/Spackle@vX.Y.Z, the Action's version: vX.Y.Z input,
	// the pre-commit rev: vX.Y.Z and the GitLab job's SPACKLE_VERSION:
	// "X.Y.Z" (#336).
	versionPin = regexp.MustCompile(`(?:(?:TMHSDigital/Spackle@|\bversion: |\brev: |ghcr\.io/tmhsdigital/spackle:)v|\bSPACKLE_VERSION: ")(\d+\.\d+\.\d+)\b`)
)

func TestDocsPinTheLatestRelease(t *testing.T) {
	root := filepath.Join("..", "..")
	changelog, err := os.ReadFile(filepath.Join(root, "CHANGELOG.md"))
	if err != nil {
		t.Fatal(err)
	}
	m := releaseHeading.FindSubmatch(changelog)
	if m == nil {
		t.Fatal("CHANGELOG.md has no release heading like ## [1.2.3]")
	}
	latest := string(m[1])

	for _, name := range []string{"README.md", filepath.Join("docs", "ci.md"), filepath.Join("docs", "index.html")} {
		doc, err := os.ReadFile(filepath.Join(root, name))
		if err != nil {
			t.Fatal(err)
		}
		pins := versionPin.FindAllSubmatch(doc, -1)
		if len(pins) == 0 {
			t.Errorf("%s pins no Spackle version; update this test if the snippet moved", name)
		}
		for _, p := range pins {
			if got := string(p[1]); got != latest {
				t.Errorf("%s pins v%s in %q; the latest release in CHANGELOG.md is %s", name, got, p[0], latest)
			}
		}
	}
}

func TestVersionPinPattern(t *testing.T) {
	for in, want := range map[string]string{
		"      - uses: TMHSDigital/Spackle@v0.2.2\n":   "0.2.2",
		"          version: v1.10.0\n":                 "1.10.0",
		"    rev: v0.3.0\n":                            "0.3.0",
		"    SPACKLE_VERSION: \"0.4.0\"\n":             "0.4.0",
		"for example `v0.2.2`":                         "",
		"uses: TMHSDigital/Spackle@<tag>":              "",
		"image: ghcr.io/tmhsdigital/spackle:v0.5.1-ci": "0.5.1",
		"ghcr.io/tmhsdigital/spackle:<tag>":            "",
	} {
		m := versionPin.FindStringSubmatch(in)
		got := ""
		if m != nil {
			got = m[1]
		}
		if got != want {
			t.Errorf("%q: got %q, want %q", in, got, want)
		}
	}
}
