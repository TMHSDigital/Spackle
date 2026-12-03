package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The GitHub Action downloads a release archive by name. GoReleaser makes
// that name from a template in .goreleaser.yaml and the Action spells it in
// a shell line of action.yml, so the two can drift apart, and the first to
// notice would be someone whose workflow stops installing Spackle. This
// test pins both sides to the same shape: change one, and it tells you to
// change the other. The "release install" job of the action workflow then
// checks the result against a real release.
func TestActionArchiveNameMatchesTheReleaseTemplate(t *testing.T) {
	root := filepath.Join("..", "..")
	read := func(name string) string {
		t.Helper()
		b, err := os.ReadFile(filepath.Join(root, name))
		if err != nil {
			t.Fatal(err)
		}
		return strings.ReplaceAll(string(b), "\r\n", "\n")
	}
	release := read(".goreleaser.yaml")
	action := read("action.yml")

	for _, want := range []struct{ in, text, why string }{
		{release, "name_template: '{{ .ProjectName }}_{{ .Version }}_{{ .Os }}_{{ .Arch }}'", "the archive name is spackle_<version>_<os>_<arch>"},
		{release, "project_name: spackle", "the archive name starts with the project name"},
		{release, "    formats: [tar.gz]\n", "archives are tar.gz"},
		{release, "      - goos: windows\n        formats: [zip]\n", "the Windows archive is a zip"},
		{release, "name_template: checksums.txt", "the checksum file is checksums.txt"},
		{action, `archive="spackle_${tag#v}_${os}_${arch}.${ext}"`, "the Action builds the same name: version without the v, then os and arch"},
		{action, "Linux) os=linux; ext=tar.gz ;;", "Linux installs the tar.gz"},
		{action, "macOS) os=darwin; ext=tar.gz ;;", "macOS installs the tar.gz"},
		{action, "Windows) os=windows; ext=zip ;;", "Windows installs the zip"},
		{action, `--pattern "${archive}" --pattern checksums.txt`, "the Action downloads the archive and checksums.txt"},
	} {
		if !strings.Contains(want.in, want.text) {
			t.Errorf("%s: %q was not found. .goreleaser.yaml and the install step of action.yml name the release archive together: when one changes, change the other and this test", want.why, want.text)
		}
	}
}
