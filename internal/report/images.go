package report

import (
	"bytes"
	"encoding/base64"
	"html/template"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

// ScreenshotPrefix starts the artifact path of every page screenshot the
// browser crawler stores.
const ScreenshotPrefix = "evidence/browser/"

// maxImage bounds one screenshot embedded in the HTML report.
const maxImage = 4 << 20

var pngSignature = []byte("\x89PNG\r\n\x1a\n")

// screenshotName is the only form of screenshot path that is read.
var screenshotName = regexp.MustCompile(`^evidence/browser/[0-9]{2,4}\.png$`)

// LoadImages reads the page screenshots the findings of run cite from
// runDir, for the HTML report to embed. A path that is not a stored
// screenshot, a file that is missing, too large or not a PNG is left out;
// the report then lists the path only.
func LoadImages(runDir string, run *Run) {
	if runDir == "" {
		return
	}
	for _, f := range run.Findings {
		for _, a := range f.Proof.Artifacts {
			if !screenshotName.MatchString(a) {
				continue
			}
			if _, done := run.Images[a]; done {
				continue
			}
			b, err := os.ReadFile(filepath.Join(runDir, filepath.FromSlash(a))) //nolint:gosec // G304: a fixed-form path inside the run directory
			if err != nil || len(b) > maxImage || !bytes.HasPrefix(b, pngSignature) {
				continue
			}
			if run.Images == nil {
				run.Images = map[string]string{}
			}
			run.Images[a] = "data:image/png;base64," + base64.StdEncoding.EncodeToString(b)
		}
	}
}

// pngData returns src as a URL the HTML template may put in an img src:
// only a base64 PNG data URL is passed, anything else is dropped.
func pngData(src string) template.URL {
	rest, ok := strings.CutPrefix(src, "data:image/png;base64,")
	if !ok || rest == "" {
		return ""
	}
	if _, err := base64.StdEncoding.DecodeString(rest); err != nil {
		return ""
	}
	return template.URL(src) //nolint:gosec // G203: a base64 PNG checked above, made by LoadImages
}
