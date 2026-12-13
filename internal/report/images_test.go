package report

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const tinyPNG = "\x89PNG\r\n\x1a\nrest-of-a-png"

func TestHTMLEmbedsTheScreenshotOfARenderedPage(t *testing.T) {
	runDir := t.TempDir()
	dir := filepath.Join(runDir, "evidence", "browser")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	for name, body := range map[string]string{"01.png": tinyPNG, "02.png": "GIF89a not a png"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	run := fixtureRun()
	f := &run.Findings[0]
	f.Proof.Artifacts = append(f.Proof.Artifacts,
		"evidence/browser/01.png", "evidence/browser/02.png", "evidence/browser/../../secret.png", "evidence/exchanges/X-0001.json")
	LoadImages(runDir, &run)
	if len(run.Images) != 1 || !strings.HasPrefix(run.Images["evidence/browser/01.png"], "data:image/png;base64,") {
		t.Fatalf("images = %v, want only the stored PNG", run.Images)
	}

	out := string(render(t, "html", run))
	if strings.Count(out, "<img ") != 1 || !strings.Contains(out, `<img src="data:image/png;base64,`) {
		t.Fatalf("want one embedded screenshot:\n%s", out)
	}
	if !strings.Contains(out, "<figcaption><code>evidence/browser/01.png</code></figcaption>") {
		t.Error("the screenshot has no caption naming its file")
	}
	// The Markdown report lists the path and embeds nothing.
	md := string(render(t, "markdown", run))
	if strings.Contains(md, "data:image") || !strings.Contains(md, "evidence/browser/01.png") {
		t.Error("the Markdown report should list the screenshot path only")
	}

	// A source that is not a base64 PNG is never put in an img.
	run.Images = map[string]string{"evidence/browser/01.png": "javascript:alert(1)"}
	if out := string(render(t, "html", run)); strings.Contains(out, "<img") || strings.Contains(out, "javascript:") {
		t.Fatal("an unsafe image source reached the page")
	}
	run.Images = map[string]string{"evidence/browser/01.png": "data:image/png;base64,%%%"}
	if out := string(render(t, "html", run)); strings.Contains(out, "<img") {
		t.Fatal("an image source that is not base64 reached the page")
	}
}

func TestLoadImagesRefusesLargeFiles(t *testing.T) {
	runDir := t.TempDir()
	dir := filepath.Join(runDir, "evidence", "browser")
	_ = os.MkdirAll(dir, 0o700)
	big := append([]byte(tinyPNG), bytes.Repeat([]byte{0}, maxImage)...)
	if err := os.WriteFile(filepath.Join(dir, "01.png"), big, 0o600); err != nil {
		t.Fatal(err)
	}
	run := fixtureRun()
	run.Findings[0].Proof.Artifacts = []string{"evidence/browser/01.png", "evidence/browser/09.png"}
	LoadImages(runDir, &run)
	if len(run.Images) != 0 {
		t.Fatalf("a %d byte file or a missing one was embedded", len(big))
	}
}
