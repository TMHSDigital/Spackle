package engine

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"sort"

	"github.com/TMHSDigital/spackle/internal/browser"
	"github.com/TMHSDigital/spackle/internal/config"
	"github.com/TMHSDigital/spackle/internal/dast"
	"github.com/TMHSDigital/spackle/internal/finding"
	"github.com/TMHSDigital/spackle/internal/report"
	"github.com/TMHSDigital/spackle/internal/textx"
)

// BrowserShotsDir is where the browser crawl's page screenshots are stored,
// relative to the run directory.
const BrowserShotsDir = "evidence/browser"

// findBrowser locates the browser. Tests replace it.
var findBrowser = browser.Find

// browserCrawl renders the running target in a local browser, when one is
// found and [crawl] browser is not off, and returns the endpoints the
// pages showed and called, for the baseline to probe. Every request the
// browser makes goes through client. Without a browser the baseline's own
// crawler reads raw HTML, and the notes say so. Page screenshots are written
// under the run's evidence folder; shots maps each page URL to its file,
// relative to the run directory.
func browserCrawl(ctx context.Context, cfg config.Config, client *dast.Client, start *url.URL, runDir string, progress io.Writer) (found []dast.Discovered, notes []string, shots map[string]string) {
	const fallback = "the crawl read raw HTML only, so links and API calls that JavaScript renders were not discovered"
	if cfg.Crawl.Browser == browser.Off {
		return nil, []string{"The browser crawler is off ([crawl] browser = \"off\"): " + fallback + "."}, nil
	}
	path, err := findBrowser(cfg.Crawl.Browser)
	if err != nil {
		if errors.Is(err, browser.ErrNotFound) {
			return nil, []string{"No Chrome, Chromium or Edge was found: " + fallback + ". Install one, or set [crawl] browser to its path."}, nil
		}
		return nil, []string{"The browser in [crawl] browser cannot be used (" + textx.Clip(err.Error(), 200) + "): " + fallback + "."}, nil
	}
	progressf(progress, "Rendering %s in a headless browser", start.Host)
	b, err := browser.Launch(ctx, path)
	if err != nil {
		return nil, []string{"The browser could not be started (" + textx.Clip(err.Error(), 300) + "): " + fallback + "."}, nil
	}
	defer b.Close()
	res, err := browser.Crawl(ctx, b, client, start, browser.CrawlOptions{})
	if err != nil {
		return nil, []string{"The browser crawl failed (" + textx.Clip(err.Error(), 300) + "): " + fallback + "."}, nil
	}
	notes = append(notes, fmt.Sprintf("The browser crawl (%s) rendered %d page(s) and found %d endpoint(s) in what they showed and called.", filepath.Base(path), res.Pages, len(res.Discovered)))
	notes = append(notes, res.Notes...)
	shots, err = saveShots(runDir, res.Shots)
	if err != nil {
		notes = append(notes, "The page screenshots could not be stored: "+textx.Clip(err.Error(), 200))
	}
	return res.Discovered, notes, shots
}

// shotsByPath indexes the page screenshots by URL path. When two pages
// share a path (another query), the one whose URL sorts first is used, so
// the choice does not depend on map order.
func shotsByPath(shots map[string]string) map[string]string {
	urls := make([]string, 0, len(shots))
	for u := range shots {
		urls = append(urls, u)
	}
	sort.Strings(urls)
	out := map[string]string{}
	for _, raw := range urls {
		u, err := url.Parse(raw)
		if err != nil {
			continue
		}
		p := u.EscapedPath()
		if p == "" {
			p = "/"
		}
		if _, ok := out[p]; !ok {
			out[p] = shots[raw]
		}
	}
	return out
}

// attachShot adds the screenshot of the rendered page a running-target
// finding is on to its proof artifacts, for the HTML report to show.
func attachShot(f *finding.Finding, byPath map[string]string) {
	p := f.Location.Endpoint
	if p == "" || len(byPath) == 0 {
		return
	}
	if u, err := url.Parse(p); err == nil && u.Path != "" {
		p = u.EscapedPath()
	}
	if shot, ok := byPath[p]; ok && !slices.Contains(f.Proof.Artifacts, shot) {
		f.Proof.Artifacts = append(f.Proof.Artifacts, shot)
	}
}

// saveShots writes the page screenshots as evidence/browser/NN.png and maps
// each page URL to its file. A page shown twice keeps its first shot.
func saveShots(runDir string, shots []browser.Shot) (map[string]string, error) {
	if len(shots) == 0 || runDir == "" {
		return nil, nil
	}
	dir := filepath.Join(report.EvidenceDir(runDir), "browser")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	out := map[string]string{}
	for i, s := range shots {
		if _, dup := out[s.URL]; dup {
			continue
		}
		name := fmt.Sprintf("%02d.png", i+1)
		if err := os.WriteFile(filepath.Join(dir, name), s.PNG, 0o600); err != nil {
			return out, err
		}
		out[s.URL] = BrowserShotsDir + "/" + name
	}
	return out, nil
}
