package engine

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/TMHSDigital/spackle/internal/browser"
	"github.com/TMHSDigital/spackle/internal/finding"
	"github.com/TMHSDigital/spackle/internal/ledger"
)

// spaPage is a shell whose only link and only API call come from script.
const spaPage = `<!doctype html><html><body><div id="app"></div><script>
document.getElementById("app").innerHTML = '<a href="/catalog">Catalog</a>';
fetch("/api/lookup?term=lamp").then(r => r.text()).then(t => { document.body.dataset.done = t; });
</script></body></html>`

func spaServer(t *testing.T) (*httptest.Server, func() []string) {
	t.Helper()
	var mu sync.Mutex
	var seen []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		seen = append(seen, r.Method+" "+r.URL.RequestURI())
		mu.Unlock()
		switch r.URL.Path {
		case "/api/lookup":
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]string{"term": r.URL.Query().Get("term")})
		default:
			w.Header().Set("Content-Type", "text/html")
			_, _ = io.WriteString(w, spaPage)
		}
	}))
	t.Cleanup(srv.Close)
	return srv, func() []string {
		mu.Lock()
		defer mu.Unlock()
		return append([]string(nil), seen...)
	}
}

// Without a browser, or with the crawler off, the scan uses the raw HTML
// crawler and says so.
func TestLiveScanWithoutABrowserFallsBackAndSaysSo(t *testing.T) {
	srv, _ := spaServer(t)
	for setting, want := range map[string]string{
		"off": "The browser crawler is off",
		filepath.Join(t.TempDir(), "no-such-browser"): "cannot be used",
	} {
		o := liveOpts(t, srv.URL)
		o.ScopeFile = scopeFile(t, srv.URL)
		o.Config.Crawl.Browser = setting
		res, err := Run(context.Background(), o)
		if err != nil {
			t.Fatal(err)
		}
		if !containsNote(res.Run.Notes, want) || !containsNote(res.Run.Notes, "raw HTML only") {
			t.Errorf("browser %q: notes = %v", setting, res.Run.Notes)
		}
	}
}

func TestLiveScanBrowserNotFoundNote(t *testing.T) {
	old := findBrowser
	t.Cleanup(func() { findBrowser = old })
	findBrowser = func(string) (string, error) { return "", fmt.Errorf("%w on PATH", browser.ErrNotFound) }
	srv, _ := spaServer(t)
	o := liveOpts(t, srv.URL)
	o.ScopeFile = scopeFile(t, srv.URL)
	o.Config.Crawl.Browser = "auto"
	res, err := Run(context.Background(), o)
	if err != nil {
		t.Fatal(err)
	}
	if !containsNote(res.Run.Notes, "No Chrome, Chromium or Edge was found") {
		t.Fatalf("notes = %v", res.Run.Notes)
	}
}

// TestIntegrationLiveScanRendersTheSPA runs a live scan with the browser
// crawler on a page whose link and API call exist only after rendering.
// The API endpoint is found, probed and recorded, and the page has a
// screenshot in the evidence.
func TestIntegrationLiveScanRendersTheSPA(t *testing.T) {
	// Skipped in -short mode or with no browser, unless SPACKLE_REQUIRE_RUNTIME=1
	// (the CI sandbox job), which turns both into a run or a failure.
	required := os.Getenv("SPACKLE_REQUIRE_RUNTIME") == "1"
	if testing.Short() && !required {
		t.Skip("skipped in short mode: this test starts a browser")
	}
	if path, err := browser.Find(browser.Auto); err != nil {
		if required {
			t.Fatalf("SPACKLE_REQUIRE_RUNTIME=1 but no browser was found: %v", err)
		}
		t.Skip(err)
	} else {
		t.Logf("browser: %s", path)
	}
	srv, seen := spaServer(t)
	o := liveOpts(t, srv.URL)
	o.ScopeFile = scopeFile(t, srv.URL)
	o.Config.Crawl.Browser = "auto"
	res, err := Run(context.Background(), o)
	if err != nil {
		t.Fatal(err)
	}
	if !containsNote(res.Run.Notes, "The browser crawl (") {
		t.Fatalf("notes = %v", res.Run.Notes)
	}
	probed := false
	for _, r := range seen() {
		if strings.HasPrefix(r, "GET /api/lookup?term=") && r != "GET /api/lookup?term=lamp" {
			probed = true
		}
	}
	if !probed {
		t.Fatalf("the API parameter was not probed: %q", seen())
	}
	events, err := ledger.Read(res.RunDir)
	if err != nil {
		t.Fatal(err)
	}
	browserCalls := 0
	for _, e := range events {
		if e.Type != ledger.TypeHTTPExchange {
			continue
		}
		var ex ledger.HTTPExchange
		if err := e.Decode(&ex); err != nil {
			t.Fatal(err)
		}
		if strings.Contains(ex.URL, "/api/lookup?term=lamp") {
			browserCalls++
		}
	}
	if browserCalls == 0 {
		t.Fatal("the call the page made is not in the ledger")
	}
	shots, _ := filepath.Glob(filepath.Join(res.RunDir, "evidence", "browser", "*.png"))
	if len(shots) == 0 {
		t.Fatal("no page screenshot was stored")
	}
	if b, err := os.ReadFile(shots[0]); err != nil || string(b[1:4]) != "PNG" {
		t.Fatalf("screenshot %s: %v", shots[0], err)
	}
	// A finding on the rendered page shows its screenshot in the HTML report.
	withShot := ""
	for _, f := range res.Run.Findings {
		for _, a := range f.Proof.Artifacts {
			if strings.HasPrefix(a, BrowserShotsDir+"/") {
				withShot = f.ID
			}
		}
	}
	if withShot == "" {
		t.Fatalf("no finding cites a page screenshot: %+v", res.Run.Findings)
	}
	html, err := os.ReadFile(filepath.Join(res.RunDir, "reports", "report.html"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(html), `<img src="data:image/png;base64,`) {
		t.Fatal("the HTML report does not show the screenshot")
	}
}

func TestAttachShotMatchesTheFindingsPage(t *testing.T) {
	by := shotsByPath(map[string]string{
		"http://app.test/?b=2":    "evidence/browser/02.png",
		"http://app.test/?a=1":    "evidence/browser/01.png",
		"http://app.test/account": "evidence/browser/03.png",
		"http://app.test":         "evidence/browser/04.png",
		"::not a url":             "evidence/browser/05.png",
	})
	if by["/"] != "evidence/browser/04.png" || by["/account"] != "evidence/browser/03.png" {
		t.Fatalf("by path = %v", by)
	}
	f := finding.Finding{Location: finding.Location{Endpoint: "/account"}}
	attachShot(&f, by)
	attachShot(&f, by)
	if len(f.Proof.Artifacts) != 1 || f.Proof.Artifacts[0] != "evidence/browser/03.png" {
		t.Fatalf("artifacts = %v", f.Proof.Artifacts)
	}
	other := finding.Finding{Location: finding.Location{Endpoint: "/api/x"}}
	attachShot(&other, by)
	code := finding.Finding{Location: finding.Location{File: "app.py"}}
	attachShot(&code, by)
	if len(other.Proof.Artifacts)+len(code.Proof.Artifacts) != 0 {
		t.Fatal("a finding not on a rendered page got a screenshot")
	}
}
