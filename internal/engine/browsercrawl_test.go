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
	if testing.Short() {
		t.Skip("skipped in short mode: this test starts a browser")
	}
	if _, err := browser.Find(browser.Auto); err != nil {
		t.Skip(err)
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
}
