package dast

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"

	"github.com/TMHSDigital/spackle/internal/seed"
)

// A fake token, built so this file holds no literal one.
var bundleToken = "ghp_" + strings.Repeat("a1B2", 9)

// bundleApp serves a page that loads a script, as a production build does:
// the script names API paths, holds a token, and points to its source map.
func bundleApp(t *testing.T, mapRef string) (*httptest.Server, *pathLog) {
	t.Helper()
	rec := &pathLog{}
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		rec.mu.Lock()
		rec.paths = append(rec.paths, r.URL.Path)
		rec.mu.Unlock()
		switch r.URL.Path {
		case "/":
			w.Header().Set("Content-Type", "text/html")
			_, _ = io.WriteString(w, `<html><head><script src="/static/app.js"></script><script src="https://cdn.elsewhere.test/lib.js"></script></head><body>app</body></html>`)
		case "/static/app.js":
			w.Header().Set("Content-Type", "text/javascript")
			_, _ = io.WriteString(w, `const token="`+bundleToken+`";fetch("/api/v2/reports?limit=5");fetch('/api/logout');const u=`+"`/api/users/${id}`"+`;
//# sourceMappingURL=`+mapRef+"\n")
		case "/static/app.js.map":
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"version":3,"sources":["webpack:///src/app.ts","webpack:///src/auth/session.ts","webpack:///node_modules/x/index.js"],"sourcesContent":["const a = 1","// TODO remove the admin bypass\nexport const s = 2",null],"mappings":"AAAA"}`)
		case "/api/v2/reports":
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"reports":[]}`)
		default:
			http.NotFound(w, r)
		}
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv, rec
}

func leadsByRule(leads []seed.Lead, rule string) []seed.Lead {
	var out []seed.Lead
	for _, l := range leads {
		if l.RuleID == rule {
			out = append(out, l)
		}
	}
	return out
}

func TestBundleCheck(t *testing.T) {
	srv, rec := bundleApp(t, "app.js.map")
	var mu sync.Mutex
	var stored []string
	c := clientFor(t, srv.URL, "", ClientOptions{OnRecord: func(ex Exchange) {
		b, _ := json.Marshal(ex)
		mu.Lock()
		stored = append(stored, string(b))
		mu.Unlock()
	}})
	start, _ := url.Parse(srv.URL + "/")
	res, err := Baseline(context.Background(), c, start, Options{})
	if err != nil {
		t.Fatal(err)
	}

	maps := leadsByRule(res.Leads, "source-map-exposed")
	if len(maps) != 1 || !strings.Contains(maps[0].Detail, "2 file(s) of the 3") || !strings.Contains(maps[0].Detail, "webpack:///src/auth/session.ts") {
		t.Fatalf("source map leads = %+v", maps)
	}
	if strings.Contains(maps[0].Detail, "admin bypass") {
		t.Fatal("the lead holds the content of a source file")
	}

	secrets := leadsByRule(res.Leads, "bundle-secret")
	if len(secrets) != 1 || secrets[0].Class != "hardcoded-secret" || secrets[0].Endpoint != "/static/app.js" {
		t.Fatalf("secret leads = %+v", secrets)
	}
	all, _ := json.Marshal(res.Leads)
	if strings.Contains(string(all), bundleToken) {
		t.Fatal("a lead holds the token")
	}
	for _, s := range stored {
		if strings.Contains(s, bundleToken) {
			t.Fatal("a recorded exchange holds the token")
		}
	}

	// The API path the script names joined the crawl, with its origin; the
	// logout path and the template literal did not.
	var bundled []string
	for _, e := range res.Endpoints {
		if e.Source == "bundle" {
			bundled = append(bundled, e.Path)
		}
	}
	if strings.Join(bundled, ",") != "/api/v2/reports" {
		t.Fatalf("bundle endpoints = %v", bundled)
	}
	if !rec.saw("/api/v2/reports") {
		t.Fatal("the path from the script was not fetched")
	}
	if rec.saw("/api/logout") {
		t.Fatal("a logout path from the script was fetched")
	}
	notes := strings.Join(res.Notes, "\n")
	if !strings.Contains(notes, "The bundle check read 1 script(s)") || !strings.Contains(notes, "1 script(s) outside the scope were not fetched") {
		t.Fatalf("notes:\n%s", notes)
	}
}

// A source map outside the scope is not fetched.
func TestBundleSourceMapOffScopeIsNotFetched(t *testing.T) {
	srv, _ := bundleApp(t, "https://maps.elsewhere.test/app.js.map")
	var hosts []string
	c := clientFor(t, srv.URL, "", ClientOptions{OnRecord: func(ex Exchange) {
		u, _ := url.Parse(ex.URL)
		hosts = append(hosts, u.Host)
	}})
	start, _ := url.Parse(srv.URL + "/")
	res, err := Baseline(context.Background(), c, start, Options{})
	if err != nil {
		t.Fatal(err)
	}
	for _, h := range hosts {
		if strings.Contains(h, "elsewhere") {
			t.Fatalf("a request went to %s", h)
		}
	}
	if len(leadsByRule(res.Leads, "source-map-exposed")) != 0 {
		t.Fatal("a source map lead without the map")
	}
	if !strings.Contains(strings.Join(res.Notes, "\n"), "1 source map(s) outside the scope were not fetched") {
		t.Fatalf("notes = %q", res.Notes)
	}
}

func TestReadSourceMap(t *testing.T) {
	sources, n, ok := readSourceMap([]byte(`{"sources":["a.ts","b.ts"],"sourcesContent":[null,""]}`))
	if !ok || n != 0 || len(sources) != 2 {
		t.Fatalf("no content: %v %d %v", sources, n, ok)
	}
	// Cut at the read limit: the sources are read, the content is known to
	// be there.
	sources, n, ok = readSourceMap([]byte(`{"version":3,"sources":["a.ts","b.ts"],"sourcesContent":["const x = 1;\nexport def`))
	if !ok || n != -1 || len(sources) != 2 {
		t.Fatalf("cut: %v %d %v", sources, n, ok)
	}
	if _, _, ok := readSourceMap([]byte("not json")); ok {
		t.Fatal("not a map")
	}
	b, ok := dataURI("data:application/json;base64," + base64.StdEncoding.EncodeToString([]byte(`{"sources":["x"]}`)))
	if !ok || string(b) != `{"sources":["x"]}` {
		t.Fatalf("data URI = %q %v", b, ok)
	}
}

// A script only the browser saw (one another script added) is read too.
func TestBundleCheckReadsScriptsTheBrowserSaw(t *testing.T) {
	srv, _ := bundleApp(t, "app.js.map")
	c := clientFor(t, srv.URL, "", ClientOptions{})
	start, _ := url.Parse(srv.URL + "/about")
	script, _ := url.Parse(srv.URL + "/static/app.js")
	res, err := Baseline(context.Background(), c, start, Options{Discovered: []Discovered{{Method: http.MethodGet, URL: script}}})
	if err != nil {
		t.Fatal(err)
	}
	if len(leadsByRule(res.Leads, "source-map-exposed")) != 1 || len(leadsByRule(res.Leads, "bundle-secret")) != 1 {
		t.Fatalf("leads = %+v", res.Leads)
	}
}
