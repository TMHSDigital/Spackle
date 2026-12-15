package browser

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/TMHSDigital/spackle/internal/dast"
)

// spaShell is a single-page app: the HTML has no links. Its script renders
// the navigation, calls a JSON API on load, and calls another API when the
// Products tab is clicked, changing the route with pushState.
const spaShell = `<!doctype html><html><head><title>shop</title></head><body><div id="app">loading</div>
<script>
const app = document.getElementById("app");
app.innerHTML = '<nav><a href="/about">About</a> <span role="tab" id="tab">Products</span></nav><ul id="list"></ul>';
fetch("/api/search", {method: "POST", headers: {"Content-Type": "application/json"}, body: JSON.stringify({q: "hello", page: 1})});
document.getElementById("tab").addEventListener("click", () => {
  history.pushState({}, "", "/products");
  fetch("/api/products?category=books").then(r => r.json()).then(items => {
    document.getElementById("list").innerHTML = items.map(i => "<li>" + i + "</li>").join("");
  });
});
</script></body></html>`

// spaApp serves the shell for every page path and answers its APIs. It
// records the requests it got.
type spaApp struct {
	mu   sync.Mutex
	seen []string
}

func (a *spaApp) handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		a.mu.Lock()
		a.seen = append(a.seen, r.Method+" "+r.URL.RequestURI()+" "+string(body))
		a.mu.Unlock()
		switch r.URL.Path {
		case "/api/products":
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode([]string{"book: " + r.URL.Query().Get("category")})
		case "/api/search":
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"results":[]}`)
		default:
			w.Header().Set("Content-Type", "text/html")
			_, _ = io.WriteString(w, spaShell)
		}
	})
}

func (a *spaApp) requests() []string {
	a.mu.Lock()
	defer a.mu.Unlock()
	return append([]string(nil), a.seen...)
}

func findDiscovered(found []dast.Discovered, method, p string) *dast.Discovered {
	for i := range found {
		if found[i].Method == method && found[i].URL.Path == p {
			return &found[i]
		}
	}
	return nil
}

// TestIntegrationCrawlFindsWhatTheSPARenders crawls the single-page app and
// checks that the rendered link, the client-side route, the API called on
// load (with its JSON body fields) and the API called after a click are all
// found, then that the baseline probes the API endpoint the raw HTML never
// mentions.
func TestIntegrationCrawlFindsWhatTheSPARenders(t *testing.T) {
	app := &spaApp{}
	srv := httptest.NewServer(app.handler())
	defer srv.Close()
	b := realBrowser(t)
	client := scopedClient(t, srv.URL)
	start, _ := url.Parse(srv.URL + "/")
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()

	res, err := Crawl(ctx, b, client, start, CrawlOptions{MaxPages: 5})
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("pages %d, notes %q", res.Pages, res.Notes)
	for _, d := range res.Discovered {
		t.Logf("found %s %s %v json=%v", d.Method, d.URL, d.Values, d.JSON)
	}
	if findDiscovered(res.Discovered, http.MethodGet, "/about") == nil {
		t.Error("the rendered link /about was not found")
	}
	if findDiscovered(res.Discovered, http.MethodGet, "/products") == nil {
		t.Error("the client-side route /products was not found")
	}
	if d := findDiscovered(res.Discovered, http.MethodGet, "/api/products"); d == nil || d.URL.Query().Get("category") != "books" {
		t.Errorf("the API called after a click was not found with its parameter: %+v", d)
	}
	if d := findDiscovered(res.Discovered, http.MethodPost, "/api/search"); d == nil || !d.JSON || d.Values.Get("q") != "hello" || d.Values.Get("page") != "1" {
		t.Errorf("the JSON API called on load was not found with its body fields: %+v", d)
	}
	if len(res.Shots) == 0 || string(res.Shots[0].PNG[1:4]) != "PNG" || !strings.HasPrefix(res.Shots[0].URL, srv.URL) {
		t.Errorf("no screenshot of the first page: %d shots", len(res.Shots))
	}

	// The raw crawler alone sees only the shell; with what the browser
	// found, the baseline probes the API parameter.
	raw, err := dast.Baseline(ctx, scopedClient(t, srv.URL), start, dast.Options{})
	if err != nil {
		t.Fatal(err)
	}
	for _, ep := range raw.Endpoints {
		if strings.HasPrefix(ep.Path, "/api/") {
			t.Fatalf("the raw crawler found %s, so the fixture does not test rendering", ep.Path)
		}
	}
	before := len(app.requests())
	withBrowser, err := dast.Baseline(ctx, scopedClient(t, srv.URL), start, dast.Options{Discovered: res.Discovered})
	if err != nil {
		t.Fatal(err)
	}
	var ep *dast.Endpoint
	for i := range withBrowser.Endpoints {
		if withBrowser.Endpoints[i].Path == "/api/products" {
			ep = &withBrowser.Endpoints[i]
		}
	}
	if ep == nil || ep.Source != "browser" || strings.Join(ep.Params, ",") != "category" {
		t.Fatalf("the baseline did not take /api/products from the browser: %+v", withBrowser.Endpoints)
	}
	probed := false
	for _, r := range app.requests()[before:] {
		if strings.HasPrefix(r, "GET /api/products?category=") && !strings.HasPrefix(r, "GET /api/products?category=books ") {
			probed = true
		}
	}
	if !probed {
		t.Fatalf("the category parameter was not probed: %q", app.requests()[before:])
	}
}

// menuPage has menu items that delete, close an account and log out;
// three items whose labels name nothing but whose handlers (attached by
// script, so no attribute shows them) delete, post and go to a logout
// page; and a tab that calls an ordinary API.
const menuPage = `<!doctype html><html><body>
<ul role="menu">
<li role="menuitem" onclick="fetch('/api/records/all',{method:'DELETE'})">Delete all records</li>
<li role="menuitem" onclick="fetch('/api/account/close',{method:'POST',headers:{'Content-Type':'application/json'},body:'{&quot;confirm&quot;:true}'})">Close account</li>
<li role="menuitem" id="tidy">Tidy up</li>
<li role="menuitem" id="save">Save view</li>
<li role="menuitem" id="done">Done</li>
</ul>
<a onclick="fetch('/api/session',{method:'DELETE'})">Log out</a>
<span role="tab" onclick="fetch('/api/items?page=2')">Items</span>
<script>
document.getElementById("tidy").addEventListener("click", () => fetch("/api/notes/7", {method: "DELETE"}));
document.getElementById("save").addEventListener("click", () => fetch("/api/views", {method: "POST", headers: {"Content-Type": "application/json"}, body: '{"name":"v"}'}));
document.getElementById("done").addEventListener("click", () => { location.href = "/session/end?logout=1"; });
</script>
</body></html>`

// TestIntegrationCrawlLeavesDestructiveMenuItemsAlone crawls menuPage with
// a scope that allows unsafe methods. Only the tab's API call reaches the
// server.
func TestIntegrationCrawlLeavesDestructiveMenuItemsAlone(t *testing.T) {
	var mu sync.Mutex
	var got []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		got = append(got, r.Method+" "+r.URL.RequestURI())
		mu.Unlock()
		if strings.HasPrefix(r.URL.Path, "/api/") {
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, "{}")
			return
		}
		w.Header().Set("Content-Type", "text/html")
		_, _ = io.WriteString(w, menuPage)
	}))
	defer srv.Close()
	b := realBrowser(t)
	client := scopedClientWith(t, srv.URL, "allow_unsafe_methods = true\n")
	start, _ := url.Parse(srv.URL + "/")
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	res, err := Crawl(ctx, b, client, start, CrawlOptions{MaxPages: 2})
	if err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	sent := strings.Join(got, "\n")
	mu.Unlock()
	t.Logf("server got:\n%s\nnotes %q", sent, res.Notes)
	for _, bad := range []string{"DELETE ", "POST ", "/session/end"} {
		if strings.Contains(sent, bad) {
			t.Errorf("%q reached the server:\n%s", bad, sent)
		}
	}
	if !strings.Contains(sent, "GET /api/items?page=2") {
		t.Errorf("the tab was not clicked:\n%s", sent)
	}
	notes := strings.Join(res.Notes, "\n")
	for _, want := range []string{"did not click 3 element(s)", "state-changing request(s) that a click made", "ends the session or deletes something"} {
		if !strings.Contains(notes, want) {
			t.Errorf("notes lack %q:\n%s", want, notes)
		}
	}
}
