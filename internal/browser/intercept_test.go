package browser

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/TMHSDigital/spackle/internal/authz"
	"github.com/TMHSDigital/spackle/internal/dast"
)

// realBrowser launches the browser on this machine, or skips.
func realBrowser(t *testing.T) *Browser {
	t.Helper()
	if testing.Short() {
		t.Skip("skipped in short mode: this test starts a browser")
	}
	path, err := Find(Auto)
	if err != nil {
		t.Skip(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	b, err := Launch(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(b.Close)
	return b
}

// scopedClient is a dast client whose scope is the host and port of
// serverURL only.
func scopedClient(t *testing.T, serverURL string) *dast.Client {
	t.Helper()
	return scopedClientWith(t, serverURL, "")
}

// scopedClientWith is scopedClient with more lines in the scope file.
func scopedClientWith(t *testing.T, serverURL, extra string) *dast.Client {
	t.Helper()
	u, err := url.Parse(serverURL)
	if err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(t.TempDir(), "scope.toml")
	if err := os.WriteFile(file, []byte(fmt.Sprintf("hosts = [%q]\nrequests_per_second = 200\nmax_requests = 200\n%s", u.Host, extra)), 0o600); err != nil {
		t.Fatal(err)
	}
	g, err := authz.Gate(u, authz.Options{ScopeFile: file})
	if err != nil {
		t.Fatal(err)
	}
	c, err := dast.NewClient(g, dast.ClientOptions{})
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// TestIntegrationPageRequestsGoThroughTheScopedClient loads a page that
// calls its own API and tries to reach another host by fetch, image, script
// and WebSocket. The in-scope calls are answered through the client and
// recorded; the other host receives nothing.
func TestIntegrationPageRequestsGoThroughTheScopedClient(t *testing.T) {
	var otherHits atomic.Int64
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		otherHits.Add(1)
		_, _ = io.WriteString(w, "leaked")
	}))
	defer other.Close()
	otherHost := strings.TrimPrefix(other.URL, "http://")

	page := `<!doctype html><html><body><ul id="items"></ul><script>
fetch("/api/items?q=books").then(r => r.json()).then(items => {
  for (const it of items) { const li = document.createElement("li"); li.textContent = it; document.getElementById("items").appendChild(li); }
  document.body.dataset.done = "1";
});
fetch("http://OTHER/leak").catch(() => {});
new Image().src = "http://OTHER/pixel.png";
const s = document.createElement("script"); s.src = "http://OTHER/x.js"; document.body.appendChild(s);
try { new WebSocket("ws://OTHER/ws"); } catch (e) {}
</script></body></html>`
	page = strings.ReplaceAll(page, "OTHER", otherHost)
	app := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/":
			w.Header().Set("Content-Type", "text/html")
			_, _ = io.WriteString(w, page)
		case "/api/items":
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `["alpha","beta"]`)
		default:
			http.NotFound(w, r)
		}
	}))
	defer app.Close()

	b := realBrowser(t)
	client := scopedClient(t, app.URL)
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	p, err := b.NewPage(ctx, ClientFetcher(client))
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	if err := p.Navigate(ctx, app.URL+"/", 20*time.Second); err != nil {
		t.Fatal(err)
	}
	var text string
	if err := p.Eval(ctx, `document.body.dataset.done === "1" ? document.getElementById("items").textContent : "not done"`, &text); err != nil {
		t.Fatal(err)
	}
	if text != "alphabeta" {
		t.Fatalf("the page did not render the API response: %q", text)
	}
	// Give a WebSocket or any request that escaped interception time to land.
	time.Sleep(time.Second)
	if n := otherHits.Load(); n != 0 {
		t.Fatalf("the out-of-scope server received %d requests", n)
	}
	var urls []string
	for _, r := range p.Blocked() {
		urls = append(urls, r.URL)
	}
	blocked := strings.Join(urls, " ")
	for _, want := range []string{"/leak", "/pixel.png", "/x.js"} {
		if !strings.Contains(blocked, otherHost+want) {
			t.Errorf("%s was not blocked by the client: blocked = %s", want, blocked)
		}
	}
	var api bool
	for _, ex := range client.Exchanges() {
		if strings.HasSuffix(ex.URL, "/api/items?q=books") && ex.Status == 200 && ex.Note == "requested by a browser page" {
			api = true
		}
		if strings.Contains(ex.URL, otherHost) {
			t.Errorf("an out-of-scope request was recorded as sent: %s", ex.URL)
		}
	}
	if !api {
		t.Errorf("the API call was not recorded: %+v", client.Exchanges())
	}
	var sawAPI bool
	for _, r := range p.Requests() {
		if r.Method == http.MethodGet && strings.HasSuffix(r.URL, "/api/items?q=books") {
			sawAPI = true
		}
	}
	if !sawAPI {
		t.Errorf("the page's requests do not include the API call: %+v", p.Requests())
	}
	shot, err := p.Screenshot(ctx)
	if err != nil || len(shot) < 8 || string(shot[1:4]) != "PNG" {
		t.Fatalf("screenshot: %d bytes, %v", len(shot), err)
	}
}

// TestIntegrationBrowserNetworkingStaysOnTheProxy loads a page that asks
// the browser to gather peer connection candidates from a local UDP
// address the scope does not list. Nothing may arrive there.
func TestIntegrationBrowserNetworkingStaysOnTheProxy(t *testing.T) {
	udp, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = udp.Close() }()
	var datagrams atomic.Int64
	go func() {
		buf := make([]byte, 2048)
		for {
			if _, _, rerr := udp.ReadFrom(buf); rerr != nil {
				return
			}
			datagrams.Add(1)
		}
	}()

	page := `<!doctype html><html><body><script>
const servers = {iceServers: [{urls: "stun:UDPADDR"}]};
const runs = [];
for (const name of ["RTCPeerConnection", "webkitRTCPeerConnection"]) {
  try {
    const PC = window[name];
    if (!PC) continue;
    for (let i = 0; i < 3; i++) {
      const pc = new PC(servers);
      pc.createDataChannel("d" + i);
      runs.push(pc.createOffer().then(o => pc.setLocalDescription(o)).catch(() => {}));
    }
  } catch (e) {}
}
Promise.all(runs).finally(() => { document.body.dataset.done = "1"; });
</script></body></html>`
	page = strings.ReplaceAll(page, "UDPADDR", udp.LocalAddr().String())
	app := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		_, _ = io.WriteString(w, page)
	}))
	defer app.Close()

	b := realBrowser(t)
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	p, err := b.NewPage(ctx, ClientFetcher(scopedClient(t, app.URL)))
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	if err := p.Navigate(ctx, app.URL+"/", 20*time.Second); err != nil {
		t.Fatal(err)
	}
	var done string
	if err := p.Eval(ctx, `document.body.dataset.done || ""`, &done); err != nil {
		t.Fatal(err)
	}
	// Candidate gathering runs in the background for a few seconds.
	time.Sleep(4 * time.Second)
	if n := datagrams.Load(); n != 0 {
		t.Fatalf("%d datagram(s) reached %s, which the scope does not list (page done %q)", n, udp.LocalAddr(), done)
	}
}
