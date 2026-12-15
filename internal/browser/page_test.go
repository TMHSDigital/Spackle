package browser

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// scripted is a fake browser behind the fake DevTools server: it answers
// the commands a Page sends and, on Page.navigate, pauses the requests in
// paused and fires the load event. It records what the page answered.
type scripted struct {
	mu      sync.Mutex
	paused  []map[string]any
	answers map[string]map[string]any // requestId -> the command that answered it
	evalVal any
	// evalFn, when set, answers Runtime.evaluate from the expression.
	evalFn func(expr string) any
	navErr string
	// clickPaused are paused after an expression that clicks the first
	// element.
	clickPaused []map[string]any
	// newDocScripts holds the sources given to
	// Page.addScriptToEvaluateOnNewDocument.
	newDocScripts []string
}

func (s *scripted) answered(id string) map[string]any {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.answers[id]
}

func (s *scripted) serve(c *serverConn) {
	send := func(v any) {
		b, _ := json.Marshal(v)
		_ = c.write(opText, b, true)
	}
	for {
		_, p, err := c.read()
		if err != nil {
			return
		}
		var m struct {
			ID        int64          `json:"id"`
			Method    string         `json:"method"`
			SessionID string         `json:"sessionId"`
			Params    map[string]any `json:"params"`
		}
		_ = json.Unmarshal(p, &m)
		result := map[string]any{}
		switch m.Method {
		case "Target.createTarget":
			result["targetId"] = "T1"
		case "Target.attachToTarget":
			result["sessionId"] = "S1"
		case "Runtime.evaluate":
			v := s.evalVal
			if s.evalFn != nil {
				expr, _ := m.Params["expression"].(string)
				v = s.evalFn(expr)
			}
			result["result"] = map[string]any{"value": v}
		case "Page.addScriptToEvaluateOnNewDocument":
			src, _ := m.Params["source"].(string)
			s.mu.Lock()
			s.newDocScripts = append(s.newDocScripts, src)
			s.mu.Unlock()
			result["identifier"] = "1"
		case "Page.captureScreenshot":
			result["data"] = base64.StdEncoding.EncodeToString([]byte("\x89PNG fake"))
		case "Page.navigate":
			s.mu.Lock()
			result["errorText"] = s.navErr
			s.mu.Unlock()
		case "Fetch.fulfillRequest", "Fetch.failRequest", "Fetch.continueRequest":
			s.mu.Lock()
			if s.answers == nil {
				s.answers = map[string]map[string]any{}
			}
			cp := map[string]any{"method": m.Method}
			for k, v := range m.Params {
				cp[k] = v
			}
			s.answers[m.Params["requestId"].(string)] = cp
			s.mu.Unlock()
		}
		send(map[string]any{"id": m.ID, "result": result})
		if expr, _ := m.Params["expression"].(string); m.Method == "Runtime.evaluate" && strings.Contains(expr, ".click()") && strings.HasSuffix(strings.TrimSpace(expr), "(0)") {
			for _, ev := range s.clickPaused {
				send(map[string]any{"method": "Fetch.requestPaused", "sessionId": "S1", "params": ev})
			}
		}
		s.mu.Lock()
		navOK := s.navErr == ""
		s.mu.Unlock()
		if m.Method == "Page.navigate" && navOK {
			for _, ev := range s.paused {
				send(map[string]any{"method": "Fetch.requestPaused", "sessionId": "S1", "params": ev})
			}
			// An event of another session must be ignored.
			send(map[string]any{"method": "Fetch.requestPaused", "sessionId": "OTHER", "params": map[string]any{"requestId": "x"}})
			send(map[string]any{"method": "Page.loadEventFired", "sessionId": "S1", "params": map[string]any{}})
		}
	}
}

// fakeBrowser connects a Browser to a scripted fake.
func fakeBrowser(t *testing.T, s *scripted) *Browser {
	t.Helper()
	f := startFake(t, s.serve)
	ws, err := dialWS(context.Background(), f.addr)
	if err != nil {
		t.Fatal(err)
	}
	c := newCDP(ws)
	t.Cleanup(c.close)
	return &Browser{c: c}
}

func paused(id, method, rawURL, resourceType string, extra map[string]any) map[string]any {
	req := map[string]any{"url": rawURL, "method": method, "headers": map[string]any{"Accept": "*/*", "Accept-Encoding": "gzip", "Cookie": "a=b"}}
	for k, v := range extra {
		req[k] = v
	}
	return map[string]any{"requestId": id, "request": req, "resourceType": resourceType}
}

func TestPageAnswersEveryRequestThroughTheFetcher(t *testing.T) {
	s := &scripted{evalVal: map[string]any{"n": 2}, paused: []map[string]any{
		paused("r1", "GET", "http://app.test/", "Document", nil),
		paused("r2", "POST", "http://app.test/api/items", "Fetch", map[string]any{"postData": `{"name":"x"}`}),
		paused("r3", "GET", "http://other.test/leak", "Fetch", nil),
		paused("r4", "GET", "data:text/plain,hi", "Image", nil),
		paused("r5", "GET", "ftp://app.test/file", "Other", nil),
		paused("r6", "GET", "http://app.test/broken", "XHR", nil),
		paused("r7", "PUT", "http://app.test/upload", "XHR", map[string]any{"postDataEntries": []map[string]any{{"bytes": base64.StdEncoding.EncodeToString([]byte("part1"))}, {"bytes": base64.StdEncoding.EncodeToString([]byte("part2"))}}}),
	}}
	b := fakeBrowser(t, s)
	var mu sync.Mutex
	var seen []Request
	fetch := func(_ context.Context, r Request) (Response, error) {
		mu.Lock()
		seen = append(seen, r)
		mu.Unlock()
		switch {
		case strings.Contains(r.URL, "other.test"):
			return Response{}, ErrBlocked
		case strings.HasSuffix(r.URL, "/broken"):
			return Response{}, errors.New("no response")
		}
		h := http.Header{"Content-Type": {"text/html"}, "Content-Encoding": {"gzip"}, "Set-Cookie": {"s=1", "t=2"}}
		return Response{Status: 200, Header: h, Body: []byte("<p>ok</p>")}, nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	p, err := b.NewPage(ctx, fetch)
	if err != nil {
		t.Fatal(err)
	}
	if err := p.Navigate(ctx, "http://app.test/", 5*time.Second); err != nil {
		t.Fatal(err)
	}
	p.Close()

	ful := s.answered("r1")
	if ful["method"] != "Fetch.fulfillRequest" || ful["responseCode"] != float64(200) {
		t.Fatalf("r1 = %v", ful)
	}
	body, _ := base64.StdEncoding.DecodeString(ful["body"].(string))
	if string(body) != "<p>ok</p>" {
		t.Errorf("r1 body = %q", body)
	}
	hs, _ := json.Marshal(ful["responseHeaders"])
	if strings.Contains(string(hs), "Content-Encoding") || strings.Count(string(hs), "Set-Cookie") != 2 {
		t.Errorf("r1 headers = %s: framing headers must go, repeated headers must stay", hs)
	}
	for id, want := range map[string]string{"r3": "BlockedByClient", "r5": "BlockedByClient", "r6": "Failed"} {
		if a := s.answered(id); a["method"] != "Fetch.failRequest" || a["errorReason"] != want {
			t.Errorf("%s = %v, want failRequest %s", id, a, want)
		}
	}
	if a := s.answered("r4"); a["method"] != "Fetch.continueRequest" {
		t.Errorf("a data: URL = %v, want it continued inside the browser", a)
	}
	if s.answered("x") != nil {
		t.Error("an event of another session was answered")
	}

	mu.Lock()
	defer mu.Unlock()
	byURL := map[string]Request{}
	for _, r := range seen {
		byURL[r.URL] = r
	}
	if _, ok := byURL["data:text/plain,hi"]; ok {
		t.Error("a data: URL reached the fetcher")
	}
	if r := byURL["http://app.test/api/items"]; string(r.Body) != `{"name":"x"}` || r.ResourceType != "Fetch" {
		t.Errorf("POST = %+v", r)
	}
	if r := byURL["http://app.test/upload"]; string(r.Body) != "part1part2" {
		t.Errorf("PUT body = %q", r.Body)
	}
	if r := byURL["http://app.test/"]; r.Headers["Accept"] != "*/*" || r.Headers["Cookie"] != "" || r.Headers["Accept-Encoding"] != "" {
		t.Errorf("headers passed on = %v", r.Headers)
	}
	if got := p.Blocked(); len(got) != 1 || got[0].URL != "http://other.test/leak" {
		t.Errorf("blocked = %v", got)
	}
	if got := len(p.Requests()); got != 4 {
		t.Errorf("requests = %d, want the 4 the fetcher accepted or failed", got)
	}
}

func TestPageEvalScreenshotAndNavigationError(t *testing.T) {
	s := &scripted{evalVal: []string{"a", "b"}}
	b := fakeBrowser(t, s)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	p, err := b.NewPage(ctx, func(context.Context, Request) (Response, error) { return Response{}, nil })
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	var got []string
	if err := p.Eval(ctx, "x", &got); err != nil || strings.Join(got, ",") != "a,b" {
		t.Fatalf("eval = %v, %v", got, err)
	}
	if err := p.Eval(ctx, "x", nil); err != nil {
		t.Fatal(err)
	}
	png, err := p.Screenshot(ctx)
	if err != nil || !strings.HasPrefix(string(png), "\x89PNG") {
		t.Fatalf("screenshot = %q, %v", png, err)
	}
	s.mu.Lock()
	s.navErr = "net::ERR_NAME_NOT_RESOLVED"
	s.mu.Unlock()
	if err := p.Navigate(ctx, "http://app.test/", time.Second); err == nil || !strings.Contains(err.Error(), "ERR_NAME_NOT_RESOLVED") {
		t.Fatalf("navigate = %v", err)
	}
	v, err := (&Browser{c: b.c}).Version(ctx)
	if err != nil || v != "" {
		t.Fatalf("version = %q, %v", v, err)
	}
}

func TestWaitPortReadsTheActivePortFile(t *testing.T) {
	dir := t.TempDir()
	b := &Browser{Path: "fake", profile: dir, output: &capBuffer{limit: 100}, exited: make(chan struct{})}
	go func() {
		time.Sleep(150 * time.Millisecond)
		_ = os.WriteFile(filepath.Join(dir, "DevToolsActivePort"), []byte("not a port\nx"), 0o600)
		time.Sleep(150 * time.Millisecond)
		_ = os.WriteFile(filepath.Join(dir, "DevToolsActivePort"), []byte("40123\n/devtools/browser/abc\n"), 0o600)
	}()
	got, err := b.waitPort(context.Background())
	if err != nil || got != "ws://127.0.0.1:40123/devtools/browser/abc" {
		t.Fatalf("waitPort = %q, %v", got, err)
	}

	exited := &Browser{Path: "fake", profile: t.TempDir(), output: &capBuffer{limit: 100}, exited: make(chan struct{})}
	_, _ = exited.output.Write([]byte("cannot open display"))
	close(exited.exited)
	if _, err := exited.waitPort(context.Background()); err == nil || !strings.Contains(err.Error(), "cannot open display") {
		t.Fatalf("an exited browser: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	stuck := &Browser{Path: "fake", profile: t.TempDir(), output: &capBuffer{limit: 100}, exited: make(chan struct{})}
	if _, err := stuck.waitPort(ctx); !errors.Is(err, context.Canceled) {
		t.Fatalf("a cancelled start: %v", err)
	}
}

func TestLaunchFailsCleanlyForAProgramThatIsNotABrowser(t *testing.T) {
	if _, err := Launch(context.Background(), filepath.Join(t.TempDir(), "missing-browser")); err == nil {
		t.Fatal("launching a missing program succeeded")
	}
}

func TestCapBufferAndTail(t *testing.T) {
	w := &capBuffer{limit: 5}
	n, err := w.Write([]byte("abcdefgh"))
	if n != 8 || err != nil || w.String() != "abcde" {
		t.Fatalf("capBuffer = %q (%d, %v)", w.String(), n, err)
	}
	if tailText("") != "no output" || !strings.HasPrefix(tailText(strings.Repeat("x", 700)), "...") {
		t.Fatal("tailText")
	}
}

func TestNewPageRemovesPeerConnectionsFromEveryDocument(t *testing.T) {
	s := &scripted{}
	b := fakeBrowser(t, s)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	p, err := b.NewPage(ctx, func(context.Context, Request) (Response, error) { return Response{}, ErrBlocked })
	if err != nil {
		t.Fatal(err)
	}
	p.Close()
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.newDocScripts) != 1 {
		t.Fatalf("scripts added to new documents: %d, want 1", len(s.newDocScripts))
	}
	for _, name := range []string{"RTCPeerConnection", "webkitRTCPeerConnection", "RTCDataChannel"} {
		if !strings.Contains(s.newDocScripts[0], name) {
			t.Errorf("the script does not remove %s: %s", name, s.newDocScripts[0])
		}
	}
}
