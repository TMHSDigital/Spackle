package browser

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

// ErrBlocked is returned by a Fetcher for a request it refuses to send,
// such as one outside the authorized scope. The page sees the request
// fail as blocked by the client.
var ErrBlocked = errors.New("browser: request blocked")

// Request is one request a page made.
type Request struct {
	Method       string
	URL          string
	Headers      map[string]string
	Body         []byte
	ResourceType string // Document, XHR, Fetch, Script, Image, ...
}

// Response answers a Request.
type Response struct {
	Status int
	Header http.Header
	Body   []byte
}

// Fetcher answers the requests a page makes. It is the only way a page gets
// a response: the browser sends nothing to the network itself.
type Fetcher func(ctx context.Context, r Request) (Response, error)

// dropRequestHeaders are not passed on: the client decides the encoding and
// keeps its own sessions.
var dropRequestHeaders = map[string]bool{"accept-encoding": true, "cookie": true}

// dropResponseHeaders describe the framing of the original response, which
// does not apply to the body handed to the browser.
var dropResponseHeaders = map[string]bool{
	"content-encoding": true, "content-length": true, "transfer-encoding": true, "connection": true, "keep-alive": true,
}

// noPeerConnections runs before a document's own scripts and removes the
// peer connection constructors from it.
const noPeerConnections = `(() => {
  for (const name of ["RTCPeerConnection", "webkitRTCPeerConnection", "RTCDataChannel", "RTCIceCandidate", "RTCSessionDescription"]) {
    try { delete window[name]; } catch (e) {}
    try { Object.defineProperty(window, name, {value: undefined, configurable: false, writable: false}); } catch (e) {}
  }
})();`

// Page is one browser tab whose every request goes through a Fetcher.
type Page struct {
	b       *Browser
	session string
	target  string
	fetch   Fetcher
	ctx     context.Context
	cancel  context.CancelFunc

	mu       sync.Mutex
	inflight int
	last     time.Time
	loaded   chan struct{}
	requests []Request // in-scope requests, in order
	blocked  []Request // requests refused by the fetcher
	failed   int
	wg       sync.WaitGroup
}

// NewPage opens a tab with interception on. Every request it makes is
// paused and answered through fetch.
func (b *Browser) NewPage(ctx context.Context, fetch Fetcher) (*Page, error) {
	var created struct {
		TargetID string `json:"targetId"`
	}
	if err := b.c.call(ctx, "", "Target.createTarget", map[string]any{"url": "about:blank"}, &created); err != nil {
		return nil, err
	}
	var attached struct {
		SessionID string `json:"sessionId"`
	}
	if err := b.c.call(ctx, "", "Target.attachToTarget", map[string]any{"targetId": created.TargetID, "flatten": true}, &attached); err != nil {
		return nil, err
	}
	pctx, cancel := context.WithCancel(context.WithoutCancel(ctx))
	p := &Page{b: b, session: attached.SessionID, target: created.TargetID, fetch: fetch, ctx: pctx, cancel: cancel, last: time.Now()}
	b.c.onEvent(p.event)
	steps := []struct {
		method string
		params any
	}{
		// Downloads are refused, so a link to a file cannot write to disk.
		{"Browser.setDownloadBehavior", map[string]any{"behavior": "deny"}},
		{"Fetch.enable", map[string]any{"patterns": []map[string]any{{"urlPattern": "*", "requestStage": "Request"}}}},
		{"Network.enable", map[string]any{}},
		// A service worker could answer from its own cache or fetch on
		// its own; the page bypasses it.
		{"Network.setBypassServiceWorker", map[string]any{"bypass": true}},
		{"Page.enable", map[string]any{}},
		// Every document starts without peer connections, so a page
		// has no way to the network that interception does not see.
		{"Page.addScriptToEvaluateOnNewDocument", map[string]any{"source": noPeerConnections}},
		{"Runtime.enable", map[string]any{}},
	}
	for _, s := range steps {
		session := p.session
		if strings.HasPrefix(s.method, "Browser.") {
			session = ""
		}
		if err := b.c.call(ctx, session, s.method, s.params, nil); err != nil {
			p.Close()
			return nil, err
		}
	}
	return p, nil
}

// event handles the DevTools events of this page's session.
func (p *Page) event(method, session string, params json.RawMessage) {
	if session != p.session {
		return
	}
	switch method {
	case "Fetch.requestPaused":
		p.mu.Lock()
		p.inflight++
		p.last = time.Now()
		p.mu.Unlock()
		p.wg.Add(1)
		go p.answer(params)
	case "Page.loadEventFired":
		p.mu.Lock()
		if p.loaded != nil {
			close(p.loaded)
			p.loaded = nil
		}
		p.mu.Unlock()
	}
}

// answer fulfils one paused request through the fetcher, or fails it.
func (p *Page) answer(raw json.RawMessage) {
	defer p.wg.Done()
	defer func() {
		p.mu.Lock()
		p.inflight--
		p.last = time.Now()
		p.mu.Unlock()
	}()
	var ev struct {
		RequestID string `json:"requestId"`
		Request   struct {
			URL      string            `json:"url"`
			Method   string            `json:"method"`
			Headers  map[string]string `json:"headers"`
			PostData string            `json:"postData"`
			Entries  []struct {
				Bytes string `json:"bytes"`
			} `json:"postDataEntries"`
		} `json:"request"`
		ResourceType string `json:"resourceType"`
	}
	if err := json.Unmarshal(raw, &ev); err != nil || ev.RequestID == "" {
		return
	}
	ctx := p.ctx
	fail := func(reason string) {
		_ = p.b.c.call(ctx, p.session, "Fetch.failRequest", map[string]any{"requestId": ev.RequestID, "errorReason": reason}, nil)
	}
	u, err := url.Parse(ev.Request.URL)
	if err != nil {
		fail("Failed")
		return
	}
	switch u.Scheme {
	case "http", "https":
	case "data", "blob", "about":
		// Answered inside the browser, with no network.
		_ = p.b.c.call(ctx, p.session, "Fetch.continueRequest", map[string]any{"requestId": ev.RequestID}, nil)
		return
	default:
		fail("BlockedByClient")
		return
	}
	body := []byte(ev.Request.PostData)
	if len(ev.Request.Entries) > 0 {
		body = nil
		for _, e := range ev.Request.Entries {
			if b, derr := base64.StdEncoding.DecodeString(e.Bytes); derr == nil {
				body = append(body, b...)
			}
		}
	}
	headers := map[string]string{}
	for k, v := range ev.Request.Headers {
		if !dropRequestHeaders[strings.ToLower(k)] {
			headers[k] = v
		}
	}
	req := Request{Method: ev.Request.Method, URL: ev.Request.URL, Headers: headers, Body: body, ResourceType: ev.ResourceType}
	resp, err := p.fetch(ctx, req)
	if errors.Is(err, ErrBlocked) {
		p.mu.Lock()
		p.blocked = append(p.blocked, req)
		p.mu.Unlock()
		fail("BlockedByClient")
		return
	}
	p.mu.Lock()
	p.requests = append(p.requests, req)
	if err != nil {
		p.failed++
	}
	p.mu.Unlock()
	if err != nil {
		fail("Failed")
		return
	}
	type header struct {
		Name  string `json:"name"`
		Value string `json:"value"`
	}
	var hs []header
	for name, values := range resp.Header {
		if dropResponseHeaders[strings.ToLower(name)] {
			continue
		}
		for _, v := range values {
			hs = append(hs, header{name, v})
		}
	}
	status := resp.Status
	if status < 100 || status > 999 {
		status = http.StatusBadGateway
	}
	_ = p.b.c.call(ctx, p.session, "Fetch.fulfillRequest", map[string]any{
		"requestId":       ev.RequestID,
		"responseCode":    status,
		"responseHeaders": hs,
		"body":            base64.StdEncoding.EncodeToString(resp.Body),
	}, nil)
}

// Navigate loads rawURL and waits until the page has loaded and its
// requests have been quiet for quiet, or until timeout.
func (p *Page) Navigate(ctx context.Context, rawURL string, timeout time.Duration) error {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	loaded := make(chan struct{})
	p.mu.Lock()
	p.loaded = loaded
	p.mu.Unlock()
	var nav struct {
		ErrorText string `json:"errorText"`
	}
	if err := p.b.c.call(ctx, p.session, "Page.navigate", map[string]any{"url": rawURL}, &nav); err != nil {
		return err
	}
	if nav.ErrorText != "" {
		return fmt.Errorf("browser: %s could not be loaded: %s", rawURL, nav.ErrorText)
	}
	select {
	case <-loaded:
	case <-ctx.Done():
		// A page that never fires load (a request that hangs) is still
		// read as far as it got.
		return nil
	}
	return p.Settle(ctx, 500*time.Millisecond)
}

// touch restarts the quiet period Settle waits for, as if a request had
// just ended: called after a click, whose requests may start late.
func (p *Page) touch() {
	p.mu.Lock()
	p.last = time.Now()
	p.mu.Unlock()
}

// Settle waits until no request has been in flight for quiet, or ctx ends.
// It returns nil either way: a page that keeps polling is read as it is.
func (p *Page) Settle(ctx context.Context, quiet time.Duration) error {
	for {
		p.mu.Lock()
		idle := p.inflight == 0 && time.Since(p.last) >= quiet
		p.mu.Unlock()
		if idle {
			return nil
		}
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(50 * time.Millisecond):
		}
	}
}

// Eval runs a JavaScript expression in the page and decodes its value
// (returned by value, promises awaited) into out.
func (p *Page) Eval(ctx context.Context, expr string, out any) error {
	var res struct {
		Result struct {
			Value json.RawMessage `json:"value"`
		} `json:"result"`
		Exception *struct {
			Text string `json:"text"`
		} `json:"exceptionDetails"`
	}
	if err := p.b.c.call(ctx, p.session, "Runtime.evaluate", map[string]any{
		"expression": expr, "returnByValue": true, "awaitPromise": true,
	}, &res); err != nil {
		return err
	}
	if res.Exception != nil {
		return fmt.Errorf("browser: script failed: %s", res.Exception.Text)
	}
	if out == nil || len(res.Result.Value) == 0 {
		return nil
	}
	return json.Unmarshal(res.Result.Value, out)
}

// Screenshot returns a PNG of the visible part of the page.
func (p *Page) Screenshot(ctx context.Context) ([]byte, error) {
	var res struct {
		Data string `json:"data"`
	}
	if err := p.b.c.call(ctx, p.session, "Page.captureScreenshot", map[string]any{"format": "png"}, &res); err != nil {
		return nil, err
	}
	return base64.StdEncoding.DecodeString(res.Data)
}

// Requests returns the requests the page made that the fetcher accepted.
func (p *Page) Requests() []Request {
	p.mu.Lock()
	defer p.mu.Unlock()
	return append([]Request(nil), p.requests...)
}

// Blocked returns the requests the fetcher refused, in order.
func (p *Page) Blocked() []Request {
	p.mu.Lock()
	defer p.mu.Unlock()
	return append([]Request(nil), p.blocked...)
}

// Close closes the tab and waits for the requests being answered.
func (p *Page) Close() {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	_ = p.b.c.call(ctx, "", "Target.closeTarget", map[string]any{"targetId": p.target}, nil)
	p.cancel()
	p.wg.Wait()
}
