package browser

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestClientFetcherMapsScopeAndCapToBlocked(t *testing.T) {
	app := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/down" {
			hj, _ := w.(http.Hijacker)
			conn, _, _ := hj.Hijack()
			_ = conn.Close()
			return
		}
		w.Header().Set("X-App", "1")
		_, _ = io.WriteString(w, "hello "+r.Header.Get("Accept"))
	}))
	defer app.Close()
	fetch := ClientFetcher(scopedClient(t, app.URL))
	ctx := context.Background()

	resp, err := fetch(ctx, Request{Method: http.MethodGet, URL: app.URL + "/", Headers: map[string]string{"Accept": "text/html"}})
	if err != nil || resp.Status != 200 || string(resp.Body) != "hello text/html" || resp.Header.Get("X-App") != "1" {
		t.Fatalf("in scope: %+v, %v", resp, err)
	}
	if _, err := fetch(ctx, Request{Method: http.MethodGet, URL: "http://192.0.2.10/x"}); !errors.Is(err, ErrBlocked) {
		t.Fatalf("out of scope: %v, want ErrBlocked", err)
	}
	if _, err := fetch(ctx, Request{Method: http.MethodGet, URL: app.URL + "/down"}); err == nil || errors.Is(err, ErrBlocked) {
		t.Fatalf("a dropped connection: %v, want an error that is not a block", err)
	}
}

func TestCDPStopsOnAMessageThatIsNotJSON(t *testing.T) {
	f := startFake(t, func(s *serverConn) {
		_, _, _ = s.read()
		_ = s.write(opText, []byte("not json"), true)
		_, _, _ = s.read()
	})
	ws, err := dialWS(context.Background(), f.addr)
	if err != nil {
		t.Fatal(err)
	}
	c := newCDP(ws)
	defer c.close()
	if err := c.call(context.Background(), "", "Browser.getVersion", nil, nil); err == nil || !strings.Contains(err.Error(), "not JSON") {
		t.Fatalf("err = %v", err)
	}
}

// A deny rule of the scope blocks a request a rendered page makes.
func TestClientFetcherBlocksWhatAScopeRuleDenies(t *testing.T) {
	var hit bool
	app := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/api/payments/") {
			hit = true
		}
		_, _ = io.WriteString(w, "ok")
	}))
	defer app.Close()
	fetch := ClientFetcher(scopedClientWith(t, app.URL, "[[rule]]\nid = \"no-payments\"\naction = \"deny\"\npath = \"/api/payments/**\"\nreason = \"excluded by the client\"\n"))
	if _, err := fetch(context.Background(), Request{Method: http.MethodGet, URL: app.URL + "/api/payments/charge"}); !errors.Is(err, ErrBlocked) {
		t.Fatalf("denied request: %v, want ErrBlocked", err)
	}
	if hit {
		t.Fatal("the denied request reached the application")
	}
	if _, err := fetch(context.Background(), Request{Method: http.MethodGet, URL: app.URL + "/api/items"}); err != nil {
		t.Fatalf("an allowed request: %v", err)
	}
}
