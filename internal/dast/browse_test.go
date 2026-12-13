package dast

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/TMHSDigital/spackle/internal/authz"
)

func TestBrowseReturnsRedirectsAndLargeBodies(t *testing.T) {
	big := strings.Repeat("a", 3<<20)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/old":
			http.Redirect(w, r, "/new", http.StatusFound)
		case "/bundle.js":
			_, _ = io.WriteString(w, big)
		default:
			_, _ = io.WriteString(w, "page")
		}
	}))
	defer srv.Close()
	c := clientFor(t, srv.URL, "", ClientOptions{})
	ctx := context.Background()

	r, err := c.Browse(ctx, "GET", srv.URL+"/old", nil, nil)
	if err != nil || r.Status != http.StatusFound || r.Header.Get("Location") != "/new" {
		t.Fatalf("redirect: %+v, %v; want the 302 itself", r, err)
	}
	r, err = c.Browse(ctx, "GET", srv.URL+"/bundle.js", map[string]string{"Accept": "*/*"}, nil)
	if err != nil || len(r.Body) != len(big) {
		t.Fatalf("bundle: %d bytes, %v; want all %d", len(r.Body), err, len(big))
	}
	if c.Requests() != 2 {
		t.Fatalf("requests = %d, want 2: a redirect is not followed", c.Requests())
	}
	exs := c.Exchanges()
	if len(exs) != 2 || exs[0].Note != "requested by a browser page" || exs[1].ID != r.ExchangeID {
		t.Fatalf("exchanges = %+v", exs)
	}
	if len(exs[1].RespBody) > maxRespStored+200 {
		t.Fatalf("the stored copy is %d bytes, want it capped", len(exs[1].RespBody))
	}
}

func TestBrowseOutOfScopeSendsNothing(t *testing.T) {
	other, hits := counter(t)
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	defer srv.Close()
	c := clientFor(t, srv.URL, "", ClientOptions{})
	_, err := c.Browse(context.Background(), "GET", other.URL+"/x", nil, nil)
	if !errors.Is(err, authz.ErrNotAuthorized) || hits.Load() != 0 || c.Requests() != 0 {
		t.Fatalf("err = %v, hits = %d, requests = %d", err, hits.Load(), c.Requests())
	}
	// A state-changing method needs allow_unsafe_methods, as for Do.
	_, err = c.Browse(context.Background(), "POST", srv.URL+"/api", nil, []byte("{}"))
	if !errors.Is(err, authz.ErrNotAuthorized) || c.Requests() != 0 {
		t.Fatalf("POST: err = %v, requests = %d", err, c.Requests())
	}
}

func TestBrowseCountsAgainstTheCap(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	defer srv.Close()
	c := clientFor(t, srv.URL, "max_requests = 1", ClientOptions{})
	if _, err := c.Browse(context.Background(), "GET", srv.URL+"/a", nil, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Browse(context.Background(), "GET", srv.URL+"/b", nil, nil); !errors.Is(err, ErrRequestCap) {
		t.Fatalf("over the cap: %v", err)
	}
}
