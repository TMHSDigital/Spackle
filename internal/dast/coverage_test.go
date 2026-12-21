package dast

import (
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"testing"

	"github.com/TMHSDigital/spackle/internal/ledger"
)

// coverageApp has a start page with GET links that take parameters, a
// plain page, and a POST form.
func coverageApp(t *testing.T) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		switch r.URL.Path {
		case "/":
			_, _ = io.WriteString(w, `<html><a href="/search?q=a">s</a><a href="/item?id=1&amp;sort=x">i</a><a href="/about">a</a>
<form method="post" action="/login"><input name="user"><input name="pass"></form></html>`)
		default:
			_, _ = io.WriteString(w, "<html>page "+r.URL.Path+"</html>")
		}
	}))
	t.Cleanup(srv.Close)
	return srv
}

func coverageBy(res Result) map[string]ledger.EndpointCoverage {
	out := map[string]ledger.EndpointCoverage{}
	for _, e := range res.Coverage {
		u, err := url.Parse(e.URL)
		if err != nil {
			continue
		}
		out[e.Method+" "+u.Path] = e
	}
	return out
}

func TestCoverageMapSafeScope(t *testing.T) {
	srv := coverageApp(t)
	c := clientFor(t, srv.URL, "max_requests = 400", ClientOptions{})
	res := baseline(t, c, srv.URL+"/", Options{})
	by := coverageBy(res)
	for _, k := range []string{"GET /", "GET /search", "GET /item", "GET /about"} {
		e, ok := by[k]
		if !ok || e.Status != ledger.CoverageChecked || !slices.Contains(e.Ran, ledger.CheckResponse) {
			t.Errorf("%s: %+v", k, e)
		}
	}
	if e := by["GET /item"]; !slices.Contains(e.Ran, ledger.CheckProbes) || len(e.Params) != 2 || !e.Params[0].Probed || !e.Params[1].Probed {
		t.Errorf("GET /item: %+v", e)
	}
	login := by["POST /login"]
	if login.Status != ledger.CoverageNotChecked || len(login.Skipped) == 0 || login.Skipped[0].Reason != ledger.SkipUnsafeMethod {
		t.Fatalf("POST /login: %+v", login)
	}
	for _, p := range login.Params {
		if p.Probed || p.Reason != ledger.SkipUnsafeMethod {
			t.Errorf("POST /login param %+v", p)
		}
	}
	// The map is sorted, so the same run gives the same map.
	if !slices.IsSortedFunc(res.Coverage, func(a, b ledger.EndpointCoverage) int {
		if c := strings.Compare(a.URL, b.URL); c != 0 {
			return c
		}
		return strings.Compare(a.Method, b.Method)
	}) {
		t.Error("the coverage map is not sorted")
	}
}

func TestCoverageMapUnsafeScopeProbesForms(t *testing.T) {
	srv := coverageApp(t)
	c := clientFor(t, srv.URL, "max_requests = 400\nallow_unsafe_methods = true", ClientOptions{})
	res := baseline(t, c, srv.URL+"/", Options{})
	if e := coverageBy(res)["POST /login"]; e.Status != ledger.CoverageChecked || !slices.Contains(e.Ran, ledger.CheckProbes) {
		t.Fatalf("POST /login with unsafe methods allowed: %+v", e)
	}
}

// With a small cap, endpoints and parameters left out say request-cap.
func TestCoverageMapRequestCap(t *testing.T) {
	srv := coverageApp(t)
	c := clientFor(t, srv.URL, "max_requests = 6", ClientOptions{})
	res := baseline(t, c, srv.URL+"/", Options{})
	capped := 0
	for _, e := range res.Coverage {
		for _, s := range e.Skipped {
			if s.Reason == ledger.SkipRequestCap {
				capped++
			}
		}
		for _, p := range e.Params {
			if !p.Probed && p.Reason == "" {
				t.Errorf("%s %s param %s not probed without a reason", e.Method, e.URL, p.Name)
			}
		}
	}
	if capped == 0 {
		t.Fatalf("no endpoint says request-cap: %+v", res.Coverage)
	}
}
