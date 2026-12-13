package dast

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// The URL a redirect leads to is recorded with its parameter values
// masked, as the Location header that named it is.
func TestFollowedRedirectURLIsMasked(t *testing.T) {
	const value = "q8Zt3VnLp0WkX7"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/login" {
			http.Redirect(w, r, "/cb?code="+value+"&state=s1#access_token="+value, http.StatusFound)
			return
		}
		if r.URL.Query().Get("code") != value {
			t.Errorf("the redirect was followed to %s, not to the URL it named", r.URL)
		}
		_, _ = w.Write([]byte("ok"))
	}))
	t.Cleanup(srv.Close)
	c := clientFor(t, srv.URL, "", ClientOptions{})
	ex, err := c.Do(context.Background(), "GET", srv.URL+"/login", nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if ex.Status != http.StatusOK || !strings.Contains(ex.URL, "/cb?code=") {
		t.Fatalf("last hop %d %s", ex.Status, ex.URL)
	}
	for _, e := range c.Exchanges() {
		if strings.Contains(e.URL, value) {
			t.Errorf("recorded URL shows the value: %s", e.URL)
		}
		for name, v := range e.RespHeaders {
			if strings.Contains(v, value) {
				t.Errorf("%s shows the value: %s", name, v)
			}
		}
	}
	// A URL the caller asked for is recorded as asked.
	ex, err = c.Do(context.Background(), "GET", srv.URL+"/cb?code="+value, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(ex.URL, "code="+value) {
		t.Errorf("a requested URL was masked: %s", ex.URL)
	}
}
