package dast

import (
	"context"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/TMHSDigital/spackle/internal/authz"
	"github.com/TMHSDigital/spackle/internal/config"
)

// recorder answers every request without a network and keeps what was
// sent, per URL.
type recorder struct {
	mu   sync.Mutex
	sent map[string]http.Header
	// redirect maps a URL to the Location it answers with.
	redirect map[string]string
}

func (rec *recorder) RoundTrip(r *http.Request) (*http.Response, error) {
	rec.mu.Lock()
	defer rec.mu.Unlock()
	rec.sent[r.URL.String()] = r.Header.Clone()
	resp := &http.Response{StatusCode: http.StatusOK, Header: http.Header{"Content-Type": {"text/plain"}}, Body: io.NopCloser(strings.NewReader("ok")), Request: r}
	if loc, ok := rec.redirect[r.URL.String()]; ok {
		resp.StatusCode = http.StatusFound
		resp.Header.Set("Location", loc)
	}
	return resp, nil
}

func schemeClient(t *testing.T, target string, rec *recorder) *Client {
	t.Helper()
	file := filepath.Join(t.TempDir(), "scope.toml")
	if err := os.WriteFile(file, []byte("hosts = [\"app.example.test\"]\nrequests_per_second = 50\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	u, err := url.Parse(target)
	if err != nil {
		t.Fatal(err)
	}
	g, err := authz.Gate(u, authz.Options{ScopeFile: file})
	if err != nil {
		t.Fatal(err)
	}
	c, err := NewClient(g, ClientOptions{HTTP: &http.Client{Transport: rec}, Sleep: func(time.Duration) {},
		Auth: []AuthHeader{{Host: "app.example.test", Name: "Authorization", Value: "Bearer operator-credential-value-1234"}}})
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// The operator's credential for a host written without a port goes over
// https only, unless the run's own target is plain http.
func TestCredentialIsNotSentOverPlainHTTP(t *testing.T) {
	ctx := context.Background()
	rec := &recorder{sent: map[string]http.Header{}, redirect: map[string]string{
		"https://app.example.test/go": "http://app.example.test/landed",
	}}
	c := schemeClient(t, "https://app.example.test/", rec)
	for _, u := range []string{"https://app.example.test/a", "http://app.example.test/b", "https://app.example.test/go"} {
		if _, err := c.Do(ctx, "GET", u, map[string]string{"X-Caller": "set"}, nil); err != nil {
			t.Fatal(err)
		}
	}
	if rec.sent["https://app.example.test/a"].Get("Authorization") == "" {
		t.Error("the credential was not sent over https")
	}
	for _, u := range []string{"http://app.example.test/b", "http://app.example.test/landed"} {
		h, ok := rec.sent[u]
		if !ok {
			t.Fatalf("%s was not requested", u)
		}
		if h.Get("Authorization") != "" {
			t.Errorf("%s carried the credential over plain http", u)
		}
	}
	// A header the caller chose is not replayed across a change of scheme.
	if rec.sent["http://app.example.test/landed"].Get("X-Caller") != "" {
		t.Error("a caller header followed the redirect from https to http")
	}
	var noted bool
	for _, ex := range c.Exchanges() {
		if strings.HasPrefix(ex.URL, "http://") && strings.Contains(ex.Note, "plain http") {
			noted = true
		}
	}
	if !noted {
		t.Error("no exchange says the credential was withheld")
	}

	// A run whose target is plain http sends it there: that is the
	// operator's choice.
	rec2 := &recorder{sent: map[string]http.Header{}}
	c2 := schemeClient(t, "http://app.example.test/", rec2)
	if _, err := c2.Do(ctx, "GET", "http://app.example.test/b", nil, nil); err != nil {
		t.Fatal(err)
	}
	if rec2.sent["http://app.example.test/b"].Get("Authorization") == "" {
		t.Error("the credential was not sent to an http target the run was started on")
	}
}

func TestSessionHasCredentialsForItsHostOnly(t *testing.T) {
	s := &session{login: Login{Identity: config.ScopeIdentity{Host: "app.example.test"}}, header: "Authorization", value: "Bearer x"}
	if !s.has("app.example.test") || s.has("other.example.test") || s.has("") {
		t.Error("has() is wrong for a token session")
	}
	var none *session
	if none.has("app.example.test") || (&session{login: s.login}).has("app.example.test") {
		t.Error("a session with no credentials has some")
	}
	u, _ := url.Parse("https://app.example.test/")
	if !(*authz.Grant)(nil).CredentialsAllowed(u) || (*authz.Grant)(nil).CredentialsAllowed(nil) {
		t.Error("CredentialsAllowed is wrong without a grant")
	}
}
