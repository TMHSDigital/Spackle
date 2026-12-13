package dast

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// tlsApp is a hardened https app whose TLS versions the caller sets. It
// counts the requests that reached the handler.
func tlsApp(t *testing.T, minV, maxV uint16) (*httptest.Server, *atomic.Int64) {
	t.Helper()
	var hits atomic.Int64
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		w.Header().Set("Content-Type", "text/html")
		w.Header().Set("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Strict-Transport-Security", "max-age=63072000")
		_, _ = io.WriteString(w, "<html><body>hi</body></html>")
	}))
	srv.Config.ErrorLog = log.New(io.Discard, "", 0)          // refused handshakes are expected
	srv.TLS = &tls.Config{MinVersion: minV, MaxVersion: maxV} //nolint:gosec // the test server offers old versions on purpose
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return srv, &hits
}

func TestBaselineCertificateExpiring(t *testing.T) {
	srv, _ := tlsApp(t, tls.VersionTLS12, 0)
	notAfter := srv.Certificate().NotAfter
	for name, tc := range map[string]struct {
		now   time.Time
		title string
	}{
		"in five days": {notAfter.Add(-5 * 24 * time.Hour), "expires in 5 day(s)"},
		"expired":      {notAfter.Add(time.Hour), "has expired"},
	} {
		t.Run(name, func(t *testing.T) {
			c := clientFor(t, srv.URL, "", ClientOptions{HTTP: srv.Client()})
			res := baseline(t, c, srv.URL+"/", Options{Now: func() time.Time { return tc.now }})
			l := one(t, res.Leads, "insecure-transport", "tls-certificate-expiring")
			if !strings.Contains(l.Title, tc.title) || len(l.Evidence) != 1 || l.Evidence[0] == "" || !strings.Contains(l.Snippet, "certificate valid until") {
				t.Errorf("lead = %+v", l)
			}
		})
	}
	// A month before expiry, nothing.
	c := clientFor(t, srv.URL, "", ClientOptions{HTTP: srv.Client()})
	res := baseline(t, c, srv.URL+"/", Options{Now: func() time.Time { return notAfter.Add(-30 * 24 * time.Hour) }})
	if len(res.Leads) != 0 {
		t.Fatalf("leads:\n%s", describe(res.Leads))
	}
}

// A certificate the client does not trust is a finding, and nothing more
// is sent to a server that could not be talked to safely.
func TestBaselineCertificateInvalid(t *testing.T) {
	srv, hits := tlsApp(t, tls.VersionTLS12, 0)
	c := clientFor(t, srv.URL, "", ClientOptions{})
	res := baseline(t, c, srv.URL+"/", Options{})
	l := one(t, res.Leads, "insecure-transport", "tls-certificate-invalid")
	if l.Severity != "high" || len(l.Evidence) != 1 || !strings.Contains(l.Detail, "certificate") {
		t.Errorf("lead = %+v", l)
	}
	if len(res.Leads) != 1 || c.Requests() != 1 || hits.Load() != 0 {
		t.Fatalf("requests %d, handler hits %d, leads:\n%s", c.Requests(), hits.Load(), describe(res.Leads))
	}
}

func TestOldVersionOnly(t *testing.T) {
	for msg, want := range map[string]string{
		"remote error: tls: protocol version not supported":     "TLS 1.1 or older",
		"tls: server selected unsupported protocol version 301": "TLS 1.0",
		"tls: server selected unsupported protocol version 302": "TLS 1.1",
		"tls: server selected unsupported protocol version 304": "",
		"tls: server selected unsupported protocol version zz":  "",
		"connection reset": "",
	} {
		got, ok := oldVersionOnly(errors.New(msg))
		if got != want || ok != (want != "") {
			t.Errorf("%q: %q %v", msg, got, ok)
		}
	}
	if _, ok := oldVersionOnly(nil); ok {
		t.Error("nil recognized")
	}
}

func TestCertificateError(t *testing.T) {
	cert := &x509.Certificate{}
	for _, err := range []error{
		x509.HostnameError{Certificate: cert, Host: "a.test"},
		x509.UnknownAuthorityError{Cert: cert},
		x509.CertificateInvalidError{Cert: cert, Reason: x509.Expired},
		&tls.CertificateVerificationError{Err: errors.New("x")},
		fmt.Errorf("wrapped: %w", x509.HostnameError{Certificate: cert, Host: "a.test"}),
	} {
		if !certificateError(err) {
			t.Errorf("%T not recognized", err)
		}
	}
	for _, err := range []error{nil, errors.New("connection refused"), errors.New("x509: but only text")} {
		if certificateError(err) {
			t.Errorf("%v recognized", err)
		}
	}
}

// A server that offers only TLS 1.1 cannot be talked to with TLS 1.2 or
// 1.3: that is the finding, not an invalid certificate.
func TestBaselineOldTLSOnly(t *testing.T) {
	srv, hits := tlsApp(t, tls.VersionTLS10, tls.VersionTLS11)
	c := clientFor(t, srv.URL, "", ClientOptions{HTTP: srv.Client()})
	res := baseline(t, c, srv.URL+"/", Options{})
	l := one(t, res.Leads, "insecure-transport", "tls-old-version")
	if l.Severity != "high" || !strings.Contains(l.Title, "TLS 1.1 or older") || len(res.Leads) != 1 || hits.Load() != 0 {
		t.Fatalf("lead %+v, hits %d, leads:\n%s", l, hits.Load(), describe(res.Leads))
	}
}

// A server that also accepts TLS 1.1 is asked once, with a request that
// offers nothing newer, and the redirect it may answer with is not followed.
func TestBaselineAcceptsOldTLS(t *testing.T) {
	srv, _ := tlsApp(t, tls.VersionTLS10, 0)
	c := clientFor(t, srv.URL, "", ClientOptions{HTTP: srv.Client()})
	res := baseline(t, c, srv.URL+"/", Options{})
	l := one(t, res.Leads, "insecure-transport", "tls-old-version")
	if l.Severity != "medium" || !strings.Contains(l.Title, "TLS 1.1") {
		t.Fatalf("lead = %+v", l)
	}
	old := 0
	for _, ex := range c.Exchanges() {
		if ex.TLS != nil && ex.TLS.Version != "TLS 1.3" && ex.TLS.Version != "TLS 1.2" {
			old++
		}
	}
	if old != 1 {
		t.Fatalf("%d requests went out below TLS 1.2, want 1", old)
	}

	// The current versions only: no lead, and the legacy request was refused.
	strict, _ := tlsApp(t, tls.VersionTLS12, 0)
	c = clientFor(t, strict.URL, "", ClientOptions{HTTP: strict.Client()})
	if res := baseline(t, c, strict.URL+"/", Options{}); len(res.Leads) != 0 {
		t.Fatalf("leads:\n%s", describe(res.Leads))
	}
}

// The legacy request goes through the scope gate like every other: a
// client whose transport cannot be copied does not send it at all.
func TestLegacyClient(t *testing.T) {
	if legacyClient(&http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) { return nil, errors.New("no") })}) != nil {
		t.Error("a custom RoundTripper got a legacy client")
	}
	lc := legacyClient(&http.Client{})
	cfg := lc.Transport.(*http.Transport).TLSClientConfig
	if cfg.MinVersion != tls.VersionTLS10 || cfg.MaxVersion != tls.VersionTLS11 {
		t.Errorf("versions %x-%x", cfg.MinVersion, cfg.MaxVersion)
	}
	if http.DefaultTransport.(*http.Transport).TLSClientConfig != nil && http.DefaultTransport.(*http.Transport).TLSClientConfig.MaxVersion == tls.VersionTLS11 {
		t.Error("the default transport was changed")
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }
