package dast

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/TMHSDigital/spackle/internal/seed"
)

// certWarnDays is how soon a certificate expiry is reported.
const certWarnDays = 21

var owaspCrypto = []string{"A02:2021 Cryptographic Failures"}

// legacyKey marks a context whose request must go out on the client limited
// to TLS 1.0 and 1.1.
type legacyKey struct{}

func withLegacyTLS(ctx context.Context) context.Context {
	return context.WithValue(ctx, legacyKey{}, true)
}

func legacyOnly(ctx context.Context) bool {
	v, _ := ctx.Value(legacyKey{}).(bool)
	return v
}

// legacyClient returns a copy of hc that offers only TLS 1.0 and 1.1, or nil
// when hc's transport is not one whose TLS settings can be copied. Go's own
// client refuses anything below TLS 1.2 by default, so whether a server
// still accepts the old versions can only be asked with a client that
// offers nothing else.
func legacyClient(hc *http.Client) *http.Client {
	rt := hc.Transport
	if rt == nil {
		rt = http.DefaultTransport
	}
	t, ok := rt.(*http.Transport)
	if !ok {
		return nil
	}
	t = t.Clone()
	cfg := &tls.Config{}
	if t.TLSClientConfig != nil {
		cfg = t.TLSClientConfig.Clone()
	}
	cfg.MinVersion, cfg.MaxVersion = tls.VersionTLS10, tls.VersionTLS11 //nolint:gosec // asking whether the server accepts these versions is the point
	t.TLSClientConfig = cfg
	t.ForceAttemptHTTP2 = false
	cp := *hc
	cp.Transport = t
	return &cp
}

// certificateError reports whether err is a failed certificate check: an
// untrusted issuer, a name that does not match, or a certificate out of date.
func certificateError(err error) bool {
	var (
		verify   *tls.CertificateVerificationError
		unknown  x509.UnknownAuthorityError
		hostname x509.HostnameError
		invalid  x509.CertificateInvalidError
	)
	return errors.As(err, &verify) || errors.As(err, &unknown) || errors.As(err, &hostname) || errors.As(err, &invalid)
}

// oldVersionOnly reports whether err is a handshake that failed because the
// server chose a TLS version below 1.2, and names that version.
func oldVersionOnly(err error) (string, bool) {
	if err == nil {
		return "", false
	}
	msg := err.Error()
	if strings.Contains(msg, "remote error: tls: protocol version not supported") {
		// The client offered TLS 1.2 and 1.3; a server refusing both
		// speaks only something older.
		return "TLS 1.1 or older", true
	}
	const marker = "server selected unsupported protocol version "
	i := strings.Index(msg, marker)
	if i < 0 {
		return "", false
	}
	var v uint16
	if _, serr := fmt.Sscanf(msg[i+len(marker):], "%x", &v); serr != nil || v >= tls.VersionTLS12 {
		return "", false
	}
	return tls.VersionName(v), true
}

// checkTLS runs the passive TLS checks on one https response: once per host.
func (s *scanner) checkTLS(h hop) {
	t := h.ex.TLS
	if t == nil || h.url == nil {
		return
	}
	host := h.url.Host
	if !t.NotAfter.IsZero() {
		left := t.NotAfter.Sub(s.now())
		if left < certWarnDays*24*time.Hour {
			days := int(left.Hours() / 24)
			title := fmt.Sprintf("The certificate of %s expires in %d day(s)", show(host, 100), days)
			if left <= 0 {
				title = fmt.Sprintf("The certificate of %s has expired", show(host, 100))
			}
			s.add("tls-certificate-expiring|"+host, seed.Lead{
				RuleID: "tls-certificate-expiring", Class: "insecure-transport", Severity: "medium",
				CWE: []string{"CWE-298"}, OWASP: owaspCrypto,
				Title: title, Method: h.ex.Method, Endpoint: pathOf(h.url),
				Detail:   "The certificate is valid until " + t.NotAfter.Format(time.DateOnly) + ". After that, browsers and API clients refuse the connection.",
				Fix:      "Renew the certificate now, and set up automatic renewal.",
				Snippet:  tlsSnippet(h.ex),
				Evidence: []string{h.ex.ID},
			})
		}
	}
}

// checkCertificate turns a start request that failed certificate
// verification into a lead. It reports whether it did.
func (s *scanner) checkCertificate(start *url.URL, hops []hop, err error) bool {
	if !certificateError(err) && !isOldOnly(err) {
		return false
	}
	ex := Exchange{Method: "GET", URL: start.String()}
	if len(hops) > 0 {
		ex = hops[len(hops)-1].ex
	}
	u := start
	if pu, perr := url.Parse(ex.URL); perr == nil {
		u = pu
	}
	var evidence []string
	if ex.ID != "" {
		evidence = []string{ex.ID}
	}
	if v, ok := oldVersionOnly(err); ok {
		s.add("tls-old-version|"+u.Host, seed.Lead{
			RuleID: "tls-old-version", Class: "insecure-transport", Severity: "high",
			CWE: []string{"CWE-327"}, OWASP: owaspCrypto,
			Title:  fmt.Sprintf("%s offers only an outdated TLS version (%s)", show(u.Host, 100), v),
			Method: ex.Method, Endpoint: pathOf(u),
			Detail: fmt.Sprintf("The server chose %s and does not offer TLS 1.2 or 1.3. Those old versions have known weaknesses, and current browsers refuse them, so the rest of the baseline could not run.", v),
			Fix:    "Enable TLS 1.2 and 1.3, and turn off TLS 1.0 and 1.1.", Snippet: tlsSnippet(ex), Evidence: evidence,
		})
		return true
	}
	s.add("tls-certificate-invalid|"+u.Host, seed.Lead{
		RuleID: "tls-certificate-invalid", Class: "insecure-transport", Severity: "high",
		CWE: []string{"CWE-295"}, OWASP: owaspCrypto,
		Title:  fmt.Sprintf("The certificate of %s is not valid", show(u.Host, 100)),
		Method: ex.Method, Endpoint: pathOf(u),
		Detail: "The HTTPS connection failed certificate verification: " + show(redacted(err.Error()), 200) + ". Browsers warn visitors away, and visitors who click through cannot tell the site from an impostor. The rest of the baseline could not run.",
		Fix:    "Install a certificate from a trusted authority that covers " + show(u.Hostname(), 100) + " and is in date, and renew it automatically.", Snippet: tlsSnippet(ex), Evidence: evidence,
	})
	return true
}

func isOldOnly(err error) bool {
	_, ok := oldVersionOnly(err)
	return ok
}

// checkLegacyTLS asks, with one request offering only TLS 1.0 and 1.1,
// whether an https start host still accepts those versions.
func (s *scanner) checkLegacyTLS(start *url.URL) {
	if start.Scheme != "https" || s.c.legacy == nil || !s.usable() {
		return
	}
	hops, _ := s.c.roundTrips(withLegacyTLS(s.ctx), "GET", start.String(), nil, nil)
	if len(hops) == 0 {
		return
	}
	h := hops[0]
	if h.ex.TLS == nil || h.ex.Status == 0 {
		return // refused: the server does not accept them
	}
	v := h.ex.TLS.Version
	s.add("tls-old-version|"+start.Host, seed.Lead{
		RuleID: "tls-old-version", Class: "insecure-transport", Severity: "medium",
		CWE: []string{"CWE-327"}, OWASP: owaspCrypto,
		Title:  fmt.Sprintf("%s still accepts %s", show(start.Host, 100), v),
		Method: h.ex.Method, Endpoint: pathOf(start),
		Detail: fmt.Sprintf("A request that offered only TLS 1.0 and 1.1 was answered over %s with status %d. Those versions have known weaknesses, and anyone who can sit on the network path may force a client down to them.", v, h.ex.Status),
		Fix:    "Turn off TLS 1.0 and 1.1 in the server or load balancer and allow TLS 1.2 and 1.3 only.", Snippet: tlsSnippet(h.ex), Evidence: []string{h.ex.ID},
	})
}

func tlsSnippet(ex Exchange) string {
	out := fmt.Sprintf("%s %s -> %d", ex.Method, ex.URL, ex.Status)
	if ex.TLS != nil {
		out += " (" + ex.TLS.Version
		if !ex.TLS.NotAfter.IsZero() {
			out += ", certificate valid until " + ex.TLS.NotAfter.Format(time.DateOnly)
		}
		out += ")"
	}
	if ex.Error != "" {
		out += ": " + show(ex.Error, 200)
	}
	return out
}
