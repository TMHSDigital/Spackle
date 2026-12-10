package engine

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/TMHSDigital/spackle/internal/finding"
)

type tableDNS struct {
	mu    sync.Mutex
	txt   map[string][]string
	asked []string
}

func (d *tableDNS) LookupTXT(_ context.Context, name string) ([]string, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.asked = append(d.asked, name)
	if v, ok := d.txt[name]; ok {
		return v, nil
	}
	return nil, &net.DNSError{Err: "no such host", Name: name, IsNotFound: true}
}

func (d *tableDNS) LookupMX(_ context.Context, name string) ([]*net.MX, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.asked = append(d.asked, name)
	return nil, &net.DNSError{Err: "no such host", Name: name, IsNotFound: true}
}

// postureSite is a website with no security headers, served over HTTPS and,
// without a redirect, over plain HTTP.
func postureSite(t *testing.T) (tlsSrv, plain *httptest.Server) {
	t.Helper()
	h := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprint(w, "<html><body>Town of Example</body></html>")
	})
	tlsSrv, plain = httptest.NewTLSServer(h), httptest.NewServer(h)
	t.Cleanup(tlsSrv.Close)
	t.Cleanup(plain.Close)
	return tlsSrv, plain
}

func postureOpts(t *testing.T, domain, domains string, tlsSrv, plain *httptest.Server, dns *tableDNS) Options {
	t.Helper()
	tu, _ := url.Parse(tlsSrv.URL)
	pu, _ := url.Parse(plain.URL)
	scope := filepath.Join(t.TempDir(), "scope.toml")
	body := fmt.Sprintf("hosts = [%q, %q, %q]\ndomains = [%s]\nrequests_per_second = 50\n", domain, tu.Host, pu.Host, domains)
	if err := os.WriteFile(scope, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	o := liveOpts(t, "domain:"+domain)
	o.ScopeFile, o.Yes, o.Resolver = scope, true, dns
	o.httpClient, o.postureHTTPS, o.postureHTTP = tlsSrv.Client(), tlsSrv.URL+"/", plain.URL+"/"
	return o
}

// A posture scan of a domain reports its SPF, DMARC, transport and header
// problems, each with the DNS answer or HTTP exchange that shows it.
func TestPostureScanOfADomain(t *testing.T) {
	tlsSrv, plain := postureSite(t)
	dns := &tableDNS{txt: map[string][]string{
		"example.test":        {"v=spf1 +all"},
		"_dmarc.example.test": {"v=DMARC1; p=none"},
	}}
	o := postureOpts(t, "example.test", `"example.test"`, tlsSrv, plain, dns)
	res, err := Run(context.Background(), o)
	if err != nil {
		t.Fatal(err)
	}
	if res.Run.Target != "domain:example.test" || res.Run.TargetKind != "url" {
		t.Errorf("target %q kind %q", res.Run.Target, res.Run.TargetKind)
	}
	byRule := map[string]finding.Finding{}
	classes := map[string]bool{}
	for _, f := range res.Run.Findings {
		classes[f.Class] = true
		for _, o := range f.Origin {
			byRule[o] = f
		}
	}
	for _, want := range []string{"posture:spf-pass-all", "posture:dmarc-policy-none", "posture:dmarc-no-reports", "posture:http-no-redirect"} {
		f, ok := byRule[want]
		if !ok {
			t.Errorf("no finding from %s; findings: %v", want, byRule)
			continue
		}
		if f.Proof.Status != finding.ProofDemonstrated || len(f.Proof.Artifacts) == 0 {
			t.Errorf("%s: proof %s with %v", want, f.Proof.Status, f.Proof.Artifacts)
		}
		for _, a := range f.Proof.Artifacts {
			if _, err := os.Stat(filepath.Join(res.RunDir, filepath.FromSlash(a))); err != nil {
				t.Errorf("%s: evidence %s is not stored: %v", want, a, err)
			}
		}
	}
	if !classes["missing-security-header"] {
		t.Errorf("no header finding from the baseline: %v", classes)
	}
	if f := byRule["posture:spf-pass-all"]; !strings.Contains(f.Proof.Result, "+all") || !strings.HasPrefix(f.Proof.Artifacts[0], "evidence/dns/") {
		t.Errorf("SPF proof: %q %v", f.Proof.Result, f.Proof.Artifacts)
	}
	for _, n := range dns.asked {
		if n != "example.test" && !strings.HasSuffix(n, ".example.test") {
			t.Errorf("queried %s outside the scope", n)
		}
	}
}

// A domain the scope's domains do not name is refused before any query or
// request, and so is a scope with no domains at all.
func TestPostureScanOutsideTheScopeIsRefused(t *testing.T) {
	tlsSrv, plain := postureSite(t)
	for name, domains := range map[string]string{"another domain": `"other.test"`, "no domains": ""} {
		dns := &tableDNS{}
		var hits int
		o := postureOpts(t, "example.test", domains, tlsSrv, plain, dns)
		o.httpClient = &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
			hits++
			return nil, errors.New("no request may be sent")
		})}
		_, err := Run(context.Background(), o)
		if !errors.Is(err, ErrRefused) || !strings.Contains(err.Error(), "example.test") {
			t.Errorf("%s: err = %v", name, err)
		}
		if len(dns.asked) != 0 || hits != 0 {
			t.Errorf("%s: %d queries and %d requests were sent", name, len(dns.asked), hits)
		}
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }
