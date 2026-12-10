package posture

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/TMHSDigital/spackle/internal/authz"
	"github.com/TMHSDigital/spackle/internal/dast"
)

// fakeDNS answers from a table and records every name it was asked.
type fakeDNS struct {
	mu    sync.Mutex
	txt   map[string][]string
	mx    map[string][]*net.MX
	asked []string
}

func (f *fakeDNS) LookupTXT(_ context.Context, name string) ([]string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.asked = append(f.asked, "TXT "+name)
	if v, ok := f.txt[name]; ok {
		return v, nil
	}
	return nil, &net.DNSError{Err: "no such host", Name: name, IsNotFound: true}
}

func (f *fakeDNS) LookupMX(_ context.Context, name string) ([]*net.MX, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.asked = append(f.asked, "MX "+name)
	if v, ok := f.mx[name]; ok {
		return v, nil
	}
	return nil, &net.DNSError{Err: "no such host", Name: name, IsNotFound: true}
}

func grantFor(t *testing.T, domains string, hosts ...string) *authz.Grant {
	t.Helper()
	p := filepath.Join(t.TempDir(), "scope.toml")
	hs := []string{"\"example.test\""}
	for _, h := range hosts {
		hs = append(hs, fmt.Sprintf("%q", h))
	}
	body := "hosts = [" + strings.Join(hs, ", ") + "]\nmax_requests = 100\nrequests_per_second = 50\n" + domains
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	g, err := authz.Gate(&url.URL{Scheme: "https", Host: "example.test", Path: "/"}, authz.Options{ScopeFile: p})
	if err != nil {
		t.Fatal(err)
	}
	return g
}

func rules(res Result) []string {
	var out []string
	for _, l := range res.Leads {
		out = append(out, l.RuleID)
	}
	slices.Sort(out)
	return out
}

func TestEmailChecks(t *testing.T) {
	for name, tc := range map[string]struct {
		txt  map[string][]string
		mx   map[string][]*net.MX
		want []string
	}{
		"nothing published": {want: []string{"dmarc-missing", "spf-missing"}},
		"spf +all, dmarc none without reports": {
			txt:  map[string][]string{"example.test": {"v=spf1 include:mail.example.test +all"}, "_dmarc.example.test": {"v=DMARC1; p=none"}},
			want: []string{"dmarc-no-reports", "dmarc-policy-none", "spf-pass-all"},
		},
		"good records": {
			txt: map[string][]string{"example.test": {"v=spf1 include:mail.example.test -all", "google-site-verification=x"}, "_dmarc.example.test": {"v=DMARC1; p=reject; rua=mailto:d@example.test"}},
		},
		"two spf records": {
			txt:  map[string][]string{"example.test": {"v=spf1 -all", "v=spf1 ~all"}, "_dmarc.example.test": {"v=DMARC1; p=quarantine; rua=mailto:d@example.test"}},
			want: []string{"spf-multiple"},
		},
		"microsoft 365 without dkim or mta-sts": {
			txt:  map[string][]string{"example.test": {"v=spf1 include:spf.protection.outlook.com -all"}, "_dmarc.example.test": {"v=DMARC1; p=reject; rua=mailto:d@example.test"}},
			mx:   map[string][]*net.MX{"example.test": {{Host: "example-test.mail.protection.outlook.com.", Pref: 0}}},
			want: []string{"dkim-missing", "mta-sts-missing"},
		},
		"microsoft 365 with dkim and mta-sts": {
			txt: map[string][]string{"example.test": {"v=spf1 -all"}, "_dmarc.example.test": {"v=DMARC1; p=reject; rua=mailto:d@example.test"},
				"selector1._domainkey.example.test": {"v=DKIM1; k=rsa; p=MIIB"}, "_mta-sts.example.test": {"v=STSv1; id=1"}},
			mx: map[string][]*net.MX{"example.test": {{Host: "example-test.mail.protection.outlook.com.", Pref: 0}}},
		},
	} {
		t.Run(name, func(t *testing.T) {
			dns := &fakeDNS{txt: tc.txt, mx: tc.mx}
			var recorded []Query
			res, err := Check(context.Background(), Options{Domain: "example.test", Grant: grantFor(t, `domains = ["example.test"]`), Resolver: dns,
				Record: func(q Query) error { recorded = append(recorded, q); return nil }})
			if err != nil {
				t.Fatal(err)
			}
			if got := rules(res); !slices.Equal(got, tc.want) {
				t.Errorf("rules = %v, want %v", got, tc.want)
			}
			for _, l := range res.Leads {
				if len(l.Evidence) != 1 || !strings.HasPrefix(l.Evidence[0], "D-") || l.Class != "email-authentication" || l.Snippet == "" {
					t.Errorf("lead %s: evidence %v class %s snippet %q", l.RuleID, l.Evidence, l.Class, l.Snippet)
				}
			}
			if len(recorded) != len(res.Queries) || len(recorded) == 0 {
				t.Errorf("recorded %d of %d queries", len(recorded), len(res.Queries))
			}
			for _, a := range dns.asked {
				_, n, _ := strings.Cut(a, " ")
				if n != "example.test" && !strings.HasSuffix(n, ".example.test") {
					t.Errorf("queried %s, outside the scope's domain", a)
				}
			}
		})
	}
}

// Nothing is queried without the domain in the scope's domains.
func TestScopeDecidesWhatIsQueried(t *testing.T) {
	dns := &fakeDNS{}
	for name, domains := range map[string]string{"no domains": "", "another domain": `domains = ["other.test"]`} {
		_, err := Check(context.Background(), Options{Domain: "example.test", Grant: grantFor(t, domains), Resolver: dns})
		if err == nil || !strings.Contains(err.Error(), "example.test") {
			t.Errorf("%s: err = %v", name, err)
		}
	}
	if _, err := Check(context.Background(), Options{Domain: "example.test", Resolver: dns}); err == nil {
		t.Error("a check without a grant ran")
	}
	if len(dns.asked) != 0 {
		t.Errorf("queries sent outside the scope: %v", dns.asked)
	}
	g := grantFor(t, `domains = ["example.test"]`)
	for _, n := range []string{"example.test", "_dmarc.example.test", "a.b.example.test"} {
		if err := g.PermitsName(n); err != nil {
			t.Errorf("%s: %v", n, err)
		}
	}
	for _, n := range []string{"notexample.test", "example.test.evil", "evil.test", "test", "127.0.0.1"} {
		if err := g.PermitsName(n); err == nil {
			t.Errorf("%s was permitted", n)
		}
	}
}

func TestWebChecks(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprint(w, "<html><body>home</body></html>")
	})
	mux.HandleFunc("/wp-login.php", func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprint(w, `<form method="post"><input name="log"><input type="password" name="pwd"></form>`)
	})
	tlsSrv := httptest.NewTLSServer(mux)
	t.Cleanup(tlsSrv.Close)
	plain := httptest.NewServer(mux) // answers 200 instead of redirecting
	t.Cleanup(plain.Close)
	tu, _ := url.Parse(tlsSrv.URL)
	pu, _ := url.Parse(plain.URL)
	g := grantFor(t, `domains = ["example.test"]`, tu.Host, pu.Host)

	// A client that trusts the test certificate: no certificate finding.
	trusted, err := dast.NewClient(g, dast.ClientOptions{HTTP: tlsSrv.Client()})
	if err != nil {
		t.Fatal(err)
	}
	res, err := Check(context.Background(), Options{Domain: "example.test", Grant: g, Resolver: &fakeDNS{}, Client: trusted,
		HTTPS: tlsSrv.URL + "/", HTTP: plain.URL + "/"})
	if err != nil {
		t.Fatal(err)
	}
	got := rules(res)
	for _, want := range []string{"admin-exposed", "http-no-redirect"} {
		if !slices.Contains(got, want) {
			t.Errorf("rules %v lack %s", got, want)
		}
	}
	if slices.Contains(got, "tls-certificate-invalid") {
		t.Error("a trusted certificate was reported invalid")
	}
	for _, l := range res.Leads {
		if l.Class == "exposed-admin-interface" && (len(l.Evidence) != 1 || !strings.HasPrefix(l.Evidence[0], "X-")) {
			t.Errorf("admin lead evidence %v", l.Evidence)
		}
	}

	// A client with the system roots does not trust it, and an expiry
	// within three weeks is reported.
	untrusted, err := dast.NewClient(g, dast.ClientOptions{})
	if err != nil {
		t.Fatal(err)
	}
	res, err = Check(context.Background(), Options{Domain: "example.test", Grant: g, Resolver: &fakeDNS{}, Client: untrusted, HTTPS: tlsSrv.URL + "/", HTTP: plain.URL + "/"})
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(rules(res), "tls-certificate-invalid") {
		t.Errorf("an untrusted certificate was not reported: %v", rules(res))
	}
	cert := tlsSrv.Certificate()
	res, err = Check(context.Background(), Options{Domain: "example.test", Grant: g, Resolver: &fakeDNS{}, Client: trusted, HTTPS: tlsSrv.URL + "/", HTTP: plain.URL + "/",
		Now: func() time.Time { return cert.NotAfter.Add(-5 * 24 * time.Hour) }})
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(rules(res), "tls-certificate-expiring") {
		t.Errorf("a certificate expiring in 5 days was not reported: %v", rules(res))
	}
}

func TestSPFAllAndDMARCTags(t *testing.T) {
	for rec, want := range map[string]string{"v=spf1 -all": "-all", "v=spf1 a mx ~all": "~all", "v=spf1 ?all": "?all", "v=spf1 all": "+all", "v=spf1 +all": "+all", "v=spf1 include:x": ""} {
		if got := spfAll(rec); got != want {
			t.Errorf("spfAll(%q) = %q, want %q", rec, got, want)
		}
	}
	tags := dmarcTags("v=DMARC1; p=Quarantine ; rua=mailto:a@b.test")
	if tags["p"] != "quarantine" || tags["rua"] != "mailto:a@b.test" {
		t.Errorf("tags = %v", tags)
	}
}
