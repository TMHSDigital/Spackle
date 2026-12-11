package recon

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/TMHSDigital/spackle/internal/authz"
	"github.com/TMHSDigital/spackle/internal/config"
	"github.com/TMHSDigital/spackle/internal/dast"
)

type recordingDNS struct {
	mu    sync.Mutex
	hosts map[string][]string
	cname map[string]string
	asked []string
	// timeout lists names whose address lookup times out.
	timeout map[string]bool
}

func (d *recordingDNS) note(q string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.asked = append(d.asked, q)
}

func notFound(n string) error { return &net.DNSError{Err: "no such host", Name: n, IsNotFound: true} }

func (d *recordingDNS) LookupHost(_ context.Context, h string) ([]string, error) {
	d.note(h)
	if d.timeout[h] {
		return nil, &net.DNSError{Err: "i/o timeout", Name: h, IsTimeout: true}
	}
	if v, ok := d.hosts[h]; ok {
		return v, nil
	}
	if strings.HasPrefix(h, "spackle-wildcard-") {
		if v, ok := d.hosts["*"]; ok {
			return v, nil
		}
	}
	return nil, notFound(h)
}

func (d *recordingDNS) LookupCNAME(_ context.Context, h string) (string, error) {
	d.note(h)
	if v, ok := d.cname[h]; ok {
		return v + ".", nil
	}
	return h + ".", nil
}

func (d *recordingDNS) LookupMX(_ context.Context, n string) ([]*net.MX, error) {
	d.note(n)
	return []*net.MX{{Host: "mail.example.gov.", Pref: 10}, {Host: "example-gov.mail.protection.outlook.com.", Pref: 20}}, nil
}

func (d *recordingDNS) LookupNS(_ context.Context, n string) ([]*net.NS, error) {
	d.note(n)
	return []*net.NS{{Host: "ns1.example.gov."}}, nil
}

type fakeCT []string

func (f fakeCT) Names(context.Context, string) ([]string, error) { return f, nil }

type countingTransport struct {
	mu    sync.Mutex
	hosts []string
	serve func(*http.Request) *http.Response
}

func (c *countingTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	c.mu.Lock()
	c.hosts = append(c.hosts, r.URL.Host)
	c.mu.Unlock()
	if c.serve == nil {
		return nil, errors.New("no request may be sent")
	}
	return c.serve(r), nil
}

func scope(active bool) config.Scope {
	return config.Scope{Domains: []string{"example.gov"}, AllowActiveRecon: active, MaxRequests: 200, RequestsPerSecond: 50}
}

var now = time.Date(2027, 3, 1, 0, 0, 0, 0, time.UTC)

// Passive recon sends nothing to any host under the domain: it reads
// Certificate Transparency and DNS only.
func TestPassiveReconSendsNothingToTheDomain(t *testing.T) {
	dns := &recordingDNS{
		hosts: map[string][]string{"www.example.gov": {"192.0.2.10"}, "example.gov": {"192.0.2.10"}, "dev-internal.example.gov": {"10.0.0.5"}},
		cname: map[string]string{"old.example.gov": "example-old.azurewebsites.net"},
	}
	tr := &countingTransport{}
	inv, err := Run(context.Background(), Options{Domain: "example.gov", Scope: scope(false), Resolver: dns, Now: func() time.Time { return now },
		CT:   fakeCT{"www.example.gov", "*.example.gov", "old.example.gov", "dev-internal.example.gov", "other.test", "WWW.EXAMPLE.GOV"},
		HTTP: &http.Client{Transport: tr}})
	if err != nil {
		t.Fatal(err)
	}
	if len(tr.hosts) != 0 {
		t.Fatalf("passive recon sent requests to %v", tr.hosts)
	}
	byName := map[string]Asset{}
	for _, a := range inv.Assets {
		byName[a.Name] = a
		if len(a.Sources) == 0 {
			t.Errorf("%s has no source", a.Name)
		}
	}
	if _, ok := byName["other.test"]; ok {
		t.Error("a name outside the domain is in the inventory")
	}
	if a := byName["www.example.gov"]; !slices.Contains(a.Sources, SourceCT) || !a.Resolves {
		t.Errorf("www = %+v", a)
	}
	if a := byName["mail.example.gov"]; !slices.Contains(a.Sources, SourceDNSMX) {
		t.Errorf("mail = %+v", a)
	}
	if _, ok := byName["example-gov.mail.protection.outlook.com"]; ok {
		t.Error("an MX outside the domain became an asset")
	}
	if a := byName["old.example.gov"]; a.CNAME != "example-old.azurewebsites.net" || a.Resolves || len(a.Notable) == 0 || !strings.Contains(a.Notable[0], "dangling CNAME") {
		t.Errorf("dangling = %+v", a)
	}
	if a := byName["dev-internal.example.gov"]; !slices.ContainsFunc(a.Notable, func(n string) bool { return strings.Contains(n, "internal or test") }) {
		t.Errorf("internal name not flagged: %+v", a)
	}
	for _, q := range dns.asked {
		if q != "example.gov" && !strings.HasSuffix(q, ".example.gov") {
			t.Errorf("DNS asked about %s", q)
		}
	}
	md := Markdown(inv)
	if !strings.Contains(md, "## Notable") || !strings.Contains(md, "`old.example.gov`") || !strings.Contains(md, "spackle scope add") {
		t.Errorf("markdown:\n%s", md)
	}
}

// Active steps run only when the scope file allows them, and recon runs
// only for a domain of the scope.
func TestReconScopeRules(t *testing.T) {
	dns := &recordingDNS{}
	if _, err := Run(context.Background(), Options{Domain: "example.gov", Scope: scope(false), Active: true, Resolver: dns, CT: fakeCT{}}); !errors.Is(err, ErrNotAllowed) {
		t.Errorf("active without allow_active_recon: %v", err)
	}
	if _, err := Run(context.Background(), Options{Domain: "other.gov", Scope: scope(true), Resolver: dns, CT: fakeCT{}}); !errors.Is(err, ErrNotAllowed) {
		t.Errorf("a domain outside the scope: %v", err)
	}
	if len(dns.asked) != 0 {
		t.Errorf("queries sent before the refusal: %v", dns.asked)
	}
}

func TestActiveReconProbesWhatItFinds(t *testing.T) {
	dns := &recordingDNS{hosts: map[string][]string{
		"*":                  {"192.0.2.99"}, // a wildcard record
		"vpn.example.gov":    {"192.0.2.20"},
		"portal.example.gov": {"192.0.2.99"}, // only the wildcard: left out
	}}
	tr := &countingTransport{serve: func(r *http.Request) *http.Response {
		body := "<html><title>Welcome</title></html>"
		if r.URL.Host == "vpn.example.gov" {
			body = `<html><head><title>GlobalProtect Portal</title></head><body>globalprotect</body></html>`
		}
		return &http.Response{StatusCode: http.StatusOK, Header: http.Header{"Content-Type": {"text/html"}, "Server": {"test"}}, Body: io.NopCloser(strings.NewReader(body)), Request: r}
	}}
	inv, err := Run(context.Background(), Options{Domain: "example.gov", Scope: scope(true), Active: true, Resolver: dns, CT: fakeCT{},
		Wordlist: []string{"vpn", "portal", "nothing"}, HTTP: &http.Client{Transport: tr}, Now: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	byName := map[string]Asset{}
	for _, a := range inv.Assets {
		byName[a.Name] = a
	}
	if _, ok := byName["portal.example.gov"]; ok {
		t.Error("a wildcard-only name was added")
	}
	vpn, ok := byName["vpn.example.gov"]
	if !ok || !slices.Contains(vpn.Sources, SourceBruteForce) || len(vpn.Services) != 2 {
		t.Fatalf("vpn = %+v", vpn)
	}
	if !slices.Contains(vpn.Services[0].Tech, "Palo Alto GlobalProtect") || !slices.ContainsFunc(vpn.Notable, func(n string) bool { return strings.Contains(n, "remote access gateway") }) {
		t.Errorf("vpn service = %+v notable %v", vpn.Services, vpn.Notable)
	}
	if !slices.ContainsFunc(inv.Notes, func(n string) bool { return strings.Contains(n, "wildcard") }) {
		t.Errorf("notes = %v", inv.Notes)
	}
	for _, h := range tr.hosts {
		if h != "vpn.example.gov" && h != "example.gov" {
			t.Errorf("a probe went to %s", h)
		}
	}
}

// Nothing is added to a scope without being named, and only names of the
// inventory can be.
func TestAddToScope(t *testing.T) {
	inv := Inventory{Domain: "example.gov", Assets: []Asset{{Name: "www.example.gov"}, {Name: "vpn.example.gov"}}}
	path := filepath.Join(t.TempDir(), "scope.toml")
	if err := os.WriteFile(path, []byte("hosts = [\"example.gov\"]\ndomains = [\"example.gov\"]\nmax_requests = 50\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := AddToScope(path, inv, nil); err == nil {
		t.Error("an empty pick was accepted")
	}
	if _, err := AddToScope(path, inv, []string{"evil.test"}); err == nil || !strings.Contains(err.Error(), "not in the inventory") {
		t.Errorf("a name outside the inventory: %v", err)
	}
	added, err := AddToScope(path, inv, []string{"WWW.example.gov", "www.example.gov"})
	if err != nil || !slices.Equal(added, []string{"www.example.gov"}) {
		t.Fatalf("added %v, %v", added, err)
	}
	s, err := authz.LoadScopeFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(s.Hosts, []string{"example.gov", "www.example.gov"}) || s.MaxRequests != 50 || slices.Contains(s.Hosts, "vpn.example.gov") {
		t.Errorf("scope = %+v", s)
	}
	if _, err := os.Stat(path + ".bak"); err != nil {
		t.Errorf("no backup: %v", err)
	}
}

func TestCrtShNames(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("q") != "%.example.gov" || r.URL.Query().Get("output") != "json" {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		_, _ = w.Write([]byte(`[{"name_value":"www.example.gov\nmail.example.gov"},{"name_value":"*.example.gov"},{"name_value":"www.example.gov"}]`))
	}))
	t.Cleanup(srv.Close)
	names, err := CrtSh{BaseURL: srv.URL + "/"}.Names(context.Background(), "example.gov")
	if err != nil || !slices.Equal(names, []string{"*.example.gov", "mail.example.gov", "www.example.gov"}) {
		t.Errorf("names = %v, %v", names, err)
	}
	bad := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusBadGateway) }))
	t.Cleanup(bad.Close)
	if _, err := (CrtSh{BaseURL: bad.URL + "/"}).Names(context.Background(), "example.gov"); err == nil {
		t.Error("a failed answer was accepted")
	}
}

func TestFingerprintAndTitle(t *testing.T) {
	ex := dast.Exchange{RespHeaders: map[string]string{"X-Powered-By": "PHP/8.1", "Set-Cookie": "PHPSESSID=x; path=/"},
		RespBody: `<html><head><title> Town  of
		Example </title><meta name="generator" content="WordPress 6.4"></head><body><link href="/wp-content/x.css"></body></html>`}
	got := fingerprint(ex)
	for _, want := range []string{"PHP", "PHP/8.1", "WordPress", "WordPress 6.4"} {
		if !slices.Contains(got, want) {
			t.Errorf("fingerprint %v lacks %s", got, want)
		}
	}
	if title(ex.RespBody) != "Town of Example" {
		t.Errorf("title = %q", title(ex.RespBody))
	}
	a := &Asset{Name: "admin.example.gov", Services: []Service{{URL: "https://admin.example.gov/", Title: "Site Admin Login"}}}
	notable(a, "example.gov")
	if len(a.Notable) != 1 || !strings.Contains(a.Notable[0], "administration page") {
		t.Errorf("notable = %v", a.Notable)
	}
}

// A name whose address lookup times out is not a dangling CNAME: DNS gave
// no answer, and the inventory says so.
func TestResolveTimeoutIsNotDangling(t *testing.T) {
	d := &recordingDNS{cname: map[string]string{"shop.example.gov": "shop.saas.example.net"}, timeout: map[string]bool{"shop.example.gov": true}}
	a := &Asset{Name: "shop.example.gov"}
	resolveAsset(context.Background(), d, a)
	notable(a, "example.gov")
	if a.Resolves || a.LookupError == "" || a.CNAME != "shop.saas.example.net" {
		t.Fatalf("asset %+v", a)
	}
	for _, n := range a.Notable {
		if strings.Contains(n, "dangling") {
			t.Fatalf("a timed-out lookup was flagged: %q", n)
		}
	}
	d.timeout = nil
	b := &Asset{Name: "shop.example.gov"}
	resolveAsset(context.Background(), d, b)
	notable(b, "example.gov")
	if b.LookupError != "" || len(b.Notable) == 0 || !strings.Contains(b.Notable[0], "dangling CNAME") {
		t.Fatalf("a name with no record must stay dangling: %+v", b)
	}
}

// A page title cut to length stays valid UTF-8.
func TestClipKeepsUTF8(t *testing.T) {
	got := clip("Société générale", 4)
	if !utf8.ValidString(got) || got != "Soci..." {
		t.Fatalf("clip = %q", got)
	}
}
