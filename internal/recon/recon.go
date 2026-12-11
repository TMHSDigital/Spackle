// Package recon builds an inventory of an organization's internet-facing
// assets under the root domains of a scope. Passive recon reads
// Certificate Transparency logs and DNS records through a resolver and
// sends nothing to the assets themselves. Active recon, which the scope
// must allow, adds DNS brute force and probes the names it found over HTTP
// and HTTPS through the scope gate. Recon never widens a scope: the
// operator chooses which assets to add (spackle scope add).
package recon

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/TMHSDigital/spackle/internal/textx"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/TMHSDigital/spackle/internal/authz"
	"github.com/TMHSDigital/spackle/internal/config"
	"github.com/TMHSDigital/spackle/internal/dast"
)

// Sources of an asset.
const (
	SourceCT         = "certificate-transparency"
	SourceDNSMX      = "dns-mx"
	SourceDNSNS      = "dns-ns"
	SourceRoot       = "root-domain"
	SourceBruteForce = "dns-brute-force"
)

// maxAssets bounds the inventory, and maxProbed the names probed over HTTP.
const (
	maxAssets = 2000
	maxProbed = 100
)

// Resolver answers the DNS lookups. net.DefaultResolver satisfies it.
type Resolver interface {
	LookupHost(ctx context.Context, host string) ([]string, error)
	LookupCNAME(ctx context.Context, host string) (string, error)
	LookupMX(ctx context.Context, name string) ([]*net.MX, error)
	LookupNS(ctx context.Context, name string) ([]*net.NS, error)
}

// CTSource lists the names Certificate Transparency logs hold for a domain.
type CTSource interface {
	Names(ctx context.Context, domain string) ([]string, error)
}

// Service is one web service of an asset, from active probing.
type Service struct {
	URL       string    `json:"url"`
	Status    int       `json:"status"`
	Title     string    `json:"title,omitempty"`
	Server    string    `json:"server,omitempty"`
	Tech      []string  `json:"tech"`
	TLS       string    `json:"tls,omitempty"`
	CertNames string    `json:"certificate_subject,omitempty"`
	NotAfter  time.Time `json:"certificate_not_after,omitzero"`
	Error     string    `json:"error,omitempty"`
}

// Asset is one name of the inventory.
type Asset struct {
	Name      string   `json:"name"`
	Sources   []string `json:"sources"`
	Addresses []string `json:"addresses"`
	CNAME     string   `json:"cname,omitempty"`
	// Resolves is false for a name a source lists that has no address now.
	Resolves bool `json:"resolves"`
	// LookupError says why the address lookup failed when DNS gave no
	// answer (a timeout or a server failure) rather than "no such name".
	LookupError string    `json:"lookup_error,omitempty"`
	Services    []Service `json:"services"`
	Notable     []string  `json:"notable"`
}

// Inventory is the result of recon.
type Inventory struct {
	Domain    string    `json:"domain"`
	Generated time.Time `json:"generated"`
	Mode      string    `json:"mode"` // passive or active
	Assets    []Asset   `json:"assets"`
	Notes     []string  `json:"notes"`
}

// Options configure Run.
type Options struct {
	Domain string
	// Scope is the operator's scope file, loaded. Its domains must cover
	// Domain; for Active its allow_active_recon must be true.
	Scope    config.Scope
	Active   bool
	Resolver Resolver
	CT       CTSource
	// Wordlist is the brute-force list; nil means the built-in one.
	Wordlist []string
	// HTTP is the client active probes use; nil means the default.
	HTTP *http.Client
	Now  func() time.Time
	Log  io.Writer
}

// ErrNotAllowed is returned when the scope does not allow what was asked.
var ErrNotAllowed = errors.New("recon not allowed by the scope")

// Run builds the inventory of one root domain.
func Run(ctx context.Context, o Options) (Inventory, error) {
	domain, err := authz.ParseDomain(o.Domain)
	if err != nil {
		return Inventory{}, err
	}
	if !underAny(domain, o.Scope.Domains) {
		return Inventory{}, fmt.Errorf("%w: %s is not one of the scope's domains (%s). Add domains = [\"%s\"] to the scope file if you are authorized to map it", ErrNotAllowed, domain, strings.Join(o.Scope.Domains, ", "), domain)
	}
	if o.Active && !o.Scope.AllowActiveRecon {
		return Inventory{}, fmt.Errorf("%w: --active sends queries and requests to the organization's own servers, and the scope file does not allow it. Add allow_active_recon = true to the scope file once the authorization covers active testing", ErrNotAllowed)
	}
	if o.Resolver == nil {
		o.Resolver = net.DefaultResolver
	}
	if o.CT == nil {
		o.CT = CrtSh{}
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	inv := Inventory{Domain: domain, Generated: o.Now().UTC().Truncate(time.Second), Mode: "passive", Assets: []Asset{}, Notes: []string{}}
	if o.Active {
		inv.Mode = "active"
	}
	assets := map[string]*Asset{}
	add := func(name, source string) {
		name = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(name)), ".")
		name = strings.TrimPrefix(name, "*.")
		if name == "" || !underAny(name, []string{domain}) {
			return
		}
		if _, err := authz.ParseDomain(name); err != nil && name != domain {
			return
		}
		a := assets[name]
		if a == nil {
			if len(assets) >= maxAssets {
				return
			}
			a = &Asset{Name: name, Addresses: []string{}, Services: []Service{}, Notable: []string{}}
			assets[name] = a
		}
		if !slices.Contains(a.Sources, source) {
			a.Sources = append(a.Sources, source)
			sort.Strings(a.Sources)
		}
	}
	add(domain, SourceRoot)

	// Passive: Certificate Transparency.
	names, err := o.CT.Names(ctx, domain)
	if err != nil {
		inv.Notes = append(inv.Notes, "Certificate Transparency could not be read: "+clip(err.Error(), 200))
	}
	for _, n := range names {
		add(n, SourceCT)
	}
	// Passive: the domain's own DNS records.
	if mx, err := o.Resolver.LookupMX(ctx, domain); err == nil {
		for _, m := range mx {
			add(m.Host, SourceDNSMX)
		}
	}
	if ns, err := o.Resolver.LookupNS(ctx, domain); err == nil {
		for _, n := range ns {
			add(n.Host, SourceDNSNS)
		}
	}

	// Active: brute force, with wildcard detection.
	if o.Active {
		bruteForce(ctx, o, domain, add, &inv)
	}

	// Resolve every name, and note dangling CNAMEs.
	failed := 0
	for _, a := range assets {
		if ctx.Err() != nil {
			inv.Notes = append(inv.Notes, "Stopped before every name was resolved.")
			break
		}
		resolveAsset(ctx, o.Resolver, a)
		if a.LookupError != "" {
			failed++
		}
	}
	if failed > 0 {
		inv.Notes = append(inv.Notes, fmt.Sprintf("DNS gave no answer for %d names (a timeout or a server failure): they are listed without addresses, are not probed, and are not judged dangling. Run recon again to retry them.", failed))
	}

	if o.Active {
		probe(ctx, o, assets, &inv)
	}
	for _, a := range assets {
		notable(a, domain)
		inv.Assets = append(inv.Assets, *a)
	}
	sort.Slice(inv.Assets, func(i, j int) bool { return inv.Assets[i].Name < inv.Assets[j].Name })
	if len(assets) >= maxAssets {
		inv.Notes = append(inv.Notes, fmt.Sprintf("The inventory stopped at %d names.", maxAssets))
	}
	return inv, ctx.Err()
}

func underAny(name string, domains []string) bool {
	for _, d := range domains {
		if name == d || strings.HasSuffix(name, "."+d) {
			return true
		}
	}
	return false
}

// clip bounds s to n bytes without splitting a UTF-8 character.
func clip(s string, n int) string { return textx.Clip(s, n) }

func resolveAsset(ctx context.Context, r Resolver, a *Asset) {
	cctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	cname, err := r.LookupCNAME(cctx, a.Name)
	cancel()
	if err == nil {
		cname = strings.TrimSuffix(strings.ToLower(cname), ".")
		if cname != "" && cname != a.Name {
			a.CNAME = cname
		}
	}
	hctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	addrs, err := r.LookupHost(hctx, a.Name)
	switch {
	case err == nil && len(addrs) > 0:
		sort.Strings(addrs)
		a.Addresses, a.Resolves = addrs, true
	case err != nil && !isNotFound(err):
		// A timeout or a server failure says nothing about the name: it is
		// not reported as unresolved, and so not as a dangling CNAME.
		a.LookupError = clip(err.Error(), 200)
	}
}

// isNotFound reports whether a lookup error means the name has no record.
func isNotFound(err error) bool {
	var dnsErr *net.DNSError
	return errors.As(err, &dnsErr) && dnsErr.IsNotFound
}

// bruteForce queries common names under the domain. A wildcard record,
// detected with a random name, makes every name resolve; names that
// resolve to the wildcard's addresses are not added.
func bruteForce(ctx context.Context, o Options, domain string, add func(string, string), inv *Inventory) {
	words := o.Wordlist
	if words == nil {
		words = defaultWords
	}
	var b [6]byte
	_, _ = rand.Read(b[:])
	probeName := "spackle-wildcard-" + hex.EncodeToString(b[:]) + "." + domain
	wildcard, _ := o.Resolver.LookupHost(ctx, probeName)
	if len(wildcard) > 0 {
		sort.Strings(wildcard)
		inv.Notes = append(inv.Notes, fmt.Sprintf("%s has a wildcard DNS record (%s): brute-forced names that resolve only to it were left out.", domain, strings.Join(wildcard, ", ")))
	}
	for _, w := range words {
		if ctx.Err() != nil {
			return
		}
		name := w + "." + domain
		qctx, cancel := context.WithTimeout(ctx, 5*time.Second)
		addrs, err := o.Resolver.LookupHost(qctx, name)
		cancel()
		if err != nil || len(addrs) == 0 {
			continue
		}
		sort.Strings(addrs)
		if len(wildcard) > 0 && slices.Equal(addrs, wildcard) {
			continue
		}
		add(name, SourceBruteForce)
	}
}

// probe requests https:// and http:// of every resolving name, through a
// client the scope gate made for exactly those names under the scope's
// domains, within the scope's request cap and rate.
func probe(ctx context.Context, o Options, assets map[string]*Asset, inv *Inventory) {
	var hosts []string
	for n, a := range assets {
		if a.Resolves {
			hosts = append(hosts, n)
		}
	}
	sort.Strings(hosts)
	if len(hosts) > maxProbed {
		inv.Notes = append(inv.Notes, fmt.Sprintf("%d names resolve; the first %d were probed.", len(hosts), maxProbed))
		hosts = hosts[:maxProbed]
	}
	if len(hosts) == 0 {
		return
	}
	scope := config.Scope{Hosts: hosts, MaxRequests: o.Scope.MaxRequests, RequestsPerSecond: o.Scope.RequestsPerSecond,
		Statement: "active recon of " + o.Domain + ": names found under the scope's domains"}
	grant, err := authz.Gate(&url.URL{Scheme: "https", Host: hosts[0], Path: "/"}, authz.Options{Config: scope})
	if err != nil {
		inv.Notes = append(inv.Notes, "The probes were not sent: "+clip(err.Error(), 200))
		return
	}
	client, err := dast.NewClient(grant, dast.ClientOptions{HTTP: o.HTTP, UserAgent: "spackle (authorized security testing: recon)"})
	if err != nil {
		inv.Notes = append(inv.Notes, "The probes were not sent: "+clip(err.Error(), 200))
		return
	}
	for _, h := range hosts {
		for _, scheme := range []string{"https", "http"} {
			if ctx.Err() != nil || client.AtCap() {
				inv.Notes = append(inv.Notes, "The probes stopped at the scope's request cap or on interrupt.")
				return
			}
			u := scheme + "://" + h + "/"
			ex, err := client.Do(ctx, "GET", u, nil, nil)
			s := Service{URL: u, Status: ex.Status, Tech: []string{}}
			if err != nil && ex.Status == 0 {
				s.Error = clip(err.Error(), 200)
				if !strings.Contains(s.Error, "x509") && !strings.Contains(s.Error, "certificate") {
					continue // nothing listens there
				}
			}
			s.Title = title(ex.RespBody)
			s.Server = ex.RespHeaders["Server"]
			s.Tech = fingerprint(ex)
			if ex.TLS != nil {
				s.TLS, s.CertNames, s.NotAfter = ex.TLS.Version, ex.TLS.Subject, ex.TLS.NotAfter
			}
			assets[h].Services = append(assets[h].Services, s)
		}
	}
}

var (
	titleRe     = regexp.MustCompile(`(?is)<title[^>]*>(.*?)</title>`)
	generatorRe = regexp.MustCompile(`(?i)<meta[^>]+name=["']generator["'][^>]+content=["']([^"']+)`)
)

func title(body string) string {
	m := titleRe.FindStringSubmatch(body)
	if m == nil {
		return ""
	}
	return clip(strings.Join(strings.Fields(m[1]), " "), 120)
}

// fingerprint names the server software and frameworks the response shows
// in its headers, cookies and HTML.
func fingerprint(ex dast.Exchange) []string {
	var out []string
	addT := func(s string) {
		if s != "" && !slices.Contains(out, s) {
			out = append(out, s)
		}
	}
	h := ex.RespHeaders
	if v := h["X-Powered-By"]; v != "" {
		addT(clip(v, 60))
	}
	if v := h["X-Aspnet-Version"]; v != "" {
		addT("ASP.NET " + clip(v, 20))
	}
	cookies := strings.ToLower(h["Set-Cookie"])
	body := strings.ToLower(ex.RespBody)
	for _, sig := range []struct{ name, where, needle string }{
		{"PHP", "cookie", "phpsessid"}, {"Java servlet", "cookie", "jsessionid"}, {"ASP.NET", "cookie", "asp.net_sessionid"},
		{"WordPress", "body", "/wp-content/"}, {"WordPress", "body", "/wp-includes/"}, {"Drupal", "body", "drupal-settings-json"},
		{"Joomla", "body", "/media/system/js/"}, {"Microsoft Outlook Web App", "body", "/owa/auth/"}, {"Citrix Gateway", "body", "citrix"},
		{"Fortinet FortiGate", "body", "fortinet"}, {"Palo Alto GlobalProtect", "body", "globalprotect"}, {"Pulse Secure", "body", "pulse secure"},
	} {
		src := body
		if sig.where == "cookie" {
			src = cookies
		}
		if strings.Contains(src, sig.needle) {
			addT(sig.name)
		}
	}
	if m := generatorRe.FindStringSubmatch(ex.RespBody); m != nil {
		addT(clip(m[1], 60))
	}
	sort.Strings(out)
	return out
}

var internalName = regexp.MustCompile(`(^|[.-])(internal|intranet|corp|dev|test|staging|stage|uat|qa|local|lan|admin|backup)([.-]|$)`)

// notable flags what an operator should look at first.
func notable(a *Asset, domain string) {
	flag := func(s string) {
		if !slices.Contains(a.Notable, s) {
			a.Notable = append(a.Notable, s)
		}
	}
	if a.CNAME != "" && !a.Resolves && a.LookupError == "" {
		flag("dangling CNAME to " + a.CNAME + ": if that name can be claimed, whoever claims it controls " + a.Name)
	}
	if sub := strings.TrimSuffix(a.Name, "."+domain); sub != a.Name && internalName.MatchString(sub) && slices.Contains(a.Sources, SourceCT) {
		flag("a certificate names what looks like an internal or test host")
	}
	for _, s := range a.Services {
		t := strings.ToLower(s.Title)
		switch {
		case slices.ContainsFunc(s.Tech, func(x string) bool {
			return strings.Contains(x, "Citrix") || strings.Contains(x, "FortiGate") || strings.Contains(x, "GlobalProtect") || strings.Contains(x, "Pulse")
		}) || strings.Contains(t, "vpn") || strings.Contains(t, "remote desktop") || strings.Contains(t, "rd web"):
			flag("remote access gateway at " + s.URL)
		case strings.Contains(t, "admin") || strings.Contains(t, "phpmyadmin") || strings.Contains(t, "dashboard"):
			flag("administration page at " + s.URL)
		case strings.Contains(t, "login") || strings.Contains(t, "sign in") || strings.Contains(t, "log in"):
			flag("login page at " + s.URL)
		}
	}
	sort.Strings(a.Notable)
}

// defaultWords are common names of small-organization hosts.
var defaultWords = []string{
	"www", "mail", "webmail", "smtp", "imap", "pop", "mx", "autodiscover", "owa", "exchange", "remote", "vpn", "sslvpn", "gateway", "citrix",
	"portal", "intranet", "extranet", "sso", "login", "auth", "adfs", "sts", "admin", "cpanel", "webdisk", "ftp", "sftp", "files", "share",
	"cloud", "nas", "backup", "dev", "test", "staging", "stage", "uat", "qa", "demo", "beta", "old", "legacy", "new", "api", "app", "apps",
	"m", "mobile", "shop", "store", "pay", "billing", "secure", "support", "help", "helpdesk", "ticket", "status", "docs", "wiki", "git",
	"gitlab", "jenkins", "jira", "confluence", "crm", "erp", "hr", "payroll", "gis", "maps", "permits", "court", "police", "fire", "library",
	"parks", "clerk", "tax", "water", "utilities", "meetings", "agenda", "video", "cam", "camera", "nvr", "voip", "pbx", "sip", "time",
}

// CrtSh reads Certificate Transparency names from crt.sh. It sends only the
// domain to crt.sh, never a request to the domain's hosts.
type CrtSh struct {
	BaseURL string
	HTTP    *http.Client
}

// Names returns the names of the certificates crt.sh knows under domain.
func (c CrtSh) Names(ctx context.Context, domain string) ([]string, error) {
	base := c.BaseURL
	if base == "" {
		base = "https://crt.sh/"
	}
	hc := c.HTTP
	if hc == nil {
		hc = &http.Client{Timeout: 60 * time.Second}
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, base+"?q="+url.QueryEscape("%."+domain)+"&output=json", nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "spackle (authorized security testing: recon)")
	resp, err := hc.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("crt.sh answered with status %d", resp.StatusCode)
	}
	var rows []struct {
		NameValue string `json:"name_value"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 64<<20)).Decode(&rows); err != nil {
		return nil, fmt.Errorf("crt.sh's answer is not what was expected: %w", err)
	}
	var out []string
	for _, r := range rows {
		for _, n := range strings.Split(r.NameValue, "\n") {
			if n = strings.TrimSpace(n); n != "" && !slices.Contains(out, n) {
				out = append(out, n)
			}
		}
	}
	sort.Strings(out)
	return out, nil
}
