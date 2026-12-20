// Package netscan discovers the services on the addresses of an authorized
// network range: TCP connect scans from Go (no raw sockets, no root),
// banners and protocol handshakes for the software and version, findings
// that need no CVE (Telnet, exposed databases, remote access, file
// sharing), and version to CVE matching from a feed the operator supplies.
// Every connection is checked against an authz.NetGrant first, and the
// scope's connection cap and rate apply.
package netscan

import (
	"bufio"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/TMHSDigital/spackle/internal/authz"
	"github.com/TMHSDigital/spackle/internal/finding"
	"github.com/TMHSDigital/spackle/internal/seed"
	"github.com/TMHSDigital/spackle/internal/textx"
)

// Source is the seeder name of network leads.
const Source = "netscan"

const (
	dialTimeout   = 2 * time.Second
	bannerTimeout = 3 * time.Second
	maxBanner     = 2048
)

// Dialer opens TCP connections; *net.Dialer satisfies it.
type Dialer interface {
	DialContext(ctx context.Context, network, address string) (net.Conn, error)
}

// Banner is what one open port answered, recorded as evidence.
type Banner struct {
	ID      string    `json:"id"` // "N-0001"
	Address string    `json:"address"`
	Port    int       `json:"port"`
	Probe   string    `json:"probe"` // what was sent: "none" (the service spoke first), "http-head", "tls"
	Answer  string    `json:"answer"`
	TLS     string    `json:"tls,omitempty"`
	At      time.Time `json:"at"`
}

// Service is an identified service.
type Service struct {
	Address string `json:"address"`
	Port    int    `json:"port"`
	Name    string `json:"name"`    // ssh, ftp, smtp, http, ...
	Product string `json:"product"` // openssh, nginx, ...
	Version string `json:"version"`
	Banner  string `json:"banner_id"`
}

// Options configure Scan.
type Options struct {
	Grant  *authz.NetGrant
	Dialer Dialer
	Feed   *Feed
	Now    func() time.Time
	// Record is called once per open port, never from two goroutines at once.
	Record func(Banner) error
	// Sleep waits between connection starts; the default ends early when
	// the context does.
	Sleep func(time.Duration)
	// DialTimeout bounds one connection attempt; zero means two seconds.
	DialTimeout time.Duration
	// Start is the position in the scan order to begin at: a resumed scan
	// passes the Next of the run it continues, and skips what that run
	// tried. The connection cap counts from here.
	Start int
	// FirstID is the number of the last banner already recorded: a resumed
	// scan numbers its banners after those of the run it continues.
	FirstID int
}

// Result is what a scan found.
type Result struct {
	Services []Service
	Leads    []seed.Lead
	Notes    []string
	Attempts int
	// Next is the first position in the scan order that was not tried:
	// every address and port before it was. It equals Total when the scan
	// tried everything, and is less after a cap, an interruption or a
	// failed Record. NextAt names the address and port at Next.
	Next   int
	NextAt string
	// Total is the number of positions in the scan order: every address of
	// the range times every port of the policy.
	Total int
	// Order identifies the scan order (the range and the port list), so a
	// resumed scan can check that Next means the same thing to it.
	Order string
}

// Order identifies the scan order of a grant: its range and a digest of its
// port list. Two scans with the same Order try the same address and port at
// each position.
func Order(g *authz.NetGrant) string {
	h := sha256.New()
	for _, p := range g.Ports() {
		fmt.Fprintf(h, "%d,", p)
	}
	return fmt.Sprintf("%s ports:%x", g.Target(), h.Sum(nil)[:6])
}

// maxInFlight bounds the connections open at once. A port behind a firewall
// that drops the SYN holds a worker for the whole dial timeout, so the pool
// is what lets the scan reach the scope's rate on a filtered network.
const maxInFlight = 256

// Scan connects to every address of the grant's target on the ports of
// its policy, within its connection cap and rate. Connections start at the
// scope's rate and run side by side, and the work goes port by port across
// all addresses, so a cap or an interruption leaves an even pass over every
// host rather than whole hosts untried.
func Scan(ctx context.Context, o Options) (Result, error) {
	if o.Grant == nil {
		return Result{}, fmt.Errorf("%w: a network scan needs a grant from authz.GateNetwork", authz.ErrNotAuthorized)
	}
	if o.DialTimeout <= 0 {
		o.DialTimeout = dialTimeout
	}
	if o.Dialer == nil {
		o.Dialer = &net.Dialer{Timeout: o.DialTimeout}
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	if o.Sleep == nil {
		o.Sleep = func(d time.Duration) {
			t := time.NewTimer(d)
			defer t.Stop()
			select {
			case <-ctx.Done():
			case <-t.C:
			}
		}
	}
	interval := time.Duration(float64(time.Second) / o.Grant.Rate())
	ports := o.Grant.Ports()
	var addrs []netip.Addr
	target := o.Grant.Target()
	for addr := target.Addr(); addr.IsValid() && target.Contains(addr); addr = addr.Next() {
		addrs = append(addrs, addr)
	}
	total := len(addrs) * len(ports)
	if o.Start < 0 || o.Start > total {
		return Result{}, fmt.Errorf("the scan order has %d positions, so it cannot start at %d", total, o.Start)
	}
	start := o.Start
	limit := min(total, start+o.Grant.MaxConnections())
	at := func(i int) (netip.Addr, int) { return addrs[i%len(addrs)], ports[i/len(addrs)] }

	type job struct {
		addr netip.Addr
		port int
		slot int
	}
	type found struct {
		svc   Service
		leads []seed.Lead
	}
	var (
		mu        sync.Mutex
		nextID    = o.FirstID
		recordErr error
		all       []found
		wg        sync.WaitGroup
		// tried marks the positions from start to limit that were tried
		// to the end (or that the grant does not permit), so Next is the
		// first one that was not.
		tried = make([]bool, limit-start)
	)
	jobs := make(chan job)
	workers := min(maxInFlight, max(1, limit), max(1, int(o.Grant.Rate()*(o.DialTimeout+bannerTimeout).Seconds())))
	for range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := range jobs {
				b, open := probe(ctx, o.Dialer, j.addr, j.port, o.DialTimeout)
				if !open {
					// A dial the interruption cut short tried nothing.
					if ctx.Err() == nil {
						mu.Lock()
						tried[j.slot-start] = true
						mu.Unlock()
					}
					continue
				}
				mu.Lock()
				nextID++
				b.ID, b.At = fmt.Sprintf("N-%04d", nextID), o.Now().UTC()
				if o.Record != nil && recordErr == nil {
					recordErr = o.Record(b)
				}
				// A banner that could not be recorded has no evidence: the
				// position counts as not tried.
				tried[j.slot-start] = recordErr == nil
				mu.Unlock()
				svc := identify(b)
				f := found{svc: svc, leads: serviceLeads(svc, b)}
				if o.Feed != nil {
					f.leads = append(f.leads, o.Feed.leads(svc, b)...)
				}
				mu.Lock()
				all = append(all, f)
				mu.Unlock()
			}
		}()
	}

	res := Result{Total: total, Order: Order(o.Grant)}
	failed := func() bool {
		mu.Lock()
		defer mu.Unlock()
		return recordErr != nil
	}
	for i := start; i < limit; i++ {
		j := job{slot: i}
		j.addr, j.port = at(i)
		if err := o.Grant.Permits(j.addr, j.port); err != nil {
			mu.Lock()
			tried[i-start] = true
			mu.Unlock()
			continue
		}
		if res.Attempts > 0 {
			o.Sleep(interval)
		}
		// Once a banner could not be recorded, connecting on would find
		// services with no evidence: stop here.
		if ctx.Err() != nil || failed() {
			break
		}
		select {
		case jobs <- j:
			res.Attempts++
		case <-ctx.Done():
		}
	}
	close(jobs)
	wg.Wait()

	res.Next = limit
	for i, ok := range tried {
		if !ok {
			res.Next = start + i
			break
		}
	}
	if res.Next < total {
		a, p := at(res.Next)
		res.NextAt = netip.AddrPortFrom(a, uint16(p)).String() //nolint:gosec // ports come from the grant, 1 to 65535
	}

	slices.SortFunc(all, func(a, b found) int {
		if c := netip.MustParseAddr(a.svc.Address).Compare(netip.MustParseAddr(b.svc.Address)); c != 0 {
			return c
		}
		return a.svc.Port - b.svc.Port
	})
	for _, f := range all {
		res.Services = append(res.Services, f.svc)
		res.Leads = append(res.Leads, f.leads...)
	}
	if err := ctx.Err(); err != nil {
		return res, err
	}
	if recordErr != nil {
		return res, recordErr
	}
	if limit < total {
		if start == 0 {
			res.Notes = append(res.Notes, capNote(o.Grant.MaxConnections(), total, addrs, ports))
		} else {
			res.Notes = append(res.Notes, fmt.Sprintf("The scope's cap of %d connections was reached: this run tried positions %d to %d of the %d in the scan order, and %s and the addresses and ports after it were not tried. Resume the run again to continue.",
				o.Grant.MaxConnections(), start+1, limit, total, res.NextAt))
		}
	}
	return res, nil
}

// capNote says how far a capped scan got. The work goes port by port across
// all addresses, so the coverage is a number of ports tried everywhere and
// part of one more.
func capNote(capped, total int, addrs []netip.Addr, ports []int) string {
	full, part := capped/len(addrs), capped%len(addrs)
	var b strings.Builder
	fmt.Fprintf(&b, "The scope's cap of %d connections was reached before every address and port was tried: %d of the %d connections the scope allows were made. ", capped, capped, total)
	switch {
	case full == 0:
		fmt.Fprintf(&b, "Only port %d was tried, on %d of the %d addresses (%s to %s). ", ports[0], part, len(addrs), addrs[0], addrs[part-1])
	case part == 0:
		fmt.Fprintf(&b, "All %d addresses were tried on the first %d of the %d ports in the policy (up to port %d); ports %d and above were not tried. ", len(addrs), full, len(ports), ports[full-1], ports[full])
	default:
		fmt.Fprintf(&b, "All %d addresses were tried on the first %d of the %d ports in the policy (up to port %d), and port %d on %d of them (%s to %s); the rest were not tried. ", len(addrs), full, len(ports), ports[full-1], ports[full], part, addrs[0], addrs[part-1])
	}
	b.WriteString("Raise max_connections in the scope to cover more.")
	return b.String()
}

// httpPorts get a HEAD request; tlsPorts a TLS handshake first.
var (
	httpPorts = map[int]bool{80: true, 8000: true, 8080: true, 443: true, 8443: true, 5985: true, 9200: true, 2375: true}
	tlsPorts  = map[int]bool{443: true, 8443: true, 465: true, 636: true, 993: true, 995: true, 5986: true}
)

// probe connects, and reads what the service says first or what it
// answers to a harmless request.
func probe(ctx context.Context, d Dialer, addr netip.Addr, port int, timeout time.Duration) (Banner, bool) {
	hostport := netip.AddrPortFrom(addr, uint16(port)).String() //nolint:gosec // ports come from the grant, 1 to 65535
	dctx, cancel := context.WithTimeout(ctx, timeout)
	conn, err := d.DialContext(dctx, "tcp", hostport)
	cancel()
	if err != nil {
		return Banner{}, false
	}
	defer func() { _ = conn.Close() }()
	b := Banner{Address: addr.String(), Port: port, Probe: "none"}
	_ = conn.SetDeadline(time.Now().Add(bannerTimeout))
	rw := conn
	if tlsPorts[port] {
		tc := tls.Client(conn, &tls.Config{InsecureSkipVerify: true, ServerName: addr.String()}) //nolint:gosec // the handshake only identifies the service; nothing is sent that needs a trusted peer
		if err := tc.HandshakeContext(ctx); err == nil {
			b.Probe, b.TLS = "tls", tls.VersionName(tc.ConnectionState().Version)
			rw = tc
		}
	}
	if httpPorts[port] {
		if b.Probe == "tls" {
			b.Probe = "tls+http-head"
		} else {
			b.Probe = "http-head"
		}
		_, _ = fmt.Fprintf(rw, "HEAD / HTTP/1.0\r\nHost: %s\r\nUser-Agent: spackle (authorized security testing)\r\n\r\n", addr)
	}
	buf := make([]byte, maxBanner)
	n, _ := bufio.NewReader(rw).Read(buf)
	b.Answer = printable(string(buf[:n]))
	return b, true
}

func printable(s string) string {
	return strings.Map(func(r rune) rune {
		if r == '\n' || r == '\t' || (r >= 0x20 && r < 0x7f) || r > 0x9f && r != 0xfffd {
			return r
		}
		if r == '\r' {
			return -1
		}
		return '.'
	}, s)
}

var (
	sshRe    = regexp.MustCompile(`^SSH-[\d.]+-([A-Za-z]+)[_-]([\w.]+)`)
	ftpRe    = regexp.MustCompile(`(?i)^220[ -].*?\b(ProFTPD|vsFTPd|Pure-FTPd|FileZilla Server|Microsoft FTP Service)[ (]*([\d.]*)`)
	smtpRe   = regexp.MustCompile(`(?i)^220[ -].*?\b(Postfix|Exim|Sendmail|Microsoft ESMTP MAIL Service)(?:[ /]([\d.]+))?`)
	serverRe = regexp.MustCompile(`(?im)^Server:\s*([A-Za-z][\w.-]*)(?:/([\w.]+))?`)
)

// knownNames are the usual services of ports that do not speak first.
var knownNames = map[int]string{23: "telnet", 139: "netbios", 445: "smb", 1433: "mssql", 1521: "oracle", 3306: "mysql", 3389: "rdp",
	5432: "postgresql", 5900: "vnc", 6379: "redis", 11211: "memcached", 27017: "mongodb", 2049: "nfs", 111: "rpcbind", 135: "msrpc", 53: "dns", 389: "ldap"}

func identify(b Banner) Service {
	s := Service{Address: b.Address, Port: b.Port, Banner: b.ID, Name: knownNames[b.Port]}
	a := b.Answer
	switch {
	case sshRe.MatchString(a):
		m := sshRe.FindStringSubmatch(a)
		s.Name, s.Product, s.Version = "ssh", strings.ToLower(m[1]), m[2]
	case ftpRe.MatchString(a):
		m := ftpRe.FindStringSubmatch(a)
		s.Name, s.Product, s.Version = "ftp", strings.ToLower(m[1]), m[2]
	case strings.HasPrefix(a, "220") && smtpRe.MatchString(a):
		m := smtpRe.FindStringSubmatch(a)
		s.Name, s.Product, s.Version = "smtp", strings.ToLower(m[1]), m[2]
	case strings.HasPrefix(a, "HTTP/"):
		s.Name = "http"
		if b.TLS != "" {
			s.Name = "https"
		}
		if m := serverRe.FindStringSubmatch(a); m != nil {
			s.Product, s.Version = strings.ToLower(m[1]), m[2]
		}
	case strings.HasPrefix(a, "220") && b.Port == 21:
		s.Name = "ftp"
	case b.Port == 23 || strings.Contains(strings.ToLower(a), "login:"):
		s.Name = "telnet"
	}
	if s.Name == "" {
		s.Name = "unknown"
	}
	return s
}

// exposures are services that should not face an untrusted network,
// whatever their version.
var exposures = map[string]struct{ class, severity, title, fix string }{
	"telnet":     {"insecure-transport", "high", "Telnet service", "Turn Telnet off and manage the device over SSH."},
	"rdp":        {"network-exposure", "high", "Remote Desktop exposed", "Reach Remote Desktop only through a VPN or a gateway with multi-factor authentication, and close the port."},
	"smb":        {"network-exposure", "high", "SMB file sharing exposed", "Block SMB (445) at the network edge; file shares belong on the internal network or behind a VPN."},
	"netbios":    {"network-exposure", "medium", "NetBIOS exposed", "Block NetBIOS (139) at the network edge."},
	"vnc":        {"network-exposure", "high", "VNC remote control exposed", "Reach VNC only through a VPN, and close the port."},
	"mssql":      {"network-exposure", "high", "Database port exposed (SQL Server)", "Allow the database port only from the application servers that need it."},
	"mysql":      {"network-exposure", "high", "Database port exposed (MySQL)", "Allow the database port only from the application servers that need it."},
	"postgresql": {"network-exposure", "high", "Database port exposed (PostgreSQL)", "Allow the database port only from the application servers that need it."},
	"oracle":     {"network-exposure", "high", "Database port exposed (Oracle)", "Allow the database port only from the application servers that need it."},
	"mongodb":    {"network-exposure", "high", "Database port exposed (MongoDB)", "Allow the database port only from the application servers that need it, and require authentication."},
	"redis":      {"network-exposure", "high", "Redis exposed", "Bind Redis to the internal network, require a password, and close the port."},
	"memcached":  {"network-exposure", "high", "Memcached exposed", "Bind Memcached to the internal network and close the port; an exposed one is also used for amplification attacks."},
}

func endpoint(s Service) string { return "tcp://" + net.JoinHostPort(s.Address, strconv.Itoa(s.Port)) }

func serviceLeads(s Service, b Banner) []seed.Lead {
	e, ok := exposures[s.Name]
	if !ok {
		return nil
	}
	return []seed.Lead{{Source: Source, RuleID: "exposed-" + s.Name, Class: e.class, Surface: finding.SurfaceInfra, Severity: e.severity,
		Title: e.title + " on " + net.JoinHostPort(s.Address, strconv.Itoa(s.Port)), Method: "TCP", Endpoint: endpoint(s),
		Detail: fmt.Sprintf("Port %d of %s accepts connections from the scanning machine. %s", s.Port, s.Address, exposureWhy(s.Name)),
		Fix:    e.fix, Snippet: clip(b.Answer, 200), Evidence: []string{b.ID}}}
}

func exposureWhy(name string) string {
	switch name {
	case "telnet":
		return "Telnet sends the login and everything after it in clear text."
	case "rdp", "vnc":
		return "Remote control services are among the most attacked on the internet, by password guessing and by known flaws."
	case "smb", "netbios":
		return "File sharing protocols facing an untrusted network have been the way in for worms and ransomware."
	}
	return "A data store reachable from an untrusted network can be read or changed by anyone who gets past, or around, its authentication."
}

// clip bounds s to n bytes without splitting a UTF-8 character.
func clip(s string, n int) string { return textx.Clip(s, n) }

// --- The vulnerability feed ------------------------------------------------

// FeedEntry is one vulnerability of the operator's feed: a product, the
// versions it affects, and its advisory ids.
type FeedEntry struct {
	Product string `json:"product"`
	// Versions lists affected versions exactly; Below affects every version
	// lower than it, and AtOrAbove raises the floor of Below.
	Versions  []string `json:"versions,omitempty"`
	Below     string   `json:"below,omitempty"`
	AtOrAbove string   `json:"at_or_above,omitempty"`
	CVEs      []string `json:"cves"`
	Severity  string   `json:"severity"`
	Title     string   `json:"title"`
	Fix       string   `json:"fix,omitempty"`
}

// Feed is the operator's vulnerability feed.
type Feed struct {
	Entries []FeedEntry `json:"entries"`
}

var cveRe = regexp.MustCompile(`^(CVE-\d{4}-\d{4,}|GHSA-[\w-]+)$`)

// LoadFeed reads a feed file and checks every entry.
func LoadFeed(path string) (*Feed, error) {
	raw, err := os.ReadFile(path) //nolint:gosec // the operator names their feed
	if err != nil {
		return nil, fmt.Errorf("the vulnerability feed cannot be read: %w", err)
	}
	var f Feed
	if err := json.Unmarshal(raw, &f); err != nil {
		return nil, fmt.Errorf("the vulnerability feed %s is not valid JSON: %w", path, err)
	}
	var errs []error
	for i, e := range f.Entries {
		switch {
		case e.Product == "":
			errs = append(errs, fmt.Errorf("entry %d has no product", i+1))
		case len(e.Versions) == 0 && e.Below == "":
			errs = append(errs, fmt.Errorf("entry %d (%s) names no versions and no below", i+1, e.Product))
		case len(e.CVEs) == 0:
			errs = append(errs, fmt.Errorf("entry %d (%s) has no cves", i+1, e.Product))
		}
		for _, c := range e.CVEs {
			if !cveRe.MatchString(c) {
				errs = append(errs, fmt.Errorf("entry %d (%s): %q is not a CVE or GHSA id", i+1, e.Product, c))
			}
		}
		switch e.Severity {
		case "critical", "high", "medium", "low":
		default:
			errs = append(errs, fmt.Errorf("entry %d (%s): severity %q is not critical, high, medium or low", i+1, e.Product, e.Severity))
		}
		f.Entries[i].Product = strings.ToLower(e.Product)
	}
	return &f, errors.Join(errs...)
}

func (f *Feed) leads(s Service, b Banner) []seed.Lead {
	if s.Product == "" || s.Version == "" {
		return nil
	}
	var out []seed.Lead
	for _, e := range f.Entries {
		if e.Product != s.Product || !e.affects(s.Version) {
			continue
		}
		title := e.Title
		if title == "" {
			title = "Known vulnerable " + s.Product + " " + s.Version
		}
		fix := e.Fix
		if fix == "" {
			fix = "Update " + s.Product + " to a version the advisories list as fixed."
		}
		out = append(out, seed.Lead{Source: Source, RuleID: "feed-" + strings.ToLower(e.CVEs[0]), Class: "vulnerable-dependency", Surface: finding.SurfaceInfra,
			Severity: e.Severity, Title: title + " on " + net.JoinHostPort(s.Address, strconv.Itoa(s.Port)), Method: "TCP", Endpoint: endpoint(s),
			Detail: fmt.Sprintf("The service on port %d of %s identifies itself as %s %s, which the vulnerability feed lists as affected by %s.",
				s.Port, s.Address, s.Product, s.Version, strings.Join(e.CVEs, ", ")),
			Fix: fix, Snippet: clip(b.Answer, 200), Evidence: []string{b.ID}, Advisories: append([]string{}, e.CVEs...)})
	}
	return out
}

func (e FeedEntry) affects(v string) bool {
	for _, x := range e.Versions {
		if strings.EqualFold(x, v) {
			return true
		}
	}
	if e.Below == "" {
		return false
	}
	if compareVersions(v, e.Below) >= 0 {
		return false
	}
	return e.AtOrAbove == "" || compareVersions(v, e.AtOrAbove) >= 0
}

// compareVersions compares dotted versions by their numeric parts, then by
// what follows them ("8.2p1" < "8.2p2" < "8.3").
func compareVersions(a, b string) int {
	pa, pb := versionParts(a), versionParts(b)
	for i := 0; i < len(pa) || i < len(pb); i++ {
		var x, y string
		if i < len(pa) {
			x = pa[i]
		}
		if i < len(pb) {
			y = pb[i]
		}
		xn, xerr := strconv.Atoi(x)
		yn, yerr := strconv.Atoi(y)
		switch {
		case xerr == nil && yerr == nil:
			if xn != yn {
				return xn - yn
			}
		case x != y:
			if x == "" {
				return -1
			}
			if y == "" {
				return 1
			}
			return strings.Compare(x, y)
		}
	}
	return 0
}

var versionPartRe = regexp.MustCompile(`\d+|[A-Za-z]+`)

func versionParts(v string) []string { return versionPartRe.FindAllString(v, -1) }
