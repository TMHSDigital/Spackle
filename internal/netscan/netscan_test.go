package netscan

import (
	"bufio"
	"context"
	"errors"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/TMHSDigital/spackle/internal/authz"
)

// fakeNet answers dials from a table of "address:port" to what the
// service does, and records every address it was asked to dial.
type fakeNet struct {
	mu       sync.Mutex
	services map[string]func(net.Conn)
	dialed   []string
}

func (f *fakeNet) DialContext(_ context.Context, _, address string) (net.Conn, error) {
	f.mu.Lock()
	f.dialed = append(f.dialed, address)
	serve, ok := f.services[address]
	f.mu.Unlock()
	if !ok {
		return nil, errors.New("connection refused")
	}
	client, server := net.Pipe()
	go func() {
		defer func() { _ = server.Close() }()
		serve(server)
	}()
	return client, nil
}

func greets(banner string) func(net.Conn) {
	return func(c net.Conn) { _, _ = c.Write([]byte(banner)) }
}

func answersHTTP(response string) func(net.Conn) {
	return func(c net.Conn) {
		r := bufio.NewReader(c)
		for {
			l, err := r.ReadString('\n')
			if err != nil || l == "\r\n" {
				break
			}
		}
		_, _ = c.Write([]byte(response))
	}
}

func silent(net.Conn) { time.Sleep(50 * time.Millisecond) }

func grant(t *testing.T, target, scope string) *authz.NetGrant {
	t.Helper()
	p := filepath.Join(t.TempDir(), "scope.toml")
	if err := os.WriteFile(p, []byte(scope), 0o600); err != nil {
		t.Fatal(err)
	}
	pfx, err := authz.ParseNetwork(target)
	if err != nil {
		t.Fatal(err)
	}
	g, err := authz.GateNetwork(pfx, authz.Options{ScopeFile: p})
	if err != nil {
		t.Fatal(err)
	}
	return g
}

func feedFile(t *testing.T, body string) *Feed {
	t.Helper()
	p := filepath.Join(t.TempDir(), "feed.json")
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	f, err := LoadFeed(p)
	if err != nil {
		t.Fatal(err)
	}
	return f
}

const testFeed = `{"entries": [
 {"product": "openssh", "below": "8.5", "at_or_above": "6.2", "cves": ["CVE-2099-0001"], "severity": "high", "title": "Test advisory for old OpenSSH"},
 {"product": "nginx", "versions": ["1.14.0"], "cves": ["CVE-2099-0002", "CVE-2099-0003"], "severity": "medium"},
 {"product": "postfix", "below": "1.0", "cves": ["CVE-2099-0004"], "severity": "low"}
]}`

// A scan of a test network identifies the services and versions on the
// in-scope addresses only, and a version the feed lists yields a finding
// with the banner as evidence and the CVE ids.
func TestScanIdentifiesServicesInScope(t *testing.T) {
	fn := &fakeNet{services: map[string]func(net.Conn){
		"192.0.2.1:22":   greets("SSH-2.0-OpenSSH_7.4p1 Debian-10\r\n"),
		"192.0.2.1:25":   greets("220 mail.example.test ESMTP Postfix\r\n"),
		"192.0.2.1:80":   answersHTTP("HTTP/1.1 200 OK\r\nServer: nginx/1.14.0\r\n\r\n"),
		"192.0.2.2:23":   greets("\xff\xfd\x18login: "),
		"192.0.2.2:3389": silent,
		"192.0.2.2:5432": silent,
		"192.0.2.9:22":   greets("SSH-2.0-OpenSSH_9.6\r\n"), // outside the target: never dialed
	}}
	g := grant(t, "192.0.2.0/30", "networks = [\"192.0.2.0/29\"]\nconnections_per_second = 200\n")
	var recorded []Banner
	res, err := Scan(context.Background(), Options{Grant: g, Dialer: fn, Feed: feedFile(t, testFeed), Sleep: func(time.Duration) {},
		Record: func(b Banner) error { recorded = append(recorded, b); return nil }})
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range fn.dialed {
		host, port, _ := net.SplitHostPort(d)
		a := netip.MustParseAddr(host)
		if !netip.MustParsePrefix("192.0.2.0/30").Contains(a) {
			t.Errorf("dialed %s outside the target", d)
		}
		if !slices.ContainsFunc(authz.TopPorts, func(p int) bool { return port == itoa(p) }) {
			t.Errorf("dialed port %s outside the policy", port)
		}
	}
	byPort := map[string]Service{}
	for _, s := range res.Services {
		byPort[s.Address+":"+itoa(s.Port)] = s
	}
	for addr, want := range map[string][3]string{
		"192.0.2.1:22": {"ssh", "openssh", "7.4p1"}, "192.0.2.1:25": {"smtp", "postfix", ""}, "192.0.2.1:80": {"http", "nginx", "1.14.0"},
		"192.0.2.2:23": {"telnet", "", ""}, "192.0.2.2:3389": {"rdp", "", ""}, "192.0.2.2:5432": {"postgresql", "", ""},
	} {
		s := byPort[addr]
		if s.Name != want[0] || s.Product != want[1] || s.Version != want[2] {
			t.Errorf("%s = %+v, want %v", addr, s, want)
		}
	}
	if len(res.Services) != 6 || len(recorded) != 6 {
		t.Errorf("services %d, banners recorded %d", len(res.Services), len(recorded))
	}
	rules := map[string][]string{}
	for _, l := range res.Leads {
		rules[l.RuleID] = l.Advisories
		if len(l.Evidence) != 1 || !strings.HasPrefix(l.Evidence[0], "N-") {
			t.Errorf("%s: evidence %v", l.RuleID, l.Evidence)
		}
	}
	if !slices.Equal(rules["feed-cve-2099-0001"], []string{"CVE-2099-0001"}) || !slices.Equal(rules["feed-cve-2099-0002"], []string{"CVE-2099-0002", "CVE-2099-0003"}) {
		t.Errorf("feed leads: %v", rules)
	}
	for _, want := range []string{"exposed-telnet", "exposed-rdp", "exposed-postgresql"} {
		if _, ok := rules[want]; !ok {
			t.Errorf("no %s lead: %v", want, rules)
		}
	}
	if _, ok := rules["feed-cve-2099-0004"]; ok {
		t.Error("a feed entry matched a service with no version")
	}
}

// The scope's connection cap and rate are enforced.
func TestScanEnforcesCapAndRate(t *testing.T) {
	fn := &fakeNet{services: map[string]func(net.Conn){}}
	g := grant(t, "192.0.2.0/29", "networks = [\"192.0.2.0/29\"]\nmax_connections = 10\nconnections_per_second = 4\n")
	var waits []time.Duration
	res, err := Scan(context.Background(), Options{Grant: g, Dialer: fn, Sleep: func(d time.Duration) { waits = append(waits, d) }})
	if err != nil {
		t.Fatal(err)
	}
	if res.Attempts != 10 || len(fn.dialed) != 10 {
		t.Errorf("attempts %d dialed %d, want 10", res.Attempts, len(fn.dialed))
	}
	if !slices.ContainsFunc(res.Notes, func(n string) bool { return strings.Contains(n, "cap of 10 connections") }) {
		t.Errorf("notes = %v", res.Notes)
	}
	if len(waits) != 9 || waits[0] != 250*time.Millisecond {
		t.Errorf("waits = %v, want 9 of 250ms", waits)
	}
}

func TestGateNetworkRefuses(t *testing.T) {
	dir := t.TempDir()
	scope := filepath.Join(dir, "scope.toml")
	if err := os.WriteFile(scope, []byte("networks = [\"192.0.2.0/28\"]\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for target, want := range map[string]string{"198.51.100.0/30": "not inside", "192.0.2.0/27": "not inside"} {
		p, _ := authz.ParseNetwork(target)
		if _, err := authz.GateNetwork(p, authz.Options{ScopeFile: scope}); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v", target, err)
		}
	}
	p, _ := authz.ParseNetwork("192.0.2.1")
	if _, err := authz.GateNetwork(p, authz.Options{Yes: true}); err == nil || !strings.Contains(err.Error(), "scope file") {
		t.Errorf("no scope: %v", err)
	}
	if _, err := authz.ParseNetwork("10.0.0.0/8"); err == nil {
		t.Error("a /8 was accepted")
	}
	g, err := authz.GateNetwork(p, authz.Options{ScopeFile: scope})
	if err != nil {
		t.Fatal(err)
	}
	if g.Permits(netip.MustParseAddr("192.0.2.1"), 22) != nil || g.Permits(netip.MustParseAddr("192.0.2.2"), 22) == nil || g.Permits(netip.MustParseAddr("192.0.2.1"), 2222) == nil {
		t.Error("Permits does not follow the target and the port policy")
	}
}

func TestFeedAndVersions(t *testing.T) {
	for a, b := range map[[2]string]int{{"8.2p1", "8.5"}: -1, {"8.5", "8.5"}: 0, {"8.2", "8.2p1"}: -1, {"1.14.0", "1.9.9"}: 1, {"10.0", "9.9"}: 1} {
		if got := compareVersions(a[0], a[1]); (got < 0) != (b < 0) || (got > 0) != (b > 0) {
			t.Errorf("compare %v = %d, want sign %d", a, got, b)
		}
	}
	e := FeedEntry{Below: "8.5", AtOrAbove: "6.2"}
	if !e.affects("7.4p1") || e.affects("8.5") || e.affects("5.9") {
		t.Error("ranges")
	}
	p := filepath.Join(t.TempDir(), "bad.json")
	_ = os.WriteFile(p, []byte(`{"entries":[{"product":"x","below":"1","cves":["nope"],"severity":"bad"}]}`), 0o600)
	if _, err := LoadFeed(p); err == nil || !strings.Contains(err.Error(), "not a CVE") || !strings.Contains(err.Error(), "severity") {
		t.Errorf("bad feed: %v", err)
	}
}

func itoa(n int) string { return strconv.Itoa(n) }

// dropping behaves like a firewall that drops the SYN: every dial waits
// until its context ends.
type dropping struct {
	mu     sync.Mutex
	dialed []string
}

func (d *dropping) DialContext(ctx context.Context, _, address string) (net.Conn, error) {
	d.mu.Lock()
	d.dialed = append(d.dialed, address)
	d.mu.Unlock()
	<-ctx.Done()
	return nil, ctx.Err()
}

// On a network that drops SYNs, connections run side by side, so the scan
// reaches the scope's rate instead of one dial timeout per port (#305).
func TestScanReachesTheRateOnAFilteredNetwork(t *testing.T) {
	d := &dropping{}
	g := grant(t, "192.0.2.0/24", "networks = [\"192.0.2.0/24\"]\nmax_connections = 100\nconnections_per_second = 50\n")
	start := time.Now()
	res, err := Scan(context.Background(), Options{Grant: g, Dialer: d, DialTimeout: 200 * time.Millisecond})
	elapsed := time.Since(start)
	if err != nil {
		t.Fatal(err)
	}
	if res.Attempts != 100 || len(d.dialed) != 100 {
		t.Fatalf("attempts %d dialed %d, want 100", res.Attempts, len(d.dialed))
	}
	// One at a time this takes 100 x (200ms + 20ms) = 22s; at the rate, 2s.
	if rate := float64(res.Attempts) / elapsed.Seconds(); rate < 25 {
		t.Errorf("effective rate %.1f/s over %v, want at least half the scope's 50/s", rate, elapsed)
	}
}

// The work goes port by port across every address, so a capped scan is an
// even pass, and the note says how far it got.
func TestScanCapLeavesAnEvenPass(t *testing.T) {
	fn := &fakeNet{services: map[string]func(net.Conn){}}
	g := grant(t, "192.0.2.0/29", "networks = [\"192.0.2.0/29\"]\nmax_connections = 10\nconnections_per_second = 200\n")
	res, err := Scan(context.Background(), Options{Grant: g, Dialer: fn, Sleep: func(time.Duration) {}})
	if err != nil {
		t.Fatal(err)
	}
	ports := map[string]int{}
	for _, a := range fn.dialed {
		_, p, _ := net.SplitHostPort(a)
		ports[p]++
	}
	first, second := itoa(authz.TopPorts[0]), itoa(authz.TopPorts[1])
	if len(fn.dialed) != 10 || ports[first] != 8 || ports[second] != 2 {
		t.Errorf("dialed %v, want port %s on all 8 addresses and port %s on 2", fn.dialed, first, second)
	}
	want := "All 8 addresses were tried on the first 1 of the " + itoa(len(authz.TopPorts)) + " ports in the policy (up to port " + first +
		"), and port " + second + " on 2 of them (192.0.2.0 to 192.0.2.1)"
	if len(res.Notes) != 1 || !strings.Contains(res.Notes[0], want) || !strings.Contains(res.Notes[0], "10 of the 296 connections") {
		t.Errorf("notes = %v, want one containing %q", res.Notes, want)
	}
}

// Cancelling the context stops the scan promptly, even mid-wait.
func TestScanStopsWhenCancelled(t *testing.T) {
	g := grant(t, "192.0.2.0/24", "networks = [\"192.0.2.0/24\"]\nconnections_per_second = 0.5\n")
	ctx, cancel := context.WithCancel(context.Background())
	time.AfterFunc(100*time.Millisecond, cancel)
	start := time.Now()
	_, err := Scan(ctx, Options{Grant: g, Dialer: &dropping{}})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v, want context.Canceled", err)
	}
	if e := time.Since(start); e > time.Second {
		t.Errorf("scan took %v to stop", e)
	}
}

// A scan that tries everything reports Next at the end of the order; one
// started at a position tries only what comes after it, and numbers its
// banners after FirstID (#306).
func TestScanStartAndNext(t *testing.T) {
	scope := "networks = [\"192.0.2.0/30\"]\nconnections_per_second = 1000\n"
	g := grant(t, "192.0.2.0/30", scope)
	fn := &fakeNet{services: map[string]func(net.Conn){}}
	res, err := Scan(context.Background(), Options{Grant: g, Dialer: fn, Sleep: func(time.Duration) {}})
	if err != nil {
		t.Fatal(err)
	}
	total := 4 * len(authz.TopPorts)
	if res.Total != total || res.Next != total || res.NextAt != "" || res.Order != Order(g) {
		t.Fatalf("total %d next %d at %q order %q", res.Total, res.Next, res.NextAt, res.Order)
	}
	// Start at the second port: the first port is not dialed again.
	second := itoa(authz.TopPorts[1])
	fn = &fakeNet{services: map[string]func(net.Conn){"192.0.2.3:" + second: greets("SSH-2.0-OpenSSH_9.6\r\n")}}
	var ids []string
	res, err = Scan(context.Background(), Options{Grant: g, Dialer: fn, Sleep: func(time.Duration) {}, Start: 4, FirstID: 7,
		Record: func(b Banner) error { ids = append(ids, b.ID); return nil }})
	if err != nil {
		t.Fatal(err)
	}
	first := ":" + itoa(authz.TopPorts[0])
	for _, a := range fn.dialed {
		if strings.HasSuffix(a, first) {
			t.Errorf("a resumed scan dialed %s again", a)
		}
	}
	if res.Attempts != total-4 || strings.Join(ids, ",") != "N-0008" {
		t.Errorf("attempts %d, banners %v", res.Attempts, ids)
	}
	if _, err := Scan(context.Background(), Options{Grant: g, Dialer: fn, Start: total + 1}); err == nil {
		t.Error("a start past the end of the order was accepted")
	}
}

// Once Record fails the scan stops connecting, and Next stays at the first
// position whose banner has no evidence (#306).
func TestScanStopsWhenRecordFails(t *testing.T) {
	g := grant(t, "192.0.2.0/24", "networks = [\"192.0.2.0/24\"]\nconnections_per_second = 1000\n")
	fn := &fakeNet{services: map[string]func(net.Conn){"192.0.2.2:" + itoa(authz.TopPorts[0]): greets("220 ready\r\n")}}
	disk := errors.New("no space left on device")
	res, err := Scan(context.Background(), Options{Grant: g, Dialer: fn, Sleep: func(time.Duration) { time.Sleep(time.Millisecond) },
		Record: func(Banner) error { return disk }})
	if !errors.Is(err, disk) {
		t.Fatalf("err = %v, want the Record error", err)
	}
	if n := len(fn.dialed); n > 100 {
		t.Errorf("%d connections after Record failed; the scan should stop", n)
	}
	if res.Next != 2 || res.NextAt != "192.0.2.2:"+itoa(authz.TopPorts[0]) {
		t.Errorf("next %d at %q, want 2 at the unrecorded banner", res.Next, res.NextAt)
	}
}
