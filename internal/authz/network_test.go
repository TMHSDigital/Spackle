package authz

import (
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/TMHSDigital/spackle/internal/config"
)

func TestParseNetwork(t *testing.T) {
	for in, want := range map[string]string{"192.0.2.7": "192.0.2.7/32", "192.0.2.9/28": "192.0.2.0/28", "2001:db8::1": "2001:db8::1/128", " 198.51.100.0/20 ": "198.51.96.0/20"} {
		p, err := ParseNetwork(in)
		if err != nil || p.String() != want {
			t.Errorf("ParseNetwork(%q) = %s, %v; want %s", in, p, err, want)
		}
	}
	for _, bad := range []string{"10.0.0.0/8", "192.0.2.0/19", "not-an-ip", "192.0.2.0/33", ""} {
		if _, err := ParseNetwork(bad); err == nil {
			t.Errorf("ParseNetwork(%q) was accepted", bad)
		}
	}
}

func netScopeFile(t *testing.T, body string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "scope.toml")
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestGateNetwork(t *testing.T) {
	file := netScopeFile(t, "networks = [\"192.0.2.0/28\", \"198.51.100.7\"]\nports = \"all\"\nmax_connections = 50\nconnections_per_second = 900\nstatement = \"SOW 3\"\n")
	g, err := GateNetwork(netip.MustParsePrefix("192.0.2.4/30"), Options{ScopeFile: file})
	if err != nil {
		t.Fatal(err)
	}
	if g.Target().String() != "192.0.2.4/30" || len(g.Ports()) != 65535 || g.MaxConnections() != 50 || g.Rate() != maxConnectionsPerSecond || g.Statement() != "SOW 3" || g.Source() != sourceScopeFile {
		t.Errorf("grant = %s ports %d max %d rate %g", g.Summary(), len(g.Ports()), g.MaxConnections(), g.Rate())
	}
	if !strings.Contains(g.Summary(), "192.0.2.4/30") {
		t.Errorf("summary = %s", g.Summary())
	}
	if g.Permits(netip.MustParseAddr("192.0.2.5"), 2222) != nil {
		t.Error("an address and port in scope were refused")
	}
	for _, c := range []struct {
		addr string
		port int
	}{{"192.0.2.1", 22}, {"198.51.100.7", 22}} {
		if g.Permits(netip.MustParseAddr(c.addr), c.port) == nil {
			t.Errorf("%s:%d outside the target was permitted", c.addr, c.port)
		}
	}
	if (&NetGrant{}).Permits(netip.MustParseAddr("192.0.2.5"), 22) == nil {
		t.Error("the zero grant permitted something")
	}

	top, err := GateNetwork(netip.MustParsePrefix("198.51.100.7/32"), Options{Config: config.Scope{Networks: []string{"198.51.100.7"}}})
	if err != nil {
		t.Fatal(err)
	}
	if top.Permits(netip.MustParseAddr("198.51.100.7"), 22) != nil || top.Permits(netip.MustParseAddr("198.51.100.7"), 2222) == nil {
		t.Error("the top port policy is not applied")
	}
	if top.MaxConnections() != defaultMaxConnections || top.Rate() != defaultConnectionsPerSecond || !strings.Contains(top.Summary(), "[scope]") {
		t.Errorf("defaults: %s", top.Summary())
	}

	for name, tc := range map[string]struct {
		opts   Options
		target string
		want   string
	}{
		"no scope":        {Options{Yes: true}, "192.0.2.1/32", "needs a scope file"},
		"outside":         {Options{ScopeFile: file}, "203.0.113.0/30", "not inside"},
		"wider":           {Options{ScopeFile: file}, "192.0.2.0/27", "not inside"},
		"no networks":     {Options{ScopeFile: netScopeFile(t, "hosts = [\"example.test\"]\n")}, "192.0.2.1/32", "lists no networks"},
		"bad port policy": {Options{ScopeFile: netScopeFile(t, "networks = [\"192.0.2.1\"]\nports = \"some\"\n")}, "192.0.2.1/32", "top or all"},
		"bad network":     {Options{ScopeFile: netScopeFile(t, "networks = [\"10.0.0.0/8\"]\n")}, "10.0.0.1/32", "more than"},
		"missing file":    {Options{ScopeFile: filepath.Join(t.TempDir(), "none.toml")}, "192.0.2.1/32", "read scope file"},
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := GateNetwork(netip.MustParsePrefix(tc.target), tc.opts); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("err = %v, want %q", err, tc.want)
			}
		})
	}
}

func TestParseDomainAndPermitsName(t *testing.T) {
	for in, want := range map[string]string{"Example.GOV.": "example.gov", " mail.example.gov ": "mail.example.gov", "_dmarc.example.gov": "_dmarc.example.gov"} {
		if got, err := ParseDomain(in); err != nil || got != want {
			t.Errorf("ParseDomain(%q) = %q, %v", in, got, err)
		}
	}
	for _, bad := range []string{"", "gov", "*.example.gov", "192.0.2.1", "-a.example.gov", "a b.gov", "https://example.gov", strings.Repeat("a", 64) + ".gov", "ex!ample.gov"} {
		if _, err := ParseDomain(bad); err == nil {
			t.Errorf("ParseDomain(%q) was accepted", bad)
		}
	}
	file := netScopeFile(t, "hosts = [\"example.gov\"]\ndomains = [\"example.gov\", \"Example.gov\"]\n")
	s, err := LoadScopeFile(file)
	if err != nil || len(s.Domains) != 1 {
		t.Fatalf("domains = %v, %v", s.Domains, err)
	}
	if _, err := LoadScopeFile(netScopeFile(t, "domains = [\"*.example.gov\"]\n")); err == nil {
		t.Error("a wildcard domain was accepted")
	}
	g := &Grant{}
	if g.PermitsName("example.gov") == nil {
		t.Error("the zero grant permitted a name")
	}
}
