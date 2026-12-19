package authz

import (
	"errors"
	"fmt"
	"net/netip"
	"path/filepath"
	"slices"
	"strings"

	"github.com/TMHSDigital/spackle/internal/config"
)

// maxNetworkAddrs bounds the addresses one network scan may cover: a /20
// of IPv4, or the same count of IPv6.
const maxNetworkAddrs = 4096

// TopPorts are the service ports a network scan checks when the scope's
// ports policy is "top": remote access, file sharing, mail, web, directory,
// databases and device management.
var TopPorts = []int{21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 389, 443, 445, 465, 587, 636, 993, 995,
	1433, 1521, 1723, 2049, 2375, 3306, 3389, 5432, 5900, 5985, 5986, 6379, 8000, 8080, 8443, 9200, 11211, 27017}

// ParseNetwork accepts an IP address or a CIDR range, and returns it as a
// prefix with its host bits cleared. A range larger than 4096 addresses is
// refused: list the smaller ranges you mean instead.
func ParseNetwork(raw string) (netip.Prefix, error) {
	s := strings.TrimSpace(raw)
	var p netip.Prefix
	if strings.Contains(s, "/") {
		var err error
		if p, err = netip.ParsePrefix(s); err != nil {
			return netip.Prefix{}, fmt.Errorf("scope network %q is not an IP address or CIDR range, such as 192.0.2.0/28", raw)
		}
	} else {
		a, err := netip.ParseAddr(s)
		if err != nil {
			return netip.Prefix{}, fmt.Errorf("scope network %q is not an IP address or CIDR range, such as 192.0.2.0/28", raw)
		}
		p = netip.PrefixFrom(a, a.BitLen())
	}
	p = p.Masked()
	if hostBits := p.Addr().BitLen() - p.Bits(); hostBits > 12 {
		return netip.Prefix{}, fmt.Errorf("scope network %q covers more than %d addresses: list the smaller ranges you are authorized to scan", raw, maxNetworkAddrs)
	}
	return p, nil
}

// NetGrant is proof that a network scan was authorized: the ranges, the
// ports and the connection caps of the scope. The zero value permits
// nothing; only GateNetwork makes a usable one.
type NetGrant struct {
	source, detail string
	capNote        string
	scope          config.Scope
	networks       []netip.Prefix
	target         netip.Prefix
	ports          []int
}

// GateNetwork decides whether a network range may be scanned. It reads the
// scope from the scope file, or else from the config; a network scan is
// never authorized by a prompt, because the operator must write down the
// ranges and the port policy. The target must lie wholly inside one range
// of the scope.
func GateNetwork(target netip.Prefix, opts Options) (*NetGrant, error) {
	g := &NetGrant{}
	var raw config.Scope
	var written float64
	var err error
	switch {
	case opts.ScopeFile != "":
		g.source, g.detail = sourceScopeFile, filepath.ToSlash(opts.ScopeFile)
		if raw, err = readScopeFile(opts.ScopeFile); err != nil {
			return nil, fmt.Errorf("%w: %w", ErrNotAuthorized, err)
		}
		written = raw.ConnectionsPerSecond
	case len(opts.Config.Networks) > 0:
		g.source = sourceConfig
		raw = opts.Config
		written = raw.ConnectionsPerSecond
	default:
		return nil, fmt.Errorf("%w: a network scan needs a scope file that lists the ranges you may scan: pass --authorize <scope file> with networks = [\"%s\"]", ErrNotAuthorized, target)
	}
	if g.scope, _, _, err = normalize(raw); err != nil {
		return nil, fmt.Errorf("%w: the scope from %s is not valid: %w", ErrNotAuthorized, g.origin(), err)
	}
	g.capNote = capNote("connections_per_second", written, g.scope.ConnectionsPerSecond)
	for _, n := range g.scope.Networks {
		p, err := netip.ParsePrefix(n)
		if err != nil {
			return nil, fmt.Errorf("%w: %w", ErrNotAuthorized, err)
		}
		g.networks = append(g.networks, p)
	}
	if len(g.networks) == 0 {
		return nil, fmt.Errorf("%w: the scope from %s lists no networks. Add networks = [\"%s\"] if you are authorized to scan it", ErrNotAuthorized, g.origin(), target)
	}
	target = target.Masked()
	if !slices.ContainsFunc(g.networks, func(n netip.Prefix) bool { return n.Bits() <= target.Bits() && n.Contains(target.Addr()) }) {
		return nil, fmt.Errorf("%w: %s is not inside the scope's networks (%s), so nothing was sent", ErrNotAuthorized, target, strings.Join(g.scope.Networks, ", "))
	}
	g.target = target
	if g.scope.Ports == "all" {
		g.ports = make([]int, 0, 65535)
		for p := 1; p <= 65535; p++ {
			g.ports = append(g.ports, p)
		}
	} else {
		g.ports = slices.Clone(TopPorts)
	}
	return g, nil
}

func (g *NetGrant) origin() string {
	if g.source == sourceScopeFile {
		return "the scope file " + g.detail
	}
	return "the [scope] table of the config"
}

func (g *NetGrant) usable() bool { return g != nil && g.source != "" && len(g.networks) > 0 }

// Permits decides whether one address and port may be connected to: the
// address must be inside the scanned target and the scope's networks, and
// the port in the port policy.
func (g *NetGrant) Permits(addr netip.Addr, port int) error {
	if !g.usable() {
		return errors.Join(ErrNotAuthorized, errors.New("no authorized network scope"))
	}
	addr = addr.Unmap()
	if !g.target.Contains(addr) || !slices.ContainsFunc(g.networks, func(n netip.Prefix) bool { return n.Contains(addr) }) {
		return fmt.Errorf("%w: %s is outside the scanned range %s", ErrNotAuthorized, addr, g.target)
	}
	if _, ok := slices.BinarySearch(g.ports, port); !ok {
		return fmt.Errorf("%w: port %d is not in the scope's port policy (%s)", ErrNotAuthorized, port, g.scope.Ports)
	}
	return nil
}

// Target is the range being scanned.
func (g *NetGrant) Target() netip.Prefix { return g.target }

// Ports are the ports the policy allows, ascending.
func (g *NetGrant) Ports() []int { return slices.Clone(g.ports) }

// MaxConnections and Rate are the scope's caps.
func (g *NetGrant) MaxConnections() int { return g.scope.MaxConnections }

// Rate is the connections per second the scope allows.
func (g *NetGrant) Rate() float64 { return g.scope.ConnectionsPerSecond }

// Statement is the operator's note on why they are authorized.
func (g *NetGrant) Statement() string { return g.scope.Statement }

// Summary describes the grant for the ledger.
func (g *NetGrant) Summary() string {
	origin := g.origin()
	if g.capNote != "" {
		origin += "; " + g.capNote
	}
	return fmt.Sprintf("networks %s; target %s; ports %s (%d); max %d connections at %g per second (%s)", strings.Join(g.scope.Networks, ", "), g.target,
		g.scope.Ports, len(g.ports), g.scope.MaxConnections, g.scope.ConnectionsPerSecond, origin)
}

// Source names where the scope came from.
func (g *NetGrant) Source() string { return g.source }
