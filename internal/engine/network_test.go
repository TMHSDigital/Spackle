package engine

import (
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/TMHSDigital/spackle/internal/finding"
)

type pipeNet struct {
	mu       sync.Mutex
	services map[string]string
	dialed   []string
}

func (p *pipeNet) DialContext(_ context.Context, _, address string) (net.Conn, error) {
	p.mu.Lock()
	p.dialed = append(p.dialed, address)
	banner, ok := p.services[address]
	p.mu.Unlock()
	if !ok {
		return nil, errors.New("connection refused")
	}
	c, s := net.Pipe()
	go func() { _, _ = s.Write([]byte(banner)); _ = s.Close() }()
	return c, nil
}

func networkOpts(t *testing.T, target, networks string, dial *pipeNet) Options {
	t.Helper()
	dir := t.TempDir()
	scope := filepath.Join(dir, "scope.toml")
	if err := os.WriteFile(scope, []byte("networks = ["+networks+"]\nconnections_per_second = 200\nstatement = \"test network\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	feed := filepath.Join(dir, "feed.json")
	if err := os.WriteFile(feed, []byte(`{"entries":[{"product":"openssh","below":"8.5","cves":["CVE-2099-0101"],"severity":"high"}]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	o := liveOpts(t, target)
	o.ScopeFile, o.VulnFeed, o.netDialer = scope, feed, dial
	return o
}

func TestNetworkScan(t *testing.T) {
	dial := &pipeNet{services: map[string]string{"192.0.2.5:22": "SSH-2.0-OpenSSH_7.4\r\n", "192.0.2.5:23": "login: "}}
	res, err := Run(context.Background(), networkOpts(t, "net:192.0.2.5", `"192.0.2.0/28"`, dial))
	if err != nil {
		t.Fatal(err)
	}
	if res.Run.TargetKind != "network" || res.Run.Target != "net:192.0.2.5/32" {
		t.Errorf("target %q %q", res.Run.Target, res.Run.TargetKind)
	}
	var cve, telnet *finding.Finding
	for i, f := range res.Run.Findings {
		if slices.Contains(f.Advisories, "CVE-2099-0101") {
			cve = &res.Run.Findings[i]
		}
		if f.Class == "insecure-transport" {
			telnet = &res.Run.Findings[i]
		}
	}
	if cve == nil || telnet == nil {
		t.Fatalf("findings = %+v", res.Run.Findings)
	}
	if cve.Proof.Kind != "tcp-banner" || !strings.Contains(cve.Proof.Result, "OpenSSH_7.4") {
		t.Errorf("CVE proof = %+v", cve.Proof)
	}
	for _, a := range cve.Proof.Artifacts {
		if _, err := os.Stat(filepath.Join(res.RunDir, filepath.FromSlash(a))); err != nil {
			t.Errorf("banner %s is not stored: %v", a, err)
		}
	}
	for _, d := range dial.dialed {
		if !strings.HasPrefix(d, "192.0.2.5:") {
			t.Errorf("dialed %s", d)
		}
	}
}

func TestNetworkScanOutsideTheScopeIsRefused(t *testing.T) {
	dial := &pipeNet{}
	_, err := Run(context.Background(), networkOpts(t, "net:198.51.100.0/30", `"192.0.2.0/28"`, dial))
	if !errors.Is(err, ErrRefused) || !strings.Contains(err.Error(), "not inside") {
		t.Errorf("err = %v", err)
	}
	if len(dial.dialed) != 0 {
		t.Errorf("dialed %v", dial.dialed)
	}
}
