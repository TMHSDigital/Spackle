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
	"github.com/TMHSDigital/spackle/internal/ledger"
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

// cancelNet cancels the scan's context after n dials (#306).
type cancelNet struct {
	pipeNet
	n      int
	count  int
	cancel context.CancelFunc
}

func (c *cancelNet) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	c.mu.Lock()
	c.count++
	stop := c.count == c.n
	c.mu.Unlock()
	if stop {
		c.cancel()
	}
	return c.pipeNet.DialContext(ctx, network, address)
}

// An interrupted network scan keeps what it found: the run ends
// "interrupted" with its findings and a note of where it stopped, and
// --resume tries only what it did not reach and carries its findings (#306).
// The issue's repro used RDP on 3389, which the port-by-port order (#305)
// no longer reaches in 60 dials, so the second service is an SSH server
// the feed flags, on port 22.
func TestInterruptedNetworkScanKeepsItsFindingsAndResumes(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	dial := &cancelNet{pipeNet: pipeNet{services: map[string]string{"192.0.2.0:23": "login: ", "192.0.2.0:22": "SSH-2.0-OpenSSH_7.4\r\n"}}, n: 60, cancel: cancel}
	o := networkOpts(t, "net:192.0.2.0/28", `"192.0.2.0/28"`, &dial.pipeNet)
	o.netDialer = dial
	res, err := Run(ctx, o)
	if err != nil {
		t.Fatalf("dials=%d err=%v", dial.count, err)
	}
	if res.Run.Outcome != ledger.OutcomeInterrupted {
		t.Errorf("outcome %q, want interrupted", res.Run.Outcome)
	}
	classes := map[string]bool{}
	for _, f := range res.Run.Findings {
		classes[f.Location.String()] = true
	}
	if len(res.Run.Findings) != 2 || !classes["TCP tcp://192.0.2.0:23"] || !classes["TCP tcp://192.0.2.0:22"] {
		t.Fatalf("findings %v, want the Telnet and SSH services of 192.0.2.0", classes)
	}
	m := res.Run.Map
	if m.NetNext == 0 || m.NetNext >= m.NetTotal || m.NetNextAt == "" {
		t.Fatalf("map %+v: no stop position", m)
	}
	if !strings.Contains(strings.Join(res.Run.Notes, "\n"), "interrupted at "+m.NetNextAt) {
		t.Errorf("notes %q do not say where the scan stopped", res.Run.Notes)
	}

	// Resume: nothing before the stop position is dialed again, the earlier
	// findings are carried, and their banners are in this run's evidence.
	o2 := o
	again := &pipeNet{services: map[string]string{"192.0.2.9:3389": ""}}
	o2.netDialer, o2.Resume, o2.RunID = again, res.RunID, ""
	res2, err := Run(context.Background(), o2)
	if err != nil {
		t.Fatal(err)
	}
	if res2.Run.Outcome != ledger.OutcomeCompleted || !strings.Contains(strings.Join(res2.Run.Notes, "\n"), "Resumed from run "+res.RunID) {
		t.Errorf("outcome %q notes %q", res2.Run.Outcome, res2.Run.Notes)
	}
	if want := m.NetTotal - m.NetNext; len(again.dialed) != want {
		t.Errorf("resumed scan dialed %d, want the %d positions not reached", len(again.dialed), want)
	}
	if res2.Run.Map.NetNext != res2.Run.Map.NetTotal {
		t.Errorf("resumed run stopped at %d of %d", res2.Run.Map.NetNext, res2.Run.Map.NetTotal)
	}
	got := map[string]bool{}
	for _, f := range res2.Run.Findings {
		got[f.Location.String()] = true
		for _, a := range f.Proof.Artifacts {
			if _, err := os.Stat(filepath.Join(res2.RunDir, filepath.FromSlash(a))); err != nil {
				t.Errorf("%s: evidence %s missing from the resumed run: %v", f.Location, a, err)
			}
		}
	}
	if len(got) != 3 || !got["TCP tcp://192.0.2.0:23"] || !got["TCP tcp://192.0.2.0:22"] || !got["TCP tcp://192.0.2.9:3389"] {
		t.Errorf("resumed findings %v, want the carried ones and the new RDP service", got)
	}

	// Nothing is left to resume after a complete run.
	o3 := o
	o3.netDialer, o3.Resume, o3.RunID = &pipeNet{}, res2.RunID, ""
	if _, err := Run(context.Background(), o3); err == nil || !strings.Contains(err.Error(), "nothing left") {
		t.Errorf("resuming a complete run: %v", err)
	}
}

// --resume refuses a run of another range.
func TestNetworkResumeRefusesAnotherRange(t *testing.T) {
	o := networkOpts(t, "net:192.0.2.0/30", `"192.0.2.0/28"`, &pipeNet{})
	res, err := Run(context.Background(), o)
	if err != nil {
		t.Fatal(err)
	}
	o2 := networkOpts(t, "net:192.0.2.4/30", `"192.0.2.0/28"`, &pipeNet{})
	o2.Config.StateDir, o2.Resume = o.Config.StateDir, res.RunID
	if _, err := Run(context.Background(), o2); err == nil || !strings.Contains(err.Error(), "not net:192.0.2.4/30") {
		t.Errorf("err = %v", err)
	}
}
