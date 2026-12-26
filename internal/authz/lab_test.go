package authz

import (
	"testing"

	"github.com/TMHSDigital/spackle/internal/config"
)

// A lab host listed in both hosts and lab_hosts is a lab target; another
// host in scope but not in lab_hosts is not.
func TestIsLabMarksOnlyListedHosts(t *testing.T) {
	s := config.Scope{
		Hosts:    []string{"lab.example.test", "app.example.test"},
		LabHosts: []string{"lab.example.test"},
	}
	g := grantFor(t, "http://lab.example.test/", s)
	if !g.IsLab(mustURL(t, "http://lab.example.test/orders")) {
		t.Error("the listed lab host is not reported as a lab target")
	}
	if g.IsLab(mustURL(t, "http://app.example.test/orders")) {
		t.Error("a host that is not a lab host is reported as a lab target")
	}
}

// With no lab_hosts, nothing is a lab target.
func TestIsLabFalseWithoutLabHosts(t *testing.T) {
	g := grantFor(t, "http://app.example.test/", config.Scope{Hosts: []string{"app.example.test"}})
	if g.IsLab(mustURL(t, "http://app.example.test/")) {
		t.Error("a scope with no lab hosts reports a lab target")
	}
}

// A lab host matches on its port, like Permits does: a different port is
// not the same lab target.
func TestIsLabMatchesPort(t *testing.T) {
	s := config.Scope{
		Hosts:    []string{"lab.example.test:8443"},
		LabHosts: []string{"lab.example.test:8443"},
	}
	g := grantFor(t, "https://lab.example.test:8443/", s)
	if !g.IsLab(mustURL(t, "https://lab.example.test:8443/x")) {
		t.Error("the lab host on its port is not a lab target")
	}
	if g.IsLab(mustURL(t, "https://lab.example.test:9443/x")) {
		t.Error("a different port is reported as the same lab target")
	}
}

// A lab host that is not also a scope host authorizes nothing, so the gate
// refuses the scope.
func TestGateRefusesLabHostOutsideScope(t *testing.T) {
	s := config.Scope{
		Hosts:    []string{"app.example.test"},
		LabHosts: []string{"lab.example.test"},
	}
	_, err := Gate(mustURL(t, "http://app.example.test/"), Options{Config: s, Yes: true})
	wantRefused(t, err, "lab host")
}

// Scope copies lab hosts without aliasing the grant's own slice.
func TestScopeCopiesLabHosts(t *testing.T) {
	s := config.Scope{
		Hosts:    []string{"lab.example.test"},
		LabHosts: []string{"lab.example.test"},
	}
	g := grantFor(t, "http://lab.example.test/", s)
	got := g.Scope().LabHosts
	if len(got) != 1 {
		t.Fatalf("Scope().LabHosts = %v, want one host", got)
	}
	got[0] = "evil.test"
	if !g.IsLab(mustURL(t, "http://lab.example.test/")) {
		t.Error("mutating the returned slice changed the grant")
	}
}
