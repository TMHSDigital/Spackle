package cli

import (
	"context"
	"encoding/json"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/TMHSDigital/spackle/internal/authz"
	"github.com/TMHSDigital/spackle/internal/schematest"
)

type reconFakeDNS map[string][]string

func (d reconFakeDNS) LookupHost(_ context.Context, h string) ([]string, error) {
	if v, ok := d[h]; ok {
		return v, nil
	}
	return nil, &net.DNSError{Err: "no such host", Name: h, IsNotFound: true}
}
func (d reconFakeDNS) LookupCNAME(_ context.Context, h string) (string, error) { return h + ".", nil }
func (d reconFakeDNS) LookupMX(context.Context, string) ([]*net.MX, error)     { return nil, nil }
func (d reconFakeDNS) LookupNS(context.Context, string) ([]*net.NS, error)     { return nil, nil }

type reconFakeCT []string

func (f reconFakeCT) Names(context.Context, string) ([]string, error) { return f, nil }

// Recon writes an inventory; a scan cannot target what it found until the
// operator adds that host to the scope.
func TestReconThenScopeAdd(t *testing.T) {
	reconCT = reconFakeCT{"www.example.gov", "portal.example.gov"}
	reconResolver = reconFakeDNS{"www.example.gov": {"192.0.2.1"}, "portal.example.gov": {"192.0.2.2"}}
	t.Cleanup(func() { reconCT, reconResolver = nil, nil })
	dir := t.TempDir()
	scopeFile := filepath.Join(dir, "scope.toml")
	if err := os.WriteFile(scopeFile, []byte("domains = [\"example.gov\"]\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	inv := filepath.Join(dir, "inventory.json")
	code, stdout, stderr := run("recon", "example.gov", "--authorize", scopeFile, "--out", inv)
	if code != ExitOK || !strings.Contains(stdout, "`portal.example.gov`") || !strings.Contains(stderr, "Wrote the inventory") {
		t.Fatalf("recon: exit %d\n%s\n%s", code, stdout, stderr)
	}
	raw, err := os.ReadFile(inv)
	if err != nil {
		t.Fatal(err)
	}
	var doc any
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	schematest.Check(t, "recon", doc)

	portal := &url.URL{Scheme: "https", Host: "portal.example.gov", Path: "/"}
	if _, err := authz.Gate(portal, authz.Options{ScopeFile: scopeFile}); err == nil {
		t.Fatal("a host recon found is in scope before it was added")
	}
	code, stdout, stderr = run("scope", "add", "--from-inventory", inv, "--scope-file", scopeFile, "--host", "portal.example.gov", "--json")
	if code != ExitOK {
		t.Fatalf("scope add: exit %d\n%s", code, stderr)
	}
	var out machineOut
	if err := json.Unmarshal([]byte(stdout), &out); err != nil {
		t.Fatal(err)
	}
	schematest.Check(t, "scope-add", out.Result)
	if _, err := authz.Gate(portal, authz.Options{ScopeFile: scopeFile}); err != nil {
		t.Errorf("after scope add: %v", err)
	}
	www := &url.URL{Scheme: "https", Host: "www.example.gov", Path: "/"}
	if _, err := authz.Gate(www, authz.Options{ScopeFile: scopeFile}); err == nil {
		t.Error("a host that was not named was added")
	}
}

func TestReconRefusals(t *testing.T) {
	reconCT, reconResolver = reconFakeCT{}, reconFakeDNS{}
	t.Cleanup(func() { reconCT, reconResolver = nil, nil })
	dir := t.TempDir()
	passive := filepath.Join(dir, "passive.toml")
	if err := os.WriteFile(passive, []byte("domains = [\"example.gov\"]\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, _ := stateConfig(t, "none")
	for name, tc := range map[string]struct {
		args []string
		want string
	}{
		"no scope":           {[]string{"recon", "example.gov", "--config", cfg}, "no scope names the domain"},
		"outside the scope":  {[]string{"recon", "other.gov", "--authorize", passive}, "not one of the scope's domains"},
		"active not allowed": {[]string{"recon", "example.gov", "--active", "--authorize", passive}, "allow_active_recon"},
		"offline":            {[]string{"recon", "example.gov", "--offline", "--authorize", passive}, "offline"},
		"scope add no host":  {[]string{"scope", "add", "--from-inventory", "x.json", "--scope-file", "s.toml"}, "x.json"},
		"scope unknown":      {[]string{"scope", "remove"}, `unknown subcommand "remove"`},
	} {
		t.Run(name, func(t *testing.T) {
			code, _, stderr := run(tc.args...)
			if code != ExitUsage || !strings.Contains(stderr, tc.want) {
				t.Errorf("exit %d, want %d with %q\n%s", code, ExitUsage, tc.want, stderr)
			}
		})
	}
}
