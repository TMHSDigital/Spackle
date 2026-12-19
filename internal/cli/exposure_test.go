package cli

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type fakeNames map[string][]string

func (f fakeNames) LookupHost(_ context.Context, h string) ([]string, error) {
	if v, ok := f[h]; ok {
		return v, nil
	}
	return nil, &net.DNSError{Err: "no such host", Name: h, IsNotFound: true}
}

func (f fakeNames) LookupMX(_ context.Context, h string) ([]*net.MX, error) {
	return nil, &net.DNSError{Err: "no such host", Name: h, IsNotFound: true}
}

func TestExposureCommands(t *testing.T) {
	cfg, _ := stateConfig(t, "none")
	out := filepath.Join(t.TempDir(), "dmarc.md")
	if code, _, stderr := run("exposure", "dmarc", filepath.Join("..", "exposure", "testdata", "dmarc"), "--out", out); code != ExitOK {
		t.Fatalf("dmarc: exit %d\n%s", code, stderr)
	}
	if b, err := os.ReadFile(out); err != nil || !strings.Contains(string(b), "Would fail at p=reject") {
		t.Errorf("dmarc report: %v\n%s", err, b)
	}

	code, stdout, _ := run("exposure", "lookalikes", "example.gov")
	if code != ExitOK || !strings.Contains(stdout, "`exmple.gov`") || !strings.Contains(stdout, "were not looked up") {
		t.Errorf("lookalikes: exit %d\n%.400s", code, stdout)
	}
	// An internationalized domain may be given in Unicode.
	code, stdout, _ = run("exposure", "lookalikes", "bücher.de")
	if code != ExitOK || !strings.Contains(stdout, "of xn--bcher-kva.de") || !strings.Contains(stdout, "`bucher.de`") {
		t.Errorf("lookalikes bücher.de: exit %d\n%.400s", code, stdout)
	}
	lookalikeResolver = fakeNames{"exmple.gov": {"192.0.2.9"}}
	t.Cleanup(func() { lookalikeResolver = nil })
	code, stdout, _ = run("exposure", "lookalikes", "example.gov", "--resolve", "--config", cfg)
	if code != ExitOK || !strings.Contains(stdout, "## Registered") || !strings.Contains(stdout, "192.0.2.9") {
		t.Errorf("lookalikes --resolve: exit %d\n%.600s", code, stdout)
	}
	if code, _, stderr := run("exposure", "lookalikes", "example.gov", "--resolve", "--offline", "--config", cfg); code != ExitUsage || !strings.Contains(stderr, "offline") {
		t.Errorf("--resolve offline: exit %d %s", code, stderr)
	}
}

// The breach lookup is sent only with --breaches and a key from the
// variable the config names, and masks addresses unless asked not to.
func TestExposureBreaches(t *testing.T) {
	hits := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits++
		if r.Header.Get("hibp-api-key") != "test-key" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		_, _ = w.Write([]byte(`{"clerk":["LinkedIn"]}`))
	}))
	t.Cleanup(srv.Close)
	breachBase = srv.URL
	t.Cleanup(func() { breachBase = "" })
	dir := t.TempDir()
	cfg := filepath.Join(dir, "spackle.toml")
	if err := os.WriteFile(cfg, []byte("state_dir = \""+filepath.ToSlash(filepath.Join(dir, "state"))+"\"\n[exposure]\nbreach_key_env = \"SPACKLE_TEST_HIBP\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	t.Setenv("SPACKLE_TEST_HIBP", "test-key")
	if code, _, stderr := run("exposure", "breaches", "example.gov", "--config", cfg); code != ExitUsage || !strings.Contains(stderr, "--breaches") {
		t.Errorf("without --breaches: exit %d %s", code, stderr)
	}
	t.Setenv("SPACKLE_TEST_HIBP", "")
	if code, _, stderr := run("exposure", "breaches", "example.gov", "--breaches", "--config", cfg); code != ExitUsage || !strings.Contains(stderr, "SPACKLE_TEST_HIBP") {
		t.Errorf("without a key: exit %d %s", code, stderr)
	}
	if hits != 0 {
		t.Fatalf("%d request(s) sent without the flag and a key", hits)
	}

	t.Setenv("SPACKLE_TEST_HIBP", "test-key")
	code, stdout, stderr := run("exposure", "breaches", "example.gov", "--breaches", "--config", cfg)
	if code != ExitOK || !strings.Contains(stdout, "c***@example.gov") || strings.Contains(stdout, "clerk@") {
		t.Errorf("masked: exit %d\n%s\n%s", code, stdout, stderr)
	}
	_, stdout, _ = run("exposure", "breaches", "example.gov", "--breaches", "--show-emails", "--config", cfg)
	if !strings.Contains(stdout, "clerk@example.gov") {
		t.Errorf("--show-emails:\n%s", stdout)
	}
	if code, _, stderr := run("exposure", "breaches", "example.gov", "--breaches", "--offline", "--config", cfg); code != ExitUsage || !strings.Contains(stderr, "offline") {
		t.Errorf("offline: exit %d %s", code, stderr)
	}
}

func TestExposureErrors(t *testing.T) {
	for name, tc := range map[string]struct {
		args []string
		want string
	}{
		"no subcommand":      {[]string{"exposure"}, "name a subcommand"},
		"unknown subcommand": {[]string{"exposure", "frob"}, `unknown subcommand "frob"`},
		"dmarc no files":     {[]string{"exposure", "dmarc"}, "give the report files"},
		"dmarc no report":    {[]string{"exposure", "dmarc", filepath.Join("..", "exposure", "testdata", "dmarc", "notes.txt")}, "no DMARC aggregate report"},
		"lookalikes bad":     {[]string{"exposure", "lookalikes", "localhost"}, "not accepted"},
		"lookalikes format":  {[]string{"exposure", "lookalikes", "example.gov", "--format", "pdf"}, "is not markdown or json"},
		"breaches two":       {[]string{"exposure", "breaches", "a.gov", "b.gov"}, "give one domain"},
	} {
		t.Run(name, func(t *testing.T) {
			code, _, stderr := run(tc.args...)
			if code != ExitUsage || !strings.Contains(stderr, tc.want) {
				t.Errorf("exit %d, want %d with %q\n%s", code, ExitUsage, tc.want, stderr)
			}
		})
	}
}
