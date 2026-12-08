package cli

import (
	"bytes"
	"compress/gzip"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/TMHSDigital/spackle/internal/intel"
)

// rewriteTransport sends every request to a test server instead of the
// real sources, and counts them.
type rewriteTransport struct {
	to   *url.URL
	hits *int
}

func (r rewriteTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	*r.hits++
	out := req.Clone(req.Context())
	out.URL.Scheme, out.URL.Host = r.to.Scheme, r.to.Host
	return http.DefaultTransport.RoundTrip(out)
}

// fakeIntelSources answers the KEV and EPSS downloads from the intel
// package's fixtures, and fixes the clock of the intel command.
func fakeIntelSources(t *testing.T, status int) *int {
	t.Helper()
	read := func(name string) []byte {
		raw, err := os.ReadFile(filepath.Join("..", "intel", "testdata", name))
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	var gz bytes.Buffer
	zw := gzip.NewWriter(&gz)
	_, _ = zw.Write(read("epss.csv"))
	_ = zw.Close()
	kev := read("kev.json")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if status != http.StatusOK {
			w.WriteHeader(status)
			return
		}
		if strings.HasSuffix(r.URL.Path, ".gz") {
			_, _ = w.Write(gz.Bytes())
			return
		}
		_, _ = w.Write(kev)
	}))
	t.Cleanup(srv.Close)
	to, _ := url.Parse(srv.URL)
	hits := 0
	oldClient, oldNow := intelClient, intelNow
	intelClient = func() *http.Client { return &http.Client{Transport: rewriteTransport{to, &hits}} }
	fetched := time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC)
	intelNow = func() time.Time { return fetched }
	t.Cleanup(func() { intelClient, intelNow = oldClient, oldNow })
	return &hits
}

func TestIntelUpdateFillsTheCacheThatStatusAndDoctorShow(t *testing.T) {
	hits := fakeIntelSources(t, http.StatusOK)
	cfg, stateDir := stateConfig(t, "none")

	code, stdout, _ := run("intel", "--config", cfg)
	if code != ExitOK || !strings.Contains(stdout, "No exploitation data is cached") || !strings.Contains(stdout, intel.UpdateCommand) {
		t.Fatalf("status of no cache: code=%d stdout=%q", code, stdout)
	}

	code, stdout, stderr := run("intel", "update", "--config", cfg)
	if code != ExitOK || *hits != 2 {
		t.Fatalf("update: code=%d, %d requests\nstdout: %s\nstderr: %s", code, *hits, stdout, stderr)
	}
	if !strings.Contains(stdout, "2 known exploited CVEs") || !strings.Contains(stdout, "EPSS scores for 5 CVEs") {
		t.Errorf("update output: %s", stdout)
	}
	if _, err := os.Stat(filepath.Join(intel.Dir(stateDir), "meta.json")); err != nil {
		t.Fatalf("the cache was not written under the state directory: %v", err)
	}

	for _, args := range [][]string{{"intel", "--config", cfg}, {"intel", "status", "--config", cfg}} {
		code, stdout, _ = run(args...)
		if code != ExitOK || !strings.Contains(stdout, "fetched 2026-12-01 (less than a day ago)") {
			t.Errorf("%v: code=%d stdout=%q", args, code, stdout)
		}
	}
	_, stdout, _ = run("doctor", "--config", cfg)
	if !strings.Contains(stdout, "[ok]") || !strings.Contains(stdout, "exploitation data  fetched 2026-12-01") {
		t.Errorf("doctor does not show the cache date:\n%s", stdout)
	}

	// Two weeks later the data is out of date.
	intelNow = func() time.Time { return time.Date(2026, 12, 15, 9, 0, 0, 0, time.UTC) }
	_, stdout, _ = run("intel", "--config", cfg)
	if !strings.Contains(stdout, "(14 days ago)") || !strings.Contains(stdout, "more than 7 days old") {
		t.Errorf("status of old data: %s", stdout)
	}
	_, stdout, _ = run("doctor", "--config", cfg)
	if !strings.Contains(stdout, "Out of date") {
		t.Errorf("doctor does not warn about old data:\n%s", stdout)
	}
}

func TestIntelUpdateRefusesOfflineAndMakesNoRequest(t *testing.T) {
	hits := fakeIntelSources(t, http.StatusOK)
	cfg, stateDir := stateConfig(t, "none")
	code, _, stderr := run("intel", "update", "--offline", "--config", cfg)
	if code != ExitUsage || *hits != 0 || !strings.Contains(stderr, "offline") {
		t.Fatalf("code=%d, %d requests, stderr=%q", code, *hits, stderr)
	}
	if _, err := os.Stat(intel.Dir(stateDir)); !os.IsNotExist(err) {
		t.Errorf("the cache directory was created: %v", err)
	}
}

func TestIntelUpdateFailureKeepsTheCacheAndExits3(t *testing.T) {
	fakeIntelSources(t, http.StatusServiceUnavailable)
	cfg, _ := stateConfig(t, "none")
	code, _, stderr := run("intel", "update", "--config", cfg)
	if code != ExitError || !strings.Contains(stderr, "HTTP 503") || !strings.Contains(stderr, "The cache was not changed") {
		t.Fatalf("code=%d stderr=%q", code, stderr)
	}
	if code, _, _ := run("intel", "bogus", "--config", cfg); code != ExitUsage {
		t.Errorf("an unknown argument: exit %d, want %d", code, ExitUsage)
	}
}
