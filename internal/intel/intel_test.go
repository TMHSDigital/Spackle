package intel

import (
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

var fetched = time.Date(2026, 12, 1, 9, 30, 0, 0, time.UTC)

func fixture(t *testing.T, name string) []byte {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func gzipped(t *testing.T, data []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	if _, err := zw.Write(data); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

// serve points the download URLs at a test server that answers with the
// given bodies, and counts the requests.
func serve(t *testing.T, kev, epss []byte, status int) *int {
	t.Helper()
	hits := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits++
		if status != http.StatusOK {
			w.WriteHeader(status)
			return
		}
		switch r.URL.Path {
		case "/kev.json":
			_, _ = w.Write(kev)
		case "/epss.csv.gz":
			_, _ = w.Write(epss)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	oldK, oldE := kevURL, epssURL
	kevURL, epssURL = srv.URL+"/kev.json", srv.URL+"/epss.csv.gz"
	t.Cleanup(func() { kevURL, epssURL = oldK, oldE })
	return &hits
}

// Cached fills a cache directory from the fixtures, as "spackle intel
// update" would.
func cached(t *testing.T) string {
	t.Helper()
	serve(t, fixture(t, "kev.json"), gzipped(t, fixture(t, "epss.csv")), http.StatusOK)
	dir := filepath.Join(t.TempDir(), "cache", "intel")
	if _, err := Update(context.Background(), http.DefaultClient, dir, fetched); err != nil {
		t.Fatal(err)
	}
	return dir
}

func TestUpdateDownloadsBothFilesAndRecordsTheFetchTime(t *testing.T) {
	hits := serve(t, fixture(t, "kev.json"), gzipped(t, fixture(t, "epss.csv")), http.StatusOK)
	dir := filepath.Join(t.TempDir(), "cache", "intel")
	meta, err := Update(context.Background(), http.DefaultClient, dir, fetched)
	if err != nil {
		t.Fatal(err)
	}
	if *hits != 2 {
		t.Errorf("%d requests, want 2", *hits)
	}
	if !meta.FetchedAt.Equal(fetched) || meta.KEVCount != 2 || meta.KEVCatalogVersion != "2026.12.01" ||
		meta.EPSSCount != 5 || meta.EPSSDate != "2026-12-01" || meta.EPSSModel != "v2025.03.14" {
		t.Errorf("meta = %+v", meta)
	}
	got, err := ReadMeta(dir)
	if err != nil || got != meta {
		t.Errorf("ReadMeta = %+v, %v; want %+v", got, err, meta)
	}
	for _, name := range []string{kevFile, epssFile, metaFile} {
		if _, err := os.Stat(filepath.Join(dir, name)); err != nil {
			t.Errorf("%s: %v", name, err)
		}
		if _, err := os.Stat(filepath.Join(dir, name+".partial")); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("%s.partial was left behind", name)
		}
	}
	// The cached KEV file keeps only what Spackle reads.
	if raw := fixture(t, "kev.json"); bytes.Contains(mustRead(t, filepath.Join(dir, kevFile)), []byte("shortDescription")) || len(raw) == 0 {
		t.Error("the cached KEV catalog still has the descriptions")
	}
}

func mustRead(t *testing.T, path string) []byte {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestUpdateAcceptsAnEPSSFileThatIsNotCompressed(t *testing.T) {
	serve(t, fixture(t, "kev.json"), fixture(t, "epss.csv"), http.StatusOK)
	meta, err := Update(context.Background(), http.DefaultClient, t.TempDir(), fetched)
	if err != nil || meta.EPSSCount != 5 {
		t.Fatalf("Update = %+v, %v", meta, err)
	}
}

func TestAFailedUpdateKeepsTheOldCache(t *testing.T) {
	dir := cached(t)
	before := mustRead(t, filepath.Join(dir, metaFile))
	cases := []struct {
		name       string
		kev, epss  []byte
		status     int
		wantInText string
	}{
		{"server error", nil, nil, http.StatusInternalServerError, "HTTP 500"},
		{"KEV not JSON", []byte("<html>maintenance</html>"), nil, http.StatusOK, "not valid JSON"},
		{"KEV empty", []byte(`{"vulnerabilities":[]}`), nil, http.StatusOK, "lists no CVE"},
		{"EPSS wrong header", fixture(t, "kev.json"), gzipped(t, []byte("id,score\nCVE-2020-0001,0.1\n")), http.StatusOK, "header"},
		{"EPSS no rows", fixture(t, "kev.json"), gzipped(t, []byte("cve,epss,percentile\n")), http.StatusOK, "scores no CVE"},
		{"EPSS bad gzip", fixture(t, "kev.json"), []byte{0x1f, 0x8b, 0, 1, 2}, http.StatusOK, "gzip"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			serve(t, c.kev, c.epss, c.status)
			_, err := Update(context.Background(), http.DefaultClient, dir, fetched.Add(48*time.Hour))
			if err == nil || !strings.Contains(err.Error(), c.wantInText) {
				t.Fatalf("Update error = %v, want one mentioning %q", err, c.wantInText)
			}
			if !bytes.Equal(mustRead(t, filepath.Join(dir, metaFile)), before) {
				t.Fatal("a failed update changed the cache")
			}
		})
	}
}

func TestReadCappedRefusesAnOversizedFile(t *testing.T) {
	if _, err := readCapped(strings.NewReader("12345"), 4, "the file"); err == nil {
		t.Fatal("want an error for a body over the cap")
	}
	if got, err := readCapped(strings.NewReader("1234"), 4, "the file"); err != nil || string(got) != "1234" {
		t.Fatalf("readCapped = %q, %v", got, err)
	}
}

func TestLoadKeepsOnlyTheCVEsAskedForAndLooksThemUp(t *testing.T) {
	dir := cached(t)
	d, err := Load(context.Background(), dir, []string{"CVE-2021-44228", "cve-2021-23337", "GHSA-35jh-r3h4-6jhm", "CVE-2020-0001"})
	if err != nil {
		t.Fatal(err)
	}
	if len(d.kev) != 2 || len(d.epss) != 3 {
		t.Fatalf("loaded %d KEV entries and %d scores, want 2 and 3", len(d.kev), len(d.epss))
	}
	kev, epss := d.Lookup([]string{"GHSA-jfh8-c2jp-5v3q", "CVE-2021-44228"})
	if kev == nil || kev.CVE != "CVE-2021-44228" || kev.DateAdded != "2021-12-10" || !kev.Ransomware {
		t.Errorf("KEV = %+v", kev)
	}
	if epss == nil || epss.Score != 0.94358 || epss.Percentile != 0.99956 || epss.Date != "2026-12-01" {
		t.Errorf("EPSS = %+v", epss)
	}
	// Of two CVEs, the ransomware listing and the higher score win.
	kev, epss = d.Lookup([]string{"CVE-2021-23337", "CVE-2021-44228"})
	if kev.CVE != "CVE-2021-44228" || epss.CVE != "CVE-2021-44228" {
		t.Errorf("Lookup of two CVEs = %+v %+v", kev, epss)
	}
	kev, epss = d.Lookup([]string{"CVE-2020-0001"})
	if kev != nil || epss == nil || epss.Score != 0.00043 {
		t.Errorf("Lookup of a scored, unlisted CVE = %+v %+v", kev, epss)
	}
	// Not asked for at load time, so not held.
	if kev, epss := d.Lookup([]string{"CVE-2022-0001"}); kev != nil || epss != nil {
		t.Errorf("Lookup of a CVE not loaded = %+v %+v", kev, epss)
	}
	var none *Data
	if kev, epss := none.Lookup([]string{"CVE-2021-44228"}); kev != nil || epss != nil {
		t.Error("a nil Data must find nothing")
	}
}

func TestLoadReadsAFileWithCRLFLineEnds(t *testing.T) {
	dir := cached(t)
	crlf := bytes.ReplaceAll(fixture(t, "epss.csv"), []byte("\n"), []byte("\r\n"))
	if err := os.WriteFile(filepath.Join(dir, epssFile), crlf, 0o600); err != nil {
		t.Fatal(err)
	}
	d, err := Load(context.Background(), dir, []string{"CVE-2021-44228"})
	if err != nil {
		t.Fatal(err)
	}
	if _, epss := d.Lookup([]string{"CVE-2021-44228"}); epss == nil || epss.Percentile != 0.99956 {
		t.Fatalf("EPSS = %+v", epss)
	}
}

func TestLoadOfAMissingOrDamagedCache(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "cache", "intel")
	if _, err := Load(context.Background(), dir, []string{"CVE-2021-44228"}); !errors.Is(err, ErrMissing) {
		t.Fatalf("Load of no cache = %v, want ErrMissing", err)
	}
	if _, err := ReadMeta(dir); !errors.Is(err, ErrMissing) {
		t.Fatalf("ReadMeta of no cache = %v, want ErrMissing", err)
	}
	if err := os.MkdirAll(dir, 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, metaFile), []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadMeta(dir); err == nil || errors.Is(err, ErrMissing) || !strings.Contains(err.Error(), UpdateCommand) {
		t.Fatalf("ReadMeta of a damaged cache = %v", err)
	}
}

// A cache that git tracks came with a repository and could hide a known
// exploited CVE, so it is not read.
func TestLoadRefusesACacheTrackedByGit(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git is not installed")
	}
	dir := cached(t)
	repo := filepath.Dir(filepath.Dir(dir)) // the state directory's parent
	for _, args := range [][]string{{"init", "-q"}, {"add", "-A"}} {
		cmd := exec.Command("git", append([]string{"-c", "core.autocrlf=false"}, args...)...)
		cmd.Dir = repo
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
	}
	if _, err := Load(context.Background(), dir, []string{"CVE-2021-44228"}); !errors.Is(err, ErrTracked) {
		t.Fatalf("Load of a tracked cache = %v, want ErrTracked", err)
	}
}

func TestAgeAndDescribe(t *testing.T) {
	for _, c := range []struct {
		after time.Duration
		want  string
	}{
		{-time.Hour, "less than a day"},
		{23 * time.Hour, "less than a day"},
		{30 * time.Hour, "1 day"},
		{9*24*time.Hour + time.Hour, "9 days"},
	} {
		if got := Age(fetched, fetched.Add(c.after)); got != c.want {
			t.Errorf("Age after %v = %q, want %q", c.after, got, c.want)
		}
	}
	m := Meta{FetchedAt: fetched, KEVCatalogVersion: "2026.12.01", KEVCount: 2, EPSSDate: "2026-12-01", EPSSCount: 5}
	want := "fetched 2026-12-01 (7 days ago): 2 known exploited CVEs (KEV catalog 2026.12.01), EPSS scores for 5 CVEs (scored 2026-12-01)"
	if got := Describe(m, fetched.Add(7*24*time.Hour)); got != want {
		t.Errorf("Describe = %q\nwant %q", got, want)
	}
}
