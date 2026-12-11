package intel

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"github.com/TMHSDigital/spackle/internal/version"
)

// The sources. The full files are downloaded, never a lookup by CVE, so
// nothing about a target leaves the machine.
const (
	KEVURL  = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
	EPSSURL = "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz"
)

// kevURL and epssURL are what Update downloads. Only tests change them.
var (
	kevURL  = KEVURL
	epssURL = EPSSURL
)

// Size caps on what is read. The KEV feed is a few megabytes and the EPSS
// file about 10 MB compressed and 30 MB uncompressed; the caps leave room
// for years of growth and stop a runaway response.
const (
	maxKEVBytes     = 64 << 20
	maxEPSSBytes    = 128 << 20
	maxEPSSRawBytes = 512 << 20
	downloadTimeout = 5 * time.Minute
	maxRedirects    = 5
)

// NewClient returns the HTTP client Update uses: the proxy settings of the
// environment, a timeout, and a bound on redirects.
func NewClient() *http.Client {
	return &http.Client{
		Timeout: downloadTimeout,
		Transport: &http.Transport{
			Proxy:                 http.ProxyFromEnvironment,
			DialContext:           (&net.Dialer{Timeout: 15 * time.Second, KeepAlive: 30 * time.Second}).DialContext,
			TLSHandshakeTimeout:   15 * time.Second,
			ResponseHeaderTimeout: time.Minute,
		},
		CheckRedirect: func(_ *http.Request, via []*http.Request) error {
			if len(via) >= maxRedirects {
				return errors.New("too many redirects")
			}
			return nil
		},
	}
}

// Update downloads the KEV catalog and the EPSS scores, checks that both
// parse, and replaces the cache in dir. A failed download or a file that
// does not parse leaves the old cache as it was.
func Update(ctx context.Context, client *http.Client, dir string, now time.Time) (Meta, error) {
	kevRaw, err := download(ctx, client, kevURL, maxKEVBytes)
	if err != nil {
		return Meta{}, fmt.Errorf("download the CISA KEV catalog: %w", err)
	}
	cat, err := parseKEV(kevRaw)
	if err != nil {
		return Meta{}, fmt.Errorf("the downloaded CISA KEV catalog: %w", err)
	}
	epssRaw, err := download(ctx, client, epssURL, maxEPSSBytes)
	if err != nil {
		return Meta{}, fmt.Errorf("download the EPSS scores: %w", err)
	}
	epssRaw, err = gunzip(epssRaw)
	if err != nil {
		return Meta{}, fmt.Errorf("the downloaded EPSS scores: %w", err)
	}
	h, n, err := countEPSS(epssRaw)
	if err != nil {
		return Meta{}, fmt.Errorf("the downloaded EPSS scores: %w", err)
	}

	// Only what Spackle reads of the KEV feed is kept, in the feed's own
	// shape, so the same parser reads the download and the cache.
	reduced := struct {
		CatalogVersion  string `json:"catalogVersion"`
		Vulnerabilities []any  `json:"vulnerabilities"`
	}{CatalogVersion: cat.version}
	for _, k := range cat.entries {
		ransomware := "Unknown"
		if k.Ransomware {
			ransomware = "Known"
		}
		reduced.Vulnerabilities = append(reduced.Vulnerabilities, map[string]string{
			"cveID": k.CVE, "dateAdded": k.DateAdded, "knownRansomwareCampaignUse": ransomware,
		})
	}
	kevOut, err := json.Marshal(reduced)
	if err != nil {
		return Meta{}, err
	}
	meta := Meta{
		FetchedAt: now.UTC().Truncate(time.Second), KEVCatalogVersion: cat.version, KEVCount: len(cat.entries),
		EPSSDate: h.date, EPSSModel: h.model, EPSSCount: n,
	}
	metaOut, err := json.MarshalIndent(meta, "", "  ")
	if err != nil {
		return Meta{}, err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return Meta{}, fmt.Errorf("create the cache directory: %w", err)
	}
	// The metadata is written last: a cache is read only when it is
	// there, so an update cut short leaves the files of the last one in
	// use with their own date.
	for _, f := range []struct {
		name string
		data []byte
	}{{kevFile, kevOut}, {epssFile, epssRaw}, {metaFile, append(metaOut, '\n')}} {
		if err := writeAtomic(filepath.Join(dir, f.name), f.data); err != nil {
			return Meta{}, err
		}
	}
	return meta, nil
}

func download(ctx context.Context, client *http.Client, url string, limit int64) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "spackle/"+version.Version)
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%s answered HTTP %d", url, resp.StatusCode)
	}
	return readCapped(resp.Body, limit, url)
}

func readCapped(r io.Reader, limit int64, what string) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(r, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, fmt.Errorf("%s is larger than %d MB, which is more than this file should ever be", what, limit>>20)
	}
	return data, nil
}

// gunzip decompresses a gzip file. Data that is not gzip is returned as it
// is: a server or proxy may already have removed the compression.
func gunzip(data []byte) ([]byte, error) {
	if len(data) < 2 || data[0] != 0x1f || data[1] != 0x8b {
		return data, nil
	}
	zr, err := gzip.NewReader(bytes.NewReader(data))
	if err != nil {
		return nil, fmt.Errorf("not a valid gzip file: %w", err)
	}
	defer func() { _ = zr.Close() }()
	return readCapped(zr, maxEPSSRawBytes, "the uncompressed EPSS file")
}

// writeAtomic writes a file next to its final name and renames it into
// place, so a reader never sees half a file.
func writeAtomic(path string, data []byte) error {
	tmp := path + ".partial"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return fmt.Errorf("write %s: %w", filepath.ToSlash(tmp), err)
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return fmt.Errorf("replace %s: %w", filepath.ToSlash(path), err)
	}
	return nil
}
