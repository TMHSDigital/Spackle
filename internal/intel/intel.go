// Package intel keeps the exploitation data Spackle ranks CVE findings
// with: CISA's Known Exploited Vulnerabilities (KEV) catalog and the EPSS
// scores. "spackle intel update" downloads both full files into a cache in
// the state directory; a scan only reads the cache and never makes these
// requests, so the CVE ids of a target are never sent anywhere.
package intel

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/TMHSDigital/spackle/internal/textx"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/TMHSDigital/spackle/internal/finding"
	"github.com/TMHSDigital/spackle/internal/gitx"
)

// The cache files, in Dir(stateDir).
const (
	kevFile  = "kev.json"
	epssFile = "epss.csv"
	metaFile = "meta.json"
)

// StaleAfter is the age from which doctor calls the cache out of date.
// CISA adds to the catalog several times a week and EPSS is recomputed
// daily.
const StaleAfter = 7 * 24 * time.Hour

// UpdateCommand is the command that fills the cache, as notes name it.
const UpdateCommand = "spackle intel update"

// ErrMissing means the cache has not been downloaded.
var ErrMissing = errors.New("no exploitation data is cached")

// ErrTracked means the cache directory holds files tracked by git: they
// came with a repository, not from "spackle intel update" on this machine,
// and could hide a known exploited CVE, so they are not read.
var ErrTracked = errors.New("the exploitation data cache holds files tracked by git")

// Dir is the cache directory of a state directory.
func Dir(stateDir string) string { return filepath.Join(stateDir, "cache", "intel") }

// Meta describes the cached data.
type Meta struct {
	// FetchedAt is when "spackle intel update" downloaded the files.
	FetchedAt         time.Time `json:"fetched_at"`
	KEVCatalogVersion string    `json:"kev_catalog_version,omitempty"`
	KEVCount          int       `json:"kev_count"`
	// EPSSDate is the day the EPSS scores were computed, YYYY-MM-DD.
	EPSSDate  string `json:"epss_score_date,omitempty"`
	EPSSModel string `json:"epss_model_version,omitempty"`
	EPSSCount int    `json:"epss_count"`
}

// ReadMeta reads what the cache in dir holds. It returns ErrMissing when
// nothing was downloaded.
func ReadMeta(dir string) (Meta, error) {
	raw, err := os.ReadFile(filepath.Join(dir, metaFile)) //nolint:gosec // the cache directory of the state directory
	if errors.Is(err, os.ErrNotExist) {
		return Meta{}, ErrMissing
	}
	if err != nil {
		return Meta{}, err
	}
	var m Meta
	if err := json.Unmarshal(raw, &m); err != nil || m.FetchedAt.IsZero() {
		return Meta{}, fmt.Errorf("the exploitation data cache in %s is damaged; run %q again", filepath.ToSlash(dir), UpdateCommand)
	}
	return m, nil
}

// Data is the part of the cache a scan needs.
type Data struct {
	Meta Meta
	kev  map[string]finding.KEV
	epss map[string]finding.EPSS
}

// Load reads the cache in dir, keeping only the CVEs asked for, so a scan
// does not hold the whole EPSS file in memory. It returns ErrMissing when
// nothing was downloaded, and ErrTracked when git tracks the cache.
func Load(ctx context.Context, dir string, cves []string) (*Data, error) {
	meta, err := ReadMeta(dir)
	if err != nil {
		return nil, err
	}
	if gitx.HasTracked(ctx, dir) {
		return nil, ErrTracked
	}
	want := map[string]bool{}
	for _, c := range finding.CVEs(cves) {
		want[c] = true
	}
	d := &Data{Meta: meta, kev: map[string]finding.KEV{}, epss: map[string]finding.EPSS{}}
	raw, err := os.ReadFile(filepath.Join(dir, kevFile)) //nolint:gosec // the cache directory of the state directory
	if err != nil {
		return nil, fmt.Errorf("read the cached KEV catalog: %w", err)
	}
	cat, err := parseKEV(raw)
	if err != nil {
		return nil, err
	}
	for _, k := range cat.entries {
		if want[k.CVE] {
			d.kev[k.CVE] = k
		}
	}
	f, err := os.Open(filepath.Join(dir, epssFile)) //nolint:gosec // the cache directory of the state directory
	if err != nil {
		return nil, fmt.Errorf("read the cached EPSS scores: %w", err)
	}
	defer func() { _ = f.Close() }()
	_, err = scanEPSS(f, func(e finding.EPSS) {
		if want[e.CVE] {
			d.epss[e.CVE] = e
		}
	})
	if err != nil {
		return nil, err
	}
	return d, nil
}

// Lookup returns the KEV listing and the EPSS score for a finding's
// advisory ids. Of several listed CVEs, one known to be used by ransomware
// is preferred, then the first; of several scores, the highest is kept.
func (d *Data) Lookup(ids []string) (*finding.KEV, *finding.EPSS) {
	if d == nil {
		return nil, nil
	}
	var kev *finding.KEV
	var epss *finding.EPSS
	for _, c := range finding.CVEs(ids) {
		if k, ok := d.kev[c]; ok && (kev == nil || k.Ransomware && !kev.Ransomware) {
			kev = &k
		}
		if e, ok := d.epss[c]; ok && (epss == nil || e.Score > epss.Score) {
			epss = &e
		}
	}
	return kev, epss
}

// Age says how long before now the cache was fetched, in words.
func Age(fetched, now time.Time) string {
	days := int(now.Sub(fetched).Hours() / 24)
	switch {
	case days < 1:
		return "less than a day"
	case days == 1:
		return "1 day"
	}
	return fmt.Sprintf("%d days", days)
}

// Describe is the one-line summary of the cache that doctor and
// "spackle intel" print.
func Describe(m Meta, now time.Time) string {
	s := fmt.Sprintf("fetched %s (%s ago): %d known exploited CVEs", m.FetchedAt.UTC().Format("2006-01-02"), Age(m.FetchedAt, now), m.KEVCount)
	if m.KEVCatalogVersion != "" {
		s += " (KEV catalog " + m.KEVCatalogVersion + ")"
	}
	s += fmt.Sprintf(", EPSS scores for %d CVEs", m.EPSSCount)
	if m.EPSSDate != "" {
		s += " (scored " + m.EPSSDate + ")"
	}
	return s
}

// kevCatalog is the CISA KEV JSON feed, reduced to what Spackle reads.
type kevCatalog struct {
	CatalogVersion  string `json:"catalogVersion"`
	DateReleased    string `json:"dateReleased"`
	Vulnerabilities []struct {
		CVEID      string `json:"cveID"`
		DateAdded  string `json:"dateAdded"`
		Ransomware string `json:"knownRansomwareCampaignUse"`
	} `json:"vulnerabilities"`
}

type parsedKEV struct {
	version string
	entries []finding.KEV
}

// parseKEV reads the KEV feed. Entries without a valid CVE id or date are
// skipped; a feed with no usable entry is refused.
func parseKEV(raw []byte) (parsedKEV, error) {
	var cat kevCatalog
	if err := json.Unmarshal(raw, &cat); err != nil {
		return parsedKEV{}, fmt.Errorf("the KEV catalog is not valid JSON: %w", err)
	}
	out := parsedKEV{version: clip(cat.CatalogVersion, 40)}
	for _, v := range cat.Vulnerabilities {
		id := strings.ToUpper(strings.TrimSpace(v.CVEID))
		date := strings.TrimSpace(v.DateAdded)
		if !finding.IsCVE(id) || !isDate(date) {
			continue
		}
		out.entries = append(out.entries, finding.KEV{CVE: id, DateAdded: date, Ransomware: strings.EqualFold(strings.TrimSpace(v.Ransomware), "Known")})
	}
	if len(out.entries) == 0 {
		return parsedKEV{}, errors.New("the KEV catalog lists no CVE")
	}
	return out, nil
}

type epssHeader struct {
	model, date string
}

// scanEPSS reads the EPSS CSV: an optional "#model_version:...,score_date:..."
// comment, the header "cve,epss,percentile", then one row per CVE. Rows
// that do not parse are skipped; a file whose header is wrong is refused.
func scanEPSS(r io.Reader, each func(finding.EPSS)) (epssHeader, error) {
	var h epssHeader
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64*1024), 1024*1024)
	header := false
	for sc.Scan() {
		line := strings.TrimRight(sc.Text(), "\r")
		if !header {
			if strings.HasPrefix(line, "#") {
				for _, part := range strings.Split(strings.TrimPrefix(line, "#"), ",") {
					k, v, _ := strings.Cut(part, ":")
					switch strings.TrimSpace(k) {
					case "model_version":
						h.model = clip(strings.TrimSpace(v), 40)
					case "score_date":
						if len(v) >= 10 && isDate(v[:10]) {
							h.date = v[:10]
						}
					}
				}
				continue
			}
			if strings.ReplaceAll(line, " ", "") != "cve,epss,percentile" {
				return h, fmt.Errorf("the EPSS file does not start with the header cve,epss,percentile")
			}
			header = true
			continue
		}
		cve, rest, ok := strings.Cut(line, ",")
		if !ok {
			continue
		}
		s, p, ok := strings.Cut(rest, ",")
		if !ok {
			continue
		}
		score, err1 := strconv.ParseFloat(strings.TrimSpace(s), 64)
		pct, err2 := strconv.ParseFloat(strings.TrimSpace(p), 64)
		cve = strings.ToUpper(strings.TrimSpace(cve))
		if err1 != nil || err2 != nil || !finding.IsCVE(cve) || score < 0 || score > 1 || pct < 0 || pct > 1 {
			continue
		}
		each(finding.EPSS{CVE: cve, Score: score, Percentile: pct, Date: h.date})
	}
	if err := sc.Err(); err != nil {
		return h, fmt.Errorf("read the EPSS file: %w", err)
	}
	if !header {
		return h, errors.New("the EPSS file is empty")
	}
	return h, nil
}

// countEPSS validates an EPSS file and counts its rows.
func countEPSS(raw []byte) (epssHeader, int, error) {
	n := 0
	h, err := scanEPSS(bytes.NewReader(raw), func(finding.EPSS) { n++ })
	if err == nil && n == 0 {
		err = errors.New("the EPSS file scores no CVE")
	}
	return h, n, err
}

func isDate(s string) bool {
	_, err := time.Parse("2006-01-02", s)
	return err == nil
}

// clip keeps a string from a downloaded file short and printable.
func clip(s string, n int) string {
	s = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return -1
		}
		return r
	}, s)
	return textx.Cut(s, n)
}
