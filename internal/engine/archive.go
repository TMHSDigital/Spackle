package engine

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"path"
	"slices"
	"strings"
	"time"

	"github.com/TMHSDigital/spackle/internal/authz"
	"github.com/TMHSDigital/spackle/internal/dast"
	"github.com/TMHSDigital/spackle/internal/docmeta"
	"github.com/TMHSDigital/spackle/internal/finding"
	"github.com/TMHSDigital/spackle/internal/seed"
)

// Limits of archive discovery and document review.
const (
	maxArchiveURLs  = 2000 // asked of the archive
	maxArchiveSeeds = 300  // added to the crawl
	maxDocuments    = 20   // fetched for their metadata
)

// waybackBase is the Wayback Machine's CDX index.
const waybackBase = "https://web.archive.org/"

// staticExt are archived paths not worth crawling again.
var staticExt = []string{".css", ".js", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico", ".woff", ".woff2", ".ttf", ".eot", ".map", ".webp", ".mp4", ".mp3"}

// docExt are the documents whose metadata is read.
var docExt = []string{".pdf", ".docx", ".xlsx", ".pptx"}

// archivedURLs asks the Wayback Machine's index which URLs it has under a
// host. Only the host name is sent to the archive; nothing goes to the
// target.
func archivedURLs(ctx context.Context, hc *http.Client, base, host string) ([]string, error) {
	if base == "" {
		base = waybackBase
	}
	if hc == nil {
		hc = &http.Client{Timeout: 60 * time.Second}
	}
	q := url.Values{"url": {host + "/*"}, "output": {"json"}, "fl": {"original"}, "collapse": {"urlkey"}, "limit": {fmt.Sprint(maxArchiveURLs)}}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimSuffix(base, "/")+"/cdx/search/cdx?"+q.Encode(), nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "spackle (authorized security testing: archive discovery)")
	resp, err := hc.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("the archive answered with status %d", resp.StatusCode)
	}
	var rows [][]string
	if err := json.NewDecoder(io.LimitReader(resp.Body, 32<<20)).Decode(&rows); err != nil {
		return nil, fmt.Errorf("the archive's answer is not what was expected: %w", err)
	}
	var out []string
	for i, r := range rows {
		if i == 0 && len(r) > 0 && r[0] == "original" {
			continue // the header row
		}
		if len(r) > 0 {
			out = append(out, r[0])
		}
	}
	return out, nil
}

// archiveSeeds turns archived URLs into crawl seeds: paths on the target's
// own host that the scope permits, without static assets, each once.
func archiveSeeds(urls []string, target *url.URL, grant *authz.Grant) []string {
	var out []string
	for _, raw := range urls {
		u, err := url.Parse(raw)
		if err != nil || !strings.EqualFold(u.Hostname(), target.Hostname()) {
			continue
		}
		p := u.EscapedPath()
		if p == "" {
			p = "/"
		}
		if slices.Contains(staticExt, strings.ToLower(path.Ext(p))) {
			continue
		}
		check := &url.URL{Scheme: target.Scheme, Host: target.Host, Path: u.Path}
		if grant.Permits(check, "GET") != nil || slices.Contains(out, p) {
			continue
		}
		out = append(out, p)
		if len(out) == maxArchiveSeeds {
			break
		}
	}
	return out
}

// documentLeads fetches the documents the crawl found and reports what
// their metadata reveals. Names and addresses are masked.
func documentLeads(ctx context.Context, client *dast.Client, docs []string) ([]seed.Lead, []string) {
	var leads []seed.Lead
	var notes []string
	fetched, revealing := 0, 0
	for _, raw := range docs {
		if fetched == maxDocuments {
			notes = append(notes, fmt.Sprintf("Only the first %d documents were read.", maxDocuments))
			break
		}
		u, perr := url.Parse(raw)
		if perr != nil || !slices.Contains(docExt, strings.ToLower(path.Ext(u.Path))) || client.AtCap() {
			continue
		}
		ex, body, err := client.Fetch(ctx, u.String())
		fetched++
		if err != nil || ex.Status != http.StatusOK {
			continue
		}
		meta, err := docmeta.Extract(body)
		if err != nil || meta.Empty() {
			continue
		}
		revealing++
		leads = append(leads, documentLead(meta, u.Path, ex.ID))
	}
	if fetched > 0 {
		notes = append(notes, fmt.Sprintf("%d public document(s) were read for their metadata; %d revealed names, internal paths, hosts or software.", fetched, revealing))
	}
	return leads, notes
}

func documentLead(m docmeta.Meta, p, exchangeID string) seed.Lead {
	var what, detail []string
	severity := "low"
	if m.Author != "" || m.LastModifiedBy != "" || len(m.Emails) > 0 {
		what = append(what, "staff names")
		var names []string
		for _, n := range []string{m.Author, m.LastModifiedBy} {
			if n != "" && !slices.Contains(names, docmeta.MaskName(n)) {
				names = append(names, docmeta.MaskName(n))
			}
		}
		for _, e := range m.Emails {
			names = append(names, docmeta.MaskEmail(e))
		}
		detail = append(detail, "people: "+strings.Join(names, ", "))
		severity = "medium"
	}
	if len(m.Paths) > 0 || len(m.Hosts) > 0 {
		what = append(what, "internal paths and hosts")
		var ps []string
		for _, x := range m.Paths {
			ps = append(ps, docmeta.MaskPath(x))
		}
		ps = append(ps, m.Hosts...)
		detail = append(detail, "internal: "+strings.Join(ps, ", "))
		severity = "medium"
	}
	if sw := strings.TrimSpace(strings.Join(slices.DeleteFunc([]string{m.Creator, m.Producer}, func(s string) bool { return s == "" }), ", ")); sw != "" {
		what = append(what, "software versions")
		detail = append(detail, "software: "+sw)
	}
	if m.Company != "" {
		detail = append(detail, "organization: "+m.Company)
	}
	return seed.Lead{Source: "documents", RuleID: "document-metadata", Class: "information-disclosure", Surface: finding.SurfaceDAST, Severity: severity,
		Title:  "Document metadata reveals " + strings.Join(what, ", ") + " (" + path.Base(p) + ")",
		Method: "GET", Endpoint: p,
		Detail:   "The public " + m.Kind + " document at " + p + " carries metadata: " + strings.Join(detail, "; ") + ". Names and internal paths like these help an attacker guess usernames for password spraying and map the internal network. Names and addresses are masked in this report.",
		Fix:      "Remove document metadata before publishing (in Office: File, Info, Check for Issues, Inspect Document; for PDFs, the exporter's option to remove personal information), and check the documents already on the site.",
		Snippet:  strings.Join(detail, "; "),
		Evidence: []string{exchangeID}}
}
