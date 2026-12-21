package dast

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"path"
	"regexp"
	"strings"

	"github.com/TMHSDigital/spackle/internal/redact"
	"github.com/TMHSDigital/spackle/internal/secretcheck"
	"github.com/TMHSDigital/spackle/internal/seed"
)

// Limits on what the scripts of a target may add to a run. Scripts are
// untrusted: a page that loads a thousand scripts, or a script with a
// million paths in it, must not grow the run without bound.
const (
	maxScripts            = 20
	maxSecretsPerScript   = 20
	maxPathsPerScript     = 50
	maxBundlePaths        = 100
	maxSourceMapPathsShow = 5
)

// script is a script a crawled page loads.
type script struct {
	u    *url.URL
	page *url.URL // the page that loads it, whose origin its paths are on
}

var (
	scriptSrc = regexp.MustCompile(`(?is)<script\b[^>]*?\bsrc\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))`)
	// mapComment is a sourceMappingURL comment, //# or the older //@ form,
	// also in a /* */ comment as CSS-style tools write it.
	mapComment = regexp.MustCompile(`(?m)(?://|/\*)\s*[#@]\s*sourceMappingURL\s*=\s*([^\s*'"]+)`)
	// apiPath is a string literal that looks like a same-origin API path:
	// /api, /graphql, /rest, /rpc or a version segment such as /v2. A
	// literal with a template placeholder (${...}) does not match, so no
	// value is guessed.
	apiPath = regexp.MustCompile("[\"'`](/(?:api|graphql|rest|rpc|v[0-9]{1,2})(?:/[A-Za-z0-9_.~%-]+)*/?)(\\?[A-Za-z0-9_.~%&=-]*)?[\"'`]")
)

// scriptSrcs returns the scripts an HTML page loads.
func scriptSrcs(body []byte, base *url.URL) []*url.URL {
	var out []*url.URL
	for _, m := range scriptSrc.FindAllStringSubmatch(string(body), maxLinksPerPage) {
		if u := resolve(base, strings.TrimSpace(m[1]+m[2]+m[3])); u != nil {
			out = append(out, u)
		}
	}
	return out
}

// noteScripts keeps the scripts of a crawled page for readBundles: once
// each, in scope only, at most maxScripts.
func (s *scanner) noteScripts(page *url.URL, body []byte) {
	for _, u := range scriptSrcs(body, page) {
		s.addScript(u, page)
	}
}

// addScript keeps one script for readBundles.
func (s *scanner) addScript(u, page *url.URL) {
	key := u.String()
	if s.scriptSeen[key] {
		return
	}
	if s.scriptSeen == nil {
		s.scriptSeen = map[string]bool{}
	}
	s.scriptSeen[key] = true
	if s.c.grant.Permits(u, http.MethodGet) != nil {
		s.bundle.offScope++
		return
	}
	if len(s.scripts) >= maxScripts {
		s.bundle.overLimit++
		return
	}
	s.scripts = append(s.scripts, script{u: u, page: page})
}

// scriptLike reports a URL that names a script file.
func scriptLike(u *url.URL) bool {
	switch strings.ToLower(path.Ext(u.Path)) {
	case ".js", ".mjs", ".cjs":
		return true
	}
	return false
}

// bundleStats is what the bundle check did, for the run notes.
type bundleStats struct {
	read, offScope, overLimit, capped int
	secrets, maps, mapsOffScope       int
	paths                             int
}

// readBundles fetches the scripts the crawled pages load and reads them:
// secrets in them, a source map they point to, and the API paths they
// name. It returns the targets those paths add to the crawl.
func (s *scanner) readBundles() []*target {
	prev := s.sender
	s.sender = "the bundle check"
	defer func() { s.sender = prev }()
	var found []*target
	for _, sc := range s.scripts {
		if !s.usable() || s.c.remaining() <= probeReserve {
			s.bundle.capped++
			continue
		}
		hops, ok := s.fetch(http.MethodGet, sc.u.String(), nil, nil)
		if !ok {
			continue
		}
		h := hops[len(hops)-1]
		if h.ex.Status != http.StatusOK || isHTML(h) {
			// An error page or the application's shell, not a script.
			continue
		}
		s.bundle.read++
		s.bundleSecrets(h)
		s.sourceMap(h)
		found = append(found, s.bundlePaths(h, sc.page)...)
	}
	return found
}

// bundleSecrets reports the secrets a served script holds, by rule and
// fingerprint, as the secret scan of source does. The value itself is not
// kept: the recorded exchange has it redacted, and the lead names only
// the rule and the hash.
func (s *scanner) bundleSecrets(h hop) {
	text := string(h.body)
	p := h.url.Path
	matches := redact.Scan(text)
	if len(matches) > maxSecretsPerScript {
		matches = matches[:maxSecretsPerScript]
	}
	for _, m := range matches {
		kind := secretcheck.Classify(m.Rule, text[m.Start:m.End])
		sev := "high"
		if kind.Test {
			sev = "medium"
		}
		s.bundle.secrets++
		s.add("bundle-secret|"+m.Hash, seed.Lead{
			RuleID: "bundle-secret", Class: "hardcoded-secret", Severity: sev,
			CWE: []string{"CWE-798"}, OWASP: []string{"A07:2021 Identification and Authentication Failures"},
			Title:    fmt.Sprintf("Secret in a served script (%s) at %s", m.Rule, show(p, 80)),
			Method:   http.MethodGet,
			Endpoint: p,
			Detail:   fmt.Sprintf("The script served at %s holds a value that matches rule %s (fingerprint %s), on line %d. Everyone who loads the page receives it, so it must be treated as public: a credential that grants access on its own is exposed.", show(p, 80), m.Rule, m.Hash, m.Line),
			Fix:      "Revoke and rotate the credential, and keep secrets on the server: call the API that needs it from a backend, or use a key that is meant to be public and is restricted to what the page needs.",
			Evidence: []string{h.ex.ID},
		})
	}
}

// sourceMapDoc is the part of a source map the check reads.
type sourceMapDoc struct {
	Sources        []string  `json:"sources"`
	SourcesContent []*string `json:"sourcesContent"`
}

// sourceMap looks for the source map of a served script: the SourceMap
// and X-SourceMap headers, then a sourceMappingURL comment, then the
// script's URL with .map added. A map that is served and holds the
// original source is reported with the number of files and a few of
// their paths, never their content. A map outside the scope is not
// fetched.
func (s *scanner) sourceMap(h hop) {
	ref, how := h.header.Get("SourceMap"), "its SourceMap header"
	if ref == "" {
		ref, how = h.header.Get("X-SourceMap"), "its X-SourceMap header"
	}
	if ref == "" {
		if ms := mapComment.FindAllStringSubmatch(string(h.body), -1); len(ms) > 0 {
			ref, how = ms[len(ms)-1][1], "its sourceMappingURL comment"
		}
	}
	scriptPath := h.url.Path
	var data []byte
	var where string
	var evidence []string
	switch {
	case strings.HasPrefix(ref, "data:"):
		b, ok := dataURI(ref)
		if !ok {
			return
		}
		data, where = b, "inline in the script at "+show(scriptPath, 80)
		evidence = []string{h.ex.ID}
	default:
		var u *url.URL
		if ref == "" {
			guess := *h.url
			guess.RawQuery, guess.Fragment = "", ""
			guess.Path += ".map"
			u, how = &guess, "the script's URL with .map added"
		} else if u = resolve(h.url, ref); u == nil {
			return
		}
		if s.c.grant.Permits(u, http.MethodGet) != nil {
			s.bundle.mapsOffScope++
			return
		}
		if !s.usable() || s.c.remaining() <= probeReserve {
			s.bundle.capped++
			return
		}
		hops, ok := s.fetch(http.MethodGet, u.String(), nil, nil)
		if !ok {
			return
		}
		mh := hops[len(hops)-1]
		if mh.ex.Status != http.StatusOK || isHTML(mh) {
			return
		}
		data, where = mh.body, "at "+show(mh.url.Path, 80)
		evidence = []string{h.ex.ID, mh.ex.ID}
	}
	sources, withContent, ok := readSourceMap(data)
	if !ok || withContent == 0 {
		return
	}
	s.bundle.maps++
	shown := make([]string, 0, maxSourceMapPathsShow)
	for _, src := range sources {
		if len(shown) == maxSourceMapPathsShow {
			break
		}
		if src = strings.TrimSpace(src); src != "" {
			shown = append(shown, show(src, 100))
		}
	}
	files := fmt.Sprintf("%d file(s)", withContent)
	if withContent < 0 {
		files = "at least one file (the map was cut at the read limit)"
	}
	s.add("source-map|"+h.url.Host+scriptPath, seed.Lead{
		RuleID: "source-map-exposed", Class: "information-disclosure", Severity: "medium",
		CWE: []string{"CWE-540"}, OWASP: []string{"A05:2021 Security Misconfiguration"},
		Title:    fmt.Sprintf("Source map with the original source served for %s", show(scriptPath, 80)),
		Method:   http.MethodGet,
		Endpoint: scriptPath,
		Detail:   fmt.Sprintf("The script at %s points to its source map through %s. The map, %s, holds the original source of %s of the %d it lists, for example %s. It hands out the code as written, with its comments, internal paths and any value left in it.", show(scriptPath, 80), how, where, files, len(sources), strings.Join(shown, ", ")),
		Fix:      "Do not deploy source maps to production, or serve them only to your error tracker (upload them there and leave them off the web server). Remove the sourceMappingURL comment and the SourceMap header from the served bundle.",
		Evidence: evidence,
	})
}

// readSourceMap returns the sources a map lists and how many of them come
// with their content. A map cut at the read limit cannot be parsed whole:
// its sources list is read on its own, and the content count is -1 when
// the map holds content at all.
func readSourceMap(data []byte) ([]string, int, bool) {
	var doc sourceMapDoc
	if err := json.Unmarshal(data, &doc); err == nil {
		n := 0
		for _, c := range doc.SourcesContent {
			if c != nil && strings.TrimSpace(*c) != "" {
				n++
			}
		}
		return doc.Sources, n, len(doc.Sources) > 0 || n > 0
	}
	at := bytes.Index(data, []byte(`"sources"`))
	if at < 0 {
		return nil, 0, false
	}
	open := bytes.IndexByte(data[at:], '[')
	if open < 0 {
		return nil, 0, false
	}
	var sources []string
	dec := json.NewDecoder(bytes.NewReader(data[at+open:]))
	if dec.Decode(&sources) != nil {
		return nil, 0, false
	}
	content := 0
	if hasContent.Match(data) {
		content = -1
	}
	return sources, content, true
}

var hasContent = regexp.MustCompile(`"sourcesContent"\s*:\s*\[\s*(?:null\s*,\s*)*"[^"]`)

// dataURI decodes an inline source map.
func dataURI(ref string) ([]byte, bool) {
	comma := strings.IndexByte(ref, ',')
	if comma < 0 {
		return nil, false
	}
	meta, payload := ref[len("data:"):comma], ref[comma+1:]
	if strings.HasSuffix(meta, ";base64") {
		b, err := base64.StdEncoding.DecodeString(payload)
		if err != nil {
			return nil, false
		}
		return b, true
	}
	text, err := url.PathUnescape(payload)
	if err != nil {
		return nil, false
	}
	return []byte(text), true
}

// bundlePaths adds the API paths a script names to the crawl, on the
// origin of the page that loads it. They pass the same checks as a link:
// the scope, the rules, and the words that mark a URL that could end a
// session or delete something.
func (s *scanner) bundlePaths(h hop, page *url.URL) []*target {
	var out []*target
	for _, m := range apiPath.FindAllStringSubmatch(string(h.body), maxPathsPerScript) {
		if s.bundle.paths >= maxBundlePaths {
			break
		}
		u := &url.URL{Scheme: page.Scheme, Host: page.Host, Path: m[1], RawQuery: strings.TrimPrefix(m[2], "?")}
		// discover applies the scope and skips logout-like URLs.
		nt := newTarget(http.MethodGet, u, nil, "bundle")
		if s.discover(nt) {
			s.bundle.paths++
			out = append(out, nt)
		}
	}
	return out
}

// bundleNotes says what the bundle check did.
func (s *scanner) bundleNotes() []string {
	b := s.bundle
	if b.read == 0 && b.offScope == 0 && b.capped == 0 {
		return nil
	}
	note := fmt.Sprintf("The bundle check read %d script(s) the pages load: %d secret(s) and %d source map(s) with original source found, %d API path(s) added to the crawl.", b.read, b.secrets, b.maps, b.paths)
	if b.offScope > 0 {
		note += fmt.Sprintf(" %d script(s) outside the scope were not fetched.", b.offScope)
	}
	if b.mapsOffScope > 0 {
		note += fmt.Sprintf(" %d source map(s) outside the scope were not fetched.", b.mapsOffScope)
	}
	if b.overLimit > 0 {
		note += fmt.Sprintf(" %d script(s) past the first %d were not read.", b.overLimit, maxScripts)
	}
	if b.capped > 0 {
		note += fmt.Sprintf(" %d script(s) or map(s) were not fetched because the run was near the request cap.", b.capped)
	}
	return []string{note}
}
