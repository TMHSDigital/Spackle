package dast

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/TMHSDigital/spackle/internal/authz"
	"github.com/TMHSDigital/spackle/internal/finding"
	"github.com/TMHSDigital/spackle/internal/ledger"
	"github.com/TMHSDigital/spackle/internal/seed"
)

const (
	defaultMaxPages = 40
	// probeReserve is how close to the request cap the parameter probes
	// may get. Starting a parameter with fewer requests left would leave
	// its checks half done.
	probeReserve = 10
)

// Result is what a baseline run found.
type Result struct {
	Leads     []seed.Lead
	Endpoints []Endpoint
	// Coverage says, endpoint by endpoint, what was checked and what was
	// not, and why.
	Coverage []ledger.EndpointCoverage
	Notes    []string // what was skipped and why (cap reached, unsafe methods not allowed, ...)
	// Documents are the in-scope URLs of PDF and Office documents the crawl
	// was linked to. They are not crawl targets; a caller may fetch them.
	Documents []string
}

// Options configure Baseline.
type Options struct {
	// MaxPages bounds how many pages the crawl fetches. Zero means 40.
	MaxPages int
	// Seeds are route paths from the application's source ("/api/items",
	// "GET /health", "about/"), added to the crawl next to the start URL
	// so endpoints no page links to are found. Only plain GET paths are
	// used: a route with a path parameter, a pattern or another method is
	// left out. Seeds go through the same scope check as every link.
	Seeds []string
	// Spec is an API description (OpenAPI, Swagger or Postman) whose
	// operations are added to the crawl. Each goes through the same scope
	// check as a link; an operation with an unsafe method is added only
	// when the scope allows unsafe methods.
	Spec *APISpec
	// Discovered are endpoints the browser crawler saw a page use. Each
	// goes through the same scope check as a link; one with an unsafe
	// method is probed only when the scope allows unsafe methods.
	Discovered []Discovered
	// Now is the clock the certificate expiry is measured against. Nil
	// means time.Now.
	Now func() time.Time
}

// Discovered is an endpoint seen in a browser: a link or route that was
// rendered, a form, or a request the page's script made.
type Discovered struct {
	Method string
	// URL is the endpoint, with its query for a GET.
	URL *url.URL
	// Values are the body fields of a request other than GET.
	Values url.Values
	// JSON marks a body that was a JSON object.
	JSON bool
}

// maxSeeds bounds how many routes one run may add to the crawl.
const maxSeeds = 500

// scanner holds the state of one baseline run.
type scanner struct {
	ctx   context.Context
	c     *Client
	now   func() time.Time
	leads []seed.Lead
	seen  map[string]bool // lead keys already reported
	notes []string

	targets []*target
	known   map[string]bool // target keys already discovered

	documents []string

	headersChecked bool
	capped         bool
	failed         int
	// lastThrottled is set when the last fetch got a 429 or 503.
	lastThrottled bool
	// lastRuleBlocked is true when the last fetch was blocked by a scope
	// rule; sender names what the next fetch is for.
	lastRuleBlocked bool
	sender          string
	// scripts are the scripts the crawled pages load, for the bundle
	// check.
	scripts    []script
	scriptSeen map[string]bool
	bundle     bundleStats
	// reached lists, by request URL, the identities whose crawl reached it.
	reached       map[string][]string
	outOfScope    int
	logoutSkipped int
	nonceFallback int
	specFound     int // operations in the API description, 0 without one

	// as is the identity this scanner's requests are sent as when asSet is
	// true (nil for no login at all); otherwise they go out as the
	// client's active identity.
	as    *session
	asSet bool
}

// Baseline crawls from start within scope and runs the passive and active checks. It never
// returns an error for a finding-level problem; errors are for "could not reach the target at
// all" and for a cancelled run, which also returns what was found so far.
func Baseline(ctx context.Context, c *Client, start *url.URL, opts Options) (Result, error) {
	if c == nil {
		return Result{}, errors.New("the baseline needs a scope-bound client and none was given. Build one with NewClient from a grant")
	}
	if start == nil {
		return Result{}, errors.New("the baseline needs a start URL and none was given. Pass the URL of the running target")
	}
	maxPages := opts.MaxPages
	if maxPages <= 0 {
		maxPages = defaultMaxPages
	}
	start = sendable(start)
	now := opts.Now
	if now == nil {
		now = time.Now
	}
	s := &scanner{ctx: ctx, c: c, now: now, seen: map[string]bool{}, known: map[string]bool{}}

	first, err := c.roundTrips(ctx, "GET", start.String(), nil, nil)
	if err != nil && ctx.Err() == nil && s.checkCertificate(start, first, err) {
		// The server could not be talked to safely, so nothing more is
		// sent; what is wrong with its TLS is the finding.
		return Result{Leads: s.leads, Notes: []string{"The baseline stopped after the first request: the TLS connection to " + show(start.Host, 100) + " failed, which is reported as a finding."}}, nil
	}
	if err != nil {
		return Result{}, fmt.Errorf("the baseline could not reach %s: %w", show(start.Host, 100), err)
	}
	for _, h := range first {
		s.observe(h)
	}

	root := newTarget("GET", start, nil, "start")
	s.known[root.key()] = true
	s.targets = append(s.targets, root)
	s.seed(start, opts.Seeds)
	s.seedSpec(start, opts.Spec)
	s.seedDiscovered(start, opts.Discovered)
	s.crawl(first, maxPages)
	// Before the probes: with identities, whether one can read another's
	// pages is the question the logins were configured to answer, and it
	// must not be the part a low request cap cuts off.
	s.checkAccess(start.String(), maxPages)

	if s.usable() {
		s.checkCORS(start)
	}
	if s.usable() {
		s.checkExposedFiles(start)
	}
	s.checkLegacyTLS(start)
	s.probeAll()
	s.finish()

	res := Result{Leads: s.leads, Notes: s.notes, Documents: s.documents, Coverage: s.coverage()}
	for _, t := range s.targets {
		res.Endpoints = append(res.Endpoints, t.ep)
	}
	if err := ctx.Err(); err != nil {
		return res, fmt.Errorf("the baseline was stopped before it finished: %w. The result holds what was found until then", err)
	}
	return res, nil
}

// usable reports whether more requests can be sent.
func (s *scanner) usable() bool { return !s.capped && s.ctx.Err() == nil }

// fetch sends one request and runs the passive checks on every hop. It
// returns false when there is no response to look at.
func (s *scanner) fetch(method, rawURL string, headers map[string]string, body []byte) ([]hop, bool) {
	if !s.usable() {
		return nil, false
	}
	var hops []hop
	var err error
	ctx := s.ctx
	if s.sender != "" {
		ctx = WithSender(ctx, s.sender)
	}
	if s.asSet {
		hops, err = s.c.roundTripsAs(ctx, s.as, method, rawURL, headers, body)
	} else {
		hops, err = s.c.roundTrips(ctx, method, rawURL, headers, body)
	}
	throttled := false
	defer func() { s.lastThrottled, s.lastRuleBlocked = throttled, errors.Is(err, ErrScopeRule) }()
	for _, h := range hops {
		if h.ex.Throttled {
			// A throttled answer is the target refusing, not answering:
			// no check reads it, and the probe that sent it tested nothing.
			throttled = true
			continue
		}
		s.observe(h)
	}
	switch {
	case err == nil:
		return hops, len(hops) > 0 && !throttled
	case errors.Is(err, ErrScopeRule):
		// The client recorded the decision; the coverage map names it.
	case errors.Is(err, ErrPushBack):
		// finish says why; nothing more is sent.
		s.capped = true
	case errors.Is(err, ErrRequestCap):
		s.capped = true
		s.notes = append(s.notes, fmt.Sprintf("The request cap of %d was reached, so the remaining pages and checks were skipped. Raise max_requests in the scope to cover more.", s.c.maxRequests))
	case errors.Is(err, authz.ErrNotAuthorized):
		// Outside the scope (for example a well-known path outside the
		// path prefixes): not sent, and nothing to report.
	case s.ctx.Err() != nil:
	default:
		s.failed++
	}
	return nil, false
}

// fetchFor fetches for a target: the request is labelled with what
// found the target, and a target a scope rule blocked is marked so.
func (s *scanner) fetchFor(t *target, method, rawURL string, headers map[string]string, body []byte) ([]hop, bool) {
	prev := s.sender
	s.sender = senderFor(t.ep.Source)
	defer func() { s.sender = prev }()
	hops, ok := s.fetch(method, rawURL, headers, body)
	if !ok && s.lastRuleBlocked {
		t.ruleBlocked = true
	}
	return hops, ok
}

// senderFor names what wanted a target's requests sent, for an ask rule
// and the ledger.
func senderFor(source string) string {
	switch source {
	case "spec":
		return "the API description"
	case "browser":
		return "a page the browser rendered"
	case "bundle":
		return "a path found in a served script"
	}
	return "the baseline check"
}

// add records a lead once per key.
func (s *scanner) add(key string, l seed.Lead) {
	if s.seen[key] {
		return
	}
	s.seen[key] = true
	l.Surface = finding.SurfaceDAST
	s.leads = append(s.leads, l)
}

// nonce returns random hex that makes each probe marker unique, so a
// reflection can be tied to the request that caused it.
func (s *scanner) nonce() string {
	var b [6]byte
	if _, err := rand.Read(b[:]); err != nil {
		// Uniqueness within the run is what matters; a counter gives that.
		s.nonceFallback++
		return fmt.Sprintf("%012x", s.nonceFallback)
	}
	return hex.EncodeToString(b[:])
}

// discover adds a target unless it is out of scope, already known or
// something the crawl must leave alone.
func (s *scanner) discover(t *target) bool {
	if len(s.targets) >= maxTargets {
		return false
	}
	if err := s.c.grant.Permits(t.u, "GET"); err != nil {
		// Count each out-of-scope URL once, not once per page that links
		// to it: the note reports distinct URLs.
		if key := "out-of-scope " + t.key(); !s.known[key] {
			s.known[key] = true
			s.outOfScope++
		}
		return false
	}
	if LogoutLike(t.u.Path) || LogoutLike(t.u.RawQuery) || LogoutLike(t.values.Encode()) {
		s.logoutSkipped++
		return false
	}
	if t.ep.Method == http.MethodGet && len(t.values) == 0 && documentLink(t.u) {
		if u := t.u.String(); len(s.documents) < maxDocumentLinks && !slices.Contains(s.documents, u) {
			s.documents = append(s.documents, u)
		}
	}
	if t.ep.Method == http.MethodGet && len(t.values) == 0 && staticAsset(t.u) {
		return false
	}
	if s.known[t.key()] {
		return false
	}
	s.known[t.key()] = true
	s.targets = append(s.targets, t)
	return true
}

// seed adds the plain GET paths among routes as crawl targets on the start
// URL's host, and notes how many were used and why the others were not.
func (s *scanner) seed(start *url.URL, routes []string) {
	if len(routes) == 0 {
		return
	}
	added, notPlain := 0, 0
	for i, r := range routes {
		if i == maxSeeds {
			s.notes = append(s.notes, fmt.Sprintf("Only the first %d of %d source routes were considered.", maxSeeds, len(routes)))
			break
		}
		p, ok := routePath(r)
		if !ok {
			notPlain++
			continue
		}
		u := &url.URL{Scheme: start.Scheme, Host: start.Host, Path: p}
		if s.discover(newTarget("GET", u, nil, "route")) {
			added++
		}
	}
	note := fmt.Sprintf("%d endpoint(s) were added from %d source route(s).", added, len(routes))
	if notPlain > 0 {
		note += fmt.Sprintf(" %d route(s) were not requested because they are not plain GET paths (a path parameter, a pattern or another method).", notPlain)
	}
	s.notes = append(s.notes, note)
}

// seedDiscovered adds the endpoints the browser crawler saw as targets.
func (s *scanner) seedDiscovered(start *url.URL, found []Discovered) {
	if len(found) == 0 {
		return
	}
	added := 0
	for i, d := range found {
		if i == maxSeeds {
			s.notes = append(s.notes, fmt.Sprintf("Only the first %d of %d endpoints the browser saw were considered.", maxSeeds, len(found)))
			break
		}
		if d.URL == nil || d.Method == "" {
			continue
		}
		if d.Method == http.MethodGet && scriptLike(d.URL) {
			// A script the rendered pages loaded, also one a script added:
			// the bundle check reads it.
			s.addScript(d.URL, start)
			continue
		}
		var values url.Values
		if d.Method != http.MethodGet {
			values = cloneValues(d.Values)
		}
		t := newTarget(d.Method, d.URL, values, "browser")
		t.json = d.JSON && d.Method != http.MethodGet
		if s.discover(t) {
			added++
		}
	}
	s.notes = append(s.notes, fmt.Sprintf("%d endpoint(s) were added from what the browser saw the pages load and call.", added))
}

// routeMethod matches the method that starts a Go 1.22 mux pattern.
var routeMethod = regexp.MustCompile(`^(GET|HEAD|POST|PUT|PATCH|DELETE|OPTIONS|CONNECT|TRACE)\s+`)

// routePath turns a route as written in source into a path to request, or
// reports false when the route needs a value or a method the crawl does not
// send: a parameter (":id", "{id}", "<id>"), a regular expression or
// wildcard, a host, or a method other than GET.
func routePath(route string) (string, bool) {
	r := strings.TrimSpace(route)
	if m := routeMethod.FindStringSubmatch(r); m != nil {
		if m[1] != http.MethodGet && m[1] != http.MethodHead {
			return "", false
		}
		r = r[len(m[0]):]
	}
	if r == "" || strings.ContainsAny(r, ":{}<>()[]^$*+?|\\ \t\r\n#%") || strings.HasPrefix(r, "//") {
		return "", false
	}
	if !strings.HasPrefix(r, "/") {
		// A route with no leading slash (Django's path()) is relative to
		// the site root. One whose first segment has a dot names a host.
		if first, _, _ := strings.Cut(r, "/"); strings.Contains(first, ".") {
			return "", false
		}
		r = "/" + r
	}
	return r, true
}

// seedSpec adds the operations of an API description as crawl targets and
// notes what became of each: added, refused by the scope, skipped as
// unsafe, unsupported, or not added for another reason.
func (s *scanner) seedSpec(start *url.URL, spec *APISpec) {
	if spec == nil {
		return
	}
	s.specFound = spec.Found
	allowUnsafe := s.c.grant.Scope().AllowUnsafeMethods
	var added, refused, unsafe, unsupported, other, bodies int
	for _, op := range spec.Operations {
		if op.Unsupported != "" {
			unsupported++
			continue
		}
		method := op.Method
		switch method {
		case http.MethodGet, http.MethodHead:
			method = http.MethodGet
		case http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete:
			if !allowUnsafe {
				unsafe++
				continue
			}
		default:
			unsupported++
			continue
		}
		if method == http.MethodDelete {
			// Like a link that looks like it deletes data, never sent.
			other++
			continue
		}
		u, ok := s.specURL(start, op)
		if !ok {
			refused++
			continue
		}
		var t *target
		if method == http.MethodGet {
			t = newTarget(method, u, cloneValues(op.Query), "spec")
		} else {
			// The query stays on the URL; only the form fields are probed.
			u.RawQuery = op.Query.Encode()
			t = newTarget(method, u, cloneValues(op.Form), "spec")
			if len(op.Form) == 0 && op.OtherBody {
				bodies++
			}
		}
		if s.discover(t) {
			added++
		} else {
			other++
		}
	}
	if spec.Found > len(spec.Operations) {
		s.notes = append(s.notes, fmt.Sprintf("Only the first %d of %d API operations were read from the API description; the rest were not added to the crawl.", maxSpecOperations, spec.Found))
	}
	s.notes = append(s.notes, fmt.Sprintf("API description (%s): %d operation(s) found, %d added to the crawl, %d refused by the scope, %d skipped as unsafe because the scope allows safe methods only, %d skipped for an unsupported feature (an external or unresolved $ref, a path that does not parse, or a method other than GET, HEAD, POST, PUT and PATCH), %d not added (a DELETE, a duplicate, a static file, a path that looks like it ends a session or deletes data, or the target limit).",
		spec.Format, spec.Found, added, refused, unsafe, unsupported, other))
	if bodies > 0 {
		s.notes = append(s.notes, fmt.Sprintf("%d operation(s) take a body that is not a form (JSON, XML or a file): they are listed as endpoints and were not sent, because the probe sends form fields only.", bodies))
	}
}

// specURL returns the URL of an operation on the first of its base URLs
// the scope permits, or false when it permits none.
func (s *scanner) specURL(start *url.URL, op SpecOperation) (*url.URL, bool) {
	bases := op.Bases
	if len(bases) == 0 {
		bases = []string{"/"}
	}
	for _, b := range bases {
		ref, err := url.Parse(b)
		if err != nil {
			continue
		}
		base := start.ResolveReference(ref)
		u, err := url.Parse(base.Scheme + "://" + base.Host + strings.TrimRight(base.EscapedPath(), "/") + op.Path)
		if err != nil {
			continue
		}
		if s.c.grant.Permits(u, "GET") == nil {
			return u, true
		}
	}
	return nil, false
}

func cloneValues(v url.Values) url.Values {
	out := url.Values{}
	for k, vs := range v {
		out[k] = append([]string(nil), vs...)
	}
	return out
}

// crawl walks the in-scope pages breadth first, starting with the start URL
// and any seeded GET targets. first holds the response to the start URL,
// which has been fetched already.
func (s *scanner) crawl(first []hop, maxPages int) {
	var queue []*target
	for _, t := range s.targets {
		if t.ep.Method == http.MethodGet {
			queue = append(queue, t)
		}
	}
	pages := 0
	bundlesRead := false
	for {
		s.crawlQueue(&queue, &pages, first, maxPages)
		if bundlesRead || !s.usable() {
			return
		}
		// The scripts the pages load are read once the pages are, and the
		// API paths they name join the crawl (or, with the page limit
		// reached, the list of endpoints only).
		bundlesRead = true
		more := s.readBundles()
		if pages >= maxPages || len(more) == 0 {
			return
		}
		queue = append(queue, more...)
	}
}

// crawlQueue fetches the queued pages, adding what they link to, until
// the queue is empty or the page limit is reached.
func (s *scanner) crawlQueue(queuep *[]*target, pagesp *int, first []hop, maxPages int) {
	queue, pages := *queuep, *pagesp
	defer func() { *queuep, *pagesp = queue, pages }()
	for len(queue) > 0 && s.usable() {
		if pages >= maxPages {
			s.notes = append(s.notes, fmt.Sprintf("The crawl stopped at MaxPages (%d) with %d discovered URLs not fetched; those were not probed.", maxPages, len(queue)))
			return
		}
		t := queue[0]
		queue = queue[1:]
		hops := first
		t.tried = true
		if pages > 0 {
			rawURL, _, _ := t.request(t.values)
			var ok bool
			if hops, ok = s.fetchFor(t, "GET", rawURL, nil, nil); !ok {
				t.throttled = s.lastThrottled
				pages++
				continue
			}
		}
		pages++
		page := hops[len(hops)-1]
		t.fetched = true
		t.baseErrors = map[string]bool{}
		for _, name := range sqlErrors(string(page.body)) {
			t.baseErrors[name] = true
		}
		if !isHTML(page) {
			continue
		}
		s.noteScripts(page.url, page.body)
		links, forms := extract(page.body, page.url)
		for _, u := range links {
			if nt := newTarget("GET", u, nil, "link"); s.discover(nt) {
				queue = append(queue, nt)
			}
		}
		for _, f := range forms {
			nt := newTarget(f.method, f.action, f.values, "form")
			if s.discover(nt) && f.method == "GET" {
				queue = append(queue, nt)
			}
		}
	}
}

// probeAll runs the active checks: GET parameters always, POST form fields
// only when the scope allows state-changing methods.
func (s *scanner) probeAll() {
	skipped := 0
	nearCap := func() bool {
		if s.c.remaining() <= probeReserve {
			skipped++
			return true
		}
		return false
	}
	var forms []*target
	for _, t := range s.targets {
		if t.ep.Method != http.MethodGet {
			forms = append(forms, t)
			continue
		}
		if !t.fetched {
			continue
		}
		for _, param := range t.ep.Params {
			if !s.usable() {
				break
			}
			if nearCap() {
				t.skip(param, ledger.SkipRequestCap)
				continue
			}
			s.probeParam(t, param)
		}
	}

	if len(forms) > 0 && !s.c.grant.Scope().AllowUnsafeMethods {
		s.notes = append(s.notes, fmt.Sprintf("%d POST form(s) were found and not probed, because the scope allows safe methods only. Set allow_unsafe_methods = true in the scope file to probe them if you are authorized to send state-changing requests.", len(forms)))
		forms = nil
	}
	for _, t := range forms {
		if !s.usable() {
			break
		}
		if len(t.ep.Params) == 0 {
			continue
		}
		if nearCap() {
			skipped += len(t.ep.Params) - 1
			for _, p := range t.ep.Params {
				t.skip(p, ledger.SkipRequestCap)
			}
			continue
		}
		// The unmodified submission is the comparison for the SQL check.
		rawURL, body, headers := t.request(t.values)
		t.tried = true
		hops, ok := s.fetchFor(t, t.ep.Method, rawURL, headers, body)
		if !ok {
			t.throttled = s.lastThrottled
			continue
		}
		t.fetched = true
		t.baseErrors = map[string]bool{}
		for _, name := range sqlErrors(string(hops[len(hops)-1].body)) {
			t.baseErrors[name] = true
		}
		for _, param := range t.ep.Params {
			if !s.usable() {
				break
			}
			if nearCap() {
				t.skip(param, ledger.SkipRequestCap)
				continue
			}
			s.probeParam(t, param)
		}
	}
	if skipped > 0 {
		s.notes = append(s.notes, fmt.Sprintf("%d parameter(s) were not probed because the run was within %d requests of the request cap (%d). Raise max_requests in the scope to cover them.", skipped, probeReserve, s.c.maxRequests))
	}
}

// finish adds the notes that summarize what the run left out.
func (s *scanner) finish() {
	renewed := s.c.Renewed()
	for _, name := range slices.Sorted(maps.Keys(renewed)) {
		s.notes = append(s.notes, fmt.Sprintf("The session of %s ended %d time(s) during the run (a 401, or a redirect to the login page) and was renewed by logging in again.", name, renewed[name]))
	}
	if s.logoutSkipped > 0 {
		s.notes = append(s.notes, fmt.Sprintf("%d link(s) or form(s) that look like they end a session or delete data (%s) were skipped on purpose.", s.logoutSkipped, strings.Join(LogoutWords, ", ")))
	}
	if s.specFound > 0 {
		answered := 0
		for _, t := range s.targets {
			if t.ep.Source == "spec" && t.fetched {
				answered++
			}
		}
		s.notes = append(s.notes, fmt.Sprintf("API coverage: %d of %d operation(s) in the API description were requested and answered (%d%%).", answered, s.specFound, answered*100/s.specFound))
	}
	if s.outOfScope > 0 {
		s.notes = append(s.notes, fmt.Sprintf("%d URL(s) were outside the authorized scope and were not requested.", s.outOfScope))
	}
	s.notes = append(s.notes, s.bundleNotes()...)
	if pb := s.c.PushBack(); pb.Throttled > 0 || pb.Stopped != "" {
		msg := fmt.Sprintf("The target pushed back: %d answer(s) were 429 or 503 and tested nothing; those probes count as not tested.", pb.Throttled)
		if pb.Slowed > 1 {
			msg += fmt.Sprintf(" The pace was slowed to as little as 1/%d of the scope's rate", pb.Slowed)
			if pb.Waited > 0 {
				msg += fmt.Sprintf(", and %s was spent waiting as Retry-After asked", pb.Waited.Round(time.Second))
			}
			msg += "."
		}
		if pb.Stopped != "" {
			msg += " The scan stopped because " + pb.Stopped + ". The pages and checks after that were not tested. Spackle does not try to get around push-back (no other address, headers or timing); the way forward is a word with the system's owner."
		}
		s.notes = append(s.notes, msg)
	}
	if s.failed > 0 {
		s.notes = append(s.notes, fmt.Sprintf("%d request(s) got no response; the checks that depended on them were skipped. See the exchanges with an error for details.", s.failed))
	}
	if s.ctx.Err() != nil {
		s.notes = append(s.notes, "The run was cancelled before every check had run.")
	}
}
