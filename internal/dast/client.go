// Package dast analyzes a running web application that the operator owns or
// is authorized to test. Every request goes through a Client, and a Client
// cannot exist without an authz.Grant: the grant decides which hosts, paths
// and methods may be contacted, how many requests a run may send and how
// fast. Responses are untrusted input. Nothing a target returns can widen
// the scope, raise a cap or change which probes exist.
package dast

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/TMHSDigital/spackle/internal/authz"
	"github.com/TMHSDigital/spackle/internal/ledger"
	"github.com/TMHSDigital/spackle/internal/redact"
	"github.com/TMHSDigital/spackle/internal/textx"
)

// ErrRequestCap is returned when the scope's request cap has been used up.
var ErrRequestCap = errors.New("request cap reached")

// ErrPushBack is returned once the target has pushed back enough that the
// scan stops: too many 429 or 503 answers, a Retry-After longer than
// Spackle waits, or a block page in place of the target's own answers. It
// also matches ErrRequestCap, so every caller that stops sending at the cap
// stops here too.
var ErrPushBack = errors.New("the target pushed back")

type pushBackError struct{ reason string }

func (e pushBackError) Error() string {
	return "the target pushed back, so no more requests will be sent: " + e.reason +
		". Spackle does not try to get around push-back (no other address, headers or timing): the way forward is a word with the system's owner"
}

func (e pushBackError) Is(target error) bool { return target == ErrPushBack || target == ErrRequestCap }

const (
	defaultUserAgent = "spackle (authorized security testing)"
	masked           = "[redacted]"
	maxRedirectHops  = 5
	// maxRead bounds how much of a response is read at all, so a target
	// cannot exhaust memory with an endless body.
	maxRead        = 1 << 20
	maxReqStored   = 16 << 10
	maxRespStored  = 64 << 10
	defaultTimeout = 15 * time.Second
)

// Exchange is one recorded request and response.
type Exchange struct {
	ID          string            `json:"id"` // "X-0001", sequential per client
	Method      string            `json:"method"`
	URL         string            `json:"url"`
	ReqHeaders  map[string]string `json:"request_headers,omitempty"`  // credential values replaced by "[redacted]"
	ReqBody     string            `json:"request_body,omitempty"`     // redacted, capped at 16 KiB
	Status      int               `json:"status"`                     // 0 when no response
	RespHeaders map[string]string `json:"response_headers,omitempty"` // Set-Cookie keeps attributes, not the value
	RespBody    string            `json:"response_body,omitempty"`    // redacted, capped at 64 KiB, valid UTF-8
	DurationMS  int64             `json:"duration_ms"`
	Note        string            `json:"note,omitempty"` // for example a redirect that was not followed
	Error       string            `json:"error,omitempty"`
	// TLS describes the connection of an https response.
	TLS *TLSInfo `json:"tls,omitempty"`
	// Throttled is set on a 429 or 503 answer: the request tested
	// nothing, and the checks did not read it.
	Throttled bool `json:"throttled,omitempty"`
}

// TLSInfo is the TLS state of one response: the version agreed and the
// server's certificate. The certificate was verified by the transport, or
// there would be no response.
type TLSInfo struct {
	Version  string    `json:"version"`
	Subject  string    `json:"certificate_subject,omitempty"`
	Issuer   string    `json:"certificate_issuer,omitempty"`
	NotAfter time.Time `json:"certificate_not_after,omitzero"`
}

// ClientOptions configure a Client.
type ClientOptions struct {
	// HTTP is the transport to use. Nil means a client with a 15 second
	// timeout. Redirect handling of a supplied client is replaced: the
	// Client follows redirects itself so every hop is checked.
	HTTP *http.Client
	// OnRecord is called once per exchange, in order. It must not call Do.
	OnRecord func(Exchange)
	// Sleep waits between requests for the rate limit. Nil means a wait
	// that ends early when the request context is cancelled.
	Sleep func(time.Duration)
	// UserAgent defaults to "spackle (authorized security testing)".
	UserAgent string
	// Headers are sent on every request.
	Headers map[string]string
	// Ask answers an ask rule of the scope. Nil means nobody can be
	// asked, and an ask rule then acts as deny.
	Ask func(RuleRequest) RuleAnswer
	// ApproveAsks approves every ask rule for this run (--approve-asks).
	// It never lifts a deny rule.
	ApproveAsks bool
	// OnRule is called for every decision a scope rule takes.
	OnRule func(ledger.RuleDecision)
	// Auth holds the operator's credentials, each for one host of the
	// grant. A header is sent only on requests to its host, so a redirect
	// to another host never carries it, and its value is replaced by a
	// marker wherever it shows up: in what is recorded, in the responses
	// the checks read, and in every text redact.Apply cleans.
	Auth []AuthHeader
}

// AuthHeader is one header the operator configured for one host. Host is
// written as the grant writes its hosts (authz.Grant.HostOf).
type AuthHeader struct {
	Host  string
	Name  string
	Value string
}

// Client sends requests inside an authorized scope and records them.
type Client struct {
	grant *authz.Grant
	http  *http.Client
	// legacy is http limited to TLS 1.0 and 1.1, for the one request that
	// asks whether a server still accepts them. Nil when the transport is
	// not an *http.Transport whose TLS settings can be copied.
	legacy   *http.Client
	onRecord func(Exchange)
	sleep    func(time.Duration)
	headers  map[string]string
	auth     []AuthHeader
	scrub    *strings.Replacer // nil when no credential is configured
	// secrets are the values scrub hides: the operator's header values,
	// and the passwords, session cookies and tokens of the identities.
	secrets []string
	// sessions holds the identities that logged in, by name, in login
	// order; active is the one whose session ordinary requests carry.
	sessions []*session
	// renewed counts, by identity, the sessions logged in again after they
	// ended mid-run.
	renewed     map[string]int
	active      *session
	maxRequests int
	refused     int // requests not sent because the cap was reached
	interval    time.Duration
	pb          pushBack
	ask         func(RuleRequest) RuleAnswer
	approveAsks bool
	onRule      func(ledger.RuleDecision)
	ruleRefused map[string]bool
	ruleCounts  map[string]int

	// sendMu serializes Do. The rate limit already means one request at a
	// time, and it keeps exchange ids in the order requests were sent.
	sendMu sync.Mutex
	// turnMu is held for a whole roundTripsAs, before sendMu.
	turnMu sync.Mutex

	mu        sync.Mutex
	exchanges []Exchange
	requests  int
	last      time.Time
}

// hop is one request and its response as the checks see it: the recorded
// exchange plus the unredacted headers and body, which are used for
// detection and never stored.
type hop struct {
	ex     Exchange
	url    *url.URL
	header http.Header
	body   []byte
}

// NewClient returns a client bound to a grant. A nil grant is an error: there is no way to
// build a client without authorization.
func NewClient(g *authz.Grant, opts ClientOptions) (*Client, error) {
	if g == nil || g.Source() == "" {
		return nil, fmt.Errorf("%w: a live-target client needs a grant from the scope gate and none was given. Pass --authorize <scope-file>, or a config with a [scope] table using --config (a [scope] in a spackle.toml found in the working directory is not used)", authz.ErrNotAuthorized)
	}
	scope := g.Scope()
	if scope.MaxRequests <= 0 || !(scope.RequestsPerSecond > 0) { //nolint:staticcheck // written this way so NaN is refused too
		return nil, fmt.Errorf("%w: the grant has no request cap or rate limit, so no request may be sent. This is a Spackle bug: report it", authz.ErrNotAuthorized)
	}
	operator, err := cleanHeaders(opts.Headers)
	if err != nil {
		return nil, fmt.Errorf("the headers configured for every request are not usable: %w", err)
	}
	ua := opts.UserAgent
	if ua == "" {
		ua = defaultUserAgent
	}
	if strings.ContainsAny(ua, "\r\n\x00") {
		return nil, errors.New("the configured User-Agent contains a line break, which would let it inject headers. Use a single line of text")
	}
	headers := map[string]string{"User-Agent": ua}
	maps.Copy(headers, operator)
	auth, scrub, err := operatorAuth(scope.Hosts, opts.Auth)
	if err != nil {
		return nil, err
	}
	var secrets []string
	for _, a := range auth {
		secrets = append(secrets, a.Value)
	}

	hc := &http.Client{Timeout: defaultTimeout}
	if opts.HTTP != nil {
		// A copy, so the caller's client keeps its own redirect policy.
		cp := *opts.HTTP
		hc = &cp
	}
	// The transport must never follow a redirect by itself: a hop it took
	// would not have passed the scope check.
	hc.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }

	return &Client{
		grant:       g,
		http:        hc,
		legacy:      legacyClient(hc),
		onRecord:    opts.OnRecord,
		sleep:       opts.Sleep,
		headers:     headers,
		auth:        auth,
		scrub:       scrub,
		secrets:     secrets,
		maxRequests: scope.MaxRequests,
		interval:    time.Duration(float64(time.Second) / scope.RequestsPerSecond),
		pb:          pushBack{stopAfter: max(scope.StopAfterThrottled, 1)},
		ask:         opts.Ask,
		approveAsks: opts.ApproveAsks,
		onRule:      opts.OnRule,
	}, nil
}

// operatorAuth checks the operator's credentials and registers each value
// with the redaction rules, so it is hidden in every text Spackle cleans
// from now on. It returns the headers under canonical names and a replacer
// that hides the values in raw responses.
func operatorAuth(hosts []string, in []AuthHeader) ([]AuthHeader, *strings.Replacer, error) {
	if len(in) == 0 {
		return nil, nil, nil
	}
	out := make([]AuthHeader, 0, len(in))
	for _, a := range in {
		checked, err := cleanHeaders(map[string]string{a.Name: a.Value})
		if err != nil {
			return nil, nil, fmt.Errorf("the credential for header %s on %s is not usable: %w", show(a.Name, 60), show(a.Host, 100), err)
		}
		if len(checked) == 0 {
			return nil, nil, fmt.Errorf("header %s on %s cannot carry a credential: it belongs to the transport. Use another header", show(a.Name, 60), show(a.Host, 100))
		}
		if !slices.Contains(hosts, a.Host) {
			return nil, nil, fmt.Errorf("the credential for header %s is for %s, which is not a host of the authorized scope, so it would never be sent. This is a Spackle bug: report it", show(a.Name, 60), show(a.Host, 100))
		}
		if err := redact.Credential(a.Value); err != nil {
			return nil, nil, fmt.Errorf("the credential for header %s on %s is refused: %w", show(a.Name, 60), show(a.Host, 100), err)
		}
		a.Name = http.CanonicalHeaderKey(a.Name)
		out = append(out, a)
	}
	// Longest first, so a value that holds another is replaced whole.
	values := make([]string, 0, len(out))
	for _, a := range out {
		values = append(values, a.Value)
	}
	sort.SliceStable(values, func(i, j int) bool { return len(values[i]) > len(values[j]) })
	pairs := make([]string, 0, 2*len(values))
	for _, v := range values {
		pairs = append(pairs, v, redact.Marker("operator-credential", redact.Hash(v)))
	}
	return out, strings.NewReplacer(pairs...), nil
}

// Do sends one request. The URL and method are checked with the grant before anything is sent;
// a refused request returns an error wrapping authz.ErrNotAuthorized and sends nothing.
// Redirects are followed manually, at most 5 hops, each hop re-checked against the scope;
// a hop that leaves scope is not followed and is recorded in Note. Every hop counts against
// the request cap and waits for the rate limit. The returned exchange is the last hop.
func (c *Client) Do(ctx context.Context, method, rawURL string, headers map[string]string, body []byte) (Exchange, error) {
	hops, err := c.roundTrips(ctx, method, rawURL, headers, body)
	if len(hops) == 0 {
		return Exchange{}, err
	}
	return cloneExchange(hops[len(hops)-1].ex), err
}

// Fetch is a GET that also returns the body of the last response, up to the
// client's read limit, with every operator credential replaced by its
// marker. The recorded exchange keeps its shorter stored copy.
func (c *Client) Fetch(ctx context.Context, rawURL string) (Exchange, []byte, error) {
	hops, err := c.roundTrips(ctx, "GET", rawURL, nil, nil)
	if len(hops) == 0 {
		return Exchange{}, nil, err
	}
	last := hops[len(hops)-1]
	return cloneExchange(last.ex), last.body, err
}

// DoHops is Do that returns the exchange of every hop, the first request's
// first, so a caller can see a redirect the request was answered with.
func (c *Client) DoHops(ctx context.Context, method, rawURL string, headers map[string]string) ([]Exchange, error) {
	hops, err := c.roundTrips(ctx, method, rawURL, headers, nil)
	out := make([]Exchange, len(hops))
	for i, h := range hops {
		out[i] = cloneExchange(h.ex)
	}
	return out, err
}

// roundTrips is Do that also returns every hop with its raw response. The
// request carries the session of the active identity, if there is one.
func (c *Client) roundTrips(ctx context.Context, method, rawURL string, headers map[string]string, body []byte) ([]hop, error) {
	c.mu.Lock()
	who := c.active
	c.mu.Unlock()
	return c.roundTripsAs(ctx, who, method, rawURL, headers, body)
}

// trips sends one request, and the redirects it leads to, with the session
// of who (nil for none). login marks the one request that is an identity's
// configured login, which is checked with PermitsLogin instead of Permits.
func (c *Client) trips(ctx context.Context, who *session, login bool, method, rawURL string, headers map[string]string, body []byte) ([]hop, error) {
	u, err := url.Parse(rawURL)
	if err != nil {
		return nil, fmt.Errorf("the URL %s could not be parsed, so nothing was sent. Give a full http or https URL", show(rawURL, 120))
	}
	u = sendable(u)
	permit := c.grant.Permits(u, method)
	if login {
		permit = c.grant.PermitsLogin(u)
	}
	if err := permit; err != nil {
		return nil, fmt.Errorf("the request was not sent: %w", err)
	}
	extra, err := cleanHeaders(headers)
	if err != nil {
		return nil, fmt.Errorf("the request was not sent: %w", err)
	}
	// The User-Agent says who is sending this traffic and why. It is the
	// operator's to set, not a caller's.
	delete(extra, "User-Agent")

	c.sendMu.Lock()
	defer c.sendMu.Unlock()

	var hops []hop
	for followed := 0; ; followed++ {
		h, err := c.send(ctx, who, method, u, extra, body, maxRead)
		if errors.Is(err, ErrRequestCap) {
			return hops, err
		}
		if followed > 0 {
			// This URL came from a Location header, which is recorded with
			// its parameter values masked: a redirect can carry a one-time
			// code or token there. The request went to the real URL; only
			// what is recorded and shown is masked the same way.
			h.ex.URL = maskURLValues("Location", h.ex.URL)
		}
		next, nextMethod, note := c.nextHop(h, method, followed)
		if legacyOnly(ctx) {
			// The legacy TLS check asks one question of one host.
			next, note = nil, ""
		}
		if next != nil && c.atCap() {
			next, note = nil, "redirect not followed: the request cap was reached"
		}
		if note != "" {
			if h.ex.Note != "" {
				note = h.ex.Note + "; " + note
			}
			h.ex.Note = note
		}
		c.record(&h)
		hops = append(hops, h)
		if err != nil || next == nil {
			return hops, err
		}
		if next.Host != u.Host || !strings.EqualFold(next.Scheme, u.Scheme) {
			// Headers chosen for one host are not replayed to another.
			extra = nil
		}
		if nextMethod != method {
			body = nil
		}
		u, method = next, nextMethod
	}
}

// sendable returns u without the parts that must never reach the wire: a
// fragment is not part of a request, and userinfo would be turned into an
// Authorization header by the transport although the scope check ignores it.
func sendable(u *url.URL) *url.URL {
	cp := *u
	cp.User = nil
	cp.Fragment, cp.RawFragment = "", ""
	return &cp
}

// nextHop decides whether the response in h is a redirect to follow. It
// returns the target and method, or a nil target and a note saying why the
// redirect was left alone.
func (c *Client) nextHop(h hop, method string, followed int) (*url.URL, string, string) {
	switch h.ex.Status {
	case http.StatusMovedPermanently, http.StatusFound, http.StatusSeeOther,
		http.StatusTemporaryRedirect, http.StatusPermanentRedirect:
	default:
		return nil, "", ""
	}
	loc := h.header.Get("Location")
	if loc == "" {
		return nil, "", ""
	}
	ref, err := url.Parse(loc)
	if err != nil {
		return nil, "", "redirect not followed: the Location header could not be parsed"
	}
	target := sendable(h.url.ResolveReference(ref))
	nextMethod := method
	if method != http.MethodGet && method != http.MethodHead {
		if h.ex.Status == http.StatusTemporaryRedirect || h.ex.Status == http.StatusPermanentRedirect {
			// These statuses ask for the same method and body again. A
			// state-changing request is sent once, where the caller aimed it.
			return nil, "", fmt.Sprintf("redirect not followed: status %d would repeat the %s at another URL", h.ex.Status, method)
		}
		nextMethod = http.MethodGet
	}
	if err := c.grant.Permits(target, nextMethod); err != nil {
		root := *target
		root.Path, root.RawPath, root.RawQuery = "/", "", ""
		if c.grant.Permits(&root, nextMethod) != nil {
			return nil, "", fmt.Sprintf("redirect to out-of-scope host %s refused", show(target.Host, 100))
		}
		return nil, "", fmt.Sprintf("redirect to out-of-scope path %s refused", show(target.EscapedPath(), 100))
	}
	if followed >= maxRedirectHops {
		return nil, "", fmt.Sprintf("redirect not followed: the limit of %d hops was reached", maxRedirectHops)
	}
	return target, nextMethod, ""
}

// atCap reports whether no more requests will be sent: the cap is used
// up, or the target's push-back stopped the scan.
func (c *Client) atCap() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.requests >= c.maxRequests || c.pb.stopped != ""
}

// send performs one round trip. The caller has already checked the scope.
// The returned hop is not recorded yet.
func (c *Client) send(ctx context.Context, who *session, method string, u *url.URL, extra map[string]string, body []byte, limit int64) (hop, error) {
	// The scope's rules come before everything else: a denied request is
	// neither sent nor counted.
	if err := c.checkRules(ctx, method, u, body, extra["Content-Type"]); err != nil {
		return hop{}, err
	}
	c.mu.Lock()
	if c.pb.stopped != "" {
		c.refused++
		c.mu.Unlock()
		return hop{}, pushBackError{c.pb.stopped}
	}
	if c.requests >= c.maxRequests {
		c.refused++
		c.mu.Unlock()
		return hop{}, fmt.Errorf("%w: all %d requests the scope allows for this run have been sent, so nothing more will be. Raise max_requests in the scope if more are needed", ErrRequestCap, c.maxRequests)
	}
	c.requests++
	last := c.last
	// The pace slows while the target throttles, and a Retry-After it
	// sent is honored before anything else goes out.
	interval := c.interval << c.pb.slow
	notBefore := c.pb.notBefore
	c.mu.Unlock()

	wait := time.Until(notBefore)
	if !last.IsZero() {
		wait = max(wait, interval-time.Since(last))
	}
	if wait > 0 {
		c.pause(ctx, wait)
	}
	c.mu.Lock()
	c.last = time.Now()
	c.mu.Unlock()

	headers := maps.Clone(c.headers)
	// The operator's credential for this host, and for no other: the hop
	// decides, so a redirect elsewhere arrives without it.
	// Over plain http to a run started on https, neither the operator's
	// credential nor a session goes out, and the exchange says so.
	var authNames []string
	withheld := false
	credOK := c.grant.CredentialsAllowed(u)
	if host := c.grant.HostOf(u); host != "" {
		for _, a := range c.auth {
			if a.Host == host {
				if !credOK {
					withheld = true
					continue
				}
				headers[a.Name] = a.Value
				authNames = append(authNames, a.Name)
			}
		}
	}
	maps.Copy(headers, extra)
	// The identity's session, for its host only, after the caller's
	// headers: a caller cannot send another session in its place.
	if credOK {
		authNames = append(authNames, who.apply(c.grant.HostOf(u), headers)...)
	} else if who.has(c.grant.HostOf(u)) {
		withheld = true
	}
	h := hop{url: u, ex: Exchange{
		Method:     method,
		URL:        redacted(c.hide(u.String())),
		ReqHeaders: maskRequestHeaders(headers),
		ReqBody:    storable([]byte(c.hide(string(body))), maxReqStored),
	}}
	for _, name := range authNames {
		// Whatever the header is called, its value is not stored.
		h.ex.ReqHeaders[name] = masked
	}
	if withheld {
		h.ex.Note = "credential not sent: plain http, and the run was started on https"
	}

	var reader io.Reader
	if len(body) > 0 {
		reader = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, u.String(), reader)
	if err != nil {
		h.ex.Error = "the request could not be built"
		return h, fmt.Errorf("the request to %s could not be built: %w", show(u.Host, 100), err)
	}
	for name, value := range headers {
		req.Header[name] = []string{value}
	}

	hc := c.http
	if legacyOnly(ctx) {
		if c.legacy == nil {
			h.ex.Error = "the legacy TLS check could not be sent: the HTTP client's TLS settings cannot be copied"
			return h, errors.New(h.ex.Error)
		}
		hc = c.legacy
	}
	start := time.Now()
	resp, err := hc.Do(req) //nolint:gosec // the URL passed the scope gate above; sending it is this package's purpose
	h.ex.DurationMS = time.Since(start).Milliseconds()
	if err != nil {
		h.ex.Error = show(redacted(err.Error()), 300)
		return h, fmt.Errorf("the request to %s got no response: %w. Check that the target is running and reachable", show(u.Host, 100), textx.TrimSuffixPeriod(err))
	}
	raw, readErr := io.ReadAll(io.LimitReader(resp.Body, limit))
	if cerr := resp.Body.Close(); cerr != nil && readErr == nil {
		readErr = cerr
	}
	if readErr != nil {
		// The status and headers arrived; what was read of the body is kept.
		h.ex.Error = show("the response body was cut short: "+redacted(readErr.Error()), 300)
	}
	// A session the response starts or renews is taken in first, so its
	// cookie or token is hidden in this very response as well.
	for _, secret := range who.absorb(c.grant.HostOf(u), resp.Header, raw) {
		c.addSecret(secret)
	}
	if st := resp.TLS; st != nil {
		h.ex.TLS = &TLSInfo{Version: tls.VersionName(st.Version)}
		if len(st.PeerCertificates) > 0 {
			leaf := st.PeerCertificates[0]
			h.ex.TLS.Subject, h.ex.TLS.Issuer, h.ex.TLS.NotAfter = leaf.Subject.CommonName, leaf.Issuer.CommonName, leaf.NotAfter.UTC()
		}
	}
	h.header, raw = c.scrubbed(resp.Header, raw)
	h.body = raw
	h.ex.Status = resp.StatusCode
	h.ex.RespHeaders = maskResponseHeaders(h.header)
	h.ex.RespBody = storable(raw, maxRespStored)
	c.notePushBack(&h)
	return h, nil
}

// scrubbed returns the response headers and body with every operator
// credential replaced by its marker. A target that echoes a request header
// (a debug page, an error page) would otherwise hand the credential to the
// checks, whose snippets and links end up in findings and prompts.
func (c *Client) scrubbed(header http.Header, body []byte) (http.Header, []byte) {
	if c.scrub == nil {
		return header, body
	}
	out := make(http.Header, len(header))
	for name, values := range header {
		vs := make([]string, len(values))
		for i, v := range values {
			vs[i] = c.scrub.Replace(v)
		}
		out[name] = vs
	}
	return out, []byte(c.scrub.Replace(string(body)))
}

// pause waits for the rate limit.
func (c *Client) pause(ctx context.Context, d time.Duration) {
	if c.sleep != nil {
		c.sleep(d)
		return
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-t.C:
	case <-ctx.Done():
	}
}

// record gives the exchange its id, stores it and reports it.
func (c *Client) record(h *hop) {
	c.mu.Lock()
	h.ex.ID = fmt.Sprintf("X-%04d", len(c.exchanges)+1)
	c.exchanges = append(c.exchanges, h.ex)
	c.mu.Unlock()
	if c.onRecord != nil {
		c.onRecord(cloneExchange(h.ex))
	}
}

// Exchanges returns a copy of every recorded exchange, in order.
func (c *Client) Exchanges() []Exchange {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := make([]Exchange, len(c.exchanges))
	for i, ex := range c.exchanges {
		out[i] = cloneExchange(ex)
	}
	return out
}

// Exchange returns the recorded exchange with the given id.
func (c *Client) Exchange(id string) (Exchange, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, ex := range c.exchanges {
		if ex.ID == id {
			return cloneExchange(ex), true
		}
	}
	return Exchange{}, false
}

// Requests returns how many requests have been sent, counting every
// redirect hop.
func (c *Client) Requests() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.requests
}

// AtCap reports whether no more requests will be sent: every request the
// scope allows has been sent, or the target's push-back stopped the scan.
func (c *Client) AtCap() bool { return c.atCap() }

// CapRefusals returns how many requests were not sent because the cap had
// been reached. A caller that hides ErrRequestCap from its own caller, as the
// model's request tool does, can still see here that requests were refused.
func (c *Client) CapRefusals() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.refused
}

// MaxRequests returns the request cap of the scope.
func (c *Client) MaxRequests() int { return c.maxRequests }

// IsLab reports whether u is on a host the scope marks non-production
// (lab_hosts), where fuller exploitation is authorized.
func (c *Client) IsLab(u *url.URL) bool { return c.grant.IsLab(u) }

// Permits reports whether the scope allows a request, without sending it.
func (c *Client) Permits(u *url.URL, method string) error { return c.grant.Permits(u, method) }

// remaining returns how many more requests the cap allows.
func (c *Client) remaining() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.maxRequests - c.requests
}

// reserve sets aside up to n of the requests the cap has left for another
// program, such as nuclei, which sends its own: they count as sent until
// settle says how many were. It returns how many were set aside.
func (c *Client) reserve(n int) int {
	c.mu.Lock()
	defer c.mu.Unlock()
	n = min(n, c.maxRequests-c.requests)
	if n <= 0 {
		return 0
	}
	c.requests += n
	return n
}

// settle ends a reservation: used is how many requests the other program
// sent. Unused ones go back to the cap. Every request that was sent counts,
// even beyond the reservation, so Requests stays the true total. The rate
// limit starts again from now.
func (c *Client) settle(reserved, used int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.requests += used - reserved
	c.last = time.Now()
}

func cloneExchange(ex Exchange) Exchange {
	ex.ReqHeaders = maps.Clone(ex.ReqHeaders)
	ex.RespHeaders = maps.Clone(ex.RespHeaders)
	if ex.TLS != nil {
		t := *ex.TLS
		ex.TLS = &t
	}
	return ex
}

// cleanHeaders validates caller-supplied headers and returns them under
// canonical names, without the ones a caller must not control.
func cleanHeaders(in map[string]string) (map[string]string, error) {
	out := make(map[string]string, len(in))
	names := make([]string, 0, len(in))
	for name := range in {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		value := in[name]
		if !validHeaderName(name) {
			return nil, fmt.Errorf("header name %s is refused because a header name may hold only letters, digits and - _ . characters, with no spaces or line breaks. Fix the name", show(name, 60))
		}
		if strings.ContainsAny(value, "\r\n\x00") {
			return nil, fmt.Errorf("the value of header %s is refused because it contains a line break or NUL, which would inject another header. Send a single-line value", show(name, 60))
		}
		if transportHeader(name) {
			continue
		}
		out[http.CanonicalHeaderKey(name)] = value
	}
	return out, nil
}

func validHeaderName(name string) bool {
	if name == "" {
		return false
	}
	for i := 0; i < len(name); i++ {
		b := name[i]
		switch {
		case b >= 'a' && b <= 'z', b >= 'A' && b <= 'Z', b >= '0' && b <= '9':
		case strings.IndexByte("!#$%&'*+-.^_`|~", b) >= 0:
		default:
			return false
		}
	}
	return true
}

// transportHeader reports headers that describe the connection or the
// message framing. Those belong to the transport: a caller that sets them
// could aim the request at another virtual host or smuggle a second request.
func transportHeader(name string) bool {
	low := strings.ToLower(name)
	switch low {
	case "host", "content-length", "transfer-encoding", "connection", "upgrade", "keep-alive", "te", "trailer":
		return true
	}
	return strings.HasPrefix(low, "proxy-")
}

// credentialHeader reports request headers whose value is a credential.
func credentialHeader(name string) bool {
	low := strings.ToLower(name)
	// CORS headers describe what a browser may send; they hold no
	// credential and the model needs to read them.
	if strings.HasPrefix(low, "access-control-") {
		return false
	}
	// Long fragments are matched anywhere in the name.
	for _, part := range []string{
		"authorization", "cookie", "api-key", "apikey", "token", "secret", "password", "passwd", "session", "auth",
		"credential", "bearer", "csrf", "xsrf", "ticket", "signature", "passcode", "passphrase",
		"accesskey", "masterkey", "secretkey", "privatekey", "sessid", "totp",
	} {
		if strings.Contains(low, part) {
			return true
		}
	}
	// Short ones only as a whole word of the name, so X-Sid and X-Api-Key
	// match but X-Inside does not. Public-Key-Pins is masked (a "key"
	// word); it holds hashes of public keys, so nothing is lost.
	for _, word := range strings.FieldsFunc(low, func(r rune) bool { return r == '-' || r == '_' || r == '.' }) {
		switch word {
		case "key", "sid", "jwt", "otp", "pin", "pwd", "pass", "mfa", "hmac", "nonce", "code", "sig", "access":
			return true
		}
	}
	return false
}

func maskRequestHeaders(h map[string]string) map[string]string {
	out := make(map[string]string, len(h))
	for name, value := range h {
		if credentialHeader(name) {
			out[name] = masked
			continue
		}
		out[name] = redacted(value)
	}
	return out
}

func maskResponseHeaders(h http.Header) map[string]string {
	out := make(map[string]string, len(h))
	for name, values := range h {
		if name == "Set-Cookie" {
			lines := make([]string, len(values))
			for i, v := range values {
				lines[i] = maskSetCookie(v)
			}
			// One cookie per line: a comma cannot separate them because
			// the Expires attribute contains one.
			out[name] = strings.Join(lines, "\n")
			continue
		}
		// A response can hand out a credential in a header of its own
		// (X-Auth-Token, X-Session-Id, X-Api-Key). An opaque value matches
		// no redaction rule, so the name decides, as for requests. The
		// challenge headers name a scheme and hold no credential.
		if credentialHeader(name) && !challengeHeader(name) {
			out[name] = masked
			continue
		}
		if urlHeader(name) {
			// A redirect can carry a token in its query (an OAuth code,
			// an access_token). The names stay, the values do not.
			out[name] = redacted(maskURLValues(name, strings.ToValidUTF8(strings.Join(values, ", "), "�")))
			continue
		}
		out[name] = redacted(strings.ToValidUTF8(strings.Join(values, ", "), "\uFFFD"))
	}
	return out
}

// urlHeader reports whether a response header holds a URL the client may
// be sent to.
func urlHeader(name string) bool {
	switch http.CanonicalHeaderKey(name) {
	case "Location", "Content-Location", "Refresh", "Link":
		return true
	}
	return false
}

// queryValues matches the value of each query parameter in a URL: what
// follows "?name=" or "&name=" up to the next separator.
var queryValues = regexp.MustCompile(`([?&;#][^=&;#\s"'<>]*=)[^&;#\s"'<>]*`)

// maskURLValues masks the parameter values of the URLs in a header value,
// in the query, the fragment (an implicit OAuth grant puts the token
// there) and path parameters. Refresh starts with a delay and "; url=",
// which is not a parameter of the URL, so only the part after it is masked.
func maskURLValues(name, v string) string {
	if http.CanonicalHeaderKey(name) == "Refresh" {
		if i := strings.Index(strings.ToLower(v), "url="); i >= 0 {
			return v[:i+4] + queryValues.ReplaceAllString(v[i+4:], "${1}"+masked)
		}
		// "url=" may be left out: "0; /cb?token=...". The URL follows the
		// first ";".
		if i := strings.IndexByte(v, ';'); i >= 0 {
			return v[:i+1] + queryValues.ReplaceAllString(v[i+1:], "${1}"+masked)
		}
		return v
	}
	return queryValues.ReplaceAllString(v, "${1}"+masked)
}

// challengeHeader reports whether a response header only describes how to
// authenticate, so its value is kept readable for the model.
func challengeHeader(name string) bool {
	switch http.CanonicalHeaderKey(name) {
	case "Www-Authenticate", "Proxy-Authenticate":
		return true
	}
	return false
}

// maskSetCookie keeps the cookie name and attributes and drops the value.
func maskSetCookie(v string) string {
	v = strings.ToValidUTF8(v, "\uFFFD")
	pair, attrs, hasAttrs := strings.Cut(v, ";")
	name, _, hasValue := strings.Cut(pair, "=")
	if !hasValue {
		// A nameless cookie: the whole first part is the value.
		name = ""
	}
	out := strings.TrimSpace(name) + "=" + masked
	if hasAttrs {
		out += ";" + attrs
	}
	return out
}

// redacted replaces secrets that the redaction rules recognize.
func redacted(s string) string {
	out, _ := redact.Apply(s)
	return out
}

// storable turns raw bytes into the text kept in an exchange: valid UTF-8,
// secrets replaced, at most limit bytes. Redaction runs on the whole text
// before the cut, because half a secret matches no rule.
func storable(raw []byte, limit int) string {
	if len(raw) == 0 {
		return ""
	}
	s := redacted(strings.ToValidUTF8(string(raw), "\uFFFD"))
	if len(s) <= limit {
		return s
	}
	cut := limit
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut]
}

// show renders untrusted text for a message: one line, no control
// characters, at most n characters.
func show(s string, n int) string {
	var b strings.Builder
	count := 0
	for _, r := range strings.ToValidUTF8(s, "?") {
		if count == n {
			b.WriteString("...")
			break
		}
		if r < 0x20 || r == 0x7f {
			r = ' '
		}
		b.WriteRune(r)
		count++
	}
	return b.String()
}
