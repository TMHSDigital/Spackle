package dast

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"net/url"
	"slices"
	"sort"
	"strings"

	"github.com/TMHSDigital/spackle/internal/config"
	"github.com/TMHSDigital/spackle/internal/redact"
)

// Anonymous names a request that carries no identity's session.
const Anonymous = config.AnonymousIdentity

// maxRelogins bounds how often one identity is logged in again after a 401
// in one run. A target that answers every request with 401 must not turn
// the request cap into logins.
const maxRelogins = 3

// Login is one identity of the scope with its credentials, as the engine
// read them from the environment.
type Login struct {
	// Identity is the [[scope.identity]] entry, with its defaults applied
	// and its host written as the grant writes hosts.
	Identity config.ScopeIdentity
	// Scheme is "http" or "https": the scheme of the target the run was
	// started on.
	Scheme   string
	Username string
	Password string
}

// session is what one identity is logged in with: the cookies of a form
// login, or the header of a token login. It is sent to its own host only.
type session struct {
	login   Login
	cookies map[string]string
	// header and value carry a token; both are empty for a form login.
	header, value string
	// expectToken is set while a token login is in flight: the response is
	// then searched for the token.
	expectToken bool
	relogins    int
}

func (s *session) name() string {
	if s == nil {
		return Anonymous
	}
	return s.login.Identity.Name
}

// has reports whether the session has credentials for host.
func (s *session) has(host string) bool {
	return s != nil && host != "" && host == s.login.Identity.Host && (len(s.cookies) > 0 || s.header != "")
}

// apply adds the session's credentials to the headers of a request to
// host. It returns the names of headers whose value must not be stored.
// It is safe on a nil session, which adds nothing.
func (s *session) apply(host string, headers map[string]string) []string {
	if s == nil || host == "" || host != s.login.Identity.Host {
		return nil
	}
	var names []string
	if len(s.cookies) > 0 {
		pairs := make([]string, 0, len(s.cookies))
		for name, value := range s.cookies {
			pairs = append(pairs, name+"="+value)
		}
		sort.Strings(pairs)
		headers["Cookie"] = strings.Join(pairs, "; ")
		names = append(names, "Cookie")
	}
	if s.header != "" {
		headers[s.header] = s.value
		names = append(names, s.header)
	}
	return names
}

// absorb takes what a response from host gives the session: the cookies it
// sets and, during a token login, the token in its body. It returns the
// new secret values, to be hidden from then on. A cookie whose value is
// too short to be hidden reliably is not kept: sending it later would put
// a value in the evidence that nothing can scrub.
func (s *session) absorb(host string, header http.Header, body []byte) []string {
	if s == nil || host == "" || host != s.login.Identity.Host {
		return nil
	}
	var secrets []string
	for _, ck := range (&http.Response{Header: header}).Cookies() {
		switch {
		case ck.Value == "" || ck.MaxAge < 0:
			delete(s.cookies, ck.Name)
		case len(ck.Value) >= redact.MinCredential:
			s.cookies[ck.Name] = ck.Value
			secrets = append(secrets, ck.Value)
		}
	}
	if s.expectToken {
		if token := tokenAt(body, s.login.Identity.TokenPath); len(token) >= redact.MinCredential {
			id := s.login.Identity
			s.header, s.value = http.CanonicalHeaderKey(id.Header), token
			if !strings.EqualFold(id.Scheme, "none") {
				s.value = id.Scheme + " " + token
			}
			secrets = append(secrets, token)
		}
	}
	return secrets
}

// tokenAt returns the string at path (keys joined by dots) in a JSON
// document, or "".
func tokenAt(body []byte, path string) string {
	var doc any
	if json.Unmarshal(body, &doc) != nil {
		return ""
	}
	for _, key := range strings.Split(path, ".") {
		obj, ok := doc.(map[string]any)
		if !ok {
			return ""
		}
		doc = obj[key]
	}
	token, _ := doc.(string)
	return token
}

// addSecret has value hidden in everything the client stores or hands to a
// check from now on, and in every text redact.Apply cleans. The caller
// holds sendMu, or is the only user of the client so far.
func (c *Client) addSecret(value string) {
	if value == "" || slices.Contains(c.secrets, value) {
		return
	}
	if redact.Credential(value) != nil {
		return // too short to hide; callers refuse such values before use
	}
	c.secrets = append(c.secrets, value)
	// Longest first, so a value that holds another is replaced whole.
	values := slices.Clone(c.secrets)
	sort.SliceStable(values, func(i, j int) bool { return len(values[i]) > len(values[j]) })
	pairs := make([]string, 0, 2*len(values))
	for _, v := range values {
		pairs = append(pairs, v, redact.Marker("operator-credential", redact.Hash(v)))
	}
	c.scrub = strings.NewReplacer(pairs...)
}

// hide replaces every secret of the client in text that is about to be
// stored: a login's request body holds the password.
func (c *Client) hide(text string) string {
	if c.scrub == nil {
		return text
	}
	return c.scrub.Replace(text)
}

// Login signs one identity in and keeps its session. The login is one POST
// request to the identity's configured path, checked against the scope,
// counted against the request cap and recorded like every other request,
// with the password and the session it returns hidden. The first identity
// that logs in becomes the active one: the crawl and the probes run as it.
func (c *Client) Login(ctx context.Context, l Login) error {
	id := l.Identity
	who := fmt.Sprintf("identity %q", id.Name)
	if c.session(id.Name) != nil {
		return fmt.Errorf("%s is already logged in. This is a Spackle bug: report it", who)
	}
	if id.Name == Anonymous || id.Name == "" {
		return fmt.Errorf("%q cannot be the name of an identity", id.Name)
	}
	if !slices.Contains(c.grant.Scope().Hosts, id.Host) {
		return fmt.Errorf("%s logs in to %s, which is not a host of the authorized scope, so nothing was sent", who, show(id.Host, 100))
	}
	if l.Username == "" {
		return fmt.Errorf("%s has no user name: the environment variable %s is not set or is empty", who, id.UsernameEnv)
	}
	if err := redact.Credential(l.Password); err != nil {
		return fmt.Errorf("the password of %s, from the environment variable %s, is refused: %w", who, id.PasswordEnv, err)
	}
	if strings.ContainsAny(l.Username+l.Password, "\x00") {
		return fmt.Errorf("the user name or password of %s contains a NUL byte", who)
	}
	s := &session{login: l, cookies: map[string]string{}}
	c.sendMu.Lock()
	c.addSecret(l.Password)
	c.sendMu.Unlock()
	if err := c.signIn(ctx, s); err != nil {
		return err
	}
	c.mu.Lock()
	c.sessions = append(c.sessions, s)
	if c.active == nil {
		c.active = s
	}
	c.mu.Unlock()
	return nil
}

// signIn sends the login request of s and checks that it gave a session.
func (c *Client) signIn(ctx context.Context, s *session) error {
	id := s.login.Identity
	who := fmt.Sprintf("identity %q", id.Name)
	target := (&url.URL{Scheme: s.login.Scheme, Host: id.Host, Path: id.Path}).String()

	fields := map[string]string{id.UsernameField: s.login.Username, id.PasswordField: s.login.Password}
	for name, value := range id.Fields {
		fields[name] = value
	}
	var body []byte
	headers := map[string]string{}
	if id.Login == config.LoginToken {
		var err error
		if body, err = json.Marshal(fields); err != nil {
			return fmt.Errorf("the login of %s could not be built: %w", who, err)
		}
		headers["Content-Type"], headers["Accept"] = "application/json", "application/json"
	} else {
		form := url.Values{}
		for name, value := range fields {
			form.Set(name, value)
		}
		body = []byte(form.Encode())
		headers["Content-Type"] = "application/x-www-form-urlencoded"
	}

	// A new login starts from nothing: an expired cookie is not sent along.
	s.cookies, s.header, s.value = map[string]string{}, "", ""
	s.expectToken = id.Login == config.LoginToken
	hops, err := c.trips(ctx, s, true, http.MethodPost, target, headers, body)
	s.expectToken = false
	if err != nil {
		if errors.Is(err, ErrRequestCap) {
			return fmt.Errorf("%s could not log in: %w", who, err)
		}
		return fmt.Errorf("%s could not log in at %s: %w", who, show(id.Path, 80), err)
	}
	first := hops[0]
	refused := func(why string) error {
		return fmt.Errorf("%s was not logged in by %s (exchange %s, status %d): %s. Check the user name and password in $%s and $%s, the path and the field names of the [[scope.identity]] entry", who, show(id.Path, 80), first.ex.ID, first.ex.Status, why, id.UsernameEnv, id.PasswordEnv)
	}
	if first.ex.Status >= 400 {
		return refused("the target answered with an error status")
	}
	if id.Login == config.LoginToken {
		if s.header == "" {
			return refused(fmt.Sprintf("the response has no token of at least %d characters at %q", redact.MinCredential, id.TokenPath))
		}
		return nil
	}
	if id.FailureText != "" {
		for _, h := range hops {
			if strings.Contains(string(h.body), id.FailureText) {
				return refused("the response shows the failure_text of the entry")
			}
		}
	}
	switch {
	case id.SuccessCookie != "" && s.cookies[id.SuccessCookie] == "":
		return refused(fmt.Sprintf("the response did not set the cookie %q with a value of at least %d characters", id.SuccessCookie, redact.MinCredential))
	case len(s.cookies) == 0:
		return refused(fmt.Sprintf("the response set no cookie with a value of at least %d characters, so there is no session to keep", redact.MinCredential))
	}
	return nil
}

// session returns the logged-in identity called name, or nil.
func (c *Client) session(name string) *session {
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, s := range c.sessions {
		if s.login.Identity.Name == name {
			return s
		}
	}
	return nil
}

// Identities returns the names of the identities that logged in, in login
// order. The first is the one ordinary requests are sent as.
func (c *Client) Identities() []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := make([]string, 0, len(c.sessions))
	for _, s := range c.sessions {
		out = append(out, s.login.Identity.Name)
	}
	return out
}

// who resolves a name to a session: an identity that logged in, or nil
// for Anonymous. Any other name is an error.
func (c *Client) who(name string) (*session, error) {
	if name == Anonymous {
		return nil, nil
	}
	if s := c.session(name); s != nil {
		return s, nil
	}
	known := append(c.Identities(), Anonymous)
	return nil, fmt.Errorf("%q is not an identity of this run: choose one of %s", show(name, 40), strings.Join(known, ", "))
}

// DoAs is Do with the session of the named identity, or with no session
// for Anonymous. Headers the operator configured for a host
// ([[scope.auth]]) are sent either way: they are part of reaching the
// target, not a user's login.
func (c *Client) DoAs(ctx context.Context, identity, method, rawURL string, headers map[string]string, body []byte) (Exchange, error) {
	s, err := c.who(identity)
	if err != nil {
		return Exchange{}, err
	}
	hops, err := c.roundTripsAs(ctx, s, method, rawURL, headers, body)
	if len(hops) == 0 {
		return Exchange{}, err
	}
	return cloneExchange(hops[len(hops)-1].ex), err
}

// roundTripsAs sends a request with the session of who. When the answer is
// 401, or the request was redirected to the login page, the session has
// ended: the identity is logged in again, at most maxRelogins times in a
// run, and the request is sent once more.
func (c *Client) roundTripsAs(ctx context.Context, who *session, method, rawURL string, headers map[string]string, body []byte) ([]hop, error) {
	// One turn covers the request, a renewed login and the repeat: two
	// investigations that lose a session at once must not both renew it.
	c.turnMu.Lock()
	defer c.turnMu.Unlock()
	hops, err := c.trips(ctx, who, false, method, rawURL, headers, body)
	if err != nil || who == nil || len(hops) == 0 {
		return hops, err
	}
	if hops[len(hops)-1].ex.Status != http.StatusUnauthorized && !c.sentToLogin(who, rawURL, hops) {
		return hops, err
	}
	if who.relogins >= maxRelogins || c.remaining() < 2 {
		return hops, err
	}
	who.relogins++
	if c.signIn(ctx, who) != nil {
		// The answer stands; the failed login is in the recorded exchanges.
		return hops, err
	}
	c.mu.Lock()
	if c.renewed == nil {
		c.renewed = map[string]int{}
	}
	c.renewed[who.name()]++
	c.mu.Unlock()
	return c.trips(ctx, who, false, method, rawURL, headers, body)
}

// sentToLogin reports a request as who that was redirected to a login page
// of the identity's host: most applications answer a lost session that way
// rather than with a 401 (#311). A request for a login page itself does not
// count.
func (c *Client) sentToLogin(who *session, rawURL string, hops []hop) bool {
	if len(hops) < 2 {
		return false
	}
	req, err := url.Parse(rawURL)
	if err != nil || req.Path == who.login.Identity.Path || loginLike(req.Path) {
		return false
	}
	last := hops[len(hops)-1].url
	if last == nil || c.grant.HostOf(last) != who.login.Identity.Host {
		return false
	}
	return last.Path == who.login.Identity.Path || loginLike(last.Path)
}

// Renewed counts, by identity, the sessions that ended during the run and
// were renewed by logging in again.
func (c *Client) Renewed() map[string]int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return maps.Clone(c.renewed)
}
