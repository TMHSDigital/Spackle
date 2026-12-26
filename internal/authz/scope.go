package authz

import (
	"errors"
	"fmt"
	"math"
	"net/http"
	"net/mail"
	"net/netip"
	"net/url"
	"os"
	"path"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/BurntSushi/toml"

	"github.com/TMHSDigital/spackle/internal/config"
)

// Caps applied to every grant. The defaults bound the traffic of a run when
// the operator leaves the values out. Only the request rate has a ceiling:
// max_requests is taken as given, however large.
const (
	defaultMaxRequests       = 400
	defaultRequestsPerSecond = 5
	// defaultStopAfterThrottled is how many 429 or 503 answers a scan
	// takes before it stops.
	defaultStopAfterThrottled = 20
	maxRequestsPerSecond      = 50

	defaultMaxConnections       = 2000
	defaultConnectionsPerSecond = 20
	maxConnectionsPerSecond     = 200
)

const hostForm = `use a plain host or host:port, for example "localhost:8081", "staging.example.test" or "[::1]:8080"`

// hostPort is one authorized host. Port 0 means "the default port of the
// request scheme", which is what a scope entry without a port stands for.
type hostPort struct {
	host string
	port int
}

func (h hostPort) String() string {
	s := h.host
	if strings.Contains(s, ":") {
		s = "[" + s + "]"
	}
	if h.port != 0 {
		s += ":" + strconv.Itoa(h.port)
	}
	return s
}

// scopeFile is the on-disk form: the keys either at the top level or under
// [scope], so a table copied from spackle.toml works unchanged.
type scopeFile struct {
	Hosts              []string               `toml:"hosts"`
	PathPrefixes       []string               `toml:"path_prefixes"`
	AllowUnsafeMethods bool                   `toml:"allow_unsafe_methods"`
	MaxRequests        int                    `toml:"max_requests"`
	RequestsPerSecond  float64                `toml:"requests_per_second"`
	StopAfterThrottled int                    `toml:"stop_after_throttled"`
	Statement          string                 `toml:"statement"`
	Auth               []config.ScopeAuth     `toml:"auth"`
	APISpec            string                 `toml:"api_spec"`
	Identity           []config.ScopeIdentity `toml:"identity"`
	Rule               []config.ScopeRule     `toml:"rule"`
	Domains            []string               `toml:"domains"`
	AllowActiveRecon   bool                   `toml:"allow_active_recon"`
	AllowSecretVerify  bool                   `toml:"allow_secret_verification"`
	AllowPentest       bool                   `toml:"allow_pentest"`
	LabHosts           []string               `toml:"lab_hosts"`
	MailTestRecipient  string                 `toml:"mail_test_recipient"`
	MailTestLookalike  string                 `toml:"mail_test_lookalike"`
	Networks           []string               `toml:"networks"`
	Ports              string                 `toml:"ports"`
	MaxConnections     int                    `toml:"max_connections"`
	ConnsPerSecond     float64                `toml:"connections_per_second"`
	Scope              *config.Scope          `toml:"scope"`
}

// LoadScopeFile reads a scope file (TOML). Keys may be at the top level or
// under [scope]: hosts, path_prefixes, allow_unsafe_methods, max_requests,
// requests_per_second, statement, auth, api_spec. Unknown keys are an error. The returned
// scope is validated and has its defaults and caps applied.
func LoadScopeFile(file string) (config.Scope, error) {
	raw, err := readScopeFile(file)
	if err != nil {
		return config.Scope{}, err
	}
	norm, _, _, err := normalize(raw)
	if err != nil {
		return config.Scope{}, fmt.Errorf("scope file %s: %w", file, err)
	}
	return norm, nil
}

// readScopeFile reads and validates a scope file and returns it as written,
// before defaults and caps are applied. The gate compares the two, so it can
// say when a cap replaced a value the operator wrote.
func readScopeFile(file string) (config.Scope, error) {
	raw, err := os.ReadFile(file) //nolint:gosec // the operator names their own scope file
	if err != nil {
		return config.Scope{}, fmt.Errorf("read scope file %s: %w. Pass --authorize with the path of a TOML file that lists the hosts you may test", file, err)
	}
	var f scopeFile
	md, err := toml.Decode(string(raw), &f)
	if err != nil {
		return config.Scope{}, fmt.Errorf("scope file %s is not valid TOML: %w. Fix the syntax; a minimal file is: hosts = [\"localhost:8081\"]", file, err)
	}
	if und := md.Undecoded(); len(und) > 0 {
		keys := make([]string, 0, len(und))
		for _, k := range und {
			keys = append(keys, k.String())
		}
		sort.Strings(keys)
		return config.Scope{}, fmt.Errorf("scope file %s has unknown keys: %s. A misspelled key could silently widen or narrow the scope, so remove it or use one of hosts, path_prefixes, allow_unsafe_methods, max_requests, requests_per_second, statement, auth (with host, header and env), api_spec, identity, domains, allow_active_recon, allow_secret_verification, allow_pentest, lab_hosts, mail_test_recipient, mail_test_lookalike, networks, ports, max_connections, connections_per_second, rule (see docs/config.md)", file, strings.Join(keys, ", "))
	}
	topLevel := false
	for _, k := range md.Keys() {
		if len(k) > 0 && k[0] != "scope" {
			topLevel = true
			break
		}
	}
	scope := config.Scope{
		Hosts: f.Hosts, PathPrefixes: f.PathPrefixes, AllowUnsafeMethods: f.AllowUnsafeMethods,
		MaxRequests: f.MaxRequests, RequestsPerSecond: f.RequestsPerSecond, StopAfterThrottled: f.StopAfterThrottled, Statement: f.Statement,
		Auth: f.Auth, APISpec: f.APISpec, Identities: f.Identity, Rules: f.Rule, Domains: f.Domains, AllowActiveRecon: f.AllowActiveRecon, AllowSecretVerification: f.AllowSecretVerify, AllowPentest: f.AllowPentest, LabHosts: f.LabHosts,
		MailTestRecipient: f.MailTestRecipient, MailTestLookalike: f.MailTestLookalike,
		Networks: f.Networks, Ports: f.Ports, MaxConnections: f.MaxConnections, ConnectionsPerSecond: f.ConnsPerSecond,
	}
	if f.Scope != nil {
		if topLevel {
			return config.Scope{}, fmt.Errorf("scope file %s sets keys both at the top level and under [scope], so it is unclear which apply. Keep all keys in one place", file)
		}
		scope = *f.Scope
	}
	if problems := config.ScopeProblems(scope); len(problems) > 0 {
		return config.Scope{}, fmt.Errorf("scope file %s: %s", file, strings.Join(problems, "; "))
	}
	return scope, nil
}

// normalize validates a scope and returns it with defaults and caps applied,
// along with the parsed hosts and cleaned prefixes used for matching.
func normalize(s config.Scope) (config.Scope, []hostPort, []string, error) {
	if len(s.Hosts) == 0 && len(s.Domains) == 0 && len(s.Networks) == 0 && s.MailTestRecipient == "" {
		return config.Scope{}, nil, nil, errors.New("the scope lists no hosts, and a scope with no hosts authorizes nothing. Add hosts, for example hosts = [\"localhost:8081\"]")
	}
	out := config.Scope{AllowUnsafeMethods: s.AllowUnsafeMethods, Statement: s.Statement, APISpec: s.APISpec, AllowActiveRecon: s.AllowActiveRecon, AllowSecretVerification: s.AllowSecretVerification, AllowPentest: s.AllowPentest}
	if problems := config.RuleProblems(s.Rules); len(problems) > 0 {
		return config.Scope{}, nil, nil, errors.New(strings.Join(problems, "; "))
	}
	out.Rules = append([]config.ScopeRule(nil), s.Rules...)
	rules := compileRules(out.Rules)
	for _, id := range s.Identities {
		if id.Path == "" {
			continue
		}
		u := &url.URL{Path: id.Path}
		if r := matchRules(rules, http.MethodPost, u, nil, ""); r != nil && r.Action == config.RuleDeny {
			return config.Scope{}, nil, nil, fmt.Errorf("scope rule %q denies the login of identity %q (POST %s), so the scan could not log in as it. Narrow the rule or remove the identity", r.ID, id.Name, id.Path)
		}
	}
	if r := strings.TrimSpace(s.MailTestRecipient); r != "" {
		a, err := mail.ParseAddress(r)
		if err != nil || a.Name != "" || a.Address != r {
			return config.Scope{}, nil, nil, fmt.Errorf("mail_test_recipient %q must be one plain address, such as \"filter-test@client.example\"", r)
		}
		out.MailTestRecipient = r
	}
	if l := strings.ToLower(strings.TrimSpace(s.MailTestLookalike)); l != "" {
		if !strings.Contains(l, ".") || strings.ContainsAny(l, " /@:*") {
			return config.Scope{}, nil, nil, fmt.Errorf("mail_test_lookalike %q must be a domain name the operator owns", l)
		}
		out.MailTestLookalike = l
	}
	hosts := make([]hostPort, 0, len(s.Hosts))
	for _, raw := range s.Hosts {
		h, err := parseScopeHost(raw)
		if err != nil {
			return config.Scope{}, nil, nil, err
		}
		hosts = append(hosts, h)
		out.Hosts = append(out.Hosts, h.String())
	}
	for _, raw := range s.LabHosts {
		h, err := parseScopeHost(raw)
		if err != nil {
			return config.Scope{}, nil, nil, fmt.Errorf("lab host %q: %w", raw, err)
		}
		if !slices.Contains(hosts, h) {
			return config.Scope{}, nil, nil, fmt.Errorf("lab host %q is not one of the scope's hosts, so it authorizes nothing; add it to hosts as well", raw)
		}
		if !slices.Contains(out.LabHosts, h.String()) {
			out.LabHosts = append(out.LabHosts, h.String())
		}
	}
	// An auth entry names a host exactly as a scope entry does, so it is
	// parsed the same way and must equal one: a header for one host is
	// never sent to another.
	for _, a := range s.Auth {
		h, err := parseScopeHost(a.Host)
		if err == nil && slices.Contains(hosts, h) {
			a.Host = h.String()
		}
		a.Header = http.CanonicalHeaderKey(a.Header)
		out.Auth = append(out.Auth, a)
	}
	authErr := config.AuthProblems(out.Auth, func(host string) bool { return slices.Contains(out.Hosts, host) })
	if len(authErr) > 0 {
		return config.Scope{}, nil, nil, errors.New(strings.Join(authErr, "; "))
	}
	// An identity names its host the same way, and logs in nowhere else.
	for _, id := range s.Identities {
		if h, err := parseScopeHost(id.Host); err == nil && slices.Contains(hosts, h) {
			id.Host = h.String()
		}
		out.Identities = append(out.Identities, id.WithDefaults())
	}
	if idErr := config.IdentityProblems(out.Identities, func(host string) bool { return slices.Contains(out.Hosts, host) }); len(idErr) > 0 {
		return config.Scope{}, nil, nil, errors.New(strings.Join(idErr, "; "))
	}
	for _, d := range s.Domains {
		name, err := ParseDomain(d)
		if err != nil {
			return config.Scope{}, nil, nil, err
		}
		if !slices.Contains(out.Domains, name) {
			out.Domains = append(out.Domains, name)
		}
	}
	for _, n := range s.Networks {
		pfx, err := ParseNetwork(n)
		if err != nil {
			return config.Scope{}, nil, nil, err
		}
		if !slices.Contains(out.Networks, pfx.String()) {
			out.Networks = append(out.Networks, pfx.String())
		}
	}
	switch s.Ports {
	case "", "top":
		out.Ports = "top"
	case "all":
		out.Ports = "all"
	default:
		return config.Scope{}, nil, nil, fmt.Errorf("scope ports %q is not top or all", s.Ports)
	}
	out.MaxConnections = s.MaxConnections
	if out.MaxConnections <= 0 {
		out.MaxConnections = defaultMaxConnections
	}
	out.ConnectionsPerSecond = s.ConnectionsPerSecond
	if !(out.ConnectionsPerSecond > 0) { //nolint:staticcheck // written this way so NaN takes the default
		out.ConnectionsPerSecond = defaultConnectionsPerSecond
	}
	out.ConnectionsPerSecond = math.Min(out.ConnectionsPerSecond, maxConnectionsPerSecond)
	prefixes := s.PathPrefixes
	if len(prefixes) == 0 {
		prefixes = []string{"/"}
	}
	for _, p := range prefixes {
		if !strings.HasPrefix(p, "/") || strings.Contains(p, `\`) || hasDotDot(p) {
			return config.Scope{}, nil, nil, fmt.Errorf("scope path prefix %q is not usable: a prefix must start with / and contain no backslash or \"..\" segment. Use a form such as \"/\" or \"/api\"", p)
		}
		out.PathPrefixes = append(out.PathPrefixes, path.Clean(p))
	}
	out.MaxRequests = s.MaxRequests
	if out.MaxRequests <= 0 {
		out.MaxRequests = defaultMaxRequests
	}
	// The negated comparison also sends NaN to the default.
	out.RequestsPerSecond = s.RequestsPerSecond
	if !(out.RequestsPerSecond > 0) { //nolint:staticcheck // written this way so NaN takes the default
		out.RequestsPerSecond = defaultRequestsPerSecond
	}
	out.RequestsPerSecond = math.Min(out.RequestsPerSecond, maxRequestsPerSecond)
	out.StopAfterThrottled = s.StopAfterThrottled
	if out.StopAfterThrottled <= 0 {
		out.StopAfterThrottled = defaultStopAfterThrottled
	}
	return out, hosts, append([]string(nil), out.PathPrefixes...), nil
}

func hasDotDot(p string) bool {
	for _, seg := range strings.Split(p, "/") {
		if seg == ".." {
			return true
		}
	}
	return false
}

// parseScopeHost accepts only host or host:port. Anything that could widen
// the match (wildcards) or that suggests the operator pasted a URL is
// refused rather than interpreted, because a guess here decides where
// traffic may go.
func parseScopeHost(raw string) (hostPort, error) {
	bad := func(why string) (hostPort, error) {
		return hostPort{}, fmt.Errorf("scope host %q is not accepted: %s. %s", raw, why, hostForm)
	}
	switch {
	case raw == "":
		return bad("it is empty")
	case strings.Contains(raw, "://"):
		return bad("it contains a scheme")
	case strings.ContainsAny(raw, `/\`):
		return bad("it contains a slash")
	case strings.Contains(raw, "*"):
		return bad("wildcards are not supported, every host is listed exactly")
	case strings.Contains(raw, "@"):
		return bad("it contains userinfo")
	case strings.IndexFunc(raw, func(r rune) bool { return unicode.IsSpace(r) || unicode.IsControl(r) }) >= 0:
		return bad("it contains whitespace")
	}
	host, port := raw, ""
	if strings.HasPrefix(raw, "[") {
		end := strings.Index(raw, "]")
		if end < 0 {
			return bad("the IPv6 bracket is not closed")
		}
		addr, err := netip.ParseAddr(raw[1:end])
		if err != nil || !addr.Is6() {
			return bad("the brackets do not hold an IPv6 address")
		}
		host = addr.String()
		rest := raw[end+1:]
		if rest != "" {
			if !strings.HasPrefix(rest, ":") {
				return bad("only :port may follow the bracket")
			}
			port = rest[1:]
			if port == "" {
				return bad("the port is empty")
			}
		}
	} else {
		switch strings.Count(raw, ":") {
		case 0:
		case 1:
			host, port, _ = strings.Cut(raw, ":")
			if port == "" {
				return bad("the port is empty")
			}
		default:
			return bad("an IPv6 address must be in brackets")
		}
		if host == "" {
			return bad("the host is empty")
		}
		for _, r := range host {
			if !isHostRune(r) {
				return bad("a host may hold only ASCII letters, digits, dots, hyphens and underscores (write international names in punycode)")
			}
		}
		host = strings.ToLower(host)
	}
	h := hostPort{host: host}
	if port != "" {
		n, ok := parsePort(port)
		if !ok {
			return bad("the port is not a number from 1 to 65535")
		}
		h.port = n
	}
	return h, nil
}

func isHostRune(r rune) bool {
	return r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '.' || r == '-' || r == '_'
}

func parsePort(s string) (int, bool) {
	for _, r := range s {
		if r < '0' || r > '9' {
			return 0, false
		}
	}
	n, err := strconv.Atoi(s)
	if err != nil || n < 1 || n > 65535 {
		return 0, false
	}
	return n, true
}

// endpoint is the host and effective port of a request URL.
type endpoint struct {
	host        string
	port        int
	defaultPort int
}

// String is the form the operator types to confirm: the port appears only
// when it is not the scheme default.
func (e endpoint) String() string {
	h := hostPort{host: e.host}
	if e.port != e.defaultPort {
		h.port = e.port
	}
	return h.String()
}

func (e endpoint) matches(h hostPort) bool {
	if h.host != e.host {
		return false
	}
	if h.port == 0 {
		return e.port == e.defaultPort
	}
	return h.port == e.port
}

// endpointOf extracts the host and port to match. Userinfo is never looked
// at, so "http://allowed@evil.test/" is judged as evil.test.
func endpointOf(u *url.URL) (endpoint, error) {
	if u == nil {
		return endpoint{}, fmt.Errorf("%w: no URL was given, so there is nothing to check against the scope. Give a full http or https URL", ErrNotAuthorized)
	}
	var e endpoint
	switch strings.ToLower(u.Scheme) {
	case "http":
		e.defaultPort = 80
	case "https":
		e.defaultPort = 443
	default:
		return endpoint{}, fmt.Errorf("%w: scheme %q is refused because Spackle sends live requests over http and https only. Use an http or https URL", ErrNotAuthorized, u.Scheme)
	}
	host := strings.ToLower(u.Hostname())
	if host == "" || u.Opaque != "" {
		return endpoint{}, fmt.Errorf("%w: the URL has no host, and an empty host is never in scope. Give a full URL such as http://localhost:8081/", ErrNotAuthorized)
	}
	if strings.Contains(host, ":") {
		// Same address, same spelling: [0:0:0:0:0:0:0:1] and [::1] are one host.
		if addr, err := netip.ParseAddr(host); err == nil {
			host = addr.String()
		}
	}
	e.host = host
	e.port = e.defaultPort
	if p := u.Port(); p != "" {
		n, ok := parsePort(p)
		if !ok {
			return endpoint{}, fmt.Errorf("%w: port %q of host %q is not a number from 1 to 65535, so it cannot match a scope entry. Fix the URL", ErrNotAuthorized, p, host)
		}
		e.port = n
	}
	return e, nil
}

// requestPath returns the path to compare with the prefixes: decoded and
// cleaned, so "/api/../admin" is judged as "/admin". Encodings that a server
// may decode differently from us are refused outright, because we cannot
// know which path the server will act on.
func requestPath(u *url.URL) (string, error) {
	refuse := func(why string) (string, error) {
		return "", fmt.Errorf("%w: path %q is refused because %s, and a server may resolve it to a path outside the scope. Send the plain path instead", ErrNotAuthorized, u.EscapedPath(), why)
	}
	esc := strings.ToLower(u.EscapedPath())
	if strings.Contains(esc, "%2f") || strings.Contains(esc, "%5c") {
		return refuse("it holds an encoded slash or backslash")
	}
	p := u.Path
	if p == "" {
		p = "/"
	}
	if !strings.HasPrefix(p, "/") {
		return refuse("it does not start with /")
	}
	if strings.Contains(p, `\`) {
		return refuse("it holds a backslash")
	}
	// Still encoded after one decode means it was encoded twice, and a
	// server that decodes twice sees whatever it stands for: a dot, a
	// slash, a semicolon, a NUL. Any percent sequence left is refused.
	if doublyEncoded.MatchString(p) {
		return refuse("it holds a doubly encoded character")
	}
	if !utf8.ValidString(p) {
		return refuse("it is not valid UTF-8 (an overlong encoding can stand for a dot)")
	}
	// Some servers drop a segment's parameters (";jsessionid=..."), control
	// characters or white space before resolving dot segments, or fold
	// look-alike dots to ".", so "/app/..;/admin" reaches "/admin".
	// path.Clean keeps such a segment as a name. A dot segment with
	// anything attached, or made of look-alike dots, is refused.
	for _, seg := range strings.Split(p, "/") {
		if strings.ContainsRune(seg, 0) {
			return refuse("it holds a NUL byte")
		}
		if strings.ContainsAny(seg, lookAlikeSlashes) {
			return refuse("it holds a character a server may fold to a slash or backslash")
		}
		// Semicolon look-alikes fold to ";" under normalization, and a
		// server may then drop what follows as parameters.
		base, _, _ := strings.Cut(lookAlikeSemicolons.Replace(seg), ";")
		// Every white space, control, invisible format, combining or
		// filler character is dropped, wherever it is in the segment, and
		// look-alike dots become dots. What remains must not be a dot
		// segment in disguise.
		base = strings.Map(func(r rune) rune {
			if unicode.IsSpace(r) || unicode.IsControl(r) || unicode.Is(unicode.Cf, r) || unicode.Is(unicode.Mn, r) || unicode.Is(unicode.Me, r) || strings.ContainsRune(fillers, r) {
				return -1
			}
			return r
		}, base)
		base = lookAlikeDots.Replace(base)
		if base != "" && strings.Trim(base, ".") == "" && (base != seg || len(base) > 2) {
			return refuse("a dot segment carries parameters, control characters, white space or look-alike dots")
		}
	}
	c := path.Clean(p)
	if hasDotDot(c) {
		return refuse("it still holds \"..\" after cleaning")
	}
	return c, nil
}

var (
	doublyEncoded = regexp.MustCompile(`%[0-9A-Fa-f]{2}`)
	// lookAlikeDots are characters a normalizing server may fold to ".":
	// the fullwidth full stop, the one dot leader and the small full stop.
	lookAlikeDots = strings.NewReplacer("．", ".", "․", ".", "﹒", ".", "‥", "..", "…", "...")
	// lookAlikeSlashes fold to "/" or "\" under compatibility
	// normalization: fullwidth solidus and reverse solidus, division and
	// fraction slash, small reverse solidus.
	lookAlikeSlashes = "／＼∕⁄﹨⧸⧹"
	// lookAlikeSemicolons fold to ";": the Greek question mark, the
	// fullwidth and the small semicolon.
	lookAlikeSemicolons = strings.NewReplacer(";", ";", "；", ";", "﹔", ";")
	// fillers are letters that render as nothing: the Hangul fillers and
	// the braille blank.
	fillers = "ᅟᅠㅤﾠ⠀"
)

func underPrefix(p string, prefixes []string) bool {
	for _, pre := range prefixes {
		if pre == "/" || p == pre || strings.HasPrefix(p, pre+"/") {
			return true
		}
	}
	return false
}

// loopbackNote explains the most common surprise: the three loopback names
// are not aliases here, because treating them as one would mean resolving
// names, and the scope is matched without DNS.
func loopbackNote(host string, hosts []hostPort) string {
	loop := map[string]bool{"localhost": true, "127.0.0.1": true, "::1": true}
	if !loop[host] {
		return ""
	}
	for _, h := range hosts {
		if h.host != host && loop[h.host] {
			return " Note: localhost, 127.0.0.1 and [::1] are three different hosts to Spackle (no aliasing), so list the one the URL uses."
		}
	}
	return ""
}

// ParseDomain accepts a DNS name such as "example.gov": letters, digits and
// hyphens in labels of at most 63 characters, at least two labels, no IP
// address and no wildcard. It returns the name in lower case without a
// trailing dot. Like a scope host, a guess here would decide what is
// queried, so anything else is refused.
func ParseDomain(raw string) (string, error) {
	name := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(raw)), ".")
	bad := func(why string) (string, error) {
		return "", fmt.Errorf("scope domain %q is not accepted: %s. Write a plain domain such as \"example.gov\"", raw, why)
	}
	switch {
	case name == "":
		return bad("it is empty")
	case len(name) > 253:
		return bad("it is longer than 253 characters")
	case strings.Contains(name, "*"):
		return bad("wildcards are not supported: a domain covers the names under it already")
	case strings.ContainsAny(name, "/:@ "):
		return bad("it is not a bare domain name")
	}
	if _, err := netip.ParseAddr(name); err == nil {
		return bad("it is an IP address")
	}
	labels := strings.Split(name, ".")
	if len(labels) < 2 {
		return bad("it has one label: a top-level domain or a single host name cannot be a scope")
	}
	for _, l := range labels {
		if l == "" || len(l) > 63 || strings.HasPrefix(l, "-") || strings.HasSuffix(l, "-") {
			return bad("a label is empty, too long, or starts or ends with a hyphen")
		}
		for _, r := range l {
			if (r < 'a' || r > 'z') && (r < '0' || r > '9') && r != '-' && r != '_' {
				return bad("it contains a character DNS names do not use")
			}
		}
	}
	return name, nil
}
