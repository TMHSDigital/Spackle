// Package config loads spackle.toml and merges it with defaults. Flags are
// applied on top by the CLI. API keys are never read from config or flags:
// config only names the environment variable that holds one.
package config

import (
	"errors"
	"fmt"
	"math"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"
	"unicode"

	"github.com/BurntSushi/toml"

	"github.com/TMHSDigital/spackle/internal/lang"
	"github.com/TMHSDigital/spackle/internal/sandbox"
	"github.com/TMHSDigital/spackle/internal/textx"
	"github.com/TMHSDigital/spackle/internal/walk"
)

// DefaultFile is the config file looked up in the working directory.
const DefaultFile = "spackle.toml"

// The pipeline stages that can have their own model. The names are config
// keys and are stored in ledgers.
const (
	StagePlanner      = "planner"
	StageInvestigator = "investigator"
	StageProver       = "prover"
	StageReviewer     = "reviewer"
	StageFixer        = "fixer"
	StageMechanical   = "mechanical"
)

// Stages lists the pipeline stages that can have their own model.
var Stages = []string{StagePlanner, StageInvestigator, StageProver, StageReviewer, StageFixer, StageMechanical}

// Provider names.
const (
	ProviderAnthropic        = "anthropic"
	ProviderOpenAI           = "openai"
	ProviderOpenAICompatible = "openai-compatible"
	ProviderOllama           = "ollama"
	// ProviderClaudeCode runs the local claude CLI with the operator's
	// Claude Code login, no API key.
	ProviderClaudeCode = "claude-code"
)

// providerList names the providers for messages.
const providerList = "anthropic, openai, openai-compatible, ollama or claude-code"

// Config is the whole configuration.
type Config struct {
	Model   Model            `toml:"model"`
	Stages  map[string]Model `toml:"stages"`
	Budget  Budget           `toml:"budget"`
	Scope   Scope            `toml:"scope"`
	Sandbox Sandbox          `toml:"sandbox"`
	Crawl   Crawl            `toml:"crawl"`
	Fix     Fix              `toml:"fix"`
	Scan    Scan             `toml:"scan"`
	Test    Test             `toml:"test"`
	Output  Output           `toml:"output"`
	// Exposure configures spackle exposure.
	Exposure Exposure `toml:"exposure"`
	// MailTest configures the relay of spackle mailtest send.
	MailTest MailTest         `toml:"mailtest"`
	Pricing  map[string]Price `toml:"pricing"`
	Offline  bool             `toml:"offline"`
	// StateDir is where runs and caches are stored.
	StateDir string `toml:"state_dir"`
	// Ignored lists the keys of an automatically found spackle.toml that
	// were not applied because that file is not trusted (see untrust).
	Ignored []string `toml:"-"`
}

// Model selects a provider and model.
type Model struct {
	Provider string `toml:"provider"`
	Model    string `toml:"model"`
	BaseURL  string `toml:"base_url"`
	// APIKeyEnv names the environment variable holding the API key.
	APIKeyEnv string `toml:"api_key_env"`
	// MaxOutputTokens caps one completion.
	MaxOutputTokens int `toml:"max_output_tokens"`
}

// Configured reports whether a provider has been chosen.
func (m Model) Configured() bool { return m.Provider != "" }

// Budget holds the hard caps of a run. Zero means "use the default"; caps
// cannot be turned off.
type Budget struct {
	Tokens      int      `toml:"tokens"`
	USD         float64  `toml:"usd"`
	WallTime    Duration `toml:"wall_time"`
	SandboxRuns int      `toml:"sandbox_runs"`
	MaxFindings int      `toml:"max_findings"`
	// MaxTurns caps tool-use turns for one agent task.
	MaxTurns int `toml:"max_turns"`
	// Parallel is how many investigations of a code scan run at once, from
	// 1 (one after another) to MaxParallel.
	Parallel int `toml:"parallel"`
	// AllowUnpriced lets an unattended run start with a model that has no
	// known price although a dollar cap was set. The dollar cap cannot hold
	// for such a model, so only the other caps limit the run.
	AllowUnpriced bool `toml:"allow_unpriced"`
	// USDSet records that the dollar cap was set by the operator, in the
	// config file or with --budget-usd, and is not the built-in default.
	USDSet bool `toml:"-"`
}

// Scope is the authorized scope for live targets.
type Scope struct {
	// Hosts lists authorized hosts as host or host:port.
	Hosts        []string `toml:"hosts"`
	PathPrefixes []string `toml:"path_prefixes"`
	// AllowUnsafeMethods permits POST, PUT, PATCH and DELETE probes.
	AllowUnsafeMethods bool    `toml:"allow_unsafe_methods"`
	MaxRequests        int     `toml:"max_requests"`
	RequestsPerSecond  float64 `toml:"requests_per_second"`
	// StopAfterThrottled is how many 429 or 503 answers a running-target
	// scan takes before it stops; 0 means the default (20). An
	// authorization sometimes names how much push-back is acceptable.
	StopAfterThrottled int `toml:"stop_after_throttled"`
	// Statement is the operator's own note on why they are authorized,
	// recorded in the ledger.
	Statement string `toml:"statement"`
	// Auth lists headers sent to one host of the scope, each with its value
	// read from an environment variable at run time ([[scope.auth]]).
	Auth []ScopeAuth `toml:"auth"`
	// APISpec is the path of an OpenAPI, Swagger or Postman file on this
	// machine whose operations are added to the crawl (--api-spec).
	APISpec string `toml:"api_spec"`
	// Rules deny, or ask the operator about, the requests they match,
	// whoever wants to send them ([[scope.rule]]). A deny rule wins over
	// every allowance. Rules only restrict, so a spackle.toml found in the
	// working directory may add them though the rest of its scope is not
	// used.
	Rules []ScopeRule `toml:"rule"`
	// Identities lists the users a scan of a running target logs in as
	// ([[scope.identity]]). With them, the scan checks whether one user
	// can read what the application shows only to another.
	Identities []ScopeIdentity `toml:"identity"`
	// Domains lists the domains a posture scan (domain:<name>) may query
	// in DNS: each name and the names under it. Its web checks still need
	// the host in Hosts.
	Domains []string `toml:"domains"`
	// AllowActiveRecon lets "spackle recon --active" send DNS brute-force
	// queries for names under Domains and probe the names it finds over
	// HTTP and HTTPS. Without it recon is passive.
	AllowActiveRecon bool `toml:"allow_active_recon"`
	// AllowSecretVerification lets "spackle scan --verify-secrets" send
	// each found credential of a known kind to its issuer's read-only
	// identity call. Both this and the flag are needed.
	AllowSecretVerification bool `toml:"allow_secret_verification"`
	// AllowPentest lets "spackle scan --pentest" have a model plan and
	// send its own attack requests to the hosts of the scope. Both this
	// and the flag are needed.
	AllowPentest bool `toml:"allow_pentest"`
	// LabHosts are the hosts of Hosts the operator marks non-production,
	// where "spackle scan --pentest" may prove a flaw by exploiting it
	// (reading data, running a command). On every other host a pentest
	// proof stays harmless.
	LabHosts []string `toml:"lab_hosts"`
	// MailTestRecipient is the one address "spackle mailtest send" may
	// send its test messages to. MailTestLookalike is a lookalike of the
	// client's domain the operator owns, for the lookalike test.
	MailTestRecipient string `toml:"mail_test_recipient"`
	MailTestLookalike string `toml:"mail_test_lookalike"`
	// Networks lists the IP addresses and CIDR ranges a network scan
	// (net:<range>) may connect to.
	Networks []string `toml:"networks"`
	// Ports is the port policy of a network scan: "top" (the default, a
	// list of common service ports) or "all" (1 to 65535).
	Ports string `toml:"ports"`
	// MaxConnections caps the TCP connections of one network scan, and
	// ConnectionsPerSecond their rate.
	MaxConnections       int     `toml:"max_connections"`
	ConnectionsPerSecond float64 `toml:"connections_per_second"`
}

// Login kinds of a ScopeIdentity.
const (
	LoginForm  = "form"
	LoginToken = "token"
)

// MaxIdentities bounds [[scope.identity]]: every identity crawls the target
// and is compared with every other, so requests grow with the square.
const MaxIdentities = 4

// AnonymousIdentity is how a request without any identity's session is
// named. No identity may take the name.
const AnonymousIdentity = "anonymous"

// Scope rule actions.
const (
	RuleDeny = "deny"
	RuleAsk  = "ask"
)

// ScopeRule is one [[scope.rule]]: a request it matches is denied, or the
// operator is asked about it first. It matches on the method, the path (a
// glob or a regular expression) and a query or body parameter; a field
// left empty matches anything, and at least one must be set.
type ScopeRule struct {
	ID     string `toml:"id"`
	Action string `toml:"action"`
	// Method is an HTTP method, or empty for any.
	Method string `toml:"method"`
	// Path is a glob over the request path: * is any run of characters
	// but /, ** any run including /, ? one character but /.
	Path string `toml:"path"`
	// PathRegex is a regular expression the whole path must match, in
	// place of Path.
	PathRegex string `toml:"path_regex"`
	// Param names a query or body parameter the request must carry, and
	// Value, a regular expression its value must match.
	Param  string `toml:"param"`
	Value  string `toml:"value"`
	Reason string `toml:"reason"`
}

// RuleProblems returns what is wrong with scope rules: a missing or
// repeated id, an unknown action, a rule that matches nothing in
// particular, a bad pattern.
func RuleProblems(rules []ScopeRule) []string {
	var out []string
	seen := map[string]bool{}
	for i, r := range rules {
		where := fmt.Sprintf("scope rule %d", i+1)
		if r.ID != "" {
			where = fmt.Sprintf("scope rule %q", r.ID)
		}
		switch {
		case strings.TrimSpace(r.ID) == "":
			out = append(out, where+" has no id")
		case seen[r.ID]:
			out = append(out, where+" is defined twice; each rule needs its own id")
		}
		seen[r.ID] = true
		if r.Action != RuleDeny && r.Action != RuleAsk {
			out = append(out, fmt.Sprintf("%s: action must be %q or %q, not %q", where, RuleDeny, RuleAsk, r.Action))
		}
		if r.Method == "" && r.Path == "" && r.PathRegex == "" && r.Param == "" {
			out = append(out, where+" matches every request: give a method, path, path_regex or param")
		}
		if r.Path != "" && r.PathRegex != "" {
			out = append(out, where+" sets both path and path_regex; use one")
		}
		if r.Path != "" && !strings.HasPrefix(r.Path, "/") && !strings.HasPrefix(r.Path, "*") {
			out = append(out, where+": path must start with / or *")
		}
		if r.PathRegex != "" {
			if _, err := regexp.Compile(r.PathRegex); err != nil {
				out = append(out, fmt.Sprintf("%s: path_regex does not compile: %v", where, err))
			}
		}
		if r.Value != "" {
			if r.Param == "" {
				out = append(out, where+" sets value without param")
			}
			if _, err := regexp.Compile(r.Value); err != nil {
				out = append(out, fmt.Sprintf("%s: value does not compile: %v", where, err))
			}
		}
		if strings.TrimSpace(r.Reason) == "" {
			out = append(out, where+" has no reason; say why, so a blocked request explains itself")
		}
	}
	return out
}

// ScopeIdentity is one [[scope.identity]] entry: a user of the running
// target that Spackle logs in as. The user name and the password are read
// from the environment variables UsernameEnv and PasswordEnv when the run
// starts. There is deliberately no field for either value.
type ScopeIdentity struct {
	// Name is how reports call the identity, for example "alice".
	Name string `toml:"name"`
	// Host is the host of the scope the identity logs in to.
	Host string `toml:"host"`
	// Login is "form" (an HTML form; the session cookie is kept) or
	// "token" (a JSON endpoint that returns a token).
	Login string `toml:"login"`
	// Path is the path of the login form's action, or of the token
	// endpoint, on Host. It receives one POST request per login.
	Path string `toml:"path"`
	// UsernameField and PasswordField name the fields that carry the
	// user name and the password. Empty means "username" and "password".
	UsernameField string `toml:"username_field"`
	PasswordField string `toml:"password_field"`
	UsernameEnv   string `toml:"username_env"`
	PasswordEnv   string `toml:"password_env"`
	// Fields are further fields sent with every login, as written.
	Fields map[string]string `toml:"fields"`
	// SuccessCookie, for a form login, names a cookie the response must
	// set. Empty accepts any cookie.
	SuccessCookie string `toml:"success_cookie"`
	// FailureText, for a form login, is text that shows in the response
	// when the login was refused (many applications answer 200 either way).
	FailureText string `toml:"failure_text"`
	// TokenPath, for a token login, is where the token is in the JSON
	// response, as keys joined by dots. Empty means "access_token".
	TokenPath string `toml:"token_path"`
	// Header and Scheme, for a token login, say how the token is sent:
	// "<Header>: <Scheme> <token>". Empty means Authorization and Bearer;
	// the scheme "none" sends the token alone.
	Header string `toml:"header"`
	Scheme string `toml:"scheme"`
}

// WithDefaults returns the identity with its empty optional fields filled.
func (i ScopeIdentity) WithDefaults() ScopeIdentity {
	if i.UsernameField == "" {
		i.UsernameField = "username"
	}
	if i.PasswordField == "" {
		i.PasswordField = "password"
	}
	if i.Login == LoginToken {
		if i.TokenPath == "" {
			i.TokenPath = "access_token"
		}
		if i.Header == "" {
			i.Header = "Authorization"
		}
		if i.Scheme == "" {
			i.Scheme = "Bearer"
		}
	}
	return i
}

var identityName = regexp.MustCompile(`^[a-z][a-z0-9_-]{0,31}$`)

// IdentityProblems returns what is wrong with the [[scope.identity]]
// entries. inScope is as for AuthProblems.
func IdentityProblems(ids []ScopeIdentity, inScope func(host string) bool) []string {
	var out []string
	add := func(format string, args ...any) { out = append(out, fmt.Sprintf(format, args...)) }
	if len(ids) > MaxIdentities {
		add("[[scope.identity]] lists %d identities and at most %d are used in one run: every identity crawls the target and is compared with every other", len(ids), MaxIdentities)
	}
	plain := func(s string) bool {
		return s != "" && !strings.ContainsFunc(s, func(r rune) bool { return r < 0x20 || r == 0x7f })
	}
	seen := map[string]bool{}
	for _, raw := range ids {
		i := raw.WithDefaults()
		who := fmt.Sprintf("[[scope.identity]] %q", i.Name)
		switch {
		case !identityName.MatchString(i.Name):
			add("[[scope.identity]] name %q is not usable: start with a lower-case letter and use lower-case letters, digits, - and _, at most 32 characters, for example \"alice\"", i.Name)
		case i.Name == AnonymousIdentity:
			add("[[scope.identity]] name %q is taken: it names requests sent without any login", i.Name)
		case seen[i.Name]:
			add("%s is listed more than once: give each identity its own name", who)
		}
		seen[i.Name] = true
		if !inScope(i.Host) {
			add("%s has host %q, which is not one of the [scope] hosts, written the same way: a login is only sent to a host the scope authorizes", who, i.Host)
		}
		if i.Login != LoginForm && i.Login != LoginToken {
			add("%s has login %q: choose \"form\" for an HTML login form or \"token\" for a JSON endpoint that returns a token", who, i.Login)
		}
		if !strings.HasPrefix(i.Path, "/") || strings.ContainsAny(i.Path, "\\?#") || !plain(i.Path) || slices.Contains(strings.Split(i.Path, "/"), "..") {
			add("%s has path %q: give the path the login is posted to on the host, starting with / and with no query, for example \"/login\"", who, i.Path)
		}
		for what, env := range map[string]string{"username_env": i.UsernameEnv, "password_env": i.PasswordEnv} {
			if !envName.MatchString(env) || looksLikeKey(env) {
				add("%s: %s must be the NAME of an environment variable, not a value. Put the value in the environment and name the variable here", who, what)
			}
		}
		if !plain(i.UsernameField) || !plain(i.PasswordField) || i.UsernameField == i.PasswordField {
			add("%s: username_field and password_field must be two different field names", who)
		}
		for name := range i.Fields {
			if !plain(name) || name == i.UsernameField || name == i.PasswordField {
				add("%s: the extra field %q is empty, has a control character, or is the user name or password field", who, name)
			}
		}
		if i.Login == LoginToken {
			switch {
			case !headerToken(i.Header):
				add("%s: header %q is not a valid header name: use letters, digits and - only, for example \"Authorization\"", who, i.Header)
			case reservedHeader(i.Header):
				add("%s: header %q cannot carry the token: it describes the connection or the request itself, and Spackle sets it", who, i.Header)
			}
			if !headerToken(i.Scheme) {
				add("%s: scheme %q is not one word: use \"Bearer\", another scheme name, or \"none\" to send the token alone", who, i.Scheme)
			}
			if !plain(i.TokenPath) || strings.Contains(i.TokenPath, "..") || strings.HasPrefix(i.TokenPath, ".") || strings.HasSuffix(i.TokenPath, ".") {
				add("%s: token_path %q does not name a place in the response: write the keys joined by dots, for example \"access_token\" or \"data.token\"", who, i.TokenPath)
			}
		}
	}
	sort.Strings(out)
	return out
}

// ScopeAuth is one [[scope.auth]] entry: requests to Host carry the header
// Header, whose value is read from the environment variable Env when the
// run starts. There is deliberately no field for the value itself.
type ScopeAuth struct {
	Host   string `toml:"host"`
	Header string `toml:"header"`
	Env    string `toml:"env"`
}

// envName is the form of an environment variable name.
var envName = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)

// ScopeProblems returns what is wrong with the [scope] limits. A negative or
// non-number limit would otherwise be silently replaced by a default, so a
// scope file and a config file refuse it the same way.
func ScopeProblems(s Scope) []string {
	var out []string
	if s.MaxRequests < 0 {
		out = append(out, "[scope] max_requests cannot be negative")
	}
	if s.StopAfterThrottled < 0 {
		out = append(out, "[scope] stop_after_throttled cannot be negative")
	}
	out = append(out, RuleProblems(s.Rules)...)
	if s.MaxConnections < 0 {
		out = append(out, "[scope] max_connections cannot be negative")
	}
	for _, c := range []struct {
		name string
		v    float64
	}{
		{"requests_per_second", s.RequestsPerSecond},
		{"connections_per_second", s.ConnectionsPerSecond},
	} {
		switch {
		case !finite(c.v):
			out = append(out, fmt.Sprintf("[scope] %s must be a number, not %v", c.name, c.v))
		case c.v < 0:
			out = append(out, "[scope] "+c.name+" cannot be negative")
		}
	}
	return out
}

// AuthProblems returns what is wrong with the [[scope.auth]] entries.
// inScope reports whether an entry's host is one of the scope's hosts; the
// scope gate passes one that compares parsed hosts, Validate one that
// compares the text.
func AuthProblems(auth []ScopeAuth, inScope func(host string) bool) []string {
	var out []string
	seen := map[[2]string]bool{}
	for _, a := range auth {
		if !inScope(a.Host) {
			out = append(out, fmt.Sprintf("[[scope.auth]] host %q is not one of the [scope] hosts, written the same way: a header is only sent to a host the scope authorizes", a.Host))
		}
		switch {
		case !headerToken(a.Header):
			out = append(out, fmt.Sprintf("[[scope.auth]] header %q is not a valid header name: use letters, digits and - only, for example \"Authorization\"", a.Header))
		case reservedHeader(a.Header):
			out = append(out, fmt.Sprintf("[[scope.auth]] header %q cannot be set: it describes the connection or the request itself, or says who sends the traffic, and Spackle sets it", a.Header))
		}
		if !envName.MatchString(a.Env) || looksLikeKey(a.Env) {
			out = append(out, fmt.Sprintf("[[scope.auth]] env for header %q must be the NAME of an environment variable, not a value. Put the value in the environment and name the variable here", a.Header))
		}
		key := [2]string{strings.ToLower(a.Host), strings.ToLower(a.Header)}
		if seen[key] {
			out = append(out, fmt.Sprintf("[[scope.auth]] sets header %q for host %q more than once: keep one entry", a.Header, a.Host))
		}
		seen[key] = true
	}
	return out
}

func headerToken(name string) bool {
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

// reservedHeader reports the headers an operator may not set: the ones the
// transport owns (an operator's value could aim the request at another
// virtual host or split it) and the User-Agent, which says who sends the
// traffic and why.
func reservedHeader(name string) bool {
	low := strings.ToLower(name)
	switch low {
	case "host", "content-length", "transfer-encoding", "connection", "upgrade", "keep-alive", "te", "trailer", "user-agent":
		return true
	}
	return strings.HasPrefix(low, "proxy-")
}

// Crawl configures how a running target is crawled.
type Crawl struct {
	// Browser is "auto" (use Chrome, Chromium or Edge when one is found,
	// the default), "off" (read raw HTML only) or the absolute path of a
	// browser executable.
	Browser string `toml:"browser"`
}

// Sandbox configures the container runtime.
type Sandbox struct {
	Runtime  string            `toml:"runtime"` // auto|docker|podman|none
	Network  string            `toml:"network"` // none, or scope to attach the runtime's unfiltered bridge network to code-scan proofs
	MemoryMB int               `toml:"memory_mb"`
	CPUs     float64           `toml:"cpus"`
	PIDs     int               `toml:"pids"`
	Timeout  Duration          `toml:"timeout"`
	Images   map[string]string `toml:"images"`
	// GoCache keeps the compiled Go standard library in a container volume
	// between runs (the default). False makes every Go run compile it again.
	GoCache *bool `toml:"go_cache"`
	// InstallDependencies installs the target's declared dependencies
	// (requirements.txt, package-lock.json, go.sum) once per sandbox image,
	// through a proxy that reaches only Registries, so proofs can import
	// them. Proof runs still have no network. Off by default.
	InstallDependencies bool `toml:"install_dependencies"`
	// Registries replaces the hosts a dependency install may reach. Empty
	// means the default registries of pip, npm and Go.
	Registries []string `toml:"registries"`
}

// ExternalScanners are the code scanners [scan] scanners accepts. A test
// in the seed package keeps it equal to the names of seed.External.
var ExternalScanners = []string{"semgrep", "gitleaks", "osv-scanner", "trivy", "hadolint", "checkov"}

// LiveScanners are the running-target scanners [scan] scanners accepts.
var LiveScanners = []string{"nuclei"}

// Scan controls what a code scan covers.
type Scan struct {
	// Exclude lists forward-slash globs, relative to the target root, of
	// paths that are not read ("bench/corpus/**", "*.min.js").
	Exclude []string `toml:"exclude"`
	// Include lists directories to read although their name is skipped by
	// default ("build", "vendor/internal/**").
	Include []string `toml:"include"`
	// DisableRules lists rule ids whose leads are dropped.
	DisableRules []string `toml:"disable_rules"`
	// Scanners names the external scanners a scan may run. nil (the key
	// is absent) lets every installed one run; an empty list runs none.
	// The built-in rules always run.
	Scanners []string `toml:"scanners"`
	// Semgrep chooses the rules Semgrep runs.
	Semgrep Semgrep `toml:"semgrep"`
	// Checkov chooses the frameworks Checkov runs.
	Checkov Checkov `toml:"checkov"`
	// Nuclei chooses the templates nuclei runs against a running target.
	Nuclei Nuclei `toml:"nuclei"`
	// Baseline is the path of a baseline file (written by spackle
	// baseline). A finding that matches one of its entries is accepted:
	// still reported, but it does not fail the run.
	Baseline string `toml:"baseline"`
	// SecretsHistory makes a scan also run the built-in secret rules over
	// the lines each commit added: the commits of a --since range (#212),
	// or every commit reachable from HEAD on a full scan (#229), so a
	// credential that was committed and later removed is reported.
	SecretsHistory bool `toml:"secrets_history"`
	// IgnoreEarlierRuns stops an agentic scan from carrying the
	// dismissals of earlier runs of the same directory (#236), so every
	// lead is planned afresh.
	IgnoreEarlierRuns bool `toml:"ignore_earlier_runs"`
	// InlineSuppressions lets "spackle:ignore <rule or class> -- <reason>"
	// comments in the scanned code accept findings. nil (the key is
	// absent) means on; false leaves acceptance to the baseline file.
	InlineSuppressions *bool `toml:"inline_suppressions"`
}

// InlineOn reports whether spackle:ignore comments are read.
func (s Scan) InlineOn() bool { return s.InlineSuppressions == nil || *s.InlineSuppressions }

// Semgrep is [scan.semgrep].
type Semgrep struct {
	// Config lists what Semgrep's --config is given: registry packs or
	// rules ("p/default", "r/<rule id>"), or paths of rule files or
	// directories relative to the target root. A path is used only when
	// it comes from a file named with --config, never from a spackle.toml
	// found in the working directory, which is often the code being
	// scanned.
	Config []string `toml:"config"`
}

// Checkov is [scan.checkov].
type Checkov struct {
	// Frameworks lists the Checkov frameworks to run. Empty runs the ones
	// the built-in rules do not cover: cloudformation, bicep, arm,
	// ansible, serverless and azure_pipelines.
	Frameworks []string `toml:"frameworks"`
}

// Nuclei is [scan.nuclei].
type Nuclei struct {
	// Templates lists template files or directories. Empty runs the
	// templates nuclei installed for itself (nuclei -ut). Spackle reads
	// each one and runs only those that stay inside the scope. Only the
	// operator's own configuration may set it, never a spackle.toml found
	// in the working directory.
	Templates []string `toml:"templates"`
}

// CheckovFrameworks are the names [scan.checkov] frameworks accepts.
var CheckovFrameworks = []string{
	"cloudformation", "bicep", "arm", "ansible", "serverless", "azure_pipelines",
	"terraform", "terraform_plan", "kubernetes", "helm", "kustomize", "dockerfile",
	"github_actions", "gitlab_ci", "bitbucket_pipelines", "circleci_pipelines", "openapi",
}

// DefaultSemgrepConfig is the rule set Semgrep runs when [scan.semgrep]
// config is not set: a named rule set, not "auto", because Semgrep refuses
// --config auto with metrics off, and metrics stay off so that nothing
// about the scanned project is sent. The rules are still downloaded. The
// seed package reads it too; nothing may change it.
var DefaultSemgrepConfig = []string{"p/default"}

// IsSemgrepPack reports whether a [scan.semgrep] config entry names a
// registry pack or rule (p/... or r/...). Every other entry is a path
// relative to the target root.
func IsSemgrepPack(entry string) bool {
	return strings.HasPrefix(entry, "p/") || strings.HasPrefix(entry, "r/")
}

// checkSemgrepEntry says what is wrong with a [scan.semgrep] config entry,
// or returns "".
func checkSemgrepEntry(e string) string {
	if strings.TrimSpace(e) == "" || strings.ContainsRune(e, 0) {
		return "[scan.semgrep] config has an empty entry"
	}
	if IsSemgrepPack(e) {
		if len(e) == 2 || strings.IndexFunc(e, unicode.IsSpace) >= 0 {
			return fmt.Sprintf("[scan.semgrep] config entry %q names no registry pack or rule: write p/<pack> or r/<rule id>", e)
		}
		return ""
	}
	slash := strings.ReplaceAll(e, `\`, "/")
	if strings.HasPrefix(slash, "/") || filepath.IsAbs(e) || filepath.VolumeName(e) != "" || (len(e) >= 2 && e[1] == ':') {
		return fmt.Sprintf("[scan.semgrep] config entry %q is absolute: give rule paths relative to the target root", e)
	}
	if c := path.Clean(slash); c == ".." || strings.HasPrefix(c, "../") {
		return fmt.Sprintf("[scan.semgrep] config entry %q leaves the target: rule paths must stay inside the target root", e)
	}
	return ""
}

// NamePlaceholder is replaced by the test name in [test] single.
const NamePlaceholder = "{name}"

// Test overrides the project test commands the mapper detects. Both run
// only in the sandbox, as an argument vector with no shell.
type Test struct {
	// Command runs the whole test suite: the scan's baseline run and the
	// suite check after a fix in debug mode.
	Command []string `toml:"command"`
	// Single runs one named test for spackle debug --test. Every
	// occurrence of {name} in an argument is replaced by the test name.
	Single []string `toml:"single"`
}

// SingleFor returns the single-test command for name, or nil when none is
// configured.
func (t Test) SingleFor(name string) []string {
	if len(t.Single) == 0 {
		return nil
	}
	out := make([]string, len(t.Single))
	for i, a := range t.Single {
		out[i] = strings.ReplaceAll(a, NamePlaceholder, name)
	}
	return out
}

// Fix configures the fixer.
type Fix struct {
	Enabled     *bool `toml:"enabled"`
	MaxAttempts int   `toml:"max_attempts"`
	// PR pushes the fix branch and opens a pull request.
	PR bool `toml:"pr"`
}

// On reports whether fixing is enabled (the default).
func (f Fix) On() bool { return f.Enabled == nil || *f.Enabled }

// Output configures reports.
type Output struct {
	Formats []string `toml:"formats"`
	Dir     string   `toml:"dir"`
	// FailOn is the lowest severity that makes scan exit 1, or kev: any
	// finding whose CVE is in CISA's Known Exploited Vulnerabilities
	// catalog, whatever its severity.
	FailOn string `toml:"fail_on"`
	// FailOnConfidence is the lowest confidence a finding needs to count
	// toward FailOn: plausible (every finding), high or demonstrated.
	FailOnConfidence string `toml:"fail_on_confidence"`
	// SigningKeyEnv names the environment variable that holds the path of
	// the OpenSSH ed25519 key that signs reports and the ledger. Empty
	// means nothing is signed.
	SigningKeyEnv string `toml:"signing_key_env"`
	// NotifyURLEnv names the environment variable that holds the web
	// address a change report is posted to (scan --compare-to). Empty
	// means nothing is posted.
	NotifyURLEnv string `toml:"notify_url_env"`
}

// MailTest configures the SMTP relay the mail filter test sends through.
type MailTest struct {
	// Relay is the relay's host:port.
	Relay string `toml:"relay"`
	// From is the operator's own sender address on the relay.
	From string `toml:"from"`
	// UsernameEnv and PasswordEnv name the environment variables that
	// hold the relay login. Empty usernames mean no login.
	UsernameEnv string `toml:"username_env"`
	PasswordEnv string `toml:"password_env"`
}

// Exposure configures the domain exposure checks of spackle exposure.
type Exposure struct {
	// BreachKeyEnv names the environment variable that holds the Have I
	// Been Pwned API key used by "spackle exposure breaches --breaches".
	BreachKeyEnv string `toml:"breach_key_env"`
}

// finite reports whether v is a number, not NaN or an infinity.
func finite(v float64) bool { return !math.IsNaN(v) && !math.IsInf(v, 0) }

// Price is the cost of a model per million tokens, in USD.
type Price struct {
	InputPerMTok  float64 `toml:"input_per_mtok"`
	OutputPerMTok float64 `toml:"output_per_mtok"`
	// CacheReadPerMTok and CacheWritePerMTok price input tokens the
	// provider read from or wrote to its prompt cache. Left out, they come
	// from the built-in table for a model listed there; any other model
	// pays the input price for cache reads and 125% of it for cache writes.
	CacheReadPerMTok  float64 `toml:"cache_read_per_mtok"`
	CacheWritePerMTok float64 `toml:"cache_write_per_mtok"`
}

// Duration parses TOML strings such as "30m".
type Duration struct{ time.Duration }

// UnmarshalText implements encoding.TextUnmarshaler.
func (d *Duration) UnmarshalText(text []byte) error {
	v, err := time.ParseDuration(string(text))
	if err != nil {
		return fmt.Errorf("%q is not a duration: use a form such as 90s, 30m or 2h", string(text))
	}
	d.Duration = v
	return nil
}

// MaxParallel is the most investigations a code scan runs at once.
const MaxParallel = 16

// Default returns the built-in configuration.
func Default() Config {
	return Config{
		Budget: Budget{
			Tokens:      2_000_000,
			USD:         5,
			WallTime:    Duration{30 * time.Minute},
			SandboxRuns: 40,
			MaxFindings: 50,
			MaxTurns:    24,
			Parallel:    4,
		},
		Scope: Scope{PathPrefixes: []string{"/"}, MaxRequests: 400, RequestsPerSecond: 5},
		Sandbox: Sandbox{
			Runtime: "auto", Network: "none", MemoryMB: 1024, CPUs: 2, PIDs: 256,
			Timeout: Duration{2 * time.Minute},
			Images:  lang.DefaultImages(),
		},
		Scan:     Scan{Semgrep: Semgrep{Config: slices.Clone(DefaultSemgrepConfig)}},
		Crawl:    Crawl{Browser: "auto"},
		Fix:      Fix{MaxAttempts: 3},
		Output:   Output{Formats: []string{"terminal"}, FailOn: "high", FailOnConfidence: "plausible"},
		Exposure: Exposure{BreachKeyEnv: "HIBP_API_KEY"},
		MailTest: MailTest{UsernameEnv: "SPACKLE_SMTP_USERNAME", PasswordEnv: "SPACKLE_SMTP_PASSWORD"}, //nolint:gosec // names of environment variables, not credentials
		StateDir: ".spackle",
	}
}

// readFile is os.ReadFile, so tests can swap it for a specific read error.
var readFile = os.ReadFile

// Load reads the config file at path over the defaults. When path is empty
// it looks for spackle.toml in the working directory and returns the
// defaults if there is none. The second result is the file that was read,
// or "" when none was.
func Load(path string) (Config, string, error) {
	cfg := Default()
	explicit := path != ""
	if !explicit {
		path = DefaultFile
	}
	raw, err := readFile(path) //nolint:gosec // the operator names their own config file
	if err != nil {
		if !explicit && errors.Is(err, os.ErrNotExist) {
			return cfg, "", cfg.Validate()
		}
		return Config{}, "", fmt.Errorf("read config %s: %w. Pass --config with the right path, or omit it to use defaults", path, textx.TrimSuffixPeriod(err))
	}
	var file Config
	md, err := toml.Decode(string(raw), &file)
	if err != nil {
		return Config{}, "", fmt.Errorf("config %s is not valid TOML: %w", path, err)
	}
	if und := md.Undecoded(); len(und) > 0 {
		keys := make([]string, 0, len(und))
		for _, k := range und {
			keys = append(keys, k.String())
		}
		sort.Strings(keys)
		return Config{}, "", fmt.Errorf("config %s has unknown keys: %s. Remove them or check the spelling against docs/config.md", path, strings.Join(keys, ", "))
	}
	// scanners = [] runs no external scanner, which differs from leaving
	// the key out.
	if md.IsDefined("scan", "scanners") && file.Scan.Scanners == nil {
		file.Scan.Scanners = []string{}
	}
	if md.IsDefined("scan", "semgrep", "config") && len(file.Scan.Semgrep.Config) == 0 {
		return Config{}, "", fmt.Errorf("config %s: [scan.semgrep] config is empty: name at least one pack or rule path, or leave semgrep out of [scan] scanners to not run it", path)
	}
	var ignored []string
	if !explicit {
		ignored = untrust(&file, md)
	}
	cfg.merge(file)
	cfg.Ignored = ignored
	if err := cfg.Validate(); err != nil {
		return Config{}, "", fmt.Errorf("config %s: %w", path, err)
	}
	return cfg, path, nil
}

// untrust removes from a spackle.toml that was found in the working
// directory, not named with --config, every setting that would let the
// directory's content act for the operator: where an API key is sent and
// from which variable, a model behind an endpoint the file chooses, a
// provider that runs a program on this machine (claude-code), the
// authorized scope of a live target, the sandbox images and network, a
// pull request, where runs and reports are written, the prices the dollar
// cap is computed from, and any budget above the built-in default. The
// working directory is usually the repository being scanned, whose content
// Spackle treats as untrusted. It returns the keys it removed.
func untrust(file *Config, md toml.MetaData) []string {
	var out []string
	drop := func(key string) { out = append(out, key) }
	def := Default()

	cleanModel := func(where string, m Model) (Model, bool) {
		// openai-compatible chooses where a key is sent, and claude-code
		// runs a program on this machine: neither is the directory's call.
		if m.Provider == ProviderOpenAICompatible || m.Provider == ProviderClaudeCode {
			drop(where)
			return Model{}, false
		}
		if m.BaseURL != "" {
			drop(where + ".base_url")
			m.BaseURL = ""
		}
		if m.APIKeyEnv != "" {
			drop(where + ".api_key_env")
			m.APIKeyEnv = ""
		}
		return m, true
	}
	file.Model, _ = cleanModel("model", file.Model)
	if len(file.Stages) > 0 {
		names := make([]string, 0, len(file.Stages))
		for name := range file.Stages {
			names = append(names, name)
		}
		sort.Strings(names)
		kept := map[string]Model{}
		for _, name := range names {
			if m, ok := cleanModel("stages."+name, file.Stages[name]); ok {
				kept[name] = m
			}
		}
		file.Stages = kept
	}

	b := &file.Budget
	above := func(key string, set, raised bool) bool {
		if set && raised {
			drop("budget." + key)
			return true
		}
		return false
	}
	if above("tokens", b.Tokens != 0, b.Tokens > def.Budget.Tokens) {
		b.Tokens = 0
	}
	// Written so that a value that is not a number counts as raised.
	if above("usd", b.USD != 0, !(b.USD <= def.Budget.USD)) {
		b.USD = 0
	}
	if above("wall_time", b.WallTime.Duration != 0, b.WallTime.Duration > def.Budget.WallTime.Duration) {
		b.WallTime = Duration{}
	}
	if above("sandbox_runs", b.SandboxRuns != 0, b.SandboxRuns > def.Budget.SandboxRuns) {
		b.SandboxRuns = 0
	}
	if above("max_findings", b.MaxFindings != 0, b.MaxFindings > def.Budget.MaxFindings) {
		b.MaxFindings = 0
	}
	if above("max_turns", b.MaxTurns != 0, b.MaxTurns > def.Budget.MaxTurns) {
		b.MaxTurns = 0
	}
	if above("parallel", b.Parallel != 0, b.Parallel > def.Budget.Parallel) {
		b.Parallel = 0
	}
	if b.AllowUnpriced {
		drop("budget.allow_unpriced")
		b.AllowUnpriced = false
	}
	if len(file.Pricing) > 0 {
		drop("pricing")
		file.Pricing = nil
	}
	if md.IsDefined("scope") {
		// Its rules only restrict, so they stay.
		rules := file.Scope.Rules
		drop("scope")
		file.Scope = Scope{Rules: rules}
	}
	sb := &file.Sandbox
	if len(sb.Images) > 0 {
		drop("sandbox.images")
		sb.Images = nil
	}
	if sb.Network != "" && sb.Network != def.Sandbox.Network {
		drop("sandbox.network")
		sb.Network = ""
	}
	// An install reaches the network and runs the target's package
	// manager on its manifests: only the operator turns it on.
	if sb.InstallDependencies {
		drop("sandbox.install_dependencies")
		sb.InstallDependencies = false
	}
	if len(sb.Registries) > 0 {
		drop("sandbox.registries")
		sb.Registries = nil
	}
	if sb.MemoryMB > def.Sandbox.MemoryMB || sb.CPUs > def.Sandbox.CPUs || sb.PIDs > def.Sandbox.PIDs || sb.Timeout.Duration > def.Sandbox.Timeout.Duration {
		drop("sandbox limits above the default")
		sb.MemoryMB, sb.CPUs, sb.PIDs, sb.Timeout = 0, 0, 0, Duration{}
	}
	// A browser path names a program for Spackle to start.
	if b := file.Crawl.Browser; b != "" && b != "auto" && b != "off" {
		drop("crawl.browser")
		file.Crawl.Browser = ""
	}
	if file.Fix.PR {
		drop("fix.pr")
		file.Fix.PR = false
	}
	if file.StateDir != "" {
		drop("state_dir")
		file.StateDir = ""
	}
	if file.Output.Dir != "" {
		drop("output.dir")
		file.Output.Dir = ""
	}
	// The variable it names would be read as a key path, so the scanned
	// code does not get to choose it.
	if file.Output.SigningKeyEnv != "" {
		drop("output.signing_key_env")
		file.Output.SigningKeyEnv = ""
	}
	// It would send a list of findings wherever a variable of the scanned
	// code's choosing points.
	if file.Exposure.BreachKeyEnv != "" {
		// A key variable chosen by the scanned project could send another
		// key of the operator's environment to the breach service.
		drop("exposure.breach_key_env")
		file.Exposure.BreachKeyEnv = ""
	}
	// The relay and its login would send mail, and the operator's relay
	// password, wherever the scanned project chose.
	for key, v := range map[string]*string{"mailtest.relay": &file.MailTest.Relay, "mailtest.from": &file.MailTest.From,
		"mailtest.username_env": &file.MailTest.UsernameEnv, "mailtest.password_env": &file.MailTest.PasswordEnv} {
		if *v != "" {
			drop(key)
			*v = ""
		}
	}
	if file.Output.NotifyURLEnv != "" {
		drop("output.notify_url_env")
		file.Output.NotifyURLEnv = ""
	}
	// A rule path names rules inside the target, which is untrusted
	// content: only the operator's own configuration may choose one.
	// Registry packs are kept. With nothing kept, the default pack runs.
	if sc := file.Scan.Semgrep.Config; len(sc) > 0 {
		var packs, paths []string
		for _, e := range sc {
			if IsSemgrepPack(e) {
				packs = append(packs, e)
			} else {
				paths = append(paths, e)
			}
		}
		if len(paths) > 0 {
			drop("scan.semgrep.config paths (" + strings.Join(paths, ", ") + ")")
			file.Scan.Semgrep.Config = packs
		}
	}
	// Templates decide what is sent to a live target: the operator's call.
	if len(file.Scan.Nuclei.Templates) > 0 {
		drop("scan.nuclei.templates")
		file.Scan.Nuclei.Templates = nil
	}
	return out
}

// merge overlays the values set in file onto c.
func (c *Config) merge(file Config) {
	if file.Model.Configured() || file.Model.Model != "" || file.Model.BaseURL != "" {
		c.Model = file.Model
	}
	if len(file.Stages) > 0 {
		c.Stages = file.Stages
	}
	b := file.Budget
	if b.Tokens != 0 {
		c.Budget.Tokens = b.Tokens
	}
	if b.USD != 0 {
		c.Budget.USD = b.USD
		c.Budget.USDSet = true
	}
	if b.AllowUnpriced {
		c.Budget.AllowUnpriced = true
	}
	if b.WallTime.Duration != 0 {
		c.Budget.WallTime = b.WallTime
	}
	if b.SandboxRuns != 0 {
		c.Budget.SandboxRuns = b.SandboxRuns
	}
	if b.MaxFindings != 0 {
		c.Budget.MaxFindings = b.MaxFindings
	}
	if b.MaxTurns != 0 {
		c.Budget.MaxTurns = b.MaxTurns
	}
	if b.Parallel != 0 {
		c.Budget.Parallel = b.Parallel
	}
	s := file.Scope
	if len(s.Hosts) > 0 {
		c.Scope.Hosts = s.Hosts
	}
	if len(s.PathPrefixes) > 0 {
		c.Scope.PathPrefixes = s.PathPrefixes
	}
	c.Scope.AllowUnsafeMethods = s.AllowUnsafeMethods
	if s.MaxRequests != 0 {
		c.Scope.MaxRequests = s.MaxRequests
	}
	if s.RequestsPerSecond != 0 {
		c.Scope.RequestsPerSecond = s.RequestsPerSecond
	}
	if s.StopAfterThrottled != 0 {
		c.Scope.StopAfterThrottled = s.StopAfterThrottled
	}
	c.Scope.Statement = s.Statement
	c.Scope.Auth = s.Auth
	c.Scope.Identities = s.Identities
	if len(s.Rules) > 0 {
		c.Scope.Rules = s.Rules
	}
	if len(s.Domains) > 0 {
		c.Scope.Domains = s.Domains
	}
	c.Scope.AllowActiveRecon = s.AllowActiveRecon
	c.Scope.AllowSecretVerification = s.AllowSecretVerification
	c.Scope.AllowPentest = s.AllowPentest
	if len(s.LabHosts) > 0 {
		c.Scope.LabHosts = s.LabHosts
	}
	if s.MailTestRecipient != "" {
		c.Scope.MailTestRecipient = s.MailTestRecipient
	}
	if s.MailTestLookalike != "" {
		c.Scope.MailTestLookalike = s.MailTestLookalike
	}
	if len(s.Networks) > 0 {
		c.Scope.Networks = s.Networks
	}
	if s.Ports != "" {
		c.Scope.Ports = s.Ports
	}
	if s.MaxConnections != 0 {
		c.Scope.MaxConnections = s.MaxConnections
	}
	if s.ConnectionsPerSecond != 0 {
		c.Scope.ConnectionsPerSecond = s.ConnectionsPerSecond
	}
	if s.APISpec != "" {
		c.Scope.APISpec = s.APISpec
	}
	sb := file.Sandbox
	if sb.Runtime != "" {
		c.Sandbox.Runtime = sb.Runtime
	}
	if sb.Network != "" {
		c.Sandbox.Network = sb.Network
	}
	if sb.MemoryMB != 0 {
		c.Sandbox.MemoryMB = sb.MemoryMB
	}
	if sb.CPUs != 0 {
		c.Sandbox.CPUs = sb.CPUs
	}
	if sb.PIDs != 0 {
		c.Sandbox.PIDs = sb.PIDs
	}
	if sb.Timeout.Duration != 0 {
		c.Sandbox.Timeout = sb.Timeout
	}
	for lang, img := range sb.Images {
		c.Sandbox.Images[lang] = img
	}
	if sb.GoCache != nil {
		c.Sandbox.GoCache = sb.GoCache
	}
	if sb.InstallDependencies {
		c.Sandbox.InstallDependencies = true
	}
	if len(sb.Registries) > 0 {
		c.Sandbox.Registries = sb.Registries
	}
	if file.Crawl.Browser != "" {
		c.Crawl.Browser = file.Crawl.Browser
	}
	if file.Fix.Enabled != nil {
		c.Fix.Enabled = file.Fix.Enabled
	}
	if file.Fix.MaxAttempts != 0 {
		c.Fix.MaxAttempts = file.Fix.MaxAttempts
	}
	c.Fix.PR = file.Fix.PR
	if len(file.Scan.Exclude) > 0 {
		c.Scan.Exclude = file.Scan.Exclude
	}
	if len(file.Scan.Include) > 0 {
		c.Scan.Include = file.Scan.Include
	}
	if len(file.Scan.DisableRules) > 0 {
		c.Scan.DisableRules = file.Scan.DisableRules
	}
	if file.Scan.Scanners != nil {
		c.Scan.Scanners = file.Scan.Scanners
	}
	if len(file.Scan.Semgrep.Config) > 0 {
		c.Scan.Semgrep.Config = file.Scan.Semgrep.Config
	}
	if len(file.Scan.Checkov.Frameworks) > 0 {
		c.Scan.Checkov.Frameworks = file.Scan.Checkov.Frameworks
	}
	if len(file.Scan.Nuclei.Templates) > 0 {
		c.Scan.Nuclei.Templates = file.Scan.Nuclei.Templates
	}
	if file.Scan.Baseline != "" {
		c.Scan.Baseline = file.Scan.Baseline
	}
	c.Scan.SecretsHistory = c.Scan.SecretsHistory || file.Scan.SecretsHistory
	c.Scan.IgnoreEarlierRuns = c.Scan.IgnoreEarlierRuns || file.Scan.IgnoreEarlierRuns
	if file.Scan.InlineSuppressions != nil {
		c.Scan.InlineSuppressions = file.Scan.InlineSuppressions
	}
	if len(file.Test.Command) > 0 {
		c.Test.Command = file.Test.Command
	}
	if len(file.Test.Single) > 0 {
		c.Test.Single = file.Test.Single
	}
	if len(file.Output.Formats) > 0 {
		c.Output.Formats = file.Output.Formats
	}
	if file.Output.Dir != "" {
		c.Output.Dir = file.Output.Dir
	}
	if file.Output.FailOn != "" {
		c.Output.FailOn = file.Output.FailOn
	}
	if file.Output.FailOnConfidence != "" {
		c.Output.FailOnConfidence = file.Output.FailOnConfidence
	}
	if file.Output.SigningKeyEnv != "" {
		c.Output.SigningKeyEnv = file.Output.SigningKeyEnv
	}
	if file.Exposure.BreachKeyEnv != "" {
		c.Exposure.BreachKeyEnv = file.Exposure.BreachKeyEnv
	}
	if m := file.MailTest; m.Relay != "" {
		c.MailTest.Relay = m.Relay
	}
	if m := file.MailTest; m.From != "" {
		c.MailTest.From = m.From
	}
	if m := file.MailTest; m.UsernameEnv != "" {
		c.MailTest.UsernameEnv = m.UsernameEnv
	}
	if m := file.MailTest; m.PasswordEnv != "" {
		c.MailTest.PasswordEnv = m.PasswordEnv
	}
	if file.Output.NotifyURLEnv != "" {
		c.Output.NotifyURLEnv = file.Output.NotifyURLEnv
	}
	if len(file.Pricing) > 0 {
		c.Pricing = file.Pricing
	}
	c.Offline = file.Offline
	if file.StateDir != "" {
		c.StateDir = file.StateDir
	}
}

// ForStage returns the model for a stage: its own entry when one exists,
// otherwise the default model. Fields the stage entry leaves empty are
// inherited when the provider is the same.
func (c Config) ForStage(stage string) Model {
	m, ok := c.Stages[stage]
	if !ok || !m.Configured() {
		return c.Model
	}
	if m.Provider == c.Model.Provider {
		if m.Model == "" {
			m.Model = c.Model.Model
		}
		if m.BaseURL == "" {
			m.BaseURL = c.Model.BaseURL
		}
		if m.APIKeyEnv == "" {
			m.APIKeyEnv = c.Model.APIKeyEnv
		}
	}
	if m.MaxOutputTokens == 0 {
		m.MaxOutputTokens = c.Model.MaxOutputTokens
	}
	return m
}

// validEndpoint reports whether s is an absolute http or https URL with a
// host, and holds no white space or control character.
func validEndpoint(s string) bool {
	// Quotes, angle brackets and backslashes end the URL in an error
	// message before its query does, so a scrubbed message could still
	// show a key; a fragment is never sent and only hides one.
	if strings.IndexFunc(s, func(r rune) bool { return r <= 0x20 || r == 0x7f || strings.ContainsRune("\"'<>\\`#", r) }) >= 0 {
		return false
	}
	u, err := url.Parse(s)
	return err == nil && (u.Scheme == "http" || u.Scheme == "https") && u.Host != ""
}

// Validate checks the configuration and reports every problem at once.
func (c Config) Validate() error {
	var errs []error
	add := func(format string, a ...any) { errs = append(errs, fmt.Errorf(format, a...)) }

	checkModel := func(where string, m Model) {
		if !m.Configured() {
			if m.Model != "" || m.BaseURL != "" {
				add("%s sets a model or base_url but no provider: set provider to "+providerList, where)
			}
			return
		}
		switch m.Provider {
		case ProviderAnthropic, ProviderOpenAI, ProviderOllama:
		case ProviderOpenAICompatible:
			if m.BaseURL == "" {
				add("%s uses provider openai-compatible, which needs base_url (for example https://openrouter.ai/api/v1)", where)
			}
		case ProviderClaudeCode:
			if m.BaseURL != "" {
				add("%s uses provider claude-code, which takes no base_url: the claude CLI chooses its endpoint", where)
			}
			if m.APIKeyEnv != "" {
				add("%s uses provider claude-code, which takes no api_key_env: it uses the Claude Code login", where)
			}
		default:
			add("%s has unknown provider %q: use "+providerList, where, m.Provider)
		}
		if m.Model == "" {
			add("%s has a provider but no model name", where)
		}
		if m.BaseURL != "" && !validEndpoint(m.BaseURL) {
			// The value is not repeated: a key may have been put in it.
			add("%s base_url is not an absolute http or https URL with a host and no spaces or control characters", where)
		}
		if badEnvName(m.APIKeyEnv) {
			add("%s api_key_env must be the NAME of an environment variable, not a key. Put the key in the environment and name the variable here", where)
		}
	}
	checkModel("[model]", c.Model)
	names := make([]string, 0, len(c.Stages))
	for name := range c.Stages {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		if !contains(Stages, name) {
			add("[stages.%s] is not a stage: use one of %s", name, strings.Join(Stages, ", "))
			continue
		}
		if !c.Stages[name].Configured() {
			add("[stages.%s] has no provider, so it would be ignored: set provider (the other fields are inherited from [model] when the provider is the same)", name)
			continue
		}
		// Check the resolved model, so a stage may inherit fields from
		// [model] when it uses the same provider.
		checkModel("[stages."+name+"]", c.ForStage(name))
	}

	if c.Budget.Tokens < 0 || c.Budget.USD < 0 || c.Budget.WallTime.Duration < 0 || c.Budget.SandboxRuns < 0 || c.Budget.MaxFindings < 0 || c.Budget.MaxTurns < 0 {
		add("[budget] values cannot be negative")
	}
	// Every comparison with a value that is not a number is false, so such
	// a cap, rate or price would turn its own checks off.
	if !finite(c.Budget.USD) {
		add("[budget] usd must be a number, not %v", c.Budget.USD)
	}
	for model, p := range c.Pricing {
		for _, v := range []float64{p.InputPerMTok, p.OutputPerMTok, p.CacheReadPerMTok, p.CacheWritePerMTok} {
			if !finite(v) || v < 0 {
				add("[pricing.%s] prices must be numbers of zero or more, not %v", model, v)
				break
			}
		}
	}
	if c.Budget.Parallel < 0 || c.Budget.Parallel > MaxParallel {
		add("[budget] parallel must be from 1 to %d, not %d", MaxParallel, c.Budget.Parallel)
	}
	switch c.Sandbox.Runtime {
	case "auto", "docker", "podman", "none":
	default:
		add("[sandbox] runtime %q is not one of auto, docker, podman, none", c.Sandbox.Runtime)
	}
	switch c.Sandbox.Network {
	case "none", "scope":
	default:
		add("[sandbox] network %q is not one of none, scope. \"scope\" attaches the runtime's default bridge network to every proof and fix check, and nothing filters it beyond the container runtime's own networking, so a proof can reach whatever that network reaches", c.Sandbox.Network)
	}
	// The sandbox package owns the limits of a run. Ask it now, so a value
	// it would refuse later (a timeout above its hard cap, a negative
	// limit) stops the run before anything is spent.
	if c.Sandbox.Network == "none" || c.Sandbox.Network == "scope" {
		if err := c.Sandbox.Profile().Validate(); err != nil {
			add("[sandbox] %s", strings.TrimPrefix(err.Error(), "sandbox: "))
		}
	}
	// A rooted path is accepted on every system here; the crawler checks
	// that it is a browser it can run.
	if b := c.Crawl.Browser; b != "auto" && b != "off" && !filepath.IsAbs(b) && !strings.HasPrefix(b, "/") {
		add("[crawl] browser is %q: use auto, off or the absolute path of a Chrome, Chromium or Edge executable", b)
	}
	if err := sandbox.ValidateRegistries(c.Sandbox.Registries); err != nil {
		add("[sandbox] registries: %s", strings.TrimPrefix(err.Error(), "sandbox: "))
	}
	imageLangs := make([]string, 0, len(c.Sandbox.Images))
	for l := range c.Sandbox.Images {
		imageLangs = append(imageLangs, l)
	}
	sort.Strings(imageLangs)
	for _, l := range imageLangs {
		if !lang.Supported(l) {
			add("[sandbox.images] %q is not a language Spackle runs: use one of %s", l, strings.Join(lang.Names(), ", "))
			continue
		}
		if err := sandbox.ValidateImage(c.Sandbox.Images[l]); err != nil {
			add("[sandbox.images] %s: %s", l, strings.TrimPrefix(err.Error(), "sandbox: "))
		}
	}
	for _, p := range ScopeProblems(c.Scope) {
		add("%s", p)
	}
	if c.Fix.MaxAttempts < 0 {
		add("[fix] max_attempts cannot be negative")
	}
	if c.Model.MaxOutputTokens < 0 {
		add("[model] max_output_tokens cannot be negative")
	}
	for name, m := range c.Stages {
		if m.MaxOutputTokens < 0 {
			add("[stages.%s] max_output_tokens cannot be negative", name)
		}
	}
	if badEnvName(c.Output.SigningKeyEnv) {
		add("[output] signing_key_env must be the NAME of an environment variable that holds the path of the key file, not the path or the key itself")
	}
	if k := c.Exposure.BreachKeyEnv; k == "" || badEnvName(k) {
		add("[exposure] breach_key_env must be the NAME of an environment variable that holds the key, not the key itself")
	}
	for _, k := range []string{c.MailTest.UsernameEnv, c.MailTest.PasswordEnv} {
		if badEnvName(k) {
			add("[mailtest] username_env and password_env must be the NAMES of environment variables that hold the relay login, not the login itself")
		}
	}
	if badEnvName(c.Output.NotifyURLEnv) {
		add("[output] notify_url_env must be the NAME of an environment variable that holds the address, not the address itself")
	}
	switch c.Output.FailOn {
	case "critical", "high", "medium", "low", "kev", "never":
	default:
		add("[output] fail_on %q is not one of critical, high, medium, low, kev, never", c.Output.FailOn)
	}
	switch c.Output.FailOnConfidence {
	case "plausible", "high", "demonstrated":
	default:
		add("[output] fail_on_confidence %q is not one of plausible, high, demonstrated", c.Output.FailOnConfidence)
	}
	for _, p := range append(append([]string(nil), c.Scan.Exclude...), c.Scan.Include...) {
		if err := walk.CheckPattern(p); err != nil {
			add("[scan] %w", err)
		}
	}
	for _, r := range c.Scan.DisableRules {
		if strings.TrimSpace(r) == "" {
			add("[scan] disable_rules has an empty rule id")
		}
	}
	for _, s := range c.Scan.Scanners {
		if !slices.Contains(ExternalScanners, s) && !slices.Contains(LiveScanners, s) {
			add("[scan] scanners names %q, which is not one of the external scanners (%s)", s, strings.Join(append(slices.Clone(ExternalScanners), LiveScanners...), ", "))
		}
	}
	for _, p := range c.Scan.Nuclei.Templates {
		if strings.TrimSpace(p) == "" {
			add("[scan.nuclei] templates has an empty path")
		}
	}
	for _, e := range c.Scan.Semgrep.Config {
		if msg := checkSemgrepEntry(e); msg != "" {
			add("%s", msg)
		}
	}
	for _, f := range c.Scan.Checkov.Frameworks {
		if !slices.Contains(CheckovFrameworks, f) {
			add("[scan.checkov] frameworks names %q, which is not one of %s", f, strings.Join(CheckovFrameworks, ", "))
		}
	}
	checkVector := func(key string, v []string) {
		for _, a := range v {
			if strings.TrimSpace(a) == "" || strings.ContainsRune(a, 0) {
				add("[test] %s has an empty argument: give the program and each argument as a separate, non-empty string", key)
				return
			}
		}
		if len(v) > 0 && strings.HasPrefix(v[0], "-") {
			add("[test] %s starts with %q, which is an option, not a program: put the program first", key, v[0])
		}
	}
	checkVector("command", c.Test.Command)
	checkVector("single", c.Test.Single)
	if len(c.Test.Single) > 0 && !slices.ContainsFunc(c.Test.Single, func(a string) bool { return strings.Contains(a, NamePlaceholder) }) {
		add("[test] single does not contain %s, so it cannot select the test named by --test: put %s where the test name goes", NamePlaceholder, NamePlaceholder)
	}
	for _, p := range c.Scope.PathPrefixes {
		if !strings.HasPrefix(p, "/") {
			add("[scope] path prefix %q must start with /", p)
		}
	}
	for _, h := range c.Scope.Hosts {
		if strings.Contains(h, "/") || strings.Contains(h, "*") || strings.TrimSpace(h) == "" {
			add("[scope] host %q must be a plain host or host:port, with no scheme, path or wildcard", h)
		}
	}
	for _, p := range AuthProblems(c.Scope.Auth, func(host string) bool {
		return slices.ContainsFunc(c.Scope.Hosts, func(h string) bool { return strings.EqualFold(h, host) })
	}) {
		add("%s", p)
	}
	for _, p := range IdentityProblems(c.Scope.Identities, func(host string) bool {
		return slices.ContainsFunc(c.Scope.Hosts, func(h string) bool { return strings.EqualFold(h, host) })
	}) {
		add("%s", p)
	}
	return errors.Join(errs...)
}

// keyPrefixes start the keys of common providers and services. A setting
// that names an environment variable and starts with one of them holds a
// key instead.
var keyPrefixes = []string{"sk-", "sk_", "gsk_", "hf_", "xai-", "fw_", "ghp_", "gho_", "github_pat_", "glpat-", "xox", "AKIA", "AIza"}

// looksLikeKey catches the common mistake of pasting a key where the name
// of an environment variable belongs: a known key prefix, a very long
// value, or a long run of lower-case letters and digits with no underscore
// (such as a 32-character hex key), which an environment variable name
// almost never is.
func looksLikeKey(s string) bool {
	for _, p := range keyPrefixes {
		if strings.HasPrefix(s, p) {
			return true
		}
	}
	if len(s) > 64 {
		return true
	}
	lower := strings.IndexFunc(s, unicode.IsLower) >= 0
	digit := strings.IndexFunc(s, unicode.IsDigit) >= 0
	return len(s) >= 20 && lower && digit && !strings.Contains(s, "_")
}

// badEnvName reports whether a setting that must name an environment
// variable holds something else. An empty value is fine (the setting is
// off or has a default). The value itself is never repeated in an error,
// since it may be a key.
func badEnvName(s string) bool {
	return s != "" && (!envName.MatchString(s) || looksLikeKey(s))
}

func contains(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}

// DefaultKeyEnv returns the conventional API key variable for a provider.
func DefaultKeyEnv(provider string) string {
	switch provider {
	case ProviderAnthropic:
		return "ANTHROPIC_API_KEY"
	case ProviderOpenAI:
		return "OPENAI_API_KEY"
	case ProviderOpenAICompatible:
		return "SPACKLE_API_KEY"
	}
	return ""
}

// Profile returns the container limits the [sandbox] table asks for, as
// they were written: the sandbox package fills in its defaults. It is the
// one place the table becomes a profile, so every command that starts a
// container runs it under the same limits.
func (s Sandbox) Profile() sandbox.Profile {
	return sandbox.Profile{
		Network: s.Network, MemoryMB: s.MemoryMB, CPUs: s.CPUs,
		PIDs: s.PIDs, Timeout: s.Timeout.Duration,
		GoCache: s.GoCache == nil || *s.GoCache,
	}
}
