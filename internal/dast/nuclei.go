package dast

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"math"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"go.yaml.in/yaml/v4"

	"github.com/TMHSDigital/spackle/internal/finding"
	"github.com/TMHSDigital/spackle/internal/seed"
)

// nuclei runs the nuclei template scanner against a running target as a
// lead source, the way Semgrep and Trivy are lead sources for code. nuclei
// sends its own requests, so it does not go through the Client. What keeps
// it inside the scope:
//
//   - it is given one target, the scan's start URL, which passed the scope
//     gate, and it runs only when the scope covers every path of that host;
//   - Spackle reads every template first and passes nuclei only those whose
//     requests address the target itself ({{BaseURL}}, {{RootURL}}, or a
//     raw request to {{Hostname}}) with a method the scope allows;
//   - redirects, out-of-band (interactsh) templates, self-contained
//     templates and every protocol but HTTP are off, and nuclei's own
//     configuration file is replaced with an empty one;
//   - its rate limit is the scope's, and it is stopped when its share of the
//     request cap could have been spent at that rate;
//   - its trace log lists every request it sent: they are counted against
//     the cap, and any that left the scope is reported.

// nucleiBin is the program name looked up on PATH. Tests replace it.
var nucleiBin = "nuclei"

// NucleiOptions configure a nuclei run.
type NucleiOptions struct {
	// Templates are template files or directories ([scan.nuclei]
	// templates). Empty means the templates nuclei installed for itself.
	Templates []string
	// UserAgent is sent with every request, so the target's logs show the
	// same name as for Spackle's own requests.
	UserAgent string
}

// NucleiResult is what a nuclei run found and what the report says about
// it.
type NucleiResult struct {
	// Available is false when nuclei is not installed.
	Available bool
	// Ran is true when nuclei was started.
	Ran     bool
	Version string
	Leads   []seed.Lead
	Notes   []string
	// Sent is how many requests nuclei's trace log shows.
	Sent int
}

// Status is the one-line seeder note of the run.
func (r NucleiResult) Status() string {
	switch {
	case !r.Available:
		return "not installed"
	case !r.Ran:
		return "not run; the run notes say why"
	}
	return fmt.Sprintf("%d requests", r.Sent)
}

// nucleiMaxResults caps the matches read from one run.
const nucleiMaxResults = 200

// nucleiNotInstalled is the note of a run without nuclei.
var nucleiNotInstalled = "nuclei is not installed, so no nuclei templates (known CVEs, exposed panels, misconfigurations) were run against the target. Install nuclei " + nucleiTested + " and its templates (nuclei -ut) to add them."

// nucleiTested is the version the adapter is tested against: the pin in
// .github/scanners/pins.env.
var nucleiTested = seed.TestedVersions["nuclei"]

// NucleiVersion returns the installed nuclei version, or "" when nuclei is
// missing or its version cannot be read.
func NucleiVersion(ctx context.Context) string {
	path, err := exec.LookPath(nucleiBin)
	if err != nil {
		return ""
	}
	return nucleiVersion(ctx, path)
}

// NucleiInstalled reports whether nuclei is on PATH.
func NucleiInstalled() bool {
	_, err := exec.LookPath(nucleiBin)
	return err == nil
}

var nucleiVersionPattern = regexp.MustCompile(`v?(\d+\.\d+\.\d+)`)

func nucleiVersion(ctx context.Context, path string) string {
	vctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	cmd := exec.CommandContext(vctx, path, "-version", "-nc") //nolint:gosec // the operator's installed nuclei, found on PATH
	// A process it leaves behind holding the output open must not keep
	// the wait going after the timeout.
	cmd.WaitDelay = 2 * time.Second
	out, _ := cmd.CombinedOutput()
	if m := nucleiVersionPattern.FindSubmatch(out); m != nil {
		return string(m[1])
	}
	return ""
}

// Nuclei runs nuclei against start, which must be the URL the scope gate
// approved, and turns its matches into leads whose evidence is the recorded
// exchange. It never returns an error: what went wrong is in the notes, and
// the rest of the scan goes on.
func Nuclei(ctx context.Context, c *Client, start *url.URL, opts NucleiOptions) NucleiResult {
	path, err := exec.LookPath(nucleiBin)
	if err != nil {
		return NucleiResult{Notes: []string{nucleiNotInstalled}}
	}
	res := NucleiResult{Available: true, Version: nucleiVersion(ctx, path)}
	skip := func(format string, args ...any) NucleiResult {
		res.Notes = append(res.Notes, "nuclei did not run: "+fmt.Sprintf(format, args...))
		return res
	}
	if res.Version != "" && res.Version != nucleiTested {
		res.Notes = append(res.Notes, fmt.Sprintf("nuclei %s is installed; Spackle is tested with %s, and another version may report results it cannot read.", res.Version, nucleiTested))
	}

	scope := c.grant.Scope()
	root := *start
	root.Path, root.RawPath, root.RawQuery, root.Fragment = "/", "", "", ""
	if err := c.grant.Permits(&root, http.MethodGet); err != nil {
		return skip("its templates request paths anywhere on the host, and the scope allows only the path prefixes %s. Widen path_prefixes to / to run it.", strings.Join(scope.PathPrefixes, ", "))
	}

	dirs := opts.Templates
	if len(dirs) == 0 {
		d := nucleiTemplatesDir()
		if st, err := os.Stat(d); err != nil || !st.IsDir() {
			return skip("its templates are not installed (looked in %s). Run nuclei -ut once, or set [scan.nuclei] templates.", d)
		}
		dirs = []string{d}
	}
	sel := selectTemplates(dirs, scope.AllowUnsafeMethods)
	if len(sel.files) == 0 {
		return skip("no template could be run inside the scope. %s", sel.summary())
	}

	rl, rld := nucleiRate(scope.RequestsPerSecond)
	left := c.remaining()
	share := left / 2
	if share < 2*rl {
		return skip("only %d requests of the scope's cap of %d are left, too few to share with it. Raise max_requests in the scope to run it.", left, c.maxRequests)
	}
	work, err := os.MkdirTemp("", "spackle-nuclei-")
	if err != nil {
		return skip("a working directory could not be made: %s", show(err.Error(), 200))
	}
	defer func() { _ = os.RemoveAll(work) }()
	list, cfgFile := filepath.Join(work, "templates.txt"), filepath.Join(work, "config.yaml")
	out, trace := filepath.Join(work, "results.jsonl"), filepath.Join(work, "trace.jsonl")
	if err := os.WriteFile(list, []byte(strings.Join(sel.files, "\n")+"\n"), 0o600); err != nil {
		return skip("the template list could not be written: %s", show(err.Error(), 200))
	}
	// An empty configuration, so nothing in the operator's own nuclei
	// configuration (redirects, a proxy, more targets) applies.
	if err := os.WriteFile(cfgFile, []byte("# written by spackle: nuclei's own configuration is not used\n"), 0o600); err != nil {
		return skip("its configuration could not be written: %s", show(err.Error(), 200))
	}

	reserved := c.reserve(share)
	// nuclei's limiter allows rl requests at once and rl more every rld,
	// so in limit it sends at most rl*(limit/rld + 1) = reserved.
	limit := time.Duration(reserved/rl-1) * rld
	args := nucleiArgs(start.String(), list, cfgFile, out, trace, opts.UserAgent, rl, rld, scope.AllowUnsafeMethods)
	rctx, cancel := context.WithTimeout(ctx, limit)
	defer cancel()
	cmd := exec.CommandContext(rctx, path, args...) //nolint:gosec // the operator's nuclei, with arguments built here from the grant
	var stderr bytes.Buffer
	cmd.Stderr = &limitedBuffer{buf: &stderr, max: 8 << 10}
	cmd.Dir = work
	cmd.WaitDelay = 5 * time.Second
	res.Ran = true
	runErr := cmd.Run()
	stopped := errors.Is(rctx.Err(), context.DeadlineExceeded) && ctx.Err() == nil

	sent, outside := readTrace(trace, c)
	res.Sent = sent
	c.settle(reserved, sent)

	found, dropped, more, readErr := readNucleiResults(out, c)
	res.Leads = found

	note := fmt.Sprintf("nuclei %s ran %d template(s) against %s, without credentials, at most %d request(s) per %s: %d request(s), %d match(es). %s",
		orUnknown(res.Version), len(sel.files), show(start.String(), 200), rl, rld, sent, len(found), sel.summary())
	res.Notes = append(res.Notes, strings.TrimSpace(note))
	if stopped {
		res.Notes = append(res.Notes, fmt.Sprintf("nuclei was stopped after %s, when its share of the request cap (%d of the %d left) could have been sent at the scope's rate. Templates it had not reached were not run; raise max_requests in the scope to give it more.", limit, reserved, left))
	} else if runErr != nil && ctx.Err() == nil {
		res.Notes = append(res.Notes, "nuclei ended with an error: "+show(redacted(runErr.Error()+": "+lastLines(stderr.String(), 3)), 400))
	}
	if len(outside) > 0 {
		res.Notes = append(res.Notes, fmt.Sprintf("nuclei's trace log shows %d request(s) outside the authorized scope (%s). This should not happen: report it as a Spackle bug.", len(outside), strings.Join(outside, ", ")))
	}
	if dropped > 0 {
		res.Notes = append(res.Notes, fmt.Sprintf("%d nuclei match(es) were left out because they were at a URL outside the authorized scope.", dropped))
	}
	if more {
		res.Notes = append(res.Notes, fmt.Sprintf("nuclei reported more than %d matches; only the first %d were read.", nucleiMaxResults, nucleiMaxResults))
	}
	if readErr != nil {
		res.Notes = append(res.Notes, "nuclei's results could not be read in full: "+show(readErr.Error(), 200))
	}
	return res
}

func orUnknown(v string) string {
	if v == "" {
		return "(unknown version)"
	}
	return v
}

// nucleiArgs builds nuclei's command line. Every flag that could send a
// request somewhere other than the target is off.
func nucleiArgs(target, list, cfgFile, out, trace, userAgent string, rl int, rld time.Duration, unsafe bool) []string {
	args := []string{
		"-config", cfgFile,
		"-u", target,
		"-t", list,
		"-pt", "http", // HTTP templates only: no DNS, TCP, headless, code or file
		"-ni",         // no interactsh: no out-of-band server is contacted
		"-dr",         // no redirect is followed, to another host or the same
		"-duc",        // no update check
		"-es", "info", // no informational templates
		"-etags", strings.Join(nucleiExcludedTags(unsafe), ","),
		"-rl", strconv.Itoa(rl), "-rld", rld.String(),
		"-retries", "0", "-timeout", "10",
		"-jsonl", "-o", out, "-ot", "-tlog", trace,
		"-silent", "-nc",
	}
	if userAgent != "" {
		args = append(args, "-H", "User-Agent: "+userAgent)
	}
	return args
}

// nucleiExcludedTags are the template tags left out. Denial of service is
// never run; intrusive and fuzzing templates only when the scope allows
// methods that change state.
func nucleiExcludedTags(unsafe bool) []string {
	if unsafe {
		return []string{"dos"}
	}
	return []string{"dos", "fuzz", "intrusive"}
}

// nucleiRate turns the scope's requests per second into nuclei's limit: rl
// requests per rld.
func nucleiRate(rps float64) (int, time.Duration) {
	if rps >= 1 {
		return int(math.Floor(rps)), time.Second
	}
	if !(rps > 0) { //nolint:staticcheck // NaN is refused too
		return 1, time.Hour
	}
	return 1, time.Duration(math.Ceil(1/rps)) * time.Second
}

// nucleiTemplatesDir is where nuclei installs its templates: the directory
// its own configuration names, or ~/nuclei-templates.
func nucleiTemplatesDir() string {
	if dir, err := os.UserConfigDir(); err == nil {
		raw, err := os.ReadFile(filepath.Join(dir, "nuclei", ".templates-config.json")) //nolint:gosec // nuclei's own configuration file
		if err == nil {
			var cfg struct {
				Dir string `json:"nuclei-templates-directory"`
			}
			if json.Unmarshal(raw, &cfg) == nil && cfg.Dir != "" {
				return cfg.Dir
			}
		}
	}
	home, _ := os.UserHomeDir()
	return filepath.Join(home, "nuclei-templates")
}

// templateSelection is the outcome of reading the templates.
type templateSelection struct {
	files []string
	// left counts the templates left out, by reason.
	unsafeMethod, otherHost, notHTTP, unreadable int
}

func (s templateSelection) summary() string {
	var parts []string
	add := func(n int, what string) {
		if n > 0 {
			parts = append(parts, fmt.Sprintf("%d %s", n, what))
		}
	}
	add(s.unsafeMethod, "send a method the scope does not allow")
	add(s.otherHost, "address a host other than the target")
	add(s.notHTTP, "use another protocol, a flow or a self-contained request")
	add(s.unreadable, "could not be read")
	if len(parts) == 0 {
		return ""
	}
	return "Templates left out: " + strings.Join(parts, ", ") + "."
}

// maxTemplateSize caps the size of a template file that is read.
const maxTemplateSize = 1 << 20

// selectTemplates reads every template under dirs and keeps those nuclei
// may run inside the scope.
func selectTemplates(dirs []string, unsafe bool) templateSelection {
	var sel templateSelection
	seen := map[string]bool{}
	visit := func(p string) {
		ext := strings.ToLower(filepath.Ext(p))
		if (ext != ".yaml" && ext != ".yml") || seen[p] {
			return
		}
		seen[p] = true
		st, err := os.Stat(p)
		if err != nil || st.Size() > maxTemplateSize {
			sel.unreadable++
			return
		}
		raw, err := os.ReadFile(p) //nolint:gosec // a template file the operator configured or nuclei installed
		if err != nil {
			sel.unreadable++
			return
		}
		switch templateVerdict(raw, unsafe) {
		case verdictRun:
			sel.files = append(sel.files, p)
		case verdictUnsafeMethod:
			sel.unsafeMethod++
		case verdictOtherHost:
			sel.otherHost++
		case verdictNotHTTP:
			sel.notHTTP++
		case verdictUnreadable:
			sel.unreadable++
		case verdictNotTemplate:
		}
	}
	for _, d := range dirs {
		st, err := os.Stat(d)
		if err != nil {
			sel.unreadable++
			continue
		}
		if !st.IsDir() {
			visit(d)
			continue
		}
		_ = filepath.WalkDir(d, func(p string, e fs.DirEntry, err error) error {
			if err != nil {
				// An unreadable entry is counted and the walk goes on.
				sel.unreadable++
				return nil //nolint:nilerr // one unreadable directory does not stop the others
			}
			if e.IsDir() {
				// .github and the like hold no templates; profiles hold
				// nuclei configurations, and workflows run other templates.
				if p != d && (strings.HasPrefix(e.Name(), ".") || e.Name() == "profiles" || e.Name() == "workflows") {
					return filepath.SkipDir
				}
				return nil
			}
			visit(p)
			return nil
		})
	}
	slices.Sort(sel.files)
	return sel
}

type verdict int

const (
	verdictRun verdict = iota
	verdictUnsafeMethod
	verdictOtherHost
	verdictNotHTTP
	verdictUnreadable
	verdictNotTemplate
)

// nucleiTemplate is the part of a template that says what it sends.
type nucleiTemplate struct {
	ID            string         `yaml:"id"`
	Info          map[string]any `yaml:"info"`
	SelfContained bool           `yaml:"self-contained"`
	Flow          string         `yaml:"flow"`
	HTTP          []httpRequest  `yaml:"http"`
	Requests      []httpRequest  `yaml:"requests"` // the older name of http
	Workflows     any            `yaml:"workflows"`
	// Every other protocol. A template that has one is not run.
	DNS        any `yaml:"dns"`
	TCP        any `yaml:"tcp"`
	Network    any `yaml:"network"`
	File       any `yaml:"file"`
	Headless   any `yaml:"headless"`
	Code       any `yaml:"code"`
	Javascript any `yaml:"javascript"`
	SSL        any `yaml:"ssl"`
	Websocket  any `yaml:"websocket"`
	Whois      any `yaml:"whois"`
}

type httpRequest struct {
	Method  string   `yaml:"method"`
	Path    []string `yaml:"path"`
	Raw     []string `yaml:"raw"`
	Fuzzing any      `yaml:"fuzzing"`
}

// safeMethods never change state; the scope allows them always.
var safeMethods = []string{http.MethodGet, http.MethodHead, http.MethodOptions}

// stateMethods are allowed when the scope sets allow_unsafe_methods.
var stateMethods = []string{http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete}

// templateVerdict decides whether a template may run inside the scope.
func templateVerdict(raw []byte, unsafe bool) verdict {
	var t nucleiTemplate
	if err := yaml.Unmarshal(raw, &t); err != nil {
		return verdictUnreadable
	}
	if t.ID == "" || t.Info == nil || t.Workflows != nil {
		return verdictNotTemplate
	}
	reqs := append(slices.Clone(t.HTTP), t.Requests...)
	other := t.DNS != nil || t.TCP != nil || t.Network != nil || t.File != nil || t.Headless != nil ||
		t.Code != nil || t.Javascript != nil || t.SSL != nil || t.Websocket != nil || t.Whois != nil
	if len(reqs) == 0 || other || t.SelfContained || t.Flow != "" {
		return verdictNotHTTP
	}
	methodOK := func(m string) bool {
		return slices.Contains(safeMethods, m) || (unsafe && slices.Contains(stateMethods, m))
	}
	worst := verdictRun
	for _, r := range reqs {
		if r.Fuzzing != nil {
			return verdictNotHTTP
		}
		if len(r.Path) == 0 && len(r.Raw) == 0 {
			return verdictUnreadable
		}
		if len(r.Path) > 0 {
			m := strings.ToUpper(strings.TrimSpace(r.Method))
			if m == "" {
				m = http.MethodGet
			}
			for _, p := range r.Path {
				if !strings.HasPrefix(p, "{{BaseURL}}") && !strings.HasPrefix(p, "{{RootURL}}") {
					return verdictOtherHost
				}
			}
			if !methodOK(m) {
				worst = verdictUnsafeMethod
			}
		}
		for _, rr := range r.Raw {
			m, ok := rawTarget(rr)
			if !ok {
				return verdictOtherHost
			}
			if !methodOK(m) {
				worst = verdictUnsafeMethod
			}
		}
	}
	return worst
}

// rawHost is the Host header of a raw request that addresses the target:
// {{Hostname}}, or {{Host}} with or without {{Port}}.
var rawHost = regexp.MustCompile(`^(\{\{Hostname\}\}|\{\{Host\}\}(:\{\{Port\}\})?)$`)

// rawTarget reads the request line and Host header of a raw request. It
// returns the method, and false when the request may go to another host:
// an absolute request target, a Host other than the target's, or an @Host
// annotation, which sends the request elsewhere.
func rawTarget(raw string) (string, bool) {
	lines := strings.Split(strings.ReplaceAll(raw, "\r\n", "\n"), "\n")
	i := 0
	for i < len(lines) && strings.TrimSpace(lines[i]) == "" {
		i++
	}
	if i < len(lines) && strings.HasPrefix(strings.TrimSpace(lines[i]), "@") {
		// Annotations (@timeout, @Host) come before the request line.
		for i < len(lines) && strings.HasPrefix(strings.TrimSpace(lines[i]), "@") {
			if strings.HasPrefix(strings.ToLower(strings.TrimSpace(lines[i])), "@host") {
				return "", false
			}
			i++
		}
	}
	if i >= len(lines) {
		return "", false
	}
	f := strings.Fields(lines[i])
	if len(f) < 2 || !strings.HasPrefix(f[1], "/") {
		return "", false
	}
	host := false
	for _, l := range lines[i+1:] {
		if strings.TrimSpace(l) == "" {
			break
		}
		name, value, ok := strings.Cut(l, ":")
		if ok && strings.EqualFold(strings.TrimSpace(name), "host") {
			if !rawHost.MatchString(strings.TrimSpace(value)) {
				return "", false
			}
			host = true
		}
	}
	return strings.ToUpper(f[0]), host
}

// traceLine is one line of nuclei's trace log: one request it sent.
type traceLine struct {
	Input   string `json:"input"`
	Address string `json:"address"`
}

// readTrace counts the requests in nuclei's trace log and names those
// outside the scope.
func readTrace(path string, c *Client) (int, []string) {
	f, err := os.Open(path) //nolint:gosec // a file in Spackle's own working directory
	if err != nil {
		return 0, nil
	}
	defer func() { _ = f.Close() }()
	sent := 0
	var outside []string
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	for sc.Scan() {
		var l traceLine
		if json.Unmarshal(sc.Bytes(), &l) != nil {
			continue
		}
		sent++
		u, err := url.Parse(l.Input)
		if err != nil || c.grant.Permits(u, http.MethodGet) != nil {
			if len(outside) < 5 {
				outside = append(outside, show(redacted(l.Input), 120))
			}
		}
	}
	return sent, outside
}

// nucleiResult is one match in nuclei's JSONL output.
type nucleiResult struct {
	TemplateID string `json:"template-id"`
	Info       struct {
		Name           string   `json:"name"`
		Description    string   `json:"description"`
		Remediation    string   `json:"remediation"`
		Severity       string   `json:"severity"`
		Tags           []string `json:"tags"`
		Classification struct {
			CVE stringList `json:"cve-id"`
			CWE stringList `json:"cwe-id"`
		} `json:"classification"`
	} `json:"info"`
	MatcherName string   `json:"matcher-name"`
	MatchedAt   string   `json:"matched-at"`
	Extracted   []string `json:"extracted-results"`
	Request     string   `json:"request"`
	Response    string   `json:"response"`
}

// stringList reads a JSON string, list of strings or null.
type stringList []string

func (s *stringList) UnmarshalJSON(b []byte) error {
	var one string
	if json.Unmarshal(b, &one) == nil {
		if one != "" {
			*s = stringList{one}
		}
		return nil
	}
	var many []string
	if err := json.Unmarshal(b, &many); err != nil {
		return nil //nolint:nilerr // an unexpected shape is read as empty
	}
	*s = many
	return nil
}

// readNucleiResults turns nuclei's matches into leads, recording each
// match's request and response as an exchange. It returns the leads, how
// many matches were outside the scope, and whether there were more than
// nucleiMaxResults.
func readNucleiResults(path string, c *Client) ([]seed.Lead, int, bool, error) {
	f, err := os.Open(path) //nolint:gosec // a file in Spackle's own working directory
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, 0, false, nil // no match writes no file
		}
		return nil, 0, false, err
	}
	defer func() { _ = f.Close() }()
	var leads []seed.Lead
	dropped := 0
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64<<10), 8<<20)
	for sc.Scan() {
		var r nucleiResult
		if json.Unmarshal(sc.Bytes(), &r) != nil || r.TemplateID == "" {
			continue
		}
		if len(leads) == nucleiMaxResults {
			return leads, dropped, true, nil
		}
		u, err := url.Parse(r.MatchedAt)
		if err != nil || c.grant.Permits(u, http.MethodGet) != nil {
			dropped++
			continue
		}
		ex := c.recordNuclei(r, u)
		leads = append(leads, nucleiLead(r, ex))
	}
	return leads, dropped, false, sc.Err()
}

// recordNuclei stores a match's request and response as an exchange, with
// the same redaction as the Client's own.
func (c *Client) recordNuclei(r nucleiResult, u *url.URL) Exchange {
	method, reqHeaders, reqBody := parseRawRequest(r.Request)
	status, respHeaders, respBody := parseRawResponse(r.Response)
	respHeaders, respBody = c.scrubbed(respHeaders, respBody)
	h := hop{url: u, ex: Exchange{
		Method:      method,
		URL:         redacted(c.hide(u.String())),
		ReqHeaders:  maskRequestHeaders(reqHeaders),
		ReqBody:     storable([]byte(c.hide(reqBody)), maxReqStored),
		Status:      status,
		RespHeaders: maskResponseHeaders(respHeaders),
		RespBody:    storable(respBody, maxRespStored),
		Note:        "sent by nuclei (template " + show(r.TemplateID, 100) + "), not by Spackle's own client; recorded from nuclei's report",
	}}
	c.record(&h)
	return h.ex
}

// parseRawRequest reads the method, headers and body of a raw HTTP request.
func parseRawRequest(raw string) (string, map[string]string, string) {
	head, body, _ := strings.Cut(strings.ReplaceAll(raw, "\r\n", "\n"), "\n\n")
	lines := strings.Split(head, "\n")
	method := http.MethodGet
	if f := strings.Fields(lines[0]); len(f) > 0 {
		method = strings.ToUpper(f[0])
	}
	headers := map[string]string{}
	for _, l := range lines[1:] {
		if name, value, ok := strings.Cut(l, ":"); ok {
			headers[http.CanonicalHeaderKey(strings.TrimSpace(name))] = strings.TrimSpace(value)
		}
	}
	return method, headers, body
}

// parseRawResponse reads the status, headers and body of a raw HTTP
// response. The body is kept byte for byte.
func parseRawResponse(raw string) (int, http.Header, []byte) {
	sep := "\r\n\r\n"
	i := strings.Index(raw, sep)
	if i < 0 {
		sep = "\n\n"
		i = strings.Index(raw, sep)
	}
	head, body := raw, ""
	if i >= 0 {
		head, body = raw[:i], raw[i+len(sep):]
	}
	lines := strings.Split(strings.ReplaceAll(head, "\r\n", "\n"), "\n")
	status := 0
	if f := strings.Fields(lines[0]); len(f) > 1 {
		status, _ = strconv.Atoi(f[1])
	}
	headers := http.Header{}
	for _, l := range lines[1:] {
		if name, value, ok := strings.Cut(l, ":"); ok {
			headers.Add(strings.TrimSpace(name), strings.TrimSpace(value))
		}
	}
	return status, headers, []byte(body)
}

// nucleiClasses maps template tags to finding classes, most specific
// first.
var nucleiClasses = []struct {
	tags  []string
	class string
}{
	{[]string{"xss"}, "xss"},
	{[]string{"sqli"}, "sql-injection"},
	{[]string{"rce", "cmdi"}, "command-injection"},
	{[]string{"ssti"}, "template-injection"},
	{[]string{"lfi", "traversal"}, "path-traversal"},
	{[]string{"ssrf"}, "ssrf"},
	{[]string{"xxe"}, "xxe"},
	{[]string{"redirect"}, "open-redirect"},
	{[]string{"cors"}, "cors-misconfiguration"},
	{[]string{"default-login", "auth-bypass", "unauth"}, "auth-bypass"},
	{[]string{"panel", "login"}, "exposed-admin-interface"},
	{[]string{"listing"}, "directory-listing"},
	{[]string{"debug"}, "debug-enabled"},
	{[]string{"exposure", "backup", "config", "files", "logs", "disclosure"}, "exposed-file"},
	{[]string{"cve"}, "vulnerable-dependency"},
}

func nucleiClass(r nucleiResult) string {
	for _, m := range nucleiClasses {
		for _, t := range r.Info.Tags {
			if slices.Contains(m.tags, strings.ToLower(strings.TrimSpace(t))) {
				return m.class
			}
		}
	}
	if len(r.Info.Classification.CVE) > 0 {
		return "vulnerable-dependency"
	}
	return "information-disclosure"
}

func nucleiSeverity(s string) string {
	switch s = strings.ToLower(strings.TrimSpace(s)); s {
	case "critical", "high", "medium", "low":
		return s
	}
	return "low"
}

// nucleiLead turns a match into a lead. Template text is third-party and
// the extracted values come from the target, so all of it is clipped and
// redacted.
func nucleiLead(r nucleiResult, ex Exchange) seed.Lead {
	name := show(r.Info.Name, 120)
	if name == "" {
		name = show(r.TemplateID, 120)
	}
	detail := show(redacted(strings.TrimSpace(r.Info.Description)), 400)
	where := show(redacted(ex.URL), 200)
	if detail == "" {
		detail = "The nuclei template " + show(r.TemplateID, 100) + " matched."
	}
	detail += " Matched at " + where + "."
	fix := show(redacted(strings.TrimSpace(r.Info.Remediation)), 400)
	if fix == "" {
		fix = "Read the nuclei template " + show(r.TemplateID, 100) + " and its references for what it detects, then update or reconfigure the component it identifies."
	}
	var snippet []string
	if r.MatcherName != "" {
		snippet = append(snippet, "matcher: "+show(r.MatcherName, 80))
	}
	for i, e := range r.Extracted {
		if i == 3 {
			break
		}
		snippet = append(snippet, "extracted: "+show(redacted(e), 120))
	}
	var cwe []string
	for _, w := range r.Info.Classification.CWE {
		if w = strings.ToUpper(strings.TrimSpace(w)); strings.HasPrefix(w, "CWE-") {
			cwe = append(cwe, w)
		}
	}
	var adv []string
	for _, a := range r.Info.Classification.CVE {
		if a = strings.ToUpper(strings.TrimSpace(a)); a != "" {
			adv = append(adv, a)
		}
	}
	return seed.Lead{
		Source:     "nuclei",
		RuleID:     show(r.TemplateID, 120),
		Title:      name,
		Class:      nucleiClass(r),
		Surface:    finding.SurfaceDAST,
		CWE:        cwe,
		Severity:   nucleiSeverity(r.Info.Severity),
		Method:     ex.Method,
		Endpoint:   ex.URL,
		Snippet:    strings.Join(snippet, "; "),
		Detail:     detail,
		Fix:        fix,
		Evidence:   []string{ex.ID},
		Advisories: adv,
	}
}

// limitedBuffer keeps the first max bytes written to it.
type limitedBuffer struct {
	buf *bytes.Buffer
	max int
}

func (b *limitedBuffer) Write(p []byte) (int, error) {
	if room := b.max - b.buf.Len(); room > 0 {
		b.buf.Write(p[:min(len(p), room)])
	}
	return len(p), nil
}

// lastLines returns the last n non-empty lines of s, joined with " / ".
func lastLines(s string, n int) string {
	var keep []string
	for _, l := range strings.Split(strings.TrimSpace(s), "\n") {
		if l = strings.TrimSpace(l); l != "" {
			keep = append(keep, l)
		}
	}
	if len(keep) > n {
		keep = keep[len(keep)-n:]
	}
	return strings.Join(keep, " / ")
}
