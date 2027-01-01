package engine

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/TMHSDigital/spackle/internal/agent"
	"github.com/TMHSDigital/spackle/internal/agent/tools"
	"github.com/TMHSDigital/spackle/internal/authz"
	"github.com/TMHSDigital/spackle/internal/budget"
	"github.com/TMHSDigital/spackle/internal/config"
	"github.com/TMHSDigital/spackle/internal/dast"
	"github.com/TMHSDigital/spackle/internal/finding"
	"github.com/TMHSDigital/spackle/internal/ledger"
	"github.com/TMHSDigital/spackle/internal/llm"
	"github.com/TMHSDigital/spackle/internal/mapper"
	"github.com/TMHSDigital/spackle/internal/posture"
	"github.com/TMHSDigital/spackle/internal/redact"
	"github.com/TMHSDigital/spackle/internal/report"
	"github.com/TMHSDigital/spackle/internal/seed"
	"github.com/TMHSDigital/spackle/internal/target"
	"github.com/TMHSDigital/spackle/internal/textx"
	"github.com/TMHSDigital/spackle/internal/version"
)

// observedClasses are the running-target classes where the recorded
// exchange is itself the demonstration: the marker came back unescaped, the
// redirect pointed off-site, the file's contents were returned. For the
// rest (an SQL error message, for example) the exchange is strong evidence
// that a flaw exists, but the flaw was not exercised, so they are reported
// as reasoned.
var observedClasses = map[string]bool{
	"xss": true, "open-redirect": true, "path-traversal": true, "exposed-file": true,
	"directory-listing": true, "missing-security-header": true, "insecure-cookie": true,
	"cors-misconfiguration": true, "information-disclosure": true,
	// The two exchanges show one identity receiving another's page.
	"broken-access-control": true,
	// The DNS answer, the connection or the login page is the observation.
	"email-authentication": true, "insecure-transport": true, "exposed-admin-interface": true,
	// The banner of the open port, or the version it reports, is the
	// observation.
	"network-exposure": true, "vulnerable-dependency": true,
}

// liveMaxTurns is how many model turns the assessment of one running-target
// finding gets. It is fixed: [budget] max_turns does not apply to it.
const liveMaxTurns = 8

// unauthenticatedNote is recorded in every running-target run whose scope
// configures no credential.
const unauthenticatedNote = "Requests were sent without credentials: no login was performed and no session cookie was kept. Pages and endpoints behind a login were not examined."

// authNote says what the run sent credentials with, by host, header and
// variable name, never by value. A host of the scope without a credential
// is named as unauthenticated.
func authNote(s config.Scope) string {
	if len(s.Auth) == 0 && len(s.Identities) == 0 {
		return unauthenticatedNote
	}
	var b strings.Builder
	with := map[string]bool{}
	for _, a := range s.Auth {
		fmt.Fprintf(&b, "Requests to %s carried the %s header from $%s. ", a.Host, a.Header, a.Env)
		with[a.Host] = true
	}
	for _, id := range s.Identities {
		fmt.Fprintf(&b, "The identity %s logged in to %s with a %s login at %s (user name from $%s, password from $%s). ", id.Name, id.Host, id.Login, id.Path, id.UsernameEnv, id.PasswordEnv)
		with[id.Host] = true
	}
	var without []string
	for _, h := range s.Hosts {
		if !with[h] {
			without = append(without, h)
		}
	}
	if len(without) > 0 {
		fmt.Fprintf(&b, "Requests to %s were sent without credentials, so pages and endpoints behind a login there were not examined. ", strings.Join(without, ", "))
	}
	if len(s.Identities) == 0 {
		b.WriteString("No login was performed and no session cookie was kept, so a session that ended during the run was not renewed.")
		return b.String()
	}
	fmt.Fprintf(&b, "The crawl and the probes ran as %s. A session that ended with status 401 was renewed by logging in again.", s.Identities[0].Name)
	return b.String()
}

// identityLogins reads the user name and password of every
// [[scope.identity]] entry from its environment variables. A variable that
// is unset, or a password too short to be scrubbed safely, is an error
// that names the variable, never a value.
func identityLogins(s config.Scope, scheme string) ([]dast.Login, error) {
	var out []dast.Login
	for _, id := range s.Identities {
		user, pass := os.Getenv(id.UsernameEnv), os.Getenv(id.PasswordEnv)
		switch {
		case user == "":
			return nil, fmt.Errorf("the identity %s takes its user name from the environment variable %s, which is not set or is empty. Set it, or remove the [[scope.identity]] entry", id.Name, id.UsernameEnv)
		case pass == "":
			return nil, fmt.Errorf("the identity %s takes its password from the environment variable %s, which is not set or is empty. Set it, or remove the [[scope.identity]] entry", id.Name, id.PasswordEnv)
		case len(pass) < redact.MinCredential:
			return nil, fmt.Errorf("the password in %s, for the identity %s, is shorter than %d characters. A value that short cannot be hidden reliably in stored evidence and prompts, so it is not sent", id.PasswordEnv, id.Name, redact.MinCredential)
		case strings.ContainsAny(user+pass, "\x00"):
			return nil, fmt.Errorf("the user name or password of the identity %s contains a NUL byte", id.Name)
		}
		out = append(out, dast.Login{Identity: id, Scheme: scheme, Username: user, Password: pass})
	}
	return out, nil
}

// authHeaders reads the value of every [[scope.auth]] entry from its
// environment variable. A variable that is unset, empty or too short to be
// scrubbed safely is an error that names the variable, never a value.
func authHeaders(s config.Scope) ([]dast.AuthHeader, error) {
	var out []dast.AuthHeader
	for _, a := range s.Auth {
		v := os.Getenv(a.Env)
		switch {
		case v == "":
			return nil, fmt.Errorf("the scope sends header %s to %s from the environment variable %s, which is not set or is empty. Set it, or remove the [[scope.auth]] entry", a.Header, a.Host, a.Env)
		case len(v) < redact.MinCredential:
			return nil, fmt.Errorf("the value in %s, for header %s on %s, is shorter than %d characters. A value that short cannot be hidden reliably in stored evidence and prompts, so it is not sent", a.Env, a.Header, a.Host, redact.MinCredential)
		case strings.ContainsAny(v, "\r\n\x00"):
			return nil, fmt.Errorf("the value in %s, for header %s on %s, contains a line break or NUL, which would inject another header. Use a single-line value", a.Env, a.Header, a.Host)
		}
		out = append(out, dast.AuthHeader{Host: a.Host, Name: a.Header, Value: v})
	}
	return out, nil
}

// sourceRoutes maps dir and returns the paths of its HTTP routes, in file
// order. An empty dir means none. The source is read from disk only; it is
// never sent anywhere, and the routes go through the scope gate like every
// other URL of the crawl.
func sourceRoutes(ctx context.Context, cfg config.Config, dir string) ([]string, error) {
	if dir == "" {
		return nil, nil
	}
	st, err := os.Stat(dir)
	if err != nil || !st.IsDir() {
		return nil, fmt.Errorf("--routes-from %q is not a directory that can be read. Give the directory that holds the running application's source", textx.Clip(dir, 200))
	}
	m, err := mapper.Build(ctx, dir, mapper.Options{CacheDir: CacheDir(cfg.StateDir), Walk: walkOptions(cfg)})
	if err != nil {
		return nil, fmt.Errorf("--routes-from: the source in %q could not be mapped: %w", textx.Clip(dir, 200), err)
	}
	var routes []string
	for _, e := range m.Entry {
		// The crawl sends GET: a route the parse shows answers only
		// another method is left out.
		if e.Kind == "http-route" && (e.Method == "" || e.Method == http.MethodGet || e.Method == http.MethodHead) {
			routes = append(routes, e.Detail)
		}
	}
	return routes, nil
}

// runLive scans a running application. The authorized-scope gate comes
// first: nothing is sent, and no run directory is created, until it passes.
func runLive(ctx context.Context, opts Options, tgt target.Target, clock func() time.Time) (_ Result, err error) {
	cfg := opts.Config
	grant, err := authz.Gate(tgt.URL, authz.Options{
		ScopeFile: opts.ScopeFile, Config: cfg.Scope, Yes: opts.Yes,
		Interactive: opts.Interactive, Stdin: opts.Stdin, Stderr: opts.Progress,
	})
	if err != nil {
		if target.KnownForge(tgt.URL.Hostname()) {
			// Most likely a repository address that was not recognized as
			// one, not a wish to probe the forge itself.
			return Result{}, fmt.Errorf("%w: %w. %s is a code hosting site: to scan a repository there, give its clone URL ending in .git", ErrRefused, err, tgt.URL.Hostname())
		}
		return Result{}, fmt.Errorf("%w: %w", ErrRefused, err)
	}
	// A posture scan also queries DNS, which needs the domain in the
	// scope's domains as well as its host in the hosts.
	if tgt.Domain != "" {
		if err := grant.PermitsName(tgt.Domain); err != nil {
			return Result{}, fmt.Errorf("%w: %w", ErrRefused, err)
		}
	}
	if cfg.Offline && !llm.IsLoopbackHost(tgt.URL.Hostname()) {
		return Result{}, fmt.Errorf("%w: %w: %s is not on this machine. Offline mode only allows a running target on localhost", ErrRefused, llm.ErrOffline, tgt.URL.Host)
	}

	auth, err := authHeaders(grant.Scope())
	if err != nil {
		return Result{}, fmt.Errorf("%w: %w", ErrRefused, err)
	}

	logins, err := identityLogins(grant.Scope(), tgt.URL.Scheme)
	if err != nil {
		return Result{}, fmt.Errorf("%w: %w", ErrRefused, err)
	}

	routes, err := sourceRoutes(ctx, cfg, opts.RoutesFrom)
	if err != nil {
		return Result{}, fmt.Errorf("%w: %w", ErrRefused, err)
	}
	var archived []string
	var archiveNotes []string
	if opts.Archive {
		if cfg.Offline {
			return Result{}, fmt.Errorf("%w: --archive asks a public web archive, which offline mode does not allow", ErrRefused)
		}
		urls, aerr := archivedURLs(ctx, opts.archiveHTTP, opts.archiveBase, tgt.URL.Hostname())
		if aerr != nil {
			archiveNotes = append(archiveNotes, "The web archive could not be read: "+textx.Clip(aerr.Error(), 200))
		} else {
			archived = archiveSeeds(urls, tgt.URL, grant)
			routes = append(routes, archived...)
			archiveNotes = append(archiveNotes, fmt.Sprintf("The web archive holds %d URL(s) under %s; %d in-scope path(s) were added to the crawl.", len(urls), tgt.URL.Hostname(), len(archived)))
		}
	}

	// The API description is read from this machine only, never fetched
	// from the target. --api-spec wins over the scope's api_spec.
	specFile := opts.APISpec
	if specFile == "" {
		specFile = grant.Scope().APISpec
	}
	var spec *dast.APISpec
	if specFile != "" {
		if spec, err = dast.ReadAPISpec(specFile); err != nil {
			return Result{}, fmt.Errorf("%w: %w", ErrRefused, err)
		}
	}

	agentic := cfg.Model.Configured()
	if opts.Pentest {
		if !grant.Scope().AllowPentest {
			return Result{}, fmt.Errorf("%w: --pentest sends a model's own attack requests to the target, and the scope does not allow it. Add allow_pentest = true to the --authorize scope file (or the [scope] of a spackle.toml passed with --config) once the authorization covers active penetration testing", ErrRefused)
		}
		if !agentic {
			return Result{}, fmt.Errorf("%w: --pentest needs a model to plan and run its tasks, and none is configured. Set [model] in spackle.toml or pass --model", ErrRefused)
		}
	}
	provs := newProviders(cfg, opts.ProviderFactory)
	var defaultProv llm.Provider
	if agentic {
		if defaultProv, err = preflightModel(provs, config.StageInvestigator); err != nil {
			return Result{}, fmt.Errorf("%w: %w", ErrRefused, err)
		}
		est := estimate(cfg, defaultProv, llm.NewPricer(llm.PricesFromConfig(cfg.Pricing)), 12)
		progressf(opts.Progress, "%s", est.String())
		if err := confirmEstimate(cfg, cfg.ForStage(config.StageInvestigator), est, opts.Confirm); err != nil {
			return Result{}, err
		}
	}

	runID, err := runIDFor(opts.RunID, cfg.StateDir, clock)
	if err != nil {
		return Result{}, err
	}
	r, err := newRun(opts, cfg, runID, clock, provs)
	if err != nil {
		return Result{}, err
	}
	defer r.done(&err)
	led, runDir := r.led, r.runDir

	start := ledger.RunStart{
		Command: ledger.CommandScan,
		Target:  tgt.Display, TargetKind: string(tgt.Kind), Mode: ledger.ModeDeterministic,
		Scope: grant.Summary(), ScopeSource: grant.Source(),
		Isolation: "not used: running-target findings are demonstrated by recorded requests, not by sandboxed code",
	}
	if agentic {
		start.Mode, start.Provider, start.Model = ledger.ModeAgentic, defaultProv.Name(), defaultProv.Model()
	}
	startSeq, err := r.begin(start)
	if err != nil {
		return Result{}, err
	}
	if st := grant.Statement(); st != "" {
		if _, err := led.Append(startSeq, ledger.TypeNote, "Operator's authorization statement: "+textx.Clip(st, 400)); err != nil {
			return Result{}, err
		}
	}

	// The report says which hosts got a credential and which did not: on
	// an application that sits behind a login, what was examined without
	// one is the part an anonymous visitor can reach.
	if _, err := led.Append(startSeq, ledger.TypeNote, authNote(grant.Scope())); err != nil {
		return Result{}, err
	}
	if opts.RoutesFrom != "" {
		note := fmt.Sprintf("%d HTTP route(s) were read from the source in %s and added to the crawl where they are plain GET paths in scope. A route mounted under a prefix the source does not show is requested without it.", len(routes), textx.Clip(opts.RoutesFrom, 200))
		if _, err := led.Append(startSeq, ledger.TypeNote, note); err != nil {
			return Result{}, err
		}
	}
	if spec != nil {
		note := fmt.Sprintf("The API description in %s (%s) was read: %d operation(s). Each was added to the crawl where the scope allows its host, path and method; the counts follow.", textx.Clip(specFile, 200), spec.Format, spec.Found)
		if _, err := led.Append(startSeq, ledger.TypeNote, note); err != nil {
			return Result{}, err
		}
	}

	// Every exchange is stored as evidence the moment it happens, so a run
	// that is interrupted still shows exactly what was sent.
	exDir := report.ExchangesDir(runDir)
	if err := os.MkdirAll(exDir, 0o700); err != nil {
		return Result{}, fmt.Errorf("write evidence: %w", err)
	}
	var recordErr error
	if opts.ApproveAsks {
		if _, err := led.Append(startSeq, ledger.TypeScopeRule, ledger.RuleDecision{
			Action: config.RuleAsk, Decision: "approved", By: "--approve-asks", Reason: "every ask rule of the scope is approved for this run",
		}); err != nil {
			return Result{}, err
		}
	}
	client, err := dast.NewClient(grant, dast.ClientOptions{
		Ask:         askOperator(opts),
		ApproveAsks: opts.ApproveAsks,
		OnRule: func(d ledger.RuleDecision) {
			if _, aerr := led.Append(startSeq, ledger.TypeScopeRule, d); aerr != nil && recordErr == nil {
				recordErr = aerr
			}
		},
		UserAgent: "spackle/" + version.Version + " (authorized security testing)",
		Auth:      auth,
		HTTP:      opts.httpClient,
		OnRecord: func(ex dast.Exchange) {
			b, merr := json.MarshalIndent(ex, "", "  ")
			if merr == nil {
				merr = os.WriteFile(filepath.Join(exDir, ex.ID+".json"), append(b, '\n'), 0o600)
			}
			if merr == nil {
				_, merr = led.Append(startSeq, ledger.TypeHTTPExchange, ledger.HTTPExchange{
					ID: ex.ID, Method: ex.Method, URL: ex.URL, Status: ex.Status, Note: ex.Note, Ref: report.ExchangeRef(ex.ID),
				})
			}
			if merr != nil && recordErr == nil {
				recordErr = merr
			}
		},
	})
	if err != nil {
		return Result{}, err
	}

	// Each identity logs in before anything else is sent. A login that
	// fails ends the run: a scan that was asked to compare users and ran
	// as nobody would report an application as safe that it never saw.
	for _, l := range logins {
		r.say("Logging in as %s", l.Identity.Name)
		if lerr := client.Login(ctx, l); lerr != nil {
			if recordErr != nil {
				return Result{}, fmt.Errorf("write evidence: %w", recordErr)
			}
			return Result{}, lerr
		}
	}

	r.say("Probing %s within the authorized scope (%s)", tgt.Display, grant.Summary())
	baseStart := tgt.URL
	if opts.postureHTTPS != "" {
		if u, perr := url.Parse(opts.postureHTTPS); perr == nil {
			baseStart = u
		}
	}
	discovered, crawlNotes, shots := browserCrawl(ctx, cfg, client, baseStart, runDir, opts.Progress)
	shotByPath := shotsByPath(shots)
	if recordErr != nil {
		return Result{}, fmt.Errorf("write evidence: %w", recordErr)
	}
	base, err := dast.Baseline(ctx, client, baseStart, dast.Options{Seeds: routes, Spec: spec, Discovered: discovered, Now: clock})
	base.Notes = append(crawlNotes, base.Notes...)
	if err != nil && tgt.Domain != "" && ctx.Err() == nil {
		// A domain whose website cannot be reached (or whose certificate
		// fails) still has DNS records to check; the posture checks say
		// what is wrong with the website.
		base = dast.Result{Notes: []string{"The website baseline did not run: " + textx.Clip(err.Error(), 300)}}
		err = nil
	}
	if err != nil {
		if ctx.Err() != nil {
			return Result{}, fmt.Errorf("the probe of the target was interrupted: %w", err)
		}
		advice := ". Check that it is running and reachable from this machine"
		if strings.Contains(err.Error(), "running and reachable") {
			advice = ""
		}
		return Result{}, fmt.Errorf("the target could not be probed: %w%s", textx.TrimSuffixPeriod(err), advice)
	}
	if recordErr != nil {
		return Result{}, fmt.Errorf("write evidence: %w", recordErr)
	}
	mapSeq, err := led.Append(startSeq, ledger.TypeMap, ledger.MapSummary{Endpoints: len(base.Endpoints)})
	if err != nil {
		return Result{}, err
	}
	if len(archived) > 0 {
		// An archived path counts as alive when a request for it was
		// answered with a page or a redirect, not a 404.
		alive := 0
		seen := map[string]bool{}
		for _, ex := range client.Exchanges() {
			u, perr := url.Parse(ex.URL)
			if perr != nil || seen[u.EscapedPath()] || !slices.Contains(archived, u.EscapedPath()) {
				continue
			}
			if ex.Status >= 200 && ex.Status < 400 {
				seen[u.EscapedPath()] = true
				alive++
			}
		}
		archiveNotes = append(archiveNotes, fmt.Sprintf("%d of the archived paths still respond today.", alive))
	}
	var docLeads []seed.Lead
	if opts.Documents {
		var docNotes []string
		docLeads, docNotes = documentLeads(ctx, client, base.Documents)
		archiveNotes = append(archiveNotes, docNotes...)
	}
	if len(base.Coverage) > 0 {
		if _, err := led.Append(mapSeq, ledger.TypeCoverage, ledger.Coverage{Endpoints: base.Coverage}); err != nil {
			return Result{}, err
		}
	}
	for _, n := range append(base.Notes, archiveNotes...) {
		if _, err := led.Append(mapSeq, ledger.TypeNote, n); err != nil {
			return Result{}, err
		}
	}
	if opts.Documents {
		if _, err := led.Append(mapSeq, ledger.TypeSeeder, ledger.SeederStatus{Name: "documents", Available: true, Leads: len(docLeads)}); err != nil {
			return Result{}, err
		}
	}
	baseNote := fmt.Sprintf("%d requests, %d endpoints", client.Requests(), len(base.Endpoints))
	if pb := client.PushBack(); pb.Stopped != "" {
		baseNote += "; stopped: the target pushed back"
	} else if pb.Throttled > 0 {
		baseNote += fmt.Sprintf("; %d throttled", pb.Throttled)
	}
	if _, err := led.Append(mapSeq, ledger.TypeSeeder, ledger.SeederStatus{Name: "dast-baseline", Available: true, Leads: len(base.Leads), Note: baseNote}); err != nil {
		return Result{}, err
	}

	leads := base.Leads
	for i := range leads {
		leads[i].Source = "dast-baseline"
		leads[i].Finalize()
	}
	nucleiLeads, err := r.runNuclei(ctx, cfg, client, baseStart, mapSeq)
	if err != nil {
		return Result{}, err
	}
	if recordErr != nil {
		return Result{}, fmt.Errorf("write evidence: %w", recordErr)
	}
	leads = append(leads, nucleiLeads...)
	for i := range docLeads {
		docLeads[i].Finalize()
	}
	leads = append(leads, docLeads...)
	if tgt.Domain != "" {
		pl, err := r.runPosture(ctx, opts, tgt, grant, client, led, mapSeq, clock)
		if err != nil {
			return Result{}, err
		}
		leads = append(leads, pl...)
	}
	leads = seed.Sort(seed.Unique(leads))

	var findings []finding.Finding
	parent := map[string]int64{}
	for _, l := range leads {
		seq, err := led.Append(mapSeq, ledger.TypeLead, l)
		if err != nil {
			return Result{}, err
		}
		f := liveFinding(l)
		attachShot(&f, shotByPath)
		if ok, aerr := acceptFinding(led, seq, &f, ledger.RejectDAST, l.ID); aerr != nil {
			return Result{}, aerr
		} else if !ok {
			continue
		}
		parent[f.ID] = seq
		findings = append(findings, f)
	}
	findings = finding.Rank(finding.Dedup(findings))

	outcome := ledger.OutcomeCompleted
	if agentic && len(findings) > 0 {
		findings, outcome, err = r.assessLive(ctx, findings, parent, mapSeq, client, tgt)
		if err != nil {
			return Result{}, err
		}
		if recordErr != nil {
			return Result{}, fmt.Errorf("write evidence: %w", recordErr)
		}
	}

	if opts.Pentest {
		if r.budget == nil {
			// The baseline found nothing, so nothing was assessed and
			// the model stages have not started yet.
			if err := r.startAgents(); err != nil {
				return Result{}, err
			}
		}
		pf, pparent, pOutcome, perr := r.pentest(ctx, tgt, client, base, findings, mapSeq)
		if perr != nil {
			return Result{}, perr
		}
		if recordErr != nil {
			return Result{}, fmt.Errorf("write evidence: %w", recordErr)
		}
		for id, seq := range pparent {
			parent[id] = seq
		}
		findings = append(findings, pf...)
		shareDetails(findings)
		if pOutcome != ledger.OutcomeCompleted && outcome == ledger.OutcomeCompleted {
			outcome = pOutcome
		}
	}
	findings = finding.Rank(finding.Dedup(findings))
	if err := r.recordFindings(mapSeq, findings, parent); err != nil {
		return Result{}, err
	}
	return r.end(startSeq, outcome)
}

// runNuclei runs nuclei against the start URL, when it is installed and
// [scan] scanners allows it, and records its status and notes.
func (r *runner) runNuclei(ctx context.Context, cfg config.Config, client *dast.Client, start *url.URL, mapSeq int64) ([]seed.Lead, error) {
	if cfg.Scan.Scanners != nil && !slices.Contains(cfg.Scan.Scanners, "nuclei") {
		_, err := r.led.Append(mapSeq, ledger.TypeSeeder, ledger.SeederStatus{Name: "nuclei", Available: dast.NucleiInstalled(), Note: DisabledScannerNote})
		return nil, err
	}
	if cfg.Offline {
		// nuclei is another program: offline mode does not start one that
		// Spackle's loopback-only dialer cannot hold.
		_, err := r.led.Append(mapSeq, ledger.TypeSeeder, ledger.SeederStatus{Name: "nuclei", Available: dast.NucleiInstalled(), Note: "not run: offline mode"})
		return nil, err
	}
	if client.AtCap() {
		why := "not run: the request cap was reached"
		if client.PushBack().Stopped != "" {
			why = "not run: the target pushed back and the scan stopped"
		}
		_, err := r.led.Append(mapSeq, ledger.TypeSeeder, ledger.SeederStatus{Name: "nuclei", Available: dast.NucleiInstalled(), Note: why})
		return nil, err
	}
	if dast.NucleiInstalled() {
		r.say("Running nuclei templates against %s", start.Redacted())
	}
	res := dast.Nuclei(ctx, client, start, dast.NucleiOptions{
		Templates: cfg.Scan.Nuclei.Templates,
		UserAgent: "spackle/" + version.Version + " (authorized security testing)",
	})
	for _, n := range res.Notes {
		if _, err := r.led.Append(mapSeq, ledger.TypeNote, n); err != nil {
			return nil, err
		}
	}
	if _, err := r.led.Append(mapSeq, ledger.TypeSeeder, ledger.SeederStatus{Name: "nuclei", Available: res.Available, Leads: len(res.Leads), Note: res.Status(), Version: res.Version}); err != nil {
		return nil, err
	}
	for i := range res.Leads {
		res.Leads[i].Finalize()
	}
	return res.Leads, nil
}

// liveFinding turns a probe lead into a finding whose proof is the
// recorded exchange.
func liveFinding(l seed.Lead) finding.Finding {
	f := FromLead(l, "")
	var refs []string
	kind := "http-sequence"
	for _, id := range l.Evidence {
		if strings.HasPrefix(id, "D-") {
			refs = append(refs, report.DNSRef(id))
			kind = "dns-query"
			continue
		}
		if strings.HasPrefix(id, "N-") {
			refs = append(refs, report.NetRef(id))
			kind = "tcp-banner"
			continue
		}
		refs = append(refs, report.ExchangeRef(id))
	}
	f.Flaw.Flow = nil // a probe lead has no source line; the exchange is the evidence
	ids := strings.Join(l.Evidence, ", ")
	switch {
	case len(refs) > 0 && observedClasses[l.Class]:
		f.Proof = finding.Proof{
			Status: finding.ProofDemonstrated, Kind: kind, Artifacts: refs, Result: l.Snippet,
			Summary: "The behavior was observed in the recorded exchange(s) " + ids + ".",
		}
		if f.Proof.Result == "" {
			f.Proof.Result = "See the recorded exchange(s) " + ids + "."
		}
		f.Confidence = finding.Confidence{Level: finding.ConfidenceDemonstrated, Reason: "Observed directly: the recorded request and response show it. Impact beyond what the exchange shows was not exercised."}
	case len(refs) > 0:
		f.Proof = finding.Proof{
			Status: finding.ProofReasoned, Kind: kind, Artifacts: refs, Result: l.Snippet,
			Reason: "The recorded exchange(s) " + ids + " show the symptom. The flaw itself was not exercised, to stay non-destructive.",
		}
		f.Confidence = finding.Confidence{Level: finding.ConfidenceHigh, Reason: "The response changed in the way this flaw causes. Exploitation was not attempted."}
	default:
		f.Proof = finding.Proof{Status: finding.ProofNotRun, Reason: "The probe reported this without a recorded exchange."}
	}
	return f
}

// assessLive has a model confirm and explain each running-target finding,
// with a scope-bound http_request tool for follow-up requests.
func (r *runner) assessLive(ctx context.Context, findings []finding.Finding, parent map[string]int64, mapSeq int64, client *dast.Client, tgt target.Target) ([]finding.Finding, string, error) {
	if err := r.startAgents(); err != nil {
		return nil, "", err
	}
	bud, sealer := r.budget, r.sealer
	run, err := r.runnerFor(config.StageInvestigator)
	if err != nil {
		return nil, "", err
	}
	run.MaxTurns = liveMaxTurns
	known := func(id string) bool { _, ok := client.Exchange(id); return ok }

	st := capState{outcome: ledger.OutcomeCompleted}
	notAssessed := func(rest []finding.Finding) []string {
		var out []string
		for _, f := range rest {
			out = append(out, "Not assessed by a model: "+f.Title+" ("+f.Location.String()+")")
		}
		return out
	}
	requestCap := fmt.Sprintf("request cap reached: all %d requests the scope allows for this run have been sent. Raise max_requests in the scope to assess the rest", client.MaxRequests())
	// interrupt ends the assessment at finding i. The probe findings are
	// complete, so they are kept and the rest listed as not assessed.
	interrupt := func(i int) { st.interrupt(r.say, notAssessed(findings[i:])...) }
	for i := range findings {
		if ctx.Err() != nil {
			interrupt(i)
			break
		}
		f := findings[i]
		if client.AtCap() {
			// No request is left to probe this finding or any after it.
			st.exhaust(requestCap, notAssessed(findings[i:])...)
			break
		}
		if berr := bud.Check(); berr != nil {
			st.exhaust(berr.Error(), notAssessed(findings[i:])...)
			break
		}
		r.say("Assessing %d/%d: %s", i+1, len(findings), f.Title)
		var text strings.Builder
		for _, ref := range f.Proof.Artifacts {
			id := strings.TrimSuffix(filepath.Base(ref), ".json")
			if ex, ok := client.Exchange(id); ok {
				b, _ := json.MarshalIndent(ex, "", " ")
				text.Write(b)
				text.WriteByte('\n')
			}
		}
		reg := tools.NewNetworkRegistry(sealer)
		reg.Add(dast.HTTPTool(client, tgt.URL))
		refusedBefore := client.CapRefusals()
		rev, aerr := agent.InvestigateEndpoint(ctx, run, parent[f.ID], sealer, reg, f, text.String(), known)
		if aerr != nil {
			if errors.Is(aerr, budget.ErrExhausted) || errors.Is(aerr, dast.ErrRequestCap) {
				st.exhaust(aerr.Error(), notAssessed(findings[i:])...)
				break
			}
			if ctx.Err() != nil {
				interrupt(i)
				break
			}
			if _, err := r.led.Append(parent[f.ID], ledger.TypeReject, ledger.Reject{Stage: config.StageInvestigator, Intent: f.ID, Reason: "the assessment failed: " + textx.Clip(aerr.Error(), 300)}); err != nil {
				return nil, "", err
			}
			continue
		}
		// The request tool tells the model that the cap is reached and
		// hands no error back here, so the client is asked instead.
		cutShort := client.CapRefusals() > refusedBefore
		switch {
		case cutShort && !rev.Confirmed:
			// The model ran out of requests while it assessed this
			// finding. What it concluded without them is not a verdict:
			// the finding keeps its standing and is listed as not assessed.
			st.exhaust(requestCap, notAssessed(findings[i:i+1])...)
		case rev.Rejected != "":
			if _, err := r.led.Append(parent[f.ID], ledger.TypeReject, ledger.Reject{Stage: config.StageInvestigator, Intent: f.ID, Reason: rev.Rejected}); err != nil {
				return nil, "", err
			}
		case rev.Confirmed:
			findings[i] = rev.Finding
			if _, err := r.led.Append(parent[f.ID], ledger.TypeVerdict, ledger.Verdict{FindingID: f.ID, Stage: config.StageInvestigator, Outcome: ledger.VerdictConfirmed, Reason: rev.Reason}); err != nil {
				return nil, "", err
			}
		default:
			findings[i].Status = finding.StatusDismissed
			findings[i].DismissReason = "Assessed against the running target and not confirmed: " + rev.Reason
			if _, err := r.led.Append(parent[f.ID], ledger.TypeVerdict, ledger.Verdict{FindingID: f.ID, Stage: config.StageInvestigator, Outcome: ledger.VerdictDismissed, Reason: rev.Reason}); err != nil {
				return nil, "", err
			}
		}
	}
	if len(st.skipped) > 0 {
		if _, err := r.led.Append(mapSeq, ledger.TypeBudgetSkip, ledger.BudgetSkip{Cap: st.capNote, Skipped: st.skipped}); err != nil {
			return nil, "", err
		}
	}
	return findings, st.outcome, nil
}

// runPosture runs the posture checks of a domain target on the scan's
// client, records every DNS query as evidence, and returns the leads.
func (r *runner) runPosture(ctx context.Context, opts Options, tgt target.Target, grant *authz.Grant, client *dast.Client, led *ledger.Writer, mapSeq int64, clock func() time.Time) ([]seed.Lead, error) {
	dnsDir := report.DNSDir(r.runDir)
	if err := os.MkdirAll(dnsDir, 0o700); err != nil {
		return nil, fmt.Errorf("write evidence: %w", err)
	}
	r.say("Checking the email records and website security of %s", tgt.Domain)
	res, err := posture.Check(ctx, posture.Options{Domain: tgt.Domain, Grant: grant, Client: client, Resolver: opts.Resolver, Now: clock,
		HTTPS: opts.postureHTTPS, HTTP: opts.postureHTTP,
		Record: func(q posture.Query) error {
			b, err := json.MarshalIndent(q, "", "  ")
			if err != nil {
				return err
			}
			if err := os.WriteFile(filepath.Join(dnsDir, q.ID+".json"), append(b, '\n'), 0o600); err != nil {
				return err
			}
			answer := strings.Join(q.Answer, " | ")
			if q.Error != "" {
				answer = "error: " + q.Error
			} else if answer == "" {
				answer = "no record"
			}
			_, err = led.Append(mapSeq, ledger.TypeNote, fmt.Sprintf("DNS %s %s %s: %s (%s)", q.ID, q.Type, q.Name, textx.Clip(answer, 300), report.DNSRef(q.ID)))
			return err
		}})
	if err != nil {
		if ctx.Err() != nil {
			return nil, fmt.Errorf("the posture checks were interrupted: %w", err)
		}
		return nil, fmt.Errorf("the posture checks failed: %w", err)
	}
	for _, n := range res.Notes {
		if _, err := led.Append(mapSeq, ledger.TypeNote, n); err != nil {
			return nil, err
		}
	}
	if _, err := led.Append(mapSeq, ledger.TypeSeeder, ledger.SeederStatus{Name: posture.Source, Available: true, Leads: len(res.Leads),
		Note: fmt.Sprintf("%d DNS queries", len(res.Queries))}); err != nil {
		return nil, err
	}
	for i := range res.Leads {
		res.Leads[i].Finalize()
	}
	return res.Leads, nil
}
