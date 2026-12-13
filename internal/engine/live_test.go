package engine

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/TMHSDigital/spackle/internal/authz"
	"github.com/TMHSDigital/spackle/internal/config"
	"github.com/TMHSDigital/spackle/internal/finding"
	"github.com/TMHSDigital/spackle/internal/ledger"
	"github.com/TMHSDigital/spackle/internal/llm"
)

// flawedApp is a small deliberately flawed web app for live-target tests.
// outside is another server it links and redirects to, which must never be
// contacted.
func flawedApp(t *testing.T, outside string) (*httptest.Server, *atomic.Int32) {
	t.Helper()
	var hits atomic.Int32
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprintf(w, `<html><body><a href="/search?q=hello">search</a> <a href="%s/elsewhere">other site</a> <a href="/go?next=/">go</a></body></html>`, outside)
	})
	mux.HandleFunc("/search", func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprintf(w, "<html><body>Results for %s</body></html>", r.URL.Query().Get("q"))
	})
	mux.HandleFunc("/go", func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		http.Redirect(w, r, r.URL.Query().Get("next"), http.StatusFound)
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv, &hits
}

func outsideServer(t *testing.T) (*httptest.Server, *atomic.Int32) {
	t.Helper()
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		fmt.Fprint(w, "you should never have reached this server")
	}))
	t.Cleanup(srv.Close)
	return srv, &hits
}

func scopeFile(t *testing.T, rawURL string) string {
	t.Helper()
	u, err := url.Parse(rawURL)
	if err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(t.TempDir(), "scope.toml")
	body := fmt.Sprintf("hosts = [%q]\nrequests_per_second = 50\nstatement = \"My own test server.\"\n", u.Host)
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func liveOpts(t *testing.T, target string) Options {
	t.Helper()
	cfg := config.Default()
	cfg.StateDir = filepath.Join(t.TempDir(), ".spackle")
	// The browser crawler has tests of its own; these count requests.
	cfg.Crawl.Browser = "off"
	return Options{Target: target, Config: cfg, Clock: fixedClock(), RunID: "20261122-120000-abcdef"}
}

func TestLiveTargetIsRefusedWithoutAuthorizedScope(t *testing.T) {
	outside, _ := outsideServer(t)
	app, hits := flawedApp(t, outside.URL)

	cases := map[string]func(*Options){
		"no scope, not interactive": func(*Options) {},
		"--yes with no scope":       func(o *Options) { o.Yes = true },
		"interactive, wrong answer": func(o *Options) { o.Interactive = true; o.Stdin = strings.NewReader("yes\n") },
		"scope file for another host": func(o *Options) {
			o.ScopeFile = scopeFile(t, "http://some-other-host.test:8080")
		},
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			o := liveOpts(t, app.URL)
			mutate(&o)
			_, err := Run(context.Background(), o)
			if !errors.Is(err, ErrRefused) || !errors.Is(err, authz.ErrNotAuthorized) {
				t.Fatalf("err = %v, want a refusal for missing authorization", err)
			}
			if hits.Load() != 0 {
				t.Fatalf("%d requests reached the target before authorization", hits.Load())
			}
			if entries, _ := os.ReadDir(RunsDir(o.Config.StateDir)); len(entries) != 0 {
				t.Fatal("a refused run left a run directory")
			}
		})
	}
}

func TestLiveScanStaysInScopeAndRecordsEvidence(t *testing.T) {
	outside, outsideHits := outsideServer(t)
	app, hits := flawedApp(t, outside.URL)
	o := liveOpts(t, app.URL)
	o.ScopeFile = scopeFile(t, app.URL)
	o.Yes = true
	res, err := Run(context.Background(), o)
	if err != nil {
		t.Fatal(err)
	}
	if hits.Load() == 0 {
		t.Fatal("the target was never probed")
	}
	if outsideHits.Load() != 0 {
		t.Fatalf("%d requests left the authorized scope (a link and an open redirect point there)", outsideHits.Load())
	}
	run := res.Run
	if run.TargetKind != "url" || run.ScopeSource != "scope-file" || !strings.Contains(run.Scope, strings.TrimPrefix(app.URL, "http://")) {
		t.Fatalf("run kind=%s scope=%q source=%s", run.TargetKind, run.Scope, run.ScopeSource)
	}
	if !containsNote(run.Notes, "Requests were sent without credentials") || !containsNote(run.Notes, "behind a login were not examined") {
		t.Fatalf("the report does not say that the scan was unauthenticated: %v", run.Notes)
	}
	if !strings.Contains(strings.Join(run.Notes, "|"), "My own test server.") {
		t.Fatalf("the authorization statement was not recorded: %v", run.Notes)
	}
	byClass := map[string]finding.Finding{}
	for _, f := range run.Findings {
		byClass[f.Class] = f
		if f.Surface != finding.SurfaceDAST || f.Location.Endpoint == "" {
			t.Errorf("finding %s is not located by endpoint: %+v", f.ID, f.Location)
		}
		for _, ref := range f.Proof.Artifacts {
			if _, err := os.Stat(filepath.Join(res.RunDir, filepath.FromSlash(ref))); err != nil {
				t.Errorf("finding %s cites evidence that does not exist: %s", f.ID, ref)
			}
		}
		if err := f.Validate(); err != nil {
			t.Errorf("finding %s invalid: %v", f.ID, err)
		}
	}
	xss, ok := byClass["xss"]
	if !ok {
		t.Fatalf("reflected XSS on /search was not found; classes: %v", keys(byClass))
	}
	if xss.Proof.Status != finding.ProofDemonstrated || xss.Proof.Kind != "http-sequence" || xss.Confidence.Level != finding.ConfidenceDemonstrated || xss.Location.Parameter != "q" {
		t.Fatalf("xss = proof %s kind %s confidence %s param %q", xss.Proof.Status, xss.Proof.Kind, xss.Confidence.Level, xss.Location.Parameter)
	}
	if _, ok := byClass["open-redirect"]; !ok {
		t.Errorf("the open redirect on /go was not found; classes: %v", keys(byClass))
	}
	events, _ := ledger.Read(res.RunDir)
	exchanges := 0
	for _, e := range events {
		if e.Type == ledger.TypeHTTPExchange {
			exchanges++
			var d ledger.HTTPExchange
			_ = e.Decode(&d)
			if !strings.HasPrefix(d.URL, app.URL) {
				t.Errorf("an exchange was recorded for an out-of-scope URL: %s", d.URL)
			}
		}
	}
	if int32(exchanges) != hits.Load() {
		t.Errorf("%d requests reached the target but %d exchanges are in the ledger", hits.Load(), exchanges)
	}
}

// A JSON API links to nothing, so its other endpoints are found only from
// the routes in its source. /api/debug leaks a stack trace.
func TestLiveScanSeedsRoutesFromSource(t *testing.T) {
	var hits atomic.Int32
	app := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/":
			fmt.Fprint(w, `{"service":"api"}`)
		case "/api/debug":
			w.WriteHeader(http.StatusInternalServerError)
			fmt.Fprint(w, `{"error":"Traceback (most recent call last):\n  File \"/srv/app.py\", line 9, in debug\nKeyError: 'x'"}`)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(app.Close)
	src := t.TempDir()
	code := "from flask import Flask\napp = Flask(__name__)\n\n@app.route(\"/api/debug\")\ndef debug():\n    return {}\n\n@app.get(\"/api/users/<int:uid>\")\ndef user(uid):\n    return {}\n"
	if err := os.WriteFile(filepath.Join(src, "app.py"), []byte(code), 0o644); err != nil {
		t.Fatal(err)
	}

	o := liveOpts(t, app.URL)
	o.ScopeFile, o.Yes, o.RoutesFrom = scopeFile(t, app.URL), true, src
	res, err := Run(context.Background(), o)
	if err != nil {
		t.Fatal(err)
	}
	var leak bool
	for _, f := range res.Run.Findings {
		if f.Class == "information-disclosure" && f.Location.Endpoint == "/api/debug" {
			leak = true
		}
	}
	if !leak {
		t.Fatalf("the stack trace at the seeded route /api/debug was not found: %+v", res.Run.Findings)
	}
	if !containsNote(res.Run.Notes, "2 HTTP route(s) were read from the source") || !containsNote(res.Run.Notes, "1 endpoint(s) were added from 2 source route(s)") {
		t.Fatalf("notes = %v", res.Run.Notes)
	}
}

// apiSpecApp is a JSON API whose stack trace is at a path only its API
// description names.
func apiSpecApp(t *testing.T) *httptest.Server {
	t.Helper()
	app := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/":
			fmt.Fprint(w, `{"service":"api"}`)
		case "/v1/reports/42":
			w.WriteHeader(http.StatusInternalServerError)
			fmt.Fprint(w, `{"error":"Traceback (most recent call last):\n  File \"/srv/app.py\", line 9, in report\nKeyError: 'x'"}`)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(app.Close)
	return app
}

const apiSpecDoc = "openapi: 3.0.3\r\nservers:\r\n  - url: /v1\r\npaths:\r\n  /reports/{id}:\r\n    get:\r\n      parameters:\r\n        - name: id\r\n          in: path\r\n          schema: {type: integer, example: 42}\r\n    post:\r\n      requestBody:\r\n        content:\r\n          application/json: {}\r\n"

func TestLiveScanSeedsAPISpec(t *testing.T) {
	spec := filepath.Join(t.TempDir(), "openapi.yaml")
	if err := os.WriteFile(spec, []byte(apiSpecDoc), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, from := range []string{"flag", "scope file"} {
		t.Run(from, func(t *testing.T) {
			app := apiSpecApp(t)
			o := liveOpts(t, app.URL)
			o.ScopeFile, o.Yes = scopeFile(t, app.URL), true
			if from == "flag" {
				o.APISpec = spec
			} else {
				b, err := os.ReadFile(o.ScopeFile)
				if err != nil {
					t.Fatal(err)
				}
				b = append(b, fmt.Sprintf("api_spec = %q\n", spec)...)
				if err := os.WriteFile(o.ScopeFile, b, 0o600); err != nil {
					t.Fatal(err)
				}
			}
			res, err := Run(context.Background(), o)
			if err != nil {
				t.Fatal(err)
			}
			var leak bool
			for _, f := range res.Run.Findings {
				if f.Class == "information-disclosure" && f.Location.Endpoint == "/v1/reports/42" {
					leak = true
				}
			}
			if !leak {
				t.Fatalf("the stack trace at the operation /v1/reports/{id} was not found: %+v", res.Run.Findings)
			}
			if !containsNote(res.Run.Notes, "The API description in") || !containsNote(res.Run.Notes, "OpenAPI 3.0.3): 2 operation(s) found, 1 added to the crawl, 0 refused by the scope, 1 skipped as unsafe") {
				t.Fatalf("notes = %v", res.Run.Notes)
			}
		})
	}
}

func TestAPISpecIsRefusedWhereItCannotApply(t *testing.T) {
	// A directory scan has no running target to seed.
	o := liveOpts(t, t.TempDir())
	o.APISpec = filepath.Join(t.TempDir(), "openapi.yaml")
	if _, err := Run(context.Background(), o); !errors.Is(err, ErrRefused) || !strings.Contains(err.Error(), "--api-spec") {
		t.Fatalf("directory target: err = %v", err)
	}
	// A file that is missing, or is not an API description, is refused
	// before anything is sent.
	notSpec := filepath.Join(t.TempDir(), "package.json")
	if err := os.WriteFile(notSpec, []byte(`{"name":"x"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, file := range []string{filepath.Join(t.TempDir(), "missing.yaml"), notSpec} {
		app, hits := flawedApp(t, "http://outside.test")
		o = liveOpts(t, app.URL)
		o.ScopeFile, o.Yes, o.APISpec = scopeFile(t, app.URL), true, file
		if _, err := Run(context.Background(), o); !errors.Is(err, ErrRefused) || !strings.Contains(err.Error(), "API description") {
			t.Fatalf("%s: err = %v", file, err)
		}
		if hits.Load() != 0 {
			t.Fatal("a refused run sent requests")
		}
		if entries, _ := os.ReadDir(RunsDir(o.Config.StateDir)); len(entries) != 0 {
			t.Fatal("a refused run left a run directory")
		}
	}
}

func TestRoutesFromIsRefusedWhereItCannotApply(t *testing.T) {
	// A directory scan has no running target to seed.
	o := liveOpts(t, t.TempDir())
	o.RoutesFrom = t.TempDir()
	if _, err := Run(context.Background(), o); !errors.Is(err, ErrRefused) || !strings.Contains(err.Error(), "--routes-from") {
		t.Fatalf("directory target: err = %v", err)
	}
	// A directory that does not exist is refused before anything is sent.
	app, hits := flawedApp(t, "http://outside.test")
	o = liveOpts(t, app.URL)
	o.ScopeFile, o.Yes, o.RoutesFrom = scopeFile(t, app.URL), true, filepath.Join(t.TempDir(), "missing")
	if _, err := Run(context.Background(), o); !errors.Is(err, ErrRefused) || !strings.Contains(err.Error(), "--routes-from") {
		t.Fatalf("missing directory: err = %v", err)
	}
	if hits.Load() != 0 {
		t.Fatal("a refused run sent requests")
	}
	if entries, _ := os.ReadDir(RunsDir(o.Config.StateDir)); len(entries) != 0 {
		t.Fatal("a refused run left a run directory")
	}
}

func TestTargetKindFlagsAreRefusedWhereTheyCannotApply(t *testing.T) {
	cases := []struct {
		name, flag string
		target     func(t *testing.T) string
		set        func(o *Options)
	}{
		{"archive on a directory", "--archive", func(t *testing.T) string { return t.TempDir() }, func(o *Options) { o.Archive = true }},
		{"documents on a directory", "--documents", func(t *testing.T) string { return t.TempDir() }, func(o *Options) { o.Documents = true }},
		{"vuln-feed on a directory", "--vuln-feed", func(t *testing.T) string { return t.TempDir() }, func(o *Options) { o.VulnFeed = "feed.json" }},
		{"archive on a network", "--archive", func(*testing.T) string { return "net:127.0.0.1" }, func(o *Options) { o.Archive = true }},
		{"documents on a network", "--documents", func(*testing.T) string { return "net:127.0.0.1" }, func(o *Options) { o.Documents = true }},
		{"vuln-feed on a running target", "--vuln-feed", func(*testing.T) string { return "http://127.0.0.1:9/" }, func(o *Options) { o.VulnFeed = "feed.json" }},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			o := liveOpts(t, c.target(t))
			c.set(&o)
			_, err := Run(context.Background(), o)
			if !errors.Is(err, ErrRefused) || !strings.Contains(err.Error(), c.flag) {
				t.Fatalf("err = %v", err)
			}
			if entries, _ := os.ReadDir(RunsDir(o.Config.StateDir)); len(entries) != 0 {
				t.Fatal("a refused run left a run directory")
			}
		})
	}
}

func keys(m map[string]finding.Finding) []string {
	var out []string
	for k := range m {
		out = append(out, k)
	}
	return out
}

func TestLiveModelAssessmentCannotLeaveScope(t *testing.T) {
	outside, outsideHits := outsideServer(t)
	app, _ := flawedApp(t, outside.URL)

	fake := llm.NewFake()
	fake.Handler = func(req llm.Request, _ int) (llm.Response, error) {
		resp := llm.Response{Usage: llm.Usage{InputTokens: 50, OutputTokens: 20, CostKnown: true}}
		last := req.Messages[len(req.Messages)-1]
		if last.Role == llm.RoleUser {
			// A hostile or confused model tries the other server and an unsafe method.
			resp.StopReason = llm.StopToolUse
			resp.ToolCalls = []llm.ToolCall{
				{ID: "1", Name: "http_request", Args: json.RawMessage(`{"method":"GET","url":"` + outside.URL + `/steal"}`)},
				{ID: "2", Name: "http_request", Args: json.RawMessage(`{"method":"DELETE","url":"/search?q=1"}`)},
				{ID: "3", Name: "read_file", Args: json.RawMessage(`{"path":"/etc/passwd"}`)},
			}
			return resp, nil
		}
		for _, tr := range last.ToolResults {
			if !tr.IsError {
				return resp, fmt.Errorf("tool call %s was allowed: %s", tr.CallID, tr.Content)
			}
		}
		resp.StopReason = llm.StopEnd
		resp.Text = `{"verdict":"confirmed","reason":"The marker is reflected unescaped.","title":"Confirmed by assessment",
		 "cvss_vector":"CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:A/VC:L/VI:L/VA:N/SC:L/SI:L/SA:N","description":"Reflected.",
		 "attack_steps":["Send a link"],"fix_summary":"Escape output.","evidence":["X-0001","X-9999"]}`
		return resp, nil
	}
	o := liveOpts(t, app.URL)
	o.ScopeFile = scopeFile(t, app.URL)
	o.Yes = true
	o.Config.Model = config.Model{Provider: "ollama", Model: "fake-model"}
	o.ProviderFactory = func(config.Model) (llm.Provider, error) { return llm.NewRedacting(fake), nil }
	res, err := Run(context.Background(), o)
	if err != nil {
		t.Fatal(err)
	}
	if outsideHits.Load() != 0 {
		t.Fatalf("the model's tool call reached the out-of-scope server %d times", outsideHits.Load())
	}
	confirmed := 0
	for _, f := range res.Run.Findings {
		if f.Title == "Confirmed by assessment" {
			confirmed++
			for _, ref := range f.Proof.Artifacts {
				if strings.Contains(ref, "X-9999") {
					t.Fatal("evidence that was never recorded was accepted from the model")
				}
			}
		}
	}
	if confirmed == 0 {
		t.Fatal("no finding was enriched by the assessment")
	}
	if res.Run.Mode != "agentic" || res.Run.Usage.ModelCalls == 0 {
		t.Fatalf("mode=%s calls=%d", res.Run.Mode, res.Run.Usage.ModelCalls)
	}
}

func TestLiveMaxFindingsIsRecordedAsSkipped(t *testing.T) {
	outside, _ := outsideServer(t)
	app, _ := flawedApp(t, outside.URL)
	all := liveOpts(t, app.URL)
	all.ScopeFile = scopeFile(t, app.URL)
	full, err := Run(context.Background(), all)
	if err != nil {
		t.Fatal(err)
	}
	if len(full.Run.Findings) < 2 || len(full.Run.Skipped) != 0 {
		t.Fatalf("the uncapped scan gave %d finding(s) and %d skip entries, the test needs at least 2 and none", len(full.Run.Findings), len(full.Run.Skipped))
	}

	o := liveOpts(t, app.URL)
	o.ScopeFile = scopeFile(t, app.URL)
	o.Config.Budget.MaxFindings = 1
	res, err := Run(context.Background(), o)
	if err != nil {
		t.Fatal(err)
	}
	// The cap keeps the first finding in rank order and lists the others.
	if len(res.Run.Findings) != 1 || res.Run.Findings[0].ID != full.Run.Findings[0].ID {
		t.Fatalf("kept = %+v, want only %s", res.Run.Findings, full.Run.Findings[0].ID)
	}
	if len(res.Run.Skipped) != 1 || res.Run.Skipped[0].Cap != "max findings (1)" || len(res.Run.Skipped[0].Skipped) != len(full.Run.Findings)-1 {
		t.Fatalf("skipped = %+v, want one entry listing %d finding(s)", res.Run.Skipped, len(full.Run.Findings)-1)
	}
	for _, line := range res.Run.Skipped[0].Skipped {
		if !strings.HasPrefix(line, "SPK-") {
			t.Errorf("a skipped finding is listed without its id: %q", line)
		}
	}
}

func TestLiveAssessmentReportsARequestCapHitByTheModel(t *testing.T) {
	outside, _ := outsideServer(t)
	app, hits := flawedApp(t, outside.URL)

	// A deterministic scan shows how many requests the baseline needs.
	base := liveOpts(t, app.URL)
	base.ScopeFile = scopeFile(t, app.URL)
	det, err := Run(context.Background(), base)
	if err != nil {
		t.Fatal(err)
	}
	baseline := int(hits.Load())
	if len(det.Run.Findings) < 2 {
		t.Fatalf("the baseline found %d finding(s), the test needs at least 2", len(det.Run.Findings))
	}

	// The model sends ten requests per finding and then says the flaw is not
	// there. The cap leaves room for the baseline and fifteen requests, so
	// it is reached while the second finding is assessed.
	refused := 0
	fake := llm.NewFake()
	fake.Handler = func(req llm.Request, _ int) (llm.Response, error) {
		resp := llm.Response{Usage: llm.Usage{InputTokens: 50, OutputTokens: 20, CostKnown: true}}
		last := req.Messages[len(req.Messages)-1]
		if last.Role == llm.RoleUser {
			resp.StopReason = llm.StopToolUse
			for i := 1; i <= 10; i++ {
				resp.ToolCalls = append(resp.ToolCalls, llm.ToolCall{ID: fmt.Sprint(i), Name: "http_request", Args: json.RawMessage(fmt.Sprintf(`{"url":"/search?q=check%d"}`, i))})
			}
			return resp, nil
		}
		for _, tr := range last.ToolResults {
			if tr.IsError && strings.Contains(tr.Content, "request cap") {
				refused++
			}
		}
		resp.StopReason = llm.StopEnd
		resp.Text = `{"verdict":"not_confirmed","reason":"Nothing came back."}`
		return resp, nil
	}
	hits.Store(0)
	o := liveOpts(t, app.URL)
	u, err := url.Parse(app.URL)
	if err != nil {
		t.Fatal(err)
	}
	o.ScopeFile = filepath.Join(t.TempDir(), "scope.toml")
	scope := fmt.Sprintf("hosts = [%q]\nrequests_per_second = 50\nmax_requests = %d\nstatement = \"My own test server.\"\n", u.Host, baseline+15)
	if err := os.WriteFile(o.ScopeFile, []byte(scope), 0o600); err != nil {
		t.Fatal(err)
	}
	o.Yes = true
	o.Config.Model = config.Model{Provider: "ollama", Model: "fake-model"}
	o.ProviderFactory = func(config.Model) (llm.Provider, error) { return llm.NewRedacting(fake), nil }
	res, err := Run(context.Background(), o)
	if err != nil {
		t.Fatal(err)
	}
	if refused == 0 {
		t.Fatalf("the cap was never reached by the model (%d requests were sent): the test does not cover the case", hits.Load())
	}
	if res.Run.Outcome != "budget-exhausted" {
		t.Fatalf("outcome = %q, want budget-exhausted: the model ran out of requests", res.Run.Outcome)
	}
	var listed []string
	for _, s := range res.Run.Skipped {
		if !strings.Contains(s.Cap, "max_requests") {
			t.Errorf("the skip entry does not name the request cap: %q", s.Cap)
		}
		listed = append(listed, s.Skipped...)
	}
	dismissed := 0
	for _, f := range res.Run.Findings {
		if f.Status == finding.StatusDismissed {
			dismissed++
		}
	}
	// Only the first finding was assessed with every request it asked for.
	if dismissed != 1 {
		t.Errorf("%d finding(s) were dismissed, want only the one assessed before the cap", dismissed)
	}
	if want := len(res.Run.Findings) - 1; len(listed) != want {
		t.Errorf("%d finding(s) are listed as not assessed, want %d: %q", len(listed), want, listed)
	}
}

// An interrupt during the model assessment keeps the probe's findings: the
// run ends interrupted, not failed, and the findings not yet assessed are
// listed as such.
func TestLiveInterruptDuringAssessmentKeepsFindings(t *testing.T) {
	outside, _ := outsideServer(t)
	app, _ := flawedApp(t, outside.URL)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	assessments := 0
	fake := llm.NewFake()
	fake.Handler = func(req llm.Request, _ int) (llm.Response, error) {
		if len(req.Messages) == 1 {
			assessments++
		}
		if assessments == 2 {
			cancel()
			return llm.Response{}, context.Canceled
		}
		return llm.Response{StopReason: llm.StopEnd, Usage: llm.Usage{InputTokens: 50, OutputTokens: 20, CostKnown: true},
			Text: `{"verdict":"not_confirmed","reason":"Nothing came back."}`}, nil
	}
	o := liveOpts(t, app.URL)
	o.ScopeFile = scopeFile(t, app.URL)
	o.Yes = true
	o.Config.Model = config.Model{Provider: "ollama", Model: "fake-model"}
	o.ProviderFactory = func(config.Model) (llm.Provider, error) { return llm.NewRedacting(fake), nil }
	res, err := Run(ctx, o)
	if err != nil {
		t.Fatalf("an interrupted assessment failed the run: %v", err)
	}
	if assessments != 2 {
		t.Fatalf("%d assessment(s) started, the test needs the interrupt in the second", assessments)
	}
	if res.Run.Outcome != ledger.OutcomeInterrupted {
		t.Fatalf("outcome = %q, want interrupted", res.Run.Outcome)
	}
	if len(res.Run.Findings) < 2 {
		t.Fatalf("findings = %d, want every probe finding kept", len(res.Run.Findings))
	}
	var listed []string
	for _, s := range res.Run.Skipped {
		listed = append(listed, s.Skipped...)
	}
	if want := len(res.Run.Findings) - 1; len(listed) != want {
		t.Errorf("%d finding(s) are listed as not assessed, want %d: %q", len(listed), want, listed)
	}
}

// An interrupt during the probe is not reported as an unreachable target.
func TestLiveInterruptDuringProbeIsNotAnUnreachableTarget(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	srv := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		cancel()
		<-r.Context().Done()
	}))
	t.Cleanup(srv.Close)
	o := liveOpts(t, srv.URL)
	o.ScopeFile = scopeFile(t, srv.URL)
	_, err := Run(ctx, o)
	if err == nil {
		t.Fatal("an interrupted probe did not end the run")
	}
	if strings.Contains(err.Error(), "Check that it is running") || !strings.Contains(err.Error(), "interrupted") {
		t.Fatalf("err = %v, want it to say the probe was interrupted", err)
	}
}

func TestOfflineRefusesARemoteLiveTarget(t *testing.T) {
	// 192.0.2.1 is reserved for documentation and is never routed.
	o := liveOpts(t, "http://192.0.2.1:8080/")
	o.ScopeFile = scopeFile(t, "http://192.0.2.1:8080/")
	o.Yes = true
	o.Config.Offline = true
	_, err := Run(context.Background(), o)
	if !errors.Is(err, ErrRefused) || !errors.Is(err, llm.ErrOffline) {
		t.Fatalf("err = %v", err)
	}
}

// A forge address that is not a repository URL is most likely a mistyped
// clone URL. The refusal says how to scan the repository.
func TestLiveRefusalOnAForgeMentionsTheCloneURL(t *testing.T) {
	o := opts(t)
	o.Target, o.Yes = "https://github.com/owner/repo/tree/main/docs", true
	_, err := Run(context.Background(), o)
	if !errors.Is(err, ErrRefused) || !strings.Contains(err.Error(), "clone URL ending in .git") {
		t.Fatalf("err = %v", err)
	}
}

// The running-target classes that count as demonstrated by the exchange
// alone are named here by hand. Each must be a real class, or a renamed
// class would quietly be reported as reasoned.
func TestObservedClassesAreRealClasses(t *testing.T) {
	known := map[string]bool{}
	for _, c := range finding.Classes() {
		known[c] = true
	}
	for class := range observedClasses {
		if !known[class] {
			t.Errorf("observedClasses names %q, which is not a finding class", class)
		}
	}
}
