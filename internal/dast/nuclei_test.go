package dast

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

// TestMain lets the test binary stand in for nuclei: started with
// SPACKLE_STUB_NUCLEI set, it writes STUB_RESULTS to the -o file and
// STUB_TRACE to the -tlog file, saves its arguments to STUB_ARGS, and exits.
func TestMain(m *testing.M) {
	if os.Getenv("SPACKLE_STUB_NUCLEI") != "" {
		args := os.Args[1:]
		if slices.Contains(args, "-version") {
			_, _ = io.WriteString(os.Stderr, "[INF] Nuclei Engine Version: v"+os.Getenv("STUB_VERSION")+"\n")
			os.Exit(0)
		}
		if p := os.Getenv("STUB_ARGS"); p != "" {
			_ = os.WriteFile(p, []byte(strings.Join(args, "\n")), 0o600)
		}
		for i, a := range args[:len(args)-1] {
			switch a {
			case "-o":
				_ = os.WriteFile(args[i+1], []byte(os.Getenv("STUB_RESULTS")), 0o600)
			case "-tlog":
				_ = os.WriteFile(args[i+1], []byte(os.Getenv("STUB_TRACE")), 0o600)
			}
		}
		if d := os.Getenv("STUB_SLEEP"); d != "" {
			wait, _ := time.ParseDuration(d)
			time.Sleep(wait)
		}
		os.Exit(0)
	}
	os.Exit(m.Run())
}

// stubNuclei puts a copy of the test binary on PATH as nuclei.
func stubNuclei(t *testing.T, results, trace string) (argsFile string) {
	t.Helper()
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(self)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	name := "spackle-stub-nuclei"
	exe := name
	if runtime.GOOS == "windows" {
		exe += ".exe"
	}
	if err := os.WriteFile(filepath.Join(dir, exe), b, 0o755); err != nil { //nolint:gosec // a test binary must be executable
		t.Fatal(err)
	}
	old := nucleiBin
	nucleiBin = name
	t.Cleanup(func() { nucleiBin = old })
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	t.Setenv("SPACKLE_STUB_NUCLEI", "1")
	t.Setenv("STUB_VERSION", nucleiTested)
	t.Setenv("STUB_RESULTS", results)
	t.Setenv("STUB_TRACE", trace)
	argsFile = filepath.Join(t.TempDir(), "args.txt")
	t.Setenv("STUB_ARGS", argsFile)
	return argsFile
}

// writeTemplates writes name -> body into a new directory.
func writeTemplates(t *testing.T, files map[string]string) string {
	t.Helper()
	dir := t.TempDir()
	for name, body := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func template(id, tags, request string) string {
	return fmt.Sprintf("id: %s\n\ninfo:\n  name: %s\n  author: spackle\n  severity: medium\n  tags: %s\n  classification:\n    cwe-id: CWE-200\n\nhttp:\n%s", id, id, tags, request)
}

func getPath(path, word string) string {
	return fmt.Sprintf("  - method: GET\n    path:\n      - \"%s\"\n    matchers:\n      - type: word\n        words:\n          - %q\n", path, word)
}

func TestTemplateVerdict(t *testing.T) {
	cases := []struct {
		name   string
		body   string
		safe   verdict
		unsafe verdict
	}{
		{"get", template("a", "exposure", getPath("{{BaseURL}}/x", "y")), verdictRun, verdictRun},
		{"root url", template("a", "exposure", getPath("{{RootURL}}/x", "y")), verdictRun, verdictRun},
		{"method left out is GET", template("a", "x", "  - path:\n      - \"{{BaseURL}}/x\"\n"), verdictRun, verdictRun},
		{"post", template("a", "x", "  - method: POST\n    path:\n      - \"{{BaseURL}}/x\"\n"), verdictUnsafeMethod, verdictRun},
		{"trace is never allowed", template("a", "x", "  - method: TRACE\n    path:\n      - \"{{BaseURL}}/x\"\n"), verdictUnsafeMethod, verdictUnsafeMethod},
		{"method from a variable", template("a", "x", "  - method: \"{{m}}\"\n    path:\n      - \"{{BaseURL}}/x\"\n"), verdictUnsafeMethod, verdictUnsafeMethod},
		{"absolute url", template("a", "x", getPath("http://other.example/x", "y")), verdictOtherHost, verdictOtherHost},
		{"hostname in a path", template("a", "x", getPath("http://{{Hostname}}.evil.example/x", "y")), verdictOtherHost, verdictOtherHost},
		{"raw get", template("a", "x", "  - raw:\n      - |\n        GET /x HTTP/1.1\n        Host: {{Hostname}}\n\n"), verdictRun, verdictRun},
		{"raw host and port", template("a", "x", "  - raw:\n      - |\n        GET /x HTTP/1.1\n        Host: {{Host}}:{{Port}}\n\n"), verdictRun, verdictRun},
		{"raw put", template("a", "x", "  - raw:\n      - |\n        PUT /x HTTP/1.1\n        Host: {{Hostname}}\n\n        body\n"), verdictUnsafeMethod, verdictRun},
		{"raw other host", template("a", "x", "  - raw:\n      - |\n        GET /x HTTP/1.1\n        Host: attacker.example\n\n"), verdictOtherHost, verdictOtherHost},
		{"raw without host", template("a", "x", "  - raw:\n      - |\n        GET /x HTTP/1.1\n        Accept: */*\n\n"), verdictOtherHost, verdictOtherHost},
		{"raw absolute target", template("a", "x", "  - raw:\n      - |\n        GET http://other.example/x HTTP/1.1\n        Host: {{Hostname}}\n\n"), verdictOtherHost, verdictOtherHost},
		{"raw @Host", template("a", "x", "  - raw:\n      - |\n        @Host: https://other.example\n        GET /x HTTP/1.1\n        Host: {{Hostname}}\n\n"), verdictOtherHost, verdictOtherHost},
		{"one bad request spoils the template", template("a", "x", getPath("{{BaseURL}}/x", "y")+getPath("http://other.example/", "y")), verdictOtherHost, verdictOtherHost},
		{"older requests key", strings.Replace(template("a", "x", getPath("{{BaseURL}}/x", "y")), "http:", "requests:", 1), verdictRun, verdictRun},
		{"dns", "id: a\ninfo:\n  name: a\ndns:\n  - name: \"{{FQDN}}\"\n", verdictNotHTTP, verdictNotHTTP},
		{"http and javascript", template("a", "x", getPath("{{BaseURL}}/x", "y")) + "javascript:\n  - code: x\n", verdictNotHTTP, verdictNotHTTP},
		{"flow", template("a", "x", getPath("{{BaseURL}}/x", "y")) + "flow: http(1)\n", verdictNotHTTP, verdictNotHTTP},
		{"self-contained", "self-contained: true\n" + template("a", "x", getPath("{{BaseURL}}/x", "y")), verdictNotHTTP, verdictNotHTTP},
		{"fuzzing", template("a", "x", getPath("{{BaseURL}}/x", "y")+"    fuzzing:\n      - part: query\n"), verdictNotHTTP, verdictNotHTTP},
		{"workflow", "id: a\ninfo:\n  name: a\nworkflows:\n  - template: x.yaml\n", verdictNotTemplate, verdictNotTemplate},
		{"not a template", "profile: x\n", verdictNotTemplate, verdictNotTemplate},
		{"broken yaml", "id: [\n", verdictUnreadable, verdictUnreadable},
	}
	for _, tc := range cases {
		if got := templateVerdict([]byte(tc.body), false); got != tc.safe {
			t.Errorf("%s, safe methods: verdict %d, want %d", tc.name, got, tc.safe)
		}
		if got := templateVerdict([]byte(tc.body), true); got != tc.unsafe {
			t.Errorf("%s, unsafe methods allowed: verdict %d, want %d", tc.name, got, tc.unsafe)
		}
	}
}

func TestSelectTemplatesWalksAndCounts(t *testing.T) {
	dir := writeTemplates(t, map[string]string{
		"ok.yaml":    template("ok", "x", getPath("{{BaseURL}}/x", "y")),
		"post.yml":   template("post", "x", "  - method: POST\n    path:\n      - \"{{BaseURL}}/x\"\n"),
		"other.yaml": template("other", "x", getPath("https://other.example/", "y")),
		"notes.txt":  "not a template",
	})
	for _, sub := range []string{"profiles", ".github", "workflows"} {
		if err := os.MkdirAll(filepath.Join(dir, sub), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, sub, "skipped.yaml"), []byte(template("skipped", "x", getPath("{{BaseURL}}/s", "y"))), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	sel := selectTemplates([]string{dir}, false)
	if len(sel.files) != 1 || filepath.Base(sel.files[0]) != "ok.yaml" {
		t.Fatalf("files = %v, want only ok.yaml", sel.files)
	}
	if sel.unsafeMethod != 1 || sel.otherHost != 1 {
		t.Fatalf("selection = %+v, want one left out for its method and one for its host", sel)
	}
	if s := sel.summary(); !strings.Contains(s, "1 send a method the scope does not allow") || !strings.Contains(s, "1 address a host other than the target") {
		t.Fatalf("summary = %q", s)
	}
	// A single file can be named too, and is read once when named twice.
	single := filepath.Join(dir, "ok.yaml")
	if sel := selectTemplates([]string{single, single}, false); len(sel.files) != 1 {
		t.Fatalf("a named file: %v", sel.files)
	}
	if sel := selectTemplates([]string{dir}, true); len(sel.files) != 2 {
		t.Fatalf("with unsafe methods allowed: %v, want ok.yaml and post.yml", sel.files)
	}
}

func TestNucleiArgsKeepItToTheTarget(t *testing.T) {
	args := strings.Join(nucleiArgs("http://app.test/", "list", "cfg", "out", "trace", "spackle/1 (authorized security testing)", 5, time.Second, false), " ")
	for _, want := range []string{"-config cfg", "-u http://app.test/", "-t list", "-pt http", "-ni", "-dr", "-duc", "-es info", "-etags dos,fuzz,intrusive", "-rl 5 -rld 1s", "-retries 0", "-tlog trace", "-o out"} {
		if !strings.Contains(args, want) {
			t.Errorf("arguments %q lack %q", args, want)
		}
	}
	for _, never := range []string{"-fr", "-follow-redirects", "-code", "-headless", "-lfa", "-esc", "-dast", "-v", "-proxy", "-ut", "-up"} {
		if slices.Contains(strings.Fields(args), never) {
			t.Errorf("arguments %q contain %s", args, never)
		}
	}
	if got := strings.Join(nucleiArgs("u", "l", "c", "o", "t", "", 1, time.Second, true), " "); !strings.Contains(got, "-etags dos ") {
		t.Errorf("with unsafe methods allowed only dos is excluded: %q", got)
	}
}

func TestNucleiRate(t *testing.T) {
	for _, tc := range []struct {
		rps  float64
		rl   int
		rld  time.Duration
		name string
	}{
		{5, 5, time.Second, "whole"},
		{2.5, 2, time.Second, "rounded down"},
		{0.5, 1, 2 * time.Second, "below one"},
		{0.3, 1, 4 * time.Second, "below one, rounded to a slower rate"},
	} {
		if rl, rld := nucleiRate(tc.rps); rl != tc.rl || rld != tc.rld {
			t.Errorf("%s: nucleiRate(%v) = %d per %s, want %d per %s", tc.name, tc.rps, rl, rld, tc.rl, tc.rld)
		}
	}
}

func TestReserveAndSettle(t *testing.T) {
	c := clientFor(t, "http://127.0.0.1:1", "max_requests = 10", ClientOptions{})
	if got := c.reserve(4); got != 4 || c.Requests() != 4 {
		t.Fatalf("reserve(4) = %d, requests %d", got, c.Requests())
	}
	if got := c.reserve(100); got != 6 || !c.AtCap() {
		t.Fatalf("reserve(100) = %d, want the 6 left", got)
	}
	c.settle(6, 1)
	c.settle(4, 2)
	if c.Requests() != 3 {
		t.Fatalf("after settling, requests = %d, want the 3 sent", c.Requests())
	}
	// More sent than reserved still counts.
	n := c.reserve(2)
	c.settle(n, 5)
	if c.Requests() != 8 {
		t.Fatalf("requests = %d, want 8", c.Requests())
	}
}

func TestParseRawExchange(t *testing.T) {
	m, h, body := parseRawRequest("POST /login?x=1 HTTP/1.1\r\nHost: a\r\nauthorization: Bearer abc\r\n\r\nuser=a")
	if m != "POST" || h["Authorization"] != "Bearer abc" || body != "user=a" {
		t.Fatalf("request: %s %v %q", m, h, body)
	}
	st, rh, rb := parseRawResponse("HTTP/1.1 404 Not Found\r\nContent-Type: text/plain\r\nSet-Cookie: a=1\r\nSet-Cookie: b=2\r\n\r\nline one\r\n\r\nline two")
	if st != 404 || rh.Get("Content-Type") != "text/plain" || len(rh.Values("Set-Cookie")) != 2 || string(rb) != "line one\r\n\r\nline two" {
		t.Fatalf("response: %d %v %q", st, rh, rb)
	}
	if st, _, rb := parseRawResponse(""); st != 0 || len(rb) != 0 {
		t.Fatalf("empty response: %d %q", st, rb)
	}
}

func TestNucleiClassAndSeverity(t *testing.T) {
	r := func(tags []string, cves ...string) nucleiResult {
		var n nucleiResult
		n.Info.Tags, n.Info.Classification.CVE = tags, cves
		return n
	}
	for _, tc := range []struct {
		r    nucleiResult
		want string
	}{
		{r([]string{"cve", "cve2021", "lfi"}), "path-traversal"},
		{r([]string{"cve", "rce"}), "command-injection"},
		{r([]string{"cve", "apache"}), "vulnerable-dependency"},
		{r([]string{"panel", "jenkins"}), "exposed-admin-interface"},
		{r([]string{"exposure", "config"}), "exposed-file"},
		{r([]string{"tech"}, "CVE-2024-1"), "vulnerable-dependency"},
		{r([]string{"tech"}), "information-disclosure"},
		{r([]string{" XSS "}), "xss"},
	} {
		if got := nucleiClass(tc.r); got != tc.want {
			t.Errorf("tags %v: class %s, want %s", tc.r.Info.Tags, got, tc.want)
		}
	}
	if nucleiSeverity("CRITICAL") != "critical" || nucleiSeverity("info") != "low" || nucleiSeverity("unknown") != "low" {
		t.Error("severity mapping")
	}
	var s stringList
	for raw, want := range map[string]int{`"CVE-1"`: 1, `["CVE-1","CVE-2"]`: 2, `null`: 0, `""`: 0, `7`: 0} {
		s = nil
		if err := json.Unmarshal([]byte(raw), &s); err != nil || len(s) != want {
			t.Errorf("stringList %s = %v, %v", raw, s, err)
		}
	}
}

// A run with a stub nuclei: its matches become leads with recorded
// exchanges, its requests count against the cap, and a request outside the
// scope in its trace log is reported.
func TestNucleiStubRun(t *testing.T) {
	srv, _ := counter(t)
	target := srv.URL
	results := strings.Join([]string{
		`{"template-id":"exposed-env","info":{"name":"Exposed .env","severity":"high","tags":["exposure","config"],"description":"An .env file is served.","classification":{"cwe-id":["cwe-200"],"cve-id":null}},"matcher-name":"word","matched-at":"` + target + `/.env","extracted-results":["DB_PASSWORD=hunter2hunter2"],"request":"GET /.env HTTP/1.1\r\nHost: x\r\nUser-Agent: spackle\r\n\r\n","response":"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nSet-Cookie: sid=abcdef; HttpOnly\r\n\r\nAPP=1\nAWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY\n"}`,
		`{"template-id":"CVE-2099-1","info":{"name":"Old product","severity":"critical","tags":["cve"],"classification":{"cve-id":"cve-2099-1"}},"matched-at":"` + target + `/old","request":"GET /old HTTP/1.1\r\n\r\n","response":"HTTP/1.1 200 OK\r\n\r\nv1"}`,
		`{"template-id":"elsewhere","info":{"name":"x","severity":"low"},"matched-at":"http://other.example/x","request":"GET /x HTTP/1.1\r\n\r\n","response":"HTTP/1.1 200 OK\r\n\r\n"}`,
		`not json`,
	}, "\n")
	trace := strings.Join([]string{
		`{"input":"` + target + `/.env","address":"x","error":"none"}`,
		`{"input":"` + target + `/old","address":"x","error":"none"}`,
		`{"input":"http://other.example/x","address":"x","error":"none"}`,
	}, "\n")
	argsFile := stubNuclei(t, results, trace)
	dir := writeTemplates(t, map[string]string{"ok.yaml": template("ok", "x", getPath("{{BaseURL}}/x", "y"))})

	var recorded []Exchange
	c := clientFor(t, target, "max_requests = 100\nrequests_per_second = 5", ClientOptions{OnRecord: func(ex Exchange) { recorded = append(recorded, ex) }})
	start, _ := url.Parse(target + "/")
	res := Nuclei(context.Background(), c, start, NucleiOptions{Templates: []string{dir}, UserAgent: "spackle/test"})
	if !res.Available || !res.Ran || res.Version != nucleiTested || res.Sent != 3 {
		t.Fatalf("result = %+v", res)
	}
	if c.Requests() != 3 {
		t.Fatalf("client requests = %d, want the 3 nuclei sent", c.Requests())
	}
	if len(res.Leads) != 2 || len(recorded) != 2 {
		t.Fatalf("leads %d, recorded %d, want 2 of each: %+v", len(res.Leads), len(recorded), res.Leads)
	}
	env := res.Leads[0]
	if env.Source != "nuclei" || env.RuleID != "exposed-env" || env.Class != "exposed-file" || env.Severity != "high" ||
		!slices.Equal(env.CWE, []string{"CWE-200"}) || !slices.Equal(env.Evidence, []string{recorded[0].ID}) || env.Method != http.MethodGet {
		t.Fatalf("lead = %+v", env)
	}
	if strings.Contains(env.Snippet, "hunter2hunter2") || strings.Contains(recorded[0].RespBody, "wJalrXUtnFEMI") || strings.Contains(recorded[0].RespHeaders["Set-Cookie"], "abcdef") {
		t.Fatalf("a secret was kept: snippet %q, body %q, cookie %q", env.Snippet, recorded[0].RespBody, recorded[0].RespHeaders["Set-Cookie"])
	}
	if !strings.Contains(recorded[0].Note, "sent by nuclei") || recorded[0].Status != 200 {
		t.Fatalf("exchange = %+v", recorded[0])
	}
	if cve := res.Leads[1]; cve.Class != "vulnerable-dependency" || !slices.Equal(cve.Advisories, []string{"CVE-2099-1"}) || cve.Severity != "critical" {
		t.Fatalf("CVE lead = %+v", cve)
	}
	notes := strings.Join(res.Notes, "\n")
	for _, want := range []string{"1 request(s) outside the authorized scope", "1 nuclei match(es) were left out", "3 request(s), 2 match(es)", "without credentials"} {
		if !strings.Contains(notes, want) {
			t.Errorf("notes lack %q:\n%s", want, notes)
		}
	}
	args, err := os.ReadFile(argsFile)
	if err != nil {
		t.Fatal(err)
	}
	if a := string(args); !strings.Contains(a, "User-Agent: spackle/test") || !strings.Contains(a, "-u\n"+target+"/") {
		t.Fatalf("arguments:\n%s", a)
	}
}

func TestNucleiSkips(t *testing.T) {
	srv, hits := counter(t)
	dir := writeTemplates(t, map[string]string{"ok.yaml": template("ok", "x", getPath("{{BaseURL}}/x", "y"))})
	run := func(scope string, templates []string) NucleiResult {
		t.Helper()
		base := srv.URL + "/"
		if strings.Contains(scope, "/app/") {
			base = srv.URL + "/app/"
		}
		start, _ := url.Parse(base)
		c := clientFor(t, base, scope, ClientOptions{})
		return Nuclei(context.Background(), c, start, NucleiOptions{Templates: templates})
	}

	old := nucleiBin
	nucleiBin = "spackle-no-such-nuclei"
	res := run("", []string{dir})
	nucleiBin = old
	if res.Available || res.Ran || !strings.Contains(strings.Join(res.Notes, " "), "nuclei is not installed") {
		t.Fatalf("missing nuclei: %+v", res)
	}

	stubNuclei(t, "", "")
	for name, tc := range map[string]struct {
		scope     string
		templates []string
		want      string
	}{
		"path prefixes": {"path_prefixes = [\"/app/\"]", []string{dir}, "allows only the path prefixes /app"},
		"cap too small": {"max_requests = 5\nrequests_per_second = 5", []string{dir}, "too few to share"},
		"no template":   {"", []string{writeTemplates(t, map[string]string{"p.yaml": template("p", "x", "  - method: POST\n    path:\n      - \"{{BaseURL}}/x\"\n")})}, "no template could be run inside the scope"},
	} {
		res := run(tc.scope, tc.templates)
		if res.Ran || !strings.Contains(strings.Join(res.Notes, " "), tc.want) {
			t.Errorf("%s: %+v, want a note with %q", name, res, tc.want)
		}
	}
	if hits.Load() != 0 {
		t.Fatalf("the target got %d requests", hits.Load())
	}
}

// nuclei is stopped when its share of the cap could have been spent.
func TestNucleiTimeLimit(t *testing.T) {
	if testing.Short() {
		t.Skip("waits for the time limit")
	}
	srv, _ := counter(t)
	stubNuclei(t, "", "")
	t.Setenv("STUB_SLEEP", "30s")
	dir := writeTemplates(t, map[string]string{"ok.yaml": template("ok", "x", getPath("{{BaseURL}}/x", "y"))})
	// 6 left, a share of 3 at 1 per second: stopped after 2 seconds.
	c := clientFor(t, srv.URL, "max_requests = 6\nrequests_per_second = 1", ClientOptions{})
	start, _ := url.Parse(srv.URL + "/")
	began := time.Now()
	res := Nuclei(context.Background(), c, start, NucleiOptions{Templates: []string{dir}})
	if took := time.Since(began); took > 15*time.Second {
		t.Fatalf("nuclei ran %s", took)
	}
	if !strings.Contains(strings.Join(res.Notes, " "), "nuclei was stopped after 2s") {
		t.Fatalf("notes = %v", res.Notes)
	}
}

// TestNucleiInstalled runs the real nuclei against local test servers. It
// is skipped when nuclei is not installed, unless SPACKLE_REQUIRE_SCANNERS
// is set, as in the scanners workflow.
func TestNucleiInstalled(t *testing.T) {
	if _, err := exec.LookPath("nuclei"); err != nil {
		if os.Getenv("SPACKLE_REQUIRE_SCANNERS") != "" {
			t.Fatal("nuclei is not installed and SPACKLE_REQUIRE_SCANNERS is set")
		}
		t.Skip("nuclei is not installed")
	}
	other, otherHits := counter(t)
	var mu sync.Mutex
	seen := map[string]int{}
	app := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		seen[r.Method+" "+r.URL.Path]++
		mu.Unlock()
		switch r.URL.Path {
		case "/config.yml":
			_, _ = io.WriteString(w, "secret: planted-config\n")
		case "/go-elsewhere":
			http.Redirect(w, r, other.URL+"/landed", http.StatusFound)
		default:
			_, _ = io.WriteString(w, "app page")
		}
	}))
	t.Cleanup(app.Close)
	otherURL, _ := url.Parse(other.URL)
	dir := writeTemplates(t, map[string]string{
		"exposed.yaml":   template("spackle-exposed-config", "exposure,config", getPath("{{BaseURL}}/config.yml", "secret:")),
		"post.yaml":      template("spackle-post", "x", "  - method: POST\n    path:\n      - \"{{BaseURL}}/form\"\n    matchers:\n      - type: word\n        words:\n          - \"app page\"\n"),
		"intrusive.yaml": template("spackle-intrusive", "intrusive", getPath("{{BaseURL}}/intrusive", "app page")),
		"absolute.yaml":  template("spackle-absolute", "x", getPath(other.URL+"/absolute", "other")),
		"raw-other.yaml": template("spackle-raw-other", "x", "  - raw:\n      - |\n        GET /raw HTTP/1.1\n        Host: "+otherURL.Host+"\n\n    matchers:\n      - type: word\n        words:\n          - other\n"),
		"redirect.yaml":  template("spackle-redirect", "x", "  - method: GET\n    path:\n      - \"{{BaseURL}}/go-elsewhere\"\n    redirects: true\n    max-redirects: 3\n    matchers:\n      - type: word\n        words:\n          - other\n"),
	})
	start, _ := url.Parse(app.URL + "/")
	run := func(scope string) NucleiResult {
		t.Helper()
		mu.Lock()
		clear(seen)
		mu.Unlock()
		c := clientFor(t, app.URL, scope, ClientOptions{})
		res := Nuclei(context.Background(), c, start, NucleiOptions{Templates: []string{dir}, UserAgent: "spackle/test"})
		if !res.Ran {
			t.Fatalf("nuclei did not run: %v", res.Notes)
		}
		if c.Requests() != res.Sent {
			t.Fatalf("client counts %d requests, nuclei's trace %d", c.Requests(), res.Sent)
		}
		return res
	}

	res := run("max_requests = 400\nrequests_per_second = 20")
	if len(res.Leads) != 1 || res.Leads[0].RuleID != "spackle-exposed-config" || res.Leads[0].Class != "exposed-file" || len(res.Leads[0].Evidence) != 1 {
		t.Fatalf("leads = %+v\nnotes = %v", res.Leads, res.Notes)
	}
	mu.Lock()
	if seen["POST /form"] != 0 || seen["GET /intrusive"] != 0 || seen["GET /config.yml"] != 1 {
		t.Errorf("safe scope: the target saw %v", seen)
	}
	total := 0
	for _, n := range seen {
		total += n
	}
	mu.Unlock()
	if total != res.Sent {
		t.Errorf("the target saw %d requests, the trace log %d", total, res.Sent)
	}
	notes := strings.Join(res.Notes, " ")
	if !strings.Contains(notes, "2 address a host other than the target") || !strings.Contains(notes, "1 send a method the scope does not allow") {
		t.Errorf("notes = %s", notes)
	}

	res = run("max_requests = 400\nrequests_per_second = 20\nallow_unsafe_methods = true")
	mu.Lock()
	if seen["POST /form"] != 1 || seen["GET /intrusive"] != 1 {
		t.Errorf("unsafe scope: the target saw %v", seen)
	}
	mu.Unlock()
	if len(res.Leads) != 3 {
		t.Errorf("unsafe scope: leads = %+v", res.Leads)
	}
	if otherHits.Load() != 0 {
		t.Fatalf("the out-of-scope server got %d requests", otherHits.Load())
	}
}
