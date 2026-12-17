package cli

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// reflectingApp is a running target with a reflected parameter and an open
// redirect, which the deterministic baseline reports.
func reflectingApp(t *testing.T) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprint(w, `<html><body><a href="/search?q=hello">search</a> <a href="/go?next=/">go</a></body></html>`)
	})
	mux.HandleFunc("/search", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprintf(w, "<html><body>Results for %s</body></html>", r.URL.Query().Get("q"))
	})
	mux.HandleFunc("/go", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, r.URL.Query().Get("next"), http.StatusFound)
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv
}

// inWindow sets the clock of the engagement commands to noon of a local
// date for the rest of the test.
func inWindow(t *testing.T, date string) {
	t.Helper()
	d, err := time.ParseInLocation(time.DateOnly, date, time.Local)
	if err != nil {
		t.Fatal(err)
	}
	old := engagementNow
	engagementNow = func() time.Time { return d.Add(12 * time.Hour) }
	t.Cleanup(func() { engagementNow = old })
}

type engagementFixture struct {
	cfg, state, code, other, auth, scope, app string
}

// newEngagementFixture creates engagement "acme" over one planted code
// directory and one running application.
func newEngagementFixture(t *testing.T) engagementFixture {
	t.Helper()
	inWindow(t, "2027-01-10")
	cfg, state := stateConfig(t, "none")
	targets := plantedTargets(t, criticalFlaw, mediumFlaw)
	app := reflectingApp(t)
	u, err := url.Parse(app.URL)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	fx := engagementFixture{cfg: cfg, state: state, code: targets[0], other: targets[1], app: app.URL,
		auth: filepath.Join(dir, "sow.pdf"), scope: filepath.Join(dir, "scope.toml")}
	if err := os.WriteFile(fx.auth, []byte("statement of work, signed"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(fx.scope, []byte(fmt.Sprintf("hosts = [%q]\nstatement = \"SOW 12\"\n", u.Host)), 0o600); err != nil {
		t.Fatal(err)
	}
	code, _, stderr := run("engagement", "new", "acme", "--client", "Acme Ltd", "--contact", "sec@acme.test", "--start", "2027-01-04",
		"--authorization", fx.auth, "--dir", fx.code, "--scope-file", fx.scope, "--config", cfg)
	if code != ExitOK {
		t.Fatalf("engagement new: exit %d\n%s", code, stderr)
	}
	return fx
}

// A code scan and a running-target scan made for one engagement come out
// as one report.
func TestEngagementMergesACodeScanAndARunningTargetScan(t *testing.T) {
	fx := newEngagementFixture(t)
	code, _, stderr := run("scan", fx.code, "--engagement", "acme", "--config", fx.cfg, "--yes")
	if code != ExitFindings {
		t.Fatalf("code scan: exit %d\n%s", code, stderr)
	}
	if !strings.Contains(stderr, "Added run") {
		t.Errorf("the code scan does not say it was added:\n%s", stderr)
	}
	code, _, stderr = run("scan", fx.app, "--engagement", "acme", "--config", fx.cfg, "--yes")
	if code != ExitFindings && code != ExitOK {
		t.Fatalf("running-target scan: exit %d\n%s", code, stderr)
	}
	if len(runDirs(t, fx.state)) != 2 {
		t.Fatalf("runs = %v, want 2", runDirs(t, fx.state))
	}

	code, stdout, stderr := run("engagement", "report", "acme", "--config", fx.cfg)
	if code != ExitOK {
		t.Fatalf("engagement report: exit %d\n%s", code, stderr)
	}
	for _, want := range []string{"# Engagement report: Acme Ltd", "| path |", "| url |", "SQL injection", "sow.pdf", "The document still has this hash"} {
		if !strings.Contains(stdout, want) {
			t.Errorf("the report lacks %q:\n%s", want, stdout)
		}
	}

	code, stdout, stderr = run("engagement", "report", "acme", "--format", "json", "--config", fx.cfg)
	if code != ExitOK {
		t.Fatalf("engagement report --format json: exit %d\n%s", code, stderr)
	}
	var rep struct {
		Runs []struct {
			Kind     string
			Findings int
		}
		Findings []struct {
			Evidence []struct {
				RunID string `json:"run_id"`
			}
		}
	}
	if err := json.Unmarshal([]byte(stdout), &rep); err != nil {
		t.Fatal(err)
	}
	kinds := map[string]int{}
	for _, r := range rep.Runs {
		kinds[r.Kind] += r.Findings
	}
	if kinds["path"] == 0 || kinds["url"] == 0 {
		t.Errorf("findings by run kind = %v, want findings from the code scan and from the running target", kinds)
	}
	total := 0
	for _, r := range rep.Runs {
		total += r.Findings
	}
	if len(rep.Findings) != total {
		t.Errorf("merged findings = %d, the runs report %d", len(rep.Findings), total)
	}

	// Scanning the same code again adds evidence, not findings.
	if code, _, stderr := run("scan", fx.code, "--engagement", "acme", "--config", fx.cfg, "--yes"); code != ExitFindings {
		t.Fatalf("second code scan: exit %d\n%s", code, stderr)
	}
	_, stdout, _ = run("engagement", "report", "acme", "--format", "json", "--config", fx.cfg)
	var again struct {
		Findings []struct {
			Evidence []json.RawMessage
		}
	}
	if err := json.Unmarshal([]byte(stdout), &again); err != nil {
		t.Fatal(err)
	}
	if len(again.Findings) != len(rep.Findings) {
		t.Errorf("after a rescan: %d findings, want the same %d", len(again.Findings), len(rep.Findings))
	}

	code, stdout, _ = run("engagement", "close", "acme", "--config", fx.cfg)
	if code != ExitOK || !strings.Contains(stdout, "Closed engagement acme") {
		t.Fatalf("close: exit %d: %s", code, stdout)
	}
	if code, _, stderr := run("scan", fx.code, "--engagement", "acme", "--config", fx.cfg, "--yes"); code != ExitUsage || !strings.Contains(stderr, "was closed") {
		t.Errorf("a scan for a closed engagement: exit %d\n%s", code, stderr)
	}
	if code, _, _ := run("engagement", "report", "acme", "--config", fx.cfg); code != ExitOK {
		t.Errorf("the report of a closed engagement: exit %d", code)
	}
}

// A scan for an engagement cannot reach outside its scope, and is refused
// before anything is scanned or stored.
func TestScanWithEngagementRefusesTargetsOutsideItsScope(t *testing.T) {
	fx := newEngagementFixture(t)
	outside := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		t.Error("the server outside the scope was contacted")
	}))
	t.Cleanup(outside.Close)
	for name, tc := range map[string]struct {
		args []string
		want string
	}{
		"directory outside":   {[]string{"scan", fx.other}, "outside the scope of engagement"},
		"host outside":        {[]string{"scan", outside.URL}, "not authorized"},
		"with --authorize":    {[]string{"scan", fx.app, "--authorize", fx.scope}, "--authorize cannot be combined"},
		"git URL":             {[]string{"scan", "https://example.test/acme/app.git"}, "git URL"},
		"unknown engagement":  {[]string{"scan", fx.code, "--engagement", "nope"}, "no such engagement"},
		"name that is a path": {[]string{"scan", fx.code, "--engagement", "../acme"}, "is not allowed"},
	} {
		t.Run(name, func(t *testing.T) {
			args := append(append([]string{}, tc.args...), "--config", fx.cfg, "--yes")
			if !strings.Contains(strings.Join(tc.args, " "), "--engagement") {
				args = append(args, "--engagement", "acme")
			}
			code, _, stderr := run(args...)
			if code != ExitUsage || !strings.Contains(stderr, tc.want) {
				t.Errorf("exit %d, want %d with %q\n%s", code, ExitUsage, tc.want, stderr)
			}
		})
	}
	if left := runDirs(t, fx.state); len(left) != 0 {
		t.Errorf("refused scans stored %d run(s)", len(left))
	}
}

// The library's write-up of a class shows in the report of every
// engagement that has a finding of that class, and an engagement's own
// write-up wins in its report only.
func TestLibraryWriteUpsReachEveryEngagement(t *testing.T) {
	fx := newEngagementFixture(t)
	if code, _, stderr := run("engagement", "new", "globex", "--client", "Globex", "--authorization", fx.auth, "--dir", fx.code, "--config", fx.cfg); code != ExitOK {
		t.Fatalf("second engagement: exit %d\n%s", code, stderr)
	}
	for _, name := range []string{"acme", "globex"} {
		if code, _, stderr := run("scan", fx.code, "--engagement", name, "--config", fx.cfg, "--yes"); code != ExitFindings {
			t.Fatalf("scan for %s: exit %d\n%s", name, code, stderr)
		}
	}
	write := func(dir, body string) {
		t.Helper()
		if err := os.MkdirAll(dir, 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "sql-injection.toml"), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write(filepath.Join(fx.state, "library"), "description = \"House description of SQL injection.\"\nremediation = \"Use parameters, as in our guide.\"\n")
	write(filepath.Join(fx.state, "engagements", "globex", "library"), "remediation = \"Use the Globex data layer.\"\n")

	_, acme, _ := run("engagement", "report", "acme", "--config", fx.cfg)
	_, globex, _ := run("engagement", "report", "globex", "--config", fx.cfg)
	for name, rep := range map[string]string{"acme": acme, "globex": globex} {
		if !strings.Contains(rep, "House description of SQL injection.") {
			t.Errorf("%s: the library description is missing:\n%s", name, rep)
		}
	}
	if !strings.Contains(acme, "Use parameters, as in our guide.") || strings.Contains(acme, "Globex data layer") {
		t.Errorf("acme does not have the library remediation alone:\n%s", acme)
	}
	if !strings.Contains(globex, "Use the Globex data layer.") || strings.Contains(globex, "as in our guide") {
		t.Errorf("globex does not have its own remediation:\n%s", globex)
	}
}

func TestEngagementCommandErrors(t *testing.T) {
	fx := newEngagementFixture(t)
	for name, tc := range map[string]struct {
		args []string
		want string
	}{
		"no subcommand":       {[]string{"engagement"}, "name a subcommand"},
		"unknown subcommand":  {[]string{"engagement", "frob"}, `unknown subcommand "frob"`},
		"new without name":    {[]string{"engagement", "new", "--client", "x"}, "name the engagement"},
		"new without client":  {[]string{"engagement", "new", "x", "--authorization", fx.auth, "--dir", fx.code}, "--client"},
		"new existing":        {[]string{"engagement", "new", "acme", "--client", "x", "--authorization", fx.auth, "--dir", fx.code}, "exists already"},
		"report unknown":      {[]string{"engagement", "report", "nope"}, "no such engagement"},
		"report bad format":   {[]string{"engagement", "report", "acme", "--format", "pdf"}, "is not markdown or json"},
		"show without name":   {[]string{"engagement", "show"}, "name one engagement"},
		"close without name":  {[]string{"engagement", "close"}, "name one engagement"},
		"list with an extra":  {[]string{"engagement", "list", "x"}, "unexpected argument"},
		"close unknown":       {[]string{"engagement", "close", "nope"}, "no such engagement"},
		"scope file not TOML": {[]string{"engagement", "new", "y", "--client", "x", "--authorization", fx.auth, "--scope-file", fx.auth}, "scope"},
	} {
		t.Run(name, func(t *testing.T) {
			args := tc.args
			if len(args) > 1 && args[1] != "frob" {
				args = append(args, "--config", fx.cfg)
			}
			code, _, stderr := run(args...)
			if code != ExitUsage || !strings.Contains(stderr, tc.want) {
				t.Errorf("exit %d, want %d with %q\n%s", code, ExitUsage, tc.want, stderr)
			}
		})
	}
	code, stdout, _ := run("engagement", "list", "--config", fx.cfg)
	if code != ExitOK || !strings.Contains(stdout, "acme") || !strings.Contains(stdout, "Acme Ltd") {
		t.Errorf("list: exit %d\n%s", code, stdout)
	}
	code, stdout, _ = run("engagement", "show", "acme", "--config", fx.cfg)
	if code != ExitOK || !strings.Contains(stdout, "Engagement acme for Acme Ltd") {
		t.Errorf("show: exit %d\n%s", code, stdout)
	}
	out := filepath.Join(t.TempDir(), "acme.md")
	if code, _, stderr := run("engagement", "report", "acme", "--out", out, "--config", fx.cfg); code != ExitOK {
		t.Fatalf("report --out: exit %d\n%s", code, stderr)
	}
	if b, err := os.ReadFile(out); err != nil || !strings.Contains(string(b), "# Engagement report") {
		t.Errorf("report --out wrote %q (%v)", b, err)
	}
	// A changed authorization document is reported on every report.
	if err := os.WriteFile(fx.auth, []byte("changed"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, stdout, stderr := run("engagement", "report", "acme", "--config", fx.cfg)
	if !strings.Contains(stderr, "has changed") || !strings.Contains(stdout, "no longer has this hash") {
		t.Errorf("a changed authorization was not reported:\nstdout: %s\nstderr: %s", stdout, stderr)
	}
}

// A command that writes to the state directory without starting a run
// still makes the directory ignore itself in git.
func TestEngagementNewMakesTheStateDirectoryIgnoreItself(t *testing.T) {
	cfg, state := stateConfig(t, "none")
	auth := filepath.Join(t.TempDir(), "sow.pdf")
	if err := os.WriteFile(auth, []byte("statement of work, signed"), 0o600); err != nil {
		t.Fatal(err)
	}
	if code, _, stderr := run("engagement", "new", "acme", "--client", "Acme Ltd", "--authorization", auth, "--dir", t.TempDir(), "--config", cfg); code != ExitOK {
		t.Fatalf("engagement new: exit %d\n%s", code, stderr)
	}
	b, err := os.ReadFile(filepath.Join(state, ".gitignore"))
	if err != nil || string(b) != "*\n" {
		t.Fatalf(".gitignore = %q, %v", b, err)
	}
}

// A running target is probed only within the engagement's dates. A
// directory scan sends nothing to the client, so outside them it is
// only warned about.
func TestScanWithEngagementKeepsToItsDates(t *testing.T) {
	fx := newEngagementFixture(t)
	if code, _, stderr := run("engagement", "new", "window", "--client", "Acme Ltd", "--start", "2027-01-04", "--end", "2027-01-31",
		"--authorization", fx.auth, "--dir", fx.code, "--scope-file", fx.scope, "--config", fx.cfg); code != ExitOK {
		t.Fatalf("engagement new: exit %d\n%s", code, stderr)
	}
	for date, want := range map[string]string{"2027-01-03": "starts on 2027-01-04", "2027-02-01": "ended on 2027-01-31"} {
		inWindow(t, date)
		code, _, stderr := run("scan", fx.app, "--engagement", "window", "--yes", "--config", fx.cfg)
		if code != ExitUsage || !strings.Contains(stderr, want) {
			t.Errorf("%s: exit %d, want %d with %q\n%s", date, code, ExitUsage, want, stderr)
		}
	}
	if left := runDirs(t, fx.state); len(left) != 0 {
		t.Errorf("refused scans stored %d run(s)", len(left))
	}
	inWindow(t, "2027-02-01")
	code, _, stderr := run("scan", fx.code, "--engagement", "window", "--offline", "--yes", "--config", fx.cfg)
	if code == ExitUsage || !strings.Contains(stderr, "ended on 2027-01-31") {
		t.Errorf("directory scan after the end: exit %d, want a warning\n%s", code, stderr)
	}
}
