package cli

import (
	"bytes"
	"encoding/json"
	"github.com/TMHSDigital/spackle/internal/schematest"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

// changesApp is a scan target whose findings a test changes between scans.
type changesApp struct {
	t      *testing.T
	cfg    string
	state  string
	target string
}

func newChangesApp(t *testing.T, extraConfig string) *changesApp {
	t.Helper()
	cfg, state := runsFixture(t, 0)
	if extraConfig != "" {
		f, err := os.OpenFile(cfg, os.O_APPEND|os.O_WRONLY, 0o600)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := f.WriteString(extraConfig); err != nil {
			t.Fatal(err)
		}
		if err := f.Close(); err != nil {
			t.Fatal(err)
		}
	}
	a := &changesApp{t: t, cfg: cfg, state: state, target: filepath.Join(filepath.Dir(cfg), "app")}
	// One flaw that will be fixed and one that stays.
	a.write("a.py", "import subprocess\n\ndef run(cmd):\n    return subprocess.run(\"sh -c \" + cmd, shell=True)\n")
	a.write("b.py", "import hashlib\n\ndef digest(pw):\n    return hashlib.md5(pw.encode()).hexdigest()\n")
	return a
}

func (a *changesApp) write(name, content string) {
	a.t.Helper()
	if err := os.WriteFile(filepath.Join(a.target, name), []byte(content), 0o644); err != nil {
		a.t.Fatal(err)
	}
}

// fixOneAddOne removes the flaw in a.py and plants a new one in c.py.
func (a *changesApp) fixOneAddOne() {
	a.write("a.py", "def run(cmd):\n    return None\n")
	a.write("c.py", "import yaml\n\ndef load(f):\n    return yaml.load(f)\n")
}

func (a *changesApp) scan(extra ...string) (code int, stderr string) {
	a.t.Helper()
	var out, errb bytes.Buffer
	args := append([]string{"scan", a.target, "--config", a.cfg, "--fail-on", "never"}, extra...)
	code = Main(args, strings.NewReader(""), &out, &errb)
	return code, errb.String()
}

// newestRun returns the directory of the run that was not in before.
func (a *changesApp) newestRun(before []string) string {
	a.t.Helper()
	seen := map[string]bool{}
	for _, n := range before {
		seen[n] = true
	}
	for _, n := range runsIn(a.t, a.state) {
		if !seen[n] {
			return filepath.Join(a.state, "runs", n)
		}
	}
	a.t.Fatal("the scan stored no new run")
	return ""
}

type changesDoc struct {
	Older, Newer string
	New          []struct{ Location string }
	Fixed        []struct{ Location string }
	Changed      []struct{ Location string }
	StillOpen    []struct{ Location string } `json:"still_open"`
}

func changedFiles(rows []struct{ Location string }) string {
	var files []string
	for _, r := range rows {
		files = append(files, strings.SplitN(r.Location, ":", 2)[0])
	}
	return strings.Join(files, ",")
}

func TestScanCompareToWritesTheChangeReport(t *testing.T) {
	a := newChangesApp(t, "")

	// The first scan has nothing to compare with, and says so without failing.
	code, stderr := a.scan("--compare-to", "latest")
	if code != ExitOK || !strings.Contains(stderr, "No earlier run of this target is stored") {
		t.Fatalf("first scan: exit %d: %s", code, stderr)
	}
	first := runsIn(t, a.state)
	if _, err := os.Stat(filepath.Join(a.state, "runs", first[0], "reports", "changes.md")); err == nil {
		t.Error("a scan with nothing to compare with wrote a change report")
	}

	a.fixOneAddOne()
	note := filepath.Join(t.TempDir(), "notes", "changes.md")
	out := filepath.Join(t.TempDir(), "out")
	code, stderr = a.scan("--compare-to", "latest", "--notify", note, "--format", "json", "--out", out)
	if code != ExitOK {
		t.Fatalf("second scan: exit %d: %s", code, stderr)
	}
	if !strings.Contains(stderr, "1 new, 1 fixed, 0 changed, 1 still open") {
		t.Errorf("stderr lacks the headline: %s", stderr)
	}
	runDir := a.newestRun(first)

	b, err := os.ReadFile(filepath.Join(runDir, "reports", "changes.json"))
	if err != nil {
		t.Fatal(err)
	}
	var doc changesDoc
	if err := json.Unmarshal(b, &doc); err != nil {
		t.Fatalf("%v: %s", err, b)
	}
	if doc.Older != first[0] || doc.Newer != filepath.Base(runDir) {
		t.Errorf("older=%q newer=%q, want %q and %q", doc.Older, doc.Newer, first[0], filepath.Base(runDir))
	}
	if changedFiles(doc.New) != "c.py" || changedFiles(doc.Fixed) != "a.py" || changedFiles(doc.StillOpen) != "b.py" || len(doc.Changed) != 0 {
		t.Fatalf("new=%q fixed=%q still=%q changed=%d\n%s", changedFiles(doc.New), changedFiles(doc.Fixed), changedFiles(doc.StillOpen), len(doc.Changed), b)
	}
	for _, path := range []string{
		filepath.Join(runDir, "reports", "changes.md"),
		filepath.Join(runDir, "reports", "changes.html"),
		filepath.Join(out, "changes.md"), filepath.Join(out, "changes.html"), filepath.Join(out, "changes.json"),
		note,
	} {
		body, err := os.ReadFile(path)
		if err != nil {
			t.Errorf("change report not written: %v", err)
			continue
		}
		if !strings.Contains(string(body), "c.py") || !strings.Contains(string(body), "a.py") {
			t.Errorf("%s does not name the new and the fixed finding", path)
		}
	}

	// A run named by id is compared with whatever it scanned.
	code, stderr = a.scan("--compare-to", first[0])
	if code != ExitOK || !strings.Contains(stderr, "compared with run "+first[0]) {
		t.Errorf("--compare-to <id>: exit %d: %s", code, stderr)
	}
}

func TestScanCompareToLatestSkipsRunsOfOtherTargets(t *testing.T) {
	a := newChangesApp(t, "")
	if code, stderr := a.scan(); code != ExitOK {
		t.Fatalf("exit %d: %s", code, stderr)
	}
	first := runsIn(t, a.state)

	// A scan of another directory is the newest run, and is not what the
	// next scan of the first target is compared with.
	other := filepath.Join(t.TempDir(), "other")
	if err := os.MkdirAll(other, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(other, "x.py"), []byte("x = 1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	var out, errb bytes.Buffer
	if code := Main([]string{"scan", other, "--config", a.cfg, "--fail-on", "never"}, strings.NewReader(""), &out, &errb); code != ExitOK {
		t.Fatalf("exit %d: %s", code, errb.String())
	}

	code, stderr := a.scan("--compare-to", "latest")
	if code != ExitOK || !strings.Contains(stderr, "compared with run "+first[0]) || strings.Contains(stderr, "different targets") {
		t.Fatalf("exit %d: %s", code, stderr)
	}
}

func TestScanCompareToRefusals(t *testing.T) {
	a := newChangesApp(t, "")
	for name, tc := range map[string]struct {
		args []string
		want string
	}{
		"notify alone":   {[]string{"--notify", filepath.Join(t.TempDir(), "n.md")}, "--compare-to"},
		"diff scan":      {[]string{"--compare-to", "latest", "--changed"}, "reports only on changed files"},
		"dry run":        {[]string{"--compare-to", "latest", "--dry-run"}, "stores no run"},
		"no such run id": {[]string{"--compare-to", "20200101-000000-00aa"}, "no runs found"},
	} {
		t.Run(name, func(t *testing.T) {
			code, stderr := a.scan(tc.args...)
			if code != ExitUsage || !strings.Contains(stderr, tc.want) {
				t.Errorf("exit %d, want %d with %q: %s", code, ExitUsage, tc.want, stderr)
			}
			if entries, _ := os.ReadDir(filepath.Join(a.state, "runs")); len(entries) != 0 {
				t.Errorf("a refused scan stored %d run(s)", len(entries))
			}
		})
	}
}

// hookServer records the change reports posted to it.
type hookServer struct {
	*httptest.Server
	mu     sync.Mutex
	bodies [][]byte
	status int
}

func newHookServer(t *testing.T) *hookServer {
	t.Helper()
	h := &hookServer{status: http.StatusOK}
	h.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		h.mu.Lock()
		defer h.mu.Unlock()
		if r.Method == http.MethodPost && r.Header.Get("Content-Type") == "application/json" {
			h.bodies = append(h.bodies, body)
		}
		w.WriteHeader(h.status)
	}))
	t.Cleanup(h.Close)
	return h
}

func (h *hookServer) posts() [][]byte {
	h.mu.Lock()
	defer h.mu.Unlock()
	return append([][]byte(nil), h.bodies...)
}

const hookEnv = "SPACKLE_TEST_NOTIFY_URL"

func TestScanCompareToPostsChangesToTheConfiguredAddress(t *testing.T) {
	hook := newHookServer(t)
	address := hook.URL + "/hooks/secret-token"
	t.Setenv(hookEnv, address)
	a := newChangesApp(t, "[output]\nnotify_url_env = \""+hookEnv+"\"\n")

	if code, stderr := a.scan("--compare-to", "latest"); code != ExitOK {
		t.Fatalf("exit %d: %s", code, stderr)
	}
	if n := len(hook.posts()); n != 0 {
		t.Fatalf("the first scan, with nothing to compare with, posted %d time(s)", n)
	}

	a.fixOneAddOne()
	code, stderr := a.scan("--compare-to", "latest")
	if code != ExitOK || !strings.Contains(stderr, "Posted the change report to the address in $"+hookEnv) {
		t.Fatalf("exit %d: %s", code, stderr)
	}
	if strings.Contains(stderr, "secret-token") {
		t.Errorf("the address is printed: %s", stderr)
	}
	posts := hook.posts()
	if len(posts) != 1 {
		t.Fatalf("posts = %d, want 1", len(posts))
	}
	var got struct {
		Text    string
		Changes changesDoc
	}
	if err := json.Unmarshal(posts[0], &got); err != nil {
		t.Fatalf("%v: %s", err, posts[0])
	}
	var body any
	if err := json.Unmarshal(posts[0], &body); err != nil {
		t.Fatal(err)
	}
	schematest.Check(t, "notify", body)
	if !strings.Contains(got.Text, "1 new, 1 fixed") || changedFiles(got.Changes.New) != "c.py" || changedFiles(got.Changes.Fixed) != "a.py" {
		t.Errorf("posted document: %s", posts[0])
	}

	// Nothing changed: nothing is posted.
	code, stderr = a.scan("--compare-to", "latest")
	if code != ExitOK || !strings.Contains(stderr, "Nothing changed") || len(hook.posts()) != 1 {
		t.Errorf("an unchanged rescan: exit %d, posts %d: %s", code, len(hook.posts()), stderr)
	}

	// A receiver that refuses the report fails the command, without the address.
	a.write("d.py", "import pickle\n\ndef load(b):\n    return pickle.loads(b)\n")
	hook.mu.Lock()
	hook.status = http.StatusGone
	hook.mu.Unlock()
	code, stderr = a.scan("--compare-to", "latest")
	if code != ExitError || !strings.Contains(stderr, "410 Gone") || strings.Contains(stderr, "secret-token") || strings.Contains(stderr, hook.URL) {
		t.Errorf("a refused post: exit %d, want %d: %s", code, ExitError, stderr)
	}
}

func TestScanCompareToMakesNoRequestUnlessConfigured(t *testing.T) {
	hook := newHookServer(t)
	t.Setenv(hookEnv, hook.URL)

	// The variable is set, but no trusted configuration names it.
	a := newChangesApp(t, "")
	if code, stderr := a.scan(); code != ExitOK {
		t.Fatalf("exit %d: %s", code, stderr)
	}
	a.fixOneAddOne()
	if code, stderr := a.scan("--compare-to", "latest"); code != ExitOK {
		t.Fatalf("exit %d: %s", code, stderr)
	}

	// It is named, and --offline is set.
	b := newChangesApp(t, "[output]\nnotify_url_env = \""+hookEnv+"\"\n")
	if code, stderr := b.scan(); code != ExitOK {
		t.Fatalf("exit %d: %s", code, stderr)
	}
	b.fixOneAddOne()
	code, stderr := b.scan("--compare-to", "latest", "--offline")
	if code != ExitOK || !strings.Contains(stderr, "--offline is set, so the change report is not posted") {
		t.Fatalf("exit %d: %s", code, stderr)
	}

	// It is named, and no change report was asked for.
	b.write("d.py", "import pickle\n\ndef load(b):\n    return pickle.loads(b)\n")
	if code, stderr := b.scan(); code != ExitOK {
		t.Fatalf("exit %d: %s", code, stderr)
	}
	if n := len(hook.posts()); n != 0 {
		t.Errorf("%d request(s) reached the address", n)
	}
}

func TestScanCompareToChecksTheAddressBeforeTheScan(t *testing.T) {
	a := newChangesApp(t, "[output]\nnotify_url_env = \""+hookEnv+"\"\n")
	for name, tc := range map[string]struct{ value, want string }{
		"unset":          {"", "is not set"},
		"plain http":     {"http://hooks.example.com/secret-token", "unencrypted"},
		"not an address": {"secret-token", "does not hold a web address"},
		"another scheme": {"ftp://hooks.example.com/secret-token", "http or https"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Setenv(hookEnv, tc.value)
			code, stderr := a.scan("--compare-to", "latest")
			if code != ExitUsage || !strings.Contains(stderr, tc.want) || !strings.Contains(stderr, "$"+hookEnv) {
				t.Errorf("exit %d, want %d with %q: %s", code, ExitUsage, tc.want, stderr)
			}
			if strings.Contains(stderr, "secret-token") {
				t.Errorf("the value of the variable is printed: %s", stderr)
			}
			if entries, _ := os.ReadDir(filepath.Join(a.state, "runs")); len(entries) != 0 {
				t.Errorf("a refused scan stored %d run(s)", len(entries))
			}
		})
	}
}
