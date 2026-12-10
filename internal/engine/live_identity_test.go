package engine

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/TMHSDigital/spackle/internal/config"
	"github.com/TMHSDigital/spackle/internal/finding"
	"github.com/TMHSDigital/spackle/internal/llm"
)

const (
	aliceUserEnv, alicePassEnv = "SPACKLE_TEST_ALICE_USER", "SPACKLE_TEST_ALICE_PASS"
	bobUserEnv, bobPassEnv     = "SPACKLE_TEST_BOB_USER", "SPACKLE_TEST_BOB_PASS"
	alicePassword              = "alice-" + "Wq8Lm3Zt6Rv1"
	bobPassword                = "bob-" + "Hn5Kc9Xd2Py7"
)

// ordersApp is a small shop with a form login. Each user's dashboard links
// that user's own order. With idor set, /api/orders/{id} returns any order
// to anyone who is logged in; without it, only to the order's owner.
type ordersApp struct {
	*httptest.Server
	idor bool

	mu       sync.Mutex
	sessions map[string]string // session id -> user
	logins   int
}

var orderOwner = map[string]string{"1001": "alice", "2002": "bob"}

func newOrdersApp(t *testing.T, idor bool) *ordersApp {
	t.Helper()
	app := &ordersApp{idor: idor, sessions: map[string]string{}}
	passwords := map[string]string{"alice": alicePassword, "bob": bobPassword}
	user := func(r *http.Request) string {
		ck, err := r.Cookie("sid")
		if err != nil {
			return ""
		}
		app.mu.Lock()
		defer app.mu.Unlock()
		return app.sessions[ck.Value]
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprint(w, `<html><body><h1>Shop</h1><a href="/dashboard">Your orders</a> <a href="/about">About</a></body></html>`)
	})
	mux.HandleFunc("/about", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprint(w, `<html><body>We sell things. Every visitor sees this page, logged in or not.</body></html>`)
	})
	mux.HandleFunc("/login", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		if r.Method != http.MethodPost {
			fmt.Fprint(w, `<html><body><form method="post" action="/login"><input name="username"><input name="password" type="password"></form></body></html>`)
			return
		}
		name := r.FormValue("username")
		if passwords[name] == "" || r.FormValue("password") != passwords[name] {
			fmt.Fprint(w, `<html><body>Invalid credentials.</body></html>`)
			return
		}
		var b [16]byte
		_, _ = rand.Read(b[:])
		sid := hex.EncodeToString(b[:])
		app.mu.Lock()
		app.sessions[sid] = name
		app.logins++
		app.mu.Unlock()
		http.SetCookie(w, &http.Cookie{Name: "sid", Value: sid, Path: "/", HttpOnly: true})
		http.Redirect(w, r, "/dashboard", http.StatusFound)
	})
	mux.HandleFunc("/dashboard", func(w http.ResponseWriter, r *http.Request) {
		name := user(r)
		if name == "" {
			http.Redirect(w, r, "/login", http.StatusFound)
			return
		}
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprintf(w, `<html><body><h1>Orders of %s</h1>`, name)
		for id, owner := range orderOwner {
			if owner == name {
				fmt.Fprintf(w, `<a href="/api/orders/%s">Order %s</a>`, id, id)
			}
		}
		fmt.Fprint(w, `</body></html>`)
	})
	mux.HandleFunc("/api/orders/", func(w http.ResponseWriter, r *http.Request) {
		name := user(r)
		if name == "" {
			http.Error(w, `{"error":"log in first"}`, http.StatusUnauthorized)
			return
		}
		id := strings.TrimPrefix(r.URL.Path, "/api/orders/")
		owner, ok := orderOwner[id]
		if !ok || (!app.idor && owner != name) {
			http.Error(w, `{"error":"no such order"}`, http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, `{"id":%s,"owner":%q,"items":["blue kettle","spare lid"],"ship_to":"12 Harbour Road, flat of %s","total":"48.50"}`, id, owner, owner)
	})
	app.Server = httptest.NewServer(mux)
	t.Cleanup(app.Close)
	return app
}

// sessionIDs returns every session id the app handed out.
func (a *ordersApp) sessionIDs() []string {
	a.mu.Lock()
	defer a.mu.Unlock()
	var out []string
	for sid := range a.sessions {
		out = append(out, sid)
	}
	return out
}

// identityScopeFile is a scope for the app with alice and bob.
func identityScopeFile(t *testing.T, rawURL string) string {
	t.Helper()
	u, err := url.Parse(rawURL)
	if err != nil {
		t.Fatal(err)
	}
	var b strings.Builder
	fmt.Fprintf(&b, "hosts = [%q]\nrequests_per_second = 50\n", u.Host)
	for _, id := range [][3]string{{"alice", aliceUserEnv, alicePassEnv}, {"bob", bobUserEnv, bobPassEnv}} {
		fmt.Fprintf(&b, "\n[[identity]]\nname = %q\nhost = %q\nlogin = \"form\"\npath = \"/login\"\nusername_env = %q\npassword_env = %q\nsuccess_cookie = \"sid\"\nfailure_text = \"Invalid credentials\"\n", id[0], u.Host, id[1], id[2])
	}
	p := filepath.Join(t.TempDir(), "scope.toml")
	if err := os.WriteFile(p, []byte(b.String()), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func setIdentityEnv(t *testing.T) {
	t.Helper()
	t.Setenv(aliceUserEnv, "alice")
	t.Setenv(alicePassEnv, alicePassword)
	t.Setenv(bobUserEnv, "bob")
	t.Setenv(bobPassEnv, bobPassword)
}

func accessFindings(fs []finding.Finding) []finding.Finding {
	var out []finding.Finding
	for _, f := range fs {
		if f.Class == "broken-access-control" {
			out = append(out, f)
		}
	}
	return out
}

// assertNoSecret fails when a password or a session id is anywhere in the
// state directory: the ledger, the exchanges, the reports.
func assertNoSecret(t *testing.T, stateDir string, secrets []string) {
	t.Helper()
	err := filepath.WalkDir(stateDir, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		raw, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		for _, s := range secrets {
			if strings.Contains(string(raw), s) {
				t.Errorf("%s holds a password or a session id", p)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

// An order that the application shows only to its owner, and returns to
// any logged-in user, is a demonstrated finding with both exchanges.
func TestLiveScanFindsAnotherUsersOrder(t *testing.T) {
	setIdentityEnv(t)
	app := newOrdersApp(t, true)
	o := liveOpts(t, app.URL)
	o.ScopeFile = identityScopeFile(t, app.URL)
	o.Yes = true
	res, err := Run(context.Background(), o)
	if err != nil {
		t.Fatal(err)
	}
	found := accessFindings(res.Run.Findings)
	if len(found) != 2 {
		for _, f := range res.Run.Findings {
			t.Logf("finding: %s (%s)", f.Title, f.Class)
		}
		t.Fatalf("got %d broken-access-control findings, want 2: bob reads alice's order and alice reads bob's", len(found))
	}
	titles := map[string]bool{}
	for _, f := range found {
		titles[f.Title] = true
		if f.Confidence.Level != finding.ConfidenceDemonstrated || f.Proof.Status != finding.ProofDemonstrated {
			t.Errorf("%s: confidence %s, proof %s, want demonstrated", f.Title, f.Confidence.Level, f.Proof.Status)
		}
		if len(f.Proof.Artifacts) != 2 {
			t.Errorf("%s: %d exchange(s) as proof, want the owner's and the other's", f.Title, len(f.Proof.Artifacts))
		}
		for _, ref := range f.Proof.Artifacts {
			raw, err := os.ReadFile(filepath.Join(res.RunDir, filepath.FromSlash(ref)))
			if err != nil {
				t.Errorf("%s: proof %s is not stored: %v", f.Title, ref, err)
				continue
			}
			var ex struct {
				Status     int
				ReqHeaders map[string]string `json:"request_headers"`
				RespBody   string            `json:"response_body"`
			}
			if err := json.Unmarshal(raw, &ex); err != nil {
				t.Fatal(err)
			}
			if ex.Status != http.StatusOK || !strings.Contains(ex.RespBody, "Harbour Road") {
				t.Errorf("%s: exchange %s is not the order: status %d", f.Title, ref, ex.Status)
			}
			if ck := ex.ReqHeaders["Cookie"]; ck == "" || strings.Contains(ck, "sid=") {
				t.Errorf("%s: exchange %s stores the Cookie header as %q, want it sent and masked", f.Title, ref, ck)
			}
		}
	}
	for _, want := range []string{
		"bob can read a page shown only to alice: /api/orders/1001",
		"alice can read a page shown only to bob: /api/orders/2002",
	} {
		if !titles[want] {
			t.Errorf("no finding titled %q; got %v", want, titles)
		}
	}
	// Without a session the order is refused, so nothing is reported for
	// the visitor who is not logged in.
	for title := range titles {
		if strings.Contains(title, "without logging in") {
			t.Errorf("unexpected finding: %s", title)
		}
	}
	if !containsNote(res.Run.Notes, "The identity alice logged in to") || !containsNote(res.Run.Notes, "Access control was checked between the identities alice, bob") {
		t.Errorf("the report does not say who logged in and what was compared: %v", res.Run.Notes)
	}
	if containsNote(res.Run.Notes, "No login was performed") {
		t.Errorf("the report still says no login was performed: %v", res.Run.Notes)
	}
	assertNoSecret(t, o.Config.StateDir, append(app.sessionIDs(), alicePassword, bobPassword))
}

// The same application with an ownership check yields no such finding.
func TestLiveScanWithOwnershipChecksIsClean(t *testing.T) {
	setIdentityEnv(t)
	app := newOrdersApp(t, false)
	o := liveOpts(t, app.URL)
	o.ScopeFile = identityScopeFile(t, app.URL)
	o.Yes = true
	res, err := Run(context.Background(), o)
	if err != nil {
		t.Fatal(err)
	}
	if found := accessFindings(res.Run.Findings); len(found) != 0 {
		t.Errorf("an application that checks ownership got %d broken-access-control finding(s): %s", len(found), found[0].Title)
	}
	if !containsNote(res.Run.Notes, "Access control was checked between the identities alice, bob") {
		t.Errorf("the report does not say the comparison ran: %v", res.Run.Notes)
	}
	assertNoSecret(t, o.Config.StateDir, append(app.sessionIDs(), alicePassword, bobPassword))
}

// What reaches a model holds no password and no session, and the request
// tool tells it which identities it can send a request as.
func TestLiveScanIdentitiesKeepCredentialsFromTheModel(t *testing.T) {
	setIdentityEnv(t)
	app := newOrdersApp(t, true)
	fake := llm.NewFake()
	fake.Handler = func(llm.Request, int) (llm.Response, error) {
		return answer(`{"verdict":"not_confirmed","reason":"Checked."}`), nil
	}
	o := liveOpts(t, app.URL)
	o.ScopeFile = identityScopeFile(t, app.URL)
	o.Yes = true
	o.Config.Model = config.Model{Provider: "ollama", Model: "fake-model"}
	// Not wrapped in the redacting provider: what the client hands on must
	// already be clean.
	o.ProviderFactory = func(config.Model) (llm.Provider, error) { return fake, nil }
	if _, err := Run(context.Background(), o); err != nil {
		t.Fatal(err)
	}
	if len(fake.Requests) == 0 {
		t.Fatal("no finding reached the model")
	}
	b, _ := json.Marshal(fake.Requests)
	for _, secret := range append(app.sessionIDs(), alicePassword, bobPassword) {
		if strings.Contains(string(b), secret) {
			t.Error("the model received a password or a session id")
		}
	}
	if !strings.Contains(string(b), "The operator logged in these identities: alice, bob") {
		t.Error("the request tool does not tell the model which identities exist")
	}
}

// A login that cannot work stops the run before anything else is sent, and
// the message names variables, never values.
func TestLiveScanIdentityProblemsAreRefused(t *testing.T) {
	app := newOrdersApp(t, true)
	for name, tc := range map[string]struct {
		env     map[string]string
		want    string
		refused bool
	}{
		"password not set": {map[string]string{aliceUserEnv: "alice", alicePassEnv: "", bobUserEnv: "bob", bobPassEnv: bobPassword}, "$" + "", true},
		"password short":   {map[string]string{aliceUserEnv: "alice", alicePassEnv: "short", bobUserEnv: "bob", bobPassEnv: bobPassword}, "shorter than", true},
		"wrong password":   {map[string]string{aliceUserEnv: "alice", alicePassEnv: "not-the-" + "password-1", bobUserEnv: "bob", bobPassEnv: bobPassword}, "was not logged in", false},
	} {
		t.Run(name, func(t *testing.T) {
			for k, v := range tc.env {
				t.Setenv(k, v)
			}
			before := app.logins
			o := liveOpts(t, app.URL)
			o.ScopeFile = identityScopeFile(t, app.URL)
			o.Yes = true
			_, err := Run(context.Background(), o)
			if err == nil {
				t.Fatal("the run was not stopped")
			}
			if errors.Is(err, ErrRefused) != tc.refused {
				t.Errorf("refused before the run = %v, want %v: %v", errors.Is(err, ErrRefused), tc.refused, err)
			}
			if tc.want != "$" && !strings.Contains(err.Error(), tc.want) {
				t.Errorf("error %q lacks %q", err, tc.want)
			}
			if !strings.Contains(err.Error(), alicePassEnv) {
				t.Errorf("error %q does not name the variable", err)
			}
			for _, v := range tc.env {
				if len(v) > 5 && v != "alice" && strings.Contains(err.Error(), v) {
					t.Errorf("error %q holds a value", err)
				}
			}
			if app.logins != before {
				t.Errorf("a login succeeded although the run was stopped")
			}
		})
	}
}
