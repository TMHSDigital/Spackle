package dast

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"

	"github.com/TMHSDigital/spackle/internal/authz"
	"github.com/TMHSDigital/spackle/internal/config"
)

const (
	testPassword = "pass-" + "Jx4Tn8Vb2Lq6"
	testToken    = "tok-" + "Zr7Md3Hp9Wc5Ky1"
)

// tokenApp issues a token at /api/token and serves /api/me to its bearer.
// expire makes the next n authenticated requests answer 401, as a session
// that ended would.
type tokenApp struct {
	*httptest.Server
	mu      sync.Mutex
	logins  int
	expire  int
	lastReq *http.Request
	bodies  []string
}

func newTokenApp(t *testing.T) *tokenApp {
	t.Helper()
	app := &tokenApp{}
	mux := http.NewServeMux()
	mux.HandleFunc("/api/token", func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		var in map[string]string
		_ = json.Unmarshal(raw, &in)
		app.mu.Lock()
		app.bodies = append(app.bodies, string(raw))
		app.mu.Unlock()
		if r.Method != http.MethodPost || in["user"] != "carol" || in["secret"] != testPassword || in["grant_type"] != "password" {
			http.Error(w, `{"error":"bad credentials"}`, http.StatusForbidden)
			return
		}
		app.mu.Lock()
		app.logins++
		app.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, `{"data":{"token":%q,"expires_in":3600}}`, testToken)
	})
	mux.HandleFunc("/api/me", func(w http.ResponseWriter, r *http.Request) {
		app.mu.Lock()
		app.lastReq = r.Clone(context.Background())
		expired := app.expire > 0
		if expired {
			app.expire--
		}
		app.mu.Unlock()
		if expired || r.Header.Get("X-Session") != "Token "+testToken {
			http.Error(w, `{"error":"unauthorized"}`, http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		// Echoes the header, as a debug endpoint would.
		fmt.Fprintf(w, `{"user":"carol","sent":%q}`, r.Header.Get("X-Session"))
	})
	app.Server = httptest.NewServer(mux)
	t.Cleanup(app.Close)
	return app
}

func tokenIdentity(host string) string {
	return fmt.Sprintf("requests_per_second = 50\n[[identity]]\nname = \"carol\"\nhost = %q\nlogin = \"token\"\npath = \"/api/token\"\nusername_field = \"user\"\npassword_field = \"secret\"\nusername_env = \"U\"\npassword_env = \"P\"\ntoken_path = \"data.token\"\nheader = \"X-Session\"\nscheme = \"Token\"\n[identity.fields]\ngrant_type = \"password\"\n", host)
}

func loginOf(t *testing.T, c *Client, name, username, password string) Login {
	t.Helper()
	for _, id := range c.grant.Scope().Identities {
		if id.Name == name {
			return Login{Identity: id, Scheme: "http", Username: username, Password: password}
		}
	}
	t.Fatalf("the scope has no identity %q", name)
	return Login{}
}

func assertClean(t *testing.T, c *Client, secrets ...string) {
	t.Helper()
	b, err := json.Marshal(c.Exchanges())
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range secrets {
		if strings.Contains(string(b), s) {
			t.Errorf("the recorded exchanges hold a secret:\n%s", b)
		}
	}
}

func TestTokenLoginSendsAndHidesTheToken(t *testing.T) {
	app := newTokenApp(t)
	c := clientFor(t, app.URL, tokenIdentity(hostOf(t, app.URL)), ClientOptions{})
	ctx := context.Background()
	if err := c.Login(ctx, loginOf(t, c, "carol", "carol", testPassword)); err != nil {
		t.Fatal(err)
	}
	if got := c.Identities(); len(got) != 1 || got[0] != "carol" {
		t.Fatalf("Identities() = %v", got)
	}
	// The login is a POST although the scope allows safe methods only; no
	// other POST is.
	if _, err := c.Do(ctx, "POST", app.URL+"/api/me", nil, nil); !errors.Is(err, authz.ErrNotAuthorized) {
		t.Errorf("a POST that is not the login was not refused: %v", err)
	}

	ex, err := c.Do(ctx, "GET", app.URL+"/api/me", nil, nil)
	if err != nil || ex.Status != http.StatusOK {
		t.Fatalf("status %d: %v", ex.Status, err)
	}
	if ex.ReqHeaders["X-Session"] != masked {
		t.Errorf("the token header is stored as %q, want it masked", ex.ReqHeaders["X-Session"])
	}
	if !strings.Contains(ex.RespBody, "[REDACTED:") {
		t.Errorf("the echoed token is not replaced in the response body: %s", ex.RespBody)
	}
	assertClean(t, c, testPassword, testToken)

	// Without a session, and as an unknown identity.
	anon, err := c.DoAs(ctx, Anonymous, "GET", app.URL+"/api/me", nil, nil)
	if err != nil || anon.Status != http.StatusUnauthorized {
		t.Errorf("anonymous: status %d: %v", anon.Status, err)
	}
	if _, ok := anon.ReqHeaders["X-Session"]; ok {
		t.Error("the anonymous request carried the identity's header")
	}
	if _, err := c.DoAs(ctx, "mallory", "GET", app.URL+"/api/me", nil, nil); err == nil || !strings.Contains(err.Error(), "carol, anonymous") {
		t.Errorf("an unknown identity: %v", err)
	}
}

func TestSessionIsRenewedAfter401(t *testing.T) {
	app := newTokenApp(t)
	c := clientFor(t, app.URL, tokenIdentity(hostOf(t, app.URL)), ClientOptions{})
	ctx := context.Background()
	if err := c.Login(ctx, loginOf(t, c, "carol", "carol", testPassword)); err != nil {
		t.Fatal(err)
	}
	app.mu.Lock()
	app.expire = 1
	app.mu.Unlock()
	ex, err := c.Do(ctx, "GET", app.URL+"/api/me", nil, nil)
	if err != nil || ex.Status != http.StatusOK {
		t.Fatalf("after the session ended: status %d: %v", ex.Status, err)
	}
	if app.logins != 2 {
		t.Errorf("logins = %d, want a second one after the 401", app.logins)
	}

	// A target that keeps answering 401 does not turn the cap into logins.
	app.mu.Lock()
	app.expire = 1000
	app.mu.Unlock()
	for range 6 {
		if ex, _ := c.Do(ctx, "GET", app.URL+"/api/me", nil, nil); ex.Status != http.StatusUnauthorized {
			t.Fatalf("status %d, want 401", ex.Status)
		}
	}
	if app.logins > 1+maxRelogins {
		t.Errorf("logins = %d, want at most %d", app.logins, 1+maxRelogins)
	}
	assertClean(t, c, testPassword, testToken)
}

func TestLoginFailuresSayWhatToCheck(t *testing.T) {
	app := newTokenApp(t)
	host := hostOf(t, app.URL)
	for name, tc := range map[string]struct {
		extra, password, want string
	}{
		"wrong password": {tokenIdentity(host), "wrong-" + "password-9", "answered with an error status"},
		"wrong path":     {strings.Replace(tokenIdentity(host), `token_path = "data.token"`, `token_path = "access_token"`, 1), testPassword, `no token of at least 8 characters at "access_token"`},
		"short password": {tokenIdentity(host), "zq4x9", "is refused"},
	} {
		t.Run(name, func(t *testing.T) {
			c := clientFor(t, app.URL, tc.extra, ClientOptions{})
			err := c.Login(context.Background(), loginOf(t, c, "carol", "carol", tc.password))
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("error = %v, want one with %q", err, tc.want)
			}
			if strings.Contains(err.Error(), tc.password) || strings.Contains(err.Error(), testToken) {
				t.Errorf("the error holds a secret: %v", err)
			}
			if len(c.Identities()) != 0 {
				t.Error("a failed login left an identity behind")
			}
			assertClean(t, c, tc.password, testToken)
		})
	}
}

// A form login whose cookie is too short to hide is refused, and a session
// is never sent to another host of the scope.
func TestFormLoginCookieRules(t *testing.T) {
	var otherCookie string
	other := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		otherCookie = r.Header.Get("Cookie")
	}))
	t.Cleanup(other.Close)
	short := false
	app := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/login" && short:
			http.SetCookie(w, &http.Cookie{Name: "sid", Value: "7"})
		case r.URL.Path == "/login":
			http.SetCookie(w, &http.Cookie{Name: "sid", Value: "sid-" + "Pq3Xv8Nd5Tm2"})
		case r.URL.Path == "/away":
			http.Redirect(w, r, other.URL+"/landing", http.StatusFound)
		}
	}))
	t.Cleanup(app.Close)
	identity := func(host string) string {
		return fmt.Sprintf("[[identity]]\nname = \"dave\"\nhost = %q\nlogin = \"form\"\npath = \"/login\"\nusername_env = \"U\"\npassword_env = \"P\"\n", host)
	}
	newClient := func() *Client {
		g := twoHostGrant(t, app.URL, other.URL, identity(hostOf(t, app.URL)))
		c, err := NewClient(g, ClientOptions{})
		if err != nil {
			t.Fatal(err)
		}
		return c
	}

	short = true
	c := newClient()
	err := c.Login(context.Background(), loginOf(t, c, "dave", "dave", testPassword))
	if err == nil || !strings.Contains(err.Error(), "no cookie with a value of at least 8 characters") {
		t.Fatalf("a one-character session cookie: %v", err)
	}

	short = false
	c = newClient()
	if err := c.Login(context.Background(), loginOf(t, c, "dave", "dave", testPassword)); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Do(context.Background(), "GET", app.URL+"/away", nil, nil); err != nil {
		t.Fatal(err)
	}
	if otherCookie != "" {
		t.Errorf("the session cookie followed a redirect to another host: %q", otherCookie)
	}
	if _, err := c.Do(context.Background(), "GET", other.URL+"/direct", nil, nil); err != nil || otherCookie != "" {
		t.Errorf("the session cookie was sent to another host of the scope: %q (%v)", otherCookie, err)
	}
	assertClean(t, c, testPassword, "sid-"+"Pq3Xv8Nd5Tm2")
}

func TestHTTPToolSendsAsAnIdentity(t *testing.T) {
	app := newTokenApp(t)
	c := clientFor(t, app.URL, tokenIdentity(hostOf(t, app.URL)), ClientOptions{})
	base, err := url.Parse(app.URL)
	if err != nil {
		t.Fatal(err)
	}
	tool := HTTPTool(c, base)
	if strings.Contains(tool.Def().Description, "identities") {
		t.Error("the tool names identities before any logged in")
	}
	if err := c.Login(context.Background(), loginOf(t, c, "carol", "carol", testPassword)); err != nil {
		t.Fatal(err)
	}
	if desc := tool.Def().Description; !strings.Contains(desc, "these identities: carol") || strings.Contains(desc, testToken) {
		t.Errorf("tool description: %s", desc)
	}
	run := func(args string) (string, error) { return tool.Run(context.Background(), json.RawMessage(args)) }

	out, err := run(`{"url":"/api/me"}`)
	if err != nil || !strings.Contains(out, "HTTP 200") {
		t.Errorf("default identity: %v\n%s", err, out)
	}
	out, err = run(`{"url":"/api/me","as":"anonymous"}`)
	if err != nil || !strings.Contains(out, "HTTP 401") {
		t.Errorf("anonymous: %v\n%s", err, out)
	}
	out, err = run(`{"url":"/api/me","as":"carol"}`)
	if err != nil || !strings.Contains(out, "HTTP 200") || strings.Contains(out, testToken) {
		t.Errorf("as carol: %v\n%s", err, out)
	}
	before := c.Requests()
	if _, err = run(`{"url":"/api/me","as":"root"}`); err == nil || !strings.Contains(err.Error(), "not an identity of this run") || c.Requests() != before {
		t.Errorf("an unknown identity: %v (requests %d -> %d)", err, before, c.Requests())
	}
	// A caller's own Cookie or session header does not replace the identity's.
	out, err = run(`{"url":"/api/me","headers":{"X-Session":"Token forged-value-123"}}`)
	if err != nil || !strings.Contains(out, "HTTP 200") {
		t.Errorf("a forged session header replaced the identity's: %v\n%s", err, out)
	}
}

func TestSimilarity(t *testing.T) {
	order := `{"id":1001,"owner":"alice","items":["blue kettle","spare lid"],"ship_to":"12 Harbour Road","total":"48.50"}`
	for name, tc := range map[string]struct {
		a, b string
		same bool
	}{
		"equal":              {order, order, true},
		"a token differs":    {order + ` csrf=a81f`, order + ` csrf=7c20`, true},
		"an error page":      {order, `{"error":"no such order"}`, false},
		"a login page":       {order, `<html><body><form action="/login"><input name="username"></form></body></html>`, false},
		"another order":      {order, `{"id":2002,"owner":"bob","items":["green teapot"],"ship_to":"3 Mill Lane","total":"19.00"}`, false},
		"empty against text": {"", order, false},
	} {
		if got := similarity([]byte(tc.a), []byte(tc.b)) >= accessSimilar; got != tc.same {
			t.Errorf("%s: similar = %v (%.2f), want %v", name, got, similarity([]byte(tc.a), []byte(tc.b)), tc.same)
		}
	}
}

func TestIdentityScopeProblems(t *testing.T) {
	inScope := func(h string) bool { return h == "app.test:8080" }
	good := config.ScopeIdentity{Name: "alice", Host: "app.test:8080", Login: "form", Path: "/login", UsernameEnv: "U", PasswordEnv: "P"}
	if p := config.IdentityProblems([]config.ScopeIdentity{good}, inScope); len(p) != 0 {
		t.Fatalf("a good entry has problems: %v", p)
	}
	for name, tc := range map[string]struct {
		change func(*config.ScopeIdentity)
		want   string
	}{
		"name":            {func(i *config.ScopeIdentity) { i.Name = "Alice Smith" }, "is not usable"},
		"anonymous":       {func(i *config.ScopeIdentity) { i.Name = "anonymous" }, "is taken"},
		"host":            {func(i *config.ScopeIdentity) { i.Host = "evil.test" }, "not one of the [scope] hosts"},
		"login kind":      {func(i *config.ScopeIdentity) { i.Login = "oauth" }, `choose "form"`},
		"path with query": {func(i *config.ScopeIdentity) { i.Path = "/login?next=/admin" }, "with no query"},
		"path traversal":  {func(i *config.ScopeIdentity) { i.Path = "/a/../login" }, "starting with /"},
		"password value":  {func(i *config.ScopeIdentity) { i.PasswordEnv = "hunter2 is my password" }, "NAME of an environment variable"},
		"same fields":     {func(i *config.ScopeIdentity) { i.UsernameField, i.PasswordField = "x", "x" }, "two different field names"},
		"token header":    {func(i *config.ScopeIdentity) { i.Login, i.Header = "token", "Host" }, "cannot carry the token"},
		"token path":      {func(i *config.ScopeIdentity) { i.Login, i.TokenPath = "token", "data..token" }, "does not name a place"},
	} {
		id := good
		tc.change(&id)
		if p := strings.Join(config.IdentityProblems([]config.ScopeIdentity{id}, inScope), "; "); !strings.Contains(p, tc.want) {
			t.Errorf("%s: problems %q lack %q", name, p, tc.want)
		}
	}
	twice := config.IdentityProblems([]config.ScopeIdentity{good, good}, inScope)
	if !strings.Contains(strings.Join(twice, "; "), "more than once") {
		t.Errorf("a duplicate name: %v", twice)
	}
	many := make([]config.ScopeIdentity, config.MaxIdentities+1)
	for i := range many {
		many[i] = good
		many[i].Name = fmt.Sprintf("user%d", i)
	}
	if p := strings.Join(config.IdentityProblems(many, inScope), "; "); !strings.Contains(p, "at most") {
		t.Errorf("too many identities: %v", p)
	}
}

// Most applications answer a lost session with a redirect to the login
// page, not a 401. The client takes that as the end of the session too,
// logs in again and resends the request, and counts the renewal (#311).
func TestSessionIsRenewedAfterARedirectToTheLogin(t *testing.T) {
	var mu sync.Mutex
	logins, expire := 0, 0
	const sid = "sid-" + "Wq5Rt9Ym3Kc7"
	app := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		switch r.URL.Path {
		case "/login":
			if r.Method == http.MethodPost {
				logins++
				http.SetCookie(w, &http.Cookie{Name: "sid", Value: sid})
				return
			}
			_, _ = io.WriteString(w, "<form method=post action=/login></form>")
		case "/dashboard":
			c, err := r.Cookie("sid")
			if expire > 0 || err != nil || c.Value != sid {
				if expire > 0 {
					expire--
				}
				http.Redirect(w, r, "/login?next=/dashboard", http.StatusFound)
				return
			}
			_, _ = io.WriteString(w, "welcome dave")
		}
	}))
	t.Cleanup(app.Close)
	ident := fmt.Sprintf("requests_per_second = 50\n[[identity]]\nname = \"dave\"\nhost = %q\nlogin = \"form\"\npath = \"/login\"\nusername_env = \"U\"\npassword_env = \"P\"\n", hostOf(t, app.URL))
	c := clientFor(t, app.URL, ident, ClientOptions{})
	ctx := context.Background()
	if err := c.Login(ctx, loginOf(t, c, "dave", "dave", testPassword)); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	expire = 1
	mu.Unlock()
	ex, err := c.Do(ctx, "GET", app.URL+"/dashboard", nil, nil)
	if err != nil || ex.Status != http.StatusOK || !strings.Contains(ex.RespBody, "welcome dave") {
		t.Fatalf("after the session ended: status %d body %q: %v", ex.Status, ex.RespBody, err)
	}
	mu.Lock()
	n := logins
	mu.Unlock()
	if n != 2 || c.Renewed()["dave"] != 1 {
		t.Errorf("logins = %d, renewed = %v, want a second login after the redirect", n, c.Renewed())
	}
	// Asking for the login page is not a lost session.
	if _, err := c.Do(ctx, "GET", app.URL+"/login", nil, nil); err != nil {
		t.Fatal(err)
	}
	if c.Renewed()["dave"] != 1 {
		t.Errorf("renewed = %v after a request for the login page", c.Renewed())
	}
	assertClean(t, c, testPassword, sid)
}
