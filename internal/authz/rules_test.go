package authz

import (
	"errors"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/TMHSDigital/spackle/internal/config"
)

func gateWith(t *testing.T, body string) (*Grant, error) {
	t.Helper()
	file := filepath.Join(t.TempDir(), "scope.toml")
	if err := os.WriteFile(file, []byte("hosts = [\"app.example.test\"]\n"+body), 0o600); err != nil {
		t.Fatal(err)
	}
	u, _ := url.Parse("https://app.example.test/")
	return Gate(u, Options{ScopeFile: file})
}

func TestScopeRulesMatch(t *testing.T) {
	g, err := gateWith(t, `
[[rule]]
id = "payments"
action = "deny"
path = "/api/payments/**"
reason = "excluded"

[[rule]]
id = "admin"
action = "ask"
path = "/admin/*"
reason = "ask first"

[[rule]]
id = "admin-delete"
action = "deny"
method = "DELETE"
path_regex = "/admin/.*"
reason = "never delete"

[[rule]]
id = "prod-tenant"
action = "deny"
param = "tenant"
value = "^prod-"
reason = "production tenants are off limits"
`)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		method, rawURL, body, ctype, want string
	}{
		{"GET", "/api/payments/v1/charge", "", "", "payments"},
		{"GET", "/api/paymentsx", "", "", ""},
		{"GET", "/admin/users", "", "", "admin"},
		{"GET", "/admin/users/7", "", "", ""},              // * does not cross /
		{"DELETE", "/admin/users", "", "", "admin-delete"}, // a deny wins over an ask
		{"GET", "/items?tenant=prod-eu", "", "", "prod-tenant"},
		{"GET", "/items?tenant=test-eu", "", "", ""},
		{"POST", "/items", "tenant=prod-us&x=1", "application/x-www-form-urlencoded", "prod-tenant"},
		{"POST", "/items", `{"tenant":"prod-us"}`, "application/json", "prod-tenant"},
		{"POST", "/items", `{"tenant":"dev"}`, "application/json", ""},
	} {
		u, _ := url.Parse("https://app.example.test" + tc.rawURL)
		r := g.Rule(tc.method, u, []byte(tc.body), tc.ctype)
		got := ""
		if r != nil {
			got = r.ID
		}
		if got != tc.want {
			t.Errorf("%s %s %s: rule %q, want %q", tc.method, tc.rawURL, tc.body, got, tc.want)
		}
	}
}

func TestBadScopeRulesAreRefused(t *testing.T) {
	for name, body := range map[string]string{
		"bad regex":      "[[rule]]\nid = \"x\"\naction = \"deny\"\npath_regex = \"(\"\nreason = \"r\"\n",
		"bad action":     "[[rule]]\nid = \"x\"\naction = \"allow\"\npath = \"/a\"\nreason = \"r\"\n",
		"no id":          "[[rule]]\naction = \"deny\"\npath = \"/a\"\nreason = \"r\"\n",
		"matches all":    "[[rule]]\nid = \"x\"\naction = \"deny\"\nreason = \"r\"\n",
		"no reason":      "[[rule]]\nid = \"x\"\naction = \"deny\"\npath = \"/a\"\n",
		"value no param": "[[rule]]\nid = \"x\"\naction = \"deny\"\npath = \"/a\"\nvalue = \"v\"\nreason = \"r\"\n",
		"same id twice":  "[[rule]]\nid = \"x\"\naction = \"deny\"\npath = \"/a\"\nreason = \"r\"\n[[rule]]\nid = \"x\"\naction = \"deny\"\npath = \"/b\"\nreason = \"r\"\n",
	} {
		if _, err := gateWith(t, body); !errors.Is(err, ErrNotAuthorized) || !strings.Contains(err.Error(), "scope rule") {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// A deny rule over an identity's login path fails at the start, so the
// conflict is seen before anything is sent.
func TestDenyRuleOverALoginFailsAtStart(t *testing.T) {
	_, err := gateWith(t, `
[[identity]]
name = "alice"
host = "app.example.test"
login = "form"
path = "/account/login"
username_env = "A_USER"
password_env = "A_PASS"

[[rule]]
id = "no-account"
action = "deny"
path = "/account/**"
reason = "account pages are excluded"
`)
	if err == nil || !strings.Contains(err.Error(), `"no-account" denies the login of identity "alice"`) {
		t.Fatalf("err = %v", err)
	}
}

// The configuration's rules apply on top of a scope file's: rules only
// restrict.
func TestConfigRulesAddToAScopeFile(t *testing.T) {
	file := filepath.Join(t.TempDir(), "scope.toml")
	if err := os.WriteFile(file, []byte("hosts = [\"app.example.test\"]\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	u, _ := url.Parse("https://app.example.test/")
	g, err := Gate(u, Options{ScopeFile: file, Config: config.Scope{Rules: []config.ScopeRule{{ID: "cfg", Action: "deny", Path: "/x", Reason: "r"}}}})
	if err != nil {
		t.Fatal(err)
	}
	x, _ := url.Parse("https://app.example.test/x")
	if r := g.Rule("GET", x, nil, ""); r == nil || r.ID != "cfg" {
		t.Fatalf("rule = %+v", r)
	}
}
