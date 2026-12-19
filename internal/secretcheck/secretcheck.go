// Package secretcheck says what kind of credential a found secret is, from
// its format alone, and, when the operator turns it on, asks the issuer
// whether it still works. A check is one read-only identity call to the
// issuer's own API, at a host fixed in this file: never a host taken from
// the target, and never a call that changes anything. The result is live,
// revoked or unknown, with the account the issuer names, never the value.
package secretcheck

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// Kind is what a secret is, judged from its format.
type Kind struct {
	Provider string // github, slack, stripe, aws, ...
	Type     string // a short description: "GitHub personal access token (classic)"
	// Test is true for a key that only works against a provider's test
	// environment, such as Stripe test mode.
	Test bool
	// Temporary is true for a credential that expires by itself within
	// hours, such as AWS STS keys and GitHub App installation tokens.
	Temporary bool
	// Verifiable is true when Verify has an identity call for it.
	Verifiable bool
}

type prefixKind struct {
	prefix string
	kind   Kind
}

var prefixes = map[string][]prefixKind{
	"github-token": {
		{"ghp_", Kind{Provider: "github", Type: "GitHub personal access token (classic)", Verifiable: true}},
		{"github_pat_", Kind{Provider: "github", Type: "GitHub fine-grained personal access token", Verifiable: true}},
		{"gho_", Kind{Provider: "github", Type: "GitHub OAuth access token", Verifiable: true}},
		{"ghu_", Kind{Provider: "github", Type: "GitHub App user access token", Verifiable: true}},
		{"ghs_", Kind{Provider: "github", Type: "GitHub App installation token, which expires within an hour", Temporary: true, Verifiable: true}},
		{"ghr_", Kind{Provider: "github", Type: "GitHub App refresh token"}},
	},
	"slack-token": {
		{"xoxb-", Kind{Provider: "slack", Type: "Slack bot token", Verifiable: true}},
		{"xoxp-", Kind{Provider: "slack", Type: "Slack user token", Verifiable: true}},
		{"xoxe.", Kind{Provider: "slack", Type: "Slack token rotation token"}},
		{"xoxa-", Kind{Provider: "slack", Type: "Slack workspace app token"}},
		{"xoxr-", Kind{Provider: "slack", Type: "Slack refresh token"}},
		{"xapp-", Kind{Provider: "slack", Type: "Slack app-level token"}},
	},
	"stripe-key": {
		{"sk_live_", Kind{Provider: "stripe", Type: "Stripe live-mode secret key", Verifiable: true}},
		{"sk_test_", Kind{Provider: "stripe", Type: "Stripe test-mode secret key", Test: true, Verifiable: true}},
		{"rk_live_", Kind{Provider: "stripe", Type: "Stripe live-mode restricted key", Verifiable: true}},
		{"rk_test_", Kind{Provider: "stripe", Type: "Stripe test-mode restricted key", Test: true, Verifiable: true}},
		{"pk_", Kind{Provider: "stripe", Type: "Stripe publishable key, meant to be public"}},
	},
	"aws-access-key-id": {
		{"AKIA", Kind{Provider: "aws", Type: "AWS long-term access key ID (an IAM user's key)"}},
		{"ASIA", Kind{Provider: "aws", Type: "AWS temporary access key ID (from STS), which expires by itself", Temporary: true}},
		{"AGPA", Kind{Provider: "aws", Type: "AWS group ID"}},
		{"AROA", Kind{Provider: "aws", Type: "AWS role ID"}},
	},
	"gitlab-token": {
		{"glpat-", Kind{Provider: "gitlab", Type: "GitLab personal access token"}},
		{"gldt-", Kind{Provider: "gitlab", Type: "GitLab deploy token"}},
		{"glrt-", Kind{Provider: "gitlab", Type: "GitLab runner authentication token"}},
		{"glptt-", Kind{Provider: "gitlab", Type: "GitLab pipeline trigger token"}},
	},
	"anthropic-key": {
		{"sk-ant-admin", Kind{Provider: "anthropic", Type: "Anthropic Admin API key, which manages the organization"}},
		{"sk-ant-api", Kind{Provider: "anthropic", Type: "Anthropic API key"}},
	},
	"openai-key": {
		{"sk-admin-", Kind{Provider: "openai", Type: "OpenAI admin key, which manages the organization"}},
		{"sk-proj-", Kind{Provider: "openai", Type: "OpenAI project API key"}},
		{"sk-svcacct-", Kind{Provider: "openai", Type: "OpenAI service account key"}},
		{"sk-", Kind{Provider: "openai", Type: "OpenAI API key"}},
	},
	"google-api-key": {{"AIza", Kind{Provider: "google", Type: "Google API key"}}},
	"slack-webhook":  {{"https://hooks.slack.com/", Kind{Provider: "slack", Type: "Slack incoming webhook, which posts to a channel"}}},
}

// Classify says what a secret matched by a redaction rule is. The zero
// Kind means the format says nothing more than the rule does.
func Classify(rule, value string) Kind {
	v := strings.TrimSpace(value)
	for _, p := range prefixes[rule] {
		if strings.HasPrefix(v, p.prefix) {
			return p.kind
		}
	}
	if rule == "private-key-block" {
		head, _, _ := strings.Cut(v, "\n")
		head = strings.TrimSpace(strings.Trim(head, "-"))
		head = strings.TrimPrefix(head, "BEGIN ")
		if head != "" {
			return Kind{Provider: "key", Type: "Private key (" + head + ")"}
		}
	}
	return Kind{}
}

// Statuses of a check.
const (
	Live    = "live"
	Revoked = "revoked"
	Unknown = "unknown"
)

// Result is what the issuer said about a secret.
type Result struct {
	Status string `json:"status"`
	// Account is who or what the secret belongs to, as the issuer names
	// it: a login, a workspace and user, a Stripe mode.
	Account string `json:"account,omitempty"`
	// Host and Endpoint are where the check was sent.
	Host     string `json:"host"`
	Endpoint string `json:"endpoint"`
	// Detail is the HTTP status and what it means, never the response body.
	Detail string `json:"detail"`
}

// identity calls, one per provider. These are the only hosts a check is
// ever sent to.
var calls = map[string]struct {
	method, url string
}{
	"github": {http.MethodGet, "https://api.github.com/user"},
	"slack":  {http.MethodPost, "https://slack.com/api/auth.test"},
	"stripe": {http.MethodGet, "https://api.stripe.com/v1/balance"},
}

// Hosts returns every host a check can be sent to, for the documentation
// and the report.
func Hosts() []string {
	return []string{"api.github.com", "slack.com", "api.stripe.com"}
}

// Verifier makes identity calls. The zero value uses a default transport.
type Verifier struct {
	// Transport carries the requests; tests replace it. The URL, and so
	// the host, is always the fixed one above.
	Transport http.RoundTripper
}

const maxBody = 64 << 10

// Verify asks the issuer whether value works. A secret of a kind with no
// identity call is not sent anywhere and is reported unknown.
func (v Verifier) Verify(ctx context.Context, k Kind, value string) Result {
	call, ok := calls[k.Provider]
	if !ok || !k.Verifiable {
		return Result{Status: Unknown, Detail: "No identity check exists for this kind of secret, so it was not sent anywhere."}
	}
	u, _ := url.Parse(call.url)
	res := Result{Status: Unknown, Host: u.Host, Endpoint: call.method + " " + call.url}
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, call.method, call.url, nil)
	if err != nil {
		res.Detail = err.Error()
		return res
	}
	req.Header.Set("Authorization", "Bearer "+strings.TrimSpace(value))
	req.Header.Set("User-Agent", "spackle-secret-check")
	if k.Provider == "github" {
		req.Header.Set("Accept", "application/vnd.github+json")
	}
	client := &http.Client{
		Transport: v.Transport,
		Timeout:   15 * time.Second,
		// A redirect would send the credential on to another URL.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	resp, err := client.Do(req)
	if err != nil {
		res.Detail = "The check failed: " + scrub(err.Error(), value)
		return res
	}
	defer func() { _ = resp.Body.Close() }()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, maxBody))
	switch k.Provider {
	case "github":
		judgeGitHub(&res, resp.StatusCode, resp.Header, body)
	case "slack":
		judgeSlack(&res, resp.StatusCode, body)
	case "stripe":
		judgeStripe(&res, resp.StatusCode, body)
	}
	return res
}

// scrub removes the value from a message, in case an error repeats it.
func scrub(msg, value string) string {
	if value = strings.TrimSpace(value); value != "" {
		msg = strings.ReplaceAll(msg, value, "[secret]")
	}
	return msg
}

func judgeGitHub(r *Result, code int, h http.Header, body []byte) {
	switch code {
	case http.StatusOK:
		var u struct {
			Login string `json:"login"`
			Type  string `json:"type"`
		}
		_ = json.Unmarshal(body, &u)
		r.Status, r.Account = Live, u.Login
		r.Detail = "GitHub answered 200: the token works."
	case http.StatusUnauthorized:
		r.Status, r.Detail = Revoked, "GitHub answered 401: the token is revoked, expired or not valid."
	case http.StatusForbidden:
		// GitHub also answers 403 to a caller that is rate limited, or
		// locked out after too many bad logins: that says nothing about
		// the token.
		if limited, why := githubThrottled(h, body); limited {
			r.Detail = "GitHub answered 403 (" + why + "), which does not say whether the token works. Check it again later."
			return
		}
		// An installation token, or a token without user scope, is valid
		// but may not read /user.
		r.Status, r.Detail = Live, "GitHub answered 403: the token is valid but may not read the user, as for an app installation token."
	default:
		r.Detail = fmt.Sprintf("GitHub answered %d, which does not say whether the token works.", code)
	}
}

// githubThrottled reports whether a 403 from GitHub is a rate limit or a
// login lockout rather than an answer about the token, and which.
func githubThrottled(h http.Header, body []byte) (bool, string) {
	if h.Get("X-RateLimit-Remaining") == "0" || h.Get("Retry-After") != "" {
		return true, "rate limited"
	}
	var b struct {
		Message string `json:"message"`
	}
	_ = json.Unmarshal(body, &b)
	switch msg := strings.ToLower(b.Message); {
	case strings.Contains(msg, "rate limit"):
		return true, "rate limited"
	case strings.Contains(msg, "login attempts"):
		return true, "too many login attempts"
	}
	return false, ""
}

func judgeSlack(r *Result, code int, body []byte) {
	var a struct {
		OK    bool   `json:"ok"`
		Error string `json:"error"`
		Team  string `json:"team"`
		User  string `json:"user"`
	}
	if code != http.StatusOK || json.Unmarshal(body, &a) != nil {
		r.Detail = fmt.Sprintf("Slack answered %d without a usable result.", code)
		return
	}
	switch {
	case a.OK:
		r.Status, r.Account = Live, strings.Trim(a.Team+" / "+a.User, " /")
		r.Detail = "Slack auth.test answered ok: the token works."
	case a.Error == "invalid_auth" || a.Error == "token_revoked" || a.Error == "account_inactive" || a.Error == "token_expired" || a.Error == "not_authed":
		r.Status, r.Detail = Revoked, "Slack auth.test answered "+a.Error+": the token does not work."
	default:
		r.Detail = "Slack auth.test answered " + safeWord(a.Error) + ", which does not say whether the token works."
	}
}

func judgeStripe(r *Result, code int, body []byte) {
	switch code {
	case http.StatusOK:
		var b struct {
			Livemode bool `json:"livemode"`
		}
		_ = json.Unmarshal(body, &b)
		r.Status, r.Account = Live, "test mode"
		if b.Livemode {
			r.Account = "live mode"
		}
		r.Detail = "Stripe answered 200 to a balance read: the key works."
	case http.StatusUnauthorized:
		r.Status, r.Detail = Revoked, "Stripe answered 401: the key is revoked, expired or not valid."
	case http.StatusForbidden:
		r.Status, r.Detail = Live, "Stripe answered 403: the key is valid but restricted, and may not read the balance."
	default:
		r.Detail = fmt.Sprintf("Stripe answered %d, which does not say whether the key works.", code)
	}
}

// safeWord keeps an error code from a response short and plain.
func safeWord(s string) string {
	s = strings.Map(func(r rune) rune {
		if r == '_' || r == '-' || r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' {
			return r
		}
		return -1
	}, s)
	if len(s) > 40 {
		s = s[:40]
	}
	if s == "" {
		return "an error"
	}
	return s
}

// ErrNotAllowed is returned when verification is asked for without the
// scope or config statement that allows it.
var ErrNotAllowed = errors.New("--verify-secrets needs allow_secret_verification = true in the [scope] of spackle.toml or in the --authorize scope file: using a credential found in the code needs the client's written permission")
