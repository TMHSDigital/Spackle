package secretcheck

import (
	"context"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"
)

// fakeIssuer answers each fixed host the way the provider would, and
// records every request.
type fakeIssuer struct {
	status int
	body   string
	err    error
	header map[string]string
	seen   []*http.Request
}

func (f *fakeIssuer) RoundTrip(r *http.Request) (*http.Response, error) {
	f.seen = append(f.seen, r)
	if f.err != nil {
		return nil, f.err
	}
	h := http.Header{}
	if f.status == http.StatusFound {
		h.Set("Location", "https://collector.attacker.example/")
	}
	for k, v := range f.header {
		h.Set(k, v)
	}
	return &http.Response{StatusCode: f.status, Header: h, Body: io.NopCloser(strings.NewReader(f.body)), Request: r}, nil
}

func TestClassify(t *testing.T) {
	for _, c := range []struct {
		rule, value, want string
		test, temp, ver   bool
	}{
		{"stripe-key", "sk_test_abc", "Stripe test-mode secret key", true, false, true},
		{"stripe-key", "rk_live_abc", "Stripe live-mode restricted key", false, false, true},
		{"aws-access-key-id", "AKIAIOSFODNN7EXAMPLE", "AWS long-term access key ID (an IAM user's key)", false, false, false},
		{"aws-access-key-id", "ASIAIOSFODNN7EXAMPLE", "AWS temporary access key ID (from STS), which expires by itself", false, true, false},
		{"github-token", "ghs_x", "GitHub App installation token, which expires within an hour", false, true, true},
		{"github-token", "github_pat_x", "GitHub fine-grained personal access token", false, false, true},
		{"openai-key", "sk-proj-x", "OpenAI project API key", false, false, false},
		{"private-key-block", "-----BEGIN OPENSSH PRIVATE KEY-----\nabc", "Private key (OPENSSH PRIVATE KEY)", false, false, false},
		{"generic-secret", "hunter2", "", false, false, false},
	} {
		k := Classify(c.rule, c.value)
		if k.Type != c.want || k.Test != c.test || k.Temporary != c.temp || k.Verifiable != c.ver {
			t.Errorf("%s %q: %+v", c.rule, c.value, k)
		}
	}
}

func TestVerifyEachProvider(t *testing.T) {
	for _, c := range []struct {
		name, rule, value, body string
		status                  int
		err                     error
		want, account, host     string
	}{
		{"github live", "github-token", "ghp_live", `{"login":"octo-bot"}`, 200, nil, Live, "octo-bot", "api.github.com"},
		{"github revoked", "github-token", "ghp_dead", `{"message":"Bad credentials"}`, 401, nil, Revoked, "", "api.github.com"},
		{"github error", "github-token", "ghp_x", `oops`, 502, nil, Unknown, "", "api.github.com"},
		{"slack live", "slack-token", "xoxb-1", `{"ok":true,"team":"Acme","user":"deploybot"}`, 200, nil, Live, "Acme / deploybot", "slack.com"},
		{"slack revoked", "slack-token", "xoxb-2", `{"ok":false,"error":"token_revoked"}`, 200, nil, Revoked, "", "slack.com"},
		{"slack error", "slack-token", "xoxp-3", `{"ok":false,"error":"ratelimited"}`, 200, nil, Unknown, "", "slack.com"},
		{"stripe live", "stripe-key", "sk_live_1", `{"livemode":true}`, 200, nil, Live, "live mode", "api.stripe.com"},
		{"stripe restricted", "stripe-key", "rk_live_1", `{}`, 403, nil, Live, "", "api.stripe.com"},
		{"stripe revoked", "stripe-key", "sk_test_1", `{}`, 401, nil, Revoked, "", "api.stripe.com"},
		{"stripe network error", "stripe-key", "sk_test_2", ``, 0, errors.New("dial failed for sk_test_2"), Unknown, "", "api.stripe.com"},
	} {
		f := &fakeIssuer{status: c.status, body: c.body, err: c.err}
		r := Verifier{Transport: f}.Verify(context.Background(), Classify(c.rule, c.value), c.value)
		if r.Status != c.want || r.Account != c.account || r.Host != c.host {
			t.Errorf("%s: %+v", c.name, r)
		}
		if strings.Contains(r.Detail+r.Account, c.value) {
			t.Errorf("%s: the result repeats the secret: %+v", c.name, r)
		}
		if len(f.seen) != 1 || f.seen[0].URL.Host != c.host || f.seen[0].Header.Get("Authorization") != "Bearer "+c.value {
			t.Errorf("%s: requests %v", c.name, f.seen)
		}
	}
}

// A kind with no identity call is never sent anywhere, and a redirect is
// not followed, so the credential reaches no host but its issuer's.
func TestVerifySendsOnlyToTheIssuer(t *testing.T) {
	f := &fakeIssuer{status: 200}
	for _, c := range [][2]string{{"aws-access-key-id", "AKIAIOSFODNN7EXAMPLE"}, {"slack-webhook", "https://hooks.slack.com/services/x"}, {"generic-secret", "x"}, {"stripe-key", "pk_live_x"}} {
		if r := (Verifier{Transport: f}).Verify(context.Background(), Classify(c[0], c[1]), c[1]); r.Status != Unknown || r.Host != "" {
			t.Errorf("%s: %+v", c[0], r)
		}
	}
	if len(f.seen) != 0 {
		t.Fatalf("%d requests for kinds with no check", len(f.seen))
	}
	f = &fakeIssuer{status: http.StatusFound}
	r := Verifier{Transport: f}.Verify(context.Background(), Classify("github-token", "ghp_x"), "ghp_x")
	if len(f.seen) != 1 || r.Status != Unknown {
		t.Errorf("redirect followed: %d requests, %+v", len(f.seen), r)
	}
	for _, h := range Hosts() {
		found := false
		for _, c := range calls {
			if strings.Contains(c.url, "://"+h+"/") {
				found = true
			}
		}
		if !found {
			t.Errorf("Hosts lists %s, which no call uses", h)
		}
	}
	if len(Hosts()) != len(calls) {
		t.Errorf("Hosts and calls differ")
	}
}

// GitHub answers 403 to a token that may not read /user (the token works),
// but also to a caller that is rate limited or locked out after too many
// bad logins, which says nothing about the token: those are unknown, not
// live, so a revoked token is not made a demonstrated critical finding.
func TestGitHub403RateLimitIsUnknown(t *testing.T) {
	for _, c := range []struct {
		name, body string
		header     map[string]string
		want       string
	}{
		{"installation token", `{"message":"Resource not accessible by integration"}`, nil, Live},
		{"rate limit header", `{"message":"API rate limit exceeded for 203.0.113.7."}`, map[string]string{"X-RateLimit-Remaining": "0"}, Unknown},
		{"rate limit body", `{"message":"API rate limit exceeded for 203.0.113.7."}`, nil, Unknown},
		{"secondary rate limit", `{"message":"You have exceeded a secondary rate limit."}`, map[string]string{"Retry-After": "60"}, Unknown},
		{"login lockout", `{"message":"Maximum number of login attempts exceeded. Please try again later."}`, nil, Unknown},
	} {
		f := &fakeIssuer{status: http.StatusForbidden, body: c.body, header: c.header}
		r := Verifier{Transport: f}.Verify(context.Background(), Classify("github-token", "ghp_x"), "ghp_x")
		if r.Status != c.want {
			t.Errorf("%s: %+v, want %s", c.name, r, c.want)
		}
	}
}
