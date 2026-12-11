package engine

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/TMHSDigital/spackle/internal/config"
	"github.com/TMHSDigital/spackle/internal/finding"
	"github.com/TMHSDigital/spackle/internal/seed"
)

// issuers answers the fixed identity hosts: the GitHub token works, the
// Stripe key is revoked.
type issuers struct {
	mu   sync.Mutex
	seen []string
}

func (f *issuers) RoundTrip(r *http.Request) (*http.Response, error) {
	f.mu.Lock()
	f.seen = append(f.seen, r.URL.Host)
	f.mu.Unlock()
	status, body := 500, ""
	switch r.URL.Host {
	case "api.github.com":
		status, body = 200, `{"login":"deploy-bot"}`
	case "api.stripe.com":
		status, body = 401, `{}`
	}
	return &http.Response{StatusCode: status, Body: io.NopCloser(strings.NewReader(body)), Header: http.Header{}, Request: r}, nil
}

var (
	ghToken     = "ghp_" + strings.Repeat("A1b2C3", 6)
	stripeKey   = "sk_live_" + strings.Repeat("Zx9", 9)
	stripeTest  = "sk_test_" + strings.Repeat("Qw8", 9)
	secretsFile = "GITHUB_TOKEN = \"" + ghToken + "\"\nSTRIPE = \"" + stripeKey + "\"\nSTRIPE_TEST = \"" + stripeTest + "\"\n"
)

func secretOpts(t *testing.T) Options {
	t.Helper()
	root := testTarget(t)
	if err := os.WriteFile(filepath.Join(root, "settings.py"), []byte(secretsFile), 0o644); err != nil {
		t.Fatal(err)
	}
	cfg := config.Default()
	cfg.StateDir = filepath.Join(t.TempDir(), ".spackle")
	return Options{Target: root, Config: cfg, Seeders: seed.Builtin(), Clock: fixedClock()}
}

func secretFindings(res Result) map[string]finding.Finding {
	out := map[string]finding.Finding{}
	for _, f := range res.Run.Findings {
		if f.Class == "hardcoded-secret" {
			out[f.Origin[0]] = f
		}
	}
	return out
}

// Without --verify-secrets nothing is sent anywhere, and the format alone
// says what each key is.
func TestSecretsAreNotSentWithoutTheFlag(t *testing.T) {
	fake := &issuers{}
	secretTransport = fake
	t.Cleanup(func() { secretTransport = nil })
	o := secretOpts(t)
	o.Config.Scope.AllowSecretVerification = true
	res, err := Run(context.Background(), o)
	if err != nil {
		t.Fatal(err)
	}
	if len(fake.seen) != 0 {
		t.Fatalf("requests without the flag: %v", fake.seen)
	}
	var test finding.Finding
	for _, f := range res.Run.Findings {
		if strings.Contains(f.Flaw.Description, "Stripe test-mode secret key") {
			test = f
		}
	}
	if test.ID == "" || test.Severity.Label == "critical" {
		t.Errorf("test key finding: %+v", test.Severity)
	}
}

// Both switches are needed, and --offline refuses.
func TestVerifySecretsNeedsBothSwitches(t *testing.T) {
	fake := &issuers{}
	secretTransport = fake
	t.Cleanup(func() { secretTransport = nil })
	o := secretOpts(t)
	o.VerifySecrets = true
	if _, err := Run(context.Background(), o); !errors.Is(err, ErrRefused) || !strings.Contains(err.Error(), "allow_secret_verification") {
		t.Errorf("no statement: %v", err)
	}
	o.Config.Scope.AllowSecretVerification = true
	o.Config.Offline = true
	if _, err := Run(context.Background(), o); !errors.Is(err, ErrRefused) || !strings.Contains(err.Error(), "--offline") {
		t.Errorf("offline: %v", err)
	}
	scope := filepath.Join(t.TempDir(), "scope.toml")
	if err := os.WriteFile(scope, []byte("hosts = [\"localhost:1\"]\nallow_secret_verification = true\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	o.Config.Offline = false
	o.Config.Scope.AllowSecretVerification = false
	o.ScopeFile = scope
	if _, err := Run(context.Background(), o); err != nil {
		t.Errorf("scope file statement: %v", err)
	}
	if len(fake.seen) != 3 {
		t.Errorf("requests: %v", fake.seen)
	}
}

// With both switches, a live key is critical and demonstrated, a revoked
// one low, the report lists the hosts, and no value is written.
func TestVerifySecretsJudgesEachKey(t *testing.T) {
	fake := &issuers{}
	secretTransport = fake
	t.Cleanup(func() { secretTransport = nil })
	o := secretOpts(t)
	o.VerifySecrets = true
	o.Config.Scope.AllowSecretVerification = true
	res, err := Run(context.Background(), o)
	if err != nil {
		t.Fatal(err)
	}
	fs := secretFindings(res)
	gh, stripe := fs["builtin-secrets:github-token"], fs["builtin-secrets:stripe-key"]
	if gh.Confidence.Level != finding.ConfidenceDemonstrated || gh.Proof.Kind != "identity-check" || gh.Severity.Label != "critical" || !strings.Contains(gh.Proof.Result, "deploy-bot") {
		t.Errorf("live token: %+v %+v %+v", gh.Confidence, gh.Proof, gh.Severity)
	}
	if stripe.Severity.Label != "low" || !strings.Contains(stripe.Flaw.Description, "no longer works") {
		t.Errorf("revoked key: %+v %q", stripe.Severity, stripe.Flaw.Description)
	}
	note := strings.Join(res.Run.Notes, "\n")
	if !strings.Contains(note, "Hosts contacted: api.github.com (1 request(s)), api.stripe.com (2 request(s))") {
		t.Errorf("notes:\n%s", note)
	}
	err = filepath.WalkDir(res.RunDir, func(path string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		b, rerr := os.ReadFile(path)
		if rerr != nil {
			return rerr
		}
		for _, v := range []string{ghToken, stripeKey, stripeTest} {
			if bytes.Contains(b, []byte(v)) {
				t.Errorf("%s contains a secret value", path)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}
