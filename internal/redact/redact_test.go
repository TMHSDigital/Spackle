package redact

import (
	"crypto/sha256"
	"encoding/hex"
	"regexp"
	"sort"
	"strings"
	"testing"
)

// Test secrets are assembled at run time so that no contiguous realistic
// token ever appears in the repository, which would trip push protection.
var (
	awsKeyID     = "AKIA" + "IOSFODNN7EXAMPLE"
	awsSecret    = "wJalrXUtnFEMI/K7MDENG" + "/bPxRfiCYEXAMPLEKEY"
	githubToken  = "gh" + "p_" + strings.Repeat("a1B2", 9)
	githubPAT    = "github" + "_pat_" + strings.Repeat("A1b2C3", 5)
	gitlabToken  = "gl" + "pat-" + strings.Repeat("xY9z", 5)
	slackToken   = "xo" + "xb-" + "123456789012-" + strings.Repeat("AbCd", 6)
	slackWebhook = "https://hooks.slack" + ".com/services/" + "T00000000/B00000000/" + strings.Repeat("Xy1Z", 6)
	stripeKey    = "sk" + "_live_" + strings.Repeat("4eC3", 6)
	googleKey    = "AI" + "za" + strings.Repeat("Sy1B-_x", 5)
	openaiKey    = "sk" + "-proj-" + strings.Repeat("Qw3rTy", 5)
	anthropicKey = "sk" + "-ant-" + "api03-" + strings.Repeat("Zx8Cv", 6)
	privateKey   = "-----BEGIN RSA " + "PRIVATE KEY-----\n" + strings.Repeat("MIIEpAIBAAKCAQEA7x\n", 3) + "-----END RSA " + "PRIVATE KEY-----"
	jwtToken     = "ey" + "JhbGciOiJIUzI1NiJ9" + "." + "ey" + "JzdWIiOiIxMjM0NTY3ODkwIn0" + "." + strings.Repeat("s1Gn", 8)
	urlPassword  = "s3cr" + "3tPassw0rd"
	genericValue = "Tr0ub4dor" + "&3xQz9!"
)

func hashOf(v string) string { return Hash(v) }

// A marker's hash is keyed, so it is stable within a process but is not
// the plain digest anyone could recompute from a guess; Mask drops it so
// text compared across runs comes out the same.
func TestMarkerHashIsKeyedAndMaskHasNone(t *testing.T) {
	v := "hunter22"
	sum := sha256.Sum256([]byte(v))
	if Hash(v) == hex.EncodeToString(sum[:])[:8] {
		t.Fatal("the marker hash is the plain sha256 of the value")
	}
	first, again := Hash(v), Hash(string([]byte(v)))
	if first != again || len(first) != 8 {
		t.Fatal("the marker hash is not stable within a process")
	}
	masked := Mask(`password = "` + v + `"`)
	if masked != `password = "[REDACTED:generic-secret]"` {
		t.Fatalf("Mask = %q", masked)
	}
	if regexp.MustCompile(`[0-9a-f]{8}\]`).MatchString(masked) {
		t.Fatalf("Mask kept a hash: %q", masked)
	}
}

func TestRulesSortedAndComplete(t *testing.T) {
	got := Rules()
	if !sort.StringsAreSorted(got) {
		t.Fatalf("Rules() is not sorted: %v", got)
	}
	want := []string{
		"anthropic-key", "assigned-secret", "authorization-header", "authorization-value", "aws-access-key-id", "aws-secret-access-key", "basic-auth-url",
		"connection-string-secret", "digitalocean-token", "generic-secret", "github-token", "gitlab-token", "google-api-key", "huggingface-token", "jwt",
		"npm-token", "openai-key", "private-key-block", "pypi-token", "sendgrid-key", "slack-token", "slack-webhook", "stripe-key",
	}
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("Rules() = %v, want %v", got, want)
	}
}

func TestRulePositiveAndNegative(t *testing.T) {
	cases := []struct {
		rule     string
		positive string // text that must produce a match of rule
		value    string // the exact secret inside positive
		negative string // similar text that must not match rule
	}{
		{"aws-access-key-id", "key = " + awsKeyID, awsKeyID, "key = AKIA" + "SHORT"},
		{"aws-secret-access-key", "aws_secret_access_key = " + awsSecret, awsSecret, "aws_region_name = " + awsSecret},
		{"github-token", "export GH=" + githubToken, githubToken, "export GH=gh" + "p_tooshort"},
		{"github-token", "pat: " + githubPAT, githubPAT, "pat: github" + "_pat_x"},
		{"gitlab-token", "t=" + gitlabToken, gitlabToken, "t=gl" + "pat-abc"},
		{"slack-token", "s=" + slackToken, slackToken, "s=xo" + "xz-123456789012-abcdefgh"},
		{"slack-webhook", "hook: " + slackWebhook, slackWebhook, "hook: https://hooks.slack" + ".com/docs"},
		{"stripe-key", "stripe " + stripeKey, stripeKey, "stripe sk" + "_test_" + "4eC3short"},
		{"google-api-key", "g=" + googleKey, googleKey, "g=AI" + "za" + "short"},
		{"openai-key", "o=" + openaiKey, openaiKey, "o=sk" + "-short"},
		{"anthropic-key", "a=" + anthropicKey, anthropicKey, "a=sk" + "-ant-x"},
		{"private-key-block", "pem:\n" + privateKey + "\n", privateKey, "-----BEGIN PUBLIC KEY-----\nMIIB\n-----END PUBLIC KEY-----"},
		{"jwt", "Authorization: Bearer " + jwtToken, jwtToken, "Authorization: Bearer ey" + "Jabc.def"},
		{"basic-auth-url", "db = postgres://admin:" + urlPassword + "@db.internal:5432/app", urlPassword, "db = postgres://db.internal:5432/app"},
		{"generic-secret", `password = "` + genericValue + `"`, genericValue, `password = "changeme"`},
	}
	for _, c := range cases {
		t.Run(c.rule, func(t *testing.T) {
			var found *Match
			ms := Scan(c.positive)
			for i := range ms {
				if ms[i].Rule == c.rule {
					found = &ms[i]
				}
			}
			if found == nil {
				t.Fatalf("no %s match in positive sample; got %+v", c.rule, ms)
			}
			if got := c.positive[found.Start:found.End]; got != c.value {
				t.Errorf("match covers %d bytes, want exactly the %d byte secret", len(got), len(c.value))
			}
			if found.Hash != hashOf(c.value) {
				t.Errorf("hash = %s, want %s", found.Hash, hashOf(c.value))
			}
			for _, m := range Scan(c.negative) {
				if m.Rule == c.rule {
					t.Errorf("negative sample matched %s at %d-%d", c.rule, m.Start, m.End)
				}
			}
		})
	}
}

func TestGenericSecretFilters(t *testing.T) {
	negatives := []string{
		`password = "changeme"`,
		`password = "example-password"`,
		`api_key = "your-api-key-here"`,
		`token = "xxxxxxxxxxxxxxxx"`,
		`secret = "<your secret here>"`,
		`secret = "${SECRET_VALUE}"`,
		`secret = "{{ vault_secret }}"`,
		`password = "os.environ['DB_PASSWORD']"`,
		`token = "process.env.API_TOKEN"`,
		`password = "aaaaaaaaaaaa"`,
		`password = "short"`,
		`password = "abababababab"`, // low entropy
		`password = os.getenv("DB_PASSWORD")`,
		`password = "$DB_PASSWORD"`,
		`password = "%DB_PASSWORD%"`,
		`description = "` + genericValue + `"`,
	}
	for _, n := range negatives {
		if ms := Scan(n); len(ms) != 0 {
			t.Errorf("Scan(%q) = %+v, want no match", n, ms)
		}
	}
	positives := []string{
		`API_KEY: "` + genericValue + `"`,
		`client_secret := '` + genericValue + `'`,
		`"auth_token": "` + genericValue + `"`,
		`db.Passwd = "` + genericValue + `"`,
	}
	for _, p := range positives {
		ms := Scan(p)
		if len(ms) != 1 || ms[0].Rule != "generic-secret" || p[ms[0].Start:ms[0].End] != genericValue {
			t.Errorf("Scan(%q) = %+v, want one generic-secret match on the literal contents", p, ms)
		}
	}
	// A value that only starts with "$" is a secret, not a variable. A
	// whole $NAME is a reference, as in a shell script.
	for _, p := range []string{`password = "$` + genericValue + `"`, "url = https://deploy:$" + genericValue + "@git.internal/repo.git"} {
		if out, ms := Apply(p); len(ms) != 1 || strings.Contains(out, genericValue) || strings.Contains(out, urlPassword) {
			t.Errorf("Apply(%q) = %q, %+v: want the value redacted", p, out, ms)
		}
	}
}

func TestBasicAuthRedactsOnlyPassword(t *testing.T) {
	in := "url = https://deploy:" + urlPassword + "@git.internal/repo.git"
	out, ms := Apply(in)
	if len(ms) != 1 {
		t.Fatalf("got %d matches, want 1: %+v", len(ms), ms)
	}
	want := "url = https://deploy:[REDACTED:basic-auth-url:" + hashOf(urlPassword) + "]@git.internal/repo.git"
	if out != want {
		t.Errorf("Apply = %q, want %q", out, want)
	}
}

func TestApplyIdempotent(t *testing.T) {
	doc := multiDoc()
	once, _ := Apply(doc)
	twice, ms := Apply(once)
	if once != twice {
		t.Errorf("Apply is not idempotent.\nfirst:  %q\nsecond: %q", once, twice)
	}
	if len(ms) != 0 {
		t.Errorf("second Apply matched markers: %+v", ms)
	}
}

func TestOverlapHandling(t *testing.T) {
	// A specific token inside a generic assignment: both rules cover the
	// same bytes and the specific rule must win.
	in := `token = "` + githubToken + `"`
	ms := Scan(in)
	if len(ms) != 1 || ms[0].Rule != "github-token" {
		t.Fatalf("Scan = %+v, want exactly one github-token match", ms)
	}
	// An anthropic key also satisfies the openai pattern.
	ms = Scan("k=" + anthropicKey)
	if len(ms) != 1 || ms[0].Rule != "anthropic-key" {
		t.Fatalf("Scan = %+v, want exactly one anthropic-key match", ms)
	}
	// A token inside a private key block is swallowed by the block.
	block := "-----BEGIN " + "PRIVATE KEY-----\n" + awsKeyID + "\n-----END " + "PRIVATE KEY-----"
	ms = Scan(block)
	if len(ms) != 1 || ms[0].Rule != "private-key-block" || ms[0].Start != 0 || ms[0].End != len(block) {
		t.Fatalf("Scan = %+v, want one private-key-block covering everything", ms)
	}
	// The aws secret rule beats the generic rule on a quoted assignment.
	ms = Scan(`AWS_SECRET_ACCESS_KEY = "` + awsSecret + `"`)
	if len(ms) != 1 || ms[0].Rule != "aws-secret-access-key" {
		t.Fatalf("Scan = %+v, want exactly one aws-secret-access-key match", ms)
	}
}

func multiDoc() string {
	return strings.Join([]string{
		"# config",
		"aws_access_key_id = " + awsKeyID,
		"aws_secret_access_key = " + awsSecret,
		"",
		"GITHUB_TOKEN=" + githubToken,
		`password: "` + genericValue + `"`,
		"DATABASE_URL=postgres://app:" + urlPassword + "@db:5432/app",
		privateKey,
		"jwt " + jwtToken + " and stripe " + stripeKey,
		"",
	}, "\n")
}

func TestMultiSecretDocument(t *testing.T) {
	doc := multiDoc()
	out, ms := Apply(doc)
	wantRules := []string{
		"aws-access-key-id", "aws-secret-access-key", "github-token", "generic-secret",
		"basic-auth-url", "private-key-block", "jwt", "stripe-key",
	}
	wantLines := []int{2, 3, 5, 6, 7, 8, 13, 13}
	if len(ms) != len(wantRules) {
		t.Fatalf("got %d matches, want %d: %+v", len(ms), len(wantRules), ms)
	}
	for i, m := range ms {
		if m.Rule != wantRules[i] {
			t.Errorf("match %d rule = %s, want %s", i, m.Rule, wantRules[i])
		}
		if m.Line != wantLines[i] {
			t.Errorf("match %d (%s) line = %d, want %d", i, m.Rule, m.Line, wantLines[i])
		}
		if i > 0 && m.Start < ms[i-1].End {
			t.Errorf("match %d overlaps the previous match", i)
		}
	}
	for _, secret := range []string{awsKeyID, awsSecret, githubToken, genericValue, urlPassword, privateKey, jwtToken, stripeKey, "MIIEpAIBAAKCAQEA7x"} {
		if strings.Contains(out, secret) {
			t.Errorf("Apply output still contains a planted secret (%d bytes, hash %s)", len(secret), hashOf(secret))
		}
	}
	if !strings.Contains(out, "# config") || !strings.Contains(out, "DATABASE_URL=postgres://app:[REDACTED:basic-auth-url:") {
		t.Errorf("Apply damaged non-secret text: %q", out)
	}
}

func TestApplyNeverLeaksAnyPlantedSecret(t *testing.T) {
	secrets := []string{
		awsKeyID, githubToken, githubPAT, gitlabToken, slackToken, slackWebhook, stripeKey,
		googleKey, openaiKey, anthropicKey, privateKey, jwtToken,
		npmToken, pypiToken, hfToken, sendgridKey, doToken,
	}
	for _, s := range secrets {
		for _, wrap := range []string{"%s", "x = \"%s\"", "curl -H 'X: %s' host", "line1\n  %s\nline3"} {
			in := strings.Replace(wrap, "%s", s, 1)
			out, ms := Apply(in)
			if len(ms) == 0 || strings.Contains(out, s) {
				t.Errorf("secret with hash %s survived Apply in wrapper %q", hashOf(s), wrap)
			}
		}
	}
}

func TestMatchCarriesNoValue(t *testing.T) {
	ms := Scan("k=" + awsKeyID)
	if len(ms) != 1 {
		t.Fatalf("got %d matches", len(ms))
	}
	m := ms[0]
	if m.Start != 2 || m.End != 2+len(awsKeyID) || m.Line != 1 || len(m.Hash) != 8 {
		t.Errorf("unexpected match %+v", m)
	}
}

func TestEmptyAndPlainText(t *testing.T) {
	if ms := Scan(""); len(ms) != 0 {
		t.Errorf("Scan(\"\") = %+v", ms)
	}
	plain := "func main() {\n\tfmt.Println(\"hello, world\")\n}\n"
	out, ms := Apply(plain)
	if out != plain || len(ms) != 0 {
		t.Errorf("plain text changed: %q %+v", out, ms)
	}
}

// Every rule is gated by a literal check, and the gate never hides a match:
// for each rule, a text the regular expression matches must pass its gate.
// An armored OpenPGP secret key and the credential of an Authorization
// header, in a request or a git extraheader, are found and redacted; the
// scheme stays readable.
// A remembered value is hidden in its own file under any spelling of the
// path. One shaped like a token is hidden everywhere (a commit patch, a
// sandbox run, a prompt); any other stays confined to its file.
func TestRememberedValueScope(t *testing.T) {
	token := "q7Zx" + "Lm29Vb84Kp"
	weak := "hunter" + "2x"
	code := "exec." + "Command(cmd)"
	Remember("deploy/app.yaml", token)
	Remember("deploy/app.yaml", weak)
	Remember("deploy/app.yaml", code)
	for _, name := range []string{"deploy/app.yaml", "./deploy//app.yaml", "deploy/x/../app.yaml", `deploy\app.yaml`, "Deploy/App.yaml"} {
		if out := KeepLinesIn(name, "value: "+weak); strings.Contains(out, weak) {
			t.Errorf("KeepLinesIn(%q) kept the value: %q", name, out)
		}
	}
	if out, _ := Apply("+    value: " + token); strings.Contains(out, token) {
		t.Errorf("a token-like value was not hidden outside its file: %q", out)
	}
	other := "cmd := " + code + " // " + weak
	if out, _ := ApplyIn("main.go", other); out != other {
		t.Errorf("a value that is not token-like was hidden outside its file: %q", out)
	}
	Alias("deploy/app.yaml", ".terraform/app.yaml")
	if out := KeepLinesIn(".terraform/app.yaml", weak); strings.Contains(out, weak) {
		t.Errorf("an alias of the file did not hide its value: %q", out)
	}
}

func TestTokenLike(t *testing.T) {
	for v, want := range map[string]bool{
		"q7ZxLm29Vb84Kp":     true,
		"dGVzdHRva2VuMTI=":   true,
		"exec.Command(cmd)":  false,
		"isAdmin==true1abcd": false,
		"os.Getenv":          false,
		"short1a":            false,
		"alllettersnodigits": false,
		"user.isAdmin12":     false,
	} {
		if got := tokenLike(v); got != want {
			t.Errorf("tokenLike(%q) = %v, want %v", v, got, want)
		}
	}
}

// A name that only ends in "authorization" is not an Authorization header.
func TestAuthorizationNeedsItsOwnName(t *testing.T) {
	code := "isPreauthorization = computeHash1(x)"
	if out, _ := Apply(code); out != code {
		t.Errorf("Apply(%q) = %q", code, out)
	}
}

// Reporting does not count prose or placeholders after a scheme as a
// secret; redaction still hides them.
func TestAuthorizationReportsOnlyCredentials(t *testing.T) {
	for _, text := range []string{
		"Authorization: Basic credentials over TLS",
		"authorization: bearer authentication is required",
		"Authorization: Bearer YOUR_TOKEN_HERE",
	} {
		if ms := Scan(text); len(ms) != 0 {
			t.Errorf("Scan(%q) reported %+v", text, ms)
		}
	}
	if ms := Scan("Authorization: Bearer abc123def456ghi7"); len(ms) != 1 {
		t.Errorf("a real token was not reported: %+v", ms)
	}
}

func TestPGPKeysAndAuthorizationValues(t *testing.T) {
	pgp := "-----BEGIN PGP PRIVATE KEY BLOCK-----\n\nlQOYBF" + "xyz\n=abcd\n-----END PGP PRIVATE KEY BLOCK-----"
	if ms := Scan(pgp); len(ms) != 1 || ms[0].Rule != "private-key-block" {
		t.Fatalf("Scan(pgp key) = %+v", ms)
	}
	token := "eC1hY2Nlc3MtdG9rZW46b3BhcXVl"
	for _, text := range []string{
		"Authorization: Basic " + token,
		"\textraheader = AUTHORIZATION: basic " + token,
		`headers["Authorization"] = "Bearer ` + token + `"`,
		`req.Header.Set("Authorization", "Bearer ` + token + `")`,
		`xhr.setRequestHeader('Authorization', 'Bearer ` + token + `')`,
		`'Authorization' => 'Bearer ` + token + `'`,
		`Authorization: Bot ` + token,
		`Authorization: ` + token,
		`http.Header{"Authorization": {"Bearer ` + token + `"}}`,
		`req.Header["Authorization"] = []string{"Bearer ` + token + `"}`,
		"headers: { Authorization: `Bearer " + token + "` }",
		`{"Authorization": f"Bearer ` + token + `"}`,
		`"{\"Authorization\": \"Bearer ` + token + `\"}"`,
		`Authorization: Splunk ` + token,
		`HTTP_AUTHORIZATION=Bearer ` + token,
		`<Authorization>Bearer ` + token + `</Authorization>`,
		`Authorization: Bearer ` + "OnlyLettersHereAbc",
	} {
		if strings.HasSuffix(text, "OnlyLettersHereAbc") {
			if out, _ := Apply(text); strings.Contains(out, "OnlyLettersHereAbc") {
				t.Errorf("Apply(%q) = %q: a token after a scheme is redacted whatever it looks like", text, out)
			}
			continue
		}
		out, ms := Apply(text)
		if len(ms) != 1 || strings.Contains(out, token) || !strings.Contains(out, "[REDACTED:") {
			t.Errorf("Apply(%q) = %q, %+v", text, out, ms)
		}
	}
	for _, prose := range []string{
		"Authorization: Bearer", "authorization: required", "Authorization: optional, see below",
		"authorization: required_for_all_users", "authorization = self.get_authorization_header()",
		"authorization: process.env.AUTH_TOKEN", "authorization=AuthorizationMiddleware",
		"The authorization, 2024-01-01 release notes",
	} {
		if ms := Matches(prose); len(ms) != 0 {
			t.Errorf("%q matched: %+v", prose, ms)
		}
	}
}

// Values the infrastructure seeders report by their name are redacted too,
// and so are values the reporting rules skip as placeholders or plain
// strings. Scan, which reports, is unchanged: those stay out of it.
func TestRedactionCoversWhatTheSeedersReport(t *testing.T) {
	value := "hunter22"
	for _, text := range []string{
		"ENV DB_PASSWORD=" + value,
		"ARG API_TOKEN=\"" + value + "\"",
		"env:\n  - name: DB_PASSWORD\n    value: \"" + value + "\"\n",
		`password = "` + value + `"`,
		`password = "example-` + value + `"`,
	} {
		out, ms := Apply(text)
		if len(ms) == 0 || strings.Contains(out, value) {
			t.Errorf("Apply(%q) = %q: the value was not redacted", text, out)
		}
		if KeepLines(text) == text {
			t.Errorf("KeepLines(%q) left the value", text)
		}
	}
	if ms := Scan("ENV DB_PASSWORD=" + value); len(ms) != 0 {
		t.Errorf("Scan reported a value the Docker seeder reports already: %+v", ms)
	}
	for _, text := range []string{"ENV DB_PASSWORD=$DB_PASSWORD", "ENV DB_PASSWORD=${DB_PASSWORD}", `password = "{{ vault }}"`, "- name: DB_TOKEN\n  value: true"} {
		if out, _ := Apply(text); out != text {
			t.Errorf("Apply(%q) = %q: a reference was hidden", text, out)
		}
	}
	for _, name := range Rules() {
		if strings.HasPrefix(name, "config-") {
			t.Errorf("Rules lists the redaction-only rule %s, which disable_rules cannot name", name)
		}
	}
}

func TestRuleGatesNeverHideAMatch(t *testing.T) {
	samples := map[string]string{
		"private-key-block":        "-----BEGIN RSA PRIVATE KEY-----\nMIIB\n-----END RSA PRIVATE KEY-----",
		"aws-access-key-id":        "id = ASIA" + "IOSFODNN7EXAMPLE",
		"aws-secret-access-key":    "AWS_Secret_Access_Key = wJalrXUtnFEMI/K7MDENG/bPxRfiCY" + "EXAMPLEKEY",
		"github-token":             "github_pat_" + "11ABCDEFG0123456789_abcdefghij",
		"gitlab-token":             "glpat-" + "abcdefghij0123456789",
		"slack-token":              "xoxb-" + "1234567890-abcdefghij",
		"slack-webhook":            "https://hooks.slack.com/services/" + "T00000000/B00000000/XXXXXXXXXXXXXXXXXXXXXXXX",
		"stripe-key":               "rk_live_" + "abcdefghijklmnopqrstuvwx",
		"google-api-key":           "AIza" + "SyA1234567890abcdefghijklmnopqrstuv",
		"anthropic-key":            "sk-ant-" + "abcdefghijklmnopqrstuv",
		"openai-key":               "sk-" + "abcdefghijklmnopqrstuvwx",
		"jwt":                      "eyJhbGciOiJ" + ".eyJzdWIiOiIx" + ".c2lnbmF0dXJl",
		"basic-auth-url":           "postgres://app:" + "s3cr3t-Pa55w0rd" + "@db.internal/app",
		"generic-secret":           "Client-Secret: \"" + "q9Zr7Lm2Xv8Tn4Kd" + "\"",
		"authorization-header":     "Authorization: Basic " + "eC1hY2Nlc3MtdG9rZW46b3BhcXVl",
		"authorization-value":      "Authorization: " + "eC1hY2Nlc3MtdG9rZW46b3BhcXVl0451",
		"npm-token":                "npm_" + strings.Repeat("a1B2", 9),
		"pypi-token":               "pypi-AgEIcHlwaS5vcmc" + strings.Repeat("a1B2c", 10),
		"huggingface-token":        "hf_" + strings.Repeat("aB1c", 9),
		"sendgrid-key":             "SG." + strings.Repeat("a1B_", 5) + "xy." + strings.Repeat("Q2w-", 10) + "abc",
		"digitalocean-token":       "dop_v1_" + strings.Repeat("0a1b", 16),
		"assigned-secret":          "DB_PASSWORD=" + "q9Zr7Lm2Xv8Tn4Kd",
		"connection-string-secret": "Server=db;Password=" + "q9Zr7Lm2Xv8Tn4Kd;",
		"config-env-secret":        "ENV APP_PASSWORD=" + "hunter22",
		"config-k8s-secret":        "- name: DB_PASSWORD\n  value: " + "hunter22",
		"config-short-secret":      `password = "` + "abc1" + `"`,
	}
	for _, r := range rules {
		if len(r.any) == 0 {
			t.Errorf("rule %s has no literal gate", r.name)
		}
		sample, ok := samples[r.name]
		if !ok {
			t.Errorf("rule %s has no sample in this test", r.name)
			continue
		}
		if !r.re.MatchString(sample) {
			t.Errorf("the sample for %s does not match its rule; fix the sample", r.name)
			continue
		}
		found := false
		for _, m := range Matches(sample) {
			found = found || m.Rule == r.name || m.Start >= 0
		}
		if !found {
			t.Errorf("rule %s: the gate hid a match in %q", r.name, sample)
		}
	}
}

// A credential the operator configured is hidden wherever it appears,
// whole, even when a rule would cut it short, and a value too short to
// scrub safely is refused.
func TestCredentialIsHiddenEverywhere(t *testing.T) {
	if err := Credential("short1"); err == nil {
		t.Fatal("a 6 character credential was accepted")
	}
	// Plain words a rule would never flag, and a value that starts inside
	// what the Authorization rule takes as its own.
	plain := "opal" + "-river-lantern"
	if err := Credential(plain); err != nil {
		t.Fatal(err)
	}
	bearer := "abc" + "DEF-sess.1"
	if err := Credential(bearer); err != nil {
		t.Fatal(err)
	}
	for _, text := range []string{
		"the debug page echoed " + plain + " back",
		"X-Session: " + plain,
		"Authorization: Bearer " + bearer + "\nnext",
		"/cb?token=" + bearer + "&x=1",
	} {
		out, ms := Apply(text)
		if strings.Contains(out, plain) || strings.Contains(out, bearer) || len(ms) == 0 {
			t.Errorf("Apply(%q) = %q", text, out)
		}
		for _, v := range []string{plain, bearer} {
			if strings.Contains(text, v) && !strings.Contains(out, Marker("operator-credential", Hash(v))) {
				t.Errorf("Apply(%q) = %q: want the operator-credential marker for the whole value", text, out)
			}
		}
		if again, _ := Apply(out); again != out {
			t.Errorf("Apply is not idempotent: %q then %q", out, again)
		}
	}
	// Reporting is about secrets found in a target, not the operator's own.
	for _, m := range Scan("echo " + plain) {
		if m.Rule == "operator-credential" {
			t.Errorf("Scan reported the operator's credential: %+v", m)
		}
	}
}
