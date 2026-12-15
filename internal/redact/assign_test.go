package redact

import (
	"strings"
	"testing"
)

// Values for the assignment tests, assembled at run time like the others.
var (
	assignValue = "Xk9vQ2" + "mPz7Lw4Rt8"
	assignLong  = "Qw3rTy7u" + "Io9pAs2dFg5h"
	npmToken    = "np" + "m_" + strings.Repeat("a1B2c3", 6)
	pypiToken   = "py" + "pi-AgEIcHlwaS5vcmc" + strings.Repeat("Ab1-_x", 10)
	hfToken     = "h" + "f_" + strings.Repeat("aBcDeFgH", 4) + "Xy"
	sendgridKey = "S" + "G." + strings.Repeat("aB3_", 5) + "x9" + "." + strings.Repeat("Qw4-", 10) + "z8Y"
	doToken     = "do" + "p_v1_" + strings.Repeat("0a1b2c3d", 8)
	azureKey    = strings.Repeat("Zm9vYmFy", 10) + "Ab1+/Cd2" + "=="
)

// An unquoted NAME=value or name: value assignment, as written in .env,
// YAML, .properties and INI files, shell exports and query strings, is
// hidden, wherever the text is presented: alone, after a line number,
// after a grep prefix, in a patch, with CRLF line ends.
func TestUnquotedAssignmentsAreHidden(t *testing.T) {
	cases := []struct{ text, value string }{
		{"DB_PASSWORD=" + assignValue + "\n", assignValue},
		{"export STRIPE_SECRET=" + assignLong + "\n", assignLong},
		{"db:\n  password: " + assignValue + "\n", assignValue},
		{"spring.datasource.password=" + assignValue + "\n", assignValue},
		{"password = " + assignValue + "\n", assignValue},
		{"SECRET_KEY: " + assignValue + "\n", assignValue},
		{"client.secret = " + assignValue + "\r\n", assignValue},
		{"https://auth.example.test/cb?client_secret=" + assignValue + "&state=1", assignValue},
		{"curl 'https://api.example.test/v1?access_token=" + assignValue + "'", assignValue},
		{"   1\tDB_PASSWORD=" + assignValue + "\n", assignValue},
		{"config.yaml:2:  password: " + assignValue + "\n", assignValue},
		{"+DB_PASSWORD=" + assignValue + "\n", assignValue},
		{"DB_PASSWORD=" + assignValue + "\r\nNEXT=1\r\n", assignValue},
		{"DB_PASSWORD=" + assignValue + "  # production\n", assignValue},
		{"//registry.npmjs.org/:_authToken=" + assignValue + "\n", assignValue},
		{"_auth=" + assignValue + "\n", assignValue},
		{"dbPassword: " + assignValue + "\n", assignValue},
		{"API_KEY=" + assignValue + "\n", assignValue},
		{"AUTH_TOKEN=" + assignValue + "\n", assignValue},
		{"aws.secret.key=" + assignValue + "\n", assignValue},
		{"CREDENTIALS=" + assignValue + "\n", assignValue},
		{"DB_PWD=" + assignValue + "\n", assignValue},
		// Plain words are hidden too: redaction errs toward hiding.
		{"DB_PASSWORD=supersecret\n", "supersecret"},
		{"password: hunter2\n", "hunter2"},
		// A connection string, alone or inside a quoted JSON value.
		{`"Db": "Server=db;User Id=sa;Password=` + assignValue + `;Database=app"`, assignValue},
		{"DefaultEndpointsProtocol=https;AccountName=acct;AccountKey=" + azureKey + ";EndpointSuffix=core.windows.net", azureKey},
		// Token formats, wherever they appear.
		{"registry token " + npmToken, npmToken},
		{"password: " + pypiToken, pypiToken},
		{"x = '" + hfToken + "'", hfToken},
		{"key " + sendgridKey + " end", sendgridKey},
		{"DO=" + doToken, doToken},
	}
	for _, c := range cases {
		out, ms := Apply(c.text)
		if strings.Contains(out, c.value) || len(ms) == 0 {
			t.Errorf("Apply(%q) = %q: the value was not hidden", c.text, out)
		}
		if again, _ := Apply(out); again != out {
			t.Errorf("Apply is not idempotent on %q: %q then %q", c.text, out, again)
		}
		if strings.Contains(Mask(c.text), c.value) {
			t.Errorf("Mask(%q) kept the value", c.text)
		}
	}
}

// Assignments that hold no secret are left alone: references, empty
// values, booleans, numbers, placeholders, names that only mention a
// secret, and the code an unquoted assignment also looks like.
func TestUnquotedAssignmentsThatAreNotSecrets(t *testing.T) {
	for _, text := range []string{
		"PASSWORD=${DB_PASSWORD}\n",
		"PASSWORD=$DB_PASSWORD\n",
		"PASSWORD=%DB_PASSWORD%\n",
		"PASSWORD=\n",
		"password:\n",
		"password: true\n",
		"ENABLE_TOKEN=false\n",
		"token: null\n",
		"token: none\n",
		"token_ttl=3600\n",
		"MAX_TOKENS=4096\n",
		"PASSWORD_MIN_LENGTH=12\n",
		"token: 12345678\n",
		"password: changeme\n",
		"API_KEY=your-api-key\n",
		"PASSWORD=<password>\n",
		"PASSWORD=xxxxxxxx\n",
		"secret_name: my-secret\n",
		"DB_PASSWORD_FILE=/run/secrets/db\n",
		"PWD=/home/user/project\n",
		"OLDPWD=/tmp/build\n",
		"password: |\n",
		"password: >-\n",
		"        self.token = token\n",
		"    password = request.form['password']\n",
		"    token = get_token()\n",
		"    secret = os.environ.get('APP_SECRET')\n",
		"    password: str\n",
		"  password: string;\n",
		"    api_key: Optional[str] = None\n",
		"const password = req.body.password;\n",
		"  password: password,\n",
		"  token: authToken\n",
		"  Password: cfg.Password,\n",
		"def connect(user, password=None):\n",
		"conn = connect(host, password=pw)\n",
		"if token == expected:\n",
		"Enter the password: when prompted\n",
		"The token: see the setup guide.\n",
		"cd $PWD\n",
		"token: {{ .Values.token }}\n",
		"password: [a, b]\n",
		"`TOKEN=abc123def` in the docs\n",
		"WHERE token = :token\n",
	} {
		if out, ms := Apply(text); out != text {
			t.Errorf("Apply(%q) = %q (%+v): text with no secret was changed", text, out, ms)
		}
	}
}

// Reporting is stricter than redaction: a generated-looking value is a
// finding, a plain word is hidden but not reported, and an ENV or ARG
// line stays with the Docker seeder.
func TestUnquotedAssignmentsReported(t *testing.T) {
	for _, text := range []string{
		"DB_PASSWORD=" + assignValue + "\n",
		"db:\n  password: " + assignValue + "\n",
		"spring.datasource.password=" + assignValue + "\n",
	} {
		ms := Scan(text)
		if len(ms) != 1 || text[ms[0].Start:ms[0].End] != assignValue {
			t.Errorf("Scan(%q) = %+v, want one match on the value", text, ms)
		}
	}
	for _, text := range []string{
		"DB_PASSWORD=supersecret\n",
		"ENV DB_PASSWORD=" + assignValue + "\n",
		"ARG API_TOKEN=" + assignValue + "\n",
		"PASSWORD=${DB_PASSWORD}\n",
	} {
		if ms := Scan(text); len(ms) != 0 {
			t.Errorf("Scan(%q) = %+v, want no finding", text, ms)
		}
	}
	for _, tok := range []string{npmToken, pypiToken, hfToken, sendgridKey, doToken} {
		if ms := Scan("t = " + tok); len(ms) != 1 || ms[0].End-ms[0].Start != len(tok) {
			t.Errorf("Scan did not report a token of %d bytes whole: %+v", len(tok), ms)
		}
	}
}
