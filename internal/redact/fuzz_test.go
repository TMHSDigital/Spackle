package redact

import (
	"strings"
	"testing"
)

// FuzzApply checks redaction of arbitrary text (#203): the matches are in
// order, inside the text and do not overlap, every one is replaced by its
// marker, and redacting the output again changes nothing, so a marker is
// never itself taken for a secret.
func FuzzApply(f *testing.F) {
	for _, s := range []string{
		"",
		"plain text with no secret",
		"AWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY\n",
		"password = \"hunter2hunter2\"\r\nuser=admin\n",
		"Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.c2lnbmF0dXJlc2lnbmF0dXJl\n",
		"-----BEGIN RSA PRIVATE KEY-----\nMIIBOgIBAAJBAKj34GkxFhD90vcNLYLInFEX6Ppy1tPf9Cnzj4p4WGeKLs1Pt8Qu\n-----END RSA PRIVATE KEY-----\n",
		"ghp_" + strings.Repeat("a1B2", 9),
		"[REDACTED:generic-secret:0123abcd] and more",
		"postgres://user:s3cretpassw0rd@db.internal:5432/app",
		"DB_PASSWORD=Xk9vQ2mPz7Lw4Rt8\r\nexport API_TOKEN=Qw3rTy7uIo9p # note\n",
		"db:\n  password: Xk9vQ2mPz7Lw4Rt8\n  token: ${TOKEN}\n",
		"spring.datasource.password=Xk9vQ2mPz7Lw4Rt8\n/cb?client_secret=Xk9vQ2mP&x=1\n",
		"Server=db;Password=Xk9vQ2mPz7;Database=app",
	} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, text string) {
		out, ms := Apply(text)
		pos := 0
		for _, m := range ms {
			if m.Start < pos || m.End <= m.Start || m.End > len(text) {
				t.Fatalf("match %+v is out of order, empty or outside the text of %d bytes (previous end %d)", m, len(text), pos)
			}
			pos = m.End
			if !strings.Contains(out, Marker(m.Rule, m.Hash)) {
				t.Fatalf("the marker of match %+v is not in the output %q", m, out)
			}
		}
		if len(ms) == 0 && out != text {
			t.Fatalf("no match, but the text changed: %q -> %q", text, out)
		}
		if again, ms2 := Apply(out); again != out {
			t.Fatalf("redacting twice changed the text:\nonce:  %q\ntwice: %q\nnew matches: %+v", out, again, ms2)
		}
	})
}
