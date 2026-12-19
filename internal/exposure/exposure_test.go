package exposure

import (
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// The sample reports produce a sender table and the senders a reject
// policy would refuse, with a hint for the one that authenticates as a
// third-party service.
func TestDMARCReports(t *testing.T) {
	sum, err := ReadDMARC([]string{filepath.Join("testdata", "dmarc")})
	if err != nil {
		t.Fatal(err)
	}
	if sum.Reports != 2 || sum.Messages != 195 || !slices.Equal(sum.Domains, []string{"example.gov"}) || !slices.Equal(sum.Policies, []string{"none"}) {
		t.Errorf("summary = %+v", sum)
	}
	if len(sum.Skipped) != 1 || !strings.Contains(sum.Skipped[0], "notes.txt") {
		t.Errorf("skipped = %v", sum.Skipped)
	}
	if len(sum.Senders) != 3 || sum.Senders[0].SourceIP != "203.0.113.10" || sum.Senders[0].Messages != 150 || sum.Senders[0].FailsReject != 0 {
		t.Fatalf("senders = %+v", sum.Senders)
	}
	if len(sum.WouldFail) != 2 {
		t.Fatalf("would fail = %+v", sum.WouldFail)
	}
	mailer := sum.WouldFail[0]
	if mailer.SourceIP != "198.51.100.25" || mailer.FailsReject != 40 || !strings.Contains(mailer.Hint, "newsletters.example-mailer.test") {
		t.Errorf("mailer = %+v", mailer)
	}
	if spoof := sum.WouldFail[1]; spoof.SourceIP != "192.0.2.77" || spoof.Hint != "" {
		t.Errorf("spoofer = %+v", spoof)
	}
	md := DMARCMarkdown(sum)
	for _, want := range []string{"| `203.0.113.10` | example.gov | 150 |", "## Would fail at p=reject", "`198.51.100.25` as example.gov: 40 of 40"} {
		if !strings.Contains(md, want) {
			t.Errorf("markdown lacks %q:\n%s", want, md)
		}
	}
}

// Reports arrive compressed: gzip and zip are read too.
func TestDMARCCompressedReports(t *testing.T) {
	xmlBody, err := os.ReadFile(filepath.Join("testdata", "dmarc", "google.xml"))
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	var gz bytes.Buffer
	w := gzip.NewWriter(&gz)
	_, _ = w.Write(xmlBody)
	_ = w.Close()
	if err := os.WriteFile(filepath.Join(dir, "r.xml.gz"), gz.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	var zb bytes.Buffer
	zw := zip.NewWriter(&zb)
	f, _ := zw.Create("report.xml")
	_, _ = f.Write(xmlBody)
	_ = zw.Close()
	if err := os.WriteFile(filepath.Join(dir, "r.zip"), zb.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	sum, err := ReadDMARC([]string{dir})
	if err != nil || sum.Reports != 2 || sum.Messages != 320 {
		t.Errorf("reports %d messages %d err %v", sum.Reports, sum.Messages, err)
	}
	if _, err := ReadDMARC([]string{filepath.Join("testdata", "dmarc", "notes.txt")}); err == nil {
		t.Error("a file with no report was accepted")
	}
}

// Lookalike generation is deterministic and covers every kind.
func TestLookalikesAreDeterministic(t *testing.T) {
	a, err := Lookalikes("example.gov")
	if err != nil {
		t.Fatal(err)
	}
	b, _ := Lookalikes("EXAMPLE.gov.")
	if !slices.Equal(a, b) {
		t.Fatal("two runs differ")
	}
	names := map[string]string{}
	for _, v := range a {
		if v.Name == "example.gov" {
			t.Error("the domain itself is a variant")
		}
		if _, dup := names[v.Name]; dup {
			t.Errorf("%s twice", v.Name)
		}
		names[v.Name] = v.Kind
	}
	for name, kind := range map[string]string{
		"exmple.gov": KindOmission, "exxample.gov": KindRepetition, "exmaple.gov": KindTransposition,
		"exanple.gov": KindReplacement, "examp1e.gov": KindHomoglyph, "exarnple.gov": KindHomoglyph,
		"ex-ample.gov": KindHyphenation, "example.com": KindTLD, "exampme.gov": KindBitsquatting,
	} {
		if names[name] != kind {
			t.Errorf("%s: kind %q, want %q", name, names[name], kind)
		}
	}
	sub, err := Lookalikes("mail.example.gov")
	if err != nil || !slices.ContainsFunc(sub, func(v Variant) bool { return v.Name == "mail.exmple.gov" }) {
		t.Errorf("a subdomain keeps its head: %v", err)
	}
	if _, err := Lookalikes("localhost"); err == nil {
		t.Error("a one-label name was accepted")
	}
}

type tableResolver map[string][]string

func (r tableResolver) LookupHost(_ context.Context, h string) ([]string, error) {
	if v, ok := r[h]; ok {
		return v, nil
	}
	return nil, &net.DNSError{Err: "no such host", Name: h, IsNotFound: true}
}

func (r tableResolver) LookupMX(_ context.Context, h string) ([]*net.MX, error) {
	if v, ok := r["mx:"+h]; ok {
		return []*net.MX{{Host: v[0] + "."}}, nil
	}
	return nil, &net.DNSError{Err: "no such host", Name: h, IsNotFound: true}
}

func TestResolveKeepsRegisteredLookalikes(t *testing.T) {
	vs, _ := Lookalikes("example.gov")
	reg, notes := Resolve(context.Background(), vs, tableResolver{"exmple.gov": {"192.0.2.1"}, "mx:example.com": {"mx.example.com"}})
	if len(reg) != 2 || len(notes) != 0 {
		t.Fatalf("registered = %+v notes %v", reg, notes)
	}
	md := LookalikeMarkdown("example.gov", vs, reg, true, notes)
	if !strings.Contains(md, "`exmple.gov`") || !strings.Contains(md, "mx.example.com") {
		t.Errorf("markdown:\n%s", md)
	}
}

// No breach lookup is made without the flag and a key; with both, the
// accounts are masked unless the operator asks for them in full.
func TestBreachLookupNeedsTheFlagAndAKey(t *testing.T) {
	hits := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits++
		if r.Header.Get("hibp-api-key") != "k-123" || r.URL.Path != "/breacheddomain/example.gov" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		_, _ = w.Write([]byte(`{"jane.doe":["Adobe","LinkedIn"],"clerk":["LinkedIn"]}`))
	}))
	t.Cleanup(srv.Close)
	base := BreachOptions{Domain: "example.gov", KeyEnv: "SPACKLE_HIBP_KEY", BaseURL: srv.URL}

	for name, o := range map[string]BreachOptions{
		"no flag": {Key: "k-123"},
		"no key":  {Allowed: true},
	} {
		o.Domain, o.KeyEnv, o.BaseURL = base.Domain, base.KeyEnv, base.BaseURL
		if _, err := Breaches(context.Background(), o); !errors.Is(err, ErrBreachNotAllowed) {
			t.Errorf("%s: err = %v", name, err)
		}
	}
	if hits != 0 {
		t.Fatalf("%d request(s) sent without the flag and a key", hits)
	}

	o := base
	o.Allowed, o.Key = true, "k-123"
	res, err := Breaches(context.Background(), o)
	if err != nil {
		t.Fatal(err)
	}
	if !res.Masked || len(res.Accounts) != 2 || res.Accounts[0].Email != "j***@example.gov" || res.Breaches["LinkedIn"] != 2 {
		t.Errorf("result = %+v", res)
	}
	md := BreachMarkdown(res)
	if strings.Contains(md, "jane.doe") || !strings.Contains(md, "masked") {
		t.Errorf("masked markdown:\n%s", md)
	}
	o.ShowEmails = true
	res, _ = Breaches(context.Background(), o)
	if res.Masked || res.Accounts[0].Email != "jane.doe@example.gov" {
		t.Errorf("unmasked = %+v", res)
	}
	o.Key = "wrong"
	if _, err := Breaches(context.Background(), o); err == nil || !strings.Contains(err.Error(), "refused the key") {
		t.Errorf("a wrong key: %v", err)
	}
}

// The breach lookup does not follow a redirect: the answer is reported as
// an error that names the status, and nothing reaches the Location host,
// with the default client and with one the caller passes, which is left as
// it was.
func TestBreachLookupDoesNotFollowRedirects(t *testing.T) {
	other := 0
	dest := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		other++
		_, _ = w.Write([]byte(`{}`))
	}))
	t.Cleanup(dest.Close)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, dest.URL+"/elsewhere", http.StatusFound)
	}))
	t.Cleanup(srv.Close)

	caller := &http.Client{}
	for name, hc := range map[string]*http.Client{"default client": nil, "caller client": caller} {
		o := BreachOptions{Domain: "example.gov", Allowed: true, Key: "k-123", KeyEnv: "SPACKLE_HIBP_KEY", BaseURL: srv.URL, HTTP: hc}
		_, err := Breaches(context.Background(), o)
		if err == nil || !strings.Contains(err.Error(), "302") {
			t.Errorf("%s: err = %v, want an error naming status 302", name, err)
		}
	}
	if other != 0 {
		t.Errorf("the redirect was followed %d time(s)", other)
	}
	if caller.CheckRedirect != nil {
		t.Error("the caller's client was changed")
	}
}

func TestMaskEmail(t *testing.T) {
	for in, want := range map[string]string{"a@b.gov": "a***@b.gov", "élise@b.gov": "é***@b.gov", "nobody": "***"} {
		if got := MaskEmail(in); got != want {
			t.Errorf("MaskEmail(%q) = %q, want %q", in, got, want)
		}
	}
}

// Reports in the single-byte encodings some reporters declare are read,
// a zip entry without .xml is read, and what is skipped says why (#328).
func TestDMARCEncodingsAndZipEntries(t *testing.T) {
	body, err := os.ReadFile(filepath.Join("testdata", "dmarc", "google.xml"))
	if err != nil {
		t.Fatal(err)
	}
	declare := func(enc string, org []byte) []byte {
		b := bytes.Replace(body, []byte(`encoding="UTF-8"`), []byte(`encoding="`+enc+`"`), 1)
		return bytes.Replace(b, []byte("<org_name>google.com</org_name>"), append(append([]byte("<org_name>"), org...), []byte("</org_name>")...), 1)
	}
	dir := t.TempDir()
	write := func(name string, b []byte) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, name), b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("a-latin1.xml", declare("ISO-8859-1", []byte("Caf\xe9 Mail")))
	write("b-ascii.xml", declare("us-ascii", []byte("Plain Mail")))
	write("c-win1252.xml", declare("windows-1252", []byte("Euro \x80 Mail")))
	write("d-sjis.xml", declare("Shift_JIS", []byte("x")))
	zipOf := func(name string, b []byte) []byte {
		var zb bytes.Buffer
		zw := zip.NewWriter(&zb)
		f, _ := zw.Create(name)
		_, _ = f.Write(b)
		_ = zw.Close()
		return zb.Bytes()
	}
	write("e-noext.zip", zipOf("report", body))
	write("f-empty.zip", zipOf("readme.txt", []byte("hello")))

	sum, err := ReadDMARC([]string{dir})
	if err != nil {
		t.Fatal(err)
	}
	if sum.Reports != 4 {
		t.Errorf("reports = %d, want 4 (three encodings and the zip entry)\nskipped: %v", sum.Reports, sum.Skipped)
	}
	for _, want := range []string{"Café Mail", "Plain Mail", "Euro € Mail"} {
		if !slices.Contains(sum.Reporters, want) {
			t.Errorf("reporters %q lack %q", sum.Reporters, want)
		}
	}
	joined := strings.Join(sum.Skipped, "\n")
	if len(sum.Skipped) != 2 || !strings.Contains(joined, `d-sjis.xml: not a DMARC aggregate report: the declared encoding "Shift_JIS" is not supported`) ||
		!strings.Contains(joined, "f-empty.zip: the zip holds no DMARC aggregate report") {
		t.Errorf("skipped = %q", sum.Skipped)
	}
}

// failingResolver fails every A lookup with a server error and finds no MX.
type failingResolver struct{}

func (failingResolver) LookupHost(_ context.Context, h string) ([]string, error) {
	return nil, &net.DNSError{Err: "server misbehaving", Name: h, IsTemporary: true}
}

func (failingResolver) LookupMX(_ context.Context, h string) ([]*net.MX, error) {
	return nil, &net.DNSError{Err: "no such host", Name: h, IsNotFound: true}
}

// A variant whose A lookup failed is counted as not looked up, even when
// its MX lookup found nothing, instead of dropping out silently (#328).
func TestResolveCountsHalfFailedLookups(t *testing.T) {
	vs := []Variant{{Name: "exmple.gov"}, {Name: "examp1e.gov"}}
	reg, notes := Resolve(context.Background(), vs, failingResolver{})
	if len(reg) != 0 || len(notes) != 1 || !strings.Contains(notes[0], "2 lookalike(s) could not be looked up") {
		t.Errorf("registered %v notes %v", reg, notes)
	}
}
