package m365

import (
	"context"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
	"unicode/utf16"
)

func hunt(t *testing.T, dir string, opts Options) (*Data, Report) {
	t.Helper()
	d, skipped, err := Load([]string{filepath.Join("testdata", dir)})
	if err != nil || len(skipped) != 0 {
		t.Fatalf("load: %v skipped %v", err, skipped)
	}
	return d, Hunt(d, opts)
}

func findings(r Report, check string) []Finding {
	var out []Finding
	for _, f := range r.Findings {
		if f.Check == check {
			out = append(out, f)
		}
	}
	return out
}

// Every planted indicator is found, and nothing that is not planted.
func TestHuntFindsPlantedIndicators(t *testing.T) {
	_, r := hunt(t, "hunt", Options{})
	want := map[string][]string{
		"inbox-rule-forward": {"alice@example.test"},
		"inbox-rule-hide":    {"alice@example.test", "dave@example.test"},
		"smtp-forwarding":    {"alice@example.test", "erin@example.test"},
		"mailbox-delegate":   {"ceo@example.test"},
		"oauth-consent":      {"alice@example.test"},
		"mfa-change":         {"alice@example.test"},
		"admin-role":         {"frank@example.test"},
		"mass-download":      {"bob@example.test"},
		"unusual-country":    {"alice@example.test"},
		"impossible-travel":  {"alice@example.test"},
		"legacy-auth":        {"carol@example.test"},
		"password-spray":     {""},
		"likely-takeover":    {"alice@example.test"},
	}
	for check, users := range want {
		got := findings(r, check)
		var gotUsers []string
		for _, f := range got {
			gotUsers = append(gotUsers, f.User)
		}
		if len(got) != len(users) {
			t.Errorf("%s: %d finding(s) for %v, want %v", check, len(got), gotUsers, users)
			continue
		}
		slices.Sort(gotUsers)
		if !slices.Equal(gotUsers, users) {
			t.Errorf("%s: users %v, want %v", check, gotUsers, users)
		}
	}
	if n := len(r.Findings); n != 15 {
		for _, f := range r.Findings {
			t.Log(f.Check, f.User, f.Title)
		}
		t.Errorf("%d findings, want 15", n)
	}
	if f := findings(r, "oauth-consent"); len(f) == 1 && f[0].Severity != "high" {
		t.Errorf("a Mail.ReadWrite consent is %s", f[0].Severity)
	}
	if r.Findings[0].Check != "likely-takeover" || r.Findings[0].Severity != "critical" {
		t.Errorf("first finding %+v", r.Findings[0])
	}
	if strings.Join(r.Countries, ",") != "US" || len(r.NotCovered) != 0 {
		t.Errorf("countries %v not covered %v", r.Countries, r.NotCovered)
	}
	for _, f := range r.Findings {
		if len(f.Evidence) == 0 || len(f.Contain) == 0 {
			t.Errorf("%s has no evidence or containment", f.Check)
		}
	}
	md := Markdown(r)
	for _, s := range []string{"## Timeline", "Remove-InboxRule -Mailbox 'dave@example.test' -Identity '.'", "nothing was sent to the tenant"} {
		if !strings.Contains(md, s) {
			t.Errorf("markdown lacks %q", s)
		}
	}
}

// A clean result says which logs and dates it covered, and never that the
// tenant is not compromised.
func TestCleanResultStatesCoverage(t *testing.T) {
	_, r := hunt(t, "clean", Options{})
	want := "No indicators found in the supplied logs, which cover sign-in log from 2027-02-01 to 2027-02-05."
	if !strings.HasPrefix(r.Result, want) || len(r.Findings) != 0 {
		t.Errorf("result %q findings %v", r.Result, r.Findings)
	}
	if !strings.Contains(strings.Join(r.NotCovered, ","), "unified audit log") {
		t.Errorf("not covered %v", r.NotCovered)
	}
	for _, bad := range []string{"not compromised", "no compromise", "is clean", "is safe"} {
		if strings.Contains(strings.ToLower(Markdown(r)), bad) {
			t.Errorf("clean report says %q", bad)
		}
	}
}

// Countries given by the operator replace the inferred ones.
func TestExpectedCountries(t *testing.T) {
	_, r := hunt(t, "hunt", Options{Countries: []string{"us", "ng"}})
	if len(findings(r, "unusual-country")) != 0 || strings.Join(r.Countries, ",") != "NG,US" {
		t.Errorf("countries %v, unusual %v", r.Countries, findings(r, "unusual-country"))
	}
	// A forward to a domain the organization owns is not external.
	_, r = hunt(t, "hunt", Options{Domains: []string{"attacker.example"}})
	if len(findings(r, "smtp-forwarding")) != 0 {
		t.Errorf("forward to an own domain reported")
	}
}

// No personal data reaches the model: accounts, addresses, domains, IPs,
// cities and rule names are tokens in the request, and come back as values
// in the summary.
func TestSummaryIsPseudonymized(t *testing.T) {
	d, r := hunt(t, "hunt", Options{})
	var sent string
	model := func(_ context.Context, system, user string) (string, error) {
		sent = system + "\n" + user
		return "USER-1 looks compromised: a rule forwards to ADDRESS-1.", nil
	}
	wrap := func(label, content string) string { return "<<" + label + ">>\n" + content + "<<end>>" }
	out, err := Summarize(context.Background(), model, wrap, "preamble", d, r)
	if err != nil {
		t.Fatal(err)
	}
	lowerSent := strings.ToLower(sent)
	for _, secret := range []string{"example.test", "attacker.example", "alice", "erin", "198.51.100.7", "192.0.2.10", "203.0.113.50", "lagos", "denver", "invoices", "mailsync", "frank"} {
		if strings.Contains(lowerSent, secret) {
			t.Errorf("the model was sent %q:\n%s", secret, sent)
		}
	}
	if !strings.Contains(sent, "<<m365-findings>>") || !strings.Contains(sent, "USER-") {
		t.Errorf("request:\n%s", sent)
	}
	p := NewPseudonymizer(d, r)
	if p.Restore("USER-1") == "USER-1" || strings.Contains(out, "USER-1") {
		t.Errorf("summary not restored: %q", out)
	}
}

// Evidence lines have their secrets masked.
func TestEvidenceIsRedacted(t *testing.T) {
	key := "AKIA" + "IOSFODNN7" + "EXAMPLE"
	got := evidence(`{"Operation":"x","Body":"aws_access_key_id=` + key + `"}`)
	if strings.Contains(got, key) {
		t.Errorf("evidence kept a key: %s", got)
	}
}

// The package never connects to the tenant or a model: it imports no
// network package.
func TestNoNetworkCode(t *testing.T) {
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		af, err := parser.ParseFile(token.NewFileSet(), f, nil, parser.ImportsOnly)
		if err != nil {
			t.Fatal(err)
		}
		for _, imp := range af.Imports {
			p, _ := strconv.Unquote(imp.Path.Value)
			if p == "net" || strings.HasPrefix(p, "net/") || p == "crypto/tls" || p == "os/exec" || strings.HasSuffix(p, "/llm") {
				t.Errorf("%s imports %s: the hunt reads exported files only", f, p)
			}
		}
	}
}

func TestLoadRefusesOtherFiles(t *testing.T) {
	dir := t.TempDir()
	for name, body := range map[string]string{"a.csv": "x,y\n1,2\n", "b.json": `{"other":1}`, "c.json": `[{"x":1}]`} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if _, skipped, err := Load([]string{dir}); err == nil || len(skipped) != 3 {
		t.Errorf("err %v skipped %v", err, skipped)
	}
}

// Exports saved by Windows PowerShell 5.1 are UTF-16.
func TestLoadUTF16(t *testing.T) {
	src := filepath.Join("testdata", "hunt")
	entries, err := os.ReadDir(src)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	for _, e := range entries {
		raw, err := os.ReadFile(filepath.Join(src, e.Name()))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, e.Name()), asUTF16LE(raw), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	want, _, err := Load([]string{src})
	if err != nil {
		t.Fatal(err)
	}
	got, skipped, err := Load([]string{dir})
	if err != nil || len(skipped) != 0 || len(got.Files) != len(want.Files) {
		t.Fatalf("utf-16: files %v, skipped %v (%v); utf-8: %v", got.Files, skipped, err, want.Files)
	}
}

// asUTF16LE writes b as Windows PowerShell 5.1 does with > and Out-File.
func asUTF16LE(b []byte) []byte {
	out := []byte{0xFF, 0xFE}
	for _, u := range utf16.Encode([]rune(string(b))) {
		out = append(out, byte(u), byte(u>>8))
	}
	return out
}

// A sign-in whose time could not be read raises no travel finding and is
// counted in the report.
func TestUnreadableTimeIsLeftOutOfTravel(t *testing.T) {
	at := time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC)
	d := &Data{Events: []Event{
		{Source: "signin", Time: at, User: "pat@example.test", IP: "198.51.100.7", Country: "US", OK: true},
		{Source: "signin", User: "pat@example.test", IP: "203.0.113.9", Country: "RU", OK: true},
		{Source: "signin", Time: at.Add(2 * time.Hour), User: "pat@example.test", IP: "198.51.100.7", Country: "US", OK: true},
	}}
	r := Hunt(d, Options{Countries: []string{"US", "RU"}})
	for _, f := range r.Findings {
		if f.Check == "impossible-travel" {
			t.Fatalf("travel from a row with no readable time: %+v", f)
		}
	}
	if r.UnreadableTimes != 1 || !strings.Contains(r.Result, "could not be read") {
		t.Fatalf("unreadable %d, result %q", r.UnreadableTimes, r.Result)
	}
}

// takeoverLog is five accounts signing in 100 times from the US, then an
// attacker replaying one account's session 12 times from NG, after the
// account's last US sign-in so impossible travel does not fire (#347).
func takeoverLog() *Data {
	at := time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC)
	d := &Data{}
	users := []string{"ann", "bob", "cy", "dee", "eve"}
	for i := 0; i < 100; i++ {
		d.Events = append(d.Events, Event{Source: "signin", Time: at.Add(time.Duration(i) * 20 * time.Minute),
			User: users[i%len(users)] + "@example.test", IP: "198.51.100.7", Country: "US", OK: true})
	}
	end := at.Add(100 * 20 * time.Minute)
	for i := 0; i < 12; i++ {
		d.Events = append(d.Events, Event{Source: "signin", Time: end.Add(time.Duration(2+i) * time.Hour),
			User: "ann@example.test", IP: "203.0.113.9", Country: "NG", OK: true})
	}
	return d
}

// An attacker whose one account signs in often does not make their own
// country expected: countries are inferred from accounts, not sign-ins.
func TestFrequentAttackerCountryIsNotExpected(t *testing.T) {
	r := Hunt(takeoverLog(), Options{})
	if strings.Join(r.Countries, ",") != "US" || !r.CountriesInferred {
		t.Errorf("expected countries %v (inferred %v), want US", r.Countries, r.CountriesInferred)
	}
	f := findings(r, "unusual-country")
	if len(f) != 1 || f[0].User != "ann@example.test" || !strings.Contains(f[0].Title, "NG (12 time(s))") {
		t.Fatalf("unusual-country %+v; result %q", f, r.Result)
	}
	for _, s := range []string{"expected countries (US) were inferred", "--country"} {
		if !strings.Contains(r.Result, s) {
			t.Errorf("result %q lacks %q", r.Result, s)
		}
	}
	if !strings.Contains(Markdown(r), "US") {
		t.Error("the report does not list the inferred countries")
	}
	// Given countries are not called inferred.
	r = Hunt(takeoverLog(), Options{Countries: []string{"US"}})
	if r.CountriesInferred || strings.Contains(r.Result, "inferred") {
		t.Errorf("given countries reported as inferred: %q", r.Result)
	}
}

// A country is inferred from at least three accounts, or a fifth of them,
// and never from one account alone, however many there are.
func TestInferCountries(t *testing.T) {
	acct := func(names ...string) map[string]bool {
		m := map[string]bool{}
		for _, n := range names {
			m[n] = true
		}
		return m
	}
	for _, c := range []struct {
		name string
		in   map[string]map[string]bool
		want string
	}{
		{"three accounts", map[string]map[string]bool{"US": acct("a", "b", "c", "d", "e", "f", "g", "h", "i", "j", "k", "l", "m", "n", "o", "p"), "CA": acct("a", "b", "c")}, "CA,US"},
		{"two of 16 is under a fifth", map[string]map[string]bool{"US": acct("a", "b", "c", "d", "e", "f", "g", "h", "i", "j", "k", "l", "m", "n", "o", "p"), "CA": acct("a", "b")}, "US"},
		{"two of five is a fifth", map[string]map[string]bool{"US": acct("a", "b", "c", "d", "e"), "CA": acct("a", "b")}, "CA,US"},
		{"one account of two", map[string]map[string]bool{"US": acct("a", "b"), "NG": acct("a")}, "US"},
		{"one account alone", map[string]map[string]bool{"US": acct("a")}, ""},
	} {
		if got := strings.Join(inferCountries(c.in), ","); got != c.want {
			t.Errorf("%s: %q, want %q", c.name, got, c.want)
		}
	}
}

// With no country given and none inferred (one account), the unusual-country
// check cannot judge: the result says so and points at --country.
func TestNoInferredCountrySaysSo(t *testing.T) {
	_, r := hunt(t, "clean", Options{})
	if len(r.Countries) != 0 || !strings.Contains(r.Result, "No country was inferred") || !strings.Contains(r.Result, "--country") {
		t.Errorf("countries %v result %q", r.Countries, r.Result)
	}
	_, r = hunt(t, "clean", Options{Countries: []string{"CA"}})
	if len(findings(r, "unusual-country")) != 1 {
		t.Errorf("a given country list is not checked: %+v", r.Findings)
	}
}

// Get-InboxRule: a rule that moves mail to a folder whose name only contains
// "archive" is not a hide finding; one that moves it to the Archive folder
// itself is (#353).
func TestInboxRuleArchiveFolders(t *testing.T) {
	csv := "#TYPE Selected.Microsoft.Exchange.Management.Common.InboxRule\n" +
		"MailboxOwnerId,Name,Enabled,ForwardTo,RedirectTo,ForwardAsAttachmentTo,DeleteMessage,MarkAsRead,MoveToFolder\n" +
		"pat@corp.test,Newsletters,True,,,,False,False,Project Archive 2026\n" +
		"pat@corp.test,Old mail,True,,,,False,False,Archives of 2019\n" +
		"kim@corp.test,x,True,,,,False,False,kim@corp.test\\Archive\n"
	r := huntFiles(t, map[string]string{"inboxrules.csv": csv}, Options{})
	f := oneFinding(t, r, "inbox-rule-hide")
	if f.User != "kim@corp.test" || !strings.Contains(f.Title, `moves messages to kim@corp.test\Archive`) {
		t.Errorf("hide finding = %s: %s", f.User, f.Title)
	}
}
