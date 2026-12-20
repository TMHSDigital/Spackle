package ad

import (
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

var now = time.Date(2027, 3, 1, 0, 0, 0, 0, time.UTC)

func byCheck(r Review) map[string]Finding {
	out := map[string]Finding{}
	for _, f := range r.Findings {
		out[f.Check] = f
	}
	return out
}

// The synthetic BloodHound export yields each planted finding.
func TestBloodHoundReview(t *testing.T) {
	d, skipped, err := Load([]string{filepath.Join("testdata", "bloodhound")})
	if err != nil || len(skipped) != 0 {
		t.Fatalf("load: %v skipped %v", err, skipped)
	}
	r := Analyze(d, now)
	if r.Domain != "EXAMPLE.TEST" || r.FunctionalLevel != "2012 R2" || r.Counts["user"] != 9 || r.Counts["computer"] != 3 {
		t.Errorf("review = %s %s %v", r.Domain, r.FunctionalLevel, r.Counts)
	}
	f := byCheck(r)
	for check, want := range map[string][]string{
		"password-never-expires":   {"svc_sql"},
		"password-not-required":    {"printer"},
		"reversible-encryption":    {"bob"},
		"kerberoastable":           {"svc_sql"},
		"asrep-roastable":          {"legacy"},
		"unconstrained-delegation": {"WS01$"},
		"stale-accounts":           {"oldtemp"},
		"krbtgt-password-age":      {"krbtgt"},
		"laps-missing":             {"WS01$"},
		"privileged-nested-groups": {"admin", "daadmin2"},
		"functional-level":         nil,
		"attack-paths":             {"alice", "bob"},
	} {
		got, ok := f[check]
		if !ok {
			t.Errorf("no %s finding; findings: %v", check, r.Findings)
			continue
		}
		for _, w := range want {
			if !slices.Contains(got.Accounts, w) {
				t.Errorf("%s accounts %v lack %s", check, got.Accounts, w)
			}
		}
	}
	if slices.Contains(f["unconstrained-delegation"].Accounts, "DC01$") {
		t.Error("a domain controller is reported for unconstrained delegation")
	}
	if slices.Contains(f["laps-missing"].Accounts, "WS02$") {
		t.Error("a computer with LAPS is reported")
	}
	if f["attack-paths"].Severity != "critical" || r.Scores["privileged-access"] >= 100 {
		t.Errorf("severity %s score %d", f["attack-paths"].Severity, r.Scores["privileged-access"])
	}
}

// Attack paths name each hop and the right that allows it.
func TestAttackPathsShowEachHop(t *testing.T) {
	d, _, err := Load([]string{filepath.Join("testdata", "bloodhound")})
	if err != nil {
		t.Fatal(err)
	}
	r := Analyze(d, now)
	paths := map[string]Path{}
	for _, p := range r.Paths {
		paths[p.Start] = p
	}
	want := map[string][]Hop{
		"alice": {{"alice", "MemberOf", "HelpDesk"}, {"HelpDesk", "AddMember", "IT Admins"}, {"IT Admins", "MemberOf", "Domain Admins"}},
		"bob":   {{"bob", "AdminTo", "WS01$"}, {"WS01$", "HasSession", "daadmin2"}, {"daadmin2", "MemberOf", "IT Admins"}, {"IT Admins", "MemberOf", "Domain Admins"}},
	}
	for start, hops := range want {
		if !slices.Equal(paths[start].Hops, hops) {
			t.Errorf("%s: %+v\nwant %+v", start, paths[start].Hops, hops)
		}
	}
	if _, ok := paths["daadmin2"]; ok {
		t.Error("a privileged account has an attack path of its own")
	}
	md := Markdown(r)
	if !strings.Contains(md, "`HelpDesk` **AddMember** `IT Admins`") || !strings.Contains(md, "nothing was sent to a domain controller") {
		t.Errorf("markdown:\n%s", md)
	}
}

// An LDIF export from ldifde gives account flags and membership, and says
// what it cannot assess.
func TestLDIFReview(t *testing.T) {
	d, _, err := Load([]string{filepath.Join("testdata", "ldif", "domain.ldf")})
	if err != nil {
		t.Fatal(err)
	}
	r := Analyze(d, now)
	f := byCheck(r)
	if r.Domain != "CORP.EXAMPLE.TEST" || r.FunctionalLevel != "2016" {
		t.Errorf("domain %q level %q", r.Domain, r.FunctionalLevel)
	}
	for check, acct := range map[string]string{"password-never-expires": "Administrator", "asrep-roastable": "carol", "kerberoastable": "carol",
		"reversible-encryption": "dave", "unconstrained-delegation": "WS9$", "laps-missing": "WS9$", "privileged-nested-groups": "carol"} {
		if !slices.Contains(f[check].Accounts, acct) {
			t.Errorf("%s: %+v lacks %s", check, f[check], acct)
		}
	}
	if f["kerberoastable"].Severity != "critical" {
		t.Errorf("a Kerberoastable Domain Admin is %s, want critical", f["kerberoastable"].Severity)
	}
	if !slices.ContainsFunc(r.NotAssessed, func(s string) bool { return strings.Contains(s, "no ACL data") }) {
		t.Errorf("not assessed = %v", r.NotAssessed)
	}
}

// The script only proposes: every command has -WhatIf, and a hostile name
// cannot end a line or a quoted string.
func TestScriptIsSafe(t *testing.T) {
	r := Review{Domain: "X", Findings: []Finding{
		{Check: "stale-accounts", Title: "t", Accounts: []string{"evil'; Remove-ADUser -Identity x -Confirm:$false; '", "line\nRemove-ADDomain"}},
		{Check: "kerberoastable", Title: "k\nRemove-Item C:\\", Accounts: []string{"svc\r\nformat c:"}},
	}}
	s := Script(r)
	if !strings.Contains(s, "Disable-ADAccount -Identity 'evil''; Remove-ADUser -Identity x -Confirm:$false; ''' -WhatIf") {
		t.Errorf("quote not doubled:\n%s", s)
	}
	for _, l := range strings.Split(s, "\n") {
		if strings.HasPrefix(strings.TrimSpace(l), "Remove-") || strings.HasPrefix(strings.TrimSpace(l), "format") {
			t.Errorf("a name broke out of its line: %q", l)
		}
	}
	for _, l := range strings.Split(s, "\n") {
		t2 := strings.TrimSpace(l)
		if t2 != "" && !strings.HasPrefix(t2, "#") && t2 != "Import-Module ActiveDirectory" && !strings.HasSuffix(t2, "-WhatIf") {
			t.Errorf("command without -WhatIf: %q", t2)
		}
	}
}

// The package never connects to a directory: it imports no network
// package, so it cannot bind, search or modify over LDAP.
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
			if p == "net" || strings.HasPrefix(p, "net/") || strings.Contains(p, "ldap") || p == "crypto/tls" || p == "os/exec" || p == "syscall" {
				t.Errorf("%s imports %s: the AD review reads exported files only", f, p)
			}
		}
	}
}

func TestLoadRefusesOtherFiles(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "notes.txt"), []byte("hello"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "gpos.json"), []byte(`{"data":[],"meta":{"type":"gpos"}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, skipped, err := Load([]string{dir}); err == nil || len(skipped) != 2 {
		t.Errorf("err %v skipped %v", err, skipped)
	}
}

// An ldifde -u export is UTF-16.
func TestLoadLDIFUTF16(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("testdata", "ldif", "domain.ldf"))
	if err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(t.TempDir(), "domain.ldf")
	if err := os.WriteFile(p, asUTF16LE(raw), 0o600); err != nil {
		t.Fatal(err)
	}
	want, _, err := Load([]string{filepath.Join("testdata", "ldif", "domain.ldf")})
	if err != nil {
		t.Fatal(err)
	}
	got, skipped, err := Load([]string{p})
	if err != nil || len(skipped) != 0 || len(got.Principals) != len(want.Principals) || len(got.Principals) == 0 {
		t.Fatalf("utf-16: %d principals, skipped %v (%v); utf-8: %d", len(got.Principals), skipped, err, len(want.Principals))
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

// An LDIF export without userAccountControl or LAPS attributes lists the
// checks that need them as not assessed instead of reporting them clean.
func TestLDIFWithoutAttributesIsNotAssessed(t *testing.T) {
	ldif := "dn: DC=corp,DC=example,DC=test\nobjectClass: domainDNS\n\n" +
		"dn: CN=Pat,CN=Users,DC=corp,DC=example,DC=test\nobjectClass: user\nsAMAccountName: pat\n\n" +
		"dn: CN=WS1,CN=Computers,DC=corp,DC=example,DC=test\nobjectClass: computer\nsAMAccountName: WS1$\n\n"
	p := filepath.Join(t.TempDir(), "thin.ldf")
	if err := os.WriteFile(p, []byte(ldif), 0o600); err != nil {
		t.Fatal(err)
	}
	d, _, err := Load([]string{p})
	if err != nil {
		t.Fatal(err)
	}
	r := Analyze(d, time.Date(2026, 12, 11, 0, 0, 0, 0, time.UTC))
	notAssessed := strings.Join(r.NotAssessed, "\n")
	for _, want := range []string{"password-not-required (the export has no useraccountcontrol", "LAPS coverage", "stale-accounts"} {
		if !strings.Contains(notAssessed, want) {
			t.Errorf("not assessed lacks %q:\n%s", want, notAssessed)
		}
	}
	for _, f := range r.Findings {
		if f.Check == "laps-missing" || f.Check == "password-not-required" {
			t.Errorf("reported %s from missing data", f.Check)
		}
	}
}

// An enabled account that never logged on is stale once its password was
// set, or the account created, more than 90 days ago, when the export has
// lastLogonTimestamp for other accounts (#353).
func TestNeverUsedAccountIsStale(t *testing.T) {
	ft := func(tm time.Time) string { return strconv.FormatInt(tm.Unix()*10000000+116444736000000000, 10) }
	user := func(name, extra string) string {
		return "dn: CN=" + name + ",OU=Staff,DC=corp,DC=example,DC=test\nobjectClass: user\nsAMAccountName: " + name + "\nuserAccountControl: 512\n" + extra + "\n"
	}
	ldif := "dn: DC=corp,DC=example,DC=test\nobjectClass: domainDNS\n\n" +
		user("active", "pwdLastSet: "+ft(now.AddDate(0, -1, 0))+"\nlastLogonTimestamp: "+ft(now.AddDate(0, 0, -3))+"\n") +
		user("gone", "pwdLastSet: "+ft(now.AddDate(-2, 0, 0))+"\nlastLogonTimestamp: "+ft(now.AddDate(-1, 0, 0))+"\n") +
		user("neverused", "pwdLastSet: "+ft(time.Date(2012, 1, 1, 0, 0, 0, 0, time.UTC))+"\n") +
		user("oldcreated", "whenCreated: 20190601120000.0Z\n") +
		user("newhire", "pwdLastSet: "+ft(now.AddDate(0, 0, -10))+"\nwhenCreated: "+now.AddDate(0, 0, -10).Format("20060102150405")+".0Z\n") +
		user("unknown", "")
	p := filepath.Join(t.TempDir(), "d.ldf")
	if err := os.WriteFile(p, []byte(ldif), 0o600); err != nil {
		t.Fatal(err)
	}
	d, _, err := Load([]string{p})
	if err != nil {
		t.Fatal(err)
	}
	f, ok := byCheck(Analyze(d, now))["stale-accounts"]
	if !ok {
		t.Fatal("no stale-accounts finding")
	}
	if want := []string{"gone", "neverused", "oldcreated"}; !slices.Equal(f.Accounts, want) {
		t.Errorf("stale accounts = %v, want %v", f.Accounts, want)
	}
	if !strings.Contains(f.Detail, "Never logged on") || !strings.Contains(f.Detail, ": neverused, oldcreated.") {
		t.Errorf("detail does not name the never-used accounts: %s", f.Detail)
	}
}
