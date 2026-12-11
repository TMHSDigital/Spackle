package pwaudit

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"
	"unicode/utf16"
)

var now = time.Date(2027, 3, 1, 12, 0, 0, 0, time.UTC)

func nt(pw string) string {
	h := ntHash(pw)
	return hex.EncodeToString(h[:])
}

// synthetic is a made-up export: every category is planted once.
var synthetic = map[string]string{
	"alice": "Summer2027!", "bob": "", "carol": "carol123", "dave": "Acme2026",
	"admin1": "S3cret-Shared-Pass", "admin1_daily": "S3cret-Shared-Pass",
	"erin": "correct horse battery staple 42", "frank": "Xk9#mQ2$vL7@pW4!",
}

// SyntheticExport writes the export and a breached list to dir, and
// returns their paths and every hash in them.
func SyntheticExport(t *testing.T, dir string) (export, breached string, hashes []string) {
	t.Helper()
	var b strings.Builder
	b.WriteString("[*] Dumping Domain Credentials (domain\\uid:rid:lmhash:nthash)\n")
	names := make([]string, 0, len(synthetic))
	for n := range synthetic {
		names = append(names, n)
	}
	sort.Strings(names)
	for i, n := range names {
		lm := emptyLM
		if n == "frank" {
			lm = "e52cac67419a9a224a3b108f3fa6cb6d"
			hashes = append(hashes, lm)
		}
		fmt.Fprintf(&b, "CORP\\%s:%d:%s:%s::: (status=Enabled)\n", n, 1100+i, lm, nt(synthetic[n]))
		hashes = append(hashes, nt(synthetic[n]))
	}
	fmt.Fprintf(&b, "CORP\\gina:1200:%s:%s::: (status=Disabled)\n", emptyLM, nt("password"))
	fmt.Fprintf(&b, "WS01$:1300:%s:%s:::\n", emptyLM, nt("machine-random"))
	fmt.Fprintf(&b, "CORP\\alice_history0:1100:%s:%s:::\n", emptyLM, nt("Winter2026!"))
	b.WriteString("this line is not a hash\n")
	hashes = append(hashes, nt("password"), nt("machine-random"), nt("Winter2026!"))
	export = filepath.Join(dir, "hashes.txt")
	if err := os.WriteFile(export, []byte(b.String()), 0o600); err != nil {
		t.Fatal(err)
	}
	lines := []string{strings.ToUpper(nt(synthetic["erin"])) + ":7"}
	for i := 0; i < 3000; i++ {
		lines = append(lines, strings.ToUpper(nt("filler-"+strconv.Itoa(i)))+":"+strconv.Itoa(i+1))
	}
	sort.Strings(lines)
	breached = filepath.Join(dir, "pwned-passwords-ntlm-ordered-by-hash.txt")
	if err := os.WriteFile(breached, []byte(strings.Join(lines, "\r\n")+"\r\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return export, breached, hashes
}

func consent() Consent {
	return Consent{AuthorizedBy: "Pat Example, IT Director", Date: "2027-02-20", Domain: "corp.example.test", RecordedAt: now}
}

func audit(t *testing.T, withBreached bool) (Report, []string) {
	t.Helper()
	export, breached, hashes := SyntheticExport(t, t.TempDir())
	f, err := os.Open(export)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	e, err := Load(f)
	if err != nil {
		t.Fatal(err)
	}
	o := Options{Words: []string{"Acme"}, Privileged: map[string]bool{"admin1": true}, Now: now}
	if withBreached {
		o.Breached = breached
	}
	r, err := Audit(e, consent(), o)
	if err != nil {
		t.Fatal(err)
	}
	return r, hashes
}

// The synthetic set yields the right accounts in each category.
func TestAuditCounts(t *testing.T) {
	r, _ := audit(t, true)
	want := map[string][]string{
		"empty": {"bob"}, "username": {"carol"}, "weak": {"alice", "dave"}, "breached": {"erin"},
		"shared": {"admin1", "admin1_daily"}, "lm": {"frank"},
	}
	for _, c := range r.Categories {
		if !slices.Equal(c.Accounts, want[c.Check]) || c.Count != len(want[c.Check]) || !c.Assessed {
			t.Errorf("%s: %v (count %d, assessed %v), want %v", c.Check, c.Accounts, c.Count, c.Assessed, want[c.Check])
		}
	}
	if r.Accounts != 8 || r.Disabled != 1 || r.Machine != 1 || r.History != 1 || r.Unreadable != 1 {
		t.Errorf("counts: %+v", r)
	}
	if len(r.Shared) != 1 || !slices.Equal(r.Shared[0].Privileged, []string{"admin1"}) {
		t.Errorf("shared: %+v", r.Shared)
	}
	r, _ = audit(t, false)
	for _, c := range r.Categories {
		if c.Check == "breached" && c.Assessed {
			t.Error("breached is assessed without a list")
		}
	}
	if !strings.Contains(Markdown(r), "| Password in the breached-password list | not assessed |") {
		t.Errorf("markdown:\n%s", Markdown(r))
	}
}

var hexRun = regexp.MustCompile(`(?i)[0-9a-f]{32}`)

// No hash, and no password, appears in the report.
func TestReportHoldsNoHash(t *testing.T) {
	r, hashes := audit(t, true)
	js, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	for _, out := range []string{Markdown(r), string(js)} {
		if m := hexRun.FindString(out); m != "" {
			t.Errorf("a 32-digit hex value is in the output: %s", m)
		}
		for _, h := range hashes {
			if strings.Contains(strings.ToLower(out), h) {
				t.Errorf("hash %s is in the output", h)
			}
		}
		for _, pw := range synthetic {
			if len(pw) > 3 && strings.Contains(out, pw) {
				t.Errorf("password %q is in the output", pw)
			}
		}
	}
}

func TestConsentIsRequired(t *testing.T) {
	for _, c := range []Consent{{}, {AuthorizedBy: "x", Date: "2027-02-20"}, {AuthorizedBy: "x", Domain: "d", Date: "20 Feb"}, {AuthorizedBy: "x", Domain: "d", Date: "2027-04-01"}} {
		if err := c.Check(now); err == nil {
			t.Errorf("%+v accepted", c)
		}
	}
	if err := consent().Check(now); err != nil {
		t.Error(err)
	}
}

func TestBreachedFileFormat(t *testing.T) {
	p := filepath.Join(t.TempDir(), "x.txt")
	if err := os.WriteFile(p, []byte("not a hash list\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := searchBreached(p, []Account{{Name: "a"}}); err == nil {
		t.Error("a file that is not a hash list was accepted")
	}
	if _, err := Load(strings.NewReader("nothing here\n")); err == nil {
		t.Error("an export with no hashes was accepted")
	}
	e, err := Load(strings.NewReader("someone:" + nt("someone") + "\n"))
	if err != nil || len(e.Accounts) != 1 {
		t.Fatalf("user:nt line: %v", err)
	}
}

// The package has no network code.
func TestNoNetworkCode(t *testing.T) {
	files, _ := filepath.Glob("*.go")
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
			if p == "net" || strings.HasPrefix(p, "net/") || p == "os/exec" || strings.HasSuffix(p, "/llm") {
				t.Errorf("%s imports %s", f, p)
			}
		}
	}
}

// A DSInternals export saved by Windows PowerShell 5.1 is UTF-16.
func TestLoadUTF16(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("testdata", "sample.txt"))
	if err != nil {
		t.Fatal(err)
	}
	want, err := Load(bytes.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	got, err := Load(bytes.NewReader(asUTF16LE(raw)))
	if err != nil || len(got.Accounts) != len(want.Accounts) || got.Unreadable != 0 {
		t.Fatalf("utf-16: %d accounts, %d unreadable (%v); utf-8: %d", len(got.Accounts), got.Unreadable, err, len(want.Accounts))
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

func TestCapitalizeNonASCII(t *testing.T) {
	for in, want := range map[string]string{"éclair": "Éclair", "WINTER": "Winter", "a": "A", "": ""} {
		if got := capitalize(in); got != want {
			t.Errorf("capitalize(%q) = %q, want %q", in, got, want)
		}
	}
}

// Today's date is not in the future for an operator east of UTC, between
// local midnight and the UTC date change.
func TestConsentTodayEastOfUTC(t *testing.T) {
	sydney := time.FixedZone("AEDT", 11*3600)
	now := time.Date(2026, 12, 12, 1, 0, 0, 0, sydney) // still 11 December in UTC
	c := Consent{AuthorizedBy: "Pat Example", Date: "2026-12-12", Domain: "corp.example.test"}
	if err := c.Check(now); err != nil {
		t.Fatalf("today was refused: %v", err)
	}
	c.Date = "2026-12-13"
	if err := c.Check(now); err == nil {
		t.Fatal("tomorrow was accepted")
	}
}
