package engagement

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/TMHSDigital/spackle/internal/finding"
	"github.com/TMHSDigital/spackle/internal/report"
)

var now = time.Date(2027, 1, 10, 9, 0, 0, 0, time.UTC)

type setup struct {
	state, code, other, auth, scope string
}

func newSetup(t *testing.T) setup {
	t.Helper()
	base := t.TempDir()
	s := setup{state: filepath.Join(base, "state"), code: filepath.Join(base, "code"), other: filepath.Join(base, "other"),
		auth: filepath.Join(base, "authorization.pdf"), scope: filepath.Join(base, "scope.toml")}
	for _, d := range []string{filepath.Join(s.code, "svc"), s.other} {
		if err := os.MkdirAll(d, 0o750); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(s.auth, []byte("signed by the client"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(s.scope, []byte("hosts = [\"app.client.test\"]\nstatement = \"signed SOW 12\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return s
}

func (s setup) create(t *testing.T) Engagement {
	t.Helper()
	e, err := New(s.state, NewOptions{Name: "acme-q1", Client: "Acme", Contacts: []string{"sec@acme.test"}, Start: "2027-01-04", End: "2027-01-29",
		Authorization: s.auth, Directories: []string{s.code}, ScopeFile: s.scope}, now)
	if err != nil {
		t.Fatal(err)
	}
	return e
}

func TestNewRecordsTheAuthorizationAndTheScope(t *testing.T) {
	s := newSetup(t)
	e := s.create(t)
	got, err := Load(s.state, "acme-q1")
	if err != nil {
		t.Fatal(err)
	}
	if got.Client != "Acme" || len(got.Directories) != 1 || len(got.Hosts) != 1 || got.Hosts[0] != "app.client.test" {
		t.Errorf("loaded = %+v", got)
	}
	if len(got.Authorization.SHA256) != 64 || got.AuthorizationCheck() != "matches" {
		t.Errorf("authorization = %+v, check %s", got.Authorization, got.AuthorizationCheck())
	}
	if e.ScopeFile() == "" {
		t.Fatal("no scope file kept")
	}
	// Editing the original scope file does not widen the engagement's.
	if err := os.WriteFile(s.scope, []byte("hosts = [\"app.client.test\", \"evil.test\"]\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	kept, err := os.ReadFile(e.ScopeFile())
	if err != nil || strings.Contains(string(kept), "evil.test") {
		t.Errorf("the engagement's scope followed the edit: %s", kept)
	}
	// A changed authorization document shows.
	if err := os.WriteFile(s.auth, []byte("edited later"), 0o600); err != nil {
		t.Fatal(err)
	}
	if c := got.AuthorizationCheck(); c != "changed" {
		t.Errorf("check after an edit = %s, want changed", c)
	}
}

func TestNewRefuses(t *testing.T) {
	s := newSetup(t)
	ok := NewOptions{Name: "x", Client: "Acme", Authorization: s.auth, Directories: []string{s.code}}
	for name, tc := range map[string]struct {
		mutate func(*NewOptions)
		want   string
	}{
		"bad name":         {func(o *NewOptions) { o.Name = "../x" }, "is not allowed"},
		"upper case":       {func(o *NewOptions) { o.Name = "Acme" }, "is not allowed"},
		"no client":        {func(o *NewOptions) { o.Client = " " }, "--client"},
		"no authorization": {func(o *NewOptions) { o.Authorization = "" }, "--authorization"},
		"missing document": {func(o *NewOptions) { o.Authorization = filepath.Join(s.other, "none.pdf") }, "cannot be read"},
		"no scope":         {func(o *NewOptions) { o.Directories = nil }, "needs a scope"},
		"missing dir":      {func(o *NewOptions) { o.Directories = []string{filepath.Join(s.other, "nope")} }, "does not exist"},
		"bad date":         {func(o *NewOptions) { o.Start = "January" }, "YYYY-MM-DD"},
		"end before start": {func(o *NewOptions) { o.Start, o.End = "2027-02-01", "2027-01-01" }, "before"},
		"bad scope file":   {func(o *NewOptions) { o.ScopeFile = s.auth }, "scope"},
	} {
		t.Run(name, func(t *testing.T) {
			o := ok
			tc.mutate(&o)
			if _, err := New(s.state, o, now); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("err = %v, want one with %q", err, tc.want)
			}
		})
	}
	if _, err := New(s.state, ok, now); err != nil {
		t.Fatal(err)
	}
	if _, err := New(s.state, ok, now); err == nil || !strings.Contains(err.Error(), "exists already") {
		t.Errorf("a second engagement of the same name: %v", err)
	}
	if _, err := Load(s.state, "nope"); !errors.Is(err, ErrNotFound) {
		t.Errorf("Load of a missing engagement = %v", err)
	}
}

func TestCheckDirectory(t *testing.T) {
	s := newSetup(t)
	e := s.create(t)
	if err := e.CheckDirectory(s.code); err != nil {
		t.Errorf("the scope directory itself: %v", err)
	}
	if err := e.CheckDirectory(filepath.Join(s.code, "svc")); err != nil {
		t.Errorf("a directory inside the scope: %v", err)
	}
	if err := e.CheckDirectory(s.other); err == nil || !strings.Contains(err.Error(), "outside the scope") {
		t.Errorf("a directory outside the scope: %v", err)
	}
	// A sibling whose name starts like the scope's is still outside it.
	sibling := s.code + "-old"
	if err := os.Mkdir(sibling, 0o750); err != nil {
		t.Fatal(err)
	}
	if err := e.CheckDirectory(sibling); err == nil {
		t.Error("a sibling directory with the same prefix was let in")
	}
	link := filepath.Join(s.code, "leak")
	if err := os.Symlink(s.other, link); err != nil {
		if runtime.GOOS == "windows" {
			t.Skipf("symbolic links need a privilege on this Windows machine: %v", err)
		}
		t.Fatal(err)
	}
	if err := e.CheckDirectory(link); err == nil {
		t.Error("a link inside the scope that leads outside it was let in")
	}
}

func TestWriteUpsLayerAndTheEngagementWins(t *testing.T) {
	s := newSetup(t)
	e := s.create(t)
	write := func(dir, class, body string) {
		t.Helper()
		if err := os.MkdirAll(dir, 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, class+".toml"), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write(LibraryDir(s.state), "sql-injection", "title = \"SQL injection (house text)\"\ndescription = \"Our description.\"\nreferences = [\"https://owasp.org/sqli\"]\n")
	write(e.LibraryDir(), "sql-injection", "remediation = \"Use the client's query builder.\"\n")

	w, err := e.WriteUps(s.state, []string{"sql-injection", "xss"})
	if err != nil {
		t.Fatal(err)
	}
	sql := w["sql-injection"]
	if sql.Title != "SQL injection (house text)" || sql.Description != "Our description." || sql.Remediation != "Use the client's query builder." || len(sql.References) != 1 || sql.Source != "library+engagement" {
		t.Errorf("sql-injection = %+v", sql)
	}
	if x := w["xss"]; x.Source != "built-in" || x.Title == "" {
		t.Errorf("xss = %+v, want the built-in text", x)
	}

	// The engagement's own title wins over the shared one.
	write(e.LibraryDir(), "sql-injection", "title = \"Injection in the order API\"\n")
	w, err = e.WriteUps(s.state, []string{"sql-injection"})
	if err != nil {
		t.Fatal(err)
	}
	if got := w["sql-injection"].Title; got != "Injection in the order API" {
		t.Errorf("title = %q, want the engagement's", got)
	}

	write(LibraryDir(s.state), "sql-injection", "titel = \"typo\"\n")
	if _, err := e.WriteUps(s.state, []string{"sql-injection"}); err == nil || !strings.Contains(err.Error(), "unknown keys") {
		t.Errorf("a misspelled key: %v", err)
	}
}

func f(id, class, fp, status string, score float64, file string) finding.Finding {
	return finding.Finding{ID: id, Class: class, Fingerprint: fp, Status: status, Title: class + " in " + file,
		Severity: finding.Severity{Label: "high", Score: score}, Location: finding.Location{File: file, StartLine: 3}}
}

func TestBuildMergesRunsAndTracksStatus(t *testing.T) {
	s := newSetup(t)
	e := s.create(t)
	t0 := time.Date(2027, 1, 5, 10, 0, 0, 0, time.UTC)
	runs := map[string]report.Run{
		"r1": {ID: "r1", Target: "/code", TargetKind: "path", Mode: "deterministic", Outcome: "completed", StartedAt: t0, Findings: []finding.Finding{
			f("SPK-00000001", "sql-injection", "fp1", "open", 8.1, "a.go"),
			f("SPK-00000002", "xss", "fp2", "patch-available", 6.1, "b.go"),
			f("SPK-00000003", "xss", "fp3", "dismissed", 6.1, "c.go"),
			f("SPK-00000004", "hardcoded-secret", "fp4", "open", 7.0, "d.go"),
		}},
		"r2": {ID: "r2", Target: "http://app.client.test", TargetKind: "url", Mode: "deterministic", Outcome: "completed", StartedAt: t0.Add(time.Hour), Findings: []finding.Finding{
			{ID: "SPK-00000010", Class: "missing-security-header", Status: "open", Title: "No CSP", Severity: finding.Severity{Label: "low", Score: 3.1},
				Location: finding.Location{Endpoint: "/", Method: "GET"}},
		}},
		// A later full scan of the same directory: the SQL injection is
		// still there (with a higher score), the secret is gone.
		"r3": {ID: "r3", Target: "/code", TargetKind: "path", Mode: "deterministic", Outcome: "completed", StartedAt: t0.Add(2 * time.Hour), Findings: []finding.Finding{
			f("SPK-00000001", "sql-injection", "fp1", "open", 9.0, "a.go"),
			f("SPK-00000002", "xss", "fp2", "patch-available", 6.1, "b.go"),
		}},
	}
	for _, id := range []string{"r1", "r2", "r3", "gone"} {
		if err := e.Attach(id, now); err != nil {
			t.Fatal(err)
		}
	}
	if err := e.Attach("r1", now); err != nil {
		t.Fatal(err)
	}
	load := func(id string) (report.Run, error) {
		r, ok := runs[id]
		if !ok {
			return report.Run{}, errors.New("no such run")
		}
		return r, nil
	}
	rep, err := Build(e, s.state, load, now)
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.Runs) != 4 {
		t.Fatalf("runs = %+v, want 4 (r1 attached once, gone listed with its error)", rep.Runs)
	}
	byID := map[string]Merged{}
	for _, m := range rep.Findings {
		byID[m.Finding.ID] = m
	}
	if len(rep.Findings) != 4 {
		t.Fatalf("findings = %d, want 4 (one merged across r1 and r3, none dismissed)", len(rep.Findings))
	}
	if m := byID["SPK-00000001"]; len(m.Evidence) != 2 || m.Status != StatusOpen || m.Finding.Severity.Score != 9.0 {
		t.Errorf("merged sql injection = %+v", m)
	}
	if m := byID["SPK-00000002"]; m.Status != StatusRetestPending {
		t.Errorf("xss with a patch = %s, want retest-pending", m.Status)
	}
	if m := byID["SPK-00000004"]; m.Status != StatusFixed || m.FixedIn != "r3" {
		t.Errorf("secret no longer found by r3 = %s fixed in %q, want fixed in r3", m.Status, m.FixedIn)
	}
	if m := byID["SPK-00000010"]; m.Status != StatusOpen || len(m.Evidence) != 1 {
		t.Errorf("header finding of the live run = %+v", m)
	}
	if _, dismissed := byID["SPK-00000003"]; dismissed {
		t.Error("a dismissed finding is in the report")
	}
	if rep.Findings[0].Finding.ID != "SPK-00000001" {
		t.Errorf("first finding = %s, want the highest scored", rep.Findings[0].Finding.ID)
	}
	if rep.Counts[StatusOpen] != 2 || rep.Counts[StatusFixed] != 1 || rep.Counts[StatusRetestPending] != 1 {
		t.Errorf("counts = %v", rep.Counts)
	}

	text := Markdown(rep)
	for _, want := range []string{"# Engagement report: Acme", "SHA-256", "The document still has this hash", "app.client.test", "| `r2` | url |",
		"2 open, 1 retest-pending, 1 fixed", "not found by run `r3`", "cannot be read: no such run"} {
		if !strings.Contains(text, want) {
			t.Errorf("the report lacks %q:\n%s", want, text)
		}
	}

	// Closing records the final state and refuses later runs.
	c, err := e.Close(rep, now)
	if err != nil {
		t.Fatal(err)
	}
	if len(c.Findings) != 4 || c.Counts[StatusFixed] != 1 {
		t.Errorf("closeout = %+v", c)
	}
	again, err := Load(s.state, "acme-q1")
	if err != nil || !again.Closed {
		t.Fatalf("after close: %+v %v", again, err)
	}
	if err := again.Attach("r4", now); err == nil || !strings.Contains(err.Error(), "closed") {
		t.Errorf("attach after close = %v", err)
	}
	if _, err := again.Close(rep, now); err == nil {
		t.Error("an engagement was closed twice")
	}
}

// Titles and text come from scanned targets: they are escaped in the report.
func TestMarkdownEscapesTargetText(t *testing.T) {
	s := newSetup(t)
	e := s.create(t)
	rep := Report{Engagement: e, AuthorizationCheck: "matches", Counts: map[string]int{StatusOpen: 1}, WriteUps: map[string]WriteUp{},
		Findings: []Merged{{Status: StatusOpen, Finding: finding.Finding{ID: "SPK-00000001", Class: "xss", Title: "[click](http://evil.test) | <script>",
			Flaw: finding.Flaw{Description: "# heading\n- list"}}}}}
	text := Markdown(rep)
	if strings.Contains(text, "[click](http") || strings.Contains(text, "<script>") || strings.Contains(text, "\n# heading") {
		t.Errorf("target text was not escaped:\n%s", text)
	}
}

// Two findings of one run are two flaws even when they share a content key,
// and each joins its own counterpart in a later run.
func TestBuildKeepsFindingsOfOneRunApart(t *testing.T) {
	s := newSetup(t)
	e := s.create(t)
	hdr := func(id, header string) finding.Finding {
		return finding.Finding{ID: id, Class: "missing-security-header", Fingerprint: "same", Status: "open", Title: "No " + header,
			Severity: finding.Severity{Label: "low", Score: 3}, Location: finding.Location{Endpoint: "/", Method: "GET"}}
	}
	t0 := time.Date(2027, 1, 5, 10, 0, 0, 0, time.UTC)
	runs := map[string]report.Run{
		"a": {ID: "a", Target: "http://app", TargetKind: "url", Outcome: "completed", StartedAt: t0, Findings: []finding.Finding{hdr("SPK-0000000A", "CSP"), hdr("SPK-0000000B", "HSTS")}},
		"b": {ID: "b", Target: "http://app", TargetKind: "url", Outcome: "completed", StartedAt: t0.Add(time.Hour), Findings: []finding.Finding{hdr("SPK-0000000B", "HSTS"), hdr("SPK-0000000A", "CSP")}},
	}
	for _, id := range []string{"a", "b"} {
		if err := e.Attach(id, now); err != nil {
			t.Fatal(err)
		}
	}
	rep, err := Build(e, s.state, func(id string) (report.Run, error) { return runs[id], nil }, now)
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.Findings) != 2 {
		t.Fatalf("findings = %d, want 2", len(rep.Findings))
	}
	for _, m := range rep.Findings {
		if len(m.Evidence) != 2 || m.Evidence[0].FindingID != m.Evidence[1].FindingID {
			t.Errorf("%s: evidence %+v, want its own id in both runs", m.Finding.Title, m.Evidence)
		}
	}
}

// Names Windows cannot use as folder names are refused everywhere.
func TestCheckNameRefusesWindowsReservedNames(t *testing.T) {
	for _, bad := range []string{"con", "nul", "aux.2027", "com1", "lpt9", "acme."} {
		if CheckName(bad) == nil {
			t.Errorf("%q was allowed", bad)
		}
	}
	for _, ok := range []string{"acme-2027-q1", "console", "com10", "lpt", "nul-results", "a.b"} {
		if err := CheckName(ok); err != nil {
			t.Errorf("%q: %v", ok, err)
		}
	}
}

// A finding of a run stored before 0.4.1, with only the prior form of the
// fingerprint, merges with the same finding of a newer run.
func TestMergeJoinsPriorFingerprints(t *testing.T) {
	s := newSetup(t)
	e := s.create(t)
	t0 := time.Date(2027, 1, 5, 10, 0, 0, 0, time.UTC)
	oldF := f("SPK-00000001", "hardcoded-secret", "oldform", "open", 7.0, "keys.go")
	newF := f("SPK-00000002", "hardcoded-secret", "newform", "open", 7.0, "keys.go")
	newF.PriorFingerprints = []string{"oldform"}
	runs := map[string]report.Run{
		"r1": {ID: "r1", Target: "/code", TargetKind: "path", Mode: "deterministic", Outcome: "completed", StartedAt: t0, Findings: []finding.Finding{oldF}},
		"r2": {ID: "r2", Target: "/code", TargetKind: "path", Mode: "deterministic", Outcome: "completed", StartedAt: t0.Add(time.Hour), Findings: []finding.Finding{newF}},
	}
	now := t0.Add(2 * time.Hour)
	for _, id := range []string{"r1", "r2"} {
		if err := e.Attach(id, now); err != nil {
			t.Fatal(err)
		}
	}
	rep, err := Build(e, s.state, func(id string) (report.Run, error) { return runs[id], nil }, now)
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.Findings) != 1 || len(rep.Findings[0].Evidence) != 2 {
		t.Fatalf("%d merged findings: %+v", len(rep.Findings), rep.Findings)
	}
}

// The dates are the operator's local days, and either may be empty.
func TestOutsideWindow(t *testing.T) {
	day := func(s string) time.Time {
		d, err := time.ParseInLocation(time.DateOnly, s, time.Local)
		if err != nil {
			t.Fatal(err)
		}
		return d.Add(12 * time.Hour)
	}
	e := Engagement{Name: "acme", Start: "2027-01-04", End: "2027-01-31"}
	for now, want := range map[string]string{
		"2027-01-03": `engagement "acme" starts on 2027-01-04`,
		"2027-01-04": "",
		"2027-01-31": "",
		"2027-02-01": `engagement "acme" ended on 2027-01-31`,
	} {
		if got := e.OutsideWindow(day(now)); got != want {
			t.Errorf("%s: %q, want %q", now, got, want)
		}
	}
	if got := (Engagement{Name: "open"}).OutsideWindow(day("2001-01-01")); got != "" {
		t.Errorf("no dates: %q", got)
	}
	if got := (Engagement{Name: "x", End: "2027-01-31"}).OutsideWindow(day("2020-01-01")); got != "" {
		t.Errorf("end only, before it: %q", got)
	}
}
