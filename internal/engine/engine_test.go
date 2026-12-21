package engine

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/TMHSDigital/spackle/internal/config"
	"github.com/TMHSDigital/spackle/internal/finding"
	"github.com/TMHSDigital/spackle/internal/ledger"
	"github.com/TMHSDigital/spackle/internal/llm"
	"github.com/TMHSDigital/spackle/internal/report"
	"github.com/TMHSDigital/spackle/internal/seed"
	"github.com/TMHSDigital/spackle/internal/walk"
)

// fakeSeeder returns fixed leads so engine tests do not depend on rules.
type fakeSeeder struct {
	name  string
	leads []seed.Lead
	err   error
}

func (f fakeSeeder) Name() string              { return f.name }
func (f fakeSeeder) Available() (bool, string) { return true, "" }
func (f fakeSeeder) Run(context.Context, string, []walk.File) ([]seed.Lead, error) {
	return f.leads, f.err
}

type missingSeeder struct{}

func (missingSeeder) Name() string              { return "absent-tool" }
func (missingSeeder) Available() (bool, string) { return false, "install absent-tool" }
func (missingSeeder) Run(context.Context, string, []walk.File) ([]seed.Lead, error) {
	panic("an unavailable seeder must not be run")
}

func fixedClock() func() time.Time {
	t := time.Date(2026, 11, 22, 12, 0, 0, 0, time.UTC)
	return func() time.Time { t = t.Add(time.Second); return t }
}

func testTarget(t *testing.T) string {
	t.Helper()
	root := filepath.Join(t.TempDir(), "my app")
	if err := os.MkdirAll(root, 0o755); err != nil {
		t.Fatal(err)
	}
	src := "import sqlite3\n\ndef find(q):\n    return db.execute(f\"SELECT * FROM t WHERE a = '{q}'\")\n"
	if err := os.WriteFile(filepath.Join(root, "app.py"), []byte(src), 0o644); err != nil {
		t.Fatal(err)
	}
	return root
}

func sqlLead() seed.Lead {
	return seed.Lead{
		RuleID: "py-sql-fstring", Title: "SQL query built with an f-string", Class: "sql-injection",
		Surface: finding.SurfaceCode, CWE: []string{"CWE-89"}, Severity: "critical",
		File: "app.py", Line: 4, Snippet: `return db.execute(f"SELECT * FROM t WHERE a = '{q}'")`,
		Detail: "The query text includes q directly.", Fix: "Pass q as a bound parameter.",
	}
}

func opts(t *testing.T, seeders ...seed.Seeder) Options {
	t.Helper()
	cfg := config.Default()
	cfg.StateDir = filepath.Join(t.TempDir(), ".spackle")
	return Options{Target: testTarget(t), Config: cfg, Seeders: seeders, Clock: fixedClock(), RunID: "20261122-120000-abcdef"}
}

func TestRunWritesLedgerFindingsAndEveryReportFormat(t *testing.T) {
	low := seed.Lead{
		RuleID: "unpinned", Title: "Action not pinned", Class: "supply-chain", Surface: finding.SurfaceInfra,
		CWE: []string{"CWE-829"}, Severity: "low", File: "app.py", Line: 1, Detail: "d", Fix: "Pin it.",
	}
	o := opts(t, fakeSeeder{name: "fake", leads: []seed.Lead{sqlLead(), low}}, missingSeeder{})
	res, err := Run(context.Background(), o)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Run.Findings) != 2 {
		t.Fatalf("findings = %d, want 2", len(res.Run.Findings))
	}
	top := res.Run.Findings[0]
	if top.Class != "sql-injection" || top.Severity.Label != "critical" || top.Severity.Unscored || top.Severity.Score == 0 {
		t.Fatalf("top finding severity = %+v", top.Severity)
	}
	if top.Confidence.Level != finding.ConfidencePlausible || top.Proof.Status != finding.ProofNotRun {
		t.Fatalf("a lead with no model must be plausible and not-run, got %s / %s", top.Confidence.Level, top.Proof.Status)
	}
	if !strings.Contains(top.Confidence.Reason, "fake rule py-sql-fstring") {
		t.Fatalf("confidence reason = %q", top.Confidence.Reason)
	}
	// The seeder said low; the class default vector scores far higher. The
	// finding must keep the seeder's label and say it is unscored.
	second := res.Run.Findings[1]
	if second.Severity.Label != "low" || !second.Severity.Unscored || second.Severity.Vector != "" {
		t.Fatalf("mismatched hint severity = %+v", second.Severity)
	}
	for _, f := range res.Run.Findings {
		if err := f.Validate(); err != nil {
			t.Errorf("finding %s is invalid: %v", f.ID, err)
		}
		if _, err := os.Stat(filepath.Join(res.RunDir, "findings", f.ID, "finding.json")); err != nil {
			t.Errorf("missing finding.json for %s", f.ID)
		}
	}
	for _, ext := range []string{"txt", "md", "html", "json", "sarif"} {
		b, err := os.ReadFile(filepath.Join(res.RunDir, "reports", "report."+ext))
		if err != nil || len(b) == 0 {
			t.Errorf("report.%s missing or empty: %v", ext, err)
		}
	}

	events, err := ledger.Read(res.RunDir)
	if err != nil {
		t.Fatal(err)
	}
	counts := map[string]int{}
	for _, e := range events {
		counts[e.Type]++
	}
	if counts[ledger.TypeRunStart] != 1 || counts[ledger.TypeMap] != 1 || counts[ledger.TypeSeeder] != 2 ||
		counts[ledger.TypeLead] != 2 || counts[ledger.TypeFinding] != 2 || counts[ledger.TypeRunEnd] != 1 {
		t.Fatalf("event counts = %v", counts)
	}
	if res.Run.Outcome != "completed" || res.Run.Mode != "deterministic" {
		t.Fatalf("outcome=%s mode=%s", res.Run.Outcome, res.Run.Mode)
	}
	var missing bool
	for _, s := range res.Run.Seeders {
		if s.Name == "absent-tool" && !s.Available && s.Note == "install absent-tool" {
			missing = true
		}
	}
	if !missing {
		t.Fatalf("the missing seeder was not recorded: %+v", res.Run.Seeders)
	}
}

func TestReportIsReproducibleFromTheLedgerAlone(t *testing.T) {
	o := opts(t, fakeSeeder{name: "fake", leads: []seed.Lead{sqlLead()}})
	res, err := Run(context.Background(), o)
	if err != nil {
		t.Fatal(err)
	}
	// Delete everything except the ledger, then rebuild.
	for _, sub := range []string{"reports", "findings"} {
		if err := os.RemoveAll(filepath.Join(res.RunDir, sub)); err != nil {
			t.Fatal(err)
		}
	}
	run, err := report.Load(res.RunDir)
	if err != nil {
		t.Fatal(err)
	}
	for _, format := range report.Formats() {
		var first, second bytes.Buffer
		if err := report.Render(format, res.Run, &first); err != nil {
			t.Fatal(err)
		}
		if err := report.Render(format, run, &second); err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(first.Bytes(), second.Bytes()) {
			t.Errorf("%s report differs when rebuilt from the ledger", format)
		}
	}
}

// A finding's fingerprint comes from the flagged code, so lines inserted
// above it change its id but not its fingerprint, and the stored runs
// compare it as still present. The fingerprint is in the ledger.
func TestFingerprintSurvivesLinesInsertedAbove(t *testing.T) {
	o := opts(t, fakeSeeder{name: "fake", leads: []seed.Lead{sqlLead()}})
	first, err := Run(context.Background(), o)
	if err != nil {
		t.Fatal(err)
	}
	app := filepath.Join(o.Target, "app.py")
	src, err := os.ReadFile(app)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(app, append([]byte("# header\r\n# more\r\n"), src...), 0o644); err != nil {
		t.Fatal(err)
	}
	moved := sqlLead()
	moved.Line += 2
	o.Seeders = []seed.Seeder{fakeSeeder{name: "fake", leads: []seed.Lead{moved}}}
	o.RunID = "20261122-120001-abcdef"
	second, err := Run(context.Background(), o)
	if err != nil {
		t.Fatal(err)
	}
	older, err := report.Load(first.RunDir)
	if err != nil {
		t.Fatal(err)
	}
	newer, err := report.Load(second.RunDir)
	if err != nil {
		t.Fatal(err)
	}
	a, b := older.Findings[0], newer.Findings[0]
	if a.Fingerprint == "" || a.Fingerprint != b.Fingerprint || a.ID == b.ID {
		t.Fatalf("ids %s and %s, fingerprints %q and %q: want new id, same fingerprint", a.ID, b.ID, a.Fingerprint, b.Fingerprint)
	}
	c := report.Compare(older, newer)
	if len(c.StillPresent) != 1 || len(c.New) != 0 || len(c.Gone) != 0 || !strings.Contains(c.StillPresent[0].Change, "moved from app.py:4") {
		t.Fatalf("comparison = %+v", c)
	}
}

func TestSeederFailureDoesNotStopTheRun(t *testing.T) {
	o := opts(t,
		fakeSeeder{name: "broken", err: errors.New("scanner crashed")},
		fakeSeeder{name: "fake", leads: []seed.Lead{sqlLead()}},
	)
	res, err := Run(context.Background(), o)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Run.Findings) != 1 {
		t.Fatalf("findings = %d", len(res.Run.Findings))
	}
	var recorded bool
	for _, s := range res.Run.Seeders {
		if s.Name == "broken" && s.Error == "scanner crashed" {
			recorded = true
		}
	}
	if !recorded {
		t.Fatal("the seeder error was not recorded")
	}
}

func TestSameFlawFromTwoSeedersIsOneFinding(t *testing.T) {
	o := opts(t,
		fakeSeeder{name: "one", leads: []seed.Lead{sqlLead()}},
		fakeSeeder{name: "two", leads: []seed.Lead{sqlLead()}},
	)
	res, err := Run(context.Background(), o)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Run.Findings) != 1 || len(res.Run.Findings[0].Origin) != 2 {
		t.Fatalf("findings = %+v", res.Run.Findings)
	}
}

func TestDifferentRulesAtOnePlaceStayApart(t *testing.T) {
	a, b := sqlLead(), sqlLead()
	b.RuleID, b.Title, b.Severity = "py-sql-concat", "SQL query built by concatenation", "medium"
	o := opts(t,
		fakeSeeder{name: "one", leads: []seed.Lead{a, b}},
		fakeSeeder{name: "two", leads: []seed.Lead{b}},
	)
	res, err := Run(context.Background(), o)
	if err != nil {
		t.Fatal(err)
	}
	fs := res.Run.Findings
	if len(fs) != 2 || fs[0].ID == fs[1].ID {
		t.Fatalf("two rules of one class on one line must stay two findings: %+v", fs)
	}
	for _, f := range fs {
		want := 1
		if f.Title == b.Title {
			want = 2 // the same rule from two seeders still merges
		}
		if len(f.Origin) != want {
			t.Errorf("%s: origins = %v, want %d", f.Title, f.Origin, want)
		}
	}
}

func TestMaxFindingsIsRecordedAsSkipped(t *testing.T) {
	a, b := sqlLead(), sqlLead()
	b.Line, b.Severity, b.Class, b.RuleID = 1, "medium", "debug-enabled", "dbg"
	o := opts(t, fakeSeeder{name: "fake", leads: []seed.Lead{a, b}})
	o.Config.Budget.MaxFindings = 1
	res, err := Run(context.Background(), o)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Run.Findings) != 1 || res.Run.Findings[0].Class != "sql-injection" {
		t.Fatalf("kept = %+v", res.Run.Findings)
	}
	if len(res.Run.Skipped) != 1 || len(res.Run.Skipped[0].Skipped) != 1 {
		t.Fatalf("skipped = %+v", res.Run.Skipped)
	}
}

func TestInvalidLeadIsRejectedNotReported(t *testing.T) {
	bad := sqlLead()
	bad.File = "../outside.py"
	o := opts(t, fakeSeeder{name: "fake", leads: []seed.Lead{bad}})
	res, err := Run(context.Background(), o)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Run.Findings) != 0 {
		t.Fatalf("a lead pointing outside the target became a finding: %+v", res.Run.Findings)
	}
	events, _ := ledger.Read(res.RunDir)
	var rejected bool
	for _, e := range events {
		if e.Type == ledger.TypeReject {
			rejected = true
		}
	}
	if !rejected {
		t.Fatal("the rejection was not written to the ledger")
	}
}

func TestLiveAndMissingTargetsAreRefused(t *testing.T) {
	for _, tgt := range []string{"http://127.0.0.1:9", filepath.Join(t.TempDir(), "nope")} {
		o := opts(t)
		o.Target = tgt
		_, err := Run(context.Background(), o)
		if !errors.Is(err, ErrRefused) {
			t.Errorf("Run(%s) = %v, want ErrRefused", tgt, err)
		}
		if entries, _ := os.ReadDir(RunsDir(o.Config.StateDir)); len(entries) != 0 {
			t.Errorf("a refused run for %s left a run directory behind", tgt)
		}
	}
}

func TestSecretValuesNeverReachTheRunDirectory(t *testing.T) {
	secret := "tr0ub4dor-" + "fixture-9Zq2Lm7x"
	root := testTarget(t)
	if err := os.WriteFile(filepath.Join(root, "settings.py"), []byte("DB_PASSWORD = \""+secret+"\"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	cfg := config.Default()
	cfg.StateDir = filepath.Join(t.TempDir(), ".spackle")
	res, err := Run(context.Background(), Options{Target: root, Config: cfg, Seeders: seed.Builtin(), Clock: fixedClock()})
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, f := range res.Run.Findings {
		if f.Class == "hardcoded-secret" {
			found = true
		}
	}
	if !found {
		t.Fatal("the planted secret was not reported")
	}
	err = filepath.WalkDir(res.RunDir, func(path string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		b, rerr := os.ReadFile(path)
		if rerr != nil {
			return rerr
		}
		if bytes.Contains(b, []byte(secret)) {
			t.Errorf("%s contains the secret value", path)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

func TestRunIDsSortInStartOrderWithinASecond(t *testing.T) {
	state := filepath.Join(t.TempDir(), ".spackle")
	now := fixedClock()()
	stamp := now.UTC().Format("20060102-150405")
	shape := regexp.MustCompile(`^[0-9]{8}-[0-9]{6}-[0-9a-f]{6}$`)

	// With no runs directory yet the first id has sequence number 00.
	first, err := NewRunID(state, now)
	if err != nil {
		t.Fatal(err)
	}
	if !shape.MatchString(first) || !strings.HasPrefix(first, stamp+"-00") {
		t.Fatalf("first id = %q, want %s-00 and four random hex digits", first, stamp)
	}

	// Every run started in the same second sorts after the ones before it,
	// whatever its random digits are.
	prev := first
	for i := 0; i < 40; i++ {
		if err := os.MkdirAll(filepath.Join(RunsDir(state), prev), 0o700); err != nil {
			t.Fatal(err)
		}
		id, err := NewRunID(state, now)
		if err != nil {
			t.Fatal(err)
		}
		if !shape.MatchString(id) || id <= prev {
			t.Fatalf("id %q of run %d does not sort after %q", id, i+2, prev)
		}
		prev = id
	}
	if err := os.MkdirAll(filepath.Join(RunsDir(state), prev), 0o700); err != nil {
		t.Fatal(err)
	}
	latest, err := ResolveRun(state, "latest")
	if err != nil || filepath.Base(latest) != prev {
		t.Fatalf("latest = %q, err = %v, want the run started last (%s)", latest, err, prev)
	}

	// An id of the older form, with six random digits, is sorted after too,
	// and other seconds and stray names do not count.
	state = filepath.Join(t.TempDir(), ".spackle")
	for _, name := range []string{stamp + "-7c3c93", "20261122-115959-ffffff", stamp + "-zz0000", stamp} {
		if err := os.MkdirAll(filepath.Join(RunsDir(state), name), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if id, err := NewRunID(state, now); err != nil || !strings.HasPrefix(id, stamp+"-7d") {
		t.Fatalf("id = %q, err = %v, want sequence number 7d after an older run 7c3c93", id, err)
	}

	// The sequence number stops at ff: the id is still valid and unique.
	if err := os.MkdirAll(filepath.Join(RunsDir(state), stamp+"-ff0000"), 0o700); err != nil {
		t.Fatal(err)
	}
	if id, err := NewRunID(state, now); err != nil || !strings.HasPrefix(id, stamp+"-ff") || !shape.MatchString(id) {
		t.Fatalf("id = %q, err = %v, want sequence number ff", id, err)
	}
}

func TestTwoScansInOneSecondResolveLatestToTheSecond(t *testing.T) {
	o := opts(t, fakeSeeder{name: "fake", leads: []seed.Lead{sqlLead()}})
	o.RunID = ""
	first, err := Run(context.Background(), o)
	if err != nil {
		t.Fatal(err)
	}
	second, err := Run(context.Background(), o)
	if err != nil {
		t.Fatal(err)
	}
	latest, err := ResolveRun(o.Config.StateDir, "latest")
	if err != nil || filepath.Base(latest) != second.RunID || first.RunID >= second.RunID {
		t.Fatalf("latest = %q, err = %v, want the second run %s (the first was %s)", latest, err, second.RunID, first.RunID)
	}
}

func TestResolveRun(t *testing.T) {
	state := t.TempDir()
	for _, id := range []string{"20261122-120000-aaaaaa", "20261122-130000-bbbbbb", "20261123-090000-cccccc"} {
		if err := os.MkdirAll(filepath.Join(RunsDir(state), id), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	latest, err := ResolveRun(state, "latest")
	if err != nil || filepath.Base(latest) != "20261123-090000-cccccc" {
		t.Fatalf("latest = %s, %v", latest, err)
	}
	if got, err := ResolveRun(state, "20261122-13"); err != nil || filepath.Base(got) != "20261122-130000-bbbbbb" {
		t.Fatalf("prefix = %s, %v", got, err)
	}
	if _, err := ResolveRun(state, "20261122"); err == nil || !strings.Contains(err.Error(), "ambiguous") {
		t.Fatalf("got %v", err)
	}
	if _, err := ResolveRun(state, "zzz"); err == nil || !strings.Contains(err.Error(), "most recent run") {
		t.Fatalf("got %v", err)
	}
	if _, err := ResolveRun(t.TempDir(), "latest"); err == nil {
		t.Fatal("want an error when there are no runs")
	}
}

func TestFindingJSONRoundTrips(t *testing.T) {
	f := FromLead(func() seed.Lead { l := sqlLead(); l.Source = "fake"; return l }(), "no model")
	b, err := json.Marshal(f)
	if err != nil {
		t.Fatal(err)
	}
	var back finding.Finding
	if err := json.Unmarshal(b, &back); err != nil {
		t.Fatal(err)
	}
	if back.ID != f.ID || back.Severity.Vector != f.Severity.Vector {
		t.Fatalf("round trip changed the finding")
	}
}

func TestScanConfigExcludesPathsAndDisablesRules(t *testing.T) {
	inFixture, noisy := sqlLead(), sqlLead()
	inFixture.File = "fixtures/vuln/app.py"
	noisy.RuleID, noisy.Line = "noisy-rule", 1
	o := opts(t, fakeSeeder{name: "fake", leads: []seed.Lead{sqlLead(), inFixture, noisy}})
	if err := os.MkdirAll(filepath.Join(o.Target, "fixtures", "vuln"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(o.Target, "fixtures", "vuln", "app.py"), []byte("x = 1"), 0o644); err != nil {
		t.Fatal(err)
	}
	o.Config.Scan.Exclude = []string{"fixtures/**"}
	o.Config.Scan.DisableRules = []string{"noisy-rule"}
	res, err := Run(context.Background(), o)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Run.Findings) != 1 || res.Run.Findings[0].Location.File != "app.py" {
		t.Fatalf("findings = %+v", res.Run.Findings)
	}
	notes := strings.Join(res.Run.Notes, " | ")
	for _, want := range []string{
		"Not read: fixtures (excluded by configuration)",
		"Excluded by configuration: fixtures/** (1 scanner leads dropped)",
		"Rules disabled by configuration: noisy-rule (1 leads dropped)",
	} {
		if !strings.Contains(notes, want) {
			t.Errorf("notes lack %q: %s", want, notes)
		}
	}
}

// In an agentic run, a path the [scan] table excludes is not given to the
// model by the read tools, whatever path the model asks for, and the report
// still names it as not read.
func TestExcludedPathNeverReachesTheModelThroughTheReadTools(t *testing.T) {
	const marker = "kept-out-7Kq2Vw"
	const name = "hidden_9Rt4.py"
	fake := llm.NewFake()
	calls := 0
	fake.Handler = func(req llm.Request, _ int) (llm.Response, error) {
		resp := llm.Response{StopReason: llm.StopEnd, Usage: llm.Usage{InputTokens: 100, OutputTokens: 50, CostKnown: true}}
		switch stageOf(req) {
		case "planner":
			resp.Text = planFor(leadID(sqlLead(), "fake"))
			return resp, nil
		case "reviewer":
			resp.Text = `{"verdict":"agree","reason":"x"}`
			return resp, nil
		case "correlate":
			resp.Text = `{"chains":[]}`
			return resp, nil
		}
		if last := req.Messages[len(req.Messages)-1]; len(last.ToolResults) == 0 {
			calls++
			resp.StopReason = llm.StopToolUse
			resp.ToolCalls = []llm.ToolCall{
				{ID: "1", Name: "read_file", Args: json.RawMessage(`{"path":"fixtures/vuln/` + name + `"}`)},
				{ID: "2", Name: "list_dir", Args: json.RawMessage(`{"path":"."}`)},
				{ID: "3", Name: "list_dir", Args: json.RawMessage(`{"path":"fixtures/vuln"}`)},
				{ID: "4", Name: "grep", Args: json.RawMessage(`{"pattern":"kept-out-7Kq2V[w]"}`)},
				{ID: "5", Name: "grep", Args: json.RawMessage(`{"pattern":"kept-out-7Kq2V[w]","path":"fixtures"}`)},
			}
			return resp, nil
		}
		resp.Text = `{"verdict":"no_finding","reason":"x"}`
		return resp, nil
	}
	o := agenticOpts(t, fake, fakeSeeder{name: "fake", leads: []seed.Lead{sqlLead()}})
	if err := os.MkdirAll(filepath.Join(o.Target, "fixtures", "vuln"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(o.Target, "fixtures", "vuln", name), []byte("# "+marker+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	o.Config.Scan.Exclude = []string{"fixtures/**"}
	res, err := Run(context.Background(), o)
	if err != nil {
		t.Fatal(err)
	}
	if calls == 0 {
		t.Fatal("the read tools were never called; the test proves nothing")
	}
	results := 0
	for _, req := range fake.Requests {
		for _, m := range req.Messages {
			for _, tr := range m.ToolResults {
				results++
				// The read_file call names the file itself, so only the
				// other calls must not reveal its name.
				if strings.Contains(tr.Content, marker) || (tr.CallID != "1" && strings.Contains(tr.Content, name)) {
					t.Errorf("%s result %s shows the excluded file: %s", tr.Name, tr.CallID, tr.Content)
				}
				if tr.CallID == "1" && !tr.IsError {
					t.Errorf("read_file of the excluded file was not refused: %s", tr.Content)
				}
			}
		}
	}
	if results == 0 {
		t.Fatal("no tool result reached the model; the test proves nothing")
	}
	if strings.Contains(fake.Sent(), marker) {
		t.Error("the excluded file's content was sent to the model")
	}
	if notes := strings.Join(res.Run.Notes, " | "); !strings.Contains(notes, "Not read: fixtures (excluded by configuration)") {
		t.Errorf("notes lack the excluded path: %s", notes)
	}
}

func TestRunRecordsThePathFromTheRepositoryRoot(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git is not installed")
	}
	o := opts(t, fakeSeeder{name: "fake", leads: []seed.Lead{sqlLead()}})
	// The repository is the parent of the scanned directory.
	for _, args := range [][]string{{"init", "-q", "-b", "main"}, {"add", "-A"}, {"commit", "-q", "-m", "init"}} {
		full := append([]string{"-c", "user.name=t", "-c", "user.email=t@example.test", "-c", "commit.gpgsign=false"}, args...)
		cmd := exec.Command("git", full...)
		cmd.Dir = filepath.Dir(o.Target)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v %s", args, err, out)
		}
	}
	res, err := Run(context.Background(), o)
	if err != nil {
		t.Fatal(err)
	}
	if res.Run.RepoPrefix != "my app" {
		t.Fatalf("repo prefix = %q, want %q", res.Run.RepoPrefix, "my app")
	}
	var buf bytes.Buffer
	if err := report.Render("sarif", res.Run, &buf); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(buf.String(), `"uri": "my%20app/app.py"`) {
		t.Fatalf("SARIF does not place the finding from the repository root: %s", buf.String())
	}
}

func TestRefIsRefusedForADirectoryTarget(t *testing.T) {
	o := opts(t, fakeSeeder{name: "fake"})
	o.Ref = "release"
	if _, err := Run(context.Background(), o); !errors.Is(err, ErrRefused) || !strings.Contains(err.Error(), "--ref names a branch or tag of a git URL") {
		t.Fatalf("err = %v", err)
	}
}

// A clone belongs to its run. When no run comes of it, the clone is removed;
// when a run is stored, the clone stays for that run.
func TestCloneIsRemovedWhenNoRunIsStored(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git is not installed")
	}
	src := t.TempDir()
	for _, args := range [][]string{{"init", "-q", "-b", "main"}} {
		cmd := exec.Command("git", args...)
		cmd.Dir = src
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v %s", args, err, out)
		}
	}
	if err := os.WriteFile(filepath.Join(src, "app.py"), []byte("x = 1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{{"add", "-A"}, {"commit", "-q", "-m", "init"}} {
		full := append([]string{"-c", "user.name=t", "-c", "user.email=t@example.test", "-c", "commit.gpgsign=false"}, args...)
		cmd := exec.Command("git", full...)
		cmd.Dir = src
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v %s", args, err, out)
		}
	}
	// Send the https URL to the local repository, so no network is used.
	t.Setenv("GIT_CONFIG_COUNT", "1")
	t.Setenv("GIT_CONFIG_KEY_0", "url.file:///"+strings.TrimPrefix(filepath.ToSlash(src), "/")+".insteadOf")
	t.Setenv("GIT_CONFIG_VALUE_0", "https://spackle.invalid/owner/repo.git")

	o := opts(t, fakeSeeder{name: "fake", leads: []seed.Lead{sqlLead()}})
	o.Target, o.DryRun = "https://spackle.invalid/owner/repo.git", true
	res, err := Run(context.Background(), o)
	if err != nil {
		t.Fatal(err)
	}
	if res.Plan == nil || res.Plan.TargetKind != "git" || res.Plan.Files != 1 {
		t.Fatalf("plan = %+v", res.Plan)
	}
	clones := filepath.Join(o.Config.StateDir, "clones")
	if entries, _ := os.ReadDir(clones); len(entries) != 0 {
		t.Fatalf("a dry run left %d clone(s) behind", len(entries))
	}
	o.DryRun = false
	res, err = Run(context.Background(), o)
	if err != nil {
		t.Fatal(err)
	}
	st, err := os.Stat(filepath.Join(clones, res.RunID))
	if err != nil {
		t.Fatalf("a stored run lost its clone: %v", err)
	}
	// The clone holds the target's source, so it is owner-only like the
	// rest of the state directory. Windows has no permission bits to check.
	if runtime.GOOS != "windows" && st.Mode().Perm()&0o077 != 0 {
		t.Fatalf("clone directory mode = %v, want owner-only", st.Mode().Perm())
	}
}

// [scan] scanners leaves the external scanners it does not name out of
// the run: they are not run, and the report says why. Built-in seeders,
// and every scanner when the key is absent, still run.
func TestConfiguredScanners(t *testing.T) {
	gl := sqlLead()
	gl.RuleID = "gitleaks-rule"
	sg := sqlLead()
	sg.RuleID, sg.Line = "semgrep-rule", 3
	seeders := []seed.Seeder{fakeSeeder{name: "gitleaks", leads: []seed.Lead{gl}}, fakeSeeder{name: "semgrep", leads: []seed.Lead{sg}}, fakeSeeder{name: "fake", leads: []seed.Lead{sqlLead()}}}

	o := opts(t, seeders...)
	o.Config.Scan.Scanners = []string{"gitleaks"}
	res, err := Run(context.Background(), o)
	if err != nil {
		t.Fatal(err)
	}
	sources := map[string]bool{}
	for _, f := range res.Run.Findings {
		for _, origin := range f.Origin {
			sources[strings.SplitN(origin, ":", 2)[0]] = true
		}
	}
	if !sources["gitleaks"] || !sources["fake"] || sources["semgrep"] {
		t.Fatalf("finding sources = %v, want gitleaks and fake only", sources)
	}
	for _, st := range res.Run.Seeders {
		if st.Name == "semgrep" && (st.Available || st.Note != DisabledScannerNote) {
			t.Fatalf("semgrep status = %+v", st)
		}
	}

	o = opts(t, seeders...)
	o.Config.Scan.Scanners = []string{}
	if res, err = Run(context.Background(), o); err != nil || len(res.Run.Findings) != 1 {
		t.Fatalf("no scanners: findings = %d, err = %v", len(res.Run.Findings), err)
	}
	o = opts(t, seeders...)
	if res, err = Run(context.Background(), o); err != nil || len(res.Run.Findings) != 3 {
		t.Fatalf("key absent: findings = %d, err = %v", len(res.Run.Findings), err)
	}
}

// A scanner that fails is named in the progress output, where a CI log
// shows it.
func TestFailedSeederIsAWarning(t *testing.T) {
	o := opts(t, fakeSeeder{name: "brokentool", err: errors.New("exited with status 2")})
	var progress strings.Builder
	o.Progress = &progress
	if _, err := Run(context.Background(), o); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(progress.String(), "Warning: brokentool failed") {
		t.Fatalf("progress:\n%s", progress.String())
	}
}

// govulncheck's answer sets the confidence of a vulnerable Go dependency:
// a traced call raises it, no call keeps it and says why, and an unchecked
// one says it was not checked.
func TestFromLeadReachability(t *testing.T) {
	lead := func(level, detail string) seed.Lead {
		return seed.Lead{Source: "osv-scanner", RuleID: "GO-2021-0113:golang.org/x/text", Class: "vulnerable-dependency", Severity: "high", File: "go.mod",
			Reachability: &finding.Reachability{Level: level, Detail: detail}}
	}
	called := FromLead(lead(finding.ReachCalled, "golang.org/x/text/language.Parse, called from example.test/app.main (main.go:10)"), "no model")
	if called.Confidence.Level != finding.ConfidenceHigh || !strings.Contains(called.Confidence.Reason, "language.Parse") || called.Reachability.Level != finding.ReachCalled {
		t.Errorf("called: %+v %+v", called.Confidence, called.Reachability)
	}
	imported := FromLead(lead(finding.ReachImported, "imports golang.org/x/text/language"), "no model")
	if imported.Confidence.Level != finding.ConfidencePlausible || !strings.Contains(imported.Confidence.Reason, "unlikely to be reachable") {
		t.Errorf("imported: %+v", imported.Confidence)
	}
	unchecked := FromLead(lead(finding.ReachNotChecked, "govulncheck is not installed"), "no model")
	if unchecked.Confidence.Level != finding.ConfidencePlausible || !strings.Contains(unchecked.Confidence.Reason, "Reachability was not checked: govulncheck is not installed.") {
		t.Errorf("not checked: %+v", unchecked.Confidence)
	}
	if none := FromLead(sqlLead(), "no model"); none.Reachability != nil {
		t.Error("a lead without reachability got one")
	}
}

// The functions a PyPI or npm advisory names, checked against the
// project's calls, set the confidence the same way, with their own reason.
func TestFromLeadAdvisorySymbols(t *testing.T) {
	lead := func(id, level, detail string) seed.Lead {
		return seed.Lead{Source: "osv-scanner", RuleID: id + ":orjson", Class: "vulnerable-dependency", Severity: "high", File: "requirements.txt",
			Reachability: &finding.Reachability{Level: level, Method: finding.ReachByAdvisorySymbols, Detail: detail}}
	}
	called := FromLead(lead("PYSEC-2026-4405", finding.ReachCalled, "the project's code calls orjson.loads (app.py:5), which the advisory names as vulnerable"), "no model")
	if called.Confidence.Level != finding.ConfidenceHigh || !strings.Contains(called.Confidence.Reason, "calls orjson.loads (app.py:5)") || strings.Contains(called.Confidence.Reason, "govulncheck") ||
		called.Reachability.Method != finding.ReachByAdvisorySymbols {
		t.Errorf("called: %+v %+v", called.Confidence, called.Reachability)
	}
	notCalled := FromLead(lead("PYSEC-2026-4406", finding.ReachImported, "the project's code imports orjson (app.py:1) but never refers to orjson.dumps"), "no model")
	if notCalled.Confidence.Level != finding.ConfidencePlausible || !strings.Contains(notCalled.Confidence.Reason, "Unlikely to be reachable from the project's own code") ||
		strings.Contains(notCalled.Confidence.Reason, "govulncheck") || !notCalled.Reachability.Unreached() {
		t.Errorf("not called: %+v %+v", notCalled.Confidence, notCalled.Reachability)
	}
	if r := finding.Rank([]finding.Finding{notCalled, called}); r[0].Reachability.Level != finding.ReachCalled {
		t.Errorf("the called finding does not rank first: %s, %s", r[0].Reachability.Level, r[1].Reachability.Level)
	}
}
