package mcp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/TMHSDigital/spackle/internal/config"
	"github.com/TMHSDigital/spackle/internal/engine"
	"github.com/TMHSDigital/spackle/internal/finding"
	"github.com/TMHSDigital/spackle/internal/ledger"
	"github.com/TMHSDigital/spackle/internal/llm"
	"github.com/TMHSDigital/spackle/internal/report"
	"github.com/TMHSDigital/spackle/internal/sandbox"
	"github.com/TMHSDigital/spackle/internal/schematest"
	"github.com/TMHSDigital/spackle/internal/seed"
	"github.com/TMHSDigital/spackle/internal/walk"
)

// proofRuntime stands in for Docker. A proof prints its own content, which
// holds the marker, unless the patched app.py is mounted with it or proofGone
// says the code was fixed.
type proofRuntime struct {
	mu        sync.Mutex
	proofs    int
	proofGone bool
}

func (r *proofRuntime) Name() string                              { return "fake-runtime" }
func (r *proofRuntime) ImagePresent(context.Context, string) bool { return true }
func (r *proofRuntime) Pull(context.Context, string) error        { return nil }
func (r *proofRuntime) Run(_ context.Context, spec sandbox.Spec) (sandbox.Result, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	res := sandbox.Result{Isolation: spec.Profile.WithDefaults().Summary()}
	poc, hasPoC := spec.Files["spackle_poc/poc.py"]
	if !hasPoC {
		return res, nil // compile checks and test runs pass
	}
	r.proofs++
	if _, patched := spec.Files["app.py"]; patched || r.proofGone {
		res.ExitCode, res.Stdout = 1, "AssertionError: the injected row was not returned"
		return res, nil
	}
	res.Stdout = poc
	return res, nil
}

func (r *proofRuntime) proofRuns() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.proofs
}

type leadSeeder struct{ leads []seed.Lead }

func (leadSeeder) Name() string              { return "fake" }
func (leadSeeder) Available() (bool, string) { return true, "" }
func (s leadSeeder) Run(context.Context, string, []walk.File) ([]seed.Lead, error) {
	return s.leads, nil
}

var (
	proofMarkerRe = regexp.MustCompile(`SPACKLE-PROOF-[0-9a-f]+`)
	sqlLead       = seed.Lead{
		RuleID: "py-sql-fstring", Title: "SQL query built with an f-string", Class: "sql-injection",
		Surface: finding.SurfaceCode, CWE: []string{"CWE-89"}, Severity: "critical",
		File: "app.py", Line: 4, Snippet: `return db.execute(f"SELECT * FROM t WHERE a = '{q}'")`,
		Detail: "The query text includes q directly.", Fix: "Pass q as a bound parameter.",
	}
	md5Lead = seed.Lead{
		RuleID: "md5", Title: "MD5 used", Class: "weak-hash", Surface: finding.SurfaceCode,
		CWE: []string{"CWE-328"}, Severity: "medium", File: "app.py", Line: 1, Detail: "d", Fix: "Use SHA-256.",
	}
)

// labModel plays every stage of an agentic scan: it plans the SQL lead,
// confirms it, writes a proof that prints the marker it was given, and a fix
// that binds the parameter.
func labModel() *llm.Fake {
	l := sqlLead
	l.Source = "fake"
	l.Finalize()
	plan := `{"intents":[{"title":"find query","class":"sql-injection","hypothesis":"Does q reach SQL?","files":["app.py"],"lead_ids":["` + l.ID + `"],"priority":1}]}`
	draft, _ := json.Marshal(map[string]any{"verdict": "finding", "finding": map[string]any{
		"title": "SQL injection in find", "class": "sql-injection", "cwe": []string{"CWE-89"},
		"file": "app.py", "start_line": 4, "end_line": 4, "symbol": "find",
		"cvss_vector":        "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:N/SC:N/SI:N/SA:N",
		"severity_reasoning": "Network reachable.", "description": "q is formatted into the SQL text.",
		"flow":         []map[string]any{{"role": "sink", "file": "app.py", "line": 4, "quote": sqlLead.Snippet}},
		"attack_steps": []string{"Send a q value that closes the literal"}, "gains": []string{"Read the table"},
		"fix_summary": "Bind q as a parameter.", "confidence": "high", "confidence_reason": "Read the sink and its caller.",
	}})
	f := llm.NewFake()
	f.Handler = func(req llm.Request, _ int) (llm.Response, error) {
		resp := llm.Response{StopReason: llm.StopEnd, Usage: llm.Usage{InputTokens: 100, OutputTokens: 50, CostKnown: true}}
		switch {
		case strings.Contains(req.System, "this step is planning"):
			resp.Text = plan
		case strings.Contains(req.System, "adversarial review"):
			resp.Text = `{"verdict":"confirmed","reason":"q is interpolated"}`
		case strings.Contains(req.System, "combine into a larger"):
			resp.Text = `{"chains":[]}`
		case strings.Contains(req.System, "demonstrate one finding"):
			marker := proofMarkerRe.FindString(req.Messages[0].Text)
			b, _ := json.Marshal(map[string]any{
				"can_prove": true, "files": map[string]string{"spackle_poc/poc.py": "print('" + marker + "')\n"},
				"command": []string{"python", "spackle_poc/poc.py"}, "explanation": "Calls find with a crafted q.",
			})
			resp.Text = string(b)
		case strings.Contains(req.System, "fix one finding"):
			fixed := "import sqlite3\n\ndef find(q):\n    return db.execute(\"SELECT * FROM t WHERE a = ?\", (q,))\n"
			b, _ := json.Marshal(map[string]any{"files": map[string]string{"app.py": fixed}, "why": "The value is bound, not formatted."})
			resp.Text = string(b)
		default:
			resp.Text = string(draft)
		}
		return resp, nil
	}
	return f
}

// provenRun is a stored agentic run of a directory inside root: one SQL
// injection finding the scan demonstrated and fixed, with its proof and
// fix.patch stored, and one weak-hash finding with neither.
type provenRun struct {
	root, target, stateDir, runID string
	proven, other                 string
	rt                            *proofRuntime
	opts                          Options
}

func newProvenRun(t *testing.T) provenRun {
	t.Helper()
	base := t.TempDir()
	// The temporary directory may be inside a git work tree (a home
	// directory under version control); keep git from finding it.
	t.Setenv("GIT_CEILING_DIRECTORIES", base)
	root := filepath.Join(base, "root")
	target := filepath.Join(root, "app")
	if err := os.MkdirAll(target, 0o750); err != nil {
		t.Fatal(err)
	}
	src := "import sqlite3\n\ndef find(q):\n    return db.execute(f\"SELECT * FROM t WHERE a = '{q}'\")\n"
	if err := os.WriteFile(filepath.Join(target, "app.py"), []byte(src), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := config.Default()
	cfg.StateDir = filepath.Join(base, "state")
	cfg.Model = config.Model{Provider: config.ProviderOllama, Model: "fake-model"}
	rt := &proofRuntime{}
	detect := func(context.Context, string) (sandbox.Runtime, error) { return rt, nil }
	now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	fake := labModel()
	res, err := engine.Run(context.Background(), engine.Options{
		Target: target, Config: cfg, Seeders: []seed.Seeder{leadSeeder{leads: []seed.Lead{sqlLead, md5Lead}}},
		ProviderFactory: func(config.Model) (llm.Provider, error) { return llm.NewRedacting(fake), nil },
		DetectRuntime:   detect,
		Clock:           func() time.Time { now = now.Add(time.Second); return now },
		RunID:           "20261201-120000-abcdef",
	})
	if err != nil {
		t.Fatal(err)
	}
	p := provenRun{root: root, target: target, stateDir: cfg.StateDir, runID: res.RunID, rt: rt}
	for _, f := range res.Run.Findings {
		switch f.Class {
		case "sql-injection":
			p.proven = f.ID
			if f.Proof.Status != finding.ProofDemonstrated || f.Remediation.Patch == "" {
				t.Fatalf("the fixture finding was not demonstrated and fixed: proof %s, patch %q", f.Proof.Status, f.Remediation.Patch)
			}
		case "weak-hash":
			p.other = f.ID
		}
	}
	if p.proven == "" || p.other == "" {
		t.Fatalf("fixture findings = %+v", res.Run.Findings)
	}
	// The server gets the fixture's config without a model: verify_run
	// calls none, and the server would strip it without --allow-model.
	cfg.Model = config.Model{}
	p.opts = Options{Roots: []string{root}, Config: cfg, DetectRuntime: detect}
	return p
}

func verifyVerdicts(t *testing.T, runDir string) int {
	t.Helper()
	events, err := ledger.Read(runDir)
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, e := range events {
		var v ledger.Verdict
		if e.Type == ledger.TypeVerdict && e.Decode(&v) == nil && v.Stage == "verify" {
			n++
		}
	}
	return n
}

func TestVerifyRunReturnsTheOutcomesOfSpackleVerify(t *testing.T) {
	p := newProvenRun(t)
	c := start(t, p.opts)
	runDir := filepath.Join(engine.RunsDir(p.stateDir), p.runID)
	before := p.rt.proofRuns()

	// The code is unchanged: the proof still succeeds.
	tr := c.tool("verify_run", map[string]any{"run_id": p.runID})
	if tr.IsError {
		t.Fatalf("verify_run: %s", tr.text())
	}
	var got verifyResult
	if err := json.Unmarshal(tr.Structured, &got); err != nil {
		t.Fatal(err)
	}
	schematest.Check(t, "verify", got)
	if got.RunID != p.runID || got.Notice != dataNotice || len(got.Outcomes) != 1 || got.Still != 1 || got.Fixed != 0 || got.NotVerified != 0 {
		t.Fatalf("verify_run = %+v", got)
	}
	if o := got.Outcomes[0]; o.FindingID != p.proven || o.State != engine.VerifyStillReproduces || o.Note == "" {
		t.Errorf("outcome = %+v", o)
	}
	if !strings.HasPrefix(tr.text(), dataNotice+"\n\n") || !strings.Contains(tr.text(), "1 still reproduce") {
		t.Errorf("text = %q", tr.text())
	}
	if n := p.rt.proofRuns(); n != before+1 {
		t.Errorf("proof runs = %d, want %d", n, before+1)
	}
	if n := verifyVerdicts(t, runDir); n != 1 {
		t.Errorf("verify verdicts in the ledger = %d, want 1", n)
	}

	// The code is fixed: the same outcome the engine gives spackle verify.
	p.rt.proofGone = true
	tr = c.tool("verify_run", map[string]any{"run_id": "latest", "finding_ids": []string{strings.ToLower(p.proven)}})
	if tr.IsError {
		t.Fatalf("verify_run: %s", tr.text())
	}
	got = verifyResult{}
	if err := json.Unmarshal(tr.Structured, &got); err != nil {
		t.Fatal(err)
	}
	if len(got.Outcomes) != 1 || got.Outcomes[0].State != engine.VerifyFixed || got.Fixed != 1 {
		t.Fatalf("verify_run after the fix = %+v", got)
	}
	if n := verifyVerdicts(t, runDir); n != 2 {
		t.Errorf("verify verdicts in the ledger = %d, want 2: verify_run appends as spackle verify does", n)
	}
	run, err := report.Load(runDir)
	if err != nil {
		t.Fatal(err)
	}
	i := slices.IndexFunc(run.Findings, func(f finding.Finding) bool { return f.ID == p.proven })
	if i < 0 || run.Findings[i].Status != finding.StatusFixed {
		t.Errorf("the stored finding was not marked fixed: %+v", run.Findings)
	}
	// get_finding reads the rewritten finding folder.
	ft := c.tool("get_finding", map[string]any{"run_id": p.runID, "finding_id": p.proven})
	var fr findingResult
	if ft.IsError || json.Unmarshal(ft.Structured, &fr) != nil || fr.Finding.Status != finding.StatusFixed {
		t.Errorf("get_finding after verify_run: %s", ft.text())
	}
}

func TestVerifyRunReRunsOnlyTheNamedFindings(t *testing.T) {
	p := newProvenRun(t)
	c := start(t, p.opts)
	before := p.rt.proofRuns()

	// The other finding has no stored proof, so naming only it re-runs
	// nothing and says so.
	c.refused("verify_run", map[string]any{"run_id": p.runID, "finding_ids": []string{p.other}}, "no stored proofs")
	for want, args := range map[string]map[string]any{
		"has no finding SPK-00000000": {"run_id": p.runID, "finding_ids": []string{"SPK-00000000"}},
		"not a finding id":            {"run_id": p.runID, "finding_ids": []string{"not-an-id"}},
		"between 1 and":               {"run_id": p.runID, "finding_ids": []string{}},
		"needs a run_id":              {"finding_ids": []string{p.proven}},
		"run_id ":                     {"run_id": "../x"},
		"not found":                   {"run_id": "20990101"},
		"invalid arguments":           {"run_id": p.runID, "offline": false},
	} {
		c.refused("verify_run", args, want)
	}
	if n := p.rt.proofRuns(); n != before {
		t.Errorf("%d proofs ran for refused calls", n-before)
	}
	if tr := c.tool("verify_run", map[string]any{"run_id": p.runID, "finding_ids": []string{p.proven, p.proven}}); tr.IsError {
		t.Fatalf("verify_run: %s", tr.text())
	}
	if n := p.rt.proofRuns(); n != before+1 {
		t.Errorf("proof runs = %d, want one more than %d", n, before)
	}
}

func TestVerifyRunRefusesATargetOutsideTheRoots(t *testing.T) {
	p := newProvenRun(t)
	other := t.TempDir()
	before := p.rt.proofRuns()

	// A server whose only root does not hold the run's target.
	opts := p.opts
	opts.Roots = []string{other}
	c := start(t, opts)
	c.refused("verify_run", map[string]any{"run_id": p.runID}, "outside the directories")

	// A root that is a sibling of the target, reached through "..", does
	// not hold it either.
	sibling := filepath.Join(p.root, "sibling")
	if err := os.MkdirAll(sibling, 0o750); err != nil {
		t.Fatal(err)
	}
	opts.Roots = []string{filepath.Join(p.target, "..", "sibling")}
	c2 := start(t, opts)
	c2.refused("verify_run", map[string]any{"run_id": p.runID}, "outside the directories")
	if n := p.rt.proofRuns(); n != before {
		t.Errorf("%d proofs ran for a target outside the roots", n-before)
	}

	// The root that holds it is accepted.
	opts.Roots = []string{other, p.root}
	c3 := start(t, opts)
	if tr := c3.tool("verify_run", map[string]any{"run_id": p.runID}); tr.IsError {
		t.Errorf("a target inside the second root was refused: %s", tr.text())
	}
}

func TestVerifyRunRefusesATargetThatLeavesTheRootThroughASymlink(t *testing.T) {
	p := newProvenRun(t)
	before := p.rt.proofRuns()
	// The run's recorded target is replaced by a symlink inside the root
	// that points outside it.
	outside := filepath.Join(t.TempDir(), "outside")
	if err := os.Rename(p.target, outside); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, p.target); err != nil {
		t.Skipf("symlinks cannot be created on this machine: %v", err)
	}
	c := start(t, p.opts)
	c.refused("verify_run", map[string]any{"run_id": p.runID}, "outside the directories")
	if n := p.rt.proofRuns(); n != before {
		t.Errorf("a proof ran against a target outside the roots")
	}
}

func TestVerifyRunWithoutAContainerRuntime(t *testing.T) {
	p := newProvenRun(t)
	opts := p.opts
	// The real detection, with the runtime the config allows set to none.
	opts.DetectRuntime = nil
	opts.Config.Sandbox.Runtime = "none"
	c := start(t, opts)
	_, want := sandbox.Detect(context.Background(), "none")
	if want == nil || !errors.Is(want, sandbox.ErrNoRuntime) {
		t.Fatalf("Detect(none) = %v", want)
	}
	tr := c.refused("verify_run", map[string]any{"run_id": p.runID}, want.Error())
	if !strings.HasPrefix(tr.text(), "verify_run refused: ") {
		t.Errorf("text = %q", tr.text())
	}

	// A detection that finds no runtime is refused the same way.
	opts = p.opts
	opts.DetectRuntime = func(context.Context, string) (sandbox.Runtime, error) {
		return nil, fmt.Errorf("%w: no docker or podman on PATH", sandbox.ErrNoRuntime)
	}
	c2 := start(t, opts)
	c2.refused("verify_run", map[string]any{"run_id": p.runID}, "no docker or podman on PATH")
}

func TestVerifyRunRefusesARunThatIsNotADirectoryScan(t *testing.T) {
	p := newProvenRun(t)
	runDir := filepath.Join(engine.RunsDir(p.stateDir), p.runID)
	// Rewrite the run.start event as a scan of a git URL would record it.
	path := filepath.Join(runDir, "ledger.jsonl")
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	changed := strings.Replace(string(b), `"target_kind":"path"`, `"target_kind":"git"`, 1)
	if changed == string(b) {
		t.Fatal("no target_kind in the ledger")
	}
	if err := os.WriteFile(path, []byte(changed), 0o600); err != nil {
		t.Fatal(err)
	}
	c := start(t, p.opts)
	c.refused("verify_run", map[string]any{"run_id": p.runID}, "not a local directory")
}

func TestGetFix(t *testing.T) {
	p := newProvenRun(t)
	c := start(t, p.opts)
	runDir := filepath.Join(engine.RunsDir(p.stateDir), p.runID)
	stored, err := os.ReadFile(filepath.Join(report.FindingDir(runDir, p.proven), "fix.patch"))
	if err != nil {
		t.Fatal(err)
	}

	tr := c.tool("get_fix", map[string]any{"run_id": p.runID, "finding_id": p.proven})
	if tr.IsError {
		t.Fatalf("get_fix: %s", tr.text())
	}
	var got fixResult
	if err := json.Unmarshal(tr.Structured, &got); err != nil {
		t.Fatal(err)
	}
	if !got.HasFix || got.Patch != string(stored) || got.FindingID != p.proven || got.RunID != p.runID || got.Notice != dataNotice || got.Truncated {
		t.Errorf("get_fix = %+v\nstored patch:\n%s", got, stored)
	}
	if got.Verification == "" || got.Why == "" {
		t.Errorf("get_fix has no verification sentence or reason: %+v", got)
	}
	if !strings.HasPrefix(tr.text(), dataNotice+"\n\n") || !strings.Contains(tr.text(), string(stored)) || !strings.Contains(tr.text(), got.Verification) {
		t.Errorf("text = %q", tr.text())
	}

	// A finding without a fix is a result that says so, not an error.
	tr = c.tool("get_fix", map[string]any{"run_id": p.runID, "finding_id": p.other})
	if tr.IsError {
		t.Fatalf("get_fix without a fix: %s", tr.text())
	}
	got = fixResult{}
	if err := json.Unmarshal(tr.Structured, &got); err != nil {
		t.Fatal(err)
	}
	if got.HasFix || got.Patch != "" || !strings.Contains(got.Note, "no stored fix") || !strings.Contains(tr.text(), "no stored fix") {
		t.Errorf("get_fix without a fix = %+v", got)
	}

	c.refused("get_fix", map[string]any{"run_id": p.runID, "finding_id": "SPK-00000000"}, "is not in run")
	c.refused("get_fix", map[string]any{"run_id": "20990101", "finding_id": p.proven}, "not found")
	c.refused("get_fix", map[string]any{"run_id": "../x", "finding_id": p.proven}, "run_id ")
	c.refused("get_fix", map[string]any{"run_id": p.runID, "finding_id": ""}, "finding_id")
	c.refused("get_fix", map[string]any{"run_id": p.runID}, "needs a run_id and a finding_id")
	c.refused("get_fix", map[string]any{"run_id": p.runID, "finding_id": p.proven, "apply": true}, "invalid arguments")
}

func TestNoToolFixesAStoredRun(t *testing.T) {
	cfg := config.Default()
	cfg.Model = config.Model{Provider: config.ProviderOllama, Model: "m"}
	for _, allow := range []bool{false, true} {
		c := start(t, Options{Roots: []string{t.TempDir()}, Config: cfg, AllowModel: allow})
		r := c.request("tools/list", nil)
		var res struct {
			Tools []struct{ Name string }
		}
		if err := json.Unmarshal(r.Result, &res); err != nil {
			t.Fatal(err)
		}
		var names []string
		for _, tl := range res.Tools {
			names = append(names, tl.Name)
		}
		if !slices.Contains(names, "verify_run") || !slices.Contains(names, "get_fix") {
			t.Errorf("allow-model=%v: tools = %v, want verify_run and get_fix", allow, names)
		}
		for _, n := range names {
			if strings.Contains(n, "fix") && n != "get_fix" {
				t.Errorf("allow-model=%v: tool %q writes fixes; only scan may", allow, n)
			}
		}
		if r := c.request("tools/call", map[string]any{"name": "fix_finding", "arguments": map[string]any{}}); r.Error == nil {
			t.Errorf("allow-model=%v: fix_finding was answered", allow)
		}
	}
}
