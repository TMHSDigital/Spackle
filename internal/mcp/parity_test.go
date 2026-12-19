package mcp

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/TMHSDigital/spackle/internal/engine"
	"github.com/TMHSDigital/spackle/internal/finding"
	"github.com/TMHSDigital/spackle/internal/schematest"
)

// toolNames lists the tools a server offers, in the order it lists them.
func toolNames(t *testing.T, c *client) []string {
	t.Helper()
	r := c.request("tools/list", nil)
	if r.Error != nil {
		t.Fatal(r.Error.Message)
	}
	var res struct {
		Tools []struct {
			Name        string
			Annotations map[string]bool
		}
	}
	if err := json.Unmarshal(r.Result, &res); err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, tl := range res.Tools {
		names = append(names, tl.Name)
		if tl.Name == "baseline_accept" && (tl.Annotations["readOnlyHint"] || !tl.Annotations["destructiveHint"] || !tl.Annotations["idempotentHint"]) {
			t.Errorf("baseline_accept rewrites a file: annotations %v, want not read-only, destructive and idempotent", tl.Annotations)
		}
	}
	return names
}

// structured decodes a tool's structuredContent as generic JSON and checks
// it against a published schema.
func structured(t *testing.T, tr toolReply, schema string) map[string]any {
	t.Helper()
	if tr.IsError {
		t.Fatalf("%s: tool failed: %s", schema, tr.text())
	}
	var doc map[string]any
	if err := json.Unmarshal(tr.Structured, &doc); err != nil {
		t.Fatalf("%s: structuredContent is not a JSON object: %v", schema, err)
	}
	schematest.Check(t, schema, doc)
	return doc
}

// A tool that writes outside the state directory is not offered, and cannot
// be called, unless the operator started the server with --allow-write.
func TestWriteToolsNeedAllowWrite(t *testing.T) {
	fx := newFixture(t)
	c := start(t, fx.opts)
	if names := toolNames(t, c); slices.Contains(names, "baseline_accept") {
		t.Errorf("baseline_accept is offered without --allow-write: %v", names)
	}
	r := c.request("tools/call", map[string]any{"name": "baseline_accept", "arguments": map[string]any{"run_id": "latest"}})
	if r.Error == nil {
		t.Error("baseline_accept was answered without --allow-write")
	}

	fx.opts.AllowWrite = true
	c = start(t, fx.opts)
	if names := toolNames(t, c); !slices.Contains(names, "baseline_accept") {
		t.Errorf("baseline_accept is not offered with --allow-write: %v", names)
	}
}

// The results of the tools that have a CLI counterpart validate against the
// JSON Schemas the CLI's --json output is checked against.
func TestToolOutputsMatchTheSharedSchemas(t *testing.T) {
	fx := newFixture(t)
	fx.opts.AllowWrite = true
	fx.opts.Doctor = func(_ context.Context) []Check {
		return []Check{{Area: "Sandbox", Name: "runtime", Status: "missing", Note: "none"}}
	}
	c := start(t, fx.opts)
	if tr := c.tool("scan", map[string]any{"path": "."}); tr.IsError {
		t.Fatalf("scan: %s", tr.text())
	}

	structured(t, c.tool("scan", map[string]any{"path": ".", "dry_run": true}), "scan-dry-run")
	structured(t, c.tool("list_runs", nil), "runs")
	structured(t, c.tool("compare_runs", map[string]any{"older": "latest", "newer": "latest"}), "runs-compare")
	doc := structured(t, c.tool("doctor", nil), "doctor")
	if doc["version"] != "test" || doc["ready"] != true {
		t.Errorf("doctor: version %v, ready %v; want the server's version and ready with no failed check", doc["version"], doc["ready"])
	}
	chain := structured(t, c.tool("verify_chain", map[string]any{"run_id": "latest"}), "runs-verify")
	if chain["status"] != "intact" {
		t.Errorf("verify_chain of a fresh run: status %v, want intact", chain["status"])
	}
	rules := structured(t, c.tool("list_rules", nil), "rules")
	if list, _ := rules["rules"].([]any); len(list) == 0 {
		t.Error("list_rules returned no rules")
	}
	intelDoc := structured(t, c.tool("intel_status", nil), "intel")
	if intelDoc["cached"] != false {
		t.Errorf("intel_status with an empty state directory: cached %v, want false", intelDoc["cached"])
	}
	structured(t, c.tool("baseline_accept", map[string]any{"run_id": "latest"}), "baseline")

	// get_report's json format is the report the CLI's scan result holds.
	tr := c.tool("get_report", map[string]any{"run_id": "latest", "format": "json"})
	var rep reportResult
	if tr.IsError || json.Unmarshal(tr.Structured, &rep) != nil {
		t.Fatalf("get_report json: %s", tr.text())
	}
	var body any
	if err := json.Unmarshal([]byte(rep.Report), &body); err != nil {
		t.Fatalf("get_report json is not JSON: %v", err)
	}
	schematest.Check(t, "scan", body)
}

func TestDoctorIsNotReadyWhenARequiredCheckFails(t *testing.T) {
	fx := newFixture(t)
	fx.opts.Doctor = func(_ context.Context) []Check {
		return []Check{{Area: "Engine", Name: "git", Status: "fail", Note: "missing"}}
	}
	c := start(t, fx.opts)
	if doc := structured(t, c.tool("doctor", nil), "doctor"); doc["ready"] != false {
		t.Errorf("ready = %v with a failed check, want false", doc["ready"])
	}
}

func TestVerifyChainFindsAnEditedLedger(t *testing.T) {
	fx := newFixture(t)
	c := start(t, fx.opts)
	tr := c.tool("scan", map[string]any{"path": "."})
	var sum scanSummary
	if tr.IsError || json.Unmarshal(tr.Structured, &sum) != nil {
		t.Fatalf("scan: %s", tr.text())
	}
	ledgerPath := filepath.Join(engine.RunsDir(fx.opts.Config.StateDir), sum.RunID, "ledger.jsonl")
	raw, err := os.ReadFile(ledgerPath)
	if err != nil {
		t.Fatal(err)
	}
	edited := strings.Replace(string(raw), `"run.start"`, `"run.start" `, 1)
	if edited == string(raw) {
		t.Fatal("the ledger has no run.start event to edit")
	}
	if err := os.WriteFile(ledgerPath, []byte(edited), 0o600); err != nil {
		t.Fatal(err)
	}
	doc := structured(t, c.tool("verify_chain", map[string]any{"run_id": sum.RunID}), "runs-verify")
	if doc["status"] != "broken" {
		t.Errorf("status = %v after an edit, want broken", doc["status"])
	}
	c.refused("verify_chain", map[string]any{"run_id": "../x"}, "run id")
}

// baseline_accept writes the baseline file in the scanned directory, as
// "spackle baseline" run from there writes it, and adds single findings to
// it without dropping the other entries.
func TestBaselineAccept(t *testing.T) {
	fx := newFixture(t)
	fx.opts.AllowWrite = true
	c := start(t, fx.opts)
	tr := c.tool("scan", map[string]any{"path": "app"})
	var sum scanSummary
	if tr.IsError || json.Unmarshal(tr.Structured, &sum) != nil || len(sum.Findings) == 0 {
		t.Fatalf("scan: %s", tr.text())
	}
	file := filepath.Join(fx.root, "app", ".spackle-baseline.json")

	doc := structured(t, c.tool("baseline_accept", map[string]any{
		"run_id": "latest", "finding_ids": []string{sum.Findings[0].ID}, "reason": "test fixture", "expires": "2099-01-01",
	}), "baseline")
	if doc["entries"] != float64(1) {
		t.Errorf("entries = %v, want 1", doc["entries"])
	}
	b, err := finding.LoadBaseline(file)
	if err != nil {
		t.Fatalf("the baseline was not written to %s: %v", file, err)
	}
	if len(b.Entries) != 1 || b.Entries[0].ID != sum.Findings[0].ID || b.Entries[0].Reason != "test fixture" || b.Entries[0].Expires != "2099-01-01" {
		t.Errorf("baseline = %+v", b)
	}
	// The file is named by the scanned directory with its links resolved,
	// which on some systems is not the path the test built.
	if want, err := filepath.EvalSymlinks(file); err != nil || !strings.EqualFold(filepath.FromSlash(doc["file"].(string)), want) {
		t.Errorf("file = %s, want %s (%v)", doc["file"], want, err)
	}

	// The whole run: every unresolved finding, keeping the reason given before.
	structured(t, c.tool("baseline_accept", map[string]any{"run_id": "latest"}), "baseline")
	b, err = finding.LoadBaseline(file)
	if err != nil {
		t.Fatal(err)
	}
	if len(b.Entries) != len(sum.Findings) {
		t.Errorf("entries = %d, want one per finding (%d)", len(b.Entries), len(sum.Findings))
	}
	if i := slices.IndexFunc(b.Entries, func(e finding.BaselineEntry) bool { return e.ID == sum.Findings[0].ID }); i < 0 || b.Entries[i].Reason != "test fixture" {
		t.Errorf("the reason of the earlier entry was not kept: %+v", b.Entries)
	}

	c.refused("baseline_accept", map[string]any{"run_id": "latest", "finding_ids": []string{"SPK-00000000"}}, "has no finding")
	c.refused("baseline_accept", map[string]any{"run_id": "latest", "expires": "next week"}, "YYYY-MM-DD")
	c.refused("baseline_accept", map[string]any{"run_id": "latest", "out": "/etc/x"}, "out")
}

// A link where the baseline file goes could lead the write outside the
// roots, so it is refused.
func TestBaselineAcceptRefusesALink(t *testing.T) {
	fx := newFixture(t)
	fx.opts.AllowWrite = true
	c := start(t, fx.opts)
	if tr := c.tool("scan", map[string]any{"path": "app"}); tr.IsError {
		t.Fatalf("scan: %s", tr.text())
	}
	target := filepath.Join(fx.outside, "planted.json")
	if err := os.Symlink(target, filepath.Join(fx.root, "app", ".spackle-baseline.json")); err != nil {
		if runtime.GOOS == "windows" {
			t.Skipf("symbolic links need a privilege on this Windows machine: %v", err)
		}
		t.Fatal(err)
	}
	c.refused("baseline_accept", map[string]any{"run_id": "latest"}, "not a regular file")
	if _, err := os.Stat(target); err == nil {
		t.Error("the write followed the link outside the root")
	}
}
