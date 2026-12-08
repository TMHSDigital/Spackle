package engine

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/TMHSDigital/spackle/internal/finding"
	"github.com/TMHSDigital/spackle/internal/llm"
	"github.com/TMHSDigital/spackle/internal/seed"
)

// leadAwareProvider plays every stage. Its planner plans an investigation
// of the SQL lead only when the plan input shows it, like a model that
// plans from what it is given.
func leadAwareProvider(investigate, review string) *llm.Fake {
	id := leadID(sqlLead(), "fake")
	f := llm.NewFake()
	f.Handler = func(req llm.Request, _ int) (llm.Response, error) {
		resp := llm.Response{StopReason: llm.StopEnd, Usage: llm.Usage{InputTokens: 100, OutputTokens: 50, CostKnown: true}}
		switch stageOf(req) {
		case "planner":
			resp.Text = `{"intents":[]}`
			if len(req.Messages) > 0 && strings.Contains(req.Messages[0].Text, id) {
				resp.Text = planFor(id)
			}
		case "reviewer":
			resp.Text = review
		case "correlate":
			resp.Text = `{"chains":[]}`
		default:
			resp.Text = investigate
		}
		return resp, nil
	}
	return f
}

func countStage(fake *llm.Fake, stage string) int {
	n := 0
	for _, req := range fake.Requests {
		if stageOf(req) == stage {
			n++
		}
	}
	return n
}

func sqlFinding(t *testing.T, fs []finding.Finding) finding.Finding {
	t.Helper()
	for _, f := range fs {
		if f.Class == "sql-injection" {
			return f
		}
	}
	t.Fatalf("no sql-injection finding in %v", briefFindings(fs))
	return finding.Finding{}
}

const constantReason = "q is a constant from the settings module"

// A lead an earlier run of the same target dismissed is left out of
// planning while its code is unchanged, and the report says so. Once the
// flagged line changes, the old dismissal no longer matches.
func TestEarlierDismissalIsCarriedWhileTheCodeIsUnchanged(t *testing.T) {
	seeder := fakeSeeder{name: "fake", leads: []seed.Lead{sqlLead()}}
	noFinding := `{"verdict":"no_finding","reason":"` + constantReason + `"}`

	fake1 := leadAwareProvider(noFinding, "")
	first := agenticOpts(t, fake1, seeder)
	res1, err := Run(context.Background(), first)
	if err != nil {
		t.Fatal(err)
	}
	if countStage(fake1, "investigator") != 1 {
		t.Fatalf("the first run made %d investigator calls, want 1", countStage(fake1, "investigator"))
	}
	if f := sqlFinding(t, res1.Run.Findings); f.Status != finding.StatusDismissed {
		t.Fatalf("first run: status %s, want dismissed", f.Status)
	}

	// Second run, same target, same code.
	fake2 := leadAwareProvider(noFinding, "")
	second := resumeOpts(first, fake2)
	res2, err := Run(context.Background(), second)
	if err != nil {
		t.Fatal(err)
	}
	if n := countStage(fake2, "investigator"); n != 0 {
		t.Fatalf("the second run investigated the dismissed lead again (%d investigator calls)", n)
	}
	if res2.Run.Usage.InputTokens >= res1.Run.Usage.InputTokens {
		t.Fatalf("the second run used %d input tokens, the first %d: want fewer", res2.Run.Usage.InputTokens, res1.Run.Usage.InputTokens)
	}
	for _, req := range fake2.Requests {
		if stageOf(req) == "planner" && strings.Contains(req.Messages[0].Text, leadID(sqlLead(), "fake")) {
			t.Fatal("the planner was shown the lead an earlier run dismissed")
		}
	}
	carried := sqlFinding(t, res2.Run.Findings)
	if carried.Status != finding.StatusDismissed ||
		!strings.HasPrefix(carried.DismissReason, "Carried from run "+first.RunID) ||
		!strings.Contains(carried.DismissReason, constantReason) {
		t.Fatalf("carried finding: status %s, reason %q", carried.Status, carried.DismissReason)
	}
	if !strings.Contains(carried.Proof.Reason, "not investigated again") {
		t.Fatalf("carried finding proof reason = %q", carried.Proof.Reason)
	}
	if !containsNote(res2.Run.Notes, "dismissed in run "+first.RunID) || !containsNote(res2.Run.Notes, constantReason) ||
		!containsNote(res2.Run.Notes, "app.py:4") {
		t.Fatalf("the report does not list the deprioritized lead and why: %q", res2.Run.Notes)
	}

	// Third run: the flagged line changed, so the dismissal does not match.
	src := "import sqlite3\n\ndef find(q):\n    return db.execute(f\"SELECT * FROM t WHERE b = '{q}'\")\n"
	if err := os.WriteFile(filepath.Join(first.Target, "app.py"), []byte(src), 0o644); err != nil {
		t.Fatal(err)
	}
	fake3 := leadAwareProvider(noFinding, "")
	third := resumeOpts(first, fake3)
	third.RunID = "20261122-140000-aaaaaa"
	res3, err := Run(context.Background(), third)
	if err != nil {
		t.Fatal(err)
	}
	if n := countStage(fake3, "investigator"); n != 1 {
		t.Fatalf("after the line changed the lead got %d investigator calls, want 1", n)
	}
	if containsNote(res3.Run.Notes, "dismissed in run") {
		t.Fatalf("an old dismissal matched changed code: %q", res3.Run.Notes)
	}
	if f := sqlFinding(t, res3.Run.Findings); strings.HasPrefix(f.DismissReason, "Carried from run") {
		t.Fatalf("the third run carried a dismissal: %q", f.DismissReason)
	}
}

// Runs of another directory say nothing about this one.
func TestEarlierRunsOfAnotherTargetAreNotUsed(t *testing.T) {
	seeder := fakeSeeder{name: "fake", leads: []seed.Lead{sqlLead()}}
	noFinding := `{"verdict":"no_finding","reason":"` + constantReason + `"}`
	first := agenticOpts(t, leadAwareProvider(noFinding, ""), seeder)
	if _, err := Run(context.Background(), first); err != nil {
		t.Fatal(err)
	}
	fake := leadAwareProvider(noFinding, "")
	other := resumeOpts(first, fake)
	other.Target = testTarget(t) // the same code in another directory
	res, err := Run(context.Background(), other)
	if err != nil {
		t.Fatal(err)
	}
	if n := countStage(fake, "investigator"); n != 1 {
		t.Fatalf("a run of another target was used: %d investigator calls, want 1", n)
	}
	if containsNote(res.Run.Notes, "dismissed in run") {
		t.Fatalf("notes = %q", res.Run.Notes)
	}
}

// [scan] ignore_earlier_runs plans every lead afresh.
func TestIgnoreEarlierRunsPlansEveryLead(t *testing.T) {
	seeder := fakeSeeder{name: "fake", leads: []seed.Lead{sqlLead()}}
	noFinding := `{"verdict":"no_finding","reason":"` + constantReason + `"}`
	first := agenticOpts(t, leadAwareProvider(noFinding, ""), seeder)
	if _, err := Run(context.Background(), first); err != nil {
		t.Fatal(err)
	}
	fake := leadAwareProvider(noFinding, "")
	second := resumeOpts(first, fake)
	second.Config.Scan.IgnoreEarlierRuns = true
	res, err := Run(context.Background(), second)
	if err != nil {
		t.Fatal(err)
	}
	if n := countStage(fake, "investigator"); n != 1 {
		t.Fatalf("with ignore_earlier_runs the lead got %d investigator calls, want 1", n)
	}
	if containsNote(res.Run.Notes, "dismissed in run") {
		t.Fatalf("notes = %q", res.Run.Notes)
	}
}

// An accepted baseline entry that matches the finding under review gives
// the reviewer its reason, inside the envelope. An expired one does not.
func TestReviewerSeesTheReasonOfAnUnexpiredBaselineEntry(t *testing.T) {
	seeder := fakeSeeder{name: "fake", leads: []seed.Lead{sqlLead()}}
	confirmed := `{"verdict":"confirmed","reason":"q is interpolated on line 4"}`
	first := agenticOpts(t, leadAwareProvider(goodDraft(), confirmed), seeder)
	res, err := Run(context.Background(), first)
	if err != nil {
		t.Fatal(err)
	}
	fp := sqlFinding(t, res.Run.Findings).Fingerprint
	if fp == "" {
		t.Fatal("the finding has no fingerprint")
	}

	const reason = "only reachable from the admin CLI"
	inEnvelope := regexp.MustCompile(`(?s)<<<UNTRUSTED [0-9a-f]+ source="earlier triage[^"]*">>>\n[^<]*` + regexp.QuoteMeta(reason) + `[^<]*<<<END UNTRUSTED`)
	for _, tc := range []struct {
		name, expires string
		seen          bool
	}{
		{"unexpired", "2099-01-01", true},
		{"expired", "2026-01-01", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b := finding.Baseline{Version: finding.BaselineVersion, Entries: []finding.BaselineEntry{{
				ID: "SPK-OTHER", Fingerprint: fp, Class: "sql-injection", Title: "SQL injection", Location: "app.py:4",
				Reason: reason, Expires: tc.expires,
			}}}
			raw, _ := json.Marshal(b)
			path := filepath.Join(t.TempDir(), "baseline.json")
			if err := os.WriteFile(path, raw, 0o600); err != nil {
				t.Fatal(err)
			}
			fake := leadAwareProvider(goodDraft(), confirmed)
			o := agenticOpts(t, fake, seeder)
			o.Target = first.Target
			o.Config.Scan.Baseline = path
			if _, err := Run(context.Background(), o); err != nil {
				t.Fatal(err)
			}
			var review string
			for _, req := range fake.Requests {
				if stageOf(req) == "reviewer" {
					review = req.Messages[0].Text
				}
			}
			if review == "" {
				t.Fatal("no review ran")
			}
			if got := inEnvelope.MatchString(review); got != tc.seen {
				t.Fatalf("baseline reason in the reviewer's envelope = %v, want %v:\n%s", got, tc.seen, review)
			}
			if !tc.seen && strings.Contains(review, reason) {
				t.Fatal("the reason of an expired entry reached the reviewer")
			}
		})
	}
}
