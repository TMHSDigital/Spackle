package engine

import (
	"bytes"
	"context"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/TMHSDigital/spackle/internal/finding"
	"github.com/TMHSDigital/spackle/internal/ledger"
	"github.com/TMHSDigital/spackle/internal/llm"
	"github.com/TMHSDigital/spackle/internal/seed"
)

// providerLeads returns n distinct leads in app.py and a plan with one
// investigation per lead, in lead order.
func providerLeads(n int) ([]seed.Lead, string) {
	var leads []seed.Lead
	var intents []string
	for i := range n {
		l := md5Lead()
		l.RuleID = fmt.Sprintf("md5-%d", i)
		l.Line = i + 1
		leads = append(leads, l)
		intents = append(intents, fmt.Sprintf(`{"title":"check %d","class":"weak-hash","hypothesis":"Does hash %d matter?","files":["app.py"],"lead_ids":["%s"],"priority":%d}`, i, i, leadID(l, "fake"), i+1))
	}
	return leads, `{"intents":[` + strings.Join(intents, ",") + `]}`
}

// failingProvider plans, then answers each investigation by the fail
// function of its index (0-based): an error or a dismissal.
func failingProvider(plan string, fail func(n int) error) *llm.Fake {
	f := llm.NewFake()
	inv := 0
	f.Handler = func(req llm.Request, _ int) (llm.Response, error) {
		resp := llm.Response{StopReason: llm.StopEnd, Usage: llm.Usage{InputTokens: 100, OutputTokens: 50, CostKnown: true, CostUSD: 0.001}}
		switch stageOf(req) {
		case "planner":
			resp.Text = plan
			return resp, nil
		case "correlate":
			resp.Text = `{"chains":[]}`
			return resp, nil
		}
		// One investigation is one conversation here: each answers at once.
		n := inv
		inv++
		if err := fail(n); err != nil {
			return llm.Response{}, err
		}
		resp.Text = `{"verdict":"no_finding","reason":"the digest is a cache key"}`
		return resp, nil
	}
	return f
}

func rateLimited(int) error {
	return &llm.APIError{Provider: "fake", Status: 429, Message: "rate limit reached"}
}

// Investigations that keep failing on a provider error stop the run after
// three in a row, with an outcome of its own, and scan --resume retries
// them and goes on with the rest (#190).
func TestConsecutiveProviderFailuresStopTheRunAndResumeRetriesThem(t *testing.T) {
	leads, plan := providerLeads(5)
	fake := failingProvider(plan, rateLimited)
	o := agenticOpts(t, fake, fakeSeeder{name: "fake", leads: leads})
	// One at a time, so exactly three are tried. With more workers the ones
	// already running when the run stops are recorded as well.
	o.Config.Budget.Parallel = 1
	res, err := Run(context.Background(), o)
	if err != nil {
		t.Fatal(err)
	}
	run := res.Run
	if run.Outcome != ledger.OutcomeProviderFailed || !Resumable(run) || ProviderFailures(run) != 3 {
		t.Fatalf("outcome = %s, resumable = %v, provider failures = %d", run.Outcome, Resumable(run), ProviderFailures(run))
	}
	investigations := 0
	for _, req := range fake.Requests {
		if stageOf(req) == "investigator" {
			investigations++
		}
	}
	if investigations != 3 {
		t.Fatalf("%d investigations were tried, want the run to stop after 3 failures in a row", investigations)
	}
	if len(run.Skipped) != 1 {
		t.Fatalf("skipped = %+v", run.Skipped)
	}
	skip := run.Skipped[0]
	if len(skip.Failed) != 3 || len(skip.Intents) != 2 || !strings.HasPrefix(skip.Cap, "provider: 3 investigations in a row failed") || !strings.Contains(skip.Cap, "HTTP 429") {
		t.Fatalf("skip = %+v", skip)
	}
	if !slices.ContainsFunc(skip.Skipped, func(s string) bool { return strings.HasPrefix(s, failedPrefix+"check 0") }) {
		t.Fatalf("the failed investigation is not listed: %q", skip.Skipped)
	}

	// The provider answers again: the resumed run retries the three that
	// failed and does the two that were not reached, without planning.
	fake2 := failingProvider(plan, func(int) error { return nil })
	o2 := resumeOpts(o, fake2)
	o2.Resume = "latest"
	res2, err := Run(context.Background(), o2)
	if err != nil {
		t.Fatal(err)
	}
	investigations = 0
	for _, req := range fake2.Requests {
		switch stageOf(req) {
		case "planner":
			t.Fatal("the resumed run planned again")
		case "investigator":
			investigations++
		}
	}
	if investigations != 5 || res2.Run.Outcome != ledger.OutcomeCompleted || Resumable(res2.Run) {
		t.Fatalf("resumed: %d investigations, outcome %s, resumable %v", investigations, res2.Run.Outcome, Resumable(res2.Run))
	}
	for _, f := range res2.Run.Findings {
		if f.Status != finding.StatusDismissed {
			t.Errorf("finding %s is %s after the retry, want dismissed", f.ID, f.Status)
		}
	}
}

// One failed investigation among others does not stop the run, which
// completes; the failed one can still be retried. A failure that is not
// the provider's (a bad request) is not retried.
func TestAnIsolatedProviderFailureIsRetriedByResume(t *testing.T) {
	leads, plan := providerLeads(4)
	fake := failingProvider(plan, func(n int) error {
		switch n {
		case 1:
			return &llm.APIError{Provider: "fake", Status: 503, Message: "overloaded"}
		case 2:
			return &llm.APIError{Provider: "fake", Status: 400, Message: "bad request"}
		}
		return nil
	})
	o := agenticOpts(t, fake, fakeSeeder{name: "fake", leads: leads})
	res, err := Run(context.Background(), o)
	if err != nil {
		t.Fatal(err)
	}
	run := res.Run
	if run.Outcome != ledger.OutcomeCompleted || !Resumable(run) || ProviderFailures(run) != 1 {
		t.Fatalf("outcome = %s, resumable = %v, provider failures = %d", run.Outcome, Resumable(run), ProviderFailures(run))
	}
	if skip := run.Skipped[0]; len(skip.Intents) != 0 || !strings.HasPrefix(skip.Cap, "provider:") {
		t.Fatalf("skip = %+v", skip)
	}

	fake2 := failingProvider(plan, func(int) error { return nil })
	o2 := resumeOpts(o, fake2)
	o2.Resume = "latest"
	if _, err := Run(context.Background(), o2); err != nil {
		t.Fatal(err)
	}
	investigations := 0
	for _, req := range fake2.Requests {
		if stageOf(req) == "investigator" {
			investigations++
		}
	}
	if investigations != 1 {
		t.Fatalf("%d investigations ran on resume, want only the one that failed on the provider", investigations)
	}
}

// With several workers the stop is decided in plan order, at the third
// failure in a row. Investigations already running then are recorded as
// they ended, failed or not reached, so every intent is either failed or
// not reached, and the stop is announced once.
func TestConsecutiveProviderFailuresStopAParallelRunOnce(t *testing.T) {
	leads, plan := providerLeads(8)
	fake := failingProvider(plan, rateLimited)
	o := agenticOpts(t, fake, fakeSeeder{name: "fake", leads: leads})
	o.Config.Budget.Parallel = 4
	var progress bytes.Buffer
	o.Progress = &progress
	res, err := Run(context.Background(), o)
	if err != nil {
		t.Fatal(err)
	}
	run := res.Run
	if run.Outcome != ledger.OutcomeProviderFailed || len(run.Skipped) != 1 {
		t.Fatalf("outcome = %s, skipped = %+v", run.Outcome, run.Skipped)
	}
	skip := run.Skipped[0]
	if !strings.HasPrefix(skip.Cap, "provider: 3 investigations in a row failed") {
		t.Fatalf("cap = %q", skip.Cap)
	}
	if len(skip.Failed) < 3 || len(skip.Failed)+len(skip.Intents) != 8 {
		t.Fatalf("failed %d and not reached %d, want every intent in one of them", len(skip.Failed), len(skip.Intents))
	}
	if n := strings.Count(progress.String(), "failed on 3 investigations in a row"); n != 1 {
		t.Fatalf("the stop was announced %d times:\n%s", n, progress.String())
	}
}
