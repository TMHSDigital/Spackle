package engine

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/TMHSDigital/spackle/internal/config"
	"github.com/TMHSDigital/spackle/internal/finding"
	"github.com/TMHSDigital/spackle/internal/ledger"
	"github.com/TMHSDigital/spackle/internal/llm"
)

// slowProvider answers after a delay, outside the fake's lock, so calls of
// several investigations overlap as they would against a real model.
type slowProvider struct {
	llm.Provider
	delay time.Duration
	// gauge, when set, counts the investigation calls in flight.
	gauge *callGauge
}

// callGauge records the most investigation calls in flight at once.
type callGauge struct{ now, peak atomic.Int32 }

func (g *callGauge) enter() {
	n := g.now.Add(1)
	for {
		m := g.peak.Load()
		if n <= m || g.peak.CompareAndSwap(m, n) {
			return
		}
	}
}

func (s slowProvider) Complete(ctx context.Context, req llm.Request) (llm.Response, error) {
	if s.gauge != nil {
		switch stageOf(req) {
		case "planner", "reviewer", "correlate":
		default:
			s.gauge.enter()
			defer s.gauge.now.Add(-1)
		}
	}
	select {
	case <-time.After(s.delay):
	case <-ctx.Done():
		return llm.Response{}, ctx.Err()
	}
	return s.Provider.Complete(ctx, req)
}

var checkRe = regexp.MustCompile(`check (\d+)`)

// intentOf returns the number of the "check n" intent a conversation is
// about, from its first message, or -1.
func intentOf(req llm.Request) int {
	if len(req.Messages) == 0 {
		return -1
	}
	m := checkRe.FindStringSubmatch(req.Messages[0].Text)
	if m == nil {
		return -1
	}
	var n int
	_, _ = fmt.Sscan(m[1], &n)
	return n
}

// keyedProvider answers by conversation, not by call order, so its answers
// are the same whichever investigation asks first: every third intent finds
// the SQL injection and the others dismiss their lead with a reason of
// their own.
func keyedProvider(plan string, usage llm.Usage) *llm.Fake {
	f := llm.NewFake()
	f.Handler = func(req llm.Request, _ int) (llm.Response, error) {
		resp := llm.Response{StopReason: llm.StopEnd, Usage: usage}
		switch stageOf(req) {
		case "planner":
			resp.Text = plan
		case "reviewer":
			resp.Text = `{"verdict":"confirmed","reason":"q is interpolated on line 4"}`
		case "correlate":
			resp.Text = `{"chains":[]}`
		default:
			n := intentOf(req)
			if n < 0 {
				return llm.Response{}, fmt.Errorf("no intent in the investigation request")
			}
			if n%3 == 0 {
				resp.Text = goodDraft()
			} else {
				resp.Text = fmt.Sprintf(`{"verdict":"no_finding","reason":"digest %d is a cache key"}`, n)
			}
		}
		return resp, nil
	}
	return f
}

var poolUsage = llm.Usage{InputTokens: 100, OutputTokens: 50, CostKnown: true}

// poolOpts is a scan of n planned investigations whose every model call
// takes delay.
func poolOpts(t *testing.T, n int, delay time.Duration, fake *llm.Fake) Options {
	t.Helper()
	leads, _ := providerLeads(n)
	o := agenticOpts(t, fake, fakeSeeder{name: "fake", leads: leads})
	o.ProviderFactory = func(config.Model) (llm.Provider, error) {
		return llm.NewRedacting(slowProvider{Provider: fake, delay: delay}), nil
	}
	return o
}

// peakRun runs twelve investigations with the given number of workers and
// returns the most investigation calls that were in flight at once.
func peakRun(t *testing.T, parallel int) int32 {
	t.Helper()
	_, plan := providerLeads(12)
	fake := keyedProvider(plan, poolUsage)
	o := poolOpts(t, 12, 0, fake)
	gauge := &callGauge{}
	o.ProviderFactory = func(config.Model) (llm.Provider, error) {
		return llm.NewRedacting(slowProvider{Provider: fake, delay: 50 * time.Millisecond, gauge: gauge}), nil
	}
	o.Config.Budget.Parallel = parallel
	res, err := Run(context.Background(), o)
	if err != nil {
		t.Fatal(err)
	}
	if res.Run.Outcome != ledger.OutcomeCompleted {
		t.Fatalf("outcome = %s", res.Run.Outcome)
	}
	return gauge.peak.Load()
}

// Four workers run investigations at the same time, and never more than
// four. The test counts calls in flight rather than comparing wall times,
// which a loaded CI runner (Windows with the race detector) can upset.
func TestParallelInvestigationsRunAtOnce(t *testing.T) {
	if got := peakRun(t, 1); got != 1 {
		t.Fatalf("one worker had %d investigations in flight", got)
	}
	if got := peakRun(t, 4); got < 2 || got > 4 {
		t.Fatalf("four workers had %d investigations in flight, want 2 to 4", got)
	}
}

// runFiles returns the ledger and every report of a run, by name.
func runFiles(t *testing.T, runDir string) map[string][]byte {
	t.Helper()
	out := map[string][]byte{}
	err := filepath.WalkDir(runDir, func(path string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		rel, _ := filepath.Rel(runDir, path)
		b, rerr := os.ReadFile(path) //nolint:gosec // a file of the test's run
		out[filepath.ToSlash(rel)] = b
		return rerr
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// A parallel run leaves the same ledger, hash chain and reports, byte for
// byte, as a serial run given the same answers.
func TestParallelRunIsByteIdenticalToASerialRun(t *testing.T) {
	_, plan := providerLeads(12)
	o := poolOpts(t, 12, 0, keyedProvider(plan, poolUsage))
	o.Config.Output.Formats = []string{"markdown", "html", "json", "sarif"}
	at := time.Date(2026, 11, 22, 12, 0, 0, 0, time.UTC)
	o.Clock = func() time.Time { return at }
	var files []map[string][]byte
	for _, parallel := range []int{1, 8} {
		o := o
		o.Config.StateDir = filepath.Join(t.TempDir(), ".spackle")
		o.Config.Budget.Parallel = parallel
		fake := keyedProvider(plan, poolUsage)
		o.ProviderFactory = func(config.Model) (llm.Provider, error) {
			return llm.NewRedacting(slowProvider{Provider: fake, delay: time.Millisecond}), nil
		}
		res, err := Run(context.Background(), o)
		if err != nil {
			t.Fatal(err)
		}
		if res.Run.Outcome != ledger.OutcomeCompleted || len(res.Run.Findings) == 0 {
			t.Fatalf("parallel %d: outcome %s, %d findings", parallel, res.Run.Outcome, len(res.Run.Findings))
		}
		files = append(files, runFiles(t, res.RunDir))
	}
	serial, parallel := files[0], files[1]
	if len(serial) != len(parallel) || serial[ledger.FileName] == nil {
		t.Fatalf("files: serial %d, parallel %d", len(serial), len(parallel))
	}
	for name, want := range serial {
		if !bytes.Equal(parallel[name], want) {
			t.Errorf("%s differs between the serial and the parallel run", name)
		}
	}
}

// Eight workers cannot together pass the dollar cap by more than one model
// call each: a call starts only while the cap is not reached, and each
// investigation reserves its estimate before it starts.
func TestParallelRunKeepsTheDollarCap(t *testing.T) {
	_, plan := providerLeads(16)
	// Each call costs $0.01 at $1 per million input tokens.
	usage := llm.Usage{InputTokens: 10_000}
	fake := keyedProvider(plan, usage)
	fake.Remote = true
	o := poolOpts(t, 16, 5*time.Millisecond, fake)
	o.Config.Budget.Parallel = 8
	o.Config.Budget.USD = 0.10
	o.Config.Pricing = map[string]config.Price{"fake-model": {InputPerMTok: 1, OutputPerMTok: 1}}
	res, err := Run(context.Background(), o)
	if err != nil {
		t.Fatal(err)
	}
	const bound = 0.10 + 8*0.01 // the cap, and one $0.01 call per worker
	if spent := res.Run.Usage.CostUSD; spent > bound+1e-9 {
		t.Fatalf("spent $%.4f, the cap is $0.10 and the bound $%.2f", spent, bound)
	}
	if res.Run.Outcome != ledger.OutcomeBudgetExhausted || !Resumable(res.Run) {
		t.Fatalf("outcome = %s, resumable %v", res.Run.Outcome, Resumable(res.Run))
	}
}

// Ctrl-C stops every worker. The investigations that did not finish are
// listed for scan --resume, which takes them up.
func TestInterruptStopsEveryWorkerAndResumeContinues(t *testing.T) {
	_, plan := providerLeads(12)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var started atomic.Int64
	base := keyedProvider(plan, poolUsage)
	fake := llm.NewFake()
	fake.Handler = func(req llm.Request, n int) (llm.Response, error) {
		if stageOf(req) == "investigator" && started.Add(1) == 5 {
			cancel() // the operator presses Ctrl-C during the fifth investigation
			return llm.Response{}, context.Canceled
		}
		return base.Handler(req, n)
	}
	o := poolOpts(t, 12, 20*time.Millisecond, fake)
	o.Config.Budget.Parallel = 4
	begin := time.Now()
	res, err := Run(ctx, o)
	if err != nil {
		t.Fatalf("an interrupted run must still produce a result: %v", err)
	}
	if elapsed := time.Since(begin); elapsed > 5*time.Second {
		t.Fatalf("the run took %s to stop", elapsed)
	}
	if res.Run.Outcome != ledger.OutcomeInterrupted {
		t.Fatalf("outcome = %s", res.Run.Outcome)
	}
	if n := started.Load(); n >= 12 {
		t.Fatalf("%d investigations were started after the interrupt", n)
	}
	var notReached []string
	for _, s := range res.Run.Skipped {
		notReached = append(notReached, s.Intents...)
	}
	if len(notReached) == 0 {
		t.Fatalf("no investigation is listed as not reached: %+v", res.Run.Skipped)
	}
	if !strings.Contains(strings.Join(res.Run.Skipped[0].Skipped, "|"), notInvestigatedPrefix) {
		t.Fatalf("skipped = %q", res.Run.Skipped[0].Skipped)
	}

	fake2 := keyedProvider(plan, poolUsage)
	o2 := resumeOpts(o, fake2)
	o2.Resume = "latest"
	res2, err := Run(context.Background(), o2)
	if err != nil {
		t.Fatal(err)
	}
	investigated := 0
	for _, req := range fake2.Requests {
		switch stageOf(req) {
		case "planner":
			t.Fatal("the resumed run planned again")
		case "investigator":
			investigated++
		}
	}
	if investigated != len(notReached) || res2.Run.Outcome != ledger.OutcomeCompleted || Resumable(res2.Run) {
		t.Fatalf("resumed: %d investigations for %d not reached, outcome %s", investigated, len(notReached), res2.Run.Outcome)
	}
	open := 0
	for _, f := range res2.Run.Findings {
		if f.Status == finding.StatusOpen && f.Confidence.Level == finding.ConfidencePlausible {
			open++
		}
	}
	if open != 0 {
		t.Fatalf("%d leads are still uninvestigated after the resume: %v", open, briefFindings(res2.Run.Findings))
	}
}
