package bench

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/TMHSDigital/spackle/internal/config"
	"github.com/TMHSDigital/spackle/internal/engine"
	"github.com/TMHSDigital/spackle/internal/finding"
	"github.com/TMHSDigital/spackle/internal/report"
)

// wideCorpus has n fixtures named fx-00, fx-01, ...; every third is a decoy
// and the others plant one flaw on line 10.
func wideCorpus(t *testing.T, n int) string {
	t.Helper()
	corpus := t.TempDir()
	for i := range n {
		name := fmt.Sprintf("fx-%02d", i)
		if i%3 == 2 {
			writeFixture(t, corpus, name, truthJSON(name, "python", "easy"))
			continue
		}
		writeFixture(t, corpus, name, truthJSON(name, "python", "hard", vulnJSON("xss", 10)))
	}
	return corpus
}

// fixtureIndex reads the number back out of a fixture's name.
func fixtureIndex(o engine.Options) int {
	var i int
	_, _ = fmt.Sscanf(filepath.Base(o.Target), "fx-%d", &i)
	return i
}

// scripted answers every fixture the same way whatever order the scans run
// in, and makes the later fixtures finish first, so a run with several jobs
// completes them out of order.
func scripted(n int, unit time.Duration) func(context.Context, engine.Options) (engine.Result, error) {
	return func(ctx context.Context, o engine.Options) (engine.Result, error) {
		i := fixtureIndex(o)
		select {
		case <-time.After(time.Duration(n-i) * unit):
		case <-ctx.Done():
			return engine.Result{}, ctx.Err()
		}
		if i%5 == 4 {
			return engine.Result{}, fmt.Errorf("scan of fixture %d broke", i)
		}
		var fs []finding.Finding
		if i%2 == 0 {
			fs = append(fs, found("xss", 10))
		} else {
			fs = append(fs, found("sql-injection", 40))
		}
		return engine.Result{Run: report.Run{Findings: fs, Usage: report.Usage{CostUSD: float64(i) / 100, CostKnown: true, InputTokens: 100 * i, OutputTokens: i}}}, nil
	}
}

// Several jobs scan fixtures at the same time. The test counts how many
// scans are in flight at once rather than comparing wall times, which a
// loaded CI runner (Windows with the race detector) can make fail.
func TestRunJobsIsFaster(t *testing.T) {
	corpus := wideCorpus(t, 12)
	peak := func(jobs int) int32 {
		var inFlight, most atomic.Int32
		scan := func(ctx context.Context, _ engine.Options) (engine.Result, error) {
			n := inFlight.Add(1)
			for {
				m := most.Load()
				if n <= m || most.CompareAndSwap(m, n) {
					break
				}
			}
			select {
			case <-time.After(30 * time.Millisecond):
			case <-ctx.Done():
			}
			inFlight.Add(-1)
			return engine.Result{}, nil
		}
		res, err := Run(context.Background(), Options{CorpusDir: corpus, Config: config.Default(), Jobs: jobs, Scan: scan})
		if err != nil {
			t.Fatal(err)
		}
		if len(res.Fixtures) != 12 {
			t.Fatalf("jobs %d scored %d fixtures", jobs, len(res.Fixtures))
		}
		return most.Load()
	}
	if got := peak(1); got != 1 {
		t.Fatalf("1 job ran %d scans at once", got)
	}
	if got := peak(4); got < 2 || got > 4 {
		t.Fatalf("4 jobs ran at most %d scans at once, want 2 to 4", got)
	}
}

func TestRunJobsWritesTheSameResults(t *testing.T) {
	corpus := wideCorpus(t, 12)
	cfg := config.Default()
	cfg.Model = config.Model{Provider: config.ProviderOllama, Model: "test-model"}
	write := func(jobs int) ([]byte, string) {
		var progress bytes.Buffer
		scan := scripted(12, 5*time.Millisecond)
		if jobs > 1 {
			// fx-00 finishes only after another fixture has, so with
			// several jobs a later fixture is first by construction, not
			// by sleep lengths a loaded machine can upset.
			later := make(chan struct{})
			var once sync.Once
			inner := scan
			scan = func(ctx context.Context, o engine.Options) (engine.Result, error) {
				if fixtureIndex(o) == 0 {
					select {
					case <-later:
					case <-ctx.Done():
						return engine.Result{}, ctx.Err()
					}
					return inner(ctx, o)
				}
				res, err := inner(ctx, o)
				once.Do(func() { close(later) })
				return res, err
			}
		}
		res, err := Run(context.Background(), Options{
			CorpusDir: corpus, Config: cfg, Version: "v9", Now: fixedNow, Progress: &progress,
			Jobs: jobs, Scan: scan,
		})
		if err != nil {
			t.Fatal(err)
		}
		path, err := Write(t.TempDir(), res, false)
		if err != nil {
			t.Fatal(err)
		}
		b, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		return b, progress.String()
	}
	serial, serialProgress := write(1)
	parallel, parallelProgress := write(4)
	if !bytes.Equal(serial, parallel) {
		t.Fatalf("results differ between 1 and 4 jobs:\n--- 1 job\n%s\n--- 4 jobs\n%s", serial, parallel)
	}
	if !strings.Contains(string(serial), "fx-11") || !strings.Contains(string(serial), "broke") {
		t.Fatalf("the fake did not reach every fixture:\n%s", serial)
	}
	// Progress lines are whole, one per fixture, and numbered in the order
	// fixtures finished.
	for name, p := range map[string]string{"serial": serialProgress, "parallel": parallelProgress} {
		lines := strings.Split(strings.TrimSuffix(p, "\n"), "\n")
		if len(lines) != 12 {
			t.Fatalf("%s: %d progress lines:\n%s", name, len(lines), p)
		}
		for n, l := range lines {
			if !strings.HasPrefix(l, fmt.Sprintf("[%d/12] fx-", n+1)) {
				t.Errorf("%s: line %d is %q", name, n+1, l)
			}
		}
	}
	if !strings.HasPrefix(serialProgress, "[1/12] fx-00:") || strings.HasPrefix(parallelProgress, "[1/12] fx-00:") {
		t.Errorf("with 4 jobs a later fixture should finish first:\nserial:\n%s\nparallel:\n%s", serialProgress, parallelProgress)
	}
}

// The benchmark-wide dollar cap holds with many fixtures running at once:
// what was spent plus what the running fixtures may still spend never
// exceeds the cap by more than the minimum fixture budget per job.
func TestRunJobsHoldsTheSpendCap(t *testing.T) {
	const jobs, limit = 8, 1.0
	corpus := wideCorpus(t, 32)
	cfg := config.Default()
	cfg.Model = config.Model{Provider: config.ProviderOllama, Model: "m"}
	cfg.Budget.USD = limit
	var mu sync.Mutex
	var running, peak int
	var inFlight, spent, worst float64
	scan := func(_ context.Context, o engine.Options) (engine.Result, error) {
		give := o.Config.Budget.USD
		mu.Lock()
		running++
		peak = max(peak, running)
		inFlight += give
		worst = max(worst, spent+inFlight)
		mu.Unlock()
		time.Sleep(10 * time.Millisecond)
		// Half the fixtures leave part of their budget unspent, so it goes
		// back to the pool in small pieces.
		cost := give
		if fixtureIndex(o)%2 == 1 {
			cost /= 3
		}
		mu.Lock()
		running--
		inFlight -= give
		spent += cost
		mu.Unlock()
		return engine.Result{Run: report.Run{Usage: report.Usage{CostUSD: cost, CostKnown: true}}}, nil
	}
	res, err := Run(context.Background(), Options{CorpusDir: corpus, Config: cfg, Jobs: jobs, Scan: scan})
	if err != nil {
		t.Fatal(err)
	}
	bound := limit + jobs*minFixtureUSD
	if res.Totals.CostUSD > bound+1e-9 || worst > bound+1e-9 {
		t.Fatalf("spent $%.4f, at worst $%.4f was committed; the bound is $%.2f", res.Totals.CostUSD, worst, bound)
	}
	if peak < 2 {
		t.Fatalf("at most %d fixture ran at once", peak)
	}
}

func TestRunJobsStopsOnCancel(t *testing.T) {
	corpus := wideCorpus(t, 12)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var started, active atomic.Int32
	scan := func(c context.Context, _ engine.Options) (engine.Result, error) {
		active.Add(1)
		defer active.Add(-1)
		if started.Add(1) == 4 {
			cancel()
		}
		<-c.Done()
		return engine.Result{}, c.Err()
	}
	res, err := Run(ctx, Options{CorpusDir: corpus, Config: config.Default(), Jobs: 4, Scan: scan})
	if err != nil {
		t.Fatal(err)
	}
	if n := active.Load(); n != 0 {
		t.Fatalf("%d scans were still running when Run returned", n)
	}
	if n := started.Load(); n != 4 {
		t.Fatalf("%d scans started; none should start after the cancel", n)
	}
	if len(res.Fixtures) != 0 || len(res.Notes) != 1 || !strings.Contains(res.Notes[0], "Stopped after 0 of 12") || !strings.Contains(res.Notes[0], "cancelled") {
		t.Fatalf("fixtures %d, notes %v", len(res.Fixtures), res.Notes)
	}
}

// A refusal that would repeat for every fixture stops the scans already
// running too, and none of them is recorded as a failure.
func TestRunJobsStopsEveryScanWhenRefused(t *testing.T) {
	corpus := wideCorpus(t, 12)
	cfg := config.Default()
	cfg.Model = config.Model{Provider: config.ProviderAnthropic, Model: "m"}
	var started atomic.Int32
	scan := func(c context.Context, o engine.Options) (engine.Result, error) {
		started.Add(1)
		if fixtureIndex(o) == 1 {
			return engine.Result{}, fmt.Errorf("%w: no API key", engine.ErrRefused)
		}
		<-c.Done()
		return engine.Result{}, c.Err()
	}
	res, err := Run(context.Background(), Options{CorpusDir: corpus, Config: cfg, Jobs: 3, Scan: scan})
	if err != nil {
		t.Fatal(err)
	}
	if n := started.Load(); n > 3 {
		t.Fatalf("%d scans started after the refusal", n)
	}
	if len(res.Fixtures) != 0 || len(res.Notes) != 1 || !strings.Contains(res.Notes[0], "no API key") {
		t.Fatalf("fixtures %+v, notes %v", res.Fixtures, res.Notes)
	}
}

// Fixtures in one git repository each get a fix branch named after their
// run, so the run ids handed out must differ even when the scans start in
// the same second.
func TestRunJobsGivesEveryFixtureItsOwnRunID(t *testing.T) {
	corpus := wideCorpus(t, 32)
	var mu sync.Mutex
	ids, states := map[string]bool{}, map[string]bool{}
	scan := func(_ context.Context, o engine.Options) (engine.Result, error) {
		mu.Lock()
		defer mu.Unlock()
		ids[o.RunID] = true
		states[o.Config.StateDir] = true
		return engine.Result{}, nil
	}
	if _, err := Run(context.Background(), Options{CorpusDir: corpus, Config: config.Default(), Jobs: 16, Scan: scan}); err != nil {
		t.Fatal(err)
	}
	if len(ids) != 32 || ids[""] || len(states) != 32 {
		t.Fatalf("%d distinct run ids and %d state directories for 32 fixtures", len(ids), len(states))
	}
}

// The real engine with no model gives the same results file whether the
// fixtures are scanned one at a time or together, and runs clean under the
// race detector.
func TestRunJobsRealEngineMatchesSerial(t *testing.T) {
	corpus := tempCorpus(t)
	write := func(jobs int) []byte {
		res, err := Run(context.Background(), Options{CorpusDir: corpus, Config: config.Default(), Version: "test", Now: fixedNow, Jobs: jobs})
		if err != nil {
			t.Fatal(err)
		}
		for _, fs := range res.Fixtures {
			if fs.Error != "" {
				t.Fatalf("jobs %d: %s: %s", jobs, fs.Fixture, fs.Error)
			}
		}
		path, err := Write(t.TempDir(), res, false)
		if err != nil {
			t.Fatal(err)
		}
		b, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	if serial, parallel := write(1), write(3); !bytes.Equal(serial, parallel) {
		t.Fatalf("results differ:\n--- 1 job\n%s\n--- 3 jobs\n%s", serial, parallel)
	}
}
