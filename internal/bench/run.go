package bench

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/TMHSDigital/spackle/internal/budget"
	"github.com/TMHSDigital/spackle/internal/config"
	"github.com/TMHSDigital/spackle/internal/engine"
	"github.com/TMHSDigital/spackle/internal/version"
)

// minFixtureUSD is the smallest spend cap handed to one fixture. The engine
// reads a zero cap as "use the default", which would lift the limit exactly
// when the benchmark has almost none left.
const minFixtureUSD = 0.01

// Options configure a benchmark run.
type Options struct {
	CorpusDir string
	Config    config.Config
	Version   string
	Now       func() time.Time
	Progress  io.Writer
	// Scan runs one fixture; nil means engine.Run. Tests inject a fake.
	// With Jobs above 1 it is called from several goroutines at once.
	Scan func(ctx context.Context, o engine.Options) (engine.Result, error)
	// Jobs is how many fixtures are scanned at once. Zero or one scans
	// them one after another.
	Jobs int
}

// MaxJobs is the most fixtures Run scans at once.
const MaxJobs = 16

// outcome is what one fixture scan sends back to the dispatcher.
type outcome struct {
	i       int
	reserve float64
	out     engine.Result
	err     error
}

// Run scans every fixture in the corpus and scores the findings.
//
// A fixture whose scan fails is recorded with its Error. Its own row counts
// its truth entries as false negatives, and the totals leave the fixture out
// of every figure (see Totals.FailedFixtures), so the rows of a results file
// with a failed fixture do not add up to its totals. The run stops early, returning what was done with
// a Note, when the context is cancelled, when a scan is refused for a reason
// that would repeat for every fixture, or when the cumulative model spend
// reaches Config.Budget.USD. Callers can tell a stopped run from a complete
// one by comparing len(Fixtures) with Corpus.Fixtures.
//
// Up to Options.Jobs fixtures are scanned at once. The results do not depend
// on it: fixtures are scored on their own and kept in corpus order, and the
// totals are computed at the end. Progress lines are written as fixtures
// finish, numbered by how many have finished. Each running fixture holds a
// reservation from the dollar cap (an equal share of what is free, and never
// less than minFixtureUSD) that is settled with its reported spend when it
// ends, so the spend of the whole run exceeds the cap by at most
// minFixtureUSD per job, besides what a fixture overruns its own budget by.
func Run(ctx context.Context, opts Options) (Results, error) {
	corpus, err := LoadCorpus(opts.CorpusDir)
	if err != nil {
		return Results{}, err
	}
	if len(corpus) == 0 {
		return Results{}, fmt.Errorf("benchmark corpus %s has no fixtures: pass --corpus with the directory that holds them (bench/corpus in the Spackle repository)", opts.CorpusDir)
	}
	scan := opts.Scan
	if scan == nil {
		scan = engine.Run
	}
	now := opts.Now
	if now == nil {
		now = time.Now
	}

	// Benchmark scans must not mix with the operator's own runs or reuse a
	// stale map cache, so they get a state directory of their own.
	state, err := os.MkdirTemp("", "spackle-bench-")
	if err != nil {
		return Results{}, fmt.Errorf("create a temporary state directory for the benchmark: %w", err)
	}
	defer func() { _ = os.RemoveAll(state) }()

	agentic := opts.Config.Model.Configured()
	res := Results{
		Schema: Schema, Date: now().UTC().Format("2006-01-02"), Version: opts.Version,
		Mode: ModeDeterministic, Model: "none",
		Corpus: corpusInfo(corpus), Fixtures: []FixtureScore{},
	}
	if version.Commit != "" && version.Commit != "none" {
		res.Commit = version.Commit
	}
	if agentic {
		res.Mode, res.Provider, res.Model = ModeAgentic, opts.Config.Model.Provider, opts.Config.Model.Model
	}

	jobs := min(max(opts.Jobs, 1), MaxJobs, len(corpus))
	limit := opts.Config.Budget.USD
	// spent is what finished fixtures reported; reserved is what the
	// running ones may still spend. Only this goroutine touches either.
	var spent, reserved float64
	scored := make([]*FixtureScore, len(corpus))
	spends := make([]spend, len(corpus))
	stopReason := ""
	unknownSpend := false
	ids := map[string]bool{}

	// runCtx stops the scans still running when one is refused for a
	// reason that would repeat for every fixture.
	runCtx, cancelRun := context.WithCancel(ctx)
	defer cancelRun()
	done := make(chan outcome)
	next, running, finished := 0, 0, 0

	for {
		for stopReason == "" && next < len(corpus) && running < jobs {
			if ctx.Err() != nil {
				stopReason = "the run was cancelled"
				break
			}
			t := corpus[next]
			cfg := opts.Config
			cfg.StateDir = filepath.Join(state, t.Fixture)
			cfg.Output.Dir = ""
			// A fixture is not a repository anyone wants a pull request for,
			// whatever the configuration says.
			cfg.Fix.PR = false
			// Every fixture is a separate engine run with its own budget
			// object, so the benchmark-wide cap has to be enforced here.
			var reserve float64
			if limit > 0 {
				free := limit - spent - reserved
				if free <= 0 {
					if running == 0 {
						stopReason = fmt.Sprintf("model spend reached the cap of $%.2f", limit)
					}
					// Otherwise wait: a running fixture may hand part of
					// its reservation back when it ends.
					break
				}
				// An equal share for each job that is free to start a
				// fixture now. With one job that is all that is left.
				reserve = max(free/float64(min(jobs-running, len(corpus)-next)), minFixtureUSD)
				cfg.Budget.USD = reserve
				reserved += reserve
			}
			// Fixtures in one git repository each get a fix branch named
			// after their run, so no two may share a run id, even when
			// they start in the same second.
			runID, err := uniqueRunID(cfg.StateDir, ids)
			if err != nil {
				cancelRun()
				for ; running > 0; running-- {
					<-done
				}
				return Results{}, err
			}
			go func(i int, o engine.Options, reserve float64) {
				out, err := scan(runCtx, o)
				done <- outcome{i: i, reserve: reserve, out: out, err: err}
			}(next, engine.Options{Target: filepath.Join(opts.CorpusDir, t.Fixture), Config: cfg, RunID: runID}, reserve)
			next++
			running++
		}
		if running == 0 {
			break
		}

		o := <-done
		running--
		reserved -= o.reserve
		if running == 0 {
			reserved = 0 // no rounding residue: one job matches a serial run exactly
		}
		t := corpus[o.i]
		if o.err != nil {
			if ctx.Err() != nil {
				stopReason = cmp.Or(stopReason, "the run was cancelled")
				continue
			}
			if runCtx.Err() != nil {
				// Stopped because another fixture was refused.
				continue
			}
			msg := scrub(o.err.Error(), state)
			// With a model configured, a refusal comes from the provider
			// setup or the budget, not from the fixture, and would repeat
			// identically for every remaining fixture.
			if errors.Is(o.err, budget.ErrExhausted) || (agentic && errors.Is(o.err, engine.ErrRefused)) {
				stopReason = cmp.Or(stopReason, "the scan of "+t.Fixture+" was refused ("+msg+")")
				cancelRun()
				continue
			}
			fs := Score(t, nil)
			fs.Error = msg
			scored[o.i] = &fs
			// A failed agentic scan may have called the model before it
			// failed, and that spend is not reported back.
			spends[o.i] = spend{costKnown: !agentic}
			unknownSpend = unknownSpend || agentic
		} else {
			reported := make([]Reported, 0, len(o.out.Run.Findings))
			for _, f := range o.out.Run.Findings {
				reported = append(reported, FromFinding(f))
			}
			fs := Score(t, reported)
			u := o.out.Run.Usage
			scored[o.i] = &fs
			spends[o.i] = spend{costUSD: u.CostUSD, costKnown: u.CostKnown, inputTokens: u.InputTokens, outputTokens: u.OutputTokens, estimated: u.Estimated}
			spent += u.CostUSD
		}
		finished++
		progress(opts.Progress, finished, len(corpus), *scored[o.i])
	}

	// Keep the fixtures that were scored, in corpus order, so the results
	// do not depend on the order the scans finished in.
	var kept []spend
	for i, fs := range scored {
		if fs != nil {
			res.Fixtures = append(res.Fixtures, *fs)
			kept = append(kept, spends[i])
		}
	}
	if unknownSpend {
		res.Notes = append(res.Notes, "At least one fixture scan failed after a model was configured. Its model spend is not known, so the run's cost is reported as unknown.")
	}
	if stopReason != "" {
		res.Notes = append(res.Notes, fmt.Sprintf("Stopped after %d of %d fixtures: %s. The totals cover only the fixtures that were scanned.", len(res.Fixtures), len(corpus), stopReason))
	}

	res.Totals = total(res.Fixtures, kept)
	res.ByLanguage = split(res.Fixtures, kept, func(s FixtureScore) string { return s.Language })
	res.ByDifficulty = split(res.Fixtures, kept, func(s FixtureScore) string { return s.Difficulty })
	return res, nil
}

// uniqueRunID returns a run id for a fixture that no other fixture of this
// benchmark was given. Each fixture has a state directory of its own, so the
// sequence number in the id cannot tell them apart; the random part can, and
// a repeat is drawn again.
func uniqueRunID(stateDir string, issued map[string]bool) (string, error) {
	for range 64 {
		id, err := engine.NewRunID(stateDir, time.Now())
		if err != nil {
			return "", err
		}
		if !issued[id] {
			issued[id] = true
			return id, nil
		}
	}
	return "", errors.New("could not draw a run id no other fixture of this benchmark has")
}

// scrub removes the temporary state directory from an error message. Results
// files are committed, and the path would leak the operator's user name.
func scrub(msg, state string) string {
	msg = strings.ReplaceAll(msg, state, "<state>")
	return strings.ReplaceAll(msg, filepath.ToSlash(state), "<state>")
}

func progress(w io.Writer, n, of int, fs FixtureScore) {
	if w == nil {
		return
	}
	if fs.Error != "" {
		fmt.Fprintf(w, "[%d/%d] %s: scan failed: %s\n", n, of, fs.Fixture, fs.Error)
		return
	}
	fmt.Fprintf(w, "[%d/%d] %s: %d true positive, %d false positive, %d missed\n", n, of, fs.Fixture, fs.TruePositives, fs.FalsePositives, fs.FalseNegatives)
}
