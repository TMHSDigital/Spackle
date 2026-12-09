package engine

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/TMHSDigital/spackle/internal/agent"
	"github.com/TMHSDigital/spackle/internal/budget"
	"github.com/TMHSDigital/spackle/internal/config"
	"github.com/TMHSDigital/spackle/internal/finding"
	"github.com/TMHSDigital/spackle/internal/ledger"
	"github.com/TMHSDigital/spackle/internal/textx"
)

// investigation is one planned investigation. A worker runs it with a
// ledger buffer and a state of its own; commit then writes both into the
// run, in plan order. The ledger, the findings and the reports are then the
// same as when the investigations run one after another.
type investigation struct {
	n, of int // its place in the plan, from 1, and the plan's length
	it    agent.Intent
	seq   int64 // the ledger event of the intent
	// started is false for an investigation that was not begun.
	started bool
	buf     *ledger.Writer
	st      *agenticState
	step    nextStep
	// providerErr is the provider failure the investigation ended on.
	providerErr error
	// found is the finished finding, written to the ledger at commit.
	found *finding.Finding
	// fix is the accepted fix for the fix branch, or nil.
	fix *acceptedFix
	// err is a ledger write that failed.
	err error
}

// workers is how many investigations run at once.
func (r *runner) workers() int {
	return min(max(r.cfg.Budget.Parallel, 1), config.MaxParallel)
}

// investigateAll runs the planned investigations in a pool of r.workers()
// and commits each one, in plan order, as soon as it and every one before
// it have finished.
//
// Each investigation reserves its estimate in the budget before it starts
// and gives it back when it ends, so the workers cannot all start on the
// same remaining budget. A reservation that does not fit while others are
// running is tried again as they finish; with nothing running, it ends the
// run as the budget check of a serial run does.
//
// A stop decided at commit (a cap, an interrupt, three provider failures in
// a row) cancels the investigations still running; each one cut short is
// listed as not investigated, so scan --resume takes it up. With one worker
// the next investigation starts only after the one before it is committed,
// so nothing starts after a stop, exactly as in the serial loop. With more,
// a worker frees its place when it finishes, so one slow investigation does
// not hold back the rest.
func (r *runner) investigateAll(ctx context.Context, st *agenticState, sg agenticStages, planned []*investigation, estUSD float64) error {
	workers := r.workers()
	pool, stop := context.WithCancel(ctx)
	defer stop()

	done := make([]chan *investigation, len(planned))
	for i := range done {
		done[i] = make(chan *investigation, 1)
	}
	places := make(chan struct{}, workers)
	for range workers {
		places <- struct{}{}
	}
	// finished is signalled each time a worker ends, for a reservation
	// that waits for budget to be given back.
	finished := make(chan struct{}, len(planned))
	var running atomic.Int64
	var wg sync.WaitGroup

	wg.Add(1)
	go func() {
		defer wg.Done()
		for i, inv := range planned {
			inv.st = newAgenticState()
			select {
			case <-places:
			case <-pool.Done():
			}
			if pool.Err() != nil {
				inv.st.interrupted = ctx.Err() != nil
				done[i] <- inv
				continue
			}
			hold, berr := r.reserve(pool, &running, finished, estUSD)
			if berr != nil {
				inv.st.exhaust(berr.Error())
				done[i] <- inv
				for j := i + 1; j < len(planned); j++ {
					planned[j].st = newAgenticState()
					done[j] <- planned[j]
				}
				return
			}
			r.say("Investigating %d/%d: %s", inv.n, inv.of, inv.it.Title)
			running.Add(1)
			wg.Add(1)
			go func() {
				defer wg.Done()
				r.runInvestigation(pool, ctx, sg, inv)
				hold.Release()
				running.Add(-1)
				finished <- struct{}{}
				if workers > 1 {
					places <- struct{}{}
				}
				done[i] <- inv
			}()
		}
	}()

	var failed error
	for i := range planned {
		inv := <-done[i]
		if failed != nil {
			continue
		}
		halt, err := r.commit(st, inv)
		if err != nil {
			failed = err
		}
		if halt || err != nil {
			stop()
		}
		if workers == 1 && inv.started {
			places <- struct{}{}
		}
	}
	wg.Wait()
	return failed
}

// reserve holds the estimate of one investigation in the budget. When it
// does not fit while other investigations run, it waits for one of them to
// end and tries again; their actual spend may leave room for it.
func (r *runner) reserve(pool context.Context, running *atomic.Int64, finished <-chan struct{}, estUSD float64) (*budget.Reservation, error) {
	for {
		others := running.Load()
		hold, err := r.budget.Reserve(estInputPerIntent/2, estUSD)
		if err == nil || others == 0 {
			return hold, err
		}
		select {
		case <-finished:
		case <-pool.Done():
			return nil, err
		}
	}
}

// runInvestigation runs one investigation on its own ledger buffer. pool
// is the context the pool cancels to stop; ctx is the run's, which only
// the operator cancels.
func (r *runner) runInvestigation(pool, ctx context.Context, sg agenticStages, inv *investigation) {
	inv.started = true
	inv.buf = r.led.Buffer()
	inv.step, inv.err = r.investigateOne(pool, inv, sg.writingTo(inv.buf))
	if inv.st.interrupted && ctx.Err() == nil {
		// The pool stopped it after a stop elsewhere; the operator did
		// not interrupt the run.
		inv.st.interrupted = false
	}
}

// commit writes one investigation into the run: its ledger events, then
// what it found. It reports whether the run stops after it.
func (r *runner) commit(st *agenticState, inv *investigation) (halt bool, err error) {
	if inv.buf != nil {
		if err := r.led.Commit(inv.buf); err != nil {
			return true, err
		}
	}
	if inv.err != nil {
		return true, inv.err
	}
	local := inv.st
	if local.capNote != "" {
		st.capNote, st.outcome = local.capNote, local.outcome
	}
	st.skipped = append(st.skipped, local.skipped...)
	st.interrupted = st.interrupted || local.interrupted
	if !inv.started || inv.step == stopBefore {
		// It was not begun, or it did not finish: it is listed as not
		// investigated, for scan --resume.
		st.skipped = append(st.skipped, fmt.Sprintf(notInvestigatedPrefix+"%s (%s)", inv.it.Title, strings.Join(inv.it.Files, ", ")))
		st.notReached = append(st.notReached, inv.it.ID)
		return true, nil
	}
	for id, fate := range local.fates {
		st.fates[id] = fate
	}
	for id, seq := range local.parent {
		st.parent[id] = seq
	}
	st.findings = append(st.findings, local.findings...)
	if inv.found != nil {
		if err := r.persist(inv.seq, *inv.found); err != nil {
			return true, err
		}
	}
	if inv.fix != nil {
		r.lab.fixes = append(r.lab.fixes, *inv.fix)
	}
	if inv.providerErr == nil {
		st.failStreak = 0
		return inv.step == stopAfter, nil
	}
	// The provider, not the investigation, failed: scan --resume can
	// retry it. Several in a row mean the rest would fail too.
	it := inv.it
	st.failed = append(st.failed, it.ID)
	st.failedLines = append(st.failedLines, fmt.Sprintf(failedPrefix+"%s (%s)", it.Title, strings.Join(it.Files, ", ")))
	st.failStreak++
	// Equal, not at least: an investigation that was already running when
	// the run stopped and failed the same way does not stop it again.
	if st.failStreak == maxProviderFailures {
		st.capNote = fmt.Sprintf("provider: %d investigations in a row failed on a provider error, the last with: %s", st.failStreak, textx.Clip(inv.providerErr.Error(), 200))
		st.outcome = ledger.OutcomeProviderFailed
		r.say("The model provider failed on %d investigations in a row: stopping", st.failStreak)
		return true, nil
	}
	return inv.step == stopAfter, nil
}
