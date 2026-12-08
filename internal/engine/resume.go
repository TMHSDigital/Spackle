package engine

import (
	"context"
	"fmt"
	"strings"

	"github.com/TMHSDigital/spackle/internal/agent"
	"github.com/TMHSDigital/spackle/internal/finding"
	"github.com/TMHSDigital/spackle/internal/gitx"
	"github.com/TMHSDigital/spackle/internal/ledger"
	"github.com/TMHSDigital/spackle/internal/report"
	"github.com/TMHSDigital/spackle/internal/walk"
)

// notInvestigatedPrefix starts the budget skip entry of a planned
// investigation that a run did not reach. A budget skip names those
// investigations by id; for a ledger written before it did, a resumed run
// counts these entries to find where the earlier run stopped.
const notInvestigatedPrefix = "Not investigated: "

// resumeState is what a resumed scan takes from the run it continues.
type resumeState struct {
	runID string
	// intents are the investigations the earlier run planned and did not
	// reach, in plan order.
	intents []agent.Intent
	// handled holds the lead ids of the investigations it did reach, and of
	// the ones the runs before it reached when it was a resumed run itself.
	// Their outcome is in findings, so this run does not report them again
	// as leads nobody looked at.
	handled map[string]bool
	// findings are the earlier run's findings. They are carried into the
	// new report unless this run reaches its own conclusion about one.
	findings []finding.Finding
	// since and changed are the earlier run's diff base, so the resumed
	// run covers the same files. diffScope is its --diff-scope as stored
	// ("lines", or empty for whole files).
	since     string
	changed   bool
	diffScope string
}

// describeDiffBase names a diff base the way the scan flags give it.
func describeDiffBase(since string, changed bool) string {
	switch {
	case changed:
		return "a scan of uncommitted changes (--changed)"
	case since != "":
		return "a diff scan against " + since + " (--since " + since + ")"
	}
	return "a scan of the whole target"
}

// ResumeFlags returns the scan flags that resume a stored run with the same
// file set: --resume with its id, and its --since or --changed.
func ResumeFlags(run report.Run) string {
	flags := "--resume " + run.ID
	switch {
	case run.Changed:
		flags = "--changed " + flags
	case run.Since != "":
		flags = "--since " + run.Since + " " + flags
	}
	return flags
}

// loadResume reads the run a scan of root continues. It refuses a run that
// has nothing left to investigate, a run of another target, and, without
// force, a target whose commit changed since: the plan and the findings of
// the earlier run describe that code.
func loadResume(ctx context.Context, stateDir, id, root string, force bool) (*resumeState, error) {
	dir, err := ResolveRun(stateDir, id)
	if err != nil {
		return nil, fmt.Errorf("--resume: %w", err)
	}
	run, err := report.Load(dir)
	if err != nil {
		return nil, fmt.Errorf("--resume: %w", err)
	}
	events, err := ledger.Read(dir)
	if err != nil {
		return nil, fmt.Errorf("--resume: %w", err)
	}
	if run.Command != ledger.CommandScan || run.Mode != ledger.ModeAgentic {
		return nil, fmt.Errorf("--resume: run %s planned no investigations (it was a %s %s), so there is nothing to continue", run.ID, run.Mode, run.Command)
	}
	if run.Staged {
		return nil, fmt.Errorf("--resume: run %s scanned the staged changes (--staged), which change with every git add, so it cannot be resumed. Scan again with --staged", run.ID)
	}
	if run.TargetPath == "" || !walk.SameDir(run.TargetPath, root) {
		return nil, fmt.Errorf("--resume: run %s scanned %s, not %s. Resume it with the directory it scanned", run.ID, run.Target, root)
	}
	commit := ""
	if gitx.HasTracked(ctx, root) {
		commit, _ = gitx.HeadSHA(ctx, root)
	}
	if commit != run.Commit && !force {
		return nil, fmt.Errorf("--resume: the target is at commit %s and run %s scanned commit %s. Its plan and findings describe that code. Check out that commit, start a new scan, or pass --force to continue anyway",
			orNone(commit), run.ID, orNone(run.Commit))
	}

	var intents []agent.Intent
	// A run that was itself resumed wrote only the intents it went on
	// with. What the runs before it investigated is in its start event.
	var before []string
	for _, e := range events {
		if e.Type == ledger.TypeRunStart {
			var start ledger.RunStart
			if err := e.Decode(&start); err != nil {
				return nil, fmt.Errorf("--resume: %w", err)
			}
			before = start.HandledLeads
		}
		if e.Type != ledger.TypeIntent {
			continue
		}
		var it agent.Intent
		if err := e.Decode(&it); err != nil {
			return nil, fmt.Errorf("--resume: %w", err)
		}
		intents = append(intents, it)
	}
	left, done := notReached(run, intents)
	if len(left) == 0 {
		return nil, fmt.Errorf("--resume: run %s (%s) has no planned investigation left to continue. Start a new scan instead", run.ID, run.Outcome)
	}
	st := &resumeState{runID: run.ID, intents: left, handled: map[string]bool{}, findings: run.Findings, since: run.Since, changed: run.Changed, diffScope: run.DiffScope}
	for _, id := range before {
		st.handled[id] = true
	}
	for _, it := range done {
		for _, id := range it.LeadIDs {
			st.handled[id] = true
		}
	}
	return st, nil
}

// notReached splits a run's planned intents into the ones it did not reach
// and the ones it did, each in plan order. The budget skip names the ones
// not reached by id. A ledger written before it did has only the skip
// lines: a run stops at one point in its plan, so the investigations it
// did not reach are the last ones, as many as there are such lines.
func notReached(run report.Run, intents []agent.Intent) (left, done []agent.Intent) {
	ids := map[string]bool{}
	for _, skip := range run.Skipped {
		for _, id := range skip.Intents {
			ids[id] = true
		}
		// Investigations that failed on a provider error are retried.
		for _, id := range skip.Failed {
			ids[id] = true
		}
	}
	if len(ids) > 0 {
		for _, it := range intents {
			if ids[it.ID] {
				left = append(left, it)
			} else {
				done = append(done, it)
			}
		}
		return left, done
	}
	n := min(skippedLines(run), len(intents))
	return intents[len(intents)-n:], intents[:len(intents)-n]
}

// skippedLines counts the budget skip lines of planned investigations a
// run did not reach.
func skippedLines(run report.Run) int {
	n := 0
	for _, skip := range run.Skipped {
		for _, s := range skip.Skipped {
			if strings.HasPrefix(s, notInvestigatedPrefix) {
				n++
			}
		}
	}
	return n
}

// Resumable reports whether scan --resume can continue a stored run: it
// stopped on its budget or on provider failures with planned
// investigations it did not reach, or an investigation of it failed on a
// provider error and can be retried.
func Resumable(run report.Run) bool {
	if run.Command != ledger.CommandScan || run.Mode != ledger.ModeAgentic || run.Staged {
		return false
	}
	for _, skip := range run.Skipped {
		if len(skip.Failed) > 0 {
			return true
		}
	}
	if run.Outcome != ledger.OutcomeBudgetExhausted && run.Outcome != ledger.OutcomeProviderFailed {
		return false
	}
	for _, skip := range run.Skipped {
		if len(skip.Intents) > 0 {
			return true
		}
	}
	return skippedLines(run) > 0
}

// ProviderFailures returns how many investigations of a stored run failed
// on a provider error and can be retried with scan --resume.
func ProviderFailures(run report.Run) int {
	n := 0
	for _, skip := range run.Skipped {
		n += len(skip.Failed)
	}
	return n
}

func orNone(commit string) string {
	if commit == "" {
		return "(none)"
	}
	return commit
}
