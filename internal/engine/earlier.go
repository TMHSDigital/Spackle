package engine

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/TMHSDigital/spackle/internal/finding"
	"github.com/TMHSDigital/spackle/internal/ledger"
	"github.com/TMHSDigital/spackle/internal/redact"
	"github.com/TMHSDigital/spackle/internal/report"
	"github.com/TMHSDigital/spackle/internal/seed"
	"github.com/TMHSDigital/spackle/internal/textx"
	"github.com/TMHSDigital/spackle/internal/walk"
)

// Earlier decisions (#236). A scan of a directory reads the dismissals of
// the last few runs of the same directory from the state directory, and
// the operator's baseline file is loaded anyway. Both are matched on the
// finding fingerprint, which hashes the text of the flagged lines, so a
// decision never carries over to code that changed. They affect ranking
// and the reviewer's context only: never a budget, the scope or a tool.
const (
	// maxEarlierRuns is how many earlier runs of the same target are used.
	maxEarlierRuns = 5
	// maxRunsInspected bounds how many run directories are read to find
	// them, newest first.
	maxRunsInspected = 50
	// maxEarlierDecisions bounds how many dismissals are kept.
	maxEarlierDecisions = 500
	// maxCarriedListed bounds how many carried leads the run note names.
	maxCarriedListed = 20
	// carriedPrefix starts the dismissal reason of a lead carried from an
	// earlier run. Such a dismissal is not carried again: a decision lasts
	// as long as the run that made it is among the last maxEarlierRuns.
	carriedPrefix = "Carried from run "
)

// earlierDismissal is a dismissal an earlier run made by investigating or
// reviewing a lead.
type earlierDismissal struct {
	runID  string
	reason string
}

// loadEarlierDismissals returns the dismissals of the most recent earlier
// agentic scans of root, by finding fingerprint, the newest decision for
// each. runID is the run being made, which is skipped. Runs that cannot be
// read, scans of another target, and runs that failed or never ended are
// skipped too. A state directory that CheckStateDir refuses gives none.
func loadEarlierDismissals(stateDir, root, runID string) map[string]earlierDismissal {
	if CheckStateDir(stateDir) != nil {
		return nil
	}
	entries, err := os.ReadDir(RunsDir(stateDir))
	if err != nil {
		return nil
	}
	var names []string
	for _, e := range entries {
		if e.IsDir() && e.Name() != runID {
			names = append(names, e.Name())
		}
	}
	out := map[string]earlierDismissal{}
	used, inspected := 0, 0
	// Run ids start with their UTC start time, so the last name is the
	// newest run.
	for i := len(names) - 1; i >= 0 && used < maxEarlierRuns && inspected < maxRunsInspected; i-- {
		inspected++
		run, err := report.Load(filepath.Join(RunsDir(stateDir), names[i]))
		if err != nil || run.Command != ledger.CommandScan || run.Mode != ledger.ModeAgentic ||
			run.TargetPath == "" || !walk.SameDir(run.TargetPath, root) ||
			run.Outcome == ledger.OutcomeFailed || run.Outcome == ledger.OutcomeIncomplete {
			continue
		}
		used++
		for _, f := range run.Findings {
			reason := strings.TrimSpace(f.DismissReason)
			if f.Status != finding.StatusDismissed || f.Fingerprint == "" || reason == "" || strings.HasPrefix(reason, carriedPrefix) {
				continue
			}
			if _, seen := out[f.Fingerprint]; seen {
				continue
			}
			if len(out) >= maxEarlierDecisions {
				return out
			}
			// Each form of the fingerprint finds the dismissal, so a run
			// stored before 0.4.1 still carries it.
			for _, fp := range f.Fingerprints() {
				if _, seen := out[fp]; !seen {
					out[fp] = earlierDismissal{runID: run.ID, reason: reason}
				}
			}
		}
	}
	return out
}

// carryEarlier loads the dismissals of earlier runs of root and finds the
// leads whose code one of them dismissed. Those leads are left out of
// planning and reported as carried. It returns the run note that lists
// them, or "".
func (r *runner) carryEarlier(root string, leads []seed.Lead) string {
	r.earlier = loadEarlierDismissals(r.cfg.StateDir, root, r.runID)
	if len(r.earlier) == 0 {
		return ""
	}
	var lines []string
	for _, l := range leads {
		if l.Source == seed.HistorySource || l.File == "" {
			continue
		}
		f := FromLead(l, "")
		r.fingerprint(&f)
		d, ok := r.dismissalFor(f)
		if !ok {
			continue
		}
		if r.carried == nil {
			r.carried = map[string]earlierDismissal{}
		}
		r.carried[l.ID] = d
		lines = append(lines, fmt.Sprintf("%s (%s:%d), dismissed in run %s: %s", l.Title, l.File, l.Line, d.runID, textx.Clip(d.reason, 160)))
	}
	if len(lines) == 0 {
		return ""
	}
	listed := lines
	if len(listed) > maxCarriedListed {
		listed = append(listed[:maxCarriedListed:maxCarriedListed], fmt.Sprintf("and %d more", len(lines)-maxCarriedListed))
	}
	note := fmt.Sprintf("%d leads were left out of planning, because an earlier run of this target dismissed them and the code at their location is unchanged. They are reported as dismissed, carried from that run, and were not investigated again: %s.",
		len(lines), strings.Join(listed, "; "))
	note, _ = redact.Apply(note)
	return note
}

// carriedFinding reports a lead an earlier run dismissed as dismissed,
// saying which run decided it and that this run did not look again.
func carriedFinding(l seed.Lead, d earlierDismissal) finding.Finding {
	f := FromLead(l, fmt.Sprintf("Run %s dismissed this lead and the code at its location is unchanged since, so it was not investigated again.", d.runID))
	f.Status = finding.StatusDismissed
	f.DismissReason = fmt.Sprintf("%s%s, not investigated again because the code at this location is unchanged. Its reason: %s", carriedPrefix, d.runID, d.reason)
	return f
}

// earlierFor returns what the baseline and earlier runs decided about the
// code of f, for the reviewer, redacted; "" when nothing matches.
func (r *runner) earlierFor(f finding.Finding) string {
	r.fingerprint(&f)
	var parts []string
	if e, ok := r.opts.baseline.Lookup(f); ok {
		reason := strings.TrimSpace(e.Reason)
		if reason == "" {
			reason = "no reason given"
		}
		parts = append(parts, fmt.Sprintf("Accepted in the operator's baseline file (entry %s): %s", e.ID, textx.Clip(reason, 600)))
	}
	if d, ok := r.dismissalFor(f); ok {
		parts = append(parts, fmt.Sprintf("Dismissed in run %s: %s", d.runID, textx.Clip(d.reason, 600)))
	}
	text, _ := redact.Apply(strings.Join(parts, "\n"))
	return text
}

// dismissalFor returns the earlier dismissal of f, found by any form of its
// fingerprint.
func (r *runner) dismissalFor(f finding.Finding) (earlierDismissal, bool) {
	for _, fp := range f.Fingerprints() {
		if d, ok := r.earlier[fp]; ok {
			return d, true
		}
	}
	return earlierDismissal{}, false
}
