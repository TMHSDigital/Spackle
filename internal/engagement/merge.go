package engagement

import (
	"fmt"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/TMHSDigital/spackle/internal/finding"
	"github.com/TMHSDigital/spackle/internal/ledger"
	"github.com/TMHSDigital/spackle/internal/report"
)

// Statuses of a finding across an engagement.
const (
	StatusOpen          = "open"
	StatusRetestPending = "retest-pending" // a fix exists and was not confirmed by a later scan
	StatusFixed         = "fixed"
	StatusAccepted      = "accepted"
)

// Evidence is one run's sighting of a merged finding.
type Evidence struct {
	RunID     string `json:"run_id"`
	FindingID string `json:"finding_id"`
	Target    string `json:"target"`
	Status    string `json:"status"`
}

// Merged is one finding of the engagement: the same flaw seen by several
// runs is one Merged with one Evidence per run.
type Merged struct {
	Finding finding.Finding `json:"finding"`
	// Status is open, retest-pending, fixed or accepted.
	Status string `json:"status"`
	// FixedIn is the run that no longer found it, when a later full scan
	// of the same target is what marks it fixed.
	FixedIn  string     `json:"fixed_in,omitempty"`
	Evidence []Evidence `json:"evidence"`
}

// RunSummary is one run of the engagement, as the report lists it.
type RunSummary struct {
	RunID    string    `json:"run_id"`
	Kind     string    `json:"kind"`
	Target   string    `json:"target"`
	Mode     string    `json:"mode"`
	Started  time.Time `json:"started"`
	Outcome  string    `json:"outcome"`
	Findings int       `json:"findings"`
	// Error is set, and the rest empty, for a run that cannot be read.
	Error string `json:"error,omitempty"`
}

// Report is everything an engagement report shows.
type Report struct {
	Engagement Engagement `json:"engagement"`
	Generated  time.Time  `json:"generated"`
	// AuthorizationCheck is matches, changed or missing: whether the
	// authorization document still has the hash recorded at creation.
	AuthorizationCheck string             `json:"authorization_check"`
	Runs               []RunSummary       `json:"runs"`
	Findings           []Merged           `json:"findings"`
	Counts             map[string]int     `json:"counts"`
	WriteUps           map[string]WriteUp `json:"write_ups"`
}

// LoadRun reads a stored run by id.
type LoadRun func(runID string) (report.Run, error)

// Build merges the findings of every run of the engagement. Dismissed
// findings are left out. A flaw is the same across runs when its content
// fingerprint is, or, for findings without one, its class and location.
func Build(e Engagement, stateDir string, load LoadRun, now time.Time) (Report, error) {
	attached, err := e.Runs()
	if err != nil {
		return Report{}, err
	}
	rep := Report{Engagement: e, Generated: now.UTC().Truncate(time.Second), AuthorizationCheck: e.AuthorizationCheck(),
		Runs: []RunSummary{}, Findings: []Merged{}, Counts: map[string]int{}}
	var runs []report.Run
	for _, a := range attached {
		run, err := load(a.RunID)
		if err != nil {
			rep.Runs = append(rep.Runs, RunSummary{RunID: a.RunID, Error: err.Error()})
			continue
		}
		if run.ID == "" {
			run.ID = a.RunID
		}
		runs = append(runs, run)
	}
	sort.SliceStable(runs, func(i, j int) bool { return runs[i].StartedAt.Before(runs[j].StartedAt) })

	// A finding of a run joins the merged finding with the same id from an
	// earlier run, or else one with the same content key, but never one the
	// same run already added to: two findings of one run are two flaws.
	var merged []*Merged
	lastSeen := map[*Merged]int{} // the latest run, as an index into runs, that has it
	byID := map[string]*Merged{}
	byKey := map[string][]*Merged{}
	for i, run := range runs {
		n := 0
		for _, f := range run.Findings {
			if f.Status == finding.StatusDismissed {
				continue
			}
			n++
			free := func(m *Merged) bool {
				return m != nil && (len(m.Evidence) == 0 || m.Evidence[len(m.Evidence)-1].RunID != run.ID)
			}
			ks := keys(f)
			m := byID[f.Class+"\x00"+f.ID]
			if !free(m) {
				m = nil
			search:
				for _, k := range ks {
					for _, c := range byKey[k] {
						if free(c) {
							m = c
							break search
						}
					}
				}
			}
			if m == nil {
				m = &Merged{Finding: f, Evidence: []Evidence{}}
				merged = append(merged, m)
			}
			// Under every form of the fingerprint, so a run stored before
			// 0.4.1 joins a newer run's finding.
			for _, k := range ks {
				if !slices.Contains(byKey[k], m) {
					byKey[k] = append(byKey[k], m)
				}
			}
			if _, ok := byID[f.Class+"\x00"+f.ID]; !ok {
				byID[f.Class+"\x00"+f.ID] = m
			}
			sev := m.Finding.Severity
			if f.Severity.Score > sev.Score {
				sev = f.Severity
			}
			// The latest sighting carries the newest text and status.
			m.Finding = f
			m.Finding.Severity = sev
			m.Status = statusOf(f.Status)
			m.Evidence = append(m.Evidence, Evidence{RunID: run.ID, FindingID: f.ID, Target: run.Target, Status: f.Status})
			lastSeen[m] = i
		}
		rep.Runs = append(rep.Runs, RunSummary{RunID: run.ID, Kind: run.TargetKind, Target: run.Target, Mode: run.Mode,
			Started: run.StartedAt.UTC(), Outcome: run.Outcome, Findings: n})
	}
	// A later full scan of the same target that no longer reports a flaw
	// shows it fixed.
	for _, m := range merged {
		if m.Status == StatusAccepted || m.Status == StatusFixed {
			continue
		}
		last := runs[lastSeen[m]]
		for _, later := range runs[lastSeen[m]+1:] {
			if later.Target == last.Target && later.TargetKind == last.TargetKind && fullScan(later) && completed(later) {
				m.Status, m.FixedIn = StatusFixed, later.ID
				break
			}
		}
	}
	classes := []string{}
	for _, m := range merged {
		rep.Findings = append(rep.Findings, *m)
		rep.Counts[m.Status]++
		if !slices.Contains(classes, m.Finding.Class) {
			classes = append(classes, m.Finding.Class)
		}
	}
	sort.SliceStable(rep.Findings, func(i, j int) bool {
		a, b := rep.Findings[i], rep.Findings[j]
		if a.Finding.Severity.Score != b.Finding.Severity.Score {
			return a.Finding.Severity.Score > b.Finding.Severity.Score
		}
		return a.Finding.Title < b.Finding.Title
	})
	sort.Strings(classes)
	if rep.WriteUps, err = e.WriteUps(stateDir, classes); err != nil {
		return Report{}, err
	}
	return rep, nil
}

// keys are the content keys of f: one per form of its fingerprint, or its
// location when it has none.
func keys(f finding.Finding) []string {
	fps := f.Fingerprints()
	if len(fps) == 0 {
		return []string{"loc\x00" + f.Class + "\x00" + f.Location.String()}
	}
	out := make([]string, len(fps))
	for i, fp := range fps {
		out[i] = "fp\x00" + f.Class + "\x00" + fp
	}
	return out
}

func statusOf(s string) string {
	switch s {
	case finding.StatusFixed:
		return StatusFixed
	case finding.StatusAccepted:
		return StatusAccepted
	case finding.StatusPatchAvailable:
		return StatusRetestPending
	}
	return StatusOpen
}

func fullScan(r report.Run) bool { return r.Since == "" && !r.Changed && !r.Staged }

func completed(r report.Run) bool { return r.Outcome == ledger.OutcomeCompleted }

// Closeout is the final state recorded when an engagement is closed.
type Closeout struct {
	ClosedAt time.Time      `json:"closed_at"`
	Counts   map[string]int `json:"counts"`
	Findings []struct {
		ID       string `json:"id"`
		Title    string `json:"title"`
		Severity string `json:"severity"`
		Status   string `json:"status"`
	} `json:"findings"`
	Runs []string `json:"runs"`
}

// statusLine is the text summary of the counts, most urgent first.
func statusLine(counts map[string]int) string {
	var parts []string
	for _, s := range []string{StatusOpen, StatusRetestPending, StatusAccepted, StatusFixed} {
		if counts[s] > 0 {
			parts = append(parts, fmt.Sprintf("%d %s", counts[s], s))
		}
	}
	if len(parts) == 0 {
		return "no findings"
	}
	return strings.Join(parts, ", ")
}

// StatusLine says how many findings are in each status.
func (r Report) StatusLine() string { return statusLine(r.Counts) }
