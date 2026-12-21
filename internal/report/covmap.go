package report

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/TMHSDigital/spackle/internal/ledger"
)

// CoverageFile is the name of a running-target run's coverage map in its
// run directory.
const CoverageFile = "coverage.json"

// CoverageSummary counts a run's endpoints by how much of them was checked,
// and the reasons checks did not run, by reason.
type CoverageSummary struct {
	Found      int            `json:"found"`
	Checked    int            `json:"checked"`
	Partly     int            `json:"partly"`
	NotChecked int            `json:"not_checked"`
	Reasons    map[string]int `json:"reasons,omitempty"`
}

// CoverageOf summarizes the run's coverage map; a run without one gives a
// zero summary.
func CoverageOf(run Run) CoverageSummary {
	var s CoverageSummary
	if run.Coverage == nil {
		return s
	}
	for _, e := range run.Coverage.Endpoints {
		s.Found++
		switch e.Status {
		case ledger.CoverageChecked:
			s.Checked++
		case ledger.CoveragePartly:
			s.Partly++
		default:
			s.NotChecked++
		}
		for _, sk := range e.Skipped {
			if s.Reasons == nil {
				s.Reasons = map[string]int{}
			}
			s.Reasons[sk.Reason]++
		}
	}
	return s
}

func coverageJSON(run Run) *CoverageSummary {
	if s := CoverageOf(run); s.Found > 0 {
		return &s
	}
	return nil
}

// reasonWords says a skip reason in words.
var reasonWords = map[string]string{
	ledger.SkipUnsafeMethod: "unsafe method not allowed",
	ledger.SkipRequestCap:   "request cap",
	ledger.SkipPushedBack:   "target pushed back",
	ledger.SkipCancelled:    "cancelled",
	ledger.SkipNoAnswer:     "no answer",
	ledger.SkipThrottled:    "throttled",
	ledger.SkipNotReached:   "crawl page limit",
}

// String is the summary as one line: "12 endpoints: 8 checked, 2 partly,
// 2 not checked (request cap 3, unsafe method not allowed 1)".
func (s CoverageSummary) String() string {
	line := fmt.Sprintf("%d endpoint(s): %d checked, %d partly, %d not checked", s.Found, s.Checked, s.Partly, s.NotChecked)
	if len(s.Reasons) == 0 {
		return line
	}
	keys := make([]string, 0, len(s.Reasons))
	for k := range s.Reasons {
		keys = append(keys, k)
	}
	// Most frequent first, then by name, so the line is stable.
	slices.SortFunc(keys, func(a, b string) int {
		if d := s.Reasons[b] - s.Reasons[a]; d != 0 {
			return d
		}
		return strings.Compare(a, b)
	})
	var parts []string
	for _, k := range keys {
		w := reasonWords[k]
		if w == "" {
			w = k
		}
		parts = append(parts, fmt.Sprintf("%s %d", w, s.Reasons[k]))
	}
	return line + " (" + strings.Join(parts, ", ") + "). Endpoints that were not checked are not clean: " + CoverageFile + " lists each."
}

// CoverageJSON is the coverage map as coverage.json holds it, the same
// bytes every time it is built from the same ledger.
func CoverageJSON(run Run) ([]byte, bool) {
	if run.Coverage == nil {
		return nil, false
	}
	b, err := json.MarshalIndent(run.Coverage, "", "  ")
	if err != nil {
		return nil, false
	}
	return append(b, '\n'), true
}

// WriteCoverage writes coverage.json into the run directory, when the run
// has a coverage map.
func WriteCoverage(runDir string, run Run) error {
	b, ok := CoverageJSON(run)
	if !ok {
		return nil
	}
	return os.WriteFile(filepath.Join(runDir, CoverageFile), b, 0o600)
}
