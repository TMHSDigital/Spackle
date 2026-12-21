package main

import (
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/TMHSDigital/spackle/internal/config"
	"github.com/TMHSDigital/spackle/internal/engine"
	"github.com/TMHSDigital/spackle/internal/report"
)

// RunsService lists the stored runs of a state directory, as spackle runs
// does. It reads only the runs directory: names come from listing it,
// never from the frontend.
type RunsService struct {
	// stateDir is the state directory the configuration names.
	stateDir string
	// announce prints a line to standard error each time the list is read,
	// so a test running the app hidden can tell the page loaded and called
	// the core.
	announce bool
}

// RunRow is one stored run. Target is the target as the run recorded it:
// untrusted text, which the frontend shows as text only.
type RunRow struct {
	RunID    string `json:"run_id"`
	Target   string `json:"target"`
	Outcome  string `json:"outcome"`
	Started  string `json:"started"`
	Findings int    `json:"findings"`
	Critical int    `json:"critical"`
	High     int    `json:"high"`
	Medium   int    `json:"medium"`
	Low      int    `json:"low"`
	Shown    int    `json:"demonstrated"`
	Cost     string `json:"cost"`
	Error    string `json:"error,omitempty"`
}

// RunsList is what the Runs screen shows.
type RunsList struct {
	StateDir string   `json:"state_dir"`
	Runs     []RunRow `json:"runs"`
}

// newRunsService reads the configuration the CLI would read from the
// working directory.
func newRunsService() (*RunsService, error) {
	cfg, _, err := config.Load("")
	if err != nil {
		return nil, fmt.Errorf("the configuration could not be read: %w", err)
	}
	return &RunsService{stateDir: cfg.StateDir, announce: os.Getenv(hiddenEnv) != ""}, nil
}

// List returns the stored runs, newest first.
func (s *RunsService) List() (RunsList, error) {
	out := RunsList{StateDir: s.stateDir, Runs: []RunRow{}}
	if abs, err := filepath.Abs(s.stateDir); err == nil {
		out.StateDir = abs
	}
	if err := engine.CheckStateDir(s.stateDir); err != nil {
		return out, err
	}
	dir := engine.RunsDir(s.stateDir)
	names, err := report.RunNames(dir)
	if err != nil {
		return out, fmt.Errorf("the runs directory %s cannot be read: %w", dir, err)
	}
	for _, name := range names {
		row := RunRow{RunID: name}
		var started time.Time
		if info, ierr := os.Stat(filepath.Join(dir, name)); ierr == nil {
			started = info.ModTime()
		}
		sum, lerr := report.SummaryOf(filepath.Join(dir, name))
		if lerr != nil {
			row.Error = lerr.Error()
		} else {
			row.Target, row.Outcome, row.Findings = report.CleanText(sum.Target), sum.Outcome, sum.Findings
			row.Critical, row.High, row.Medium, row.Low = sum.Counts.Critical, sum.Counts.High, sum.Counts.Medium, sum.Counts.Low
			row.Shown, row.Cost = sum.Counts.Demonstrated, sum.CostText()
			if !sum.Started.IsZero() {
				started = sum.Started
			}
		}
		if !started.IsZero() {
			row.Started = started.UTC().Format("2006-01-02 15:04")
		}
		out.Runs = append(out.Runs, row)
	}
	if s.announce {
		fmt.Fprintf(os.Stderr, "spackle-desktop: listed %d run(s)\n", len(out.Runs))
	}
	return out, nil
}
