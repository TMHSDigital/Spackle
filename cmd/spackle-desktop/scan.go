package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"io"
	"strconv"
	"strings"
	"sync"
)

// ScanOptions are the scan options the New scan screen offers. Each maps
// to one flag of spackle scan; the values are passed as flag values only.
type ScanOptions struct {
	Target         string  `json:"target"`
	Authorize      string  `json:"authorize"`  // scope file for a running target
	Engagement     string  `json:"engagement"` // engagement name, instead of a scope file
	Since          string  `json:"since"`
	Changed        bool    `json:"changed"`
	Offline        bool    `json:"offline"`
	NoFix          bool    `json:"no_fix"`
	PR             bool    `json:"pr"`
	SecretsHistory bool    `json:"secrets_history"`
	BudgetUSD      float64 `json:"budget_usd"`
	BudgetTokens   int     `json:"budget_tokens"`
	Exclude        string  `json:"exclude"` // comma separated globs
}

// args turns the options into the scan's flags, after the target.
func (o ScanOptions) args() ([]string, error) {
	t := strings.TrimSpace(o.Target)
	if t == "" {
		return nil, errors.New("give a target: a folder, a git URL, a URL, domain:<name> or image:<ref>")
	}
	if strings.HasPrefix(t, "-") {
		return nil, errors.New("a target cannot start with a dash")
	}
	args := []string{t}
	add := func(flag, v string) {
		if v = strings.TrimSpace(v); v != "" {
			args = append(args, flag, v)
		}
	}
	add("--authorize", o.Authorize)
	add("--engagement", o.Engagement)
	add("--since", o.Since)
	for _, g := range strings.Split(o.Exclude, ",") {
		add("--exclude", g)
	}
	if o.BudgetUSD > 0 {
		args = append(args, "--budget-usd", strconv.FormatFloat(o.BudgetUSD, 'f', -1, 64))
	}
	if o.BudgetTokens > 0 {
		args = append(args, "--budget-tokens", strconv.Itoa(o.BudgetTokens))
	}
	for flag, on := range map[string]bool{"--changed": o.Changed, "--offline": o.Offline, "--no-fix": o.NoFix, "--pr": o.PR, "--secrets-history": o.SecretsHistory} {
		if on {
			args = append(args, flag)
		}
	}
	return args, nil
}

// ScanService runs scans: first the estimate (spackle scan --dry-run),
// then, once the operator approves it, the scan itself with its events
// streamed to the window as "scan:event", ending with "scan:done".
type ScanService struct {
	// emit sends an event to the window. main sets it; a test collects.
	emit func(name string, data any)

	mu     sync.Mutex
	cancel context.CancelFunc
}

// Running reports whether a scan is running.
func (s *ScanService) Running() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.cancel != nil
}

// Estimate maps and seeds the target without calling a model or storing a
// run, and returns the plan and its cost estimate.
func (s *ScanService) Estimate(o ScanOptions) (json.RawMessage, error) {
	args, err := o.args()
	if err != nil {
		return nil, err
	}
	return runCLI(context.Background(), append([]string{"scan"}, append(args, "--dry-run")...)...)
}

// ScanDone is the last event of a scan.
type ScanDone struct {
	Error string `json:"error,omitempty"`
}

// Start runs the scan the operator approved. --yes stands for the approval
// given on the estimate; the scope, budget and consent checks are the
// CLI's, as on the command line with --yes. It returns once the scan has
// started.
func (s *ScanService) Start(o ScanOptions) error {
	args, err := o.args()
	if err != nil {
		return err
	}
	s.mu.Lock()
	if s.cancel != nil {
		s.mu.Unlock()
		return errors.New("a scan is already running")
	}
	ctx, cancel := context.WithCancel(context.Background())
	s.cancel = cancel
	s.mu.Unlock()

	pr, pw := io.Pipe()
	go func() {
		sc := bufio.NewScanner(pr)
		sc.Buffer(make([]byte, 64<<10), 8<<20)
		for sc.Scan() {
			line := sc.Bytes()
			if json.Valid(line) {
				s.emit("scan:event", json.RawMessage(append([]byte(nil), line...)))
			}
		}
		_, _ = io.Copy(io.Discard, pr)
	}()
	go func() {
		full := append([]string{"scan"}, append(args, "--yes", "--events", "ndjson")...)
		_, err := runCLIUnlocked(ctx, pw, full...)
		_ = pw.Close()
		s.mu.Lock()
		s.cancel = nil
		s.mu.Unlock()
		cancel()
		done := ScanDone{}
		if err != nil {
			done.Error = err.Error()
		}
		s.emit("scan:done", done)
	}()
	return nil
}

// Cancel stops the running scan as an interrupt would: the report keeps
// what was found before it.
func (s *ScanService) Cancel() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.cancel != nil {
		s.cancel()
	}
}
