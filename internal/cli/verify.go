package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"

	"github.com/TMHSDigital/spackle/internal/engine"
	"github.com/TMHSDigital/spackle/internal/finding"
	"github.com/TMHSDigital/spackle/internal/report"
)

// verifyOutcome is one outcome in the JSON output of verify.
type verifyOutcome struct {
	FindingID string `json:"finding_id"`
	Title     string `json:"title"`
	State     string `json:"state"` // fixed|still_reproduces|not_verified
	Note      string `json:"note"`
	// Method is proof, rescan or none; Evidence names what shows the
	// outcome, such as the rescan's run.
	Method   string `json:"method,omitempty"`
	Evidence string `json:"evidence,omitempty"`
}

// verifyEngine is engine.Verify. Tests replace it to check the output
// without a container runtime.
var verifyEngine = engine.Verify

func runVerify(env Env, args []string) (code int) {
	fs := newFlagSet(env, "verify", "[run-id]", "Retest every finding of a stored run against the target as it is now, and write a dated retest\nreport (Markdown and HTML) in the run's retests folder. A finding the scan demonstrated has its\nstored proof of concept re-run in the sandbox. A finding a rule or check found is retested by a\nrescan of the target with the rules and checks of the scan and no model, stored as a run of its\nown. A finding nothing can retest keeps its status, and the report says why.\n\nA running target is rescanned within a scope you authorize again, as for scan: --authorize,\nor the [scope] of the config. Proofs run against the directory that was scanned, from the\ndirectory verify is run in. The stored run is updated: outcomes are added to its ledger and\nits reports are rewritten. The run id may be a unique prefix, or \"latest\" (the default).\nExit code 1 means a finding is still open or could not be retested.")
	var g globalFlags
	g.registerGroups(fs, flagsConfig|flagsOffline|flagsScope|flagsYes|flagsDeps)
	format := fs.String("format", "text", "output `format`: text or json")
	var only listFlag
	fs.Var(&only, "finding", "retest only the finding with this `id` (SPK-XXXXXXXX); may be repeated")
	events := fs.String("events", "", "write the events verify adds to the run to standard output as they happen, one JSON object per line, ending with a run.summary line; the one `format` is ndjson")
	pos, err := parseInterleaved(fs, args)
	if err != nil {
		return flagExit(err)
	}
	if env.JSON {
		*format = "json"
	}
	env, stream, err := startEvents(env, "verify", *events, *format)
	if err != nil {
		fmt.Fprintf(env.Stderr, "spackle verify: %v\n", err)
		return ExitUsage
	}
	defer func() { stream.finish(code) }()
	if len(pos) > 1 {
		fmt.Fprintf(env.Stderr, "spackle verify: expected one run id, got %d.\n", len(pos))
		return ExitUsage
	}
	if *format != "text" && *format != "json" {
		fmt.Fprintf(env.Stderr, "spackle verify: unknown format %q: choose text or json\n", *format)
		return ExitUsage
	}
	cfg, err := g.load(env.Stderr)
	if err != nil {
		fmt.Fprintf(env.Stderr, "spackle verify: %v\n", err)
		return ExitUsage
	}
	id := "latest"
	if len(pos) == 1 {
		id = pos[0]
	}
	runDir, err := engine.ResolveRun(cfg.StateDir, id)
	if err != nil {
		fmt.Fprintf(env.Stderr, "spackle verify: %v\n", err)
		return ExitUsage
	}
	var ids []string
	if len(only) > 0 {
		run, lerr := report.Load(runDir)
		if lerr != nil {
			fmt.Fprintf(env.Stderr, "spackle verify: %v\n", lerr)
			return ExitError
		}
		// The same check as report --finding: a malformed id, or one that
		// is not in the run, is a usage error.
		if run, err = onlyFindings(run, only); err != nil {
			fmt.Fprintf(env.Stderr, "spackle verify: %v\n", err)
			return ExitUsage
		}
		for _, f := range run.Findings {
			ids = append(ids, f.ID)
		}
	}
	ctx, stop := signal.NotifyContext(context.Background(), stopSignals...)
	defer stop()

	cwd, err := os.Getwd()
	if err != nil {
		fmt.Fprintf(env.Stderr, "spackle verify: %v\n", err)
		return ExitError
	}
	// Findings the operator accepted do not fail verify, as they do not fail
	// scan: they are reported, but not counted against the exit code.
	accepted := map[string]bool{}
	if before, lerr := report.Load(runDir); lerr == nil {
		for _, f := range before.Findings {
			if f.Status == finding.StatusAccepted {
				accepted[f.ID] = true
			}
		}
	}
	var retestFiles []string
	outcomes, err := verifyEngine(ctx, engine.VerifyOptions{Config: cfg, RunDir: runDir, Progress: env.Stderr, Events: stream.writer(), Findings: ids, Dir: cwd,
		Retest: true, ScopeFile: g.authorize, Yes: g.yes, Interactive: env.interactive(), Stdin: env.Stdin,
		OnRetest: func(paths []string) { retestFiles = paths }})
	if stream != nil {
		// The summary names the run as it stands after verify, or as it
		// was when verify was refused.
		if run, lerr := report.Load(runDir); lerr == nil {
			stream.ran(run, runDir)
		}
	}
	if err != nil {
		fmt.Fprintf(env.Stderr, "spackle verify: %v\n", err)
		if errors.Is(err, engine.ErrRefused) {
			return ExitUsage
		}
		return ExitError
	}
	still, unknown, acceptedStill, acceptedUnknown := 0, 0, 0, 0
	rows := make([]verifyOutcome, 0, len(outcomes))
	for _, o := range outcomes {
		row := verifyOutcome{FindingID: o.FindingID, Title: o.Title, State: o.State(), Note: o.Note, Method: o.Method, Evidence: o.Evidence}
		switch row.State {
		case engine.VerifyNotVerified:
			unknown++
			if accepted[o.FindingID] {
				acceptedUnknown++
			}
		case engine.VerifyStillReproduces:
			if accepted[o.FindingID] {
				acceptedStill++
			} else {
				still++
			}
		}
		rows = append(rows, row)
	}
	if *format == "json" {
		enc := json.NewEncoder(env.Stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(struct {
			Outcomes    []verifyOutcome `json:"outcomes"`
			Still       int             `json:"still"`
			Fixed       int             `json:"fixed"`
			NotVerified int             `json:"not_verified"`
		}{rows, still + acceptedStill, len(outcomes) - still - acceptedStill - unknown, unknown}); err != nil {
			fmt.Fprintf(env.Stderr, "spackle verify: %v\n", err)
			return ExitError
		}
	} else {
		labels := map[string]string{"fixed": "fixed", "still_reproduces": "STILL REPRODUCES", "not_verified": "NOT VERIFIED"}
		for _, r := range rows {
			fmt.Fprintf(env.human(), "%s  %-17s %s\n    %s\n", r.FindingID, labels[r.State], r.Title, r.Note)
		}
		fmt.Fprintf(env.human(), "\n%d finding(s) retested: %d still open, %d fixed, %d could not be retested.\n", len(outcomes), still+acceptedStill, len(outcomes)-still-acceptedStill-unknown, unknown)
		if n := acceptedStill + acceptedUnknown; n > 0 {
			fmt.Fprintf(env.human(), "%d of them are accepted in a baseline and do not fail verify.\n", n)
		}
	}
	for _, p := range retestFiles {
		fmt.Fprintf(env.Stderr, "Retest report: %s\n", filepath.ToSlash(p))
	}
	// A finding that could not be retested is not a pass. Accepted findings
	// that still reproduce do not fail verify, as they do not fail scan.
	if still > 0 || unknown-acceptedUnknown > 0 {
		return ExitFindings
	}
	return ExitOK
}
