package engine

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"time"

	"github.com/TMHSDigital/spackle/internal/authz"
	"github.com/TMHSDigital/spackle/internal/finding"
	"github.com/TMHSDigital/spackle/internal/ledger"
	"github.com/TMHSDigital/spackle/internal/netscan"
	"github.com/TMHSDigital/spackle/internal/report"
	"github.com/TMHSDigital/spackle/internal/seed"
	"github.com/TMHSDigital/spackle/internal/target"
	"github.com/TMHSDigital/spackle/internal/textx"
)

// runNetwork scans the services of a network range. The network gate comes
// first: nothing is sent, and no run directory is created, until it passes.
// It is deterministic: no model is called.
func runNetwork(ctx context.Context, opts Options, tgt target.Target, clock func() time.Time) (_ Result, err error) {
	cfg := opts.Config
	grant, err := authz.GateNetwork(tgt.Network, authz.Options{ScopeFile: opts.ScopeFile, Config: cfg.Scope, Yes: opts.Yes})
	if err != nil {
		return Result{}, fmt.Errorf("%w: %w", ErrRefused, err)
	}
	if cfg.Offline && !tgt.Network.Addr().IsLoopback() {
		return Result{}, fmt.Errorf("%w: offline mode only allows a network scan of a loopback address", ErrRefused)
	}
	var feed *netscan.Feed
	if opts.VulnFeed != "" {
		if feed, err = netscan.LoadFeed(opts.VulnFeed); err != nil {
			return Result{}, fmt.Errorf("%w: %w", ErrRefused, err)
		}
	}
	var earlier *netResume
	if opts.Resume != "" {
		if earlier, err = loadNetResume(cfg.StateDir, opts.Resume, tgt, grant); err != nil {
			return Result{}, fmt.Errorf("%w: %w", ErrRefused, err)
		}
	}
	runID, err := runIDFor(opts.RunID, cfg.StateDir, clock)
	if err != nil {
		return Result{}, err
	}
	r, err := newRun(opts, cfg, runID, clock, newProviders(cfg, opts.ProviderFactory))
	if err != nil {
		return Result{}, err
	}
	defer r.done(&err)
	led := r.led
	start := ledger.RunStart{
		Command: ledger.CommandScan, Target: tgt.Display, TargetKind: string(tgt.Kind), Mode: ledger.ModeDeterministic,
		Scope: grant.Summary(), ScopeSource: grant.Source(),
		Isolation: "not used: network findings are shown by the recorded banners and handshakes, not by sandboxed code",
	}
	if earlier != nil {
		start.ResumedFrom = earlier.run.ID
	}
	startSeq, err := r.begin(start)
	if err != nil {
		return Result{}, err
	}
	if st := grant.Statement(); st != "" {
		if _, err := led.Append(startSeq, ledger.TypeNote, "Operator's authorization statement: "+textx.Clip(st, 400)); err != nil {
			return Result{}, err
		}
	}
	if cfg.Model.Configured() {
		if _, err := led.Append(startSeq, ledger.TypeNote, "A network scan is deterministic: the configured model was not called."); err != nil {
			return Result{}, err
		}
	}
	dir := report.NetDir(r.runDir)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return Result{}, fmt.Errorf("write evidence: %w", err)
	}
	scanStart, firstID := 0, 0
	if earlier != nil {
		// The earlier run's banners come along, so the findings carried
		// from it keep their evidence in this run.
		if firstID, err = copyBanners(earlier.dir, dir); err != nil {
			return Result{}, fmt.Errorf("write evidence: %w", err)
		}
		scanStart = earlier.run.Map.NetNext
		at := earlier.run.Map.NetNextAt
		r.say("Resuming run %s at %s, position %d of %d in the scan order", earlier.run.ID, at, scanStart+1, earlier.run.Map.NetTotal)
		if _, err := led.Append(startSeq, ledger.TypeNote, fmt.Sprintf("Resumed from run %s: the %d addresses and ports before %s in the scan order were tried by it and are skipped, and its findings are carried into this report.",
			earlier.run.ID, scanStart, at)); err != nil {
			return Result{}, err
		}
	}
	r.say("Scanning %s within the authorized scope (%s)", tgt.Network, grant.Summary())
	res, err := netscan.Scan(ctx, netscan.Options{Grant: grant, Dialer: opts.netDialer, Feed: feed, Now: clock, Start: scanStart, FirstID: firstID,
		Record: func(b netscan.Banner) error {
			raw, err := json.MarshalIndent(b, "", "  ")
			if err != nil {
				return err
			}
			if err := os.WriteFile(filepath.Join(dir, b.ID+".json"), append(raw, '\n'), 0o600); err != nil {
				return err
			}
			_, err = led.Append(startSeq, ledger.TypeNote, fmt.Sprintf("Open %s:%d (%s)", b.Address, b.Port, report.NetRef(b.ID)))
			return err
		}})
	outcome := ledger.OutcomeCompleted
	var stopNote string
	if err != nil {
		if ctx.Err() == nil {
			// Record failed (a full disk, say): the scan stopped there, and
			// what it found has no evidence to stand on.
			return Result{}, fmt.Errorf("write evidence: %w (the scan stopped at %s, position %d of %d in the scan order)", err, res.NextAt, res.Next+1, res.Total)
		}
		// Interrupted: what was found so far is recorded, and the run can
		// be resumed where it stopped.
		outcome = ledger.OutcomeInterrupted
		r.say("Interrupted: writing the findings produced so far")
		stopNote = fmt.Sprintf("The scan was interrupted at %s, position %d of %d in the scan order: every address and port before it was tried, and it and the rest were not. Continue with: spackle scan %s --resume %s",
			res.NextAt, res.Next+1, res.Total, tgt.Display, runID)
	}
	mapSeq, err := led.Append(startSeq, ledger.TypeMap, ledger.MapSummary{Endpoints: len(res.Services),
		NetNext: res.Next, NetNextAt: res.NextAt, NetTotal: res.Total, NetOrder: res.Order})
	if err != nil {
		return Result{}, err
	}
	notes := append([]string{fmt.Sprintf("%d connection(s) tried; %d open port(s) found.", res.Attempts, len(res.Services))}, res.Notes...)
	if stopNote != "" {
		notes = append(notes, stopNote)
	}
	if feed == nil {
		notes = append(notes, "No vulnerability feed was given (--vuln-feed), so versions were not matched to CVEs.")
	}
	for _, n := range notes {
		if _, err := led.Append(mapSeq, ledger.TypeNote, n); err != nil {
			return Result{}, err
		}
	}
	if _, err := led.Append(mapSeq, ledger.TypeSeeder, ledger.SeederStatus{Name: netscan.Source, Available: true, Leads: len(res.Leads),
		Note: fmt.Sprintf("%d connections, %d services", res.Attempts, len(res.Services))}); err != nil {
		return Result{}, err
	}
	leads := res.Leads
	for i := range leads {
		leads[i].Finalize()
	}
	leads = seed.Sort(seed.Unique(leads))
	var findings []finding.Finding
	parent := map[string]int64{}
	for _, l := range leads {
		seq, err := led.Append(mapSeq, ledger.TypeLead, l)
		if err != nil {
			return Result{}, err
		}
		f := liveFinding(l)
		if ok, aerr := acceptFinding(led, seq, &f, ledger.RejectDAST, l.ID); aerr != nil {
			return Result{}, aerr
		} else if !ok {
			continue
		}
		parent[f.ID] = seq
		findings = append(findings, f)
	}
	if earlier != nil {
		// A service the earlier run found, and this one found again
		// beyond where it stopped, is one finding: Dedup merges the two.
		findings = append(slices.Clone(earlier.run.Findings), findings...)
	}
	findings = finding.Rank(finding.Dedup(findings))
	if err := r.recordFindings(mapSeq, findings, parent); err != nil {
		return Result{}, err
	}
	if outcome == ledger.OutcomeInterrupted {
		if _, err := led.Append(mapSeq, ledger.TypeBudgetSkip, ledger.BudgetSkip{Cap: interruptedNote,
			Skipped: []string{fmt.Sprintf("Not tried: %s and the %d addresses and ports after it in the scan order", res.NextAt, res.Total-res.Next-1)}}); err != nil {
			return Result{}, err
		}
	}
	return r.end(startSeq, outcome)
}

// netResume is the stored network scan a scan --resume continues.
type netResume struct {
	run report.Run
	dir string
}

// loadNetResume reads the network scan a resumed scan continues. It refuses
// a run of another kind or range, one whose scan order differs (the scope's
// ports changed), and one with nothing left to try.
func loadNetResume(stateDir, id string, tgt target.Target, grant *authz.NetGrant) (*netResume, error) {
	dir, err := ResolveRun(stateDir, id)
	if err != nil {
		return nil, fmt.Errorf("--resume: %w", err)
	}
	run, err := report.Load(dir)
	if err != nil {
		return nil, fmt.Errorf("--resume: %w", err)
	}
	switch {
	case run.TargetKind != string(target.KindNet):
		return nil, fmt.Errorf("--resume: run %s scanned %s, not a network range", run.ID, run.Target)
	case run.Target != tgt.Display:
		return nil, fmt.Errorf("--resume: run %s scanned %s, not %s. Resume it with the range it scanned", run.ID, run.Target, tgt.Display)
	case run.Map.NetOrder == "":
		return nil, fmt.Errorf("--resume: run %s did not record where its scan stopped (it was made by an older version). Start a new scan", run.ID)
	case run.Map.NetOrder != netscan.Order(grant):
		return nil, fmt.Errorf("--resume: the scope's ports for %s changed since run %s, so its scan order no longer applies. Start a new scan", tgt.Display, run.ID)
	case run.Map.NetNext >= run.Map.NetTotal:
		return nil, fmt.Errorf("--resume: run %s (%s) tried every address and port of its range, so there is nothing left to continue. Start a new scan instead", run.ID, run.Outcome)
	}
	return &netResume{run: run, dir: dir}, nil
}

// copyBanners copies the banners an earlier run recorded into this run's
// evidence, and returns the highest banner number among them.
func copyBanners(fromRun, to string) (int, error) {
	from := report.NetDir(fromRun)
	entries, err := os.ReadDir(from)
	if err != nil {
		if os.IsNotExist(err) {
			return 0, nil
		}
		return 0, err
	}
	last := 0
	for _, e := range entries {
		// Only names netscan writes are copied, rebuilt from their number.
		var n int
		if _, err := fmt.Sscanf(e.Name(), "N-%d.json", &n); err != nil || e.IsDir() || n <= 0 {
			continue
		}
		name := fmt.Sprintf("N-%04d.json", n)
		if e.Name() != name {
			continue
		}
		b, err := os.ReadFile(filepath.Join(from, name)) //nolint:gosec // G304: the name is rebuilt from a number, inside the earlier run's evidence folder
		if err != nil {
			return 0, err
		}
		if err := os.WriteFile(filepath.Join(to, name), b, 0o600); err != nil { //nolint:gosec // G703: as above, a name rebuilt from a number
			return 0, err
		}
		last = max(last, n)
	}
	return last, nil
}
