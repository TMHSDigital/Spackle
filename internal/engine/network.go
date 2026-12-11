package engine

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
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
	startSeq, err := r.begin(ledger.RunStart{
		Command: ledger.CommandScan, Target: tgt.Display, TargetKind: string(tgt.Kind), Mode: ledger.ModeDeterministic,
		Scope: grant.Summary(), ScopeSource: grant.Source(),
		Isolation: "not used: network findings are shown by the recorded banners and handshakes, not by sandboxed code",
	})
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
	r.say("Scanning %s within the authorized scope (%s)", tgt.Network, grant.Summary())
	res, err := netscan.Scan(ctx, netscan.Options{Grant: grant, Dialer: opts.netDialer, Feed: feed, Now: clock,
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
	if err != nil {
		if ctx.Err() != nil {
			return Result{}, fmt.Errorf("the network scan was interrupted: %w", err)
		}
		return Result{}, fmt.Errorf("write evidence: %w", err)
	}
	mapSeq, err := led.Append(startSeq, ledger.TypeMap, ledger.MapSummary{Endpoints: len(res.Services)})
	if err != nil {
		return Result{}, err
	}
	notes := append([]string{fmt.Sprintf("%d connection(s) tried; %d open port(s) found.", res.Attempts, len(res.Services))}, res.Notes...)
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
	findings = finding.Rank(finding.Dedup(findings))
	if err := r.recordFindings(mapSeq, findings, parent); err != nil {
		return Result{}, err
	}
	return r.end(startSeq, ledger.OutcomeCompleted)
}
