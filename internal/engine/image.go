package engine

import (
	"context"
	"fmt"
	"time"

	"github.com/TMHSDigital/spackle/internal/finding"
	"github.com/TMHSDigital/spackle/internal/ledger"
	"github.com/TMHSDigital/spackle/internal/llm"
	"github.com/TMHSDigital/spackle/internal/seed"
	"github.com/TMHSDigital/spackle/internal/target"
)

// runImage scans a container image from the local Docker or Podman store
// with Trivy. It is deterministic: no model is called. Nothing is pulled
// from a registry unless the operator allows it, and offline mode refuses
// the scan, since Trivy downloads its vulnerability database.
func runImage(ctx context.Context, opts Options, tgt target.Target, clock func() time.Time) (_ Result, err error) {
	cfg := opts.Config
	if cfg.Offline {
		return Result{}, fmt.Errorf("%w: %w: an image scan runs Trivy, which downloads its vulnerability database. Drop --offline to scan %s", ErrRefused, llm.ErrOffline, tgt.Display)
	}
	scan := opts.imageScan
	if scan == nil {
		scan = seed.ScanImage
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
		Isolation: "not used: image findings come from Trivy's reading of the image's layers, not from running its code",
	})
	if err != nil {
		return Result{}, err
	}
	if cfg.Model.Configured() {
		if _, err := led.Append(startSeq, ledger.TypeNote, "An image scan is deterministic: the configured model was not called."); err != nil {
			return Result{}, err
		}
	}
	r.say("Scanning %s with Trivy", tgt.Display)
	leads, note, scanErr := scan(ctx, seed.ImageOptions{Ref: tgt.Image, AllowPull: opts.AllowPull, Dockerfile: opts.Dockerfile})
	if scanErr != nil {
		if ctx.Err() != nil {
			return Result{}, fmt.Errorf("the image scan was interrupted: %w", scanErr)
		}
		return Result{}, fmt.Errorf("%w: the image %s could not be scanned: %w", ErrRefused, tgt.Display, scanErr)
	}
	mapSeq, err := led.Append(startSeq, ledger.TypeMap, ledger.MapSummary{})
	if err != nil {
		return Result{}, err
	}
	if opts.Dockerfile == "" {
		note += " No Dockerfile was given (--dockerfile), so findings name the image layer, not the instruction that added it."
	}
	if _, err := led.Append(mapSeq, ledger.TypeNote, note); err != nil {
		return Result{}, err
	}
	if _, err := led.Append(mapSeq, ledger.TypeSeeder, ledger.SeederStatus{Name: seed.ImageSource, Available: true, Leads: len(leads)}); err != nil {
		return Result{}, err
	}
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
		f := FromLead(l, "An image finding comes from the package database and layers of the image; nothing was run to show it.")
		if ok, aerr := acceptFinding(led, seq, &f, ledger.RejectSeed, l.ID); aerr != nil {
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
