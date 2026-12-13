package engine

import (
	"context"
	"fmt"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/TMHSDigital/spackle/internal/finding"
	"github.com/TMHSDigital/spackle/internal/ledger"
	"github.com/TMHSDigital/spackle/internal/m365"
	"github.com/TMHSDigital/spackle/internal/seed"
	"github.com/TMHSDigital/spackle/internal/textx"
)

// ScubaSource is the source name of the leads of a ScubaGear import.
const ScubaSource = "scubagear"

// RunScuba imports a ScubaGear results file as a stored run: one finding
// per SCuBA baseline control the tenant does not meet. It reads only the
// file; nothing connects to the tenant and no model is called. The run is
// like any other, so every report format and spackle baseline work on it.
func RunScuba(ctx context.Context, opts Options, path string) (_ Result, err error) {
	clock := clockOr(opts.Clock)
	if err := loadBaseline(&opts, clock); err != nil {
		return Result{}, err
	}
	rep, err := m365.LoadScuba(path)
	if err != nil {
		return Result{}, fmt.Errorf("%w: %s: %w", ErrRefused, path, err)
	}
	if err := ctx.Err(); err != nil {
		return Result{}, fmt.Errorf("the import was stopped before it began: %w", err)
	}
	cfg := opts.Config
	tenant := rep.Tenant
	if tenant == "" {
		tenant = "unnamed tenant"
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
		Command: ledger.CommandScan, Target: "m365:" + tenant, TargetKind: "m365", Mode: ledger.ModeDeterministic,
		Isolation: "not used: the findings are read from a ScubaGear results file; nothing connects to the tenant",
	})
	if err != nil {
		return Result{}, err
	}
	r.say("Reading the ScubaGear results for %s", tenant)
	mapSeq, err := led.Append(startSeq, ledger.TypeMap, ledger.MapSummary{})
	if err != nil {
		return Result{}, err
	}
	for _, n := range scubaNotes(rep, cfg.Model.Configured()) {
		if _, err := led.Append(mapSeq, ledger.TypeNote, n); err != nil {
			return Result{}, err
		}
	}
	leads := scubaLeads(rep)
	if _, err := led.Append(mapSeq, ledger.TypeSeeder, ledger.SeederStatus{Name: ScubaSource, Available: true, Leads: len(leads),
		Note: textx.Clip(strings.TrimSpace(rep.Tool+" "+rep.ToolVersion), 80)}); err != nil {
		return Result{}, err
	}
	var findings []finding.Finding
	parent := map[string]int64{}
	for _, l := range leads {
		seq, err := led.Append(mapSeq, ledger.TypeLead, l)
		if err != nil {
			return Result{}, err
		}
		f := FromLead(l, "A ScubaGear assessment of the tenant reported it; Spackle read the results file and did not check the tenant itself.")
		// The baseline's own word decides: a requirement is high, a
		// recommendation medium. A CVSS vector would claim more than a
		// configuration gap says about this tenant.
		f.Severity = finding.Severity{Label: l.Severity, Unscored: true, Reasoning: "From the SCuBA baseline's criticality: a SHALL requirement is high, a SHOULD recommendation medium. Not scored with CVSS: the impact of a configuration gap depends on the tenant."}
		f.Confidence = finding.Confidence{Level: finding.ConfidenceHigh, Reason: "ScubaGear read the setting from the tenant's own configuration and compared it with the SCuBA baseline. Spackle did not check the tenant itself, and the setting may have changed since " + textx.Clip(rep.Timestamp, 40) + "."}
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

// scubaLeads turns the controls the tenant does not meet into leads. The
// control id is the location, so the finding id and fingerprint stay the
// same from one ScubaGear run to the next, whatever the file is called.
func scubaLeads(rep m365.ScubaReport) []seed.Lead {
	var leads []seed.Lead
	for _, c := range rep.Failed {
		severity, kind := "medium", "recommendation (SHOULD)"
		if c.Shall() {
			severity, kind = "high", "requirement (SHALL)"
		}
		req := strings.TrimSuffix(c.Requirement, ".")
		detail := fmt.Sprintf("%s baseline, %s: the tenant does not meet this %s. ScubaGear reported %s: %s", c.Product, c.Group, kind, c.Result, strings.TrimSuffix(c.Details, "."))
		fix := "Change the tenant so that this holds: " + req + "."
		if c.GroupURL != "" {
			fix += " The baseline section explains the setting and how to change it: " + c.GroupURL + "."
		}
		l := seed.Lead{
			Source: ScubaSource, RuleID: c.ID, Title: c.ID + ": " + req,
			Class: "tenant-configuration", Surface: finding.SurfaceInfra, Severity: severity,
			File: c.ID, Detail: detail + ".", Fix: fix,
		}
		l.Finalize()
		leads = append(leads, l)
	}
	return seed.Sort(seed.Unique(leads))
}

// scubaNotes says what the file held besides the failures.
func scubaNotes(rep m365.ScubaReport, model bool) []string {
	var notes []string
	tool := strings.TrimSpace(rep.Tool + " " + rep.ToolVersion)
	if tool == "" {
		tool = "An unnamed tool"
	}
	notes = append(notes, fmt.Sprintf("%s assessed %s on %s (%s).", tool, noneIfEmpty(rep.Tenant), noneIfEmpty(rep.Timestamp), strings.Join(rep.Products, ", ")))
	if !slices.Contains(m365.ScubaTestedVersions, rep.ToolVersion) {
		notes = append(notes, fmt.Sprintf("ScubaGear %s is not a version this import was tested with (%s): check that every failed control appears.", noneIfEmpty(rep.ToolVersion), strings.Join(m365.ScubaTestedVersions, ", ")))
	}
	results := make([]string, 0, len(rep.Counts))
	for k := range rep.Counts {
		results = append(results, k)
	}
	sort.Strings(results)
	var parts []string
	for _, k := range results {
		parts = append(parts, fmt.Sprintf("%d %s", rep.Counts[k], k))
	}
	notes = append(notes, "Controls by result: "+strings.Join(parts, ", ")+". Fail (a SHALL control) and Warning (a SHOULD control) are findings; N/A controls need a manual check, and Omitted and Error controls were not assessed.")
	if model {
		notes = append(notes, "A ScubaGear import is deterministic: the configured model was not called.")
	}
	return notes
}

// loadBaseline reads the [scan] baseline file into opts, as Run does.
func loadBaseline(opts *Options, clock func() time.Time) error {
	if opts.Config.Scan.Baseline == "" {
		return nil
	}
	b, err := finding.LoadBaseline(opts.Config.Scan.Baseline)
	if err != nil {
		return fmt.Errorf("%w: %w. Write one with: spackle baseline <run-id> --out %s", ErrRefused, err, opts.Config.Scan.Baseline)
	}
	opts.baseline = finding.NewBaselineMatcher(b, clock())
	return nil
}

func noneIfEmpty(s string) string {
	if s == "" {
		return "(none)"
	}
	return s
}
