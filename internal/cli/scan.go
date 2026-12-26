package cli

import (
	"bufio"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"sort"
	"strings"

	"github.com/TMHSDigital/spackle/internal/config"
	"github.com/TMHSDigital/spackle/internal/engagement"
	"github.com/TMHSDigital/spackle/internal/engine"
	"github.com/TMHSDigital/spackle/internal/finding"
	"github.com/TMHSDigital/spackle/internal/ledger"
	"github.com/TMHSDigital/spackle/internal/report"
	"github.com/TMHSDigital/spackle/internal/seed"
	"github.com/TMHSDigital/spackle/internal/sshsig"
	"github.com/TMHSDigital/spackle/internal/target"
)

func runScan(env Env, args []string) (code int) {
	fs := newFlagSet(env, "scan", "[target]", "Find, demonstrate, explain and fix flaws in a target.\nThe target is "+target.Forms+".\nA running application, a network and a domain need an authorized scope (--authorize).\nWith no target, the current directory is scanned.")
	var g globalFlags
	g.register(fs)
	dryRun := fs.Bool("dry-run", false, "show what would be scanned and the cost estimate; call no model and store no run")
	ref := fs.String("ref", "", "`branch or tag` to scan, for a git URL target (default: the remote's default branch)")
	since := fs.String("since", "", "report only on files changed since this `revision`, for a directory in a git repository (for example the base commit of a pull request)")
	resume := fs.String("resume", "", "continue the stored scan with this `run id` (or \"latest\") where its budget ran out, it was interrupted or the provider failed, with a new budget; for a network scan, try the addresses and ports it did not reach")
	changedOnly := fs.Bool("changed", false, "report only on files that differ from the last commit, staged or not, and new files git does not ignore: a scan before you commit")
	staged := fs.Bool("staged", false, "report only on files whose staged version differs from the last commit: a pre-commit hook that judges what is being committed (the staged content is read from the index)")
	diffScope := fs.String("diff-scope", "", "with --since, --changed or --staged: `file` reports every lead in a changed file (the default), lines only the leads on changed lines")
	force := fs.Bool("force", false, "with --resume, continue although the target's commit changed since that run")
	secretsHistory := fs.Bool("secrets-history", false, "also run the built-in secret rules over the lines each commit added (the --since range, or the whole history on a full scan), to find a credential that was committed and later removed (same as [scan] secrets_history)")
	ignoreEarlier := fs.Bool("ignore-earlier-runs", false, "plan every lead afresh: do not carry the dismissals of earlier agentic scans of the same directory (same as [scan] ignore_earlier_runs)")
	routesFrom := fs.String("routes-from", "", "for a running target: `directory` with the application's source; the HTTP routes found in it are added to the crawl")
	apiSpec := fs.String("api-spec", "", "for a running target: OpenAPI 3, Swagger 2.0 or Postman collection `file` on this machine; its operations are added to the crawl within the scope")
	compareTo := fs.String("compare-to", "", "after the scan, write a change report against this earlier `run id`, or latest for the newest earlier run of the same target: what is new, fixed, changed and still open (changes.md, changes.html and changes.json beside the reports)")
	notify := fs.String("notify", "", "with --compare-to: also write the Markdown change report to this `file`")
	archive := fs.Bool("archive", false, "for a running target: add the paths a public web archive (the Wayback Machine) holds for its host to the crawl; only the host name is sent to the archive")
	documents := fs.Bool("documents", false, "for a running target: read the metadata of the PDF and Office documents the crawl finds, and report names, internal paths and software they reveal")
	pentest := fs.Bool("pentest", false, "for a running target: after the baseline, have a model plan and run penetration-testing tasks with the request and prove tools; also needs allow_pentest = true in the --authorize scope file or the [scope] of spackle.toml, and a configured model. Proofs stay harmless unless the scope lists the host in lab_hosts")
	approveAsks := fs.Bool("approve-asks", false, "approve every ask rule ([[scope.rule]] with action = \"ask\") of the scope for this run only, without asking; recorded in the ledger. Never lifts a deny rule")
	verifySecrets := fs.Bool("verify-secrets", false, "send each found credential of a known kind (GitHub, Slack, Stripe) to its issuer's read-only identity call to learn whether it works; also needs allow_secret_verification = true in the [scope] of spackle.toml or the --authorize scope file. Refused with --offline")
	vulnFeed := fs.String("vuln-feed", "", "for a network target: JSON `file` of known vulnerable versions (product, versions or below, cves); versions are matched to CVEs only from it")
	allowPull := fs.Bool("allow-pull", false, "for an image target: let Trivy pull the image from its registry when it is not in the local Docker or Podman store")
	dockerfile := fs.String("dockerfile", "", "for an image target: the `file` the image was built from; findings then point at the instruction that added the package, or at the FROM line for the base image's")
	engName := fs.String("engagement", "", "scan for this `engagement`: the target must be in its scope, which replaces --authorize, and the run is added to it")
	events := fs.String("events", "", "write the run's events to standard output as they happen, one JSON object per line, ending with a run.summary line; the one `format` is ndjson. Reports then go to --out or stay in the run directory")
	pos, err := parseInterleaved(fs, args)
	if err != nil {
		return flagExit(err)
	}
	env, stream, err := startEvents(env, "scan", *events, g.format)
	if err != nil {
		fmt.Fprintf(env.Stderr, "spackle scan: %v\n", err)
		return ExitUsage
	}
	defer func() { stream.finish(code) }()
	if stream != nil && *dryRun {
		fmt.Fprintln(env.Stderr, "spackle scan: --events cannot be used with --dry-run: a dry run stores no run and has no events.")
		return ExitUsage
	}
	if len(pos) > 1 {
		fmt.Fprintf(env.Stderr, "spackle scan: expected one target, got %d (%q).\nScan one target per run. Quote a path that contains spaces.\n", len(pos), pos)
		return ExitUsage
	}
	cfg, err := g.load(env.Stderr)
	if err != nil {
		fmt.Fprintf(env.Stderr, "spackle scan: %v\n", err)
		return ExitUsage
	}
	applyScanFlags(&cfg, fs, *secretsHistory, *ignoreEarlier)
	signer, err := sshsig.FromEnv(cfg.Output.SigningKeyEnv)
	if err != nil {
		fmt.Fprintf(env.Stderr, "spackle scan: %v\n", err)
		return ExitUsage
	}
	if unknown := seed.UnknownBuiltinRules(cfg.Scan.DisableRules); len(unknown) > 0 {
		fmt.Fprintf(env.Stderr, "Warning: [scan] disable_rules names %s, which is no built-in rule, so it disables nothing. `spackle rules` lists the built-in ids.\n", strings.Join(unknown, ", "))
	}
	changes, err := planChanges(cfg, *compareTo, *notify, *since != "" || *changedOnly || *staged, *dryRun, env.Stderr)
	if err != nil {
		fmt.Fprintf(env.Stderr, "spackle scan: %v\n", err)
		return ExitUsage
	}
	tgt := "."
	if len(pos) == 1 {
		tgt = pos[0]
	}
	scopeFile := g.authorize
	var eng *engagement.Engagement
	if *engName != "" {
		e, file, err := engagementScope(&cfg, *engName, tgt, g.authorize, engagementNow(), env.Stderr)
		if err != nil {
			fmt.Fprintf(env.Stderr, "spackle scan: %v\n", err)
			return ExitUsage
		}
		eng, scopeFile = &e, file
	}

	ctx, stop := signal.NotifyContext(env.baseContext(), stopSignals...)
	defer stop()

	res, err := runEngine(ctx, engine.Options{Target: tgt, Config: cfg, Progress: env.Stderr, Confirm: confirmer(env, g.yes), Events: stream.writer(),
		ScopeFile: scopeFile, Yes: g.yes, Interactive: env.interactive(), Stdin: env.Stdin, Ref: *ref, Since: *since, Changed: *changedOnly, Staged: *staged, DiffScope: *diffScope, Resume: *resume, Force: *force, DryRun: *dryRun, RoutesFrom: *routesFrom, APISpec: *apiSpec, Archive: *archive, Documents: *documents, VulnFeed: *vulnFeed, AllowPull: *allowPull, Dockerfile: *dockerfile, VerifySecrets: *verifySecrets, ApproveAsks: *approveAsks, Pentest: *pentest,
	})
	if err != nil {
		fmt.Fprintf(env.Stderr, "spackle scan: %v\n", err)
		if errors.Is(err, engine.ErrRefused) {
			return ExitUsage
		}
		return ExitError
	}
	if res.Plan == nil {
		stream.ran(res.Run, res.RunDir)
	}
	if res.Plan != nil {
		if err := printPlan(env, cfg, *res.Plan); err != nil {
			fmt.Fprintf(env.Stderr, "spackle scan: %v\n", err)
			return ExitError
		}
		return ExitOK
	}
	if err := emit(env, cfg, res.Run, res.RunDir, signer); err != nil {
		fmt.Fprintf(env.Stderr, "spackle scan: %v\n", err)
		return ExitError
	}
	fmt.Fprintf(env.Stderr, "Run %s stored in %s\n", res.RunID, res.RunDir)
	if eng != nil {
		if err := eng.Attach(res.RunID, engagementNow()); err != nil {
			fmt.Fprintf(env.Stderr, "spackle scan: the run could not be added to engagement %s: %v\n", eng.Name, err)
			// The scan is stored, but the engagement does not know it:
			// not a success whatever the scan found.
			defer func() { code = ExitError }()
		} else {
			fmt.Fprintf(env.Stderr, "Added run %s to engagement %s.\n", res.RunID, eng.Name)
		}
	}
	if engine.Resumable(res.Run) {
		switch res.Run.Outcome {
		case ledger.OutcomeProviderFailed:
			fmt.Fprintf(env.Stderr, "The model provider failed on several investigations in a row (a rate limit, an outage or the network), so the run stopped. Once it answers again, retry the failed investigations and continue with the rest:\n  spackle scan %s %s\n", tgt, engine.ResumeFlags(res.Run))
		case ledger.OutcomeBudgetExhausted:
			fmt.Fprintf(env.Stderr, "The budget ran out before every planned investigation was done. To continue with the rest under a new budget:\n  spackle scan %s %s\n", tgt, engine.ResumeFlags(res.Run))
		default:
			fmt.Fprintf(env.Stderr, "%d investigation(s) failed on a provider error and were not done. To retry them:\n  spackle scan %s %s\n", engine.ProviderFailures(res.Run), tgt, engine.ResumeFlags(res.Run))
		}
	}
	for _, s := range res.Run.Skipped {
		if why, ok := strings.CutPrefix(s.Cap, ledger.CapModel); ok {
			fmt.Fprintf(env.Stderr, "Not a clean result: %s. The report lists what was not tested and why.\n", why)
		}
	}
	if res.Run.Outcome == ledger.OutcomeProviderFailed {
		// Most of the plan was not investigated: not a pass whatever the
		// report holds.
		return ExitError
	}
	if res.Run.Outcome == ledger.OutcomeInterrupted {
		// The report holds what was found before the interrupt. The run
		// did not finish, so it is not a pass whatever it found.
		fmt.Fprintf(env.Stderr, "The run was interrupted. The report covers only what was investigated before that.\n")
		if res.Run.TargetKind == string(target.KindNet) && res.Run.Map.NetNext < res.Run.Map.NetTotal {
			fmt.Fprintf(env.Stderr, "To try the addresses and ports it did not reach:\n  spackle scan %s --resume %s\n", tgt, res.Run.ID)
		}
		return ExitError
	}
	code = exitFor(cfg, res.Run)
	if changes != nil {
		if err := reportChanges(ctx, env, cfg, changes, res.Run, res.RunDir, signer); err != nil {
			fmt.Fprintf(env.Stderr, "spackle scan: %v\n", err)
			// The scan itself is done and stored. Findings at the
			// threshold keep their exit code; otherwise the failed change
			// report is what the caller has to hear about.
			if code == ExitOK {
				code = ExitError
			}
		}
	}
	return code
}

// runEngine is engine.Run. Tests replace it to reach the exit codes of
// runs that are hard to produce for real: an interrupt or an engine error.
var runEngine = engine.Run

// confirmer returns the function that asks the operator to accept the cost
// estimate before a model is called. With --yes, or for a local model that
// costs nothing, it does not ask. Without a terminal it refuses: a pipe is
// not consent to spend money.
func confirmer(env Env, yes bool) func(engine.Estimate) bool {
	if yes {
		return nil
	}
	return func(est engine.Estimate) bool {
		if est.Local {
			return true
		}
		if !env.interactive() {
			if env.NoInput {
				fmt.Fprintln(env.Stderr, "This run would call a paid model, and with --no-input or --json the question whether to proceed is not asked. Pass --yes to accept the estimate.")
			} else {
				fmt.Fprintln(env.Stderr, "This run would call a paid model and there is no terminal to confirm on.")
			}
			return false
		}
		fmt.Fprint(env.Stderr, "Proceed? [y/N] ")
		line, _ := bufio.NewReader(env.Stdin).ReadString('\n')
		answer := strings.ToLower(strings.TrimSpace(line))
		return answer == "y" || answer == "yes"
	}
}

// isTerminal reports whether r is a terminal somebody can answer a prompt
// on. The null device is a character device too and is not one. It is a
// variable only so tests can stand in for a terminal.
var isTerminal = func(r io.Reader) bool {
	f, ok := r.(*os.File)
	if !ok {
		return false
	}
	st, err := f.Stat()
	return err == nil && st.Mode()&os.ModeCharDevice != 0 && !isNullDevice(f, st)
}

// emit writes the requested report formats. The terminal format goes to
// stdout. Other formats go to --out when it is set, to stdout when exactly
// one format was requested, and otherwise stay in the run directory, where
// every format is always written. With a signer, every report file it
// writes gets a .sig next to it.
func emit(env Env, cfg config.Config, run report.Run, runDir string, signer *sshsig.Signer) error {
	report.LoadImages(runDir, &run)
	formats := cfg.Output.Formats
	for _, format := range formats {
		ext, _ := report.Ext(format)
		// With --json or --events standard output is not for reports: a
		// format that would be printed stays in the run directory.
		held := env.JSON || env.Events
		switch {
		case ext == "txt" && held:
		case ext == "txt":
			if err := report.Terminal(run, env.Stdout, wantColor(env.Stdout)); err != nil {
				return err
			}
		case cfg.Output.Dir != "":
			if err := os.MkdirAll(cfg.Output.Dir, 0o700); err != nil {
				return fmt.Errorf("create output directory %s: %w", cfg.Output.Dir, err)
			}
			path := filepath.Join(cfg.Output.Dir, "report."+ext)
			f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600) //nolint:gosec // the operator chose the output directory; reports can hold code and evidence, so owner-only like every other --out
			if err != nil {
				return fmt.Errorf("write %s: %w", path, err)
			}
			rerr := report.Render(format, run, f)
			if cerr := f.Close(); rerr == nil {
				rerr = cerr
			}
			if rerr != nil {
				return fmt.Errorf("write %s: %w", path, rerr)
			}
			if signer != nil {
				if err := signer.SignFile(path); err != nil {
					return err
				}
			}
			fmt.Fprintf(env.Stderr, "Wrote %s\n", path)
		case len(formats) == 1 && !held:
			if err := report.Render(format, run, env.Stdout); err != nil {
				return err
			}
		default:
			path := report.OutputFile(runDir, ext)
			// A run stored by an older Spackle may not have every format.
			if _, err := os.Stat(path); errors.Is(err, os.ErrNotExist) {
				if err := writeStored(path, format, run); err != nil {
					return err
				}
				if signer != nil {
					if err := signer.SignFile(path); err != nil {
						return err
					}
				}
			}
			fmt.Fprintf(env.Stderr, "Wrote %s\n", path)
		}
	}
	if env.JSON {
		// The result of --json is the JSON report, whatever else was asked.
		return report.Render("json", run, env.Stdout)
	}
	return nil
}

// writeStored renders one format into the run's reports directory.
func writeStored(path, format string, run report.Run) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return fmt.Errorf("write %s: %w", path, err)
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600) //nolint:gosec // path is inside the run directory
	if err != nil {
		return fmt.Errorf("write %s: %w", path, err)
	}
	rerr := report.Render(format, run, f)
	if cerr := f.Close(); rerr == nil {
		rerr = cerr
	}
	if rerr != nil {
		return fmt.Errorf("write %s: %w", path, rerr)
	}
	return nil
}

// exitFor returns ExitFindings when a finding that is still in the scanned
// code is at or above the configured threshold. That is an open finding, and
// also one with a patch available: the patch sits on a branch or in a patch
// file, and the code that was scanned is unchanged. With fail_on kev, the
// threshold is not a severity: any such finding whose CVE is in CISA's KEV
// catalog counts, and no other does. fail_on_confidence applies either way.
func exitFor(cfg config.Config, run report.Run) int {
	if cfg.Output.FailOn == "never" {
		return ExitOK
	}
	kev := cfg.Output.FailOn == "kev"
	threshold := finding.LabelRank(cfg.Output.FailOn)
	minConfidence := finding.ConfidenceRank(cfg.Output.FailOnConfidence)
	for _, f := range run.Findings {
		unresolved := f.Status == finding.StatusOpen || f.Status == finding.StatusPatchAvailable
		confident := finding.ConfidenceRank(f.Confidence.Level) >= minConfidence
		over := finding.LabelRank(f.Severity.Label) >= threshold
		if kev {
			over = f.KEV != nil
		}
		if unresolved && confident && over {
			return ExitFindings
		}
	}
	return ExitOK
}

// printPlan writes a dry run's plan: as JSON when json is the one requested
// format, as text otherwise.
func printPlan(env Env, cfg config.Config, p engine.Plan) error {
	if env.JSON || len(cfg.Output.Formats) == 1 && cfg.Output.Formats[0] == "json" {
		enc := json.NewEncoder(env.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(p)
	}
	w := env.Stdout
	fmt.Fprintf(w, "Dry run of %s (%s target, %s mode). Nothing was sent to a model and no run was stored.\n\n", p.Target, p.TargetKind, p.Mode)
	langs := "none recognized"
	if len(p.Languages) > 0 {
		langs = strings.Join(p.Languages, ", ")
	}
	fmt.Fprintf(w, "Files to read: %d (%s)\n", p.Files, langs)
	if len(p.NotRead) > 0 {
		fmt.Fprintf(w, "Not read: %d\n", len(p.NotRead))
		for _, n := range p.NotRead {
			fmt.Fprintf(w, "  %s\n", n)
		}
	}
	fmt.Fprintln(w, "\nSeeders:")
	for _, s := range p.Seeders {
		state := fmt.Sprintf("%d leads", s.Leads)
		switch {
		case !s.Available:
			state = "not available"
		case s.Error != "":
			state += ", failed: " + s.Error
		}
		line := fmt.Sprintf("  %-16s %s", s.Name, state)
		if s.Note != "" {
			line += " (" + s.Note + ")"
		}
		fmt.Fprintln(w, line)
	}
	fmt.Fprintf(w, "\nLeads: %d\n", p.Leads)
	for _, group := range []struct {
		label  string
		counts map[string]int
	}{{"By class", p.LeadsByClass}, {"By severity hint", p.LeadsBySeverity}} {
		keys := make([]string, 0, len(group.counts))
		for k := range group.counts {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		parts := make([]string, 0, len(keys))
		for _, k := range keys {
			parts = append(parts, fmt.Sprintf("%s %d", k, group.counts[k]))
		}
		if len(parts) > 0 {
			fmt.Fprintf(w, "  %s: %s\n", group.label, strings.Join(parts, ", "))
		}
	}
	if p.Mode == ledger.ModeAgentic {
		fmt.Fprintf(w, "\nInvestigations planned: up to %d\n", p.Investigations)
	}
	fmt.Fprintf(w, "\n%s\n", p.Estimate)
	for _, n := range p.Notes {
		fmt.Fprintf(w, "Note: %s\n", n)
	}
	return nil
}

// applyScanFlags puts the scan-only booleans given on the command line over
// the config, true or false; one not given leaves the file's value (#309).
func applyScanFlags(cfg *config.Config, fs *flag.FlagSet, secretsHistory, ignoreEarlier bool) {
	given := setFlags(fs)
	if given["secrets-history"] {
		cfg.Scan.SecretsHistory = secretsHistory
	}
	if given["ignore-earlier-runs"] {
		cfg.Scan.IgnoreEarlierRuns = ignoreEarlier
	}
}
