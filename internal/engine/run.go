package engine

import (
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/TMHSDigital/spackle/internal/budget"
	"github.com/TMHSDigital/spackle/internal/config"
	"github.com/TMHSDigital/spackle/internal/envelope"
	"github.com/TMHSDigital/spackle/internal/finding"
	"github.com/TMHSDigital/spackle/internal/gitx"
	proglang "github.com/TMHSDigital/spackle/internal/lang"
	"github.com/TMHSDigital/spackle/internal/ledger"
	"github.com/TMHSDigital/spackle/internal/llm"
	"github.com/TMHSDigital/spackle/internal/mapper"
	"github.com/TMHSDigital/spackle/internal/redact"
	"github.com/TMHSDigital/spackle/internal/seed"
	"github.com/TMHSDigital/spackle/internal/sshsig"
	"github.com/TMHSDigital/spackle/internal/syntax"
	"github.com/TMHSDigital/spackle/internal/target"
	"github.com/TMHSDigital/spackle/internal/textx"
	"github.com/TMHSDigital/spackle/internal/walk"
)

type runner struct {
	opts     Options
	cfg      config.Config
	led      *ledger.Writer
	runDir   string
	runID    string
	progress io.Writer
	clock    func() time.Time
	provs    *providers
	budget   *budget.Budget
	sealer   *envelope.Sealer
	pricer   llm.Pricer
	lab      *lab
	// changed is the file set of a diff scan (--since); nil for a full scan.
	changed map[string]bool
	// resume is the earlier run a resumed scan continues; nil otherwise.
	resume *resumeState
	// inline applies the spackle:ignore comments of a scanned directory;
	// nil when there are none or [scan] inline_suppressions is false.
	inline *finding.InlineMatcher
	// ended is set once the ledger has its run.end event.
	ended bool
	// signer signs the reports and the ledger; nil when signing is off.
	signer *sshsig.Signer
	// recorded holds the ids of findings persist appended to the ledger
	// before recordFindings runs. An event cannot be taken back, so the
	// max-findings cap keeps them. Only persist writes it.
	recorded map[string]bool
	// root is the scanned directory that finding fingerprints read the
	// flagged lines from; empty for a running target. sources caches the
	// redacted lines of each file read (nil when it could not be read).
	root    string
	srcMu   sync.Mutex
	sources map[string][]string
	// earlier holds the dismissals of earlier runs of the same target, by
	// fingerprint, and carried the leads among them this run left out of
	// planning, by lead id. Both are nil when there are none (see
	// carryEarlier).
	earlier map[string]earlierDismissal
	carried map[string]earlierDismissal
}

// maxFingerprintFile is the largest file whose lines a fingerprint reads.
const maxFingerprintFile = 8 << 20

// fingerprint sets f.Fingerprint from the flagged lines of the scanned
// code, redacted as the rest of Spackle sees them. A file that cannot be
// read, or a finding without one, gets a fingerprint without the text.
func (r *runner) fingerprint(f *finding.Finding) {
	if f.Fingerprint != "" {
		return
	}
	var lines []string
	if file := f.Location.File; file != "" && r.root != "" {
		r.srcMu.Lock()
		defer r.srcMu.Unlock()
		var ok bool
		if lines, ok = r.sources[file]; !ok {
			lines = readSourceLines(r.root, file)
			if r.sources == nil {
				r.sources = map[string][]string{}
			}
			r.sources[file] = lines
		}
	}
	f.Fingerprint, f.PriorFingerprints = finding.MakeFingerprints(f.Class, f.Location, lines)
}

// SourceReader reads the files of a scanned directory as the fingerprint
// reads them, for a comparison that asks whether an earlier finding's code
// is still there. It returns nil when root is empty or is not a directory
// now: the code is not at hand.
func SourceReader(root string) func(file string) []string {
	if root == "" {
		return nil
	}
	if st, err := os.Stat(root); err != nil || !st.IsDir() {
		return nil
	}
	return func(file string) []string { return readSourceLines(root, file) }
}

// readSourceLines returns the redacted lines of file under root, or nil
// when it leaves root, is too large or cannot be read.
func readSourceLines(root, file string) []string {
	p, err := walk.Resolve(root, filepath.FromSlash(file))
	if err != nil {
		return nil
	}
	if st, err := os.Stat(p); err != nil || !st.Mode().IsRegular() || st.Size() > maxFingerprintFile {
		return nil
	}
	b, err := os.ReadFile(p) //nolint:gosec // walk.Resolve keeps p inside the scanned root
	if err != nil {
		return nil
	}
	// Masked, not Apply: a marker's hash is keyed per process, and a
	// fingerprint must come out the same in every run.
	text := redact.Mask(strings.ReplaceAll(string(b), "\r\n", "\n"))
	return strings.Split(text, "\n")
}

func (r *runner) say(format string, a ...any) {
	if r.progress != nil {
		fmt.Fprintf(r.progress, format+"\n", a...)
	}
}

// Run executes the pipeline.
func Run(ctx context.Context, opts Options) (_ Result, err error) {
	clock := clockOr(opts.Clock)
	say := func(format string, a ...any) { progressf(opts.Progress, format, a...) }
	tgt, err := target.Classify(opts.Target)
	if err != nil {
		return Result{}, fmt.Errorf("%w: %w", ErrRefused, err)
	}
	if opts.Config.Scan.Baseline != "" {
		b, berr := finding.LoadBaseline(opts.Config.Scan.Baseline)
		if berr != nil {
			return Result{}, fmt.Errorf("%w: %w. Write one with: spackle baseline <run-id> --out %s", ErrRefused, berr, opts.Config.Scan.Baseline)
		}
		opts.baseline = finding.NewBaselineMatcher(b, clock())
	}
	// A flag that only one kind of target reads is refused for the others,
	// so it is never accepted and then silently dropped.
	if opts.Archive && !tgt.Live() {
		return Result{}, fmt.Errorf("%w: --archive looks up the history of a running application, and %s is not one. Give the URL of the running application as the target", ErrRefused, tgt.Display)
	}
	if opts.Documents && !tgt.Live() {
		return Result{}, fmt.Errorf("%w: --documents reads the documents a running application serves, and %s is not one. Give the URL of the running application as the target", ErrRefused, tgt.Display)
	}
	if opts.VulnFeed != "" && tgt.Kind != target.KindNet {
		return Result{}, fmt.Errorf("%w: --vuln-feed matches the services found by a network scan, and %s is not a network range. Give a net: target", ErrRefused, tgt.Display)
	}
	if (opts.AllowPull || opts.Dockerfile != "") && tgt.Kind != target.KindImage {
		return Result{}, fmt.Errorf("%w: --allow-pull and --dockerfile are for a container image, and %s is not one. Give an image:<name> target", ErrRefused, tgt.Display)
	}
	if tgt.Kind == target.KindImage {
		if opts.DryRun || diffBase(opts) != nil || opts.Resume != "" || opts.Ref != "" {
			return Result{}, fmt.Errorf("%w: --dry-run, --ref, --since, --changed and --resume are for a directory or a git URL, and %s is a container image", ErrRefused, tgt.Display)
		}
		return runImage(ctx, opts, tgt, clock)
	}
	if tgt.Kind == target.KindNet {
		if opts.DryRun || diffBase(opts) != nil {
			return Result{}, fmt.Errorf("%w: --dry-run, --since and --changed are for a directory, and %s is a network range", ErrRefused, tgt.Display)
		}
		return runNetwork(ctx, opts, tgt, clock)
	}
	if tgt.Live() {
		if opts.DryRun {
			return Result{}, fmt.Errorf("%w: --dry-run is for a directory or a git URL. For a running target, the scope file states what a scan may send", ErrRefused)
		}
		if diffBase(opts) != nil {
			return Result{}, fmt.Errorf("%w: --since and --changed limit a scan of a directory to its changed files, and %s is a running target", ErrRefused, tgt.Display)
		}
		if opts.Resume != "" {
			return Result{}, fmt.Errorf("%w: --resume continues a scan of a directory, and %s is a running target", ErrRefused, tgt.Display)
		}
		return runLive(ctx, opts, tgt, clock)
	}
	if opts.Pentest {
		return Result{}, fmt.Errorf("%w: --pentest runs penetration-testing tasks against a running application, and %s is not one. Give the URL of the running application as the target", ErrRefused, tgt.Display)
	}
	if opts.RoutesFrom != "" {
		return Result{}, fmt.Errorf("%w: --routes-from adds the routes found in source code to the crawl of a running application, and %s is not one. Give the URL of the running application as the target", ErrRefused, tgt.Display)
	}
	if opts.APISpec != "" {
		return Result{}, fmt.Errorf("%w: --api-spec adds the operations of an API description to the crawl of a running application, and %s is not one. Give the URL of the running application as the target", ErrRefused, tgt.Display)
	}

	if opts.VerifySecrets {
		if err := secretVerifyAllowed(opts); err != nil {
			return Result{}, err
		}
	}

	// Everything that can refuse the run is checked before a run directory
	// exists, so a refused run has no run directory and no ledger. The
	// clone of a git URL target is removed again; the map cache can stay.
	agentic := opts.Config.Model.Configured()
	provs := newProviders(opts.Config, opts.ProviderFactory)
	var defaultProv llm.Provider
	if agentic {
		if defaultProv, err = preflightModel(provs, config.StageInvestigator); err != nil {
			return Result{}, fmt.Errorf("%w: %w", ErrRefused, err)
		}
	}

	runID, err := runIDFor(opts.RunID, opts.Config.StateDir, clock)
	if err != nil {
		return Result{}, err
	}
	stateDir := opts.Config.StateDir
	if err := validateScanOptions(opts, tgt, agentic); err != nil {
		return Result{}, err
	}
	tree, err := prepareTree(ctx, &opts, tgt, runID, agentic)
	if err != nil {
		return Result{}, err
	}
	// The clone belongs to the run. When no run comes of it (it is
	// refused, not confirmed, or a dry run), nothing would ever list
	// or remove the clone, so it is removed here.
	runCreated := false
	if tree.clone != "" {
		defer func() {
			if !runCreated {
				_ = os.RemoveAll(tree.clone)
			}
		}()
	}
	if tree.cleanup != nil {
		defer tree.cleanup()
	}
	root, scanRoot, resume, changed, keep := tree.root, tree.scanRoot, tree.resume, tree.changed, tree.keep

	// Map and seed before asking for confirmation, so the estimate reflects
	// the real number of leads. Neither stage uses a model or costs money.
	say("Mapping %s", tgt.Display)
	// The mapper hands the text of each file it reads to the seeders, so a
	// file is read once per scan.
	texts := walk.NewTexts()
	// Likewise the parse of a route file: the mapper parses it for its
	// routes, and the code rules take that parse instead of parsing again.
	seedCtx := syntax.WithParses(ctx, syntax.NewParses())
	mapOpts := mapper.Options{CacheDir: CacheDir(stateDir), Walk: walkOptions(opts.Config), Texts: texts}
	if d := diffBase(opts); d != nil && (d.changed || tree.stagedInPlace) {
		// The files of a --changed scan are exactly where the work tree
		// differs from HEAD, so the cached map of HEAD covers the rest. So
		// are the staged files when the working tree holds exactly what
		// is staged.
		mapOpts.Changed = changed
	}
	m, err := mapper.Build(seedCtx, scanRoot, mapOpts)
	if err != nil {
		return Result{}, fmt.Errorf("%w: %w", ErrRefused, err)
	}
	seeders := opts.Seeders
	if seeders == nil {
		seeders = seed.All()
	}
	seeders = scanSeeders(seeders, opts.Config)
	say("Running %d seeders", len(seeders))
	// A diff scan seeds only the changed files, so leads elsewhere neither
	// cost a read nor count against a seeder's lead cap.
	if changed != nil {
		// A diff scan seeds only the changed files, but the model may read
		// any file: credentials in the others are registered for
		// redaction too.
		seed.RememberSecrets(ctx, m.Files)
	}
	leads, statuses, leftOut, outside := seed.RunAllScoped(seedCtx, seeders, scanRoot, m.Files, texts, changed, keep)
	reachNote := seed.GoReachability(ctx, scanRoot, leads, opts.Config.Offline)
	if n := seed.ImportReachability(ctx, m.Files, func(f walk.File) (string, bool) {
		if t, ok := texts.Get(f.Abs); ok {
			return t, true
		}
		t, err := walk.ReadText(f.Abs)
		return t, err == nil
	}, leads); n != "" {
		reachNote = strings.TrimSpace(reachNote + " " + n)
	}
	var historyNote string
	if opts.Config.Scan.SecretsHistory {
		if diffBase(opts) == nil {
			say("Scanning the commit history for secrets")
		} else {
			say("Scanning the commits of the range for secrets")
		}
		var hl []seed.Lead
		var hst *seed.Status
		hl, hst, historyNote = historySecrets(ctx, scanRoot, diffBase(opts), tree.clone != "")
		leads = append(leads, hl...)
		if hst != nil {
			statuses = append(statuses, *hst)
		}
	}
	// Seeders run side by side, and a credential one of them found by
	// structure is redacted everywhere only from then on. Redacting the
	// snippets again once all are done makes them the same every run.
	for i := range leads {
		leads[i].Snippet, _ = redact.ApplyIn(leads[i].File, leads[i].Snippet)
	}
	var secretNote string
	if opts.VerifySecrets && !opts.DryRun {
		say("Checking found secrets with their issuers")
		secretNote = verifySecrets(ctx, leads)
	}
	leads, scanNotes := applyScanConfig(leads, opts.Config.Scan)
	if secretNote != "" {
		scanNotes = append(scanNotes, secretNote)
	}
	if note := applyIntel(ctx, stateDir, leads, clock()); note != "" {
		scanNotes = append(scanNotes, note)
	}
	if reachNote != "" {
		scanNotes = append(scanNotes, reachNote)
	}
	if historyNote != "" {
		scanNotes = append(scanNotes, historyNote)
	}
	if changed != nil {
		scanNotes = append(scanNotes, diffNote(diffBase(opts).label, len(changed), leftOut))
		if opts.Staged {
			scanNotes = append(scanNotes, stagedNote(ctx, root, stateDir, changed, tree.stagedInPlace))
			if tree.stagedNoFix {
				scanNotes = append(scanNotes, stagedNoFixNote)
			}
		}
		if keep != nil {
			scanNotes = append(scanNotes, diffLinesNote(outside))
		}
	}
	statuses = countLeads(statuses, leads)
	if resume != nil {
		scanNotes = append(scanNotes, fmt.Sprintf("Resumed from run %s: the %d investigations it planned and did not reach are continued with a new budget, and its findings are carried into this report.", resume.runID, len(resume.intents)))
	}
	if note := semgrepIgnoredNote(opts.Config.Ignored); note != "" {
		scanNotes = append(scanNotes, note)
	}
	if note := testConfigNote("command", opts.Config.Test.Command); agentic && note != "" {
		scanNotes = append(scanNotes, note)
	}

	if opts.DryRun {
		return Result{Plan: buildPlan(opts, tgt, m, leads, statuses, scanNotes, agentic, defaultProv, provs)}, nil
	}
	// A scanner that failed is coverage the run does not have: say so where
	// a CI log shows it, not only in the report's coverage table.
	for _, st := range statuses {
		if st.Available && st.Error != "" {
			say("Warning: %s failed, so its checks are missing from this run: %s", st.Name, st.Error)
		}
	}

	if agentic {
		est := estimate(opts.Config, defaultProv, llm.NewPricer(llm.PricesFromConfig(opts.Config.Pricing)), len(leads))
		say("%s", est.String())
		if err := confirmEstimate(opts.Config, opts.Config.ForStage(config.StageInvestigator), est, opts.Confirm); err != nil {
			return Result{}, err
		}
		if err := refuseUnpricedStages(opts.Config, provs, opts.Confirm, config.Stages...); err != nil {
			return Result{}, err
		}
	}

	r, err := newRun(opts, opts.Config, runID, clock, provs)
	if err != nil {
		return Result{}, err
	}
	r.root = scanRoot
	runCreated = true
	defer r.done(&err)
	r.changed, r.resume = changed, resume
	r.inline = inlineSuppressions(opts.Config.Scan, m.Files, texts, leads)
	if agentic {
		rt, derr := detectRuntime(ctx, opts.DetectRuntime, r.cfg.Sandbox.Runtime)
		why := ""
		if derr != nil {
			rt, why = nil, firstSentence(derr.Error())
		}
		r.lab = r.newLab(scanRoot, m.Tests, rt, why)
	}

	commit, repoPrefix := "", ""
	if gitx.HasTracked(ctx, root) {
		commit, _ = gitx.HeadSHA(ctx, root)
		repoPrefix, _ = gitx.Prefix(ctx, root)
	}
	start := ledger.RunStart{
		Command: ledger.CommandScan,
		Target:  tgt.Display, TargetKind: string(tgt.Kind), Commit: commit, Ref: opts.Ref, RepoPrefix: repoPrefix,
		Mode:      ledger.ModeDeterministic,
		Isolation: "not used: no proof of concept was run",
	}
	if tgt.Kind == target.KindPath {
		start.TargetPath = root
	}
	if resume != nil {
		start.ResumedFrom = resume.runID
		// A run that resumes this one reads the list back: see loadResume.
		for id := range resume.handled {
			start.HandledLeads = append(start.HandledLeads, id)
		}
		slices.Sort(start.HandledLeads)
	}
	start.Since, start.Changed, start.Staged = opts.Since, opts.Changed, opts.Staged
	if linesScope(opts.DiffScope) {
		start.DiffScope = DiffScopeLines
	}
	if agentic {
		start.Mode, start.Provider, start.Model = ledger.ModeAgentic, defaultProv.Name(), defaultProv.Model()
		start.Isolation = r.lab.isolation()
	}
	// Earlier dismissals of this directory rank the leads; a resumed run
	// carries the findings of the run it continues instead.
	// [scan] ignore_earlier_runs turns this off.
	if agentic && resume == nil && tgt.Kind == target.KindPath && !opts.Config.Scan.IgnoreEarlierRuns {
		if note := r.carryEarlier(root, leads); note != "" {
			scanNotes = append(scanNotes, note)
		}
	}
	startSeq, err := r.begin(start)
	if err != nil {
		return Result{}, err
	}

	mapSeq, leadSeq, err := r.recordMapAndLeads(startSeq, m, scanNotes, statuses, leads)
	if err != nil {
		return Result{}, err
	}

	var findings []finding.Finding
	var parent map[string]int64
	outcome := ledger.OutcomeCompleted
	if agentic {
		findings, parent, outcome, err = r.agentic(ctx, scanRoot, m, leads, leadSeq, mapSeq)
		if err != nil {
			return Result{}, err
		}
	} else {
		findings, parent, err = r.deterministic(leads, leadSeq)
		if err != nil {
			return Result{}, err
		}
	}

	annotateFindings(findings, leads)
	findings = finding.Rank(finding.Dedup(findings))
	if err := r.recordFindings(mapSeq, findings, parent); err != nil {
		return Result{}, err
	}

	return r.end(startSeq, outcome)
}

// validateScanOptions refuses the option combinations a scan of a
// directory or a git URL cannot honor.
func validateScanOptions(opts Options, tgt target.Target, agentic bool) error {
	if tgt.Kind == target.KindGit && opts.Config.Offline {
		return fmt.Errorf("%w: %w: cloning %s would leave this machine. Clone it yourself and scan the directory, or turn offline mode off: drop --offline, or pass --offline=false when the config sets offline = true", ErrRefused, llm.ErrOffline, tgt.Display)
	}
	if opts.Config.Offline && opts.Config.Fix.PR && opts.Config.Fix.On() {
		return fmt.Errorf("%w: %w: --pr pushes a branch and calls gh to open a pull request, which would leave this machine. Drop --pr (or pr in [fix]) and push the fix branch yourself, or turn offline mode off: drop --offline, or pass --offline=false when the config sets offline = true", ErrRefused, llm.ErrOffline)
	}
	if opts.Ref != "" && tgt.Kind != target.KindGit {
		return fmt.Errorf("%w: --ref names a branch or tag of a git URL target, and %s is not one. For a directory, check out the branch yourself", ErrRefused, tgt.Display)
	}
	if opts.Resume != "" {
		switch {
		case tgt.Kind != target.KindPath:
			return fmt.Errorf("%w: --resume continues a scan of a directory, and %s is not one", ErrRefused, tgt.Display)
		case opts.DryRun:
			return fmt.Errorf("%w: --resume and --dry-run cannot be combined: a dry run plans nothing to continue", ErrRefused)
		case !agentic:
			return fmt.Errorf("%w: --resume continues the investigations of an earlier run, which needs a model. Set [model] in spackle.toml, or pass --provider and --model", ErrRefused)
		}
	}
	if countTrue(opts.Since != "", opts.Changed, opts.Staged) > 1 {
		return fmt.Errorf("%w: --since, --changed and --staged choose different file sets; give one", ErrRefused)
	}
	if opts.Staged && opts.Resume != "" {
		return fmt.Errorf("%w: --staged scans what the next commit would contain, which changes with every git add, so it cannot resume a run. Scan again with --staged", ErrRefused)
	}
	if d := diffBase(opts); d != nil && tgt.Kind != target.KindPath {
		return fmt.Errorf("%w: %s", ErrRefused, d.notLocal(tgt.Display))
	}
	return nil
}

// scanTree is the tree a scan reads, as prepareTree leaves it.
type scanTree struct {
	// root is the absolute target directory, or the clone of a git URL.
	root string
	// scanRoot is what the stages read: root, or the export of the
	// index for a --staged scan.
	scanRoot string
	// clone is the clone of a git URL target, removed when no run comes
	// of it; empty otherwise.
	clone string
	// cleanup removes the export of a --staged scan; nil otherwise.
	cleanup func()
	resume  *resumeState
	changed map[string]bool
	keep    func(seed.Lead) bool
	// stagedNoFix is set when a --staged scan turned fixes off.
	stagedNoFix bool
	// stagedInPlace is set when a --staged scan reads the working tree,
	// which holds exactly the staged content (#183), instead of an export.
	stagedInPlace bool
}

// prepareTree clones a git URL target, loads the run a resumed scan
// continues, lists the files of a diff scan and exports the index of a
// --staged scan. It adjusts opts to what it finds. On an error nothing
// it made is left behind.
func prepareTree(ctx context.Context, opts *Options, tgt target.Target, runID string, agentic bool) (t scanTree, err error) {
	stateDir := opts.Config.StateDir
	t.root = tgt.Raw
	defer func() {
		if err != nil && t.clone != "" {
			_ = os.RemoveAll(t.clone)
		}
	}()
	if tgt.Kind == target.KindGit {
		t.root = CloneDir(stateDir, runID)
		if opts.Ref != "" {
			progressf(opts.Progress, "Cloning %s at %s", tgt.Display, opts.Ref)
		} else {
			progressf(opts.Progress, "Cloning %s", tgt.Display)
		}
		// git clone would create the directory with the user's umask. Made
		// here first, owner-only like the rest of the state directory, it
		// keeps the cloned source as private as the run's own files.
		if err := os.MkdirAll(t.root, 0o700); err != nil {
			return scanTree{}, fmt.Errorf("%w: %w", ErrRefused, err)
		}
		if err := gitx.CloneRef(ctx, tgt.Raw, t.root, opts.Ref); err != nil {
			_ = os.RemoveAll(t.root)
			return scanTree{}, fmt.Errorf("%w: %w", ErrRefused, err)
		}
		t.clone = t.root
	}
	// Every later stage needs an absolute root: the tool registry refuses a
	// relative one, because a relative path would silently mean "wherever
	// the process happens to be".
	if abs, aerr := filepath.Abs(t.root); aerr == nil {
		t.root = abs
	}

	if opts.Resume != "" {
		resume, err := loadResume(ctx, stateDir, opts.Resume, t.root, opts.Force)
		if err != nil {
			return scanTree{}, fmt.Errorf("%w: %w", ErrRefused, err)
		}
		// A resumed run covers the files the earlier run covered. Without
		// a diff flag it takes the earlier run's; a different one would
		// mix two file sets in one report.
		switch {
		case diffBase(*opts) == nil:
			opts.Since, opts.Changed = resume.since, resume.changed
		case opts.Since != resume.since || opts.Changed != resume.changed:
			return scanTree{}, fmt.Errorf("%w: --resume: run %s was %s, and this scan asks for %s. Resume it without --since or --changed to keep its file set",
				ErrRefused, resume.runID, describeDiffBase(resume.since, resume.changed), describeDiffBase(opts.Since, opts.Changed))
		}
		// The same holds for the scope inside the changed files.
		switch {
		case opts.DiffScope == "":
			opts.DiffScope = resume.diffScope
		case (resume.since != "" || resume.changed) && linesScope(opts.DiffScope) != linesScope(resume.diffScope):
			return scanTree{}, fmt.Errorf("%w: --resume: run %s reported %s, and this scan asks for --diff-scope %s. Resume it without --diff-scope to keep its scope",
				ErrRefused, resume.runID, describeDiffScope(resume.diffScope), opts.DiffScope)
		}
		t.resume = resume
	}
	if err := checkDiffScope(*opts); err != nil {
		return scanTree{}, fmt.Errorf("%w: %w", ErrRefused, err)
	}

	// A diff scan needs its file list before anything else is done, so a
	// revision git does not know refuses the run at once.
	if diffBase(*opts) != nil {
		if t.changed, err = changedSince(ctx, t.root, diffBase(*opts), stateDir); err != nil {
			return scanTree{}, fmt.Errorf("%w: %w", ErrRefused, err)
		}
		if linesScope(opts.DiffScope) {
			lines, lerr := changedLines(ctx, t.root, diffBase(*opts), stateDir)
			if lerr != nil {
				return scanTree{}, fmt.Errorf("%w: %w", ErrRefused, lerr)
			}
			t.keep = onChangedLines(lines)
		}
	}
	// A --staged scan reads what the commit will contain: the staged
	// content, exported from the index. Everything that reads the files
	// (map, seeders, investigations, fingerprints) reads the export; the
	// run still records the checkout as its target, and the paths are the
	// same relative ones.
	t.scanRoot = t.root
	if opts.Staged {
		// The usual case: the working tree holds exactly what is staged.
		// It is then read in place, with the cached map of HEAD, so the
		// hook's cost follows the commit, not the repository.
		staged := make([]string, 0, len(t.changed))
		for f := range t.changed {
			staged = append(staged, f)
		}
		sort.Strings(staged)
		inPlace, ierr := gitx.StagedReadableInPlace(ctx, t.root, staged, stateDirUnder(t.root, stateDir)...)
		switch {
		case ierr == nil && inPlace:
			t.stagedInPlace = true
		default:
			if t.scanRoot, t.cleanup, err = exportStaged(ctx, t.root, stateDir, runID); err != nil {
				return scanTree{}, fmt.Errorf("%w: %w", ErrRefused, err)
			}
		}
		// A fix is built on the working tree, which is not what was
		// scanned, so a staged scan writes none.
		if agentic && opts.Config.Fix.On() {
			off := false
			opts.Config.Fix.Enabled = &off
			t.stagedNoFix = true
		}
	}
	return t, nil
}

// buildPlan says what a scan would read, run and cost, for --dry-run.
func buildPlan(opts Options, tgt target.Target, m mapper.Map, leads []seed.Lead, statuses []seed.Status, scanNotes []string, agentic bool, defaultProv llm.Provider, provs *providers) *Plan {
	plan := &Plan{
		Target: tgt.Display, TargetKind: string(tgt.Kind), Mode: ledger.ModeDeterministic,
		Files: m.FileCount, Languages: m.LanguageNames(), NotRead: []string{}, Seeders: statuses,
		Leads: len(leads), LeadsByClass: map[string]int{}, LeadsBySeverity: map[string]int{},
		Estimate: "No model is configured: the scan runs the deterministic stages only and costs nothing.",
		Notes:    append([]string{}, scanNotes...),
	}
	if plan.Languages == nil {
		plan.Languages = []string{}
	}
	for _, s := range m.Skipped {
		plan.NotRead = append(plan.NotRead, fmt.Sprintf("%s (%s)", s.Rel, s.Reason))
	}
	for _, l := range leads {
		plan.LeadsByClass[l.Class]++
		plan.LeadsBySeverity[l.Severity]++
	}
	if agentic {
		est := estimate(opts.Config, defaultProv, llm.NewPricer(llm.PricesFromConfig(opts.Config.Pricing)), len(leads))
		plan.Mode, plan.Model = ledger.ModeAgentic, est.Model
		plan.Investigations, plan.Estimate = est.Investigations, est.String()
		// With nobody to confirm the estimate, the real run is
		// refused when its dollar cap cannot hold. A dry run is how
		// a CI setup is checked, so it says so here. With somebody to
		// confirm it but no terminal to answer on, the real run of a
		// paid model is refused too.
		switch {
		case opts.Confirm == nil:
			why := unpricedRefusal(opts.Config, opts.Config.ForStage(config.StageInvestigator), est)
			if why == "" {
				why = unpricedStage(opts.Config, provs, config.Stages...)
			}
			if why != "" {
				plan.Notes = append(plan.Notes, "A real run with these settings would be refused: "+why)
			}
		case !est.Local && !opts.Interactive:
			plan.Notes = append(plan.Notes, "A real run with these settings would be refused: there is no terminal to confirm the estimate on. Pass --yes to accept it in advance.")
		}
	}
	if tgt.Kind == target.KindGit {
		plan.Notes = append(plan.Notes, "The repository was cloned to map it, and the clone was removed again.")
	}
	return plan
}

// recordMapAndLeads writes what mapping and seeding found to the ledger:
// the map, its notes, the seeder statuses and every lead. It returns the
// sequence number of the map event and of each lead event.
func (r *runner) recordMapAndLeads(startSeq int64, m mapper.Map, scanNotes []string, statuses []seed.Status, leads []seed.Lead) (mapSeq int64, leadSeq map[string]int64, err error) {
	mapSeq, err = r.led.Append(startSeq, ledger.TypeMap, mapSummary(m))
	if err != nil {
		return 0, nil, err
	}
	for _, s := range m.Skipped {
		if _, err := r.led.Append(mapSeq, ledger.TypeNote, fmt.Sprintf("Not read: %s (%s)", s.Rel, s.Reason)); err != nil {
			return 0, nil, err
		}
	}
	for _, note := range scanNotes {
		if _, err := r.led.Append(mapSeq, ledger.TypeNote, note); err != nil {
			return 0, nil, err
		}
	}
	for _, l := range m.Languages {
		if !proglang.Supported(l.Lang) && l.Files > 0 && isAppLanguage(l.Lang) {
			note := fmt.Sprintf("%s (%d files): findings and analysis only. Proofs are auto-run for %s in this version.", l.Lang, l.Files, proglang.DisplayList())
			if _, err := r.led.Append(mapSeq, ledger.TypeNote, note); err != nil {
				return 0, nil, err
			}
		}
	}
	for _, st := range statuses {
		if _, err := r.led.Append(mapSeq, ledger.TypeSeeder, ledger.SeederStatus(st)); err != nil {
			return 0, nil, err
		}
	}
	leadSeq = map[string]int64{}
	for _, l := range leads {
		seq, err := r.led.Append(mapSeq, ledger.TypeLead, l)
		if err != nil {
			return 0, nil, err
		}
		leadSeq[l.ID] = seq
	}
	return mapSeq, leadSeq, nil
}

// persist appends one finished finding to the ledger at once, so an
// interrupt or a later failure cannot lose it, and remembers it in
// runner.recorded so the max-findings cap keeps it. A finding that does not
// validate is not written here: recordFindings writes its reject when the
// run ends. persist and recordFindings are the only two writers of
// findings to the ledger of a code scan or a running-target scan.
func (r *runner) persist(seq int64, f finding.Finding) error {
	if f.Validate() != nil {
		return nil
	}
	r.prepare(&f)
	if _, err := r.led.Append(seq, ledger.TypeFinding, f); err != nil {
		return err
	}
	if r.recorded == nil {
		r.recorded = map[string]bool{}
	}
	r.recorded[f.ID] = true
	return nil
}

// capFindings applies a max-findings limit to ranked findings. The ones in
// recorded are already in the ledger, and an event cannot be taken back, so
// they are always kept and come first in the count; the rest fill what
// room is left, in rank order. dropped describes the findings left out,
// and over is how many recorded findings exceed the limit on their own
// (zero while investigations are planned within the cap).
func capFindings(findings []finding.Finding, recorded map[string]bool, limit int) (kept []finding.Finding, dropped []string, over int) {
	if limit <= 0 || len(findings) <= limit {
		return findings, nil, 0
	}
	var rest []finding.Finding
	for _, f := range findings {
		if recorded[f.ID] {
			kept = append(kept, f)
		} else {
			rest = append(rest, f)
		}
	}
	over = max(len(kept)-limit, 0)
	room := min(max(limit-len(kept), 0), len(rest))
	for _, f := range rest[room:] {
		dropped = append(dropped, fmt.Sprintf("%s %s (%s)", f.ID, f.Title, f.Location))
	}
	return finding.Rank(append(kept, rest[:room]...)), dropped, over
}

// recordFindings applies the max-findings cap and appends the findings to
// the ledger when the run ends. findings are ranked again once the baseline
// is applied: the cap keeps the first ones and lists the rest in a budget
// skip event under mapSeq.
// Findings that persist already wrote are kept whatever their rank (see
// capFindings), because the report would load them anyway; if they alone
// exceed the cap, a note says so. A finding that does not validate is a
// Spackle bug, not a target problem, and is recorded as a reject instead
// of being reported.
func (r *runner) recordFindings(mapSeq int64, findings []finding.Finding, parent map[string]int64) error {
	// The baseline is applied before the cap, so an accepted finding ranks
	// after the open ones instead of taking their places, and an entry
	// whose finding the cap leaves out still counts as used.
	findings = append([]finding.Finding(nil), findings...)
	for i := range findings {
		if findings[i].Validate() == nil {
			r.prepare(&findings[i])
		}
	}
	findings = finding.Rank(findings)
	if limit := r.cfg.Budget.MaxFindings; limit > 0 && len(findings) > limit {
		var dropped []string
		var over int
		findings, dropped, over = capFindings(findings, r.recorded, limit)
		if _, err := r.led.Append(mapSeq, ledger.TypeBudgetSkip, ledger.BudgetSkip{Cap: fmt.Sprintf("max findings (%d)", limit), Skipped: dropped}); err != nil {
			return err
		}
		if over > 0 {
			note := fmt.Sprintf("%d findings were already recorded when the max findings cap of %d applied, so the report holds %d more than the cap.", limit+over, limit, over)
			if _, err := r.led.Append(mapSeq, ledger.TypeNote, note); err != nil {
				return err
			}
		}
	}
	for _, f := range findings {
		if ok, err := acceptFinding(r.led, parent[f.ID], &f, ledger.RejectEngine, f.ID); err != nil {
			return err
		} else if !ok {
			continue
		}
		r.prepare(&f)
		if _, err := r.led.Append(parent[f.ID], ledger.TypeFinding, f); err != nil {
			return err
		}
	}
	return r.noteBaseline(mapSeq)
}

// acceptFinding validates a finding before it is recorded. A finding that
// does not validate is recorded as a draft.reject event of stage, under
// seq and named by intent, and is not accepted.
func acceptFinding(led *ledger.Writer, seq int64, f *finding.Finding, stage, intent string) (bool, error) {
	verr := f.Validate()
	if verr == nil {
		return true, nil
	}
	_, err := led.Append(seq, ledger.TypeReject, ledger.Reject{Stage: stage, Intent: intent, Reason: verr.Error()})
	return false, err
}

// prepare completes a finding before it is written to the ledger: it sets
// the fingerprint, then applies the baseline, which matches on it.
func (r *runner) prepare(f *finding.Finding) {
	r.fingerprint(f)
	if !r.opts.baseline.Apply(f) {
		r.inline.Apply(f)
	}
}

// inlineSuppressions reads the spackle:ignore comments of the scanned
// files, and the rule of every lead, so a comment can name either. The
// comments are target content: they only change the status of a finding
// they match, after it is investigated, so they cannot reach the plan,
// the budget, the scope or what a tool may do.
func inlineSuppressions(cfg config.Scan, files []walk.File, texts *walk.Texts, leads []seed.Lead) *finding.InlineMatcher {
	if !cfg.InlineOn() {
		return nil
	}
	var all []finding.InlineSuppression
	for _, f := range files {
		text, ok := texts.Get(f.Abs)
		if !ok {
			t, err := walk.ReadText(f.Abs)
			if err != nil {
				continue
			}
			text = t
		}
		all = append(all, finding.ParseInline(f.Rel, text)...)
	}
	if len(all) == 0 {
		return nil
	}
	m := finding.NewInlineMatcher(all)
	for _, l := range leads {
		m.NoteRule(l.File, l.Line, l.Class, l.RuleID)
	}
	return m
}

// noteBaseline records which baseline entries matched no finding of the
// run (the finding is gone, or its code changed) and which have expired,
// so the baseline can be kept current.
func (r *runner) noteBaseline(seq int64) error {
	for _, note := range r.inline.Notes() {
		if _, err := r.led.Append(seq, ledger.TypeNote, note); err != nil {
			return err
		}
	}
	stale, expired := r.opts.baseline.Unused()
	for _, group := range []struct {
		entries []finding.BaselineEntry
		text    string
	}{
		{stale, "%d baseline entries matched no finding in this run, so they can be removed from %s: %s."},
		{expired, "%d baseline entries in %s have expired and no longer accept a finding: %s."},
	} {
		if len(group.entries) == 0 {
			continue
		}
		names := make([]string, len(group.entries))
		for i, e := range group.entries {
			names[i] = e.String()
		}
		note := fmt.Sprintf(group.text, len(group.entries), filepath.ToSlash(r.cfg.Scan.Baseline), strings.Join(names, "; "))
		if _, err := r.led.Append(seq, ledger.TypeNote, note); err != nil {
			return err
		}
	}
	if prior := r.opts.baseline.Prior(); len(prior) > 0 {
		names := make([]string, len(prior))
		for i, e := range prior {
			names[i] = e.String()
		}
		note := fmt.Sprintf("%d baseline entries in %s matched their findings by the fingerprint form used before 0.4.1, which changes when a redaction rule changes. They still accept them; run spackle baseline latest --out %s to update them: %s.",
			len(prior), filepath.ToSlash(r.cfg.Scan.Baseline), filepath.ToSlash(r.cfg.Scan.Baseline), strings.Join(names, "; "))
		if _, err := r.led.Append(seq, ledger.TypeNote, note); err != nil {
			return err
		}
	}
	return nil
}

// offlineSeeder stands in for a scanner that offline mode does not run, so
// the report still shows it and says why it was skipped.
type offlineSeeder struct{ name string }

func (o offlineSeeder) Name() string { return o.name }
func (o offlineSeeder) Available() (bool, string) {
	return false, "not run in offline mode: it downloads rules or a vulnerability database when it runs"
}
func (o offlineSeeder) Run(context.Context, string, []walk.File) ([]seed.Lead, error) {
	return nil, nil
}

// disabledSeeder stands in for an external scanner that [scan] scanners
// leaves out, so the report still shows it and says why it was not run.
type disabledSeeder struct{ name string }

func (d disabledSeeder) Name() string { return d.name }
func (d disabledSeeder) Available() (bool, string) {
	return false, DisabledScannerNote
}
func (d disabledSeeder) Run(context.Context, string, []walk.File) ([]seed.Lead, error) {
	return nil, nil
}

// DisabledScannerNote is what the report and doctor say about an external
// scanner that [scan] scanners leaves out.
const DisabledScannerNote = "not run: [scan] scanners in the configuration leaves it out"

// configuredSeeders replaces every external scanner that allow does not
// name. A nil allow (the key is absent) keeps them all; the built-in
// seeders are always kept.
func configuredSeeders(in []seed.Seeder, allow []string) []seed.Seeder {
	if allow == nil {
		return in
	}
	out := make([]seed.Seeder, 0, len(in))
	for _, s := range in {
		if seed.IsExternal(s.Name()) && !slices.Contains(allow, s.Name()) {
			out = append(out, disabledSeeder{name: s.Name()})
			continue
		}
		out = append(out, s)
	}
	return out
}

// scanSeeders applies the configuration to the seeder set: the rules
// Semgrep runs, then [scan] scanners, then offline mode, which skips a
// scanner only when its configured run uses the network.
func scanSeeders(seeders []seed.Seeder, cfg config.Config) []seed.Seeder {
	seeders = seed.WithSemgrepConfig(seeders, cfg.Scan.Semgrep.Config)
	seeders = seed.WithCheckovFrameworks(seeders, cfg.Scan.Checkov.Frameworks)
	seeders = configuredSeeders(seeders, cfg.Scan.Scanners)
	if cfg.Offline {
		seeders = offlineSeeders(seeders)
	}
	return seeders
}

// semgrepIgnoredNote says that Semgrep rule paths in a spackle.toml found
// in the working directory were not used, or returns "". Such a file is
// often the code being scanned, so only the operator's own configuration
// may point Semgrep at rules inside the target.
func semgrepIgnoredNote(ignored []string) string {
	for _, k := range ignored {
		if strings.HasPrefix(k, "scan.semgrep.config") {
			return "Semgrep rule paths in the spackle.toml found in the working directory were not used (" + k + "): that file is often the code being scanned. Pass it with --config to use them."
		}
	}
	return ""
}

// offlineSeeders replaces every seeder that uses the network when it runs
// (it downloads rules or a vulnerability database). Offline mode promises
// that nothing leaves the machine. Whether a seeder does is its own
// property, declared where the seeder is defined.
func offlineSeeders(in []seed.Seeder) []seed.Seeder {
	out := make([]seed.Seeder, 0, len(in))
	for _, s := range in {
		if n, ok := s.(seed.NetworkUser); ok && n.UsesNetwork() {
			out = append(out, offlineSeeder{name: s.Name()})
			continue
		}
		out = append(out, s)
	}
	return out
}

// firstSentence shortens an error to its first clause for a one-line note.
func firstSentence(s string) string {
	for _, sep := range []string{": ", ". "} {
		if i := strings.Index(s, sep); i > 0 && i < 160 {
			s = s[:i]
			break
		}
	}
	return textx.Clip(s, 160)
}

// deterministic reports each lead as a plausible finding. It is the whole
// analysis when no model is configured.
func (r *runner) deterministic(leads []seed.Lead, leadSeq map[string]int64) ([]finding.Finding, map[string]int64, error) {
	var findings []finding.Finding
	parent := map[string]int64{}
	for _, l := range leads {
		f := FromLead(l, "No model is configured, so this lead was not investigated or demonstrated.")
		if ok, err := acceptFinding(r.led, leadSeq[l.ID], &f, ledger.RejectSeed, l.ID); err != nil {
			return nil, nil, err
		} else if !ok {
			continue
		}
		if _, seen := parent[f.ID]; !seen {
			parent[f.ID] = leadSeq[l.ID]
		}
		findings = append(findings, f)
	}
	return findings, parent, nil
}

// countTrue counts the conditions that hold.
func countTrue(conds ...bool) int {
	n := 0
	for _, c := range conds {
		if c {
			n++
		}
	}
	return n
}
