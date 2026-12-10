package engine

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/TMHSDigital/spackle/internal/agent"
	"github.com/TMHSDigital/spackle/internal/budget"
	"github.com/TMHSDigital/spackle/internal/config"
	"github.com/TMHSDigital/spackle/internal/finding"
	"github.com/TMHSDigital/spackle/internal/ledger"
	"github.com/TMHSDigital/spackle/internal/redact"
	"github.com/TMHSDigital/spackle/internal/report"
	"github.com/TMHSDigital/spackle/internal/sandbox"
	"github.com/TMHSDigital/spackle/internal/sshsig"
	"github.com/TMHSDigital/spackle/internal/textx"
)

// VerifyOptions configure a verify run.
type VerifyOptions struct {
	Config   config.Config
	RunDir   string
	Progress io.Writer
	// Events receives the ledger events verify appends, as Options.Events.
	Events io.Writer
	Clock  func() time.Time
	// DetectRuntime overrides container runtime detection, for tests.
	DetectRuntime func(ctx context.Context, preferred string) (sandbox.Runtime, error)
	// Findings, when set, limits verify to the proofs of these finding ids.
	Findings []string
	// Dir is the directory verify is run from. When set, the run's target
	// must be it or inside it.
	Dir string
}

// within reports whether path is dir or inside it.
func within(dir, path string) bool {
	// Symbolic links and junctions are resolved on both sides, so a link
	// inside dir that points elsewhere is judged by where it leads.
	d, err1 := realPath(dir)
	p, err2 := realPath(path)
	if err1 != nil || err2 != nil {
		return false
	}
	rel, err := filepath.Rel(d, p)
	return err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) && !filepath.IsAbs(rel)
}

func realPath(p string) (string, error) {
	abs, err := filepath.Abs(p)
	if err != nil {
		return "", err
	}
	return filepath.EvalSymlinks(abs)
}

// checkManifest holds a stored proof to the scan's rules: a known language,
// a command the language table allows, file names inside spackle_poc/, and
// the image configured for the language in place of the stored one.
func checkManifest(man *pocManifest, images map[string]string) error {
	img := images[man.Language]
	if img == "" {
		return fmt.Errorf("no sandbox image is configured for its language %q", man.Language)
	}
	if err := agent.CheckProofCommand(man.Language, man.Command); err != nil {
		return err
	}
	if len(man.Files) > 4 {
		return fmt.Errorf("it names %d files; a proof has at most 4", len(man.Files))
	}
	for i, name := range man.Files {
		clean, err := agent.CheckProofFile(name)
		if err != nil {
			return err
		}
		man.Files[i] = clean
	}
	man.Image = img
	return nil
}

// VerifyOutcome is the result of re-running one stored proof.
type VerifyOutcome struct {
	FindingID  string
	Title      string
	Reproduces bool
	// Inconclusive is true when the proof could not be run to an answer
	// (it timed out, was killed, or the sandbox failed). The finding's
	// status is then left as it was.
	Inconclusive bool
	Note         string
}

// The states of a verify outcome, as spackle verify and the MCP verify_run
// tool report them.
const (
	VerifyFixed           = "fixed"
	VerifyStillReproduces = "still_reproduces"
	VerifyNotVerified     = "not_verified"
)

// State names the outcome: VerifyNotVerified when the proof could not be run
// to an answer, VerifyStillReproduces when it still succeeds, VerifyFixed
// otherwise.
func (o VerifyOutcome) State() string {
	switch {
	case o.Inconclusive:
		return VerifyNotVerified
	case o.Reproduces:
		return VerifyStillReproduces
	}
	return VerifyFixed
}

// Verify re-runs the stored proof of concept of every finding the scan
// demonstrated against the target as it is now, appends the outcomes to the
// run's ledger, and rewrites the reports. A proof that no longer succeeds
// marks its finding fixed. A stored proof that never succeeded is skipped. Nothing
// is executed outside the sandbox, so without a container runtime Verify
// refuses instead of guessing.
func Verify(ctx context.Context, opts VerifyOptions) ([]VerifyOutcome, error) {
	run, err := report.Load(opts.RunDir)
	if err != nil {
		return nil, err
	}
	// Only a run this user made on this machine has its proofs run.
	if err := checkOrigin(opts.RunDir, filepath.Base(opts.RunDir)); err != nil {
		return nil, err
	}
	if run.TargetKind != "path" {
		return nil, fmt.Errorf("%w: run %s scanned a %s target. Verify re-runs proofs against a local directory; scan the directory to verify it", ErrRefused, run.ID, run.TargetKind)
	}
	// Proofs run against the directory that was scanned. A run stored
	// before the absolute path was recorded only has the target as it was
	// typed, which is resolved against the current directory.
	targetDir := run.TargetPath
	if targetDir == "" {
		targetDir = run.Target
		if !filepath.IsAbs(targetDir) && opts.Progress != nil {
			fmt.Fprintf(opts.Progress, "Run %s recorded its target as %q, relative to where the scan was run. Verify uses that path relative to the current directory: run it from the directory the scan was run from.\n", run.ID, run.Target)
		}
	}
	if st, serr := os.Stat(targetDir); serr != nil || !st.IsDir() {
		return nil, fmt.Errorf("%w: the target of run %s (%s) is no longer a directory here. Run verify where the scanned directory still exists, or scan again", ErrRefused, run.ID, targetDir)
	}
	// The target is mounted into the sandbox. It must be the directory
	// verify is run from, or inside it, so a run folder cannot point the
	// proof at some other directory of the machine.
	if opts.Dir != "" && !within(opts.Dir, targetDir) {
		return nil, fmt.Errorf("%w: run %s scanned %s, which is not the current directory or inside it. Run verify from the scanned directory", ErrRefused, run.ID, targetDir)
	}
	rt, err := detectRuntime(ctx, opts.DetectRuntime, opts.Config.Sandbox.Runtime)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrRefused, err)
	}
	// The same profile a scan runs its proofs under.
	profile := opts.Config.Sandbox.Profile().WithDefaults()

	type job struct {
		f   finding.Finding
		man pocManifest
	}
	var jobs []job
	only := map[string]bool{}
	for _, id := range opts.Findings {
		only[id] = true
	}
	for _, f := range run.Findings {
		if len(only) > 0 && !only[f.ID] {
			continue
		}
		if !finding.SafeID(f.ID) {
			return nil, fmt.Errorf("%w: finding id %q in run %s cannot name a folder, so the run was not written by Spackle", ErrRefused, f.ID, run.ID)
		}
		raw, rerr := os.ReadFile(report.PoCManifest(opts.RunDir, f.ID)) //nolint:gosec // inside the run directory
		if rerr != nil {
			continue // no stored proof for this finding
		}
		var man pocManifest
		if json.Unmarshal(raw, &man) != nil || man.FindingID != f.ID || len(man.Command) == 0 || man.Marker == "" {
			return nil, fmt.Errorf("the stored proof for %s is damaged: re-run the scan to produce a new one", f.ID)
		}
		// The stored proof is held to the rules a scan applies before it
		// runs one, and runs in the image the operator's configuration
		// names for its language, whatever the manifest says.
		if perr := checkManifest(&man, opts.Config.Sandbox.Images); perr != nil {
			return nil, fmt.Errorf("%w: the stored proof for %s cannot be run: %w. Re-run the scan to produce a new one", ErrRefused, f.ID, perr)
		}
		if f.Proof.Status != finding.ProofDemonstrated {
			// The scan also stores a proof that ran and did not show the
			// flaw. Running it again fails the same way, which says nothing
			// about a fix, so the finding is left as it is.
			if opts.Progress != nil {
				fmt.Fprintf(opts.Progress, "Skipping %s: its proof did not succeed during the scan, so re-running it cannot show a fix\n", f.ID)
			}
			continue
		}
		jobs = append(jobs, job{f, man})
	}
	if len(jobs) == 0 {
		return nil, fmt.Errorf("%w: run %s has no stored proofs to re-run. Proofs are stored when a scan demonstrates a finding in the sandbox", ErrRefused, run.ID)
	}

	signer, err := sshsig.FromEnv(opts.Config.Output.SigningKeyEnv)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrRefused, err)
	}
	led, err := ledger.Open(opts.RunDir, opts.Clock)
	if err != nil {
		return nil, err
	}
	led.StreamTo(opts.Events)
	// The proof output written below is listed in an evidence event, also
	// when verify stops early, so the run's chain covers it.
	defer func() {
		_, _ = led.RecordEvidence()
		_ = led.Close()
	}()

	// Proofs run through agent.Box.Exec, as a scan runs them: each run is
	// counted against the [budget] sandbox run and wall time caps, and is
	// recorded as the next evidence file of its finding, after the scan's.
	bud, err := budget.New(budget.Caps{
		Tokens: opts.Config.Budget.Tokens, USD: opts.Config.Budget.USD,
		Wall: opts.Config.Budget.WallTime.Duration, SandboxRuns: opts.Config.Budget.SandboxRuns,
	}, opts.Clock)
	if err != nil {
		return nil, err
	}
	var current string // the finding whose proof is running
	var lastSeq int64  // the sandbox_run event of the last recorded run
	var recordErr error
	box := &agent.Box{Runtime: rt, Profile: profile, Budget: bud, Root: targetDir,
		Record: func(purpose string, spec sandbox.Spec, res sandbox.Result) error {
			lastSeq, _, recordErr = recordSandboxRun(opts.RunDir, led, current, 0, purpose, spec, res)
			return recordErr
		},
	}

	var outcomes []VerifyOutcome
	for _, j := range jobs {
		if err := ctx.Err(); err != nil {
			return outcomes, err
		}
		if opts.Progress != nil {
			fmt.Fprintf(opts.Progress, "Re-running the proof for %s\n", j.f.ID)
		}
		files := map[string]string{}
		for _, name := range j.man.Files {
			b, rerr := os.ReadFile(filepath.Join(report.PoCDir(opts.RunDir, j.f.ID), filepath.FromSlash(name))) //nolint:gosec // name comes from Spackle's own manifest in the run directory
			if rerr != nil {
				return outcomes, fmt.Errorf("the stored proof for %s is missing %s: re-run the scan", j.f.ID, name)
			}
			files[name] = string(b)
		}
		if ierr := ensureImage(ctx, rt, j.man.Image, opts.Config.Offline, opts.Progress); ierr != nil {
			if errors.As(ierr, &offlineImageError{}) {
				return outcomes, fmt.Errorf("%w: %w", ErrRefused, ierr)
			}
			return outcomes, ierr
		}
		current, recordErr = j.f.ID, nil
		res, rerr := box.Exec(ctx, "verify", j.man.Image, j.man.Command, files, "")
		if recordErr != nil {
			return outcomes, recordErr
		}
		if rerr != nil {
			var note string
			if errors.Is(rerr, context.Canceled) || errors.Is(rerr, context.DeadlineExceeded) {
				return outcomes, rerr
			}
			note = "The proof could not be run: " + textx.Clip(rerr.Error(), 200)
			// The attempt is in the ledger, so the report can say why the
			// finding kept its status.
			if _, err := led.Append(0, ledger.TypeVerdict, ledger.Verdict{FindingID: j.f.ID, Stage: "verify", Outcome: ledger.VerdictInconclusive, Reason: note}); err != nil {
				return outcomes, err
			}
			outcomes = append(outcomes, VerifyOutcome{FindingID: j.f.ID, Title: j.f.Title, Reproduces: j.f.Status != finding.StatusFixed, Inconclusive: true, Note: note})
			continue
		}
		seq := lastSeq
		verdict := agent.JudgeProof(res, j.man.Marker)
		if verdict == agent.ProofInconclusive {
			// A proof that hangs or is killed shows nothing either way:
			// keep the finding as it is and say so.
			note := fmt.Sprintf("The proof could not be verified: it %s before it finished, so the finding keeps its status (%s). Raise the [sandbox] timeout or memory limit and run verify again.", agent.InconclusiveWhy(res), j.f.Status)
			if !res.Inconclusive() {
				// The marker was printed and the proof then failed. That
				// is not the proof succeeding, and it is not a fix.
				note = fmt.Sprintf("The proof could not be verified: it %s, which shows neither that the flaw is still there nor that it is gone, so the finding keeps its status (%s). Read the proof's output to see what failed.", agent.InconclusiveWhy(res), j.f.Status)
			}
			if _, err := led.Append(seq, ledger.TypeVerdict, ledger.Verdict{FindingID: j.f.ID, Stage: "verify", Outcome: ledger.VerdictInconclusive, Reason: note}); err != nil {
				return outcomes, err
			}
			outcomes = append(outcomes, VerifyOutcome{FindingID: j.f.ID, Title: j.f.Title, Reproduces: j.f.Status != finding.StatusFixed, Inconclusive: true, Note: note})
			continue
		}
		reproduces := verdict == agent.ProofSucceeded
		f := j.f
		out := VerifyOutcome{FindingID: f.ID, Title: f.Title, Reproduces: reproduces}
		output, _ := redact.Apply(strings.TrimSpace(res.Stdout + "\n" + res.Stderr))
		if reproduces {
			out.Note = "The proof still succeeds against the current code."
			// A finding the baseline accepted was accepted with its flaw
			// still there, so the proof succeeding changes nothing about
			// it. Any other finding is open (again).
			if f.Status != finding.StatusAccepted {
				f.Status = finding.StatusOpen
			}
			f.Proof.Result = textx.Clip(output, 4000)
			if f.Remediation.Patch != "" {
				f.Remediation.Verification = "not applied: the proof still succeeds against the current code, so the patch has not been merged or does not hold there"
			}
		} else {
			out.Note = "The proof no longer succeeds against the current code."
			f.Status = finding.StatusFixed
			f.Remediation.Verification = "verified by spackle verify: the stored proof of concept no longer succeeds against the current code"
		}
		outcomeName := ledger.VerdictStillReproduces
		if !reproduces {
			outcomeName = ledger.VerdictNoLongerReproduces
		}
		if _, err := led.Append(seq, ledger.TypeVerdict, ledger.Verdict{FindingID: f.ID, Stage: "verify", Outcome: outcomeName, Reason: out.Note}); err != nil {
			return outcomes, err
		}
		if verr := f.Validate(); verr != nil {
			return outcomes, fmt.Errorf("verify produced an invalid finding for %s: %w", f.ID, verr)
		}
		if _, err := led.Append(seq, ledger.TypeFinding, f); err != nil {
			return outcomes, err
		}
		outcomes = append(outcomes, out)
	}
	if _, err := led.RecordEvidence(); err != nil {
		return outcomes, err
	}
	if err := led.Close(); err != nil {
		return outcomes, err
	}
	updated, err := report.Load(opts.RunDir)
	if err != nil {
		return outcomes, err
	}
	return outcomes, WriteArtifacts(opts.RunDir, updated, signer)
}
