package agent

import (
	"context"
	"fmt"
	"sort"
	"strings"

	"github.com/TMHSDigital/spackle/internal/diffx"
	"github.com/TMHSDigital/spackle/internal/lang"
	"github.com/TMHSDigital/spackle/internal/textx"
)

// maxPatchLines bounds the lines a fix may add and remove together.
const maxPatchLines = 400

// Candidate is a fix the model proposed that passed the static checks: at
// most three files, each an existing non-test file of the target.
type Candidate struct {
	// Files maps a target-relative path to its full new content, with the
	// real secret values restored.
	Files map[string]string
	// Originals holds the unmodified content of each changed file, so
	// sandbox output can be stripped of every secret value they hold.
	Originals map[string]string
	// Patch is the stored unified diff, with secrets shown as markers.
	Patch string
}

// buildCandidate validates the model's files against root and computes the
// patch. A non-empty problem rejects the files; lines is the size of the
// patch, so the caller can refuse one that is too large in its own words.
func buildCandidate(root string, files map[string]string) (c Candidate, lines int, problem string) {
	clean, originals, err := loadOriginals(root, files)
	if err != nil {
		return Candidate{}, 0, err.Error()
	}
	names := make([]string, 0, len(clean))
	for n := range clean {
		names = append(names, n)
	}
	sort.Strings(names)
	patch := storedPatch(names, originals, clean)
	added, removed := diffx.Stat(patch)
	return Candidate{Files: clean, Originals: originals, Patch: patch}, added + removed, ""
}

// FixCheck is the one way a candidate fix is verified, for scan and for
// debug: the changed files must compile, the proof or reproduction must stop
// showing the problem, and the project's test suite is held to the same
// policy everywhere. The suite runs after the patch only when it passed on
// the unmodified code, and a patch that breaks a passing suite is rejected.
// A suite that already fails cannot tell a regression from noise, so it is
// not run, and the verification sentence says so.
type FixCheck struct {
	Box      *Box
	Language string
	Image    string
	// PoC is the proof of concept or the reproduction script that showed
	// the problem. It is re-run against the patched code and judged by
	// JudgeProof: only a run that clearly no longer shows the problem
	// (ProofNotShown) lets the patch through.
	PoC *PoC
	// Script says PoC is a debug reproduction script rather than a scan
	// proof. It changes only the wording of the reasons.
	Script bool
	// FailingTest is the command of a named test that failed on the
	// unmodified code; it must pass against the patched code. It is used
	// only when PoC is nil, and TestName names the test in the reasons.
	FailingTest []string
	TestName    string
	// TestCmd is the project's test suite as an argument vector, or nil.
	TestCmd []string
	// BaselineTestsPass says whether TestCmd passed on the unmodified code.
	BaselineTestsPass bool
	// SuiteLeavesOut names a test that TestCmd leaves out (debug --test
	// leaves out the failing test), for the reasons; "" when none is.
	SuiteLeavesOut string
}

// Check returns the check that Diagnose and the fixer run on each candidate.
func (fc FixCheck) Check() Check {
	return fc.verify
}

func (fc FixCheck) verify(ctx context.Context, c Candidate) (problem, verification string, verified bool, err error) {
	names := make([]string, 0, len(c.Files))
	for n := range c.Files {
		names = append(names, n)
	}
	sort.Strings(names)
	output := func(stdout, stderr string, limit int) string {
		return textx.Clip(hideAllKnownSecrets(c.Originals, strings.TrimSpace(stdout+"\n"+stderr)), limit)
	}

	var checked []string
	// A cheap compile check guards against a "fix" that only stops the
	// proof by breaking the program.
	proofLang, _ := lang.Lookup(fc.Language)
	if cmd := proofLang.CompileCheck(names); cmd != nil {
		run, rerr := fc.Box.run(ctx, "fix-compile", fc.Image, cmd, c.Files)
		if rerr != nil {
			return "", "", false, rerr
		}
		if run.ExitCode != 0 || run.TimedOut {
			return "the patched code does not compile or parse:\n" + output(run.Stdout, run.Stderr, 1200), "", false, nil
		}
		checked = append(checked, "the changed files compile")
	}

	closed := false
	switch {
	case fc.PoC != nil:
		withPoC := map[string]string{}
		for k, v := range c.Files {
			withPoC[k] = v
		}
		for k, v := range fc.PoC.Files {
			withPoC[k] = v
		}
		run, rerr := fc.Box.run(ctx, "fix-verify", fc.Image, fc.PoC.Command, withPoC)
		if rerr != nil {
			return "", "", false, rerr
		}
		outcome := JudgeProof(run, fc.PoC.Marker)
		if fc.Script {
			switch {
			case outcome == ProofNotShown:
			case run.Inconclusive():
				return "the reproduction script " + InconclusiveWhy(run) + " against the patched code, so it does not show that the cause is gone. The patch must leave the program running normally", "", false, nil
			default:
				// The marker was printed, whatever the exit code: the
				// script observed the problem.
				return "the reproduction script still shows the problem against the patched code, so the cause is still there:\n" + output(run.Stdout, run.Stderr, 1200), "", false, nil
			}
			checked = append(checked, "the reproduction no longer shows the problem")
		} else {
			switch outcome {
			case ProofInconclusive:
				if !run.Inconclusive() {
					// The marker was printed, so the flaw's effect was still
					// observed, although the proof then failed.
					return "the proof of concept " + InconclusiveWhy(run) + " against the patched code: the flaw's effect was still observed, so the flaw is still there", "", false, nil
				}
				// A proof that hangs or is killed shows nothing either way.
				// Counting it as "no longer succeeds" would accept a patch
				// that merely breaks the program.
				return "the proof of concept timed out or was killed against the patched code, so it does not show that the flaw is closed. The patch must leave the program running normally", "", false, nil
			case ProofSucceeded:
				return "the proof of concept still succeeds against the patched code, so the flaw is still there", "", false, nil
			case ProofNotShown:
			}
			checked = append(checked, "the proof of concept no longer succeeds")
		}
		closed = true
	case len(fc.FailingTest) > 0:
		run, rerr := fc.Box.run(ctx, "fix-verify", fc.Image, fc.FailingTest, c.Files)
		if rerr != nil {
			return "", "", false, rerr
		}
		if run.TimedOut || run.ExitCode != 0 {
			result := fmt.Sprintf("exit code %d", run.ExitCode)
			if run.TimedOut {
				result = "timed out"
			}
			return fmt.Sprintf("the test %s still fails against the patched code (%s):\n%s", fc.TestName, result, output(run.Stdout, run.Stderr, 1200)), "", false, nil
		}
		closed = true
		checked = append(checked, "the test "+fc.TestName+" now passes")
	}

	suite, without := "the test suite", ""
	if fc.SuiteLeavesOut != "" {
		without = " other than " + fc.SuiteLeavesOut
		suite = "the test suite without the test " + fc.SuiteLeavesOut
	}
	switch {
	case len(fc.TestCmd) > 0 && fc.BaselineTestsPass:
		run, rerr := fc.Box.run(ctx, "fix-tests", fc.Image, fc.TestCmd, c.Files)
		if rerr != nil {
			return "", "", false, rerr
		}
		if run.ExitCode != 0 || run.TimedOut {
			return "the project's tests" + without + " passed before the patch and fail after it:\n" + output(run.Stdout, run.Stderr, 1500), "", false, nil
		}
		checked = append(checked, suite+" still passes")
	case len(fc.TestCmd) > 0:
		checked = append(checked, suite+" was not used because it does not pass on the unmodified code")
	default:
		checked = append(checked, "no test suite was found to run")
	}

	summary := strings.Join(checked, "; ")
	if closed {
		return "", "verified: " + summary, true, nil
	}
	return "", "unverified: there was no proof of concept to re-run, so the patch is offered but not proven (" + summary + ")", false, nil
}

// patchTooLarge is the problem for a patch over maxPatchLines, or "".
func patchTooLarge(lines int, what, removes string) string {
	if lines <= maxPatchLines {
		return ""
	}
	return fmt.Sprintf("the patch changes %d lines; a fix for one %s should be far smaller. Change only what removes the %s", lines, what, removes)
}
