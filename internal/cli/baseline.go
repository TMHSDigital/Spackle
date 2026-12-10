package cli

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/TMHSDigital/spackle/internal/engine"
	"github.com/TMHSDigital/spackle/internal/finding"
	"github.com/TMHSDigital/spackle/internal/report"
)

// defaultBaselineFile is where spackle baseline writes without --out.
const defaultBaselineFile = ".spackle-baseline.json"

func runBaseline(env Env, args []string) int {
	fs := newFlagSet(env, "baseline", "[run-id]", "Write a baseline file that accepts every unresolved finding of a stored run, or, with --finding,\nadd single findings to it. A scan with --baseline (or [scan] baseline) still reports a finding\nthat matches an entry, as accepted, but does not fail on it. Entries match by the finding's\nfingerprint, so code that only moved stays accepted. The run id may be a unique prefix, or\n\"latest\" (the default). When the file exists, the reason and expiry of entries that still match\nare kept. With --finding every other entry of the file is kept as it is.")
	var g globalFlags
	g.registerGroups(fs, flagsConfig)
	out := fs.String("out", defaultBaselineFile, "`file` to write; - writes to stdout")
	reason := fs.String("reason", "", "`text` recorded as the reason of each new entry, and of each entry named with --finding")
	expires := fs.String("expires", "", "`date` (YYYY-MM-DD) from which each new entry, and each entry named with --finding, accepts nothing")
	var only listFlag
	fs.Var(&only, "finding", "accept only the finding with this `id` (SPK-XXXXXXXX) and keep the rest of the file; may be repeated")
	pos, err := parseInterleaved(fs, args)
	if err != nil {
		return flagExit(err)
	}
	if len(pos) > 1 {
		fmt.Fprintf(env.Stderr, "spackle baseline: expected one run id, got %d.\n", len(pos))
		return ExitUsage
	}
	if *expires != "" {
		if _, perr := time.Parse(time.DateOnly, *expires); perr != nil {
			fmt.Fprintf(env.Stderr, "spackle baseline: --expires %q is not a date: write it as YYYY-MM-DD, for example 2027-03-01.\n", *expires)
			return ExitUsage
		}
	}
	cfg, err := g.load(env.Stderr)
	if err != nil {
		fmt.Fprintf(env.Stderr, "spackle baseline: %v\n", err)
		return ExitUsage
	}
	id := "latest"
	if len(pos) == 1 {
		id = pos[0]
	}
	runDir, err := engine.ResolveRun(cfg.StateDir, id)
	if err != nil {
		fmt.Fprintf(env.Stderr, "spackle baseline: %v\n", err)
		return ExitUsage
	}
	run, err := report.Load(runDir)
	if err != nil {
		fmt.Fprintf(env.Stderr, "spackle baseline: %v\n", err)
		return ExitError
	}
	var old finding.Baseline
	haveOld := false
	if *out != "-" {
		var lerr error
		old, lerr = finding.LoadBaseline(*out)
		switch {
		case lerr == nil:
			haveOld = true
		case !errors.Is(lerr, os.ErrNotExist):
			fmt.Fprintf(env.Stderr, "spackle baseline: %v. Move it away or choose another --out.\n", lerr)
			return ExitUsage
		}
	}

	var b finding.Baseline
	var summary string
	if len(only) > 0 {
		named, ferr := onlyFindings(run, only)
		if ferr != nil {
			fmt.Fprintf(env.Stderr, "spackle baseline: %v\n", ferr)
			return ExitUsage
		}
		for _, f := range named.Findings {
			if f.Status != finding.StatusOpen && f.Status != finding.StatusPatchAvailable && f.Status != finding.StatusAccepted {
				fmt.Fprintf(env.Stderr, "spackle baseline: finding %s is %s in run %s. Only a finding that is open, has a patch available or is already accepted can be in a baseline.\n", f.ID, f.Status, run.ID)
				return ExitUsage
			}
		}
		var added, updated int
		b, added, updated = acceptFindings(old, named.Findings, *reason, *expires)
		summary = fmt.Sprintf("%s in %s from run %s; it now holds %d entries", addedAndUpdated(added, updated), filepath.ToSlash(*out), run.ID, len(b.Entries))
	} else {
		b = finding.NewBaseline(run.Findings, *reason)
		for i := range b.Entries {
			b.Entries[i].Expires = *expires
		}
		// A finding the baseline already accepted is accepted in the run,
		// not open, so it is carried over from the existing file.
		kept := 0
		if haveOld {
			b, kept = mergeBaseline(b, old, run.Findings)
			// A diff scan holds the findings of the changed files only.
			// Entries for everything else match nothing in it, and a
			// rewrite would drop them although their findings are still
			// in the code.
			if lost := len(old.Entries) - kept; lost > 0 && diffRun(run) != "" {
				fmt.Fprintf(env.Stderr, "spackle baseline: run %s was a diff scan (%s), so it holds only the findings of the changed files, and rewriting %s from it would drop %d entries for findings it did not look at. Accept single findings of this run with --finding <id>, or write the file from a full scan.\n",
					run.ID, diffRun(run), filepath.ToSlash(*out), lost)
				return ExitUsage
			}
		}
		summary = fmt.Sprintf("Wrote %d entries from run %s to %s", len(b.Entries), run.ID, filepath.ToSlash(*out))
		if kept > 0 {
			summary += fmt.Sprintf(" (%d kept their reason and expiry from the existing file)", kept)
		}
	}

	data, err := json.MarshalIndent(b, "", "  ")
	if err != nil {
		fmt.Fprintf(env.Stderr, "spackle baseline: %v\n", err)
		return ExitError
	}
	data = append(data, '\n')
	result := struct {
		// File is where the baseline was written, or "" for standard output.
		File     string           `json:"file"`
		Run      string           `json:"run"`
		Entries  int              `json:"entries"`
		Baseline finding.Baseline `json:"baseline"`
	}{Run: run.ID, Entries: len(b.Entries), Baseline: b}
	if *out == "-" {
		// With --json the baseline is in the result, not printed bare.
		if !env.JSON {
			_, _ = env.Stdout.Write(data)
		}
		env.setResult(result)
		return ExitOK
	}
	if err := os.WriteFile(*out, data, 0o644); err != nil { //nolint:gosec // the operator chose the file, and it is meant to be committed
		fmt.Fprintf(env.Stderr, "spackle baseline: %v\n", err)
		return ExitError
	}
	fmt.Fprintf(env.human(), "%s.\nScan with --baseline %s, or set baseline under [scan] in spackle.toml.\n", summary, filepath.ToSlash(*out))
	result.File = filepath.ToSlash(*out)
	env.setResult(result)
	return ExitOK
}

// diffRun names the flag that made run a scan of changed files only, or
// "" for a scan of the whole target.
func diffRun(run report.Run) string {
	switch {
	case run.Staged:
		return "--staged"
	case run.Changed:
		return "--changed"
	case run.Since != "":
		return "--since " + run.Since
	}
	return ""
}

func addedAndUpdated(added, updated int) string {
	entry := func(n int) string {
		if n == 1 {
			return "1 entry"
		}
		return fmt.Sprintf("%d entries", n)
	}
	switch {
	case updated == 0:
		return "Added " + entry(added)
	case added == 0:
		return "Updated " + entry(updated)
	}
	return "Added " + entry(added) + " and updated " + entry(updated)
}

// acceptFindings returns old with an entry for each finding of fs: the
// entry that already matches it is updated in place, and a finding with
// none gets a new one at the end. A reason or expiry that is given replaces
// the entry's; one that is not given leaves it. Every other entry of old
// is kept as it is.
func acceptFindings(old finding.Baseline, fs []finding.Finding, reason, expires string) (b finding.Baseline, added, updated int) {
	b = finding.Baseline{Version: finding.BaselineVersion, Entries: append([]finding.BaselineEntry{}, old.Entries...)}
	for _, f := range fs {
		at := -1
		for i, e := range b.Entries {
			if e.Matches(f) {
				at = i
				break
			}
		}
		if at < 0 {
			b.Entries = append(b.Entries, finding.BaselineEntry{})
			at = len(b.Entries) - 1
			added++
		} else {
			updated++
		}
		e := &b.Entries[at]
		e.ID, e.Fingerprint, e.Class, e.Title, e.Location = f.ID, f.Fingerprint, f.Class, f.Title, f.Location.String()
		if reason != "" {
			e.Reason = reason
		}
		if expires != "" {
			e.Expires = expires
		}
	}
	return b, added, updated
}

// mergeBaseline adds to b the entries of old that still accept a finding
// of the run (accepted ones are not in b, which holds only unresolved
// findings), and gives entries of b that old already had old's reason and
// expiry. Entries of old that match nothing in the run are dropped. It
// returns the merged baseline and how many entries came from old.
func mergeBaseline(b, old finding.Baseline, fs []finding.Finding) (finding.Baseline, int) {
	kept := 0
	for i, e := range b.Entries {
		probe := finding.Finding{ID: e.ID, Fingerprint: e.Fingerprint}
		for _, o := range old.Entries {
			if o.Matches(probe) {
				b.Entries[i].Reason, b.Entries[i].Expires = o.Reason, o.Expires
				kept++
				break
			}
		}
	}
	for _, f := range fs {
		if f.Status != finding.StatusAccepted {
			continue
		}
		for _, o := range old.Entries {
			if o.Matches(f) {
				o.ID, o.Fingerprint, o.Title, o.Location = f.ID, f.Fingerprint, f.Title, f.Location.String()
				b.Entries = append(b.Entries, o)
				kept++
				break
			}
		}
	}
	return b, kept
}
