package mcp

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/TMHSDigital/spackle/internal/finding"
	"github.com/TMHSDigital/spackle/internal/intel"
	"github.com/TMHSDigital/spackle/internal/report"
	"github.com/TMHSDigital/spackle/internal/seed"
	"github.com/TMHSDigital/spackle/internal/textx"
)

// baselineFile is the file baseline_accept writes in the scanned directory,
// the file "spackle baseline" writes by default.
const baselineFile = ".spackle-baseline.json"

// maxReasonLen bounds the reason baseline_accept records.
const maxReasonLen = 500

// parityTools are the tools that mirror the CLI commands rules, runs verify,
// intel and baseline. baseline_accept writes into a scanned directory, so it
// is offered only when the operator started the server with --allow-write.
func (s *server) parityTools() []tool {
	runArg := `"run_id":{"type":"string","description":"A run id, a unique prefix of one, or \"latest\"."}`
	tools := []tool{
		{
			Name: "intel_status", Title: "Show the cached exploitation data",
			Description: "Report what the CISA KEV catalog and EPSS score cache in the state directory holds, as \"spackle intel\" does: whether anything is cached, when it was downloaded, how many entries each source has, and whether it is stale (older than 7 days). It downloads nothing; the operator refreshes the cache with \"spackle intel update\".",
			InputSchema: schema(`{"type":"object","properties":{},"additionalProperties":false}`),
			Annotations: annotations{ReadOnlyHint: true},
			call:        s.intelStatus,
		},
		{
			Name: "list_rules", Title: "List the built-in rules",
			Description: "List Spackle's built-in rules, as \"spackle rules\" does: each with its source, id, title, class, severity, CWE and the languages or files it reads. An id, or source:id, is what disable_rules in the operator's config takes. Rules of external scanners are not listed.",
			InputSchema: schema(`{"type":"object","properties":{},"additionalProperties":false}`),
			Annotations: annotations{ReadOnlyHint: true},
			call:        s.listRules,
		},
		{
			Name: "verify_chain", Title: "Check that a stored run was not edited",
			Description: "Walk the hash chain of a stored run's ledger and the hash of every evidence file it lists, as \"spackle runs verify\" does, and return the status: intact, broken (with the first break) or not-chained (a run made before the chain). It does not re-run proofs; verify_run does that.",
			InputSchema: schema(`{"type":"object","properties":{` + runArg + `},"required":["run_id"],"additionalProperties":false}`),
			Annotations: annotations{ReadOnlyHint: true},
			call:        s.verifyChain,
		},
	}
	if s.allowWrite {
		tools = append(tools, tool{
			Name: "baseline_accept", Title: "Accept findings into the baseline file",
			Description: "Write the baseline file (" + baselineFile + ") in the directory a stored run scanned, as \"spackle baseline\" run from there does. A later scan with that baseline still reports a matching finding, as accepted, but does not fail on it. " +
				"With finding_ids, those findings are added to the file (or their entries updated) and every other entry is kept. Without it, the file is rewritten from every unresolved finding of the run, keeping the reason and expiry of entries that still match; a run that scanned changed files only is refused then, because the rewrite would drop entries for files it did not look at. " +
				"The run must be a scan of a local directory inside a root the operator allowed. The file name is fixed; there is no argument for it.",
			InputSchema: schema(`{"type":"object","properties":{` + runArg + `,` +
				`"finding_ids":{"type":"array","items":{"type":"string"},"minItems":1,"maxItems":100,"description":"Accept only these findings (ids such as SPK-1A2B3C4D) and keep the rest of the file."},` +
				`"reason":{"type":"string","maxLength":500,"description":"Why the findings are accepted, recorded in each new entry and in each entry named in finding_ids."},` +
				`"expires":{"type":"string","description":"A date, YYYY-MM-DD, from which the new entries (and those named in finding_ids) accept nothing."}},` +
				`"required":["run_id"],"additionalProperties":false}`),
			// It writes a file into the scanned directory, outside the
			// state directory, and without finding_ids rewrites it. The
			// same arguments write the same file.
			Annotations: writes(false, true, true),
			call:        s.baselineAccept,
		})
	}
	return tools
}

func (s *server) listRules(_ context.Context, raw json.RawMessage) result {
	var a struct{}
	if err := decodeArgs("list_rules", raw, &a, "no arguments"); err != nil {
		return errorf("%v", err)
	}
	return jsonResult(struct {
		Rules []seed.RuleInfo `json:"rules"`
	}{seed.BuiltinRules()})
}

func (s *server) verifyChain(_ context.Context, raw json.RawMessage) result {
	var a struct {
		RunID *string `json:"run_id"`
	}
	if err := decodeArgs("verify_chain", raw, &a, "run_id (required)"); err != nil {
		return errorf("%v", err)
	}
	if a.RunID == nil {
		return errorf("verify_chain needs a run_id: pass one from scan or list_runs, or \"latest\"")
	}
	dir, err := s.runDir(*a.RunID)
	if err != nil {
		return errorf("verify_chain: %v", err)
	}
	out, err := report.VerifyChain(dir)
	if err != nil {
		return errorf("verify_chain: the run's ledger could not be read: %v", err)
	}
	return jsonResult(out)
}

// intelResult is what "spackle intel --json" prints.
type intelResult struct {
	Dir    string      `json:"dir"`
	Cached bool        `json:"cached"`
	Stale  bool        `json:"stale"`
	Data   *intel.Meta `json:"data"`
}

func (s *server) intelStatus(_ context.Context, raw json.RawMessage) result {
	var a struct{}
	if err := decodeArgs("intel_status", raw, &a, "no arguments"); err != nil {
		return errorf("%v", err)
	}
	dir := intel.Dir(s.cfg.StateDir)
	meta, err := intel.ReadMeta(dir)
	switch {
	case errors.Is(err, intel.ErrMissing):
		return jsonResult(intelResult{Dir: filepath.ToSlash(dir)})
	case err != nil:
		return errorf("intel_status: the cache could not be read: %v", err)
	}
	return jsonResult(intelResult{Dir: filepath.ToSlash(dir), Cached: true, Stale: time.Since(meta.FetchedAt) > intel.StaleAfter, Data: &meta})
}

// baselineResult is what "spackle baseline --json" prints.
type baselineResult struct {
	File     string           `json:"file"`
	Run      string           `json:"run"`
	Entries  int              `json:"entries"`
	Baseline finding.Baseline `json:"baseline"`
}

func (s *server) baselineAccept(_ context.Context, raw json.RawMessage) result {
	var a struct {
		RunID      *string   `json:"run_id"`
		FindingIDs *[]string `json:"finding_ids"`
		Reason     *string   `json:"reason"`
		Expires    *string   `json:"expires"`
	}
	if err := decodeArgs("baseline_accept", raw, &a, "run_id (required), finding_ids, reason and expires"); err != nil {
		return errorf("%v", err)
	}
	if a.RunID == nil {
		return errorf("baseline_accept needs a run_id: pass one from scan or list_runs, or \"latest\"")
	}
	reason, expires := "", ""
	if a.Reason != nil {
		reason = strings.TrimSpace(*a.Reason)
		if len(reason) > maxReasonLen || strings.ContainsAny(reason, "\r\n") {
			return errorf("baseline_accept: reason must be one line of at most %d bytes", maxReasonLen)
		}
	}
	if a.Expires != nil {
		expires = strings.TrimSpace(*a.Expires)
		if _, err := time.Parse(time.DateOnly, expires); err != nil {
			return errorf("baseline_accept: expires %q is not a date: write it as YYYY-MM-DD, for example 2027-03-01", textx.Clip(*a.Expires, maxIDLen))
		}
	}
	if a.FindingIDs != nil && (len(*a.FindingIDs) == 0 || len(*a.FindingIDs) > maxFindingsArg) {
		return errorf("finding_ids must list between 1 and %d finding ids: omit it to accept every unresolved finding of the run", maxFindingsArg)
	}
	dir, err := s.runDir(*a.RunID)
	if err != nil {
		return errorf("baseline_accept: %v", err)
	}
	run, err := report.Load(dir)
	if err != nil {
		return errorf("baseline_accept: %v", err)
	}
	if run.ID == "" {
		run.ID = filepath.Base(dir)
	}
	target, _, err := s.localTarget("baseline_accept", "spackle baseline", run)
	if err != nil {
		return errorf("%v", err)
	}
	file := filepath.Join(target, baselineFile)

	// A link or anything but a regular file where the baseline goes could
	// send the write outside the roots, so it is refused, not followed.
	var old finding.Baseline
	haveOld := false
	switch fi, err := os.Lstat(file); {
	case err == nil && !fi.Mode().IsRegular():
		return errorf("baseline_accept refused: %s is not a regular file (a link, a directory or a device), so it is not written to. Remove it, or write the baseline with \"spackle baseline\" on the command line", filepath.ToSlash(file))
	case err == nil:
		if old, err = finding.LoadBaseline(file); err != nil {
			return errorf("baseline_accept: %v. Fix or remove the file, then call again", err)
		}
		haveOld = true
	case !errors.Is(err, os.ErrNotExist):
		return errorf("baseline_accept: %v", err)
	}

	var b finding.Baseline
	if a.FindingIDs != nil {
		var named []finding.Finding
		for _, rawID := range *a.FindingIDs {
			id := strings.ToUpper(strings.TrimSpace(rawID))
			if !findingIDRe.MatchString(id) {
				return errorf("baseline_accept: %q is not a finding id: ids look like SPK-1A2B3C4D. Call get_report with this run_id to list them", textx.Clip(rawID, maxIDLen))
			}
			i := slices.IndexFunc(run.Findings, func(f finding.Finding) bool { return f.ID == id })
			if i < 0 {
				return errorf("baseline_accept: run %s has no finding %s. Call get_report with this run_id to list its findings", run.ID, id)
			}
			f := run.Findings[i]
			if f.Status != finding.StatusOpen && f.Status != finding.StatusPatchAvailable && f.Status != finding.StatusAccepted {
				return errorf("baseline_accept: finding %s is %s in run %s. Only a finding that is open, has a patch available or is already accepted can be in a baseline", f.ID, f.Status, run.ID)
			}
			if !slices.ContainsFunc(named, func(n finding.Finding) bool { return n.ID == id }) {
				named = append(named, f)
			}
		}
		b, _, _ = finding.AcceptFindings(old, named, reason, expires)
	} else {
		b = finding.NewBaseline(run.Findings, reason)
		for i := range b.Entries {
			b.Entries[i].Expires = expires
		}
		if haveOld {
			var kept int
			b, kept = finding.MergeBaseline(b, old, run.Findings)
			if lost := len(old.Entries) - kept; lost > 0 && (run.Staged || run.Changed || run.Since != "") {
				return errorf("baseline_accept refused: run %s scanned changed files only, so rewriting %s from it would drop %d entries for findings it did not look at. Pass finding_ids to accept single findings, or scan the whole directory first", run.ID, filepath.ToSlash(file), lost)
			}
		}
	}

	data, err := json.MarshalIndent(b, "", "  ")
	if err != nil {
		return errorf("baseline_accept: %v", err)
	}
	if err := writeReplacing(file, append(data, '\n')); err != nil {
		return errorf("baseline_accept: the file could not be written: %v", err)
	}
	s.logf("spackle mcp: wrote %d baseline entries from run %s to %q", len(b.Entries), run.ID, file)
	return jsonResult(baselineResult{File: filepath.ToSlash(file), Run: run.ID, Entries: len(b.Entries), Baseline: b})
}

// writeReplacing writes data to a new file beside path and renames it over
// path. A rename replaces a link that appeared at path since it was checked
// instead of writing through it.
func writeReplacing(path string, data []byte) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), ".spackle-baseline-*.tmp")
	if err != nil {
		return err
	}
	name := tmp.Name()
	defer func() { _ = os.Remove(name) }()
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	// The file is meant to be committed, as "spackle baseline" writes it.
	if err := os.Chmod(name, 0o644); err != nil { //nolint:gosec // a baseline is a committed project file, not a secret
		return err
	}
	return os.Rename(name, path)
}
