package cli

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/TMHSDigital/spackle/internal/engine"
	"github.com/TMHSDigital/spackle/internal/report"
)

// runRow is one stored run as "spackle runs" shows it.
type runRow struct {
	RunID    string `json:"run_id"`
	Started  string `json:"started,omitempty"` // RFC 3339, UTC
	Target   string `json:"target,omitempty"`
	Outcome  string `json:"outcome,omitempty"`
	Findings int    `json:"findings"`
	// CostUSD is the run's model spend, null when it is not known (a model
	// with no price, or a run stored before costs were summarized).
	CostUSD   *float64 `json:"cost_usd"`
	CostKnown bool     `json:"cost_known"`
	cost      string
	// Extra says what else the run left in the state directory: a clone of
	// a git URL target, a fix worktree.
	Extra []string `json:"extra"`
	Error string   `json:"error,omitempty"`

	started time.Time
}

func runRuns(env Env, args []string) int {
	if len(args) > 0 && args[0] == "prune" {
		return runRunsPrune(env, args[1:])
	}
	if len(args) > 0 && args[0] == "compare" {
		return runRunsCompare(env, args[1:])
	}
	if len(args) > 0 && args[0] == "verify" {
		return runRunsVerify(env, args[1:])
	}
	fs := newFlagSet(env, "runs", "[prune|compare|verify]", "List the runs stored in the state directory, newest first.\n\"spackle runs prune\" deletes old runs with their clones and fix worktrees: see \"spackle runs prune --help\".\n\"spackle runs compare <older> <newer>\" lists the findings that are new, gone, or in both.\n\"spackle runs verify <run>\" checks that a run's ledger and evidence were not edited after they were written.")
	var g globalFlags
	g.registerGroups(fs, flagsConfig)
	format := fs.String("format", "text", "output `format`: text or json")
	pos, err := parseInterleaved(fs, args)
	if err != nil {
		return flagExit(err)
	}
	if !textOrJSON(env, "spackle runs", format) {
		return ExitUsage
	}
	if len(pos) > 0 {
		fmt.Fprintf(env.Stderr, "spackle runs: unexpected argument %q. Use \"spackle runs\" to list, \"spackle runs compare\" to compare two runs, \"spackle runs verify\" to check one was not edited or \"spackle runs prune\" to delete.\n", pos[0])
		return ExitUsage
	}
	cfg, err := g.load(env.Stderr)
	if err != nil {
		fmt.Fprintf(env.Stderr, "spackle runs: %v\n", err)
		return ExitUsage
	}
	rows, err := storedRuns(cfg.StateDir)
	if err != nil {
		fmt.Fprintf(env.Stderr, "spackle runs: %v\n", err)
		return ExitError
	}
	if *format == "json" {
		enc := json.NewEncoder(env.Stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(struct {
			Runs []runRow `json:"runs"`
		}{rows}); err != nil {
			fmt.Fprintf(env.Stderr, "spackle runs: %v\n", err)
			return ExitError
		}
		return ExitOK
	}
	if len(rows) == 0 {
		fmt.Fprintf(env.Stdout, "No runs are stored in %s.\n", filepath.ToSlash(engine.RunsDir(cfg.StateDir)))
		return ExitOK
	}
	for _, r := range rows {
		printRunRow(env, r)
	}
	fmt.Fprintf(env.Stdout, "\n%d run(s) in %s.\n", len(rows), filepath.ToSlash(engine.RunsDir(cfg.StateDir)))
	return ExitOK
}

func printRunRow(env Env, r runRow) {
	if r.Error != "" {
		fmt.Fprintf(env.human(), "%s  unreadable: %s\n", r.RunID, report.CleanText(r.Error))
		return
	}
	// The target and the notes come from the stored run, which a scanned
	// repository can influence, so they are cleaned before printing.
	line := fmt.Sprintf("%s  %-16s %3d finding(s)  %-12s  %s", r.RunID, r.Outcome, r.Findings, r.cost, report.CleanText(r.Target))
	if len(r.Extra) > 0 {
		line += "  [" + report.CleanText(strings.Join(r.Extra, ", ")) + "]"
	}
	fmt.Fprintln(env.human(), line)
}

// storedRuns lists the run directories of a state directory, newest first.
// Names come from reading the directory, never from an argument, so nothing
// outside the runs directory can be named.
func storedRuns(stateDir string) ([]runRow, error) {
	if err := engine.CheckStateDir(stateDir); err != nil {
		return nil, err
	}
	dir := engine.RunsDir(stateDir)
	names, err := report.RunNames(dir)
	if err != nil {
		return nil, fmt.Errorf("the runs directory %s cannot be read: %w", dir, err)
	}
	rows := []runRow{}
	for _, name := range names {
		row := runRow{RunID: name, Extra: []string{}}
		if info, ierr := os.Stat(filepath.Join(dir, name)); ierr == nil {
			row.started = info.ModTime()
		}
		// The stored summary while it is current, so a long listing does
		// not decode every ledger.
		sum, lerr := report.SummaryOf(filepath.Join(dir, name))
		if lerr != nil {
			row.Error = lerr.Error()
		} else {
			row.Target, row.Outcome, row.Findings = sum.Target, sum.Outcome, sum.Findings
			row.CostUSD, row.CostKnown, row.cost = sum.Cost(), sum.CostKnown, sum.CostText()
			if !sum.Started.IsZero() {
				row.started = sum.Started
				row.Started = sum.Started.UTC().Format(time.RFC3339)
			}
		}
		for _, extra := range []struct{ label, dir string }{
			{"clone", engine.CloneDir(stateDir, name)},
			{"worktree", engine.WorktreeDir(stateDir, name)},
		} {
			if st, serr := os.Stat(extra.dir); serr == nil && st.IsDir() {
				row.Extra = append(row.Extra, extra.label)
			}
		}
		rows = append(rows, row)
	}
	return rows, nil
}

// countFlag is a count that may be left unset. Unset is not zero ("--keep 0"
// deletes every run), and the help shows no default for it.
type countFlag struct {
	n   int
	set bool
}

func (c *countFlag) String() string {
	if c == nil || !c.set {
		return ""
	}
	return strconv.Itoa(c.n)
}

func (c *countFlag) Set(s string) error {
	n, err := strconv.Atoi(s)
	if err != nil || n < 0 {
		return errors.New("must be a whole number, 0 or more")
	}
	c.n, c.set = n, true
	return nil
}

// parseAge reads a duration that may also be given in days ("30d").
func parseAge(s string) (time.Duration, error) {
	if days, ok := strings.CutSuffix(s, "d"); ok {
		n, err := strconv.Atoi(days)
		// A count whose duration does not fit would wrap to a cutoff in the
		// future, which selects every run.
		if err != nil || n < 0 || int64(n) > math.MaxInt64/int64(24*time.Hour) {
			return 0, fmt.Errorf("%q is not a number of days", s)
		}
		return time.Duration(n) * 24 * time.Hour, nil
	}
	d, err := time.ParseDuration(s)
	if err != nil || d < 0 {
		return 0, fmt.Errorf("%q is not a duration: use for example 30d or 72h", s)
	}
	return d, nil
}

func runRunsPrune(env Env, args []string) int {
	fs := newFlagSet(env, "runs prune", "", "Delete stored runs, with the clone and the fix worktree each one left in the state directory.\nGive --keep, --older-than, or both: a run is deleted when either rule selects it.\nThe runs to delete are listed first. Nothing is deleted without --yes or a typed confirmation.")
	var g globalFlags
	g.registerGroups(fs, flagsConfig)
	fs.BoolVar(&g.yes, "yes", false, "delete the runs listed without asking for confirmation")
	var keep countFlag
	fs.Var(&keep, "keep", "keep the newest `n` runs and delete the rest")
	olderThan := fs.String("older-than", "", "delete runs started more than this `age` ago, for example 30d or 72h")
	pos, err := parseInterleaved(fs, args)
	if err != nil {
		return flagExit(err)
	}
	if len(pos) > 0 {
		fmt.Fprintf(env.Stderr, "spackle runs prune: unexpected argument %q. Runs are selected with --keep and --older-than, not by name.\n", pos[0])
		return ExitUsage
	}
	if !keep.set && *olderThan == "" {
		fmt.Fprintln(env.Stderr, "spackle runs prune: say what to delete with --keep <n>, --older-than <age>, or both.")
		return ExitUsage
	}
	var age time.Duration
	if *olderThan != "" {
		if age, err = parseAge(*olderThan); err != nil {
			fmt.Fprintf(env.Stderr, "spackle runs prune: --older-than: %v\n", err)
			return ExitUsage
		}
	}
	cfg, err := g.load(env.Stderr)
	if err != nil {
		fmt.Fprintf(env.Stderr, "spackle runs prune: %v\n", err)
		return ExitUsage
	}
	rows, err := storedRuns(cfg.StateDir)
	if err != nil {
		fmt.Fprintf(env.Stderr, "spackle runs prune: %v\n", err)
		return ExitError
	}
	cutoff := time.Now().Add(-age)
	var doomed []runRow
	for i, r := range rows {
		beyondKeep := keep.set && i >= keep.n
		tooOld := *olderThan != "" && !r.started.IsZero() && r.started.Before(cutoff)
		if beyondKeep || tooOld {
			doomed = append(doomed, r)
		}
	}
	result := pruneResult{Stored: len(rows), Deleted: []string{}, Failed: []string{}}
	if len(doomed) == 0 {
		fmt.Fprintf(env.human(), "Nothing to delete: %d run(s) are stored and none is selected.\n", len(rows))
		env.setResult(result)
		return ExitOK
	}
	fmt.Fprintf(env.human(), "These %d of %d run(s) will be deleted, with their clones and fix worktrees:\n", len(doomed), len(rows))
	for _, r := range doomed {
		printRunRow(env, r)
	}
	if !g.yes {
		if !env.interactive() {
			fmt.Fprintln(env.Stderr, "spackle runs prune: nothing was deleted. The question whether to delete cannot be asked (no terminal, --no-input or --json): pass --yes to delete the runs listed above.")
			return ExitUsage
		}
		fmt.Fprint(env.Stderr, "Delete them? [y/N] ")
		line, _ := bufio.NewReader(env.Stdin).ReadString('\n')
		if answer := strings.ToLower(strings.TrimSpace(line)); answer != "y" && answer != "yes" {
			fmt.Fprintln(env.Stderr, "Nothing was deleted.")
			return ExitOK
		}
	}
	failed := 0
	for _, r := range doomed {
		before := failed
		// r.RunID is a directory name read from the runs directory, so each
		// path below stays inside the state directory.
		for _, dir := range engine.RunDirs(cfg.StateDir, r.RunID) {
			if rerr := os.RemoveAll(dir); rerr != nil {
				fmt.Fprintf(env.Stderr, "spackle runs prune: %s could not be removed: %v\n", filepath.ToSlash(dir), rerr)
				failed++
			}
		}
		if failed > before {
			result.Failed = append(result.Failed, r.RunID)
		} else {
			result.Deleted = append(result.Deleted, r.RunID)
		}
	}
	env.setResult(result)
	if failed > 0 {
		return ExitError
	}
	fmt.Fprintf(env.human(), "Deleted %d run(s). A fix branch (spackle/<run-id>) stays in your repository; \"git worktree prune\" there clears the record of a deleted worktree.\n", len(doomed))
	return ExitOK
}

// pruneResult is what "runs prune --json" prints.
type pruneResult struct {
	// Stored is how many runs there were before anything was deleted.
	Stored  int      `json:"stored"`
	Deleted []string `json:"deleted"`
	// Failed names the runs of which something could not be removed.
	Failed []string `json:"failed"`
}

func runRunsCompare(env Env, args []string) int {
	fs := newFlagSet(env, "runs compare", "<older-run-id> <newer-run-id>", "Compare the findings of two stored runs: new in the newer run, gone from it, and in both.\nA run id may be a unique prefix, or \"latest\". Findings are matched by id, then by a fingerprint of\nthe flagged code, so a finding that only moved to another line is still present.\nWith --fail-on, it exits 1 when a new finding is at or above that severity (with kev, when a new finding is known exploited).")
	var g globalFlags
	g.registerGroups(fs, flagsConfig|flagsFailOn)
	format := fs.String("format", "text", "output `format`: text or json")
	pos, err := parseInterleaved(fs, args)
	if err != nil {
		return flagExit(err)
	}
	if !textOrJSON(env, "spackle runs compare", format) {
		return ExitUsage
	}
	if len(pos) != 2 {
		fmt.Fprintf(env.Stderr, "spackle runs compare: expected two run ids (older, then newer), got %d.\n", len(pos))
		return ExitUsage
	}
	cfg, err := g.load(env.Stderr)
	if err != nil {
		fmt.Fprintf(env.Stderr, "spackle runs compare: %v\n", err)
		return ExitUsage
	}
	var loaded [2]report.Run
	for i, id := range pos {
		dir, rerr := engine.ResolveRun(cfg.StateDir, id)
		if rerr != nil {
			fmt.Fprintf(env.Stderr, "spackle runs compare: %v\n", rerr)
			return ExitUsage
		}
		if loaded[i], rerr = report.Load(dir); rerr != nil {
			fmt.Fprintf(env.Stderr, "spackle runs compare: %v\n", rerr)
			return ExitError
		}
	}
	c := report.CompareCode(loaded[0], loaded[1], engine.SourceReader(loaded[1].TargetPath))
	// Only the new findings can fail the comparison, and only when asked:
	// the fail_on of the config file is for scans.
	if g.failOn == "" {
		cfg.Output.FailOn = "never"
	}
	isNew := map[string]bool{}
	for _, r := range c.New {
		isNew[r.ID] = true
	}
	var added report.Run
	for _, f := range loaded[1].Findings {
		if isNew[f.ID] {
			added.Findings = append(added.Findings, f)
		}
	}
	code := exitFor(cfg, added)
	if *format == "json" {
		enc := json.NewEncoder(env.Stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(c); err != nil {
			fmt.Fprintf(env.Stderr, "spackle runs compare: %v\n", err)
			return ExitError
		}
		return code
	}
	fmt.Fprintf(env.Stdout, "Comparing %s (older) with %s (newer).\n", c.Older, c.Newer)
	if loaded[0].Target != loaded[1].Target {
		fmt.Fprintf(env.Stdout, "The runs scanned different targets (%s and %s), so most findings will not match.\n", report.CleanText(loaded[0].Target), report.CleanText(loaded[1].Target))
	}
	newLabel, notFoundLabel, stillLabel := "New", "Not found again", "Still present"
	if c.ModelsDiffer {
		fmt.Fprintf(env.Stdout, "The runs used different models: %s (older) and %s (newer).\n", modelOrRules(c.OlderModel), modelOrRules(c.NewerModel))
		newLabel = "Found only by the newer model"
		notFoundLabel = "Found only by the older model (not found again, not fixed)"
		stillLabel = "Found by both"
	}
	for _, group := range []struct {
		label string
		rows  []report.ComparedFinding
	}{{newLabel, c.New}, {"Gone (fixed)", c.Gone}, {notFoundLabel, c.NotFoundAgain}, {stillLabel, c.StillPresent}} {
		fmt.Fprintf(env.Stdout, "\n%s: %d\n", group.label, len(group.rows))
		for _, r := range group.rows {
			line := fmt.Sprintf("  %s  %-8s %s (%s)", r.ID, r.Severity, r.Title, r.Location)
			if r.Change != "" {
				line += "  [" + r.Change + "]"
			}
			if r.Reason != "" {
				line += "  [" + r.Reason + "]"
			}
			// Titles and locations come from the target.
			fmt.Fprintln(env.Stdout, report.CleanText(line))
		}
	}
	if len(c.CoverageDropped) > 0 {
		fmt.Fprintf(env.Stdout, "\nCoverage dropped: %d endpoint(s) were checked less in the newer run, so a finding gone from them may not have been looked for.\n", len(c.CoverageDropped))
		for _, d := range c.CoverageDropped {
			line := fmt.Sprintf("  %s %s  %s to %s", d.Method, d.URL, d.Before, d.After)
			if d.Reason != "" {
				line += " (" + d.Reason + ")"
			}
			fmt.Fprintln(env.Stdout, report.CleanText(line))
		}
	}
	return code
}

func modelOrRules(m string) string {
	if m == "" {
		return "the rules alone"
	}
	return m
}
