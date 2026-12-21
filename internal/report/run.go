// Package report renders a stored run. A report is a pure function of the
// run's ledger: Load reads only ledger.jsonl, and renderers use no clock, no
// environment and no map iteration order, so rendering the same run twice
// produces the same bytes.
package report

import (
	"fmt"
	"io"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/TMHSDigital/spackle/internal/finding"
	"github.com/TMHSDigital/spackle/internal/ledger"
)

// Run is everything a renderer needs.
type Run struct {
	// Images are the screenshots the HTML report shows, as data: URLs by
	// artifact path. LoadImages fills it from the run directory; it is not
	// part of the stored run.
	Images map[string]string `json:"-"`

	ID         string
	Version    string
	Command    string
	Target     string
	TargetKind string
	// TargetPath is the absolute directory a path target was scanned in.
	// It is empty for runs stored before it was recorded.
	TargetPath string
	// RepoPrefix is the scanned directory's path from the top of its git
	// work tree ("" at the top). Finding paths are relative to the scanned
	// directory; SARIF needs them relative to the repository.
	RepoPrefix string
	// Ref is the branch or tag a git URL target was scanned at, when one
	// was asked for.
	Ref    string
	Commit string
	// Since and Changed are the diff base of a diff scan: the --since
	// revision, or true for --changed. Both are empty for a full scan.
	Since   string
	Changed bool
	// Staged is true for a scan of staged changes (--staged).
	Staged bool
	// DiffScope is "lines" when a diff scan reported only the leads on the
	// changed lines, and empty when it reported whole changed files.
	DiffScope   string
	Mode        string // deterministic|agentic
	Provider    string
	Model       string
	Offline     bool
	Scope       string
	ScopeSource string
	Isolation   string
	StartedAt   time.Time
	EndedAt     time.Time
	Outcome     string

	Map     ledger.MapSummary
	Seeders []ledger.SeederStatus
	// Coverage is a running-target run's coverage map, or nil.
	Coverage *ledger.Coverage
	Findings []finding.Finding // ranked; includes dismissed and fixed
	Skipped  []ledger.BudgetSkip
	// Rejected lists work that produced nothing: an investigation that
	// failed or whose draft was refused, and leads dropped at validation.
	Rejected []ledger.Reject
	Notes    []string
	// RuleDecisions are what the scope's rules did to requests, in order.
	RuleDecisions []ledger.RuleDecision
	Usage         Usage
	// ChainHead is the SHA-256 of the ledger's last line when the run was
	// loaded, and Chained is false for a run from before the evidence
	// chain. Reports print the head so a printed copy can be matched to
	// its run.
	ChainHead string
	Chained   bool
}

// Usage totals the run's accounting.
type Usage struct {
	ModelCalls   int
	InputTokens  int
	OutputTokens int
	CostUSD      float64
	// Estimated is true when any call's token counts were estimated.
	Estimated bool
	// CostKnown is false when any call used a model with no known price.
	CostKnown   bool
	SandboxRuns int
	Leads       int
	// ByStage splits the model calls by pipeline stage (planner,
	// investigator, prover, reviewer, fixer, mechanical, ...).
	ByStage map[string]StageUsage
}

// StageUsage totals the model calls of one stage.
type StageUsage struct {
	Calls        int
	InputTokens  int
	OutputTokens int
	CostUSD      float64
	// CostKnown is false when any call of the stage had no known price.
	CostKnown bool
	// Models lists the models the stage called, sorted.
	Models []string
}

// Stages returns the names in ByStage, sorted.
func (u Usage) Stages() []string {
	names := make([]string, 0, len(u.ByStage))
	for name := range u.ByStage {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}

// Counts summarizes a run's findings. The severity buckets and Demonstrated
// cover every finding that is not dismissed (open, patch available and
// fixed), not only the open ones.
type Counts struct {
	Critical, High, Medium, Low, None int
	Open, Fixed, Dismissed            int
	// PatchAvailable counts findings with a checked patch that is not applied.
	PatchAvailable int
	// Accepted counts findings a baseline entry accepted.
	Accepted     int
	Demonstrated int
}

// Count tallies the run's findings.
func (r Run) Count() Counts {
	var c Counts
	for _, f := range r.Findings {
		switch f.Status {
		case finding.StatusDismissed:
			c.Dismissed++
			continue
		case finding.StatusFixed:
			c.Fixed++
		case finding.StatusPatchAvailable:
			c.PatchAvailable++
		case finding.StatusAccepted:
			c.Accepted++
		default:
			c.Open++
		}
		if f.Proof.Status == finding.ProofDemonstrated {
			c.Demonstrated++
		}
		switch f.Severity.Label {
		case "critical":
			c.Critical++
		case "high":
			c.High++
		case "medium":
			c.Medium++
		case "low":
			c.Low++
		default:
			c.None++
		}
	}
	return c
}

// Active returns the findings that are not dismissed, in rank order.
func (r Run) Active() []finding.Finding {
	var out []finding.Finding
	for _, f := range r.Findings {
		if f.Status != finding.StatusDismissed {
			out = append(out, f)
		}
	}
	return out
}

// Dismissed returns the findings the reviewer refuted, in rank order.
func (r Run) Dismissed() []finding.Finding {
	var out []finding.Finding
	for _, f := range r.Findings {
		if f.Status == finding.StatusDismissed {
			out = append(out, f)
		}
	}
	return out
}

// Load builds a Run from the ledger in runDir and nothing else.
func Load(runDir string) (Run, error) {
	events, chain, err := ledger.ReadChain(runDir)
	if err != nil {
		return Run{}, err
	}
	if len(events) == 0 {
		return Run{}, fmt.Errorf("ledger in %s is empty: the run did not start; run the scan again", runDir)
	}
	run := Run{Usage: Usage{CostKnown: true}, ChainHead: chain.Head, Chained: chain.Chained}
	latest := map[string]finding.Finding{}
	var order []string
	sawStart := false

	for _, ev := range events {
		switch ev.Type {
		case ledger.TypeRunStart:
			var d ledger.RunStart
			if err := ev.Decode(&d); err != nil {
				return Run{}, err
			}
			if !sawStart {
				run.ID, run.Version, run.Command = d.RunID, d.Version, d.Command
				run.Target, run.TargetKind, run.Commit, run.TargetPath = d.Target, d.TargetKind, d.Commit, d.TargetPath
				run.RepoPrefix, run.Ref = d.RepoPrefix, d.Ref
				run.Since, run.Changed, run.Staged, run.DiffScope = d.Since, d.Changed, d.Staged, d.DiffScope
				run.Mode, run.Provider, run.Model, run.Offline = d.Mode, d.Provider, d.Model, d.Offline
				run.Scope, run.ScopeSource, run.Isolation = d.Scope, d.ScopeSource, d.Isolation
				run.StartedAt = ev.TS
				sawStart = true
			}
		case ledger.TypeMap:
			if err := ev.Decode(&run.Map); err != nil {
				return Run{}, err
			}
		case ledger.TypeScopeRule:
			var d ledger.RuleDecision
			if err := ev.Decode(&d); err != nil {
				return Run{}, err
			}
			run.RuleDecisions = append(run.RuleDecisions, d)
		case ledger.TypeCoverage:
			var d ledger.Coverage
			if err := ev.Decode(&d); err != nil {
				return Run{}, err
			}
			run.Coverage = &d
		case ledger.TypeSeeder:
			var d ledger.SeederStatus
			if err := ev.Decode(&d); err != nil {
				return Run{}, err
			}
			run.Seeders = append(run.Seeders, d)
		case ledger.TypeLead:
			run.Usage.Leads++
		case ledger.TypeModelCall:
			var d ledger.ModelCall
			if err := ev.Decode(&d); err != nil {
				return Run{}, err
			}
			run.Usage.ModelCalls++
			run.Usage.InputTokens += d.InputTokens
			run.Usage.OutputTokens += d.OutputTokens
			run.Usage.CostUSD += d.CostUSD
			run.Usage.Estimated = run.Usage.Estimated || d.Estimated
			run.Usage.CostKnown = run.Usage.CostKnown && d.CostKnown
			run.Usage.addStage(d)
		case ledger.TypeSandboxRun:
			run.Usage.SandboxRuns++
		case ledger.TypeFinding:
			var f finding.Finding
			if err := ev.Decode(&f); err != nil {
				return Run{}, err
			}
			if _, seen := latest[f.ID]; !seen {
				order = append(order, f.ID)
			}
			latest[f.ID] = f
		case ledger.TypeBudgetSkip:
			var d ledger.BudgetSkip
			if err := ev.Decode(&d); err != nil {
				return Run{}, err
			}
			run.Skipped = append(run.Skipped, d)
		case ledger.TypeReject:
			var d ledger.Reject
			if err := ev.Decode(&d); err != nil {
				return Run{}, err
			}
			run.Rejected = append(run.Rejected, d)
		case ledger.TypeNote:
			var s string
			if err := ev.Decode(&s); err != nil {
				return Run{}, err
			}
			run.Notes = append(run.Notes, s)
		case ledger.TypeRunEnd:
			var d ledger.RunEnd
			if err := ev.Decode(&d); err != nil {
				return Run{}, err
			}
			run.Outcome = d.Outcome
			run.EndedAt = ev.TS
		}
	}
	if !sawStart {
		return Run{}, fmt.Errorf("ledger in %s has no run.start event: it is not a Spackle run", runDir)
	}
	if run.Outcome == "" {
		run.Outcome = ledger.OutcomeIncomplete
		run.EndedAt = events[len(events)-1].TS
	}
	run.Notes = append(run.Notes, ruleNotes(run.RuleDecisions)...)
	fs := make([]finding.Finding, 0, len(order))
	for _, id := range order {
		f := latest[id]
		if f.ReportedBy == nil {
			// The run whose ledger holds it reported it, with the model the
			// run started with.
			f.ReportedBy = &finding.ReportedBy{RunID: run.ID, Provider: run.Provider, Model: run.Model}
		}
		fs = append(fs, f)
	}
	run.Findings = finding.Rank(fs)
	sort.SliceStable(run.Seeders, func(i, j int) bool { return run.Seeders[i].Name < run.Seeders[j].Name })
	return run, nil
}

// renderer writes one format.
type renderer struct {
	ext string
	fn  func(Run, io.Writer) error
}

var renderers = map[string]renderer{
	"terminal": {"txt", renderTerminal},
	"markdown": {"md", renderMarkdown},
	"html":     {"html", renderHTML},
	"json":     {"json", renderJSON},
	"sarif":    {"sarif", renderSARIF},
	// gitlab-sast is GitLab's gl-sast-report.json.
	"gitlab-sast": {"gl-sast.json", renderGitLabSAST},
	// github is GitHub Actions workflow commands that annotate the lines
	// of a pull request.
	"github": {"github.txt", renderGitHub},
	// brief is the plain-language one-page summary as a printable page,
	// and brief-markdown the same summary as markdown.
	"brief":          {"brief.html", renderBriefHTML},
	"brief-markdown": {"brief.md", renderBriefMarkdown},
}

// Formats lists the supported format names in a fixed order.
func Formats() []string {
	return []string{"terminal", "markdown", "html", "json", "sarif", "gitlab-sast", "github", "brief", "brief-markdown"}
}

// Expand returns formats with each format's companions added after it, and
// with repeats dropped: asking for the brief writes its markdown form too.
// The names are kept as given otherwise, so an unknown one is still
// reported by name.
func Expand(formats []string) []string {
	var out []string
	add := func(f string) {
		for _, have := range out {
			if normalize(have) == normalize(f) {
				return
			}
		}
		out = append(out, f)
	}
	for _, f := range formats {
		add(f)
		if normalize(f) == "brief" {
			add("brief-markdown")
		}
	}
	return out
}

// Ext returns the file extension for a format, without the dot.
func Ext(format string) (string, bool) {
	r, ok := renderers[normalize(format)]
	return r.ext, ok
}

func normalize(format string) string {
	f := strings.ToLower(strings.TrimSpace(format))
	switch f {
	case "md":
		return "markdown"
	case "text", "txt", "term":
		return "terminal"
	case "brief-md":
		return "brief-markdown"
	}
	return f
}

// Render writes the run in the named format.
func Render(format string, run Run, w io.Writer) error {
	r, ok := renderers[normalize(format)]
	if !ok {
		return fmt.Errorf("unknown report format %q: choose one of %s", format, strings.Join(Formats(), ", "))
	}
	return r.fn(run, w)
}

// addStage adds one model call to its stage's totals.
func (u *Usage) addStage(d ledger.ModelCall) {
	name := d.Stage
	if name == "" {
		name = "unknown"
	}
	if u.ByStage == nil {
		u.ByStage = map[string]StageUsage{}
	}
	s, seen := u.ByStage[name]
	if !seen {
		s.CostKnown = true
	}
	s.Calls++
	s.InputTokens += d.InputTokens
	s.OutputTokens += d.OutputTokens
	s.CostUSD += d.CostUSD
	s.CostKnown = s.CostKnown && d.CostKnown
	if d.Model != "" && !slices.Contains(s.Models, d.Model) {
		s.Models = append(s.Models, d.Model)
		sort.Strings(s.Models)
	}
	u.ByStage[name] = s
}
