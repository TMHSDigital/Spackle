package ledger

// Payload types for the events that reports are built from. They live here,
// next to the event type names, so the engine that writes them and the
// report loader that reads them share one definition.

// RunStart is the data of a run.start event.
type RunStart struct {
	RunID      string `json:"run_id"`
	Version    string `json:"version"`
	Command    string `json:"command"`     // one of the Command constants
	Target     string `json:"target"`      // as the operator gave it, with credentials removed
	TargetKind string `json:"target_kind"` // path|git|url
	// TargetPath is the absolute directory that was scanned, for a path
	// target. Verify re-runs proofs against it, wherever it is run from.
	TargetPath string `json:"target_path,omitempty"`
	// RepoPrefix is the scanned directory's path from the top of its git
	// work tree, with forward slashes ("" at the top or outside git).
	RepoPrefix string `json:"repo_prefix,omitempty"`
	Commit     string `json:"commit,omitempty"`
	// Ref is the branch or tag that was asked for with --ref, for a git
	// URL target. Commit is what it resolved to.
	Ref string `json:"ref,omitempty"`
	// ResumedFrom is the id of the run this run continues (scan --resume).
	ResumedFrom string `json:"resumed_from,omitempty"`
	// HandledLeads holds the ids of the leads that the runs this run
	// continues already investigated. A resumed run writes only the
	// intents it goes on with, so without this list a run that resumes it
	// in turn could not tell those leads from ones nobody looked at.
	HandledLeads []string `json:"handled_leads,omitempty"`
	// Since is the base revision of a diff scan (scan --since), and Changed
	// marks a scan of uncommitted changes (scan --changed). A resumed run
	// takes its file set from them.
	Since   string `json:"since,omitempty"`
	Changed bool   `json:"changed,omitempty"`
	// Staged marks a scan of staged changes (scan --staged), which is
	// never resumed.
	Staged bool `json:"staged,omitempty"`
	// DiffScope is "lines" when the diff scan reported only leads on the
	// changed lines (scan --diff-scope lines), and empty for whole files.
	DiffScope string `json:"diff_scope,omitempty"`
	Mode      string `json:"mode"` // one of the Mode constants
	Provider  string `json:"provider,omitempty"`
	Model     string `json:"model,omitempty"`
	Offline   bool   `json:"offline,omitempty"`
	// Scope is the authorized scope for a live target, as confirmed.
	Scope string `json:"scope,omitempty"`
	// ScopeSource says how authorization was given: scope-file, config or interactive.
	ScopeSource string `json:"scope_source,omitempty"`
	Isolation   string `json:"isolation,omitempty"` // sandbox profile summary, or "no container runtime"
}

// Commands a run.start event records. They are stored in ledgers, so a
// value is never changed, only added.
const (
	CommandScan  = "scan"
	CommandDebug = "debug"
)

// Modes a run.start event records: whether a model investigated the
// target. They are stored in ledgers, so a value is never changed.
const (
	ModeDeterministic = "deterministic"
	ModeAgentic       = "agentic"
)

// MapSummary is the data of a map event.
type MapSummary struct {
	Files       int      `json:"files"`
	Skipped     int      `json:"skipped"`
	Languages   []string `json:"languages,omitempty"`
	Frameworks  []string `json:"frameworks,omitempty"`
	EntryPoints int      `json:"entry_points"`
	InfraFiles  int      `json:"infra_files"`
	TestCommand string   `json:"test_command,omitempty"`
	Endpoints   int      `json:"endpoints,omitempty"` // for a live target
	// For a network scan: NetNext is the first position in the scan order
	// that was not tried (every address and port before it was), NetNextAt
	// the address and port there, NetTotal the number of positions, and
	// NetOrder identifies the order (range and ports). scan --resume starts
	// at NetNext.
	NetNext   int    `json:"net_next,omitempty"`
	NetNextAt string `json:"net_next_at,omitempty"`
	NetTotal  int    `json:"net_total,omitempty"`
	NetOrder  string `json:"net_order,omitempty"`
}

// Coverage is the data of a coverage event: every endpoint a
// running-target scan found, what was checked on it and what was not, and
// why. Reports summarize it and write it as coverage.json.
type Coverage struct {
	Endpoints []EndpointCoverage `json:"endpoints"`
}

// Coverage statuses of an endpoint.
const (
	CoverageChecked    = "checked"     // requested and answered, every parameter probed
	CoveragePartly     = "partly"      // answered, some parameters not probed
	CoverageNotChecked = "not-checked" // not requested, or not answered
)

// Check families of the running-target scan.
const (
	CheckResponse = "response" // the passive checks on the answer
	CheckProbes   = "probes"   // the parameter probes
	CheckAccess   = "access"   // the comparison of what each identity is shown
)

// Reasons a check did not run.
const (
	SkipUnsafeMethod = "unsafe-method" // the scope allows safe methods only
	SkipRequestCap   = "request-cap"   // max_requests was used up
	SkipPushedBack   = "pushed-back"   // the target's push-back stopped the scan
	SkipCancelled    = "cancelled"     // the run was cancelled
	SkipNoAnswer     = "no-answer"     // the request got no usable answer
	SkipThrottled    = "throttled"     // the answer was a 429 or 503
	SkipNotReached   = "not-reached"   // found, but the crawl's page limit came first
	SkipScopeRule    = "scope-rule"    // a [[scope.rule]] denied it, or the operator refused it
)

// EndpointCoverage is one endpoint: a method and a URL without its query.
type EndpointCoverage struct {
	Method string `json:"method"`
	URL    string `json:"url"`
	// Source is where it was found: link, form, start, route, spec,
	// browser or archive.
	Source string `json:"source"`
	Status string `json:"status"`
	// Ran lists the check families that ran on it.
	Ran []string `json:"ran,omitempty"`
	// Skipped says, for the request or a parameter, why it was not
	// checked.
	Skipped    []CoverageSkip  `json:"skipped,omitempty"`
	Params     []ParamCoverage `json:"params,omitempty"`
	Identities []string        `json:"identities,omitempty"`
}

// CoverageSkip is one check that did not run, and why.
type CoverageSkip struct {
	Check  string `json:"check"`
	Reason string `json:"reason"`
}

// ParamCoverage is one parameter of an endpoint.
type ParamCoverage struct {
	Name   string `json:"name"`
	Probed bool   `json:"probed"`
	Reason string `json:"reason,omitempty"`
}

// RuleDecision is the data of a scope.rule event: what a [[scope.rule]]
// did to one request.
type RuleDecision struct {
	Rule   string `json:"rule"`
	Action string `json:"action"` // deny or ask
	// Decision is denied, approved or refused.
	Decision string `json:"decision"`
	// By says who decided: the rule itself, the operator, --approve-asks,
	// or nobody to ask (an ask rule then acts as deny).
	By     string `json:"by"`
	Method string `json:"method"`
	URL    string `json:"url"`
	// Sender is what wanted to send the request: the baseline check, a
	// browser page, the API description, a model investigator.
	Sender string `json:"sender"`
	Reason string `json:"reason"`
}

// SeederStatus is the data of a seeder event.
type SeederStatus struct {
	Name      string `json:"name"`
	Available bool   `json:"available"`
	Note      string `json:"note,omitempty"`
	Leads     int    `json:"leads"`
	Error     string `json:"error,omitempty"`
	// Version is the installed version of an external scanner, when it
	// could be told.
	Version string `json:"version,omitempty"`
}

// ModelCall is the data of a model.call event. It records accounting, not
// content: prompts and completions are kept out of the ledger.
type ModelCall struct {
	Stage        string  `json:"stage"`
	Provider     string  `json:"provider"`
	Model        string  `json:"model"`
	InputTokens  int     `json:"input_tokens"`
	OutputTokens int     `json:"output_tokens"`
	Estimated    bool    `json:"estimated,omitempty"`
	CostUSD      float64 `json:"cost_usd"`
	CostKnown    bool    `json:"cost_known"`
	Error        string  `json:"error,omitempty"`
}

// CapModel starts BudgetSkip.Cap when no cap was reached: the model
// declined pentest tasks, or gave no usable answer, so they were not tested.
const CapModel = "model: "

// BudgetSkip is the data of a budget.skip event.
type BudgetSkip struct {
	Cap     string   `json:"cap"`     // which cap was reached
	Skipped []string `json:"skipped"` // what was not examined
	// Intents are the ids of the planned investigations the run did not
	// reach, in plan order. scan --resume continues with them. Ledgers
	// written before this field have only the skip lines.
	Intents []string `json:"intents,omitempty"`
	// Failed are the ids of the planned investigations that failed on a
	// provider error (a rate limit, an outage, the network), in plan
	// order. scan --resume retries them.
	Failed []string `json:"failed,omitempty"`
}

// Verdict is the data of a verdict event: a change to a finding's standing.
type Verdict struct {
	FindingID string `json:"finding_id"`
	Stage     string `json:"stage"`   // reviewer|investigator|prover|fixer|verify
	Outcome   string `json:"outcome"` // one of the Verdict constants, or the reviewer's own verdict
	Reason    string `json:"reason,omitempty"`
}

// Verdict outcomes the engine writes. They are stored in ledgers, so a
// value is never changed, only added.
const (
	// A model confirmed or dismissed the finding.
	VerdictConfirmed = "confirmed"
	VerdictDismissed = "dismissed"
	// The proof of concept showed the flaw in the sandbox, or did not.
	VerdictDemonstrated  = "demonstrated"
	VerdictNotReproduced = "not-reproduced"
	// A fix was written and verified, written and not verified, or rejected.
	VerdictFixed         = "fixed"
	VerdictFixUnverified = "fix-unverified"
	VerdictFixRejected   = "fix-rejected"
	// "spackle verify" ran a stored proof again.
	VerdictStillReproduces    = "still-reproduces"
	VerdictNoLongerReproduces = "no-longer-reproduces"
	VerdictInconclusive       = "inconclusive"
)

// Reject is the data of a draft.reject event.
type Reject struct {
	Stage  string `json:"stage"` // a model stage, or one of the Reject constants
	Intent string `json:"intent,omitempty"`
	Reason string `json:"reason"`
}

// Stages that reject a draft by validation rather than by a model. They
// are stored in ledgers, so a value is never changed, only added.
const (
	// RejectEngine drops a finding the engine built that does not validate.
	RejectEngine = "engine"
	// RejectSeed and RejectDAST drop a scanner or live-target lead whose
	// finding does not validate.
	RejectSeed = "seed"
	RejectDAST = "dast"
)

// SandboxRun is the data of a sandbox.run event.
type SandboxRun struct {
	FindingID string `json:"finding_id,omitempty"`
	Purpose   string `json:"purpose"` // poc|tests|fix-verify|repro|bisect
	Image     string `json:"image"`
	Command   string `json:"command"`
	ExitCode  int    `json:"exit_code"`
	TimedOut  bool   `json:"timed_out,omitempty"`
	Isolation string `json:"isolation"`
	OutputRef string `json:"output_ref,omitempty"` // path relative to the run directory
}

// Evidence is the data of an evidence event: files of the run directory
// with their SHA-256. When a path is listed more than once, the newest
// entry is the one that counts.
type Evidence struct {
	Files []EvidenceFile `json:"files"`
}

// EvidenceFile is one listed file.
type EvidenceFile struct {
	Path   string `json:"path"`   // relative to the run directory, forward slashes
	SHA256 string `json:"sha256"` // lowercase hex
}

// RunEnd is the data of a run.end event.
type RunEnd struct {
	Outcome string `json:"outcome"` // one of the Outcome constants
	Note    string `json:"note,omitempty"`
}

// Run outcomes. They are stored in ledgers and decide exit codes, so a
// value is never changed, only added.
const (
	OutcomeCompleted       = "completed"
	OutcomeBudgetExhausted = "budget-exhausted"
	OutcomeInterrupted     = "interrupted"
	OutcomeFailed          = "failed"
	// OutcomeProviderFailed: the model provider failed (rate limit, outage,
	// network) on several investigations in a row, so the run stopped.
	// scan --resume retries them.
	OutcomeProviderFailed = "provider-failed"
	// OutcomeIncomplete is never written. A run whose ledger has no run.end
	// event loads with it: the process died before the run ended.
	OutcomeIncomplete = "incomplete"
)

// Outcomes lists every outcome a loaded run can have.
func Outcomes() []string {
	return []string{OutcomeCompleted, OutcomeBudgetExhausted, OutcomeInterrupted, OutcomeFailed, OutcomeProviderFailed, OutcomeIncomplete}
}

// ToolCall is the data of a tool.call event. Arguments are redacted and
// clipped; results are not stored, only their size.
type ToolCall struct {
	Stage   string `json:"stage"`
	Tool    string `json:"tool"`
	Args    string `json:"args"`
	IsError bool   `json:"is_error,omitempty"`
	Bytes   int    `json:"bytes"`
}

// Intent is the data of an intent event: one planned investigation.
type Intent struct {
	ID         string   `json:"id"`
	Title      string   `json:"title"`
	Class      string   `json:"class,omitempty"`
	Hypothesis string   `json:"hypothesis"`
	Files      []string `json:"files,omitempty"`
	LeadIDs    []string `json:"lead_ids,omitempty"`
	Priority   int      `json:"priority"`
	Source     string   `json:"source"` // planner|fallback|resumed
}

// HTTPExchange is the data of an http.exchange event: a pointer to one
// recorded request and response. The full exchange, redacted, is in the
// referenced evidence file.
type HTTPExchange struct {
	ID     string `json:"id"`
	Method string `json:"method"`
	URL    string `json:"url"`
	Status int    `json:"status"`
	Note   string `json:"note,omitempty"`
	Ref    string `json:"ref"`
}
