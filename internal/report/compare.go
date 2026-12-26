package report

import (
	"strings"

	"github.com/TMHSDigital/spackle/internal/finding"
	"github.com/TMHSDigital/spackle/internal/ledger"
)

// ComparedFinding is one finding in a comparison of two runs.
type ComparedFinding struct {
	ID       string `json:"id"`
	Title    string `json:"title"`
	Severity string `json:"severity"`
	Location string `json:"location"`
	Status   string `json:"status"`
	// Change says what differs from the older run, for a finding in both.
	Change string `json:"change,omitempty"`
	// Reason says why a finding of the older run alone counts as fixed or
	// as not found again.
	Reason string `json:"reason,omitempty"`
}

// CompareSchema names the format of a comparison: v2 splits the findings
// of the older run alone into gone (fixed) and not_found_again.
const CompareSchema = "spackle.compare/v2"

// Comparison joins two runs on finding id and content fingerprint.
type Comparison struct {
	Schema string `json:"schema"`
	Older  string `json:"older"`
	Newer  string `json:"newer"`
	// OlderModel and NewerModel are the provider and model each run used,
	// empty for a run of the rules alone. ModelsDiffer is set when they
	// differ: then New is what only the newer model found, NotFoundAgain
	// what only the older model found on unchanged code, and StillPresent
	// what both found.
	OlderModel   string            `json:"older_model,omitempty"`
	NewerModel   string            `json:"newer_model,omitempty"`
	ModelsDiffer bool              `json:"models_differ,omitempty"`
	New          []ComparedFinding `json:"new"`
	// Gone are the findings of the older run alone whose flagged lines
	// are gone or changed in the newer run's code: fixed.
	Gone []ComparedFinding `json:"gone"`
	// NotFoundAgain are the findings of the older run alone that the newer
	// run did not report although their flagged code is unchanged, their
	// endpoint was not checked, or a budget cap stopped the newer run: not
	// a fix.
	NotFoundAgain []ComparedFinding `json:"not_found_again"`
	StillPresent  []ComparedFinding `json:"still_present"`
	// CoverageDropped lists the endpoints of two running-target runs that
	// were checked less in the newer run: a finding that is gone from such
	// an endpoint may simply not have been looked for.
	CoverageDropped []CoverageDrop `json:"coverage_dropped,omitempty"`
}

// CoverageDrop is one endpoint whose coverage dropped between two runs.
type CoverageDrop struct {
	Method string `json:"method"`
	URL    string `json:"url"`
	Before string `json:"before"`
	// After is the newer run's status, or "absent" when the newer run did
	// not find the endpoint.
	After string `json:"after"`
	// Reason is why the newer run did not check it, when it says.
	Reason string `json:"reason,omitempty"`
}

var coverageRank = map[string]int{ledger.CoverageChecked: 2, ledger.CoveragePartly: 1, ledger.CoverageNotChecked: 0}

// coverageDrops lists the endpoints checked less in newer than in older.
func coverageDrops(older, newer Run) []CoverageDrop {
	if older.Coverage == nil || newer.Coverage == nil {
		return nil
	}
	now := map[string]ledger.EndpointCoverage{}
	for _, e := range newer.Coverage.Endpoints {
		now[e.Method+" "+e.URL] = e
	}
	var out []CoverageDrop
	for _, e := range older.Coverage.Endpoints {
		if coverageRank[e.Status] == 0 {
			continue
		}
		d := CoverageDrop{Method: e.Method, URL: e.URL, Before: e.Status, After: "absent"}
		if n, ok := now[e.Method+" "+e.URL]; ok {
			if coverageRank[n.Status] >= coverageRank[e.Status] {
				continue
			}
			d.After = n.Status
			if len(n.Skipped) > 0 {
				d.Reason = n.Skipped[0].Reason
			}
		}
		out = append(out, d)
	}
	return out
}

// Compare reports which findings are only in the newer run, only in the
// older run, or in both. Dismissed findings are left out on both sides.
// Findings are matched by their content fingerprint first, since the id
// includes the line: code inserted above an old finding of the same rule
// takes the old finding's line and id, and only the content tells the two
// apart. A finding whose code only moved to another line is still present,
// with the change "moved from <old location>". Among findings with the same
// content, the one with the same id is taken first, so identical code stays
// paired in place. What is left is matched by id, which joins runs stored
// before fingerprints existed and code edited in place. spackle runs compare
// and the MCP compare_runs tool both use it.
func Compare(older, newer Run) Comparison { return CompareCode(older, newer, nil) }

// SourceReader returns the lines of a file of the newer run's code, as the
// fingerprint reads them, or nil when the file is gone or cannot be read.
type SourceReader func(file string) []string

// modelOf is a run's provider and model, or "" for a run of the rules.
func modelOf(r Run) string {
	if r.Model == "" {
		return ""
	}
	return strings.TrimPrefix(r.Provider+"/"+r.Model, "/")
}

// CompareCode is Compare with the newer run's code at hand: a finding of
// the older run alone is fixed only when its flagged lines are gone or
// changed in that code. Without a reader (read is nil), code findings
// that the newer run did not report count as fixed unless a budget cap
// stopped the newer run.
func CompareCode(older, newer Run, read SourceReader) Comparison {
	row := func(f finding.Finding) ComparedFinding {
		return ComparedFinding{ID: f.ID, Title: f.Title, Severity: f.Severity.Label, Location: f.Location.String(), Status: f.Status}
	}
	olds, news := older.Active(), newer.Active()
	pair := make([]int, len(news)) // index into olds, or -1
	for i := range pair {
		pair[i] = -1
	}
	used := make([]bool, len(olds))
	// Every form of a fingerprint joins: a run stored before 0.4.1 has only
	// the prior form of a newer run's fingerprint.
	byPrint := map[string][]int{}
	for j, f := range olds {
		for _, fp := range f.Fingerprints() {
			byPrint[fp] = append(byPrint[fp], j)
		}
	}
	// byContent pairs each unpaired newer finding with an unused older one
	// of the same content that same(new, old) accepts.
	byContent := func(same func(n, o finding.Finding) bool) {
		for i, f := range news {
			if pair[i] >= 0 {
				continue
			}
		search:
			for _, fp := range f.Fingerprints() {
				for _, j := range byPrint[fp] {
					if !used[j] && same(f, olds[j]) {
						pair[i], used[j] = j, true
						break search
					}
				}
			}
		}
	}
	byContent(func(n, o finding.Finding) bool { return n.ID == o.ID })
	byContent(func(finding.Finding, finding.Finding) bool { return true })
	byID := map[string]int{}
	for j, f := range olds {
		if _, dup := byID[f.ID]; !dup && !used[j] {
			byID[f.ID] = j
		}
	}
	for i, f := range news {
		if pair[i] >= 0 {
			continue
		}
		if j, ok := byID[f.ID]; ok && !used[j] {
			pair[i], used[j] = j, true
		}
	}

	c := Comparison{Schema: CompareSchema, Older: older.ID, Newer: newer.ID, New: []ComparedFinding{}, Gone: []ComparedFinding{}, NotFoundAgain: []ComparedFinding{}, StillPresent: []ComparedFinding{},
		OlderModel: modelOf(older), NewerModel: modelOf(newer)}
	c.ModelsDiffer = c.OlderModel != c.NewerModel
	for i, f := range news {
		if pair[i] < 0 {
			c.New = append(c.New, row(f))
			continue
		}
		old := olds[pair[i]]
		r := row(f)
		var changes []string
		if old.ID != f.ID {
			changes = append(changes, "moved from "+old.Location.String())
		}
		if old.Status != f.Status {
			changes = append(changes, "status "+old.Status+" to "+f.Status)
		}
		if old.Severity.Label != f.Severity.Label {
			changes = append(changes, "severity "+old.Severity.Label+" to "+f.Severity.Label)
		}
		r.Change = strings.Join(changes, ", ")
		c.StillPresent = append(c.StillPresent, r)
	}
	for j, f := range olds {
		if used[j] {
			continue
		}
		r := row(f)
		fixed, why := goneOrNotFound(f, newer, read)
		r.Reason = why
		if fixed {
			c.Gone = append(c.Gone, r)
		} else {
			c.NotFoundAgain = append(c.NotFoundAgain, r)
		}
	}
	c.CoverageDropped = coverageDrops(older, newer)
	return c
}

// goneOrNotFound decides whether a finding the newer run did not report
// was fixed, and says why.
func goneOrNotFound(f finding.Finding, newer Run, read SourceReader) (fixed bool, why string) {
	capped := len(newer.Skipped) > 0
	if f.Location.File == "" {
		// A running-target finding: the coverage map says whether the
		// newer run looked.
		if newer.Coverage != nil && !endpointChecked(newer.Coverage, f.Location) {
			return false, "the newer run did not check this endpoint"
		}
		if capped {
			return false, "a budget cap or the model stopped the newer run before it examined everything"
		}
		return true, "the newer run checked the endpoint and did not find it"
	}
	if read != nil {
		lines := read(f.Location.File)
		switch {
		case lines == nil:
			return true, "the file is gone"
		case stillThere(f, lines):
			return false, "the flagged code is unchanged in the newer run's code"
		default:
			return true, "the flagged lines are changed or gone"
		}
	}
	if capped {
		return false, "a budget cap stopped the newer run before it examined everything"
	}
	return true, ""
}

// stillThere reports whether the flagged lines of f, as its fingerprint
// saw them, are anywhere in lines: the fingerprint ignores the line
// number, so the same window anywhere in the file gives the same one.
func stillThere(f finding.Finding, lines []string) bool {
	if f.Fingerprint == "" && len(f.PriorFingerprints) == 0 {
		return false
	}
	n := 1
	if f.Location.EndLine > f.Location.StartLine {
		n = f.Location.EndLine - f.Location.StartLine + 1
	}
	n = min(n, 50)
	for start := 1; start+n-1 <= len(lines); start++ {
		loc := f.Location
		loc.StartLine = start
		if f.Location.EndLine > 0 {
			loc.EndLine = start + n - 1
		}
		fp, prior := finding.MakeFingerprints(f.Class, loc, lines)
		if f.HasFingerprint(fp) {
			return true
		}
		for _, p := range prior {
			if f.HasFingerprint(p) {
				return true
			}
		}
	}
	return false
}

// endpointChecked reports whether the coverage map shows the finding's
// endpoint checked, fully or in part.
func endpointChecked(c *ledger.Coverage, loc finding.Location) bool {
	for _, e := range c.Endpoints {
		if loc.Method != "" && !strings.EqualFold(e.Method, loc.Method) {
			continue
		}
		if loc.Endpoint != "" && !strings.HasSuffix(e.URL, loc.Endpoint) {
			continue
		}
		if e.Status != ledger.CoverageNotChecked {
			return true
		}
	}
	return false
}
