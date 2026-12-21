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
}

// Comparison joins two runs on finding id and content fingerprint.
type Comparison struct {
	Older        string            `json:"older"`
	Newer        string            `json:"newer"`
	New          []ComparedFinding `json:"new"`
	Gone         []ComparedFinding `json:"gone"`
	StillPresent []ComparedFinding `json:"still_present"`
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
func Compare(older, newer Run) Comparison {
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

	c := Comparison{Older: older.ID, Newer: newer.ID, New: []ComparedFinding{}, Gone: []ComparedFinding{}, StillPresent: []ComparedFinding{}}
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
		if !used[j] {
			c.Gone = append(c.Gone, row(f))
		}
	}
	c.CoverageDropped = coverageDrops(older, newer)
	return c
}
