package report

import (
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/TMHSDigital/spackle/internal/finding"
	"github.com/TMHSDigital/spackle/internal/ledger"
)

// The GitLab SAST report (gl-sast-report.json), read by GitLab's merge
// request security widget and vulnerability report. It follows the pinned
// schema version below; testdata/gitlab holds a copy and a test validates
// the output against it. Only the properties Spackle fills are declared.

const (
	gitlabSchemaVersion = "15.2.5"
	gitlabSchemaURL     = "https://gitlab.com/gitlab-org/security-products/security-report-schemas/-/raw/v" +
		gitlabSchemaVersion + "/dist/sast-report-format.json"
	// gitlabTimeFormat is the schema's yyyy-mm-ddThh:mm:ss, in UTC.
	gitlabTimeFormat = "2006-01-02T15:04:05"

	// Field limits from the schema.
	gitlabMaxName        = 255
	gitlabMaxSolution    = 7000
	gitlabMaxDescription = 1 << 20
)

type gitlabReport struct {
	Version         string       `json:"version"`
	Schema          string       `json:"schema"`
	Scan            gitlabScan   `json:"scan"`
	Vulnerabilities []gitlabVuln `json:"vulnerabilities"`
}

type gitlabScan struct {
	Analyzer  gitlabTool `json:"analyzer"`
	Scanner   gitlabTool `json:"scanner"`
	Type      string     `json:"type"`
	Status    string     `json:"status"`
	StartTime string     `json:"start_time"`
	EndTime   string     `json:"end_time"`
}

type gitlabTool struct {
	ID      string       `json:"id"`
	Name    string       `json:"name"`
	URL     string       `json:"url"`
	Version string       `json:"version"`
	Vendor  gitlabVendor `json:"vendor"`
}

type gitlabVendor struct {
	Name string `json:"name"`
}

type gitlabVuln struct {
	ID          string             `json:"id"`
	Name        string             `json:"name,omitempty"`
	Description string             `json:"description,omitempty"`
	Severity    string             `json:"severity"`
	Solution    string             `json:"solution,omitempty"`
	Identifiers []gitlabIdentifier `json:"identifiers"`
	Location    gitlabLocation     `json:"location"`
}

type gitlabIdentifier struct {
	Type  string `json:"type"`
	Name  string `json:"name"`
	Value string `json:"value"`
	URL   string `json:"url,omitempty"`
}

type gitlabLocation struct {
	File      string `json:"file,omitempty"`
	StartLine int    `json:"start_line,omitempty"`
	EndLine   int    `json:"end_line,omitempty"`
}

// renderGitLabSAST writes the findings that fail the run under fail_on:
// open and patch available. Fixed, accepted and dismissed findings are left
// out, because GitLab has no state for them in a report and would show them
// as new vulnerabilities. Text from the target is stored redacted in the
// finding and cleaned of control characters here, as in the other reports.
func renderGitLabSAST(run Run, w io.Writer) error {
	version := strings.TrimSpace(run.Version)
	if version == "" {
		version = "unknown"
	}
	tool := gitlabTool{ID: "spackle", Name: "Spackle", URL: sarifInfoURI, Version: version, Vendor: gitlabVendor{Name: "TMHSDigital"}}
	status := "success"
	if run.Outcome == ledger.OutcomeFailed {
		status = "failure"
	}
	end := run.EndedAt
	if end.IsZero() {
		end = run.StartedAt
	}
	rep := gitlabReport{
		Version: gitlabSchemaVersion,
		Schema:  gitlabSchemaURL,
		Scan: gitlabScan{
			Analyzer: tool, Scanner: tool, Type: "sast", Status: status,
			StartTime: gitlabTime(run.StartedAt), EndTime: gitlabTime(end),
		},
		Vulnerabilities: []gitlabVuln{},
	}
	for _, f := range run.Findings {
		if f.Status != finding.StatusOpen && f.Status != finding.StatusPatchAvailable {
			continue
		}
		rep.Vulnerabilities = append(rep.Vulnerabilities, gitlabVulnerability(f, run.RepoPrefix))
	}
	return writeJSON(w, rep)
}

func gitlabVulnerability(f finding.Finding, prefix string) gitlabVuln {
	info := finding.Info(f.Class)
	v := gitlabVuln{
		// The finding id is a stable hash of the class, the location and
		// the rule, so the same flaw keeps its id from run to run.
		ID:          f.ID,
		Name:        truncateRunes(oneLine(CleanText(strings.TrimSpace(f.Title))), gitlabMaxName),
		Description: truncateRunes(gitlabDescription(f), gitlabMaxDescription),
		Severity:    gitlabSeverity(f.Severity.Label),
		Identifiers: []gitlabIdentifier{{
			Type:  "spackle_class",
			Name:  "Spackle class " + CleanText(info.Name),
			Value: CleanText(f.Class),
		}},
	}
	solution := strings.TrimSpace(f.Remediation.Summary)
	if solution == "" {
		solution = info.Fix
	}
	v.Solution = truncateRunes(CleanText(solution), gitlabMaxSolution)
	seen := map[int]bool{}
	for _, c := range f.CWE {
		n, ok := cweNumber(c)
		if !ok || seen[n] {
			continue
		}
		seen[n] = true
		v.Identifiers = append(v.Identifiers, gitlabIdentifier{
			Type:  "cwe",
			Name:  fmt.Sprintf("CWE-%d", n),
			Value: fmt.Sprint(n),
			URL:   fmt.Sprintf("https://cwe.mitre.org/data/definitions/%d.html", n),
		})
	}
	// GitLab links an identifier of type cve to the advisory.
	for _, c := range finding.CVEs(f.Advisories) {
		v.Identifiers = append(v.Identifiers, gitlabIdentifier{
			Type: "cve", Name: c, Value: c, URL: "https://www.cve.org/CVERecord?id=" + c,
		})
	}
	if l := f.Location; l.File != "" {
		v.Location.File = repoPath(l.File, prefix)
		if l.StartLine > 0 {
			v.Location.StartLine = l.StartLine
			v.Location.EndLine = max(l.StartLine, l.EndLine)
		}
	}
	return v
}

// gitlabDescription is the finding's title and flaw description. A finding
// with no file (a running-target finding) also names its endpoint there,
// since a SAST location holds only a file.
func gitlabDescription(f finding.Finding) string {
	parts := []string{strings.TrimSpace(f.Title)}
	if x := exploitText(f); x != "" {
		parts = append(parts, x)
	}
	if d := strings.TrimSpace(f.Flaw.Description); d != "" {
		parts = append(parts, d)
	}
	if f.Location.File == "" && f.Location.Endpoint != "" {
		parts = append(parts, "Location: "+f.Location.String())
	}
	return CleanText(strings.Join(parts, "\n\n"))
}

// gitlabSeverity maps a severity label onto the schema's severity values.
func gitlabSeverity(label string) string {
	switch label {
	case "critical":
		return "Critical"
	case "high":
		return "High"
	case "medium":
		return "Medium"
	case "low":
		return "Low"
	case "none":
		return "Info"
	}
	return "Unknown"
}

func gitlabTime(t time.Time) string {
	return t.UTC().Format(gitlabTimeFormat)
}

// oneLine joins the lines of s with spaces.
func oneLine(s string) string {
	return strings.Join(strings.Fields(s), " ")
}

// truncateRunes cuts s to at most n runes.
func truncateRunes(s string, n int) string {
	if len(s) <= n {
		return s
	}
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n])
}
