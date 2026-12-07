package report

import (
	"bytes"
	"fmt"
	"strings"
	"testing"

	"github.com/TMHSDigital/spackle/internal/finding"
)

func githubFinding(id, label, status string) finding.Finding {
	return finding.Finding{
		ID:       id,
		Class:    "sql-injection",
		Title:    "Title " + id,
		Status:   status,
		Severity: finding.Severity{Label: label},
		Location: finding.Location{File: "a.go", StartLine: 3},
	}
}

func renderGitHubLines(t *testing.T, run Run) []string {
	t.Helper()
	var buf bytes.Buffer
	if err := Render("github", run, &buf); err != nil {
		t.Fatal(err)
	}
	return strings.Split(strings.TrimSuffix(buf.String(), "\n"), "\n")
}

// Text from the target cannot end a workflow command or start another: a
// percent sign, a line break, and a colon or comma in a property are
// escaped as the runner requires.
func TestGitHubAnnotationEscapes(t *testing.T) {
	f := githubFinding("SPK-00000001", "high", finding.StatusOpen)
	f.Title = "100% bad, really: yes\r\n::error::injected"
	f.Location.File = "dir,x/we:ird%.go"
	f.Flaw.Description = "line one\nline two 50%\r::warning::x"
	lines := renderGitHubLines(t, Run{Findings: []finding.Finding{f}})
	if len(lines) != 1 {
		t.Fatalf("got %d lines, want 1:\n%s", len(lines), strings.Join(lines, "\n"))
	}
	got := lines[0]
	for _, want := range []string{
		"::error file=dir%2Cx/we%3Aird%25.go,line=3,",
		"title=SPK-00000001 100%25 bad%2C really%3A yes %3A%3Aerror%3A%3Ainjected::high ",
		"line one line two 50%25 ::warning::x",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("annotation lacks %q:\n%s", want, got)
		}
	}
	// Only the first "::" pair after the properties ends them: the rest of
	// the line is data, where "::" has no meaning to the runner.
	if strings.Count(strings.SplitN(got, "::", 3)[1], ",") != 2 {
		t.Errorf("a comma from the target was left unescaped in the properties:\n%s", got)
	}
}

func TestGitHubPathsAreRelativeToTheRepositoryRoot(t *testing.T) {
	f := githubFinding("SPK-00000002", "medium", finding.StatusOpen)
	f.Location = finding.Location{File: `app\routes.py`, StartLine: 7, EndLine: 9}
	lines := renderGitHubLines(t, Run{RepoPrefix: "services/api/", Findings: []finding.Finding{f}})
	if !strings.HasPrefix(lines[0], "::warning file=services/api/app/routes.py,line=7,endLine=9,title=") {
		t.Fatalf("annotation = %s", lines[0])
	}
}

func TestGitHubLevelsFollowSeverityAndStatus(t *testing.T) {
	run := Run{Findings: []finding.Finding{
		githubFinding("SPK-0000000A", "critical", finding.StatusOpen),
		githubFinding("SPK-0000000B", "high", finding.StatusPatchAvailable),
		githubFinding("SPK-0000000C", "medium", finding.StatusOpen),
		githubFinding("SPK-0000000D", "low", finding.StatusOpen),
		githubFinding("SPK-0000000E", "critical", finding.StatusAccepted),
		githubFinding("SPK-0000000F", "critical", finding.StatusDismissed),
		githubFinding("SPK-00000010", "critical", finding.StatusFixed),
	}}
	var got []string
	for _, l := range renderGitHubLines(t, run) {
		level, rest, _ := strings.Cut(strings.TrimPrefix(l, "::"), " ")
		_, title, _ := strings.Cut(rest, "title=SPK-")
		got = append(got, level+" "+title[:8])
	}
	want := []string{"error 0000000A", "error 0000000B", "warning 0000000C", "warning 0000000D", "notice 0000000E"}
	if strings.Join(got, "|") != strings.Join(want, "|") {
		t.Fatalf("annotations = %v, want %v", got, want)
	}
}

// GitHub shows ten annotations of a level per step. The rest are not
// printed, and a last plain line counts them.
func TestGitHubCapsAnnotationsPerLevel(t *testing.T) {
	var fs []finding.Finding
	for i := range 13 {
		fs = append(fs, githubFinding(fmt.Sprintf("SPK-%08X", i), "high", finding.StatusOpen))
	}
	fs = append(fs, githubFinding("SPK-000000FF", "low", finding.StatusOpen))
	lines := renderGitHubLines(t, Run{Findings: fs})
	errors, warnings := 0, 0
	for _, l := range lines {
		switch {
		case strings.HasPrefix(l, "::error "):
			errors++
		case strings.HasPrefix(l, "::warning "):
			warnings++
		}
	}
	if errors != githubMaxPerLevel || warnings != 1 {
		t.Fatalf("errors = %d, warnings = %d, want %d and 1", errors, warnings, githubMaxPerLevel)
	}
	if last := lines[len(lines)-1]; !strings.HasPrefix(last, "Spackle: 3 more findings are not annotated") {
		t.Fatalf("last line = %q", last)
	}
}

func TestGitHubWritesNothingWithoutFindings(t *testing.T) {
	var buf bytes.Buffer
	if err := Render("github", Run{}, &buf); err != nil {
		t.Fatal(err)
	}
	if buf.Len() != 0 {
		t.Fatalf("output = %q, want none", buf.String())
	}
}
