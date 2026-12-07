package report

import (
	"fmt"
	"io"
	"strings"

	"github.com/TMHSDigital/spackle/internal/finding"
)

// githubMaxPerLevel is how many annotations of one level (error, warning,
// notice) GitHub shows for one step. Further ones are dropped by the
// runner, so they are not printed and the last line counts them instead.
const githubMaxPerLevel = 10

// githubMaxMessage bounds the message of one annotation, in runes.
const githubMaxMessage = 1000

// renderGitHub writes GitHub Actions workflow commands, one annotation per
// open, patch-available or accepted finding, in report order (most severe
// first). Printed by a workflow step, each shows on the changed line of a
// pull request without code scanning or any token. A critical or high
// finding is an error, a lower one a warning, and an accepted one a notice.
// Text from the target is stored redacted in the finding, cleaned of
// control characters here, and escaped as the runner requires, so it cannot
// end the command or start another.
func renderGitHub(run Run, w io.Writer) error {
	shown := map[string]int{}
	left := 0
	var b strings.Builder
	for _, f := range run.Findings {
		level := githubLevel(f)
		if level == "" {
			continue
		}
		if shown[level] == githubMaxPerLevel {
			left++
			continue
		}
		shown[level]++
		b.WriteString(githubAnnotation(f, level, run.RepoPrefix))
		b.WriteByte('\n')
	}
	if left > 0 {
		what := "findings are"
		if left == 1 {
			what = "finding is"
		}
		fmt.Fprintf(&b, "Spackle: %d more %s not annotated: GitHub shows at most %d annotations of each level for one step. The full list is in the other reports.\n",
			left, what, githubMaxPerLevel)
	}
	_, err := io.WriteString(w, b.String())
	return err
}

// githubLevel is the annotation level of a finding, or "" when the finding
// is not annotated (dismissed or fixed).
func githubLevel(f finding.Finding) string {
	switch f.Status {
	case finding.StatusAccepted:
		return "notice"
	case finding.StatusOpen, finding.StatusPatchAvailable:
	default:
		return ""
	}
	switch f.Severity.Label {
	case "critical", "high":
		return "error"
	}
	return "warning"
}

func githubAnnotation(f finding.Finding, level, prefix string) string {
	var props []string
	if l := f.Location; l.File != "" {
		props = append(props, "file="+githubProperty(repoPath(l.File, prefix)))
		if l.StartLine > 0 {
			props = append(props, fmt.Sprintf("line=%d", l.StartLine))
			if l.EndLine > l.StartLine {
				props = append(props, fmt.Sprintf("endLine=%d", l.EndLine))
			}
		}
	}
	title := oneLine(CleanText(strings.TrimSpace(f.Title)))
	props = append(props, "title="+githubProperty(truncateRunes(f.ID+" "+title, 200)))
	return "::" + level + " " + strings.Join(props, ",") + "::" + githubData(githubMessage(f))
}

// githubMessage is the one-line text of an annotation: the severity, the
// class, the flaw description and the fix, and the location when the
// finding has no file (a running-target finding).
func githubMessage(f finding.Finding) string {
	info := finding.Info(f.Class)
	parts := []string{}
	head := strings.TrimSpace(f.Severity.Label)
	if name := strings.TrimSpace(info.Name); name != "" {
		head = strings.TrimSpace(head + " " + name)
	}
	if head != "" {
		parts = append(parts, head+".")
	}
	if f.Location.File == "" && f.Location.Endpoint != "" {
		parts = append(parts, "At "+f.Location.String()+".")
	}
	if d := strings.TrimSpace(f.Flaw.Description); d != "" {
		parts = append(parts, d)
	}
	fix := strings.TrimSpace(f.Remediation.Summary)
	if fix == "" {
		fix = info.Fix
	}
	if fix = strings.TrimSpace(fix); fix != "" {
		parts = append(parts, "Fix: "+fix)
	}
	return truncateRunes(oneLine(CleanText(strings.Join(parts, " "))), githubMaxMessage)
}

// githubData escapes the message of a workflow command.
func githubData(s string) string {
	return strings.NewReplacer("%", "%25", "\r", "%0D", "\n", "%0A").Replace(s)
}

// githubProperty escapes a property value of a workflow command, where a
// colon or a comma would also end the value.
func githubProperty(s string) string {
	return strings.NewReplacer("%", "%25", "\r", "%0D", "\n", "%0A", ":", "%3A", ",", "%2C").Replace(s)
}

// repoPath is a finding's file as a forward-slash path from the top of the
// repository: prefix is the scanned directory's path from there.
func repoPath(file, prefix string) string {
	file = strings.TrimLeft(strings.ReplaceAll(file, `\`, "/"), "/")
	if p := strings.Trim(strings.ReplaceAll(prefix, `\`, "/"), "/"); p != "" {
		file = p + "/" + file
	}
	return CleanText(file)
}
