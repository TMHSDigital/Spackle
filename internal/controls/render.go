package controls

import (
	"bytes"
	"fmt"
	"html/template"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/TMHSDigital/spackle/internal/report"
)

// Markdown renders the scorecard. Text from the scanned target (finding
// titles and locations) and from the questionnaire is escaped.
func Markdown(sc Scorecard) string {
	var b strings.Builder
	md, code := report.MarkdownInline, report.MarkdownCode
	b.WriteString("# CPG scorecard\n\n")
	fmt.Fprintf(&b, "- **Run:** %s of %s, started %s\n", code(sc.Run.ID), code(sc.Run.Target), sc.Run.Started.Format(time.DateOnly))
	fmt.Fprintf(&b, "- **Questionnaire:** %d of %d questions answered\n", sc.Answered, len(Questions))
	fmt.Fprintf(&b, "- **Generated:** %s\n- **Framework:** %s\n\n", sc.Generated.Format(time.RFC3339), md(CPGVersion))
	fmt.Fprintf(&b, "%d goals: %d met, %d partly met, %d not met, %d not assessed. A goal is met only when the questionnaire says it is in place and the scan found nothing against it. A goal nobody answered and the scan found nothing against is not assessed, never met: a scan sees only part of what a goal asks for.\n\n",
		len(sc.Goals), sc.Counts[StatusMet], sc.Counts[StatusPartlyMet], sc.Counts[StatusNotMet], sc.Counts[StatusNotAssessed])

	b.WriteString("## Gaps, cheapest high-impact first\n\n")
	if len(sc.Gaps) == 0 {
		b.WriteString("No goal is assessed as not met or partly met.\n\n")
	} else {
		b.WriteString("Ordered by CISA's own ratings: impact, then cost, then ease of implementation.\n\n| Goal | Status | Impact | Cost | Ease | Why |\n| :--- | :--- | :--- | :--- | :--- | :--- |\n")
		for _, g := range sc.Gaps {
			fmt.Fprintf(&b, "| %s %s | %s | %s | %s | %s | %s |\n", g.ID, md(g.Title), StatusLabel(g.Status), g.Impact, g.Cost, g.Ease, md(why(g)))
		}
		b.WriteString("\n")
	}

	b.WriteString("## Every goal\n\n| Goal | Status | Scan looks for it | Findings | Answers |\n| :--- | :--- | :--- | ---: | ---: |\n")
	for _, g := range sc.Goals {
		scan := "no"
		if g.Covered {
			scan = "partly"
		}
		fmt.Fprintf(&b, "| %s %s | %s | %s | %d | %d |\n", g.ID, md(g.Title), StatusLabel(g.Status), scan, len(g.Findings), len(g.Answers))
	}

	b.WriteString("\n## Evidence\n\n")
	for _, g := range sc.Goals {
		if len(g.Findings) == 0 && len(g.Answers) == 0 {
			continue
		}
		fmt.Fprintf(&b, "### %s %s: %s\n\n%s\n\n", g.ID, md(g.Title), StatusLabel(g.Status), md(g.Note))
		for _, a := range g.Answers {
			fmt.Fprintf(&b, "- **%s** %s", md(a.Answer.Answer), md(a.Question))
			if a.Evidence != "" {
				b.WriteString(" Evidence: " + md(a.Evidence))
			}
			b.WriteString("\n")
		}
		for _, f := range g.Findings {
			fmt.Fprintf(&b, "- %s %s (%s) at %s\n", code(f.ID), md(f.Title), md(f.Severity), code(f.Location))
		}
		b.WriteString("\n")
	}
	fmt.Fprintf(&b, "Goals are cited by id and title from %s. The mapping of each finding class to the CPGs, the %s and the %s is in Spackle's documentation (docs/scorecard.md).\n", md(CPGVersion), md(CISVersion), md(CSFVersion))
	return b.String()
}

func why(g GoalResult) string {
	var parts []string
	if n := len(g.Findings); n > 0 {
		parts = append(parts, fmt.Sprintf("%d open finding(s)", n))
	}
	for _, a := range g.Answers {
		if a.Answer.Answer != AnswerYes {
			parts = append(parts, "answered "+a.Answer.Answer+" ("+a.ID+")")
		}
	}
	return strings.Join(parts, "; ")
}

var htmlTemplate = template.Must(template.New("scorecard").Funcs(template.FuncMap{
	"label": StatusLabel, "why": why, "date": func(t time.Time) string { return t.Format(time.DateOnly) },
	"total": func() int { return len(Questions) }, "cpg": func() string { return CPGVersion },
}).Parse(`<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>CPG scorecard: {{.Run.Target}}</title>
<style>
body { font: 16px/1.5 system-ui, sans-serif; max-width: 72rem; margin: 2rem auto; padding: 0 1rem; color: #1b1b1b; }
table { border-collapse: collapse; width: 100%; margin: 1rem 0; }
th, td { border-bottom: 1px solid #ddd; padding: .4rem .6rem; text-align: left; vertical-align: top; }
th { background: #f4f4f4; }
.met { color: #1a6b2f; } .partly-met { color: #8a5a00; } .not-met { color: #a4161a; font-weight: 600; } .not-assessed { color: #555; }
code { font-size: .9em; }
</style>
</head>
<body>
<h1>CPG scorecard</h1>
<ul>
<li><strong>Run:</strong> <code>{{.Run.ID}}</code> of <code>{{.Run.Target}}</code>, started {{date .Run.Started}}</li>
<li><strong>Questionnaire:</strong> {{.Answered}} of {{total}} questions answered</li>
<li><strong>Framework:</strong> {{cpg}}</li>
</ul>
<p>{{len .Goals}} goals: {{index .Counts "met"}} met, {{index .Counts "partly-met"}} partly met, {{index .Counts "not-met"}} not met, {{index .Counts "not-assessed"}} not assessed. A goal is met only when the questionnaire says it is in place and the scan found nothing against it. A goal nobody answered and the scan found nothing against is not assessed, never met.</p>
<h2>Gaps, cheapest high-impact first</h2>
{{if .Gaps}}<table>
<thead><tr><th>Goal</th><th>Status</th><th>Impact</th><th>Cost</th><th>Ease</th><th>Why</th></tr></thead>
<tbody>{{range .Gaps}}
<tr><td>{{.ID}} {{.Title}}</td><td class="{{.Status}}">{{label .Status}}</td><td>{{.Impact}}</td><td>{{.Cost}}</td><td>{{.Ease}}</td><td>{{why .}}</td></tr>{{end}}
</tbody></table>{{else}}<p>No goal is assessed as not met or partly met.</p>{{end}}
<h2>Every goal</h2>
<table>
<thead><tr><th>Goal</th><th>Status</th><th>Findings</th><th>Answers</th><th>Note</th></tr></thead>
<tbody>{{range .Goals}}
<tr><td>{{.ID}} {{.Title}}</td><td class="{{.Status}}">{{label .Status}}</td><td>{{len .Findings}}</td><td>{{len .Answers}}</td><td>{{.Note}}</td></tr>{{end}}
</tbody></table>
<h2>Evidence</h2>
{{range .Goals}}{{if or .Findings .Answers}}
<h3>{{.ID}} {{.Title}}: <span class="{{.Status}}">{{label .Status}}</span></h3>
<ul>{{range .Answers}}
<li><strong>{{.Answer.Answer}}</strong> {{.Question}}{{if .Evidence}} Evidence: {{.Evidence}}{{end}}</li>{{end}}{{range .Findings}}
<li><code>{{.ID}}</code> {{.Title}} ({{.Severity}}) at <code>{{.Location}}</code></li>{{end}}
</ul>{{end}}{{end}}
</body>
</html>
`))

// HTML renders the scorecard as one self-contained page. html/template
// escapes every value.
func HTML(sc Scorecard) ([]byte, error) {
	var b bytes.Buffer
	if err := htmlTemplate.Execute(&b, sc); err != nil {
		return nil, err
	}
	return b.Bytes(), nil
}

// MappingTable is the Markdown table of every class's mapping, as
// docs/scorecard.md shows it. A test keeps the two the same.
func MappingTable() string {
	classes := make([]string, 0, len(ClassMappings))
	for c := range ClassMappings {
		classes = append(classes, c)
	}
	sort.Strings(classes)
	var b strings.Builder
	b.WriteString("| Finding class | CPG 2.0 | CIS Controls v8.1 | NIST CSF 2.0 |\n| :--- | :--- | :--- | :--- |\n")
	for _, c := range classes {
		m := ClassMappings[c]
		cis := make([]string, len(m.CIS))
		for i, n := range m.CIS {
			cis[i] = strconv.Itoa(n)
		}
		fmt.Fprintf(&b, "| `%s` | %s | %s | %s |\n", c, strings.Join(m.CPG, ", "), strings.Join(cis, ", "), strings.Join(m.CSF, ", "))
	}
	return b.String()
}

// QuestionTable is the Markdown table of the questionnaire, as
// docs/scorecard.md shows it.
func QuestionTable() string {
	var b strings.Builder
	b.WriteString("| Id | Question | CPG 2.0 | CIS Controls v8.1 | NIST CSF 2.0 |\n| :--- | :--- | :--- | :--- | :--- |\n")
	for _, q := range Questions {
		cis := make([]string, len(q.Mapping.CIS))
		for i, n := range q.Mapping.CIS {
			cis[i] = strconv.Itoa(n)
		}
		fmt.Fprintf(&b, "| `%s` | %s | %s | %s | %s |\n", q.ID, q.Text, strings.Join(q.Mapping.CPG, ", "), strings.Join(cis, ", "), strings.Join(q.Mapping.CSF, ", "))
	}
	return b.String()
}
