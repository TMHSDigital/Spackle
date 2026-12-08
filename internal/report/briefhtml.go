package report

import (
	"bytes"
	"html/template"
	"io"
)

// renderBriefHTML writes the brief as one self-contained page under the
// same rules as the HTML report: inline CSS, no script, no external request,
// and every value through html/template's contextual escaping. It is light
// on screen and in print, and sized to fit one printed page.
func renderBriefHTML(run Run, w io.Writer) error {
	var buf bytes.Buffer
	if err := briefTemplate.Execute(&buf, buildBrief(run, "report.html")); err != nil {
		return err
	}
	_, err := w.Write(buf.Bytes())
	return err
}

var briefTemplate = template.Must(template.New("brief").Parse(briefHTMLSource))

const briefHTMLSource = `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="referrer" content="no-referrer">
<title>Security check summary</title>
<style>
:root {
  --bg: #FFFFFF;
  --fg: #1F1A16;
  --muted: #5C5046;
  --border: #DDD2C4;
  --raised: #FBF8F4;
  --urgent: #B3261E;
  --attention: #8A5A00;
  --clear: #237A3B;
  --sans: system-ui, -apple-system, "Segoe UI", Roboto, "Helvetica Neue", Arial, sans-serif;
}
* { box-sizing: border-box; }
html { background: var(--bg); color: var(--fg); font-family: var(--sans); font-size: 15px; line-height: 1.45; }
body { margin: 0 auto; padding: 2rem 1.25rem 3rem; max-width: 46rem; }
h1 { font-size: 1.6rem; margin: 0; }
h2 { font-size: 1.1rem; margin: 1.4rem 0 0.5rem; padding-bottom: 0.25rem; border-bottom: 1px solid var(--border); }
h3 { font-size: 1rem; margin: 0 0 0.2rem; }
p { margin: 0.3rem 0; overflow-wrap: anywhere; }
ul, ol { margin: 0.3rem 0; padding-left: 1.3rem; }
li { margin: 0.15rem 0; overflow-wrap: anywhere; }
.meta { color: var(--muted); }
.rating { margin: 1rem 0 0.5rem; padding: 0.75rem 1rem; border-left: 6px solid; background: var(--raised); }
.rating p.level { font-size: 1.25rem; font-weight: 700; margin: 0 0 0.2rem; }
.rating.urgent { border-color: var(--urgent); }
.rating.urgent p.level { color: var(--urgent); }
.rating.attention { border-color: var(--attention); }
.rating.attention p.level { color: var(--attention); }
.rating.clear { border-color: var(--clear); }
.rating.clear p.level { color: var(--clear); }
ol.actions { padding-left: 1.5rem; }
ol.actions > li { margin: 0 0 0.7rem; break-inside: avoid; }
.facts { color: var(--muted); font-size: 0.9rem; }
.seriousness { font-weight: 400; color: var(--muted); }
.cols { display: grid; grid-template-columns: 1fr 1fr; gap: 0 1.5rem; }
dl.glossary { display: grid; grid-template-columns: max-content 1fr; gap: 0.15rem 1rem; margin: 0.3rem 0; font-size: 0.9rem; }
dl.glossary dt { font-weight: 600; }
dl.glossary dd { margin: 0; }
footer { margin-top: 1.5rem; color: var(--muted); font-size: 0.85rem; }
@media (max-width: 40rem) { .cols { grid-template-columns: 1fr; } }
@media print {
  @page { size: auto; margin: 1.2cm; }
  html { font-size: 10pt; line-height: 1.35; }
  body { padding: 0; max-width: none; }
  h2 { margin-top: 0.9rem; break-after: avoid; }
  .rating { background: none; }
  section, dl.glossary { break-inside: avoid; }
}
</style>
</head>
<body>
<header>
<h1>Security check summary</h1>
<p class="meta">{{.Target}} &middot; {{.Date}}</p>
</header>

<div class="rating {{.Level}}">
<p class="level">{{.Rating}}</p>
<p>{{.Meaning}}</p>
<p>{{.Tally}}</p>
</div>

<h2>What to do</h2>
{{- if .Actions}}
<ol class="actions">
{{- range .Actions}}
<li>
<h3>{{.Title}} <span class="seriousness">({{.Severity}})</span></h3>
<p>{{.Why}}{{range .Notes}} {{.}}{{end}}</p>
<p class="facts">{{.Places}} Usually done by {{.Who}}. Rough effort: {{.Effort}}.</p>
</li>
{{- end}}
</ol>
{{- if .More}}
<p>{{.More}}</p>
{{- end}}
{{- else}}
<p>Nothing needs to be done now.</p>
{{- end}}

<div class="cols">
<section>
<h2>What was checked</h2>
<ul>
{{- range .Checked}}
<li>{{.}}</li>
{{- end}}
</ul>
</section>
<section>
<h2>What was not checked</h2>
{{- if .NotChecked}}
<ul>
{{- range .NotChecked}}
<li>{{.}}</li>
{{- end}}
</ul>
{{- else}}
<p>Nothing was left out.</p>
{{- end}}
</section>
</div>
{{- if .Glossary}}

<h2>Words used on this page</h2>
<dl class="glossary">
{{- range .Glossary}}
<dt>{{.Term}}</dt><dd>{{.Meaning}}</dd>
{{- end}}
</dl>
{{- end}}

<footer>{{.FullReport}} Made by Spackle {{.Version}} from run {{.RunID}}.</footer>
</body>
</html>
`
