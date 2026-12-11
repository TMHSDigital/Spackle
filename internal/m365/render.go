package m365

import (
	"context"
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/TMHSDigital/spackle/internal/report"
)

// Markdown renders the report with its timeline.
func Markdown(r Report) string {
	md, code := report.MarkdownInline, report.MarkdownCode
	var b strings.Builder
	b.WriteString("# Microsoft 365 takeover hunt\n\n")
	b.WriteString("**Result:** " + md(r.Result) + "\n\n")
	fmt.Fprintf(&b, "- **Read from:** %s\n- **Covered:** %s\n", md(strings.Join(r.Files, ", ")), md(strings.Join(r.Covered, ", ")))
	if len(r.NotCovered) > 0 {
		fmt.Fprintf(&b, "- **Not covered (no export given):** %s\n", md(strings.Join(r.NotCovered, ", ")))
	}
	if !r.From.IsZero() {
		fmt.Fprintf(&b, "- **Log period:** %s to %s\n", r.From.Format(time.RFC3339), r.To.Format(time.RFC3339))
	}
	if len(r.Countries) > 0 {
		fmt.Fprintf(&b, "- **Expected countries:** %s\n", md(strings.Join(r.Countries, ", ")))
	}
	b.WriteString("\nThis hunt read exported files only; nothing was sent to the tenant.\n\n")
	if r.Summary != "" {
		b.WriteString("## Summary\n\nWritten by a model from pseudonymized findings, and checked by nobody: the findings below are the record.\n\n" + md(r.Summary) + "\n\n")
	}
	if len(r.Findings) > 0 {
		b.WriteString("## Timeline\n\n| Time (UTC) | Severity | Account | Indicator |\n| :--- | :--- | :--- | :--- |\n")
		for _, f := range timeline(r.Findings) {
			t := "-"
			if !f.Time.IsZero() {
				t = f.Time.Format("2006-01-02 15:04")
			}
			fmt.Fprintf(&b, "| %s | %s | %s | %s |\n", t, f.Severity, md(f.User), md(f.Title))
		}
		b.WriteString("\n## Findings\n\n")
	}
	for i, f := range r.Findings {
		fmt.Fprintf(&b, "### %d. %s (%s)\n\n%s\n\n", i+1, md(f.Title), f.Severity, md(f.Detail))
		if len(f.Evidence) > 0 {
			b.WriteString("Evidence:\n\n")
			for _, e := range f.Evidence {
				b.WriteString("- " + code(e) + "\n")
			}
			b.WriteString("\n")
		}
		if len(f.Contain) > 0 {
			b.WriteString("Containment:\n\n")
			for _, c := range f.Contain {
				b.WriteString("1. " + md(c) + "\n")
			}
			b.WriteString("\n")
		}
	}
	return b.String()
}

// timeline returns the findings that have a time, oldest first.
func timeline(fs []Finding) []Finding {
	var out []Finding
	for _, f := range fs {
		if !f.Time.IsZero() {
			out = append(out, f)
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Time.Before(out[j].Time) })
	return out
}

// Model completes one prompt. The caller supplies it; this package has no
// model or network code of its own.
type Model func(ctx context.Context, system, user string) (string, error)

var (
	ipv4RE = regexp.MustCompile(`\b(?:\d{1,3}\.){3}\d{1,3}\b`)
	ipv6RE = regexp.MustCompile(`(?i)\b(?:[0-9a-f]{1,4}:){2,7}[0-9a-f]{0,4}\b`)
)

// Pseudonymizer replaces the personal data of a hunt with tokens, and puts
// it back.
type Pseudonymizer struct {
	re      *regexp.Regexp
	token   map[string]string // lower-case value to token
	value   map[string]string // token to value
	counter map[string]int
}

// NewPseudonymizer collects every account, address, IP, rule name and
// domain in the data and report.
func NewPseudonymizer(d *Data, r Report) *Pseudonymizer {
	p := &Pseudonymizer{token: map[string]string{}, value: map[string]string{}, counter: map[string]int{}}
	add := func(kind, v string) {
		v = strings.TrimSpace(v)
		if len(v) < 2 {
			return
		}
		k := strings.ToLower(v)
		if _, ok := p.token[k]; ok {
			return
		}
		p.counter[kind]++
		t := kind + "-" + strconv.Itoa(p.counter[kind])
		p.token[k] = t
		p.value[t] = v
	}
	addText := func(s string) {
		for _, a := range emailRE.FindAllString(s, -1) {
			add("ADDRESS", a)
			add("DOMAIN", domainOf(a))
		}
		for _, ip := range ipv4RE.FindAllString(s, -1) {
			add("IP", ip)
		}
		for _, ip := range ipv6RE.FindAllString(s, -1) {
			add("IP", ip)
		}
	}
	for _, e := range d.Events {
		add("USER", e.User)
		add("DOMAIN", domainOf(e.User))
		add("IP", e.IP)
		add("CITY", e.City)
		for _, v := range e.Params {
			addText(v)
		}
		for _, k := range []string{"name", "identity", "objectid", "target", "user", "trustee"} {
			add("NAME", e.Params[k])
		}
	}
	for _, x := range d.Rules {
		add("USER", x.Mailbox)
		add("RULE", x.Name)
		addText(x.ForwardTo + " " + x.RedirectTo + " " + x.ForwardAsAttachment)
	}
	for _, f := range d.Forwards {
		add("USER", f.Mailbox)
		addText(f.Address)
	}
	for _, f := range r.Findings {
		add("USER", f.User)
		addText(f.Title)
	}
	keys := make([]string, 0, len(p.token))
	for k := range p.token {
		keys = append(keys, regexp.QuoteMeta(k))
	}
	sort.Slice(keys, func(i, j int) bool { return len(keys[i]) > len(keys[j]) })
	if len(keys) > 0 {
		p.re = regexp.MustCompile(`(?i)` + strings.Join(keys, "|"))
	}
	return p
}

// Hide replaces every known value with its token, and any other address
// or IP with a generic marker.
func (p *Pseudonymizer) Hide(s string) string {
	if p.re != nil {
		s = p.re.ReplaceAllStringFunc(s, func(m string) string { return p.token[strings.ToLower(m)] })
	}
	s = emailRE.ReplaceAllString(s, "[address]")
	s = ipv4RE.ReplaceAllString(s, "[ip]")
	return ipv6RE.ReplaceAllString(s, "[ip]")
}

var tokenRE = regexp.MustCompile(`\b(?:USER|ADDRESS|DOMAIN|IP|CITY|NAME|RULE)-\d+\b`)

// Restore puts the values back into text the model wrote.
func (p *Pseudonymizer) Restore(s string) string {
	return tokenRE.ReplaceAllStringFunc(s, func(t string) string {
		if v, ok := p.value[t]; ok {
			return v
		}
		return t
	})
}

// ModelInput is what a model is shown: each finding's check, severity,
// time and pseudonymized title, never a log line.
func ModelInput(r Report, p *Pseudonymizer) string {
	var b strings.Builder
	fmt.Fprintf(&b, "Logs covered: %s.\n", strings.Join(r.Covered, ", "))
	if !r.From.IsZero() {
		fmt.Fprintf(&b, "Period: %s to %s.\n", r.From.Format(time.RFC3339), r.To.Format(time.RFC3339))
	}
	for i, f := range r.Findings {
		t := "time unknown"
		if !f.Time.IsZero() {
			t = f.Time.Format(time.RFC3339)
		}
		fmt.Fprintf(&b, "F%d [%s] %s at %s, account %s: %s\n", i+1, f.Severity, f.Check, t, p.Hide(f.User), p.Hide(f.Title))
	}
	return b.String()
}

const summarySystem = "You are helping a security consultant explain the result of a Microsoft 365 account takeover hunt to a small organization. " +
	"You are given deterministic findings, with accounts, addresses and IPs replaced by tokens such as USER-1. Keep the tokens exactly as written. " +
	"In at most 200 words, say which accounts look compromised, in what order things happened, and what to do first. Do not invent events that are not in the findings."

// Summarize asks a model for a short narrative of the findings. The model
// sees pseudonymized findings only, wrapped by wrap as untrusted content;
// the tokens are restored in the returned text.
func Summarize(ctx context.Context, m Model, wrap func(label, content string) string, preamble string, d *Data, r Report) (string, error) {
	if len(r.Findings) == 0 {
		return "", nil
	}
	p := NewPseudonymizer(d, r)
	out, err := m(ctx, summarySystem+"\n\n"+preamble, wrap("m365-findings", ModelInput(r, p)))
	if err != nil {
		return "", err
	}
	return p.Restore(strings.TrimSpace(out)), nil
}
