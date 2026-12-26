package report

import (
	"fmt"
	"io"
	"strings"

	"github.com/TMHSDigital/spackle/internal/finding"
	"github.com/TMHSDigital/spackle/internal/ledger"
)

// The brief is the plain-language, one-page summary of a run, for a reader
// who is not an engineer: an overall rating, the top actions with who
// usually does them and the rough effort, what was and was not checked, and
// a glossary of the terms the page uses. It is built from the ledger like
// every other format and uses no model: the text of each action comes from
// finding.Plain. It leaves out CWE ids, CVSS vectors, locations and patches;
// the full report has them.

// maxBriefActions caps the ranked actions so the brief fits on one page.
const maxBriefActions = 5

// briefLikelyPercentile is the EPSS percentile from which the brief says a
// weakness is likely to be attacked soon.
const briefLikelyPercentile = 90

// The overall ratings, most serious first.
const (
	ratingUrgent    = "Needs urgent attention"
	ratingAttention = "Needs attention"
	ratingClear     = "No serious problems found"
)

type briefAction struct {
	Title    string
	Severity string // "very serious", "serious", "moderate" or "minor"
	Class    string // severity class for styling: critical|high|medium|low|none
	Why      string
	Places   string
	Notes    []string
	Who      string
	Effort   string
}

type briefTerm struct {
	Term    string
	Meaning string
}

type briefDoc struct {
	Target     string
	Date       string
	RunID      string
	Version    string
	Rating     string
	Level      string // urgent|attention|clear
	Meaning    string
	Tally      string
	Actions    []briefAction
	More       string
	Checked    []string
	NotChecked []string
	Glossary   []briefTerm
	FullReport string // the sentence that points at the full report
	Chain      string // the run id and its evidence chain head
}

// isOutstanding reports whether a finding still needs action: the flaw is
// in the scanned code, with or without a patch written for it.
func isOutstanding(f finding.Finding) bool {
	return f.Status == finding.StatusOpen || f.Status == finding.StatusPatchAvailable
}

// buildBrief turns a run into a briefDoc. full is the file name of the full
// report the brief points at.
func buildBrief(run Run, full string) briefDoc {
	b := builder{clean: cleanControl}
	var open []finding.Finding
	for _, f := range run.Findings {
		if isOutstanding(f) {
			open = append(open, f)
		}
	}
	d := briefDoc{
		Target:     b.orNone(run.Target),
		Date:       briefDate(run),
		RunID:      b.orNone(run.ID),
		Version:    b.orNone(run.Version),
		Chain:      b.clean(ChainLine(run)),
		Tally:      briefTally(run.Count(), len(open)),
		Checked:    b.briefChecked(run),
		NotChecked: b.briefNotChecked(run, open),
		FullReport: "This page leaves out the technical details, such as where each problem is in the code and how to fix it. They are in the full report of the same run, " + full + ".",
	}
	d.Rating, d.Level, d.Meaning = briefRating(open)
	d.Actions, d.More = b.briefActions(open, full)

	var text strings.Builder
	for _, s := range []string{d.Meaning, d.Tally, d.More} {
		text.WriteString(s + "\n")
	}
	for _, a := range d.Actions {
		text.WriteString(a.Title + "\n" + a.Why + "\n" + strings.Join(a.Notes, "\n") + "\n" + a.Who + "\n")
	}
	for _, s := range append(append([]string{}, d.Checked...), d.NotChecked...) {
		text.WriteString(s + "\n")
	}
	d.Glossary = briefGlossary(text.String())
	return d
}

func briefDate(run Run) string {
	if run.StartedAt.IsZero() {
		return "date not recorded"
	}
	return run.StartedAt.UTC().Format("2 January 2006")
}

// briefRating rates the outstanding findings. Accepted, fixed and dismissed
// findings never count. Any critical finding, any known exploited one
// (CISA KEV), or a high one that was traced or demonstrated, is urgent; any
// other high or medium finding needs attention.
func briefRating(open []finding.Finding) (rating, level, meaning string) {
	urgent, attention, minor := false, false, false
	for _, f := range open {
		if f.KEV != nil {
			urgent = true
		}
		switch f.Severity.Label {
		case "critical":
			urgent = true
		case "high":
			if f.Confidence.Level == finding.ConfidencePlausible {
				attention = true
			} else {
				urgent = true
			}
		case "medium":
			attention = true
		default:
			minor = true
		}
	}
	switch {
	case urgent:
		return ratingUrgent, "urgent", "This check found at least one serious problem that someone outside your organization could use against you. Start on the first action below this week."
	case attention:
		return ratingAttention, "attention", "This check found problems worth fixing, but none that looks like an emergency. Plan the actions below over the coming weeks."
	case minor:
		return ratingClear, "clear", "This check found only minor problems. Fix them when it is convenient."
	}
	return ratingClear, "clear", "This check found nothing that needs fixing. That is not proof there is nothing to find: see what was not checked below."
}

func briefTally(c Counts, open int) string {
	var parts []string
	switch open {
	case 0:
		parts = append(parts, "No problems need action.")
	case 1:
		parts = append(parts, "1 problem needs action.")
	default:
		parts = append(parts, fmt.Sprintf("%d problems need action.", open))
	}
	if c.Fixed > 0 {
		parts = append(parts, fmt.Sprintf("%d %s already fixed.", c.Fixed, plural(c.Fixed, "was", "were")))
	}
	if c.Accepted > 0 {
		parts = append(parts, fmt.Sprintf("%d %s accepted earlier by your team in its baseline and %s not counted in the rating.",
			c.Accepted, plural(c.Accepted, "was", "were"), plural(c.Accepted, "is", "are")))
	}
	if c.Dismissed > 0 {
		parts = append(parts, fmt.Sprintf("%d possible %s checked and ruled out.",
			c.Dismissed, plural(c.Dismissed, "problem was", "problems were")))
	}
	return strings.Join(parts, " ")
}

func plural(n int, one, many string) string {
	if n == 1 {
		return one
	}
	return many
}

// briefActions groups the outstanding findings by class, one action per
// class, in the order of each class's highest-ranked finding, and keeps the
// first maxBriefActions. more says what was left out.
func (b builder) briefActions(open []finding.Finding, full string) (actions []briefAction, more string) {
	var order []string
	groups := map[string][]finding.Finding{}
	for _, f := range open {
		if _, seen := groups[f.Class]; !seen {
			order = append(order, f.Class)
		}
		groups[f.Class] = append(groups[f.Class], f)
	}
	for i, class := range order {
		if i == maxBriefActions {
			rest, places := len(order)-i, 0
			for _, c := range order[i:] {
				places += len(groups[c])
			}
			more = fmt.Sprintf("%d more %s, in %d %s, %s listed in the full report (%s).",
				rest, plural(rest, "kind of problem", "kinds of problem"), places, plural(places, "place", "places"),
				plural(rest, "is", "are"), full)
			break
		}
		actions = append(actions, b.briefAction(groups[class]))
	}
	return actions, more
}

func (b builder) briefAction(fs []finding.Finding) briefAction {
	top := fs[0]
	p := finding.Info(top.Class).Plain
	a := briefAction{
		Title:    p.Action,
		Severity: severityWord(top.Severity.Label),
		Class:    severityClass(top.Severity.Label),
		Why:      p.Why,
		Places:   fmt.Sprintf("Found in %d %s.", len(fs), plural(len(fs), "place", "places")),
		Who:      whoText(p.Who),
		Effort:   effortText(p.Effort),
	}
	if a.Title == "" {
		// A class with no plain-language text: name the problem by the
		// finding's own title and send the reader to the full report.
		a.Title = b.orNone(strings.Join(strings.Fields(top.Title), " "))
		a.Why = "The full report describes this problem and how to fix it."
	}
	patched, demonstrated, unconfirmed := false, false, true
	exploited, ransomware, likely := false, false, 0
	for _, f := range fs {
		patched = patched || f.Status == finding.StatusPatchAvailable
		demonstrated = demonstrated || f.Confidence.Level == finding.ConfidenceDemonstrated
		unconfirmed = unconfirmed && f.Confidence.Level == finding.ConfidencePlausible
		if f.KEV != nil {
			exploited, ransomware = true, ransomware || f.KEV.Ransomware
		}
		if f.EPSS != nil {
			likely = max(likely, f.EPSS.PercentileRank())
		}
	}
	switch {
	case exploited && ransomware:
		a.Notes = append(a.Notes, "Attackers are known to be using this weakness, including in ransomware attacks: it is on the US government's list of known exploited vulnerabilities.")
	case exploited:
		a.Notes = append(a.Notes, "Attackers are known to be using this weakness: it is on the US government's list of known exploited vulnerabilities.")
	case likely >= briefLikelyPercentile:
		a.Notes = append(a.Notes, fmt.Sprintf("Public data (EPSS) rates this weakness as more likely to be attacked soon than %d%% of all published weaknesses.", likely))
	}
	switch {
	case demonstrated:
		a.Notes = append(a.Notes, "Confirmed: a safe test copy showed the problem is real.")
	case unconfirmed:
		a.Notes = append(a.Notes, "Not confirmed yet: have it checked before fixing it.")
	}
	if patched {
		a.Notes = append(a.Notes, "A fix has already been written and is waiting to be applied.")
	}
	return a
}

func severityWord(label string) string {
	switch label {
	case "critical":
		return "very serious"
	case "high":
		return "serious"
	case "medium":
		return "moderate"
	}
	return "minor"
}

func whoText(who string) string {
	switch who {
	case finding.WhoStaff:
		return "your own staff"
	case finding.WhoITVendor:
		return "your IT vendor"
	case finding.WhoWebHost:
		return "your web host"
	}
	return "your developer"
}

func effortText(effort string) string {
	switch effort {
	case finding.EffortMinutes:
		return "minutes"
	case finding.EffortHours:
		return "a few hours"
	case finding.EffortDays:
		return "a few days"
	}
	return "not estimated"
}

// briefChecked says, in words, what the run looked at.
func (b builder) briefChecked(run Run) []string {
	target := b.orNone(run.Target)
	what := "The target " + target
	switch run.TargetKind {
	case "path":
		what = "The code in " + target
	case "git":
		what = "The code of the repository " + target
	case "url":
		what = "The running application at " + target
	case "image":
		what = "The container image " + strings.TrimPrefix(target, "image:")
	case "m365":
		what = "The Microsoft 365 tenant " + strings.TrimPrefix(target, "m365:") + ", from a ScubaGear assessment"
	}
	if run.TargetKind != "url" && strings.TrimSpace(run.Scope) != "" {
		what += ", and the running application at " + b.clean(strings.TrimSpace(run.Scope))
	}
	out := []string{what + ".", "Checked on " + briefDate(run) + "."}
	if run.Mode == ledger.ModeAgentic {
		model := "An AI model"
		if m := strings.TrimSpace(run.Model); m != "" {
			model += " (" + b.clean(m) + ")"
		}
		out = append(out, model+" looked into each possible problem.")
	} else {
		out = append(out, "No AI model was used: the results come from built-in checks and scanning tools alone.")
	}
	if run.Map.Files > 0 {
		out = append(out, fmt.Sprintf("%d %s looked at.", run.Map.Files, plural(run.Map.Files, "file was", "files were")))
	}
	var tools []string
	for _, s := range run.Seeders {
		if s.Available {
			tools = append(tools, b.clean(s.Name))
		}
	}
	if len(tools) > 0 {
		out = append(out, "Scanning tools used: "+strings.Join(tools, ", ")+".")
	}
	return out
}

// briefNotChecked says, in words, what the run did not look at or did not
// finish.
func (b builder) briefNotChecked(run Run, open []finding.Finding) []string {
	var out []string
	if c := CoverageOf(run); c.NotChecked+c.Partly > 0 {
		out = append(out, fmt.Sprintf("Of the %d web addresses found on the site, %d were not checked and %d only in part, so finding nothing there does not mean they are safe.", c.Found, c.NotChecked, c.Partly))
	}
	switch run.Outcome {
	case ledger.OutcomeBudgetExhausted:
		out = append(out, "The check stopped early at its time or cost limit.")
	case ledger.OutcomeInterrupted:
		out = append(out, "The check was stopped before it finished.")
	case ledger.OutcomeFailed, ledger.OutcomeProviderFailed:
		out = append(out, "The check stopped early because of an error.")
	case ledger.OutcomeIncomplete:
		out = append(out, "The check did not record its end, so it may not have finished.")
	}
	switch {
	case run.TargetKind == "url":
		out = append(out, "The code behind the application was not read, only what it shows from outside.")
	case run.TargetKind == "image":
		out = append(out, "The packages and files in the image were read; nothing in it was run.")
	case run.TargetKind == "m365":
		out = append(out, "Spackle read the assessment's results file and did not connect to the tenant, so a setting changed since the assessment is not reflected.")
	case strings.TrimSpace(run.Scope) == "":
		out = append(out, "The running website or application was not tested, only its code.")
	}
	if n := run.Map.Skipped; n > 0 {
		out = append(out, fmt.Sprintf("%d %s not read.", n, plural(n, "file was", "files were")))
	}
	capped, n := false, 0
	for _, s := range run.Skipped {
		if strings.HasPrefix(s.Cap, ledger.CapModel) {
			out = append(out, fmt.Sprintf("The AI model did not do %d planned %s, so finding nothing there does not mean it is safe.", len(s.Skipped), plural(len(s.Skipped), "part of the test", "parts of the test")))
			continue
		}
		capped = true
		n += len(s.Skipped)
	}
	if capped {
		if n > 0 {
			out = append(out, fmt.Sprintf("Because of a time or cost limit, %d %s left unexamined.", n, plural(n, "part was", "parts were")))
		} else {
			out = append(out, "Because of a time or cost limit, some planned work was left undone.")
		}
	}
	if n := len(run.Rejected); n > 0 {
		out = append(out, fmt.Sprintf("%d planned %s could not be completed.", n, plural(n, "check", "checks")))
	}
	var missing []string
	for _, s := range run.Seeders {
		if !s.Available {
			missing = append(missing, b.clean(s.Name))
		}
	}
	if len(missing) > 0 {
		out = append(out, "Not installed, so not used: "+strings.Join(missing, ", ")+".")
	}
	unconfirmed := 0
	for _, f := range open {
		if f.Confidence.Level == finding.ConfidencePlausible {
			unconfirmed++
		}
	}
	if unconfirmed > 0 {
		out = append(out, fmt.Sprintf("%d of the problems that need action %s not confirmed: a pattern matched, and nobody has checked yet that the problem is real.",
			unconfirmed, plural(unconfirmed, "is", "are")))
	}
	return out
}

// renderBriefMarkdown writes the brief as markdown, with the escaping of the
// markdown report: no text, the target's or Spackle's own, is written raw.
func renderBriefMarkdown(run Run, w io.Writer) error {
	d := buildBrief(run, "report.md")
	var b strings.Builder

	b.WriteString("# Security check summary\n\n")
	b.WriteString(mdPara(d.Target+", "+d.Date) + "\n\n")
	b.WriteString("**" + mdInline(d.Rating) + ".** " + mdInline(d.Meaning) + "\n\n")
	b.WriteString(mdPara(d.Tally) + "\n\n")

	b.WriteString("## What to do\n\n")
	if len(d.Actions) == 0 {
		b.WriteString("Nothing needs to be done now.\n\n")
	}
	for _, a := range d.Actions {
		why := a.Why
		for _, n := range a.Notes {
			why += " " + n
		}
		// Each action is one list item; the indented lines continue it.
		b.WriteString("1. **" + mdInline(a.Title) + "** (" + mdInline(a.Severity) + ")\n")
		b.WriteString("   " + mdInline(why) + "\n")
		b.WriteString("   " + mdInline(a.Places+" Usually done by "+a.Who+". Rough effort: "+a.Effort+".") + "\n")
	}
	if len(d.Actions) > 0 {
		b.WriteString("\n")
	}
	if d.More != "" {
		b.WriteString(mdPara(d.More) + "\n\n")
	}

	b.WriteString("## What was checked\n\n")
	for _, s := range d.Checked {
		b.WriteString("- " + mdInline(s) + "\n")
	}
	b.WriteString("\n## What was not checked\n\n")
	if len(d.NotChecked) == 0 {
		b.WriteString("Nothing was left out.\n")
	}
	for _, s := range d.NotChecked {
		b.WriteString("- " + mdInline(s) + "\n")
	}

	if len(d.Glossary) > 0 {
		b.WriteString("\n## Words used on this page\n\n")
		for _, t := range d.Glossary {
			b.WriteString("- **" + mdInline(t.Term) + ":** " + mdInline(t.Meaning) + "\n")
		}
	}

	b.WriteString("\n" + mdInline(d.FullReport+" Made by Spackle "+d.Version+". "+d.Chain) + "\n")
	_, err := io.WriteString(w, b.String())
	return err
}

// briefTerms is the glossary, in the order it is printed. forms are the
// lowercase words that count as a use of the term.
var briefTerms = []struct {
	briefTerm
	forms []string
}{
	{briefTerm{"AI model", "A program that reads and writes text. When one is used, it looks into each possible problem in more depth than the built-in checks."}, []string{"ai model"}},
	{briefTerm{"Baseline", "A list of problems your team has reviewed and chosen to accept for now."}, []string{"baseline"}},
	{briefTerm{"Build pipeline", "The automated system that tests your code and publishes new versions of it."}, []string{"build pipeline"}},
	{briefTerm{"Certificate", "A digital document that proves a server is the one it claims to be."}, []string{"certificate"}},
	{briefTerm{"Container", "A packaged copy of an application with everything it needs to run."}, []string{"container", "containers"}},
	{briefTerm{"Cookie", "A small piece of data a website keeps in the browser, often to keep a person logged in."}, []string{"cookie", "cookies"}},
	{briefTerm{"Database", "The program that stores an application's records, such as accounts and orders."}, []string{"database", "databases"}},
	{briefTerm{"Dependency", "A piece of software written by someone else that the application is built on."}, []string{"dependency", "dependencies"}},
	{briefTerm{"Encryption", "Scrambling data so that only someone with the right key can read it."}, []string{"encryption"}},
	{briefTerm{"EPSS", "A public estimate, updated every day, of how likely a published weakness is to be attacked in the next 30 days."}, []string{"epss"}},
	{briefTerm{"Firewall", "A filter that decides which network connections may reach a computer."}, []string{"firewall"}},
	{briefTerm{"IT vendor", "An outside company that looks after your computers, network or cloud accounts."}, []string{"it vendor"}},
	{briefTerm{"Known exploited vulnerabilities", "A list kept by CISA, the US government's cybersecurity agency, of weaknesses that attackers are known to be using."}, []string{"known exploited vulnerabilities"}},
	{briefTerm{"Port", "A numbered door through which a computer accepts network connections for one service."}, []string{"port", "ports"}},
	{briefTerm{"Pull request", "A proposed change to the code, waiting for review."}, []string{"pull request"}},
	{briefTerm{"Token", "A secret string a program uses in place of a password, for example to keep someone logged in."}, []string{"token", "tokens"}},
	{briefTerm{"Web host", "The company or service that runs the servers your website lives on."}, []string{"web host"}},
}

// briefGlossary returns the terms used in text, in glossary order.
func briefGlossary(text string) []briefTerm {
	lower := strings.ToLower(text)
	var out []briefTerm
	for _, t := range briefTerms {
		for _, form := range t.forms {
			if containsWord(lower, form) {
				out = append(out, t.briefTerm)
				break
			}
		}
	}
	return out
}

// containsWord reports whether word occurs in s with no letter or digit
// directly before or after it.
func containsWord(s, word string) bool {
	for i := 0; ; {
		j := strings.Index(s[i:], word)
		if j < 0 {
			return false
		}
		start, end := i+j, i+j+len(word)
		if (start == 0 || !isWordByte(s[start-1])) && (end == len(s) || !isWordByte(s[end])) {
			return true
		}
		i = start + 1
	}
}
