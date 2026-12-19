package exposure

import (
	"fmt"
	"sort"
	"strings"

	"github.com/TMHSDigital/spackle/internal/report"
)

// DMARCMarkdown renders the sender table and the senders a reject policy
// would refuse. Report content is escaped.
func DMARCMarkdown(s DMARCSummary) string {
	md, code := report.MarkdownInline, report.MarkdownCode
	var b strings.Builder
	b.WriteString("# DMARC aggregate reports\n\n")
	fmt.Fprintf(&b, "- **Domains:** %s\n- **Published policy:** %s\n- **Reports read:** %d, from %s\n- **Messages:** %d\n\n",
		md(strings.Join(s.Domains, ", ")), md(strings.Join(s.Policies, ", ")), s.Reports, md(strings.Join(s.Reporters, ", ")), s.Messages)
	b.WriteString("## Senders\n\n| Source IP | From | Messages | DKIM aligned | SPF aligned | Fail at p=reject | Authenticated as |\n| :--- | :--- | ---: | ---: | ---: | ---: | :--- |\n")
	for _, x := range s.Senders {
		as := strings.Join(authDomains(x), ", ")
		fmt.Fprintf(&b, "| %s | %s | %d | %d | %d | %d | %s |\n", code(x.SourceIP), md(x.HeaderFrom), x.Messages, x.DKIMPass, x.SPFPass, x.FailsReject, md(as))
	}
	b.WriteString("\n## Would fail at p=reject\n\n")
	if len(s.WouldFail) == 0 {
		b.WriteString("No sender has messages that a reject policy would refuse: every message passed aligned DKIM or aligned SPF. The policy can be raised.\n")
	} else {
		b.WriteString("These senders sent messages that passed neither aligned DKIM nor aligned SPF. Under `p=quarantine` they go to spam; under `p=reject` they are refused. Fix the legitimate ones before raising the policy; the rest are spoofing that the stricter policy will stop.\n\n")
		for _, x := range s.WouldFail {
			fmt.Fprintf(&b, "- %s as %s: %d of %d message(s).", code(x.SourceIP), md(x.HeaderFrom), x.FailsReject, x.Messages)
			if x.Hint != "" {
				b.WriteString(" " + md(x.Hint))
			}
			b.WriteString("\n")
		}
	}
	if len(s.Skipped) > 0 {
		b.WriteString("\n## Files not read\n\n")
		for _, k := range s.Skipped {
			b.WriteString("- " + md(k) + "\n")
		}
	}
	return b.String()
}

// LookalikeMarkdown renders the generated lookalikes, and the registered
// ones when they were looked up.
func LookalikeMarkdown(domain string, vs []Variant, reg []Registered, resolved bool, notes []string) string {
	md, code := report.MarkdownInline, report.MarkdownCode
	var b strings.Builder
	fmt.Fprintf(&b, "# Lookalike domains of %s\n\n", md(domain))
	counts := map[string]int{}
	for _, v := range vs {
		counts[v.Kind]++
	}
	var kinds []string
	for k, n := range counts {
		kinds = append(kinds, fmt.Sprintf("%s %d", k, n))
	}
	sort.Strings(kinds)
	fmt.Fprintf(&b, "%d variants: %s.\n\n", len(vs), strings.Join(kinds, ", "))
	if resolved {
		b.WriteString("## Registered\n\n")
		if len(reg) == 0 {
			b.WriteString("None of the variants resolves in DNS.\n")
		} else {
			b.WriteString("These variants exist in DNS. One with MX records can receive mail, which phishing in the domain's name needs. Consider registering the most convincing ones yourself, and report one that impersonates you to its registrar.\n\n| Name | Kind | Addresses | MX |\n| :--- | :--- | :--- | :--- |\n")
			for _, r := range reg {
				name := code(r.Name)
				if r.Unicode != "" {
					name += " (" + code(r.Unicode) + ")"
				}
				fmt.Fprintf(&b, "| %s | %s | %s | %s |\n", name, r.Kind, md(strings.Join(r.Addresses, ", ")), md(strings.Join(r.MX, ", ")))
			}
		}
		for _, n := range notes {
			b.WriteString("\n" + md(n) + "\n")
		}
	} else {
		b.WriteString("They were not looked up. `--resolve` looks each one up in DNS and lists those that exist.\n")
	}
	b.WriteString("\n## Variants\n\nA name in punycode (`xn--`) is shown as a reader sees it in the third column.\n\n| Name | Kind | Shown as |\n| :--- | :--- | :--- |\n")
	for _, v := range vs {
		shown := ""
		if v.Unicode != "" {
			shown = code(v.Unicode)
		}
		fmt.Fprintf(&b, "| %s | %s | %s |\n", code(v.Name), v.Kind, shown)
	}
	return b.String()
}

// BreachMarkdown renders the accounts in known breaches.
func BreachMarkdown(r BreachResult) string {
	md, code := report.MarkdownInline, report.MarkdownCode
	var b strings.Builder
	fmt.Fprintf(&b, "# Breach exposure of %s\n\n", md(r.Domain))
	if len(r.Accounts) == 0 {
		b.WriteString("No account of the domain appears in a breach the service knows.\n")
		return b.String()
	}
	fmt.Fprintf(&b, "%d account(s) appear in %d breach(es). Reset the password of each, make sure it is not reused elsewhere, and require multi-factor authentication.", len(r.Accounts), len(r.Breaches))
	if r.Masked {
		b.WriteString(" Addresses are masked; `--show-emails` shows them in full.")
	}
	b.WriteString("\n\n| Account | Breaches |\n| :--- | :--- |\n")
	for _, a := range r.Accounts {
		fmt.Fprintf(&b, "| %s | %s |\n", code(a.Email), md(strings.Join(a.Breaches, ", ")))
	}
	var names []string
	for n := range r.Breaches {
		names = append(names, n)
	}
	sort.Strings(names)
	b.WriteString("\n## Accounts per breach\n\n")
	for _, n := range names {
		fmt.Fprintf(&b, "- %s: %d\n", md(n), r.Breaches[n])
	}
	return b.String()
}

// authDomains are the domains a sender authenticated as, by DKIM or SPF,
// each once.
func authDomains(x Sender) []string {
	var out []string
	for _, d := range append(append([]string{}, x.DKIMDomains...), x.SPFDomains...) {
		addOnce(&out, d)
	}
	return out
}
