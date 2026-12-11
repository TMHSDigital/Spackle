package pwaudit

import (
	"fmt"
	"strings"
	"time"

	"github.com/TMHSDigital/spackle/internal/report"
)

// Markdown renders the report: counts and account names, never a hash or
// a password.
func Markdown(r Report) string {
	md, code := report.MarkdownInline, report.MarkdownCode
	var b strings.Builder
	fmt.Fprintf(&b, "# Password audit of %s\n\n", md(r.Consent.Domain))
	fmt.Fprintf(&b, "- **Authorized by:** %s, on %s\n- **Audited:** %s\n- **Accounts audited:** %d enabled user accounts (%d disabled, %d computer accounts and %d history entries left out",
		md(r.Consent.AuthorizedBy), md(r.Consent.Date), r.Generated.Format(time.RFC3339), r.Accounts, r.Disabled, r.Machine, r.History)
	if r.Unreadable > 0 {
		fmt.Fprintf(&b, "; %d lines could not be read", r.Unreadable)
	}
	b.WriteString(")\n\nThe hashes were compared in memory on this machine. No hash or password is in this report or anywhere Spackle wrote. Delete the hash export now that the audit is done.\n\n")
	b.WriteString("| Check | Accounts | Privileged |\n| :--- | ---: | ---: |\n")
	for _, c := range r.Categories {
		if !c.Assessed {
			fmt.Fprintf(&b, "| %s | not assessed | |\n", md(c.Title))
			continue
		}
		fmt.Fprintf(&b, "| %s | %d | %d |\n", md(c.Title), c.Count, len(c.Privileged))
	}
	b.WriteString("\n")
	names := func(list []string) string {
		var out []string
		for _, n := range list {
			out = append(out, code(n))
		}
		return strings.Join(out, ", ")
	}
	for _, c := range r.Categories {
		if !c.Assessed || c.Count == 0 || c.Check == "shared" {
			continue
		}
		fmt.Fprintf(&b, "## %s (%d)\n\n", md(c.Title), c.Count)
		if len(c.Privileged) > 0 {
			fmt.Fprintf(&b, "**Privileged:** %s\n\n", names(c.Privileged))
		}
		fmt.Fprintf(&b, "Accounts: %s\n\n**Fix:** %s\n\n", names(c.Accounts), md(c.Fix))
	}
	if len(r.Shared) > 0 {
		fmt.Fprintf(&b, "## Shared passwords (%d groups)\n\nEach group shares one password.\n\n", len(r.Shared))
		for i, g := range r.Shared {
			fmt.Fprintf(&b, "%d. %s", i+1, names(g.Accounts))
			if len(g.Privileged) > 0 {
				fmt.Fprintf(&b, " (privileged: %s)", names(g.Privileged))
			}
			b.WriteString("\n")
		}
		for _, c := range r.Categories {
			if c.Check == "shared" {
				b.WriteString("\n**Fix:** " + md(c.Fix) + "\n")
			}
		}
	}
	return b.String()
}
