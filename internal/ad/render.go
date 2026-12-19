package ad

import (
	"fmt"
	"strings"
	"time"

	"github.com/TMHSDigital/spackle/internal/report"
)

// Markdown renders the review.
func Markdown(r Review) string {
	md, code := report.MarkdownInline, report.MarkdownCode
	var b strings.Builder
	fmt.Fprintf(&b, "# Active Directory review of %s\n\n", md(orUnknown(r.Domain)))
	fmt.Fprintf(&b, "- **Generated:** %s\n- **Functional level:** %s\n- **Read from:** %s\n- **Objects:** %d users, %d computers, %d groups\n\n",
		r.Generated.Format(time.RFC3339), md(orUnknown(r.FunctionalLevel)), md(strings.Join(r.Sources, ", ")), r.Counts["user"], r.Counts["computer"], r.Counts["group"])
	b.WriteString("This review read exported files only; nothing was sent to a domain controller. The remediation script it writes changes nothing until an administrator reviews it and removes `-WhatIf`.\n\n")
	b.WriteString("## Scores\n\n| Category | Score |\n| :--- | ---: |\n")
	for _, c := range categories {
		fmt.Fprintf(&b, "| %s | %d |\n", c, r.Scores[c])
	}
	b.WriteString("\nEach category starts at 100 and loses 40 for a critical finding, 25 for a high, 10 for a medium and 5 for a low.\n\n## Findings\n\n")
	if len(r.Findings) == 0 {
		b.WriteString("No finding.\n\n")
	}
	for _, f := range r.Findings {
		fmt.Fprintf(&b, "### %s (%s)\n\n%s\n\n**Fix:** %s\n\n", md(f.Title), f.Severity, md(f.Detail), md(f.Fix))
		if len(f.Accounts) > 0 {
			shown := f.Accounts
			if len(shown) > 50 {
				shown = shown[:50]
			}
			var names []string
			for _, a := range shown {
				names = append(names, code(a))
			}
			b.WriteString("Accounts: " + strings.Join(names, ", "))
			if len(f.Accounts) > 50 {
				fmt.Fprintf(&b, " and %d more (see the JSON output)", len(f.Accounts)-50)
			}
			b.WriteString("\n\n")
		}
	}
	if len(r.Paths) > 0 {
		b.WriteString("## Attack paths to Domain Admins\n\n")
		if r.PathAccounts > len(r.Paths) {
			fmt.Fprintf(&b, "Showing the %d shortest of %d paths; the attack-paths finding names every account with one.\n\n", len(r.Paths), r.PathAccounts)
		}
		for _, p := range r.Paths {
			fmt.Fprintf(&b, "- %s:", code(p.Start))
			for _, h := range p.Hops {
				fmt.Fprintf(&b, " %s **%s** %s;", code(h.From), md(h.Right), code(h.To))
			}
			b.WriteString("\n")
		}
		b.WriteString("\n`MemberOf` is group membership, `AdminTo` local administrator rights on a computer, `HasSession` a logon session that leaves the user's credentials on the computer, and the rest are permissions on the object.\n\n")
	}
	if len(r.NotAssessed) > 0 {
		b.WriteString("## Not assessed\n\n")
		for _, n := range r.NotAssessed {
			b.WriteString("- " + md(n) + "\n")
		}
	}
	return b.String()
}

func orUnknown(s string) string {
	if s == "" {
		return "unknown"
	}
	return s
}

// psQuote quotes a value for a PowerShell single-quoted string. Names come
// from the export, which is untrusted: control characters are removed so a
// name cannot end a line or a comment, and quotes are doubled. PowerShell
// also treats the typographic single quotes as quotes, so they are doubled
// as well.
func psQuote(s string) string {
	s = psClean(s)
	for _, q := range []string{"'", "\u2018", "\u2019", "\u201a", "\u201b"} {
		s = strings.ReplaceAll(s, q, q+q)
	}
	return "'" + s + "'"
}

// psClean removes control characters, for names written into comments.
func psClean(s string) string {
	return strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f || (r >= 0x80 && r < 0xa0) || r == 0x2028 || r == 0x2029 || r == 0x85 {
			return -1
		}
		return r
	}, s)
}

// Script is a PowerShell remediation script for the review. Every command
// carries -WhatIf; nothing is changed until an administrator reviews the
// script and removes it. Spackle never runs it.
func Script(r Review) string {
	var b strings.Builder
	b.WriteString("# Spackle Active Directory remediation for " + orUnknown(r.Domain) + ", generated " + r.Generated.Format(time.RFC3339) + ".\n")
	b.WriteString("# Review every line. Each command carries -WhatIf: remove it only for the changes you mean to make.\n# Requires the ActiveDirectory PowerShell module.\nImport-Module ActiveDirectory\n")
	identity := psQuote
	for _, f := range r.Findings {
		fmt.Fprintf(&b, "\n# %s (%s)\n", psClean(f.Title), f.Severity)
		for _, a := range f.Accounts {
			switch f.Check {
			case "password-never-expires":
				fmt.Fprintf(&b, "Set-ADUser -Identity %s -PasswordNeverExpires $false -WhatIf\n", identity(a))
			case "password-not-required":
				fmt.Fprintf(&b, "Set-ADAccountControl -Identity %s -PasswordNotRequired $false -WhatIf\n", identity(a))
			case "reversible-encryption":
				fmt.Fprintf(&b, "Set-ADUser -Identity %s -AllowReversiblePasswordEncryption $false -WhatIf\n", identity(a))
			case "asrep-roastable":
				fmt.Fprintf(&b, "Set-ADAccountControl -Identity %s -DoesNotRequirePreAuth $false -WhatIf\n", identity(a))
			case "unconstrained-delegation":
				fmt.Fprintf(&b, "Set-ADAccountControl -Identity %s -TrustedForDelegation $false -WhatIf\n", identity(a))
			case "constrained-delegation-any-protocol":
				fmt.Fprintf(&b, "Set-ADAccountControl -Identity %s -TrustedToAuthForDelegation $false -WhatIf\n", identity(a))
			case "stale-accounts":
				fmt.Fprintf(&b, "Disable-ADAccount -Identity %s -WhatIf\n", identity(a))
			case "kerberoastable":
				fmt.Fprintf(&b, "# %s: move the service to a group managed service account, or set a 25+ character random password:\n# Set-ADAccountPassword -Identity %s -Reset -WhatIf\n", psClean(a), identity(a))
			}
		}
		switch f.Check {
		case "krbtgt-password-age":
			b.WriteString("# Reset krbtgt twice, waiting for replication in between, with Microsoft's New-KrbtgtKeys.ps1. Not scripted here.\n")
		case "laps-missing":
			b.WriteString("# Deploy Windows LAPS by Group Policy or Intune to the computers listed in the report.\n")
		case "dcsync-rights":
			for _, a := range f.Accounts {
				fmt.Fprintf(&b, "# Review: %s can replicate password hashes (DCSync). Inspect the domain object's permissions with dsacls and remove Replicating Directory Changes (All) from it.\n", psClean(a))
			}
		case "attack-paths":
			for _, p := range r.Paths {
				for _, h := range p.Hops {
					if h.Right == "MemberOf" || h.Right == "HasSession" || h.Right == "AdminTo" {
						continue
					}
					fmt.Fprintf(&b, "# Review: %s has %s on %s. Inspect its permissions with dsacls on the object's distinguished name.\n", psClean(h.From), psClean(h.Right), psClean(h.To))
				}
			}
		}
	}
	return b.String()
}
