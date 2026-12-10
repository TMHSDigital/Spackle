package recon

import (
	"fmt"
	"strings"
	"time"

	"github.com/TMHSDigital/spackle/internal/report"
)

// Markdown renders the inventory: notable assets first, then every asset
// with how it was found. Names and titles come from the internet and are
// escaped.
func Markdown(inv Inventory) string {
	md, code := report.MarkdownInline, report.MarkdownCode
	var b strings.Builder
	fmt.Fprintf(&b, "# Recon inventory of %s\n\n", md(inv.Domain))
	fmt.Fprintf(&b, "- **Mode:** %s\n- **Generated:** %s\n- **Assets:** %d\n\n", inv.Mode, inv.Generated.Format(time.RFC3339), len(inv.Assets))
	b.WriteString("Nothing here is in scope until you add it: `spackle scope add --from-inventory <file> --host <name>` adds the hosts you choose to a scope file.\n\n")
	var flagged []Asset
	for _, a := range inv.Assets {
		if len(a.Notable) > 0 {
			flagged = append(flagged, a)
		}
	}
	b.WriteString("## Notable\n\n")
	if len(flagged) == 0 {
		b.WriteString("Nothing notable was found.\n\n")
	}
	for _, a := range flagged {
		for _, n := range a.Notable {
			fmt.Fprintf(&b, "- %s: %s\n", code(a.Name), md(n))
		}
	}
	if len(flagged) > 0 {
		b.WriteString("\n")
	}
	b.WriteString("## Assets\n\n| Name | Found by | Addresses | CNAME | Web |\n| :--- | :--- | :--- | :--- | :--- |\n")
	for _, a := range inv.Assets {
		var web []string
		for _, s := range a.Services {
			w := fmt.Sprintf("%s %d", s.URL, s.Status)
			if s.Title != "" {
				w += " " + s.Title
			}
			if len(s.Tech) > 0 {
				w += " (" + strings.Join(s.Tech, ", ") + ")"
			}
			if s.Error != "" {
				w += " error: " + s.Error
			}
			web = append(web, w)
		}
		addrs := strings.Join(a.Addresses, ", ")
		if !a.Resolves {
			addrs = "does not resolve"
		}
		fmt.Fprintf(&b, "| %s | %s | %s | %s | %s |\n", code(a.Name), strings.Join(a.Sources, ", "), md(addrs), md(a.CNAME), md(strings.Join(web, "; ")))
	}
	if len(inv.Notes) > 0 {
		b.WriteString("\n## Notes\n\n")
		for _, n := range inv.Notes {
			b.WriteString("- " + md(n) + "\n")
		}
	}
	return b.String()
}
