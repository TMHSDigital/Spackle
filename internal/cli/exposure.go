package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"strings"

	"github.com/TMHSDigital/spackle/internal/authz"
	"github.com/TMHSDigital/spackle/internal/exposure"
	"golang.org/x/net/idna"
)

// lookalikeResolver and breachBase are replaced by tests.
var (
	lookalikeResolver exposure.NameResolver
	breachBase        string
)

func runExposure(env Env, args []string) int {
	if len(args) > 0 {
		switch args[0] {
		case "dmarc":
			return runExposureDMARC(env, args[1:])
		case "lookalikes":
			return runExposureLookalikes(env, args[1:])
		case "breaches":
			return runExposureBreaches(env, args[1:])
		}
	}
	fs := newFlagSet(env, "exposure", "<dmarc|lookalikes|breaches>", "Review an email domain's exposure.\n\"dmarc <files>\" reads DMARC aggregate reports: who sends as the domain, and what a reject policy would block.\n\"lookalikes <domain>\" lists lookalike domains, and with --resolve the ones that exist.\n\"breaches <domain> --breaches\" asks Have I Been Pwned which of the domain's accounts are in known breaches.")
	pos, err := parseInterleaved(fs, args)
	if err != nil {
		return flagExit(err)
	}
	if len(pos) > 0 {
		fmt.Fprintf(env.Stderr, "spackle exposure: unknown subcommand %q: use dmarc, lookalikes or breaches.\n", pos[0])
	} else {
		fmt.Fprintln(env.Stderr, "spackle exposure: name a subcommand: dmarc, lookalikes or breaches.")
	}
	return ExitUsage
}

// writeExposure prints or writes a report and sets the JSON result.
func writeExposure(env Env, name, format, out, markdown string, result any) int {
	env.setResult(result)
	body := []byte(markdown)
	if format == "json" {
		b, err := json.MarshalIndent(result, "", "  ")
		if err != nil {
			fmt.Fprintf(env.Stderr, "spackle exposure %s: %v\n", name, err)
			return ExitError
		}
		body = append(b, '\n') //nolint:gocritic // the JSON replaces the Markdown body
	}
	if out != "" {
		if err := os.WriteFile(out, body, 0o600); err != nil {
			fmt.Fprintf(env.Stderr, "spackle exposure %s: %v\n", name, err)
			return ExitError
		}
		fmt.Fprintf(env.human(), "Wrote %s.\n", filepath.ToSlash(out))
		return ExitOK
	}
	if !env.JSON {
		_, _ = env.Stdout.Write(body)
	}
	return ExitOK
}

func exposureFormat(env Env, name, format string) bool {
	if format != "markdown" && format != "json" {
		fmt.Fprintf(env.Stderr, "spackle exposure %s: --format %q is not markdown or json\n", name, format)
		return false
	}
	return true
}

func runExposureDMARC(env Env, args []string) int {
	fs := newFlagSet(env, "exposure dmarc", "<file|dir>...", "Read DMARC aggregate (rua) reports, as .xml, .xml.gz or .zip files or folders of them, and list every\nsource that sent mail as the domain with its DKIM and SPF alignment, and the senders whose mail a\np=reject policy would refuse. Nothing is sent anywhere.")
	format := fs.String("format", "markdown", "report `format`: markdown or json")
	out := fs.String("out", "", "`file` to write the report to instead of standard output")
	pos, err := parseInterleaved(fs, args)
	if err != nil {
		return flagExit(err)
	}
	if len(pos) == 0 {
		fmt.Fprintln(env.Stderr, "spackle exposure dmarc: give the report files, or a folder of them.")
		return ExitUsage
	}
	if !exposureFormat(env, "dmarc", *format) {
		return ExitUsage
	}
	sum, err := exposure.ReadDMARC(pos)
	if err != nil {
		fmt.Fprintf(env.Stderr, "spackle exposure dmarc: %v\n", err)
		return ExitUsage
	}
	return writeExposure(env, "dmarc", *format, *out, exposure.DMARCMarkdown(sum), sum)
}

func runExposureLookalikes(env Env, args []string) int {
	fs := newFlagSet(env, "exposure lookalikes", "<domain>", "List lookalike domains of a domain: letters left out, doubled, swapped or replaced by a neighbouring key,\nletters that look alike (also Cyrillic and Greek ones), single flipped bits, hyphens, and other top-level\ndomains. The name left of the public suffix is varied (client in client.co.uk), and an internationalized\nname (bücher.de or xn--bcher-kva.de) in its Unicode form. The list is the same every time. With --resolve each one is looked up in DNS (addresses and MX) and those that exist are\nlisted; nothing is sent to the lookalike sites.")
	var g globalFlags
	g.registerGroups(fs, flagsConfig|flagsOffline)
	resolve := fs.Bool("resolve", false, "look every lookalike up in DNS through this machine's resolver")
	format := fs.String("format", "markdown", "report `format`: markdown or json")
	out := fs.String("out", "", "`file` to write the report to instead of standard output")
	pos, err := parseInterleaved(fs, args)
	if err != nil {
		return flagExit(err)
	}
	if len(pos) != 1 {
		fmt.Fprintln(env.Stderr, "spackle exposure lookalikes: give one domain, such as example.gov.")
		return ExitUsage
	}
	if !exposureFormat(env, "lookalikes", *format) {
		return ExitUsage
	}
	name := pos[0]
	if a, err := idna.Lookup.ToASCII(strings.TrimSpace(name)); err == nil {
		name = a // bücher.de becomes xn--bcher-kva.de
	}
	domain, err := authz.ParseDomain(name)
	if err != nil {
		fmt.Fprintf(env.Stderr, "spackle exposure lookalikes: %v\n", err)
		return ExitUsage
	}
	cfg, err := g.load(env.Stderr)
	if err != nil {
		fmt.Fprintf(env.Stderr, "spackle exposure lookalikes: %v\n", err)
		return ExitUsage
	}
	if *resolve && cfg.Offline {
		fmt.Fprintln(env.Stderr, "spackle exposure lookalikes: --resolve sends DNS queries, which offline mode does not allow. Run without --offline, or leave --resolve out to list the variants only.")
		return ExitUsage
	}
	vs, err := exposure.Lookalikes(domain)
	if err != nil {
		fmt.Fprintf(env.Stderr, "spackle exposure lookalikes: %v\n", err)
		return ExitUsage
	}
	result := struct {
		Domain     string                `json:"domain"`
		Variants   []exposure.Variant    `json:"variants"`
		Resolved   bool                  `json:"resolved"`
		Registered []exposure.Registered `json:"registered"`
		Notes      []string              `json:"notes"`
	}{Domain: domain, Variants: vs, Resolved: *resolve, Registered: []exposure.Registered{}, Notes: []string{}}
	if *resolve {
		ctx, stop := signal.NotifyContext(context.Background(), stopSignals...)
		defer stop()
		fmt.Fprintf(env.Stderr, "Looking up %d lookalikes of %s in DNS\n", len(vs), domain)
		reg, notes := exposure.Resolve(ctx, vs, lookalikeResolver)
		if reg != nil {
			result.Registered = reg
		}
		result.Notes = append(result.Notes, notes...)
	}
	return writeExposure(env, "lookalikes", *format, *out, exposure.LookalikeMarkdown(domain, vs, result.Registered, *resolve, result.Notes), result)
}

func runExposureBreaches(env Env, args []string) int {
	fs := newFlagSet(env, "exposure breaches", "<domain>", "Ask Have I Been Pwned which accounts of a domain appear in known breaches. The service answers only for\na domain whose control you verified with it, and needs a paid API key, read from the environment variable\n[exposure] breach_key_env names (default HIBP_API_KEY). Nothing is sent without --breaches. Addresses\nare masked unless you pass --show-emails.")
	var g globalFlags
	g.registerGroups(fs, flagsConfig|flagsOffline)
	allowed := fs.Bool("breaches", false, "send the domain to the breach service; nothing is sent without it")
	show := fs.Bool("show-emails", false, "show account addresses in full instead of masked")
	format := fs.String("format", "markdown", "report `format`: markdown or json")
	out := fs.String("out", "", "`file` to write the report to instead of standard output")
	pos, err := parseInterleaved(fs, args)
	if err != nil {
		return flagExit(err)
	}
	if len(pos) != 1 {
		fmt.Fprintln(env.Stderr, "spackle exposure breaches: give one domain, such as example.gov.")
		return ExitUsage
	}
	if !exposureFormat(env, "breaches", *format) {
		return ExitUsage
	}
	domain, err := authz.ParseDomain(pos[0])
	if err != nil {
		fmt.Fprintf(env.Stderr, "spackle exposure breaches: %v\n", err)
		return ExitUsage
	}
	cfg, err := g.load(env.Stderr)
	if err != nil {
		fmt.Fprintf(env.Stderr, "spackle exposure breaches: %v\n", err)
		return ExitUsage
	}
	if *allowed && cfg.Offline {
		fmt.Fprintln(env.Stderr, "spackle exposure breaches: a breach lookup leaves this machine, which offline mode does not allow.")
		return ExitUsage
	}
	ctx, stop := signal.NotifyContext(context.Background(), stopSignals...)
	defer stop()
	res, err := exposure.Breaches(ctx, exposure.BreachOptions{Domain: domain, Allowed: *allowed, Key: os.Getenv(cfg.Exposure.BreachKeyEnv),
		KeyEnv: cfg.Exposure.BreachKeyEnv, ShowEmails: *show, BaseURL: breachBase})
	if err != nil {
		fmt.Fprintf(env.Stderr, "spackle exposure breaches: %v\n", err)
		if errors.Is(err, exposure.ErrBreachNotAllowed) {
			return ExitUsage
		}
		return ExitError
	}
	return writeExposure(env, "breaches", *format, *out, exposure.BreachMarkdown(res), res)
}
