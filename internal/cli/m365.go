package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/TMHSDigital/spackle/internal/engine"
	"github.com/TMHSDigital/spackle/internal/envelope"
	"github.com/TMHSDigital/spackle/internal/llm"
	"github.com/TMHSDigital/spackle/internal/m365"
	"github.com/TMHSDigital/spackle/internal/sshsig"
)

// m365Provider builds the model of --summarize; tests replace it.
var m365Provider = llm.New

func runM365(env Env, args []string) int {
	if len(args) > 0 && args[0] == "hunt" {
		return runM365Hunt(env, args[1:])
	}
	if len(args) > 0 && args[0] == "scuba" {
		return runM365Scuba(env, args[1:])
	}
	fs := newFlagSet(env, "m365", "hunt|scuba", "Review a Microsoft 365 tenant from exported files; nothing connects to the tenant.\n\"spackle m365 hunt <files|dir>\" looks for signs of an account takeover in Unified Audit Log, Entra\nsign-in and audit, inbox rule and mailbox forwarding exports. \"spackle m365 scuba <file>\" imports\na ScubaGear results file: one finding per SCuBA baseline control the tenant does not meet.")
	pos, err := parseInterleaved(fs, args)
	if err != nil {
		return flagExit(err)
	}
	if len(pos) > 0 {
		fmt.Fprintf(env.Stderr, "spackle m365: unknown subcommand %q: use hunt or scuba.\n", pos[0])
	} else {
		fmt.Fprintln(env.Stderr, "spackle m365: name a subcommand: hunt or scuba.")
	}
	return ExitUsage
}

func runM365Scuba(env Env, args []string) int {
	fs := newFlagSet(env, "m365 scuba", "<ScubaResults.json>", "Import the results file of a ScubaGear assessment (ScubaResults_<id>.json) as a stored run: one\nfinding per SCuBA baseline control the tenant does not meet (a SHALL control that failed, a SHOULD\ncontrol with a warning), with the baseline text as the fix. Spackle reads only the file: it never\nruns ScubaGear and never connects to the tenant. The run gets every report format, and spackle\nbaseline can accept its findings.")
	var g globalFlags
	g.registerGroups(fs, flagsConfig|flagsOutput|flagsFailOn|flagsBaseline)
	pos, err := parseInterleaved(fs, args)
	if err != nil {
		return flagExit(err)
	}
	if len(pos) != 1 {
		fmt.Fprintln(env.Stderr, "spackle m365 scuba: give one ScubaGear results file (ScubaResults_<id>.json).")
		return ExitUsage
	}
	cfg, err := g.load(env.Stderr)
	if err != nil {
		fmt.Fprintf(env.Stderr, "spackle m365 scuba: %v\n", err)
		return ExitUsage
	}
	signer, err := sshsig.FromEnv(cfg.Output.SigningKeyEnv)
	if err != nil {
		fmt.Fprintf(env.Stderr, "spackle m365 scuba: %v\n", err)
		return ExitUsage
	}
	res, err := engine.RunScuba(context.Background(), engine.Options{Config: cfg, Progress: env.Stderr}, pos[0])
	if err != nil {
		fmt.Fprintf(env.Stderr, "spackle m365 scuba: %v\n", err)
		if errors.Is(err, engine.ErrRefused) {
			return ExitUsage
		}
		return ExitError
	}
	if err := emit(env, cfg, res.Run, res.RunDir, signer); err != nil {
		fmt.Fprintf(env.Stderr, "spackle m365 scuba: %v\n", err)
		return ExitError
	}
	fmt.Fprintf(env.Stderr, "Run %s stored in %s\n", res.RunID, res.RunDir)
	return exitFor(cfg, res.Run)
}

func runM365Hunt(env Env, args []string) int {
	fs := newFlagSet(env, "m365 hunt", "<files|dir>...", "Look for signs of a Microsoft 365 account takeover in exported files only: the Unified Audit Log search\nCSV, Entra sign-in and audit logs (JSON or CSV), and Get-InboxRule and Get-Mailbox CSV exports. Finds\nforwarding and hiding rules, mailbox forwarding, delegates, risky consents, admin role and MFA changes,\nmass downloads, sign-ins from unexpected countries, impossible travel, legacy authentication and\npassword spraying. Nothing is sent to the tenant.")
	var g globalFlags
	g.registerGroups(fs, flagsConfig|flagsModel|flagsOffline)
	format := fs.String("format", "markdown", "report `format`: markdown or json")
	out := fs.String("out", "", "`file` to write the report to instead of standard output")
	var domains, countries listFlag
	fs.Var(&domains, "domain", "the organization's own mail `domain`, for telling external forwarding apart; may be repeated (the domains of the accounts in the logs are always included)")
	fs.Var(&countries, "country", "`code` of a country sign-ins are expected from, as Entra writes it (US, GB); may be repeated. Default: inferred from the sign-ins, every country at least 3 accounts or a fifth of the accounts sign in from, never one used by a single account")
	summarize := fs.Bool("summarize", false, "ask the configured model for a short narrative of the findings; it is shown pseudonymized findings only, never log lines, accounts, addresses or IPs")
	pos, err := parseInterleaved(fs, args)
	if err != nil {
		return flagExit(err)
	}
	if len(pos) == 0 {
		fmt.Fprintln(env.Stderr, "spackle m365 hunt: give the exported files, or a folder of them.")
		return ExitUsage
	}
	if *format != "markdown" && *format != "json" {
		fmt.Fprintf(env.Stderr, "spackle m365 hunt: --format %q is not markdown or json\n", *format)
		return ExitUsage
	}
	d, skipped, err := m365.Load(pos)
	for _, s := range skipped {
		fmt.Fprintf(env.Stderr, "Not read: %s\n", s)
	}
	if err != nil {
		fmt.Fprintf(env.Stderr, "spackle m365 hunt: %v\n", err)
		return ExitUsage
	}
	var cs []string
	for _, c := range countries {
		cs = append(cs, strings.Split(c, ",")...)
	}
	r := m365.Hunt(d, m365.Options{Domains: domains, Countries: cs})
	if *summarize && len(r.Findings) > 0 {
		cfg, err := g.load(env.Stderr)
		if err != nil {
			fmt.Fprintf(env.Stderr, "spackle m365 hunt: %v\n", err)
			return ExitUsage
		}
		prov, err := m365Provider(cfg.Model, llm.Options{Offline: cfg.Offline})
		if err != nil {
			fmt.Fprintf(env.Stderr, "spackle m365 hunt: --summarize: %v\n", err)
			return ExitUsage
		}
		seal, err := envelope.New()
		if err != nil {
			fmt.Fprintf(env.Stderr, "spackle m365 hunt: %v\n", err)
			return ExitError
		}
		model := func(ctx context.Context, system, user string) (string, error) {
			resp, err := prov.Complete(ctx, llm.Request{System: system, Messages: []llm.Message{{Role: llm.RoleUser, Text: user}}, MaxTokens: 800})
			return resp.Text, err
		}
		sum, err := m365.Summarize(context.Background(), model, seal.Wrap, seal.Preamble(), d, r)
		if err != nil {
			fmt.Fprintf(env.Stderr, "spackle m365 hunt: the summary failed, and the report has none: %v\n", err)
		}
		r.Summary = sum
		fmt.Fprintf(env.Stderr, "The summary was written by %s from pseudonymized findings.\n", prov.Model())
	}
	env.setResult(r)
	body := []byte(m365.Markdown(r))
	if *format == "json" {
		b, err := json.MarshalIndent(r, "", "  ")
		if err != nil {
			fmt.Fprintf(env.Stderr, "spackle m365 hunt: %v\n", err)
			return ExitError
		}
		body = append(b, '\n') //nolint:gocritic // the JSON replaces the Markdown body
	}
	if *out != "" {
		if err := os.WriteFile(*out, body, 0o600); err != nil {
			fmt.Fprintf(env.Stderr, "spackle m365 hunt: %v\n", err)
			return ExitError
		}
		fmt.Fprintf(env.human(), "Wrote the hunt to %s: %s\n", filepath.ToSlash(*out), r.Result)
		return ExitOK
	}
	if !env.JSON {
		_, _ = env.Stdout.Write(body)
	}
	return ExitOK
}
