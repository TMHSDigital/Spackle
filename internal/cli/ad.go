package cli

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/TMHSDigital/spackle/internal/ad"
)

// adNow is the clock of the AD review; tests replace it.
var adNow = time.Now

func runAD(env Env, args []string) int {
	if len(args) > 0 && args[0] == "review" {
		return runADReview(env, args[1:])
	}
	if len(args) > 0 && args[0] == "passwords" {
		return runADPasswords(env, args[1:])
	}
	fs := newFlagSet(env, "ad", "review|passwords", "Review an Active Directory domain from exported files. \"spackle ad review <files|dir>\" reads\nBloodHound CE collector JSON or an ldifde LDIF export; nothing connects to a domain controller.")
	pos, err := parseInterleaved(fs, args)
	if err != nil {
		return flagExit(err)
	}
	if len(pos) > 0 {
		fmt.Fprintf(env.Stderr, "spackle ad: unknown subcommand %q: use review or passwords.\n", pos[0])
	} else {
		fmt.Fprintln(env.Stderr, "spackle ad: name a subcommand: review or passwords.")
	}
	return ExitUsage
}

func runADReview(env Env, args []string) int {
	fs := newFlagSet(env, "ad review", "<files|dir>...", "Review an Active Directory domain from exported files only: the JSON files a BloodHound CE collector\nwrote (users, groups, computers, domains), or LDIF from ldifde. Finds risky account settings,\nKerberos and delegation weaknesses, stale accounts, privileged membership and attack paths to Domain\nAdmins, and writes a PowerShell remediation script in which every command has -WhatIf. Nothing is\nsent to a domain controller and nothing is run.")
	format := fs.String("format", "markdown", "report `format`: markdown or json")
	out := fs.String("out", "", "`file` to write the report to instead of standard output")
	script := fs.String("script", "", "`file` to write the PowerShell remediation script to (every command has -WhatIf)")
	pos, err := parseInterleaved(fs, args)
	if err != nil {
		return flagExit(err)
	}
	if len(pos) == 0 {
		fmt.Fprintln(env.Stderr, "spackle ad review: give the exported files, or a folder of them.")
		return ExitUsage
	}
	if *format != "markdown" && *format != "json" {
		fmt.Fprintf(env.Stderr, "spackle ad review: --format %q is not markdown or json\n", *format)
		return ExitUsage
	}
	d, skipped, err := ad.Load(pos)
	for _, s := range skipped {
		fmt.Fprintf(env.Stderr, "Not read: %s\n", s)
	}
	if err != nil {
		fmt.Fprintf(env.Stderr, "spackle ad review: %v\n", err)
		return ExitUsage
	}
	r := ad.Analyze(d, adNow())
	env.setResult(r)
	if *script != "" {
		if err := os.WriteFile(*script, []byte(ad.Script(r)), 0o600); err != nil {
			fmt.Fprintf(env.Stderr, "spackle ad review: %v\n", err)
			return ExitError
		}
		fmt.Fprintf(env.Stderr, "Wrote the remediation script to %s. Review it: every command has -WhatIf.\n", filepath.ToSlash(*script))
	}
	body := []byte(ad.Markdown(r))
	if *format == "json" {
		b, err := json.MarshalIndent(r, "", "  ")
		if err != nil {
			fmt.Fprintf(env.Stderr, "spackle ad review: %v\n", err)
			return ExitError
		}
		body = append(b, '\n') //nolint:gocritic // the JSON replaces the Markdown body
	}
	if *out != "" {
		if err := os.WriteFile(*out, body, 0o600); err != nil {
			fmt.Fprintf(env.Stderr, "spackle ad review: %v\n", err)
			return ExitError
		}
		fmt.Fprintf(env.human(), "Wrote the review to %s: %d finding(s), %d attack path(s).\n", filepath.ToSlash(*out), len(r.Findings), len(r.Paths))
		return ExitOK
	}
	if !env.JSON {
		_, _ = env.Stdout.Write(body)
	}
	return ExitOK
}
