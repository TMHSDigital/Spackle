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
	"github.com/TMHSDigital/spackle/internal/recon"
)

// Test hooks: where recon reads Certificate Transparency and DNS from.
var (
	reconCT       recon.CTSource
	reconResolver recon.Resolver
)

func runRecon(env Env, args []string) int {
	fs := newFlagSet(env, "recon", "<domain>", "Build an inventory of an organization's internet-facing assets under a root domain that the scope file\nnames in domains. Passive (the default): Certificate Transparency names from crt.sh and the domain's DNS\nrecords, through this machine's resolver; nothing is sent to the assets. --active also tries common\nnames in DNS and probes every name that resolves over HTTP and HTTPS, and needs allow_active_recon = true\nin the scope file. Nothing found is added to the scope: spackle scope add does that, for the hosts you name.")
	var g globalFlags
	g.registerGroups(fs, flagsConfig|flagsOffline|flagsScope)
	active := fs.Bool("active", false, "also brute-force names in DNS and probe the names found over HTTP and HTTPS (the scope must allow it)")
	format := fs.String("format", "markdown", "report `format` on standard output: markdown or json")
	out := fs.String("out", "", "`file` to write the inventory to, as JSON for spackle scope add")
	pos, err := parseInterleaved(fs, args)
	if err != nil {
		return flagExit(err)
	}
	if len(pos) != 1 {
		fmt.Fprintln(env.Stderr, "spackle recon: give one root domain, such as example.gov.")
		return ExitUsage
	}
	if *format != "markdown" && *format != "json" {
		fmt.Fprintf(env.Stderr, "spackle recon: --format %q is not markdown or json\n", *format)
		return ExitUsage
	}
	cfg, err := g.load(env.Stderr)
	if err != nil {
		fmt.Fprintf(env.Stderr, "spackle recon: %v\n", err)
		return ExitUsage
	}
	if cfg.Offline {
		fmt.Fprintln(env.Stderr, "spackle recon: recon reads Certificate Transparency logs and DNS, which offline mode does not allow.")
		return ExitUsage
	}
	scope := cfg.Scope
	if g.authorize != "" {
		if scope, err = authz.LoadScopeFile(g.authorize); err != nil {
			fmt.Fprintf(env.Stderr, "spackle recon: %v\n", err)
			return ExitUsage
		}
	}
	if len(scope.Domains) == 0 {
		fmt.Fprintln(env.Stderr, "spackle recon: no scope names the domain. Pass --authorize <scope file> with domains = [\"<domain>\"]; recon maps only domains you are authorized to map.")
		return ExitUsage
	}
	ctx, stop := signal.NotifyContext(context.Background(), stopSignals...)
	defer stop()
	mode := "passive"
	if *active {
		mode = "active"
	}
	fmt.Fprintf(env.Stderr, "Mapping %s (%s)\n", pos[0], mode)
	inv, err := recon.Run(ctx, recon.Options{Domain: pos[0], Scope: scope, Active: *active, CT: reconCT, Resolver: reconResolver, Log: env.Stderr})
	if err != nil {
		fmt.Fprintf(env.Stderr, "spackle recon: %v\n", err)
		if errors.Is(err, recon.ErrNotAllowed) || ctx.Err() == nil && inv.Domain == "" {
			return ExitUsage
		}
		return ExitError
	}
	env.setResult(inv)
	raw, err := json.MarshalIndent(inv, "", "  ")
	if err != nil {
		fmt.Fprintf(env.Stderr, "spackle recon: %v\n", err)
		return ExitError
	}
	raw = append(raw, '\n')
	if *out != "" {
		if err := os.WriteFile(*out, raw, 0o600); err != nil {
			fmt.Fprintf(env.Stderr, "spackle recon: %v\n", err)
			return ExitError
		}
		fmt.Fprintf(env.Stderr, "Wrote the inventory of %d asset(s) to %s. Add the ones you are authorized to test with: spackle scope add --from-inventory %s --scope-file <file> --host <name>\n", len(inv.Assets), filepath.ToSlash(*out), filepath.ToSlash(*out))
	}
	if !env.JSON {
		if *format == "json" {
			_, _ = env.Stdout.Write(raw)
		} else {
			fmt.Fprint(env.Stdout, recon.Markdown(inv))
		}
	}
	return ExitOK
}

func runScope(env Env, args []string) int {
	if len(args) > 0 && args[0] == "add" {
		return runScopeAdd(env, args[1:])
	}
	fs := newFlagSet(env, "scope", "add", "Manage scope files. \"spackle scope add\" adds hosts you name from a recon inventory.")
	pos, err := parseInterleaved(fs, args)
	if err != nil {
		return flagExit(err)
	}
	if len(pos) > 0 {
		fmt.Fprintf(env.Stderr, "spackle scope: unknown subcommand %q: use add.\n", pos[0])
	} else {
		fmt.Fprintln(env.Stderr, "spackle scope: name a subcommand: add.")
	}
	return ExitUsage
}

func runScopeAdd(env Env, args []string) int {
	fs := newFlagSet(env, "scope add", "", "Add hosts from a recon inventory to a scope file. Only the hosts you name with --host are added, and only\nnames the inventory lists. The scope file is rewritten (its comments are not kept, and the old file is\nkept as <file>.bak); a file that does not exist yet is created with the inventory's domain.")
	from := fs.String("from-inventory", "", "inventory `file` written by spackle recon --out")
	scopeFile := fs.String("scope-file", "", "scope `file` to add the hosts to")
	var hosts listFlag
	fs.Var(&hosts, "host", "a `name` of the inventory to add; may be repeated")
	pos, err := parseInterleaved(fs, args)
	if err != nil {
		return flagExit(err)
	}
	if len(pos) > 0 || *from == "" || *scopeFile == "" {
		fmt.Fprintln(env.Stderr, "spackle scope add: give --from-inventory <file>, --scope-file <file> and one --host <name> for each host to add.")
		return ExitUsage
	}
	inv, err := recon.LoadInventory(*from)
	if err != nil {
		fmt.Fprintf(env.Stderr, "spackle scope add: %v\n", err)
		return ExitUsage
	}
	added, err := recon.AddToScope(*scopeFile, inv, hosts)
	if err != nil {
		fmt.Fprintf(env.Stderr, "spackle scope add: %v\n", err)
		return ExitUsage
	}
	if added == nil {
		added = []string{}
	}
	env.setResult(struct {
		ScopeFile string   `json:"scope_file"`
		Added     []string `json:"added"`
	}{filepath.ToSlash(*scopeFile), added})
	if len(added) == 0 {
		fmt.Fprintf(env.human(), "%s lists every named host already.\n", filepath.ToSlash(*scopeFile))
	} else {
		fmt.Fprintf(env.human(), "Added %s to %s.\n", strings.Join(added, ", "), filepath.ToSlash(*scopeFile))
	}
	return ExitOK
}
