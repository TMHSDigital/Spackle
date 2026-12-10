package cli

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"time"

	"github.com/TMHSDigital/spackle/internal/intel"
)

// intelClient is the HTTP client "spackle intel update" downloads with.
// Tests replace it, together with the URLs in the intel package.
var intelClient = intel.NewClient

// intelNow is the clock of the intel command. Tests replace it.
var intelNow = time.Now

func runIntel(env Env, args []string) int {
	if len(args) > 0 && args[0] == "update" {
		return runIntelUpdate(env, args[1:])
	}
	if len(args) > 0 && args[0] == "status" {
		args = args[1:]
	}
	fs := newFlagSet(env, "intel", "[update|status]", "Show the exploitation data Spackle ranks CVE findings with: CISA's Known Exploited Vulnerabilities\ncatalog and the EPSS scores, cached in the state directory.\n\"spackle intel update\" downloads them; a scan only reads the cache and never downloads it.")
	var g globalFlags
	g.registerGroups(fs, flagsConfig)
	pos, err := parseInterleaved(fs, args)
	if err != nil {
		return flagExit(err)
	}
	if len(pos) > 0 {
		fmt.Fprintf(env.Stderr, "spackle intel: unexpected argument %q. Use \"spackle intel\" to show the cache or \"spackle intel update\" to download it.\n", pos[0])
		return ExitUsage
	}
	cfg, err := g.load(env.Stderr)
	if err != nil {
		fmt.Fprintf(env.Stderr, "spackle intel: %v\n", err)
		return ExitUsage
	}
	dir := intel.Dir(cfg.StateDir)
	meta, err := intel.ReadMeta(dir)
	switch {
	case errors.Is(err, intel.ErrMissing):
		fmt.Fprintf(env.human(), "No exploitation data is cached in %s. Run %q to download the CISA KEV catalog and the EPSS scores.\n", filepath.ToSlash(dir), intel.UpdateCommand)
		env.setResult(intelResult{Dir: filepath.ToSlash(dir)})
		return ExitOK
	case err != nil:
		fmt.Fprintf(env.Stderr, "spackle intel: %v\n", err)
		return ExitError
	}
	now := intelNow()
	fmt.Fprintf(env.human(), "Exploitation data in %s: %s.\n", filepath.ToSlash(dir), intel.Describe(meta, now))
	env.setResult(intelResult{Dir: filepath.ToSlash(dir), Cached: true, Stale: now.Sub(meta.FetchedAt) > intel.StaleAfter, Data: &meta})
	if now.Sub(meta.FetchedAt) > intel.StaleAfter {
		fmt.Fprintf(env.human(), "It is more than %d days old. Run %q to refresh it.\n", int(intel.StaleAfter.Hours()/24), intel.UpdateCommand)
	}
	return ExitOK
}

func runIntelUpdate(env Env, args []string) int {
	fs := newFlagSet(env, "intel update", "", "Download CISA's Known Exploited Vulnerabilities catalog and the EPSS scores into the cache in the\nstate directory. The full files are downloaded, so no CVE id of a target is sent anywhere.\nSources: "+intel.KEVURL+"\nand "+intel.EPSSURL+".")
	var g globalFlags
	g.registerGroups(fs, flagsConfig|flagsOffline)
	pos, err := parseInterleaved(fs, args)
	if err != nil {
		return flagExit(err)
	}
	if len(pos) > 0 {
		fmt.Fprintf(env.Stderr, "spackle intel update: unexpected argument %q\n", pos[0])
		return ExitUsage
	}
	cfg, err := g.load(env.Stderr)
	if err != nil {
		fmt.Fprintf(env.Stderr, "spackle intel update: %v\n", err)
		return ExitUsage
	}
	dir := intel.Dir(cfg.StateDir)
	if cfg.Offline {
		fmt.Fprintf(env.Stderr, "spackle intel update: offline mode is on, and downloading the CISA KEV catalog and the EPSS scores would leave this machine. Run it without --offline (and with offline = false in spackle.toml), or copy %s from a machine that ran it.\n", filepath.ToSlash(dir))
		return ExitUsage
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	fmt.Fprintln(env.Stderr, "Downloading the CISA KEV catalog and the EPSS scores")
	meta, err := intel.Update(ctx, intelClient(), dir, intelNow())
	if err != nil {
		fmt.Fprintf(env.Stderr, "spackle intel update: %v. The cache was not changed.\n", err)
		return ExitError
	}
	fmt.Fprintf(env.human(), "Updated %s: %s.\n", filepath.ToSlash(dir), intel.Describe(meta, meta.FetchedAt))
	env.setResult(intelResult{Dir: filepath.ToSlash(dir), Cached: true, Data: &meta})
	return ExitOK
}

// intelResult is what "intel --json" and "intel update --json" print.
type intelResult struct {
	Dir string `json:"dir"`
	// Cached is false when nothing was downloaded yet; Data is then null.
	Cached bool `json:"cached"`
	// Stale is true when the data is older than a scan accepts silently.
	Stale bool        `json:"stale"`
	Data  *intel.Meta `json:"data"`
}
