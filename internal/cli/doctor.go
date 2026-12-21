package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/TMHSDigital/spackle/internal/browser"
	"github.com/TMHSDigital/spackle/internal/config"
	"github.com/TMHSDigital/spackle/internal/dast"
	"github.com/TMHSDigital/spackle/internal/engine"
	"github.com/TMHSDigital/spackle/internal/gitx"
	"github.com/TMHSDigital/spackle/internal/intel"
	"github.com/TMHSDigital/spackle/internal/lang"
	"github.com/TMHSDigital/spackle/internal/mcp"
	"github.com/TMHSDigital/spackle/internal/sandbox"
	"github.com/TMHSDigital/spackle/internal/seed"
	"github.com/TMHSDigital/spackle/internal/version"
)

// check is one line of doctor output.
type check struct {
	area   string
	name   string
	status string // ok|missing|warn|fail, or off for a scanner the configuration leaves out
	note   string
}

func runDoctor(env Env, args []string) int {
	fs := newFlagSet(env, "doctor", "", "Check the sandbox runtime, scanners and model configuration.\nMissing optional tools are reported but do not fail the check.")
	var g globalFlags
	g.registerGroups(fs, flagsConfig|flagsModel|flagsOffline)
	format := fs.String("format", "text", "output `format`: text or json")
	if _, err := parseInterleaved(fs, args); err != nil {
		return flagExit(err)
	}
	if !textOrJSON(env, "spackle doctor", format) {
		return ExitUsage
	}
	cfg, err := g.load(env.Stderr)
	if err != nil {
		fmt.Fprintf(env.Stderr, "spackle doctor: %v\n", err)
		return ExitUsage
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	checks := doctorChecks(ctx, cfg)
	if *format == "json" {
		return doctorJSON(env, checks)
	}
	fmt.Fprintf(env.Stdout, "spackle %s\n\n", version.Version)
	failed := false
	area := ""
	for _, c := range checks {
		if c.area != area {
			if area != "" {
				fmt.Fprintln(env.Stdout)
			}
			area = c.area
			fmt.Fprintln(env.Stdout, area)
		}
		line := fmt.Sprintf("  %-10s %-18s", "["+c.status+"]", c.name)
		if c.note != "" {
			line += " " + c.note
		}
		fmt.Fprintln(env.Stdout, strings.TrimRight(line, " "))
		if c.status == "fail" {
			failed = true
		}
	}
	fmt.Fprintln(env.Stdout)
	if failed {
		fmt.Fprintln(env.Stdout, "Result: a required check failed. Fix the [fail] lines above.")
		return ExitUsage
	}
	fmt.Fprintln(env.Stdout, "Result: ready. Lines marked [missing] are optional and only reduce coverage.")
	return ExitOK
}

// doctorJSON prints the checks for a program to read. The rows have the
// same shape as the MCP doctor tool returns. The exit code is the same as
// for the text form: 2 when a required check failed.
func doctorJSON(env Env, checks []check) int {
	out := struct {
		Version string      `json:"version"`
		Ready   bool        `json:"ready"`
		Checks  []mcp.Check `json:"checks"`
	}{Version: version.Version, Ready: true, Checks: []mcp.Check{}}
	for _, c := range checks {
		out.Checks = append(out.Checks, mcp.Check{Area: c.area, Name: c.name, Status: c.status, Note: c.note})
		if c.status == "fail" {
			out.Ready = false
		}
	}
	enc := json.NewEncoder(env.Stdout)
	enc.SetIndent("", "  ")
	if err := enc.Encode(out); err != nil {
		fmt.Fprintf(env.Stderr, "spackle doctor: %v\n", err)
		return ExitError
	}
	if !out.Ready {
		if env.JSON {
			// The reason goes into the document's error; the checks say which.
			fmt.Fprintln(env.Stderr, "spackle doctor: a required check failed. The checks with status \"fail\" in the result say which.")
		}
		return ExitUsage
	}
	return ExitOK
}

// gitCheck is the doctor line for an installed git of version v (empty
// when it could not be read). lazyOff says whether that git can be told
// not to fetch missing objects of a partial clone on demand.
func gitCheck(v string, lazyOff bool) check {
	switch {
	case v == "":
		return check{"Tools", "git", "warn", "installed, but its version could not be read; Spackle needs git " + gitx.MinGitVersion + " or later to check a repository's configuration"}
	case !gitx.VersionAtLeast(v, gitx.MinGitVersion):
		return check{"Tools", "git", "warn", "git " + v + " is older than " + gitx.MinGitVersion + ": repositories are refused because their configuration cannot be checked. Upgrade git"}
	case !lazyOff:
		return check{"Tools", "git", "warn", "git " + v + " cannot be told not to fetch missing objects on demand, so partial clones are refused. Upgrade git to 2.45 or later"}
	}
	return check{"Tools", "git", "ok", "git " + v + ": history, worktrees and bisect are available"}
}

func doctorChecks(ctx context.Context, cfg config.Config) []check {
	var out []check

	if gitx.Available() {
		out = append(out, gitCheck(gitx.Version(ctx), gitx.CanDisableLazyFetch(ctx)))
	} else {
		out = append(out, check{"Tools", "git", "missing", "install git for repository URLs, fix branches and bisect"})
	}

	out = append(out, browserCheck(cfg))
	out = append(out, runtimeChecks(ctx, cfg)...)

	for _, s := range seed.Builtin() {
		out = append(out, check{"Seeders", s.Name(), "ok", "built in"})
	}
	for _, s := range seed.WithCheckovFrameworks(seed.WithSemgrepConfig(seed.External(), cfg.Scan.Semgrep.Config), cfg.Scan.Checkov.Frameworks) {
		if cfg.Scan.Scanners != nil && !slices.Contains(cfg.Scan.Scanners, s.Name()) {
			out = append(out, check{"Seeders", s.Name(), "off", engine.DisabledScannerNote})
			continue
		}
		ok, note := s.Available()
		st := "missing"
		if ok {
			st, note = scannerVersionCheck(ctx, s)
		}
		// Before a run, a scanner's note says how it is configured, such
		// as the rules Semgrep runs when they are not the default.
		if n, isNoter := s.(seed.Noter); isNoter && n.Note() != "" {
			note = n.Note() + " " + note
		}
		out = append(out, check{"Seeders", s.Name(), st, note})
	}
	out = append(out, nucleiCheck(ctx, cfg))

	out = append(out, intelCheck(cfg))
	out = append(out, modelChecks(ctx, cfg)...)
	return out
}

// findBrowser locates the browser for the running-target crawler. Tests
// replace it.
var findBrowser = browser.Find

// browserCheck reports the browser the running-target crawler drives. It is
// optional: without one the crawler reads raw HTML only.
func browserCheck(cfg config.Config) check {
	if cfg.Crawl.Browser == browser.Off {
		return check{"Tools", "browser", "off", "[crawl] browser is off: running targets are crawled from raw HTML only"}
	}
	path, err := findBrowser(cfg.Crawl.Browser)
	if err != nil {
		return check{"Tools", "browser", "missing", err.Error() + ". Running targets are crawled from raw HTML only, so links and API calls that JavaScript renders are not found"}
	}
	return check{"Tools", "browser", "ok", path + ": crawls running targets whose pages JavaScript renders"}
}

// intelCheck reports the exploitation data cache. It is optional: without
// it, CVE findings are ranked by severity alone.
func intelCheck(cfg config.Config) check {
	meta, err := intel.ReadMeta(intel.Dir(cfg.StateDir))
	switch {
	case errors.Is(err, intel.ErrMissing):
		return check{"Data", "exploitation data", "missing", fmt.Sprintf("not downloaded: run %q to rank CVE findings by the CISA KEV catalog and EPSS scores", intel.UpdateCommand)}
	case err != nil:
		return check{"Data", "exploitation data", "warn", err.Error()}
	}
	now := intelNow()
	note := intel.Describe(meta, now)
	if now.Sub(meta.FetchedAt) > intel.StaleAfter {
		return check{"Data", "exploitation data", "warn", note + fmt.Sprintf(". Out of date: run %q", intel.UpdateCommand)}
	}
	return check{"Data", "exploitation data", "ok", note}
}

// detectRuntime finds the container runtime. It is the sandbox package's
// own detection, so doctor and a scan cannot disagree about whether proofs
// can run. Tests replace it.
var detectRuntime = sandbox.Detect

func runtimeChecks(ctx context.Context, cfg config.Config) []check {
	if cfg.Sandbox.Runtime == "none" {
		return []check{{"Sandbox", "runtime", "warn", "disabled in config: proofs and fixes will not be run"}}
	}
	cctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	rt, err := detectRuntime(cctx, cfg.Sandbox.Runtime)
	if err != nil {
		status := "warn"
		if errors.Is(err, sandbox.ErrNoRuntime) {
			status = "missing"
		}
		return []check{{"Sandbox", "runtime", status, err.Error() + ". Findings are still reported"}}
	}
	checks := []check{{"Sandbox", rt.Name(), "ok", "engine is answering, default network: none"}}
	for _, name := range lang.Names() {
		img := cfg.Sandbox.Images[name]
		if rt.ImagePresent(cctx, img) {
			checks = append(checks, check{"Sandbox", "image " + name, "ok", img})
		} else {
			checks = append(checks, check{"Sandbox", "image " + name, "missing", img + " is not pulled; it is fetched on first use, or run: " + rt.Name() + " pull " + img})
		}
	}
	return checks
}

// modelChecks validates the configured provider. The live round-trip is
// added by doctorProbe when a provider is configured.
func modelChecks(ctx context.Context, cfg config.Config) []check {
	if !cfg.Model.Configured() {
		return []check{{"Model", "provider", "warn", "none configured: scans run the deterministic stages only. See docs/config.md"}}
	}
	var out []check
	seen := map[string]bool{}
	stages := append([]string{"default"}, config.Stages...)
	for _, stage := range stages {
		m := cfg.Model
		if stage != "default" {
			m = cfg.ForStage(stage)
		}
		key := m.Provider + "|" + m.Model + "|" + m.BaseURL
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, doctorProbe(ctx, cfg, stage, m)...)
	}
	return out
}

// nucleiCheck reports nuclei, which runs against running targets only.
func nucleiCheck(ctx context.Context, cfg config.Config) check {
	if cfg.Scan.Scanners != nil && !slices.Contains(cfg.Scan.Scanners, "nuclei") {
		return check{"Seeders", "nuclei", "off", engine.DisabledScannerNote}
	}
	tested := seed.TestedVersions["nuclei"]
	if !dast.NucleiInstalled() {
		return check{"Seeders", "nuclei", "missing", "running targets only: install nuclei " + tested + " and its templates (nuclei -ut) to run its templates against a target"}
	}
	switch got := dast.NucleiVersion(ctx); {
	case got == "":
		return check{"Seeders", "nuclei", "warn", "running targets only: installed, but its version could not be read; Spackle is tested with " + tested}
	case got != tested:
		return check{"Seeders", "nuclei", "warn", fmt.Sprintf("running targets only: version %s; Spackle is tested with %s, and another version may report results it cannot read", got, tested)}
	default:
		return check{"Seeders", "nuclei", "ok", "running targets only: version " + got}
	}
}

// scannerVersionCheck reports the installed version of an external
// scanner, with a warning when it is not the version the adapter is tested
// against: a release that renames a flag or a field makes the adapter read
// nothing from it.
func scannerVersionCheck(ctx context.Context, s seed.Seeder) (status, note string) {
	tested := seed.TestedVersions[s.Name()]
	v, ok := s.(seed.Versioner)
	if !ok {
		return "ok", "installed"
	}
	got := v.Version(ctx)
	switch {
	case got == "":
		return "warn", fmt.Sprintf("installed, but its version could not be read; Spackle is tested with %s", tested)
	case tested != "" && got != tested:
		return "warn", fmt.Sprintf("version %s; Spackle is tested with %s, and another version may report results it cannot read", got, tested)
	}
	return "ok", "version " + got
}
