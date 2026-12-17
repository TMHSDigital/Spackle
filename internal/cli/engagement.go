package cli

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/TMHSDigital/spackle/internal/config"
	"github.com/TMHSDigital/spackle/internal/engagement"
	"github.com/TMHSDigital/spackle/internal/engine"
	"github.com/TMHSDigital/spackle/internal/report"
	"github.com/TMHSDigital/spackle/internal/target"
)

// engagementNow is the clock of the engagement commands; tests replace it.
var engagementNow = time.Now

const engagementSummary = "Group the scans of one client checkup under one authorization and produce one report.\n" +
	"\"spackle engagement new <name>\" creates one; \"spackle scan <target> --engagement <name>\" scans within its\n" +
	"scope and adds the run to it; \"report\" merges the findings of its runs; \"close\" records the final state.\n" +
	"Subcommands: new, list, show, report, close. Each has --help."

func runEngagement(env Env, args []string) int {
	if len(args) > 0 {
		switch args[0] {
		case "new":
			return runEngagementNew(env, args[1:])
		case "list":
			return runEngagementList(env, args[1:])
		case "show":
			return runEngagementReport(env, "show", args[1:])
		case "report":
			return runEngagementReport(env, "report", args[1:])
		case "close":
			return runEngagementClose(env, args[1:])
		}
	}
	fs := newFlagSet(env, "engagement", "<new|list|show|report|close>", engagementSummary)
	pos, err := parseInterleaved(fs, args)
	if err != nil {
		return flagExit(err)
	}
	if len(pos) > 0 {
		fmt.Fprintf(env.Stderr, "spackle engagement: unknown subcommand %q: use new, list, show, report or close.\n", pos[0])
	} else {
		fmt.Fprintln(env.Stderr, "spackle engagement: name a subcommand: new, list, show, report or close.")
	}
	return ExitUsage
}

func runEngagementNew(env Env, args []string) int {
	fs := newFlagSet(env, "engagement new", "<name>", "Create an engagement in the state directory. Its name is 1 to 63 lowercase letters, digits, dots,\ndashes and underscores. The authorization document's SHA-256 is recorded, and the scope file is copied,\nso neither can be changed afterwards without it showing.")
	var g globalFlags
	g.registerGroups(fs, flagsConfig)
	client := fs.String("client", "", "the client's `name` (required)")
	var contacts, dirs listFlag
	fs.Var(&contacts, "contact", "a client `contact`, such as a name and email; may be repeated")
	start := fs.String("start", "", "first `date` of the work, YYYY-MM-DD")
	end := fs.String("end", "", "last `date` of the work, YYYY-MM-DD")
	auth := fs.String("authorization", "", "`file` of the signed document that permits the work (required)")
	fs.Var(&dirs, "dir", "a `directory` whose code may be scanned for the engagement; may be repeated")
	scope := fs.String("scope-file", "", "scope `file` (as for scan --authorize) with the hosts of the running targets")
	pos, err := parseInterleaved(fs, args)
	if err != nil {
		return flagExit(err)
	}
	if len(pos) != 1 {
		fmt.Fprintln(env.Stderr, "spackle engagement new: name the engagement, for example \"spackle engagement new acme-2027-q1 --client Acme --authorization sow.pdf --dir ./app\".")
		return ExitUsage
	}
	cfg, err := g.load(env.Stderr)
	if err != nil {
		fmt.Fprintf(env.Stderr, "spackle engagement new: %v\n", err)
		return ExitUsage
	}
	e, err := engagement.New(cfg.StateDir, engagement.NewOptions{Name: pos[0], Client: *client, Contacts: contacts, Start: *start, End: *end,
		Authorization: *auth, Directories: dirs, ScopeFile: *scope}, engagementNow())
	if err != nil {
		fmt.Fprintf(env.Stderr, "spackle engagement new: %v\n", err)
		return ExitUsage
	}
	ignoreState(env, cfg)
	fmt.Fprintf(env.human(), "Created engagement %s in %s.\nScan for it with: spackle scan <target> --engagement %s\n", e.Name, filepath.ToSlash(e.Folder()), e.Name)
	env.setResult(struct {
		Engagement engagement.Engagement `json:"engagement"`
	}{e})
	return ExitOK
}

func runEngagementList(env Env, args []string) int {
	fs := newFlagSet(env, "engagement list", "", "List the engagements of the state directory.")
	var g globalFlags
	g.registerGroups(fs, flagsConfig)
	pos, err := parseInterleaved(fs, args)
	if err != nil {
		return flagExit(err)
	}
	if len(pos) > 0 {
		fmt.Fprintf(env.Stderr, "spackle engagement list: unexpected argument %q\n", pos[0])
		return ExitUsage
	}
	cfg, err := g.load(env.Stderr)
	if err != nil {
		fmt.Fprintf(env.Stderr, "spackle engagement list: %v\n", err)
		return ExitUsage
	}
	list, errs := engagement.List(cfg.StateDir)
	for _, e := range errs {
		fmt.Fprintf(env.Stderr, "spackle engagement list: %v\n", e)
	}
	if list == nil {
		list = []engagement.Engagement{}
	}
	env.setResult(struct {
		Engagements []engagement.Engagement `json:"engagements"`
	}{list})
	if len(list) == 0 {
		fmt.Fprintln(env.human(), "No engagements yet. \"spackle engagement new <name>\" creates one.")
		return ExitOK
	}
	tw := tabwriter.NewWriter(env.human(), 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "NAME\tCLIENT\tDATES\tSTATE")
	for _, e := range list {
		state := "open"
		if e.Closed {
			state = "closed " + e.ClosedAt.UTC().Format(time.DateOnly)
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\n", e.Name, report.CleanText(e.Client), strings.TrimSpace(e.Start+" "+e.End), state)
	}
	_ = tw.Flush()
	return ExitOK
}

// buildEngagement loads an engagement and merges its runs.
func buildEngagement(cfg config.Config, name string) (engagement.Engagement, engagement.Report, error) {
	e, err := engagement.Load(cfg.StateDir, name)
	if err != nil {
		return e, engagement.Report{}, err
	}
	load := func(id string) (report.Run, error) {
		if strings.ContainsAny(id, `/\`) || strings.Contains(id, "..") {
			return report.Run{}, errors.New("not a run id")
		}
		return report.Load(filepath.Join(engine.RunsDir(cfg.StateDir), id))
	}
	rep, err := engagement.Build(e, cfg.StateDir, load, engagementNow())
	return e, rep, err
}

func runEngagementReport(env Env, sub string, args []string) int {
	summary := "Write the engagement report: the client, dates, authorization and scope, the runs, every finding\nmerged across them with its status (open, retest-pending, fixed, accepted), and the write-up of each\nclass from the library (" + filepath.ToSlash(filepath.Join("<state_dir>", "library")) + ", overridden by the engagement's own library folder)."
	if sub == "show" {
		summary = "Show an engagement: its scope, its runs and how many findings are in each status."
	}
	fs := newFlagSet(env, "engagement "+sub, "<name>", summary)
	var g globalFlags
	g.registerGroups(fs, flagsConfig)
	format, out := new(string), new(string)
	if sub == "report" {
		format = fs.String("format", "markdown", "report `format`: markdown or json")
		out = fs.String("out", "", "`file` to write the report to instead of standard output")
	}
	pos, err := parseInterleaved(fs, args)
	if err != nil {
		return flagExit(err)
	}
	if len(pos) != 1 {
		fmt.Fprintf(env.Stderr, "spackle engagement %s: name one engagement.\n", sub)
		return ExitUsage
	}
	if sub == "report" && *format != "markdown" && *format != "json" {
		fmt.Fprintf(env.Stderr, "spackle engagement report: --format %q is not markdown or json\n", *format)
		return ExitUsage
	}
	cfg, err := g.load(env.Stderr)
	if err != nil {
		fmt.Fprintf(env.Stderr, "spackle engagement %s: %v\n", sub, err)
		return ExitUsage
	}
	e, rep, err := buildEngagement(cfg, pos[0])
	if err != nil {
		fmt.Fprintf(env.Stderr, "spackle engagement %s: %v\n", sub, err)
		if errors.Is(err, engagement.ErrNotFound) {
			return ExitUsage
		}
		return ExitError
	}
	env.setResult(rep)
	if rep.AuthorizationCheck != "matches" {
		fmt.Fprintf(env.Stderr, "Warning: the authorization document of engagement %s %s since the engagement was created (%s).\n", e.Name,
			map[string]string{"changed": "has changed", "missing": "cannot be read"}[rep.AuthorizationCheck], e.Authorization.File)
	}
	if sub == "show" {
		w := env.human()
		fmt.Fprintf(w, "Engagement %s for %s", e.Name, report.CleanText(e.Client))
		if e.Closed {
			fmt.Fprintf(w, ", closed %s", e.ClosedAt.UTC().Format(time.DateOnly))
		}
		fmt.Fprintf(w, "\nScope: %d director(ies), %d host(s). Runs: %d. Findings: %s.\n", len(e.Directories), len(e.Hosts), len(rep.Runs), rep.StatusLine())
		for _, r := range rep.Runs {
			if r.Error != "" {
				fmt.Fprintf(w, "  %s  cannot be read: %s\n", r.RunID, report.CleanText(r.Error))
				continue
			}
			fmt.Fprintf(w, "  %s  %-4s %s  %d finding(s)\n", r.RunID, r.Kind, report.CleanText(r.Target), r.Findings)
		}
		return ExitOK
	}
	var body []byte
	if *format == "json" {
		if body, err = json.MarshalIndent(rep, "", "  "); err != nil {
			fmt.Fprintf(env.Stderr, "spackle engagement report: %v\n", err)
			return ExitError
		}
		body = append(body, '\n')
	} else {
		body = []byte(engagement.Markdown(rep))
	}
	if *out != "" {
		if err := os.WriteFile(*out, body, 0o600); err != nil {
			fmt.Fprintf(env.Stderr, "spackle engagement report: %v\n", err)
			return ExitError
		}
		fmt.Fprintf(env.human(), "Wrote the report of engagement %s to %s: %d run(s), %s.\n", e.Name, filepath.ToSlash(*out), len(rep.Runs), rep.StatusLine())
		return ExitOK
	}
	if !env.JSON {
		_, _ = env.Stdout.Write(body)
	}
	return ExitOK
}

func runEngagementClose(env Env, args []string) int {
	fs := newFlagSet(env, "engagement close", "<name>", "Close an engagement: record the final status of every finding in closeout.json in its folder.\nNo scan can be added to a closed engagement; its report can still be written.")
	var g globalFlags
	g.registerGroups(fs, flagsConfig)
	pos, err := parseInterleaved(fs, args)
	if err != nil {
		return flagExit(err)
	}
	if len(pos) != 1 {
		fmt.Fprintln(env.Stderr, "spackle engagement close: name one engagement.")
		return ExitUsage
	}
	cfg, err := g.load(env.Stderr)
	if err != nil {
		fmt.Fprintf(env.Stderr, "spackle engagement close: %v\n", err)
		return ExitUsage
	}
	e, rep, err := buildEngagement(cfg, pos[0])
	if err != nil {
		fmt.Fprintf(env.Stderr, "spackle engagement close: %v\n", err)
		if errors.Is(err, engagement.ErrNotFound) {
			return ExitUsage
		}
		return ExitError
	}
	c, err := e.Close(rep, engagementNow())
	if err != nil {
		fmt.Fprintf(env.Stderr, "spackle engagement close: %v\n", err)
		return ExitUsage
	}
	fmt.Fprintf(env.human(), "Closed engagement %s: %d run(s), %s. The final state is in %s.\n", e.Name, len(c.Runs), rep.StatusLine(), filepath.ToSlash(filepath.Join(e.Folder(), "closeout.json")))
	env.setResult(c)
	return ExitOK
}

// engagementScope checks a scan's target against the engagement it is made
// for, and returns the engagement and the scope file to use for a running
// target. The engagement's scope replaces every other: --authorize and the
// config's [scope] are not used. A running target is probed only within the
// engagement's dates; a directory scan sends nothing to the client, so
// outside them it is only warned about on warn.
func engagementScope(cfg *config.Config, name, tgt, authorize string, now time.Time, warn io.Writer) (engagement.Engagement, string, error) {
	e, err := engagement.Load(cfg.StateDir, name)
	if err != nil {
		return e, "", err
	}
	if e.Closed {
		return e, "", fmt.Errorf("engagement %q was closed on %s: start a new engagement for further work", e.Name, e.ClosedAt.UTC().Format(time.DateOnly))
	}
	if authorize != "" {
		return e, "", fmt.Errorf("--authorize cannot be combined with --engagement: the scope of engagement %q applies, and a scan for it cannot use another", e.Name)
	}
	t, err := target.Classify(tgt)
	if err != nil {
		return e, "", err
	}
	switch t.Kind {
	case target.KindPath:
		if err := e.CheckDirectory(tgt); err != nil {
			return e, "", err
		}
		if why := e.OutsideWindow(now); why != "" {
			fmt.Fprintf(warn, "Warning: %s. The directory is scanned, since that sends nothing to the client.\n", why)
		}
		return e, "", nil
	case target.KindURL:
		if e.ScopeFile() == "" {
			return e, "", fmt.Errorf("engagement %q has no running targets in its scope: it was created without --scope-file", e.Name)
		}
		if why := e.OutsideWindow(now); why != "" {
			return e, "", fmt.Errorf("%s, and its running targets are probed only within its dates (--start and --end of engagement new)", why)
		}
		cfg.Scope = config.Scope{}
		return e, e.ScopeFile(), nil
	}
	if t.Kind == target.KindImage {
		return e, "", fmt.Errorf("a container image cannot be scanned for engagement %q: engagements hold directories and running targets. Scan it with spackle scan %s", e.Name, t.Display)
	}
	if t.Kind == target.KindNet {
		return e, "", fmt.Errorf("a network range cannot be scanned for engagement %q yet: engagements hold directories and running targets", e.Name)
	}
	return e, "", fmt.Errorf("a git URL cannot be scanned for engagement %q: clone it into one of the engagement's directories and scan that directory", e.Name)
}
