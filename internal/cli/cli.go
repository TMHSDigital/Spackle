// Package cli implements the spackle command line: subcommand dispatch,
// flag parsing, help text and exit codes.
package cli

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"slices"
	"sort"
	"strings"

	"github.com/TMHSDigital/spackle/internal/version"
)

// Exit codes. They are part of the CLI contract (see docs/ci.md).
const (
	ExitOK       = 0 // ran, nothing at or above the failure threshold
	ExitFindings = 1 // ran, findings at or above the failure threshold
	ExitUsage    = 2 // bad flags, bad config, or a refused target
	ExitError    = 3 // the run itself failed
)

// AuthorizedUse is shown at the top of help output and in the README.
const AuthorizedUse = "Authorized use only. Point Spackle at systems you own or have written permission to test."

// Env carries the process streams so commands are testable.
type Env struct {
	Stdin  io.Reader
	Stdout io.Writer
	Stderr io.Writer
	// JSON is set by --json: standard output carries one JSON document
	// (see machine.go) and text for people goes to standard error.
	JSON bool
	// Events is set by --events: standard output carries the event stream.
	Events bool
	// NoInput is set by --no-input and by --json: no command asks a
	// question, whatever standard input is.
	NoInput bool
	m       *machine
	// ctx is the context commands start from; nil means
	// context.Background(). MainContext sets it.
	ctx context.Context
}

// baseContext is the context a command starts from: the caller's, so a
// program that runs the CLI in process (the desktop app) can cancel a
// command the way an interrupt does.
func (e Env) baseContext() context.Context {
	if e.ctx == nil {
		return context.Background()
	}
	return e.ctx
}

// command is one subcommand.
type command struct {
	name    string
	args    string
	summary string
	run     func(env Env, args []string) int
}

func commands() []command {
	return []command{
		{"scan", "[target]", "Find, demonstrate, explain and fix flaws in a target", runScan},
		{"debug", "[path] --test <name> | --issue <file|text>", "Reproduce a failure, find the root cause, fix and verify", runDebug},
		{"verify", "[run-id]", "Retest a run's findings: re-run stored proofs and rescan with the rules that found them", runVerify},
		{"report", "[run-id]", "Render a stored run in any format", runReport},
		{"runs", "[prune|compare|verify]", "List stored runs, delete old ones, compare two, or check one was not edited", runRuns},
		{"engagement", "<new|list|show|report|close>", "Group the scans of one client checkup and write one merged report", runEngagement},
		{"baseline", "[run-id]", "Write a baseline file that accepts the findings of a stored run", runBaseline},
		{"ad", "review|passwords", "Review an Active Directory domain from exported files, or audit its password hashes", runAD},
		{"mailtest", "send|results", "Test a client's mail filter with harmless test messages to one recipient in scope", runMailTest},
		{"m365", "hunt|scuba", "Look for signs of an account takeover in Microsoft 365 logs, or import ScubaGear results", runM365},
		{"recon", "<domain>", "Map an organization's internet-facing assets under a domain the scope names", runRecon},
		{"scope", "add", "Add hosts you name from a recon inventory to a scope file", runScope},
		{"exposure", "<dmarc|lookalikes|breaches>", "Review an email domain: DMARC reports, lookalike domains, breached accounts", runExposure},
		{"scorecard", "[run-id]", "Score a run and a questionnaire against CISA's Cybersecurity Performance Goals", runScorecard},
		{"rules", "", "List the built-in rules that [scan] disable_rules can name", runRules},
		{"intel", "[update|status]", "Download or show the CISA KEV and EPSS data that ranks CVE findings", runIntel},
		{"doctor", "", "Check the sandbox runtime, scanners and model configuration", runDoctor},
		{"config", "", "Show the configuration a run would use and where each value came from", runConfig},
		{"mcp", "", "Serve Spackle tools over MCP on stdin and stdout", runMCP},
		{"version", "", "Print version information", runVersion},
		{"completion", "bash|zsh|fish|powershell", "Print a shell completion script", runCompletion},
	}
}

// Main runs the CLI and returns the process exit code.
func Main(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	return MainContext(context.Background(), args, stdin, stdout, stderr)
}

// MainContext is Main for a program that runs the CLI in process: the
// commands start from ctx, so cancelling it stops a running command as an
// interrupt would.
func MainContext(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	args, asJSON, noInput := splitGlobal(args)
	if asJSON {
		return runMachine(ctx, args, stdin, stdout, stderr, dispatch)
	}
	return dispatch(Env{Stdin: stdin, Stdout: stdout, Stderr: stderr, NoInput: noInput, ctx: ctx}, args)
}

// dispatch runs the command the arguments name.
func dispatch(env Env, args []string) int {
	stderr := env.Stderr
	if len(args) == 0 {
		usage(stderr)
		fmt.Fprintln(stderr, "spackle: no command was given.")
		return ExitUsage
	}
	switch args[0] {
	case "help":
		// "spackle help scan" is "spackle scan --help", as in git and go
		// (#314); a subcommand is passed on too.
		if len(args) > 1 && !strings.HasPrefix(args[1], "-") {
			return dispatch(env, append(slices.Clone(args[1:]), "--help"))
		}
		usage(env.human())
		env.setResult(helpResult())
		return ExitOK
	case "-h", "--help":
		usage(env.human())
		env.setResult(helpResult())
		return ExitOK
	case "-v", "--version":
		return runVersion(env, nil)
	}
	// bench is a maintainer tool reached through "make bench". It is kept
	// out of commands() so it does not appear in the user-facing help.
	if args[0] == "bench" {
		return runBench(env, args[1:])
	}
	// The completion scripts call this; it is not a command for people.
	if args[0] == completeCmd {
		return runComplete(env, args[1:])
	}
	for _, c := range commands() {
		if c.name == args[0] {
			return c.run(env, args[1:])
		}
	}
	fmt.Fprintf(stderr, "spackle: unknown command %q.\nRun \"spackle help\" to list commands.\n", args[0])
	return ExitUsage
}

func usage(w io.Writer) {
	fmt.Fprintf(w, "%s\n\n", AuthorizedUse)
	fmt.Fprintln(w, "Spackle finds real flaws, proves them, explains how they would be exploited, and fixes them.")
	fmt.Fprint(w, "\nUsage:\n  spackle <command> [flags] [arguments]\n\nCommands:\n")
	cmds := commands()
	width := 0
	for _, c := range cmds {
		if n := len(c.name); n > width {
			width = n
		}
	}
	for _, c := range cmds {
		fmt.Fprintf(w, "  %-*s  %s\n", width, c.name, c.summary)
	}
	fmt.Fprintln(w, "\nEvery command takes --json (one JSON document on standard output, text for people on standard\nerror, no questions asked) and --no-input (never ask a question; fail with exit code 2 instead).")
	fmt.Fprintln(w, "\nRun \"spackle help <command>\" (or \"spackle <command> --help\") for the flags of one command.")
	fmt.Fprintln(w, "Live hosts and URLs require an authorized scope: see \"spackle scan --help\".")
}

func runVersion(env Env, args []string) int {
	// version takes no flags and no arguments; anything else is a usage
	// error, as on every other command (#314).
	fs := newFlagSet(env, "version", "", "Print the version, commit and build date.")
	pos, err := parseInterleaved(fs, args)
	if err != nil {
		return flagExit(err)
	}
	if len(pos) > 0 {
		fmt.Fprintf(env.Stderr, "spackle version: unexpected argument %q\n", pos[0])
		return ExitUsage
	}
	fmt.Fprintf(env.human(), "spackle %s (commit %s, built %s)\n", version.Version, version.Commit, version.Date)
	env.setResult(struct {
		Version string `json:"version"`
		Commit  string `json:"commit"`
		Date    string `json:"date"`
	}{version.Version, version.Commit, version.Date})
	return ExitOK
}

// helpResult is what "spackle help --json" prints: the commands and the
// exit codes, so a program can find its way without reading prose.
func helpResult() any {
	type cmd struct {
		Name    string `json:"name"`
		Args    string `json:"args"`
		Summary string `json:"summary"`
	}
	type exit struct {
		Code    int    `json:"code"`
		Meaning string `json:"meaning"`
	}
	out := struct {
		Commands  []cmd  `json:"commands"`
		ExitCodes []exit `json:"exit_codes"`
	}{ExitCodes: []exit{
		{ExitOK, "ran, nothing at or above the failure threshold"},
		{ExitFindings, "ran, findings at or above the failure threshold"},
		{ExitUsage, "bad flags, bad configuration, a refused target, or a question that could not be asked"},
		{ExitError, "the run itself failed"},
	}}
	for _, c := range commands() {
		out.Commands = append(out.Commands, cmd{c.name, c.args, c.summary})
	}
	return out
}

// parseInterleaved parses flags that may appear before, between or after
// positional arguments, which the standard flag package does not allow.
func parseInterleaved(fs *flag.FlagSet, args []string) ([]string, error) {
	var positional []string
	for {
		if err := fs.Parse(args); err != nil {
			return nil, err
		}
		rest := fs.Args()
		if len(rest) == 0 {
			return positional, nil
		}
		positional = append(positional, rest[0])
		args = rest[1:]
	}
}

// newFlagSet builds a FlagSet whose help output leads with the
// authorized-use notice and lists flags in a stable order.
func newFlagSet(env Env, name, args, summary string) *flag.FlagSet {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	// The flag package prints a parse error to the output and then calls
	// Usage. Help that was asked for (no error before it) goes where the
	// command's text goes, standard output unless --json, so it can be
	// piped into a pager; usage after a bad flag stays on standard error
	// (#314).
	errOut := &watchWriter{w: env.Stderr}
	fs.SetOutput(errOut)
	fs.Usage = func() {
		w := env.Stderr
		if !errOut.wrote {
			w = env.human()
		}
		fmt.Fprintf(w, "%s\n\n%s\n\nUsage:\n  spackle %s %s\n\nFlags:\n", AuthorizedUse, summary, name, strings.TrimSpace("[flags] "+args))
		var lines []string
		fs.VisitAll(func(f *flag.Flag) {
			typ, usage := flag.UnquoteUsage(f)
			head := "  --" + f.Name
			if typ != "" {
				head += " " + typ
			}
			line := fmt.Sprintf("%-28s %s", head, usage)
			if f.DefValue != "" && f.DefValue != "false" && f.DefValue != "0" {
				line += fmt.Sprintf(" (default %s)", f.DefValue)
			}
			lines = append(lines, line)
		})
		// Read by Main for every command, before the command's own flags.
		lines = append(lines,
			fmt.Sprintf("%-28s %s", "  --json", "print one JSON document on standard output (schema "+MachineSchema+", see docs/schema); text for people goes to standard error and no question is asked"),
			fmt.Sprintf("%-28s %s", "  --no-input", "never ask a question: where one would be asked, stop with exit code 2"))
		sort.Strings(lines)
		fmt.Fprintln(w, strings.Join(lines, "\n"))
	}
	return fs
}

// watchWriter remembers whether anything was written through it.
type watchWriter struct {
	w     io.Writer
	wrote bool
}

func (ww *watchWriter) Write(p []byte) (int, error) {
	ww.wrote = true
	return ww.w.Write(p)
}

// flagExit maps a flag parsing error to an exit code. Asking for help is
// not an error.
func flagExit(err error) int {
	if errors.Is(err, flag.ErrHelp) {
		return ExitOK
	}
	return ExitUsage
}
