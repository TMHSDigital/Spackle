package cli

import (
	"bytes"
	"flag"
	"strings"
	"testing"
)

func run(args ...string) (code int, stdout, stderr string) {
	var out, errb bytes.Buffer
	code = Main(args, strings.NewReader(""), &out, &errb)
	return code, out.String(), errb.String()
}

func TestHelpLeadsWithAuthorizedUse(t *testing.T) {
	code, out, _ := run("help")
	if code != ExitOK {
		t.Fatalf("exit = %d, want %d", code, ExitOK)
	}
	notice := strings.Index(out, "systems you own or have written permission to test")
	cmds := strings.Index(out, "Commands:")
	if notice < 0 || cmds < 0 || notice > cmds {
		t.Fatalf("authorized-use notice must come before the command list:\n%s", out)
	}
}

func TestHelpListsEveryCommand(t *testing.T) {
	_, out, _ := run("--help")
	for _, name := range []string{"scan", "debug", "verify", "report", "doctor", "mcp", "version"} {
		if !strings.Contains(out, "\n  "+name) {
			t.Errorf("help does not list %q", name)
		}
	}
}

// A command with subcommands names each of them in the top-level help, so
// none can only be found by reading the code.
func TestHelpNamesEverySubcommand(t *testing.T) {
	for name, subs := range map[string][]string{
		"ad":       {"review", "passwords"},
		"mailtest": {"send", "results"},
		"runs":     {"prune", "compare", "verify"},
	} {
		for _, c := range commands() {
			if c.name != name {
				continue
			}
			for _, sub := range subs {
				if !strings.Contains(c.args, sub) {
					t.Errorf("help shows %q for %s, which leaves out %s", c.args, name, sub)
				}
			}
		}
	}
}

func TestNoArgsIsUsageError(t *testing.T) {
	code, out, errOut := run()
	if code != ExitUsage || out != "" || !strings.Contains(errOut, "Usage:") {
		t.Fatalf("code=%d stdout=%q stderr=%q", code, out, errOut)
	}
}

func TestUnknownCommandSaysWhatToDo(t *testing.T) {
	code, _, errOut := run("frobnicate")
	if code != ExitUsage || !strings.Contains(errOut, `unknown command "frobnicate"`) || !strings.Contains(errOut, "spackle help") {
		t.Fatalf("code=%d stderr=%q", code, errOut)
	}
}

func TestVersion(t *testing.T) {
	code, out, _ := run("version")
	if code != ExitOK || !strings.HasPrefix(out, "spackle ") {
		t.Fatalf("code=%d out=%q", code, out)
	}
}

func TestParseInterleaved(t *testing.T) {
	fs := flag.NewFlagSet("t", flag.ContinueOnError)
	format := fs.String("format", "", "")
	yes := fs.Bool("yes", false, "")
	pos, err := parseInterleaved(fs, []string{"--yes", "./my app", "--format", "json", "extra"})
	if err != nil {
		t.Fatal(err)
	}
	if !*yes || *format != "json" || len(pos) != 2 || pos[0] != "./my app" || pos[1] != "extra" {
		t.Fatalf("yes=%v format=%q pos=%q", *yes, *format, pos)
	}
}

// "spackle help <command>" shows that command's help, help that was asked
// for goes to standard output while usage after a bad flag goes to standard
// error, and version refuses flags and arguments (#314).
func TestHelpAndVersionLikeOtherCommands(t *testing.T) {
	for _, args := range [][]string{{"help", "scan"}, {"scan", "--help"}, {"scan", "-h"}} {
		code, stdout, stderr := run(args...)
		if code != ExitOK || stderr != "" || !strings.Contains(stdout, "spackle scan [flags]") {
			t.Errorf("%v: exit %d, stdout %.80q, stderr %q", args, code, stdout, stderr)
		}
	}
	if code, stdout, _ := run("help", "m365", "scuba"); code != ExitOK || !strings.Contains(stdout, "spackle m365 scuba [flags]") {
		t.Errorf("help m365 scuba: exit %d, stdout %.200q", code, stdout)
	}
	if code, _, stderr := run("help", "nosuch"); code != ExitUsage || !strings.Contains(stderr, `unknown command "nosuch"`) {
		t.Errorf("help nosuch: exit %d, stderr %q", code, stderr)
	}
	code, stdout, stderr := run("scan", "--bogus")
	if code != ExitUsage || stdout != "" || !strings.Contains(stderr, "-bogus") || !strings.Contains(stderr, "spackle scan [flags]") {
		t.Errorf("scan --bogus: exit %d, stdout %.80q, stderr %.200q", code, stdout, stderr)
	}
	for _, args := range [][]string{{"version", "--bogus"}, {"version", "extra"}} {
		if code, stdout, _ := run(args...); code != ExitUsage || strings.Contains(stdout, "commit") {
			t.Errorf("%v: exit %d, stdout %q, want a usage error", args, code, stdout)
		}
	}
	if code, stdout, _ := run("version"); code != ExitOK || !strings.Contains(stdout, "commit") {
		t.Errorf("version: exit %d, stdout %q", code, stdout)
	}
	// Under --json the document stays alone on standard output.
	doc, stderr := runJSON(t, "help", "scan")
	if doc.ExitCode != ExitOK || !strings.Contains(stderr, "spackle scan [flags]") {
		t.Errorf("help scan --json: exit %d, stderr %.80q", doc.ExitCode, stderr)
	}
}
