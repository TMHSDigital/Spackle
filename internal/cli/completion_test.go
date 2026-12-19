package cli

import (
	"slices"
	"strings"
	"testing"
)

// The completion data comes from the commands themselves: names,
// subcommands, each command's flags as its help lists them, and the fixed
// values of some flags (#316).
func TestCompleteNextWords(t *testing.T) {
	t.Chdir(t.TempDir()) // no spackle.toml of the repository is read for run ids
	for _, tc := range []struct {
		before []string
		cur    string
		want   []string // must all be offered
		not    []string // must not be offered
	}{
		{nil, "sc", []string{"scan", "scope", "scorecard"}, []string{"report"}},
		{nil, "", []string{"completion", "help", "version"}, []string{"__complete", "bench"}},
		{[]string{"scan"}, "--fail-o", []string{"--fail-on", "--fail-on-confidence"}, []string{"--format"}},
		{[]string{"scan"}, "--js", []string{"--json"}, nil},
		{[]string{"scan", "--fail-on"}, "", []string{"critical", "kev", "never"}, nil},
		{[]string{"scan", "--fail-on-confidence"}, "d", []string{"demonstrated"}, []string{"high"}},
		{[]string{"scan", "--format"}, "sa", []string{"sarif"}, nil},
		{[]string{"runs", "compare", "--format"}, "", []string{"text", "json"}, []string{"sarif"}},
		{[]string{"runs"}, "", []string{"prune", "compare", "verify"}, nil},
		{[]string{"runs", "prune"}, "--k", []string{"--keep"}, nil},
		{[]string{"m365"}, "s", []string{"scuba"}, []string{"hunt"}},
		{[]string{"help"}, "ru", []string{"rules", "runs"}, nil},
		{[]string{"help", "runs"}, "", []string{"prune", "compare", "verify"}, nil},
		{[]string{"completion"}, "p", []string{"powershell"}, nil},
		{[]string{"report"}, "lat", []string{"latest"}, nil},
		// A flag with a free value (a path) offers nothing, so the shell
		// completes a file name.
		{[]string{"scan", "--config"}, "", nil, []string{"--config", "scan"}},
	} {
		got := complete(tc.before, tc.cur)
		for _, w := range tc.want {
			if !slices.Contains(got, w) {
				t.Errorf("%v %q: %v lacks %q", tc.before, tc.cur, got, w)
			}
		}
		for _, w := range tc.not {
			if slices.Contains(got, w) {
				t.Errorf("%v %q: %v offers %q", tc.before, tc.cur, got, w)
			}
		}
		for _, w := range got {
			if !strings.HasPrefix(w, tc.cur) {
				t.Errorf("%v %q: %q does not start with what was typed", tc.before, tc.cur, w)
			}
		}
	}
}

// spackle completion prints a script for each shell that calls the hidden
// __complete, and __complete answers in its one-word-per-line protocol.
func TestCompletionScripts(t *testing.T) {
	for _, shell := range []string{"bash", "zsh", "fish", "powershell"} {
		code, stdout, stderr := run("completion", shell)
		if code != ExitOK || stderr != "" || !strings.Contains(stdout, "spackle __complete \"=") {
			t.Errorf("%s: exit %d stderr %q script:\n%s", shell, code, stderr, stdout)
		}
	}
	if code, _, stderr := run("completion", "tcsh"); code != ExitUsage || !strings.Contains(stderr, "bash, fish, powershell, zsh") {
		t.Errorf("unknown shell: exit %d stderr %q", code, stderr)
	}
	if code, stdout, _ := run("__complete", "=--fail-on-c", "scan"); code != ExitOK || stdout != "--fail-on-confidence\n" {
		t.Errorf("__complete: exit %d stdout %q", code, stdout)
	}
	// Anything else is answered with nothing, never an error.
	if code, stdout, stderr := run("__complete", "no-marker"); code != ExitOK || stdout != "" || stderr != "" {
		t.Errorf("__complete without the marker: exit %d stdout %q stderr %q", code, stdout, stderr)
	}
}
