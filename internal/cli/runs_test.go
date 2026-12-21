package cli

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// scanOnce stores one deterministic run in a fresh state directory and
// returns the config file that names it.
func runsFixture(t *testing.T, scans int) (cfg, state string) {
	t.Helper()
	dir := t.TempDir()
	state = filepath.Join(dir, "state")
	cfg = filepath.Join(dir, "spackle.toml")
	body := "state_dir = " + "'" + state + "'" + "\n[sandbox]\nruntime = \"none\"\n"
	if err := os.WriteFile(cfg, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(dir, "app")
	if err := os.MkdirAll(target, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(target, "app.py"), []byte("x = 1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < scans; i++ {
		var out, errb bytes.Buffer
		if code := Main([]string{"scan", target, "--config", cfg, "--fail-on", "never"}, strings.NewReader(""), &out, &errb); code != ExitOK {
			t.Fatalf("scan exited %d: %s", code, errb.String())
		}
	}
	return cfg, state
}

func runsIn(t *testing.T, state string) []string {
	t.Helper()
	entries, err := os.ReadDir(filepath.Join(state, "runs"))
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, e := range entries {
		names = append(names, e.Name())
	}
	return names
}

func TestRunsListsStoredRuns(t *testing.T) {
	cfg, state := runsFixture(t, 2)
	names := runsIn(t, state)
	if len(names) != 2 {
		t.Fatalf("stored runs = %v", names)
	}
	var out, errb bytes.Buffer
	if code := Main([]string{"runs", "--config", cfg}, strings.NewReader(""), &out, &errb); code != ExitOK {
		t.Fatalf("exit %d: %s", code, errb.String())
	}
	for _, n := range names {
		if !strings.Contains(out.String(), n) {
			t.Errorf("the list does not name run %s:\n%s", n, out.String())
		}
	}
	// A deterministic run calls no model, so its cost is known and zero.
	if !strings.Contains(out.String(), "2 run(s)") || !strings.Contains(out.String(), "completed") || !strings.Contains(out.String(), "$0.0000") {
		t.Errorf("list = %s", out.String())
	}
	out.Reset()
	if code := Main([]string{"runs", "--config", cfg, "--format", "json"}, strings.NewReader(""), &out, &errb); code != ExitOK {
		t.Fatalf("exit %d: %s", code, errb.String())
	}
	var got struct {
		Runs []struct {
			RunID     string   `json:"run_id"`
			Outcome   string   `json:"outcome"`
			CostUSD   *float64 `json:"cost_usd"`
			CostKnown bool     `json:"cost_known"`
		} `json:"runs"`
	}
	if err := json.Unmarshal(out.Bytes(), &got); err != nil || len(got.Runs) != 2 || got.Runs[0].RunID < got.Runs[1].RunID {
		t.Fatalf("json = %s (%v); want two runs, newest first", out.String(), err)
	}
	if r := got.Runs[0]; !r.CostKnown || r.CostUSD == nil || *r.CostUSD != 0 {
		t.Errorf("run cost = %v (known %v), want a known zero", r.CostUSD, r.CostKnown)
	}
}

func TestRunsPrune(t *testing.T) {
	cfg, state := runsFixture(t, 3)
	names := runsIn(t, state)
	oldest := names[0]
	// The oldest run has a clone and a fix worktree in the state directory.
	for _, extra := range []string{"clones", "worktrees"} {
		if err := os.MkdirAll(filepath.Join(state, extra, oldest, "sub"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	var out, errb bytes.Buffer
	// Without a rule, and without consent, nothing is deleted.
	if code := Main([]string{"runs", "prune", "--config", cfg}, strings.NewReader(""), &out, &errb); code != ExitUsage {
		t.Fatalf("prune with no rule exited %d", code)
	}
	if code := Main([]string{"runs", "prune", "--config", cfg, "--keep", "1"}, strings.NewReader("y\n"), &out, &errb); code != ExitUsage {
		t.Fatalf("prune without --yes and without a terminal exited %d", code)
	}
	if got := runsIn(t, state); len(got) != 3 {
		t.Fatalf("runs were deleted without consent: %v", got)
	}
	if code := Main([]string{"runs", "prune", "--config", cfg, "--keep", "1", "extra"}, strings.NewReader(""), &out, &errb); code != ExitUsage {
		t.Fatalf("prune with a name exited %d", code)
	}
	out.Reset()
	if code := Main([]string{"runs", "prune", "--config", cfg, "--keep", "1", "--yes"}, strings.NewReader(""), &out, &errb); code != ExitOK {
		t.Fatalf("prune exited %d: %s", code, errb.String())
	}
	left := runsIn(t, state)
	if len(left) != 1 || left[0] != names[2] {
		t.Fatalf("left = %v, want only the newest run %s", left, names[2])
	}
	for _, extra := range []string{"clones", "worktrees"} {
		if _, err := os.Stat(filepath.Join(state, extra, oldest)); err == nil {
			t.Errorf("the %s of the pruned run were left behind", extra)
		}
	}
	if !strings.Contains(out.String(), "Deleted 2 run(s)") {
		t.Errorf("output = %s", out.String())
	}
	// Nothing selected: nothing to do, and that is not an error.
	out.Reset()
	if code := Main([]string{"runs", "prune", "--config", cfg, "--older-than", "30d", "--yes"}, strings.NewReader(""), &out, &errb); code != ExitOK || !strings.Contains(out.String(), "Nothing to delete") {
		t.Fatalf("exit %d, output %s", code, out.String())
	}
	if code := Main([]string{"runs", "prune", "--config", cfg, "--older-than", "soon"}, strings.NewReader(""), &out, &errb); code != ExitUsage {
		t.Fatalf("a bad age exited %d", code)
	}
	// A day count too large for a duration would wrap to a cutoff in the
	// future and select every run: it is refused, and nothing is deleted.
	if code := Main([]string{"runs", "prune", "--config", cfg, "--older-than", "200000d", "--yes"}, strings.NewReader(""), &out, &errb); code != ExitUsage {
		t.Fatalf("an overflowing day count exited %d", code)
	}
	if got := runsIn(t, state); len(got) != 1 {
		t.Fatalf("an overflowing day count deleted runs: %v left", got)
	}
}

func TestParseAgeBounds(t *testing.T) {
	if _, err := parseAge("106751d"); err != nil {
		t.Errorf("the largest day count that fits was refused: %v", err)
	}
	for _, s := range []string{"106752d", "200000d", "999999d"} {
		if _, err := parseAge(s); err == nil {
			t.Errorf("parseAge(%q) was accepted", s)
		}
	}
}

func TestRunsCompare(t *testing.T) {
	cfg, state := runsFixture(t, 0)
	target := filepath.Join(filepath.Dir(cfg), "app")
	scan := func() {
		t.Helper()
		var out, errb bytes.Buffer
		if code := Main([]string{"scan", target, "--config", cfg, "--fail-on", "never"}, strings.NewReader(""), &out, &errb); code != ExitOK {
			t.Fatalf("scan exited %d: %s", code, errb.String())
		}
	}
	write := func(name, content string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(target, name), []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	// Older run: one flaw in a.py. Newer run: that flaw is gone, another
	// stays, and a new one appears in c.py.
	write("a.py", "import subprocess\n\ndef run(cmd):\n    return subprocess.run(\"sh -c \" + cmd, shell=True)\n")
	write("b.py", "import hashlib\n\ndef digest(pw):\n    return hashlib.md5(pw.encode()).hexdigest()\n")
	scan()
	first := runsIn(t, state)
	write("a.py", "def run(cmd):\n    return None\n")
	write("c.py", "import yaml\n\ndef load(f):\n    return yaml.load(f)\n")
	scan()
	both := runsIn(t, state)
	if len(both) != 2 {
		t.Fatalf("runs = %v", both)
	}
	// Two runs started in the same second do not sort by time, so the
	// newer run is the one that was not there after the first scan.
	names := []string{first[0], both[0]}
	if both[0] == first[0] {
		names[1] = both[1]
	}
	var out, errb bytes.Buffer
	if code := Main([]string{"runs", "compare", names[0], names[1], "--config", cfg, "--format", "json"}, strings.NewReader(""), &out, &errb); code != ExitOK {
		t.Fatalf("exit %d: %s", code, errb.String())
	}
	var got struct {
		Older, Newer string
		New          []struct{ Location string }
		Gone         []struct{ Location string }
		StillPresent []struct{ Location string } `json:"still_present"`
	}
	if err := json.Unmarshal(out.Bytes(), &got); err != nil {
		t.Fatalf("%v: %s", err, out.String())
	}
	where := func(rows []struct{ Location string }) string {
		var files []string
		for _, r := range rows {
			files = append(files, strings.SplitN(r.Location, ":", 2)[0])
		}
		return strings.Join(files, ",")
	}
	if got.Older != names[0] || got.Newer != names[1] || where(got.New) != "c.py" || where(got.Gone) != "a.py" || where(got.StillPresent) != "b.py" {
		t.Fatalf("new=%q gone=%q still=%q\n%s", where(got.New), where(got.Gone), where(got.StillPresent), out.String())
	}
	out.Reset()
	if code := Main([]string{"runs", "compare", names[0], names[1], "--config", cfg}, strings.NewReader(""), &out, &errb); code != ExitOK || !strings.Contains(out.String(), "New: 1") || !strings.Contains(out.String(), "Gone (fixed): 1") || !strings.Contains(out.String(), "Still present: 1") {
		t.Fatalf("exit %d: %s", code, out.String())
	}
	if code := Main([]string{"runs", "compare", names[0], "--config", cfg}, strings.NewReader(""), &out, &errb); code != ExitUsage {
		t.Fatalf("one run id exited %d", code)
	}

	// --fail-on fails the comparison on a new finding only. Without it the
	// exit code is 0, as checked above, whatever the config's fail_on says.
	for _, c := range []struct {
		older, newer string
		want         int
	}{{names[0], names[1], ExitFindings}, {names[1], names[1], ExitOK}} {
		for _, format := range []string{"text", "json"} {
			code := Main([]string{"runs", "compare", c.older, c.newer, "--config", cfg, "--fail-on", "low", "--format", format}, strings.NewReader(""), &out, &errb)
			if code != c.want {
				t.Fatalf("compare %s %s --fail-on low --format %s exited %d, want %d", c.older, c.newer, format, code, c.want)
			}
		}
	}

	// Text from the target never reaches the terminal as control bytes. A
	// stored title and target are given an escape sequence that would
	// retitle the terminal.
	newer := filepath.Join(state, "runs", names[1])
	inject := func(file, key string) {
		t.Helper()
		p := filepath.Join(newer, file)
		b, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		s := string(b)
		for _, sep := range []string{`":"`, `": "`} {
			s = strings.ReplaceAll(s, `"`+key+sep, `"`+key+sep+`\u001b]0;pwned\u0007`)
		}
		if s == string(b) {
			t.Fatalf("%s has no %q to change", file, key)
		}
		if err := os.WriteFile(p, []byte(s), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	inject("ledger.jsonl", "title")
	inject("ledger.jsonl", "target")
	inject("summary.json", "target")
	for _, args := range [][]string{{"runs", "compare", names[0], names[1]}, {"runs"}} {
		out.Reset()
		if code := Main(append(args, "--config", cfg), strings.NewReader(""), &out, &errb); code != ExitOK {
			t.Fatalf("%v exited %d: %s", args, code, errb.String())
		}
		if strings.ContainsAny(out.String(), "\x1b\x07") || !strings.Contains(out.String(), "pwned") {
			t.Fatalf("%v printed control bytes or lost the text: %q", args, out.String())
		}
	}
}

// The prune help shows no internal default for --keep and describes --yes
// for deleting, and a negative count is a usage error.
func TestRunsPruneHelpAndKeepValue(t *testing.T) {
	var out, errb strings.Builder
	Main([]string{"runs", "prune", "--help"}, strings.NewReader(""), &out, &errb)
	help := out.String() + errb.String()
	if strings.Contains(help, "default -1") || !strings.Contains(help, "delete the runs listed without asking") {
		t.Fatalf("help = %s", help)
	}
	if code := Main([]string{"runs", "prune", "--keep", "-1"}, strings.NewReader(""), &out, &errb); code != ExitUsage {
		t.Fatalf("--keep -1 exit = %d, want usage", code)
	}
}

// spackle runs reads a run's stored summary while it is current, instead of
// decoding the whole ledger of every run.
func TestRunsUsesTheStoredSummary(t *testing.T) {
	cfg, runDir := scanOnce(t, "none")
	path := filepath.Join(runDir, "summary.json")
	var sum map[string]any
	if err := json.Unmarshal(mustRead(t, path), &sum); err != nil {
		t.Fatal(err)
	}
	// A marker only the summary holds; the ledger is unchanged, so the
	// summary is still current.
	sum["target"] = "from-the-summary"
	b, _ := json.Marshal(sum)
	if err := os.WriteFile(path, b, 0o600); err != nil {
		t.Fatal(err)
	}
	var out, errb strings.Builder
	if code := Main([]string{"runs", "--config", cfg, "--format", "json"}, strings.NewReader(""), &out, &errb); code != ExitOK {
		t.Fatalf("exit %d: %s", code, errb.String())
	}
	if !strings.Contains(out.String(), "from-the-summary") {
		t.Fatalf("runs did not use the stored summary: %s", out.String())
	}
}
