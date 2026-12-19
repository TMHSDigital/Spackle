package cli

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"testing"

	"github.com/TMHSDigital/spackle/internal/config"
	"github.com/TMHSDigital/spackle/internal/engine"
	"github.com/TMHSDigital/spackle/internal/ledger"
	"github.com/TMHSDigital/spackle/internal/schematest"

	"github.com/TMHSDigital/spackle/internal/mailtest"
)

// loadSchema reads one published schema from docs/schema.
func loadSchema(t *testing.T, name string) map[string]any { return schematest.Load(t, name) }

func validate(schema map[string]any, v any, path string) []string {
	return schematest.Validate(schema, v, path)
}

// machineOut is a decoded --json document.
type machineOut struct {
	Schema   string
	Command  string
	ExitCode int `json:"exit_code"`
	Result   any
	Error    *struct{ Code, Message string }
}

// runJSON runs a command with --json and checks what every command owes:
// standard output is one JSON document that fits the envelope schema, and
// its exit code is the process's.
func runJSON(t *testing.T, args ...string) (machineOut, string) {
	t.Helper()
	code, stdout, stderr := run(append(args, "--json")...)
	var raw any
	dec := json.NewDecoder(strings.NewReader(stdout))
	if err := dec.Decode(&raw); err != nil {
		t.Fatalf("spackle %s --json: standard output is not JSON: %v\n%s\nstderr: %s", strings.Join(args, " "), err, stdout, stderr)
	}
	if dec.More() {
		t.Fatalf("spackle %s --json: more than one document on standard output:\n%s", strings.Join(args, " "), stdout)
	}
	if errs := validate(loadSchema(t, "envelope"), raw, "$"); len(errs) > 0 {
		t.Fatalf("spackle %s --json does not fit envelope.schema.json:\n%s\n%s", strings.Join(args, " "), strings.Join(errs, "\n"), stdout)
	}
	var doc machineOut
	if err := json.Unmarshal([]byte(stdout), &doc); err != nil {
		t.Fatal(err)
	}
	if doc.ExitCode != code {
		t.Errorf("spackle %s --json: exit_code %d in the document, process exit %d", strings.Join(args, " "), doc.ExitCode, code)
	}
	if (doc.Error != nil) != (code == ExitUsage || code == ExitError) {
		t.Errorf("spackle %s --json: exit %d with error %v: an error object goes with exit 2 and 3 only", strings.Join(args, " "), code, doc.Error)
	}
	return doc, stderr
}

func TestJSONOnEveryCommand(t *testing.T) {
	// The breach lookup below must be refused for want of a key, never
	// sent to the real service with one from the developer's environment.
	t.Setenv("HIBP_API_KEY", "")
	cfg, stateDir := stateConfig(t, "none")
	mailJunk := mailTestFixture(t, stateDir)
	target := plantedTarget(t, criticalFlaw)
	baselineFile := filepath.Join(t.TempDir(), "baseline.json")
	benchOut := t.TempDir()
	corpus := filepath.Join("..", "..", "bench", "corpus")
	authorization := filepath.Join(t.TempDir(), "sow.pdf")
	if err := os.WriteFile(authorization, []byte("signed"), 0o600); err != nil {
		t.Fatal(err)
	}

	// In order: the later commands read the run the scan stores.
	cases := []struct {
		args    []string
		command string // as the document names it
		schema  string
		exit    int
	}{
		{[]string{"version"}, "version", "version", ExitOK},
		{[]string{"--version"}, "version", "version", ExitOK},
		{[]string{"help"}, "help", "help", ExitOK},
		{[]string{"completion", "bash"}, "completion", "completion", ExitOK},
		{[]string{"config", "--config", cfg}, "config", "config", ExitOK},
		{[]string{"scan", target, "--config", cfg, "--offline", "--dry-run"}, "scan", "scan-dry-run", ExitOK},
		{[]string{"scan", target, "--config", cfg, "--offline"}, "scan", "scan", ExitFindings},
		{[]string{"scan", target, "--config", cfg, "--offline", "--fail-on", "never", "--format", "markdown"}, "scan", "scan", ExitOK},
		{[]string{"engagement", "new", "acme", "--client", "Acme", "--authorization", authorization, "--dir", target, "--config", cfg}, "engagement new", "engagement", ExitOK},
		{[]string{"scan", target, "--config", cfg, "--offline", "--engagement", "acme"}, "scan", "scan", ExitFindings},
		{[]string{"engagement", "list", "--config", cfg}, "engagement list", "engagement-list", ExitOK},
		{[]string{"engagement", "show", "acme", "--config", cfg}, "engagement show", "engagement-report", ExitOK},
		{[]string{"engagement", "report", "acme", "--config", cfg}, "engagement report", "engagement-report", ExitOK},
		{[]string{"engagement", "close", "acme", "--config", cfg}, "engagement close", "engagement-close", ExitOK},
		{[]string{"report", "latest", "--config", cfg}, "report", "scan", ExitOK},
		{[]string{"scorecard", "latest", "--config", cfg}, "scorecard", "scorecard", ExitOK},
		{[]string{"scorecard", "--questionnaire"}, "scorecard", "scorecard-questionnaire", ExitOK},
		{[]string{"exposure", "dmarc", filepath.Join("..", "exposure", "testdata", "dmarc")}, "exposure dmarc", "exposure-dmarc", ExitOK},
		{[]string{"exposure", "lookalikes", "example.gov"}, "exposure lookalikes", "exposure-lookalikes", ExitOK},
		{[]string{"ad", "review", filepath.Join("..", "ad", "testdata", "bloodhound")}, "ad review", "ad-review", ExitOK},
		{[]string{"ad", "passwords", filepath.Join("..", "pwaudit", "testdata", "sample.txt"), "--config", cfg, "--authorized-by", "Pat Example", "--authorization-date", "2026-01-01", "--domain", "corp.example.test"}, "ad passwords", "ad-passwords", ExitOK},
		{[]string{"mailtest", "results", "0a1b2c3d", "--config", cfg, "--junk", mailJunk}, "mailtest results", "mailtest-results", ExitOK},
		{[]string{"m365", "hunt", filepath.Join("..", "m365", "testdata", "hunt")}, "m365 hunt", "m365-hunt", ExitOK},
		{[]string{"m365", "scuba", filepath.Join("..", "m365", "testdata", "ScubaResults-2.0.0.json"), "--config", cfg}, "m365 scuba", "scan", ExitFindings},
		{[]string{"report", "latest", "--config", cfg, "--format", "sarif"}, "report", "scan", ExitOK},
		{[]string{"runs", "--config", cfg}, "runs", "runs", ExitOK},
		{[]string{"runs", "compare", "latest", "latest", "--config", cfg}, "runs compare", "runs-compare", ExitOK},
		{[]string{"runs", "verify", "latest", "--config", cfg}, "runs verify", "runs-verify", ExitOK},
		{[]string{"runs", "prune", "--keep", "50", "--config", cfg}, "runs prune", "runs-prune", ExitOK},
		{[]string{"baseline", "latest", "--config", cfg, "--out", baselineFile}, "baseline", "baseline", ExitOK},
		{[]string{"baseline", "latest", "--config", cfg, "--out", "-"}, "baseline", "baseline", ExitOK},
		{[]string{"rules"}, "rules", "rules", ExitOK},
		{[]string{"doctor", "--config", cfg, "--offline"}, "doctor", "doctor", ExitOK},
		{[]string{"intel", "--config", cfg}, "intel", "intel", ExitOK},
		{[]string{"intel", "status", "--config", cfg}, "intel status", "intel", ExitOK},
		{[]string{"bench", "--table", "--out", filepath.Join("..", "..", "bench", "results")}, "bench", "bench", ExitOK},
		{[]string{"bench", "--config", cfg, "--offline", "--corpus", corpus, "--out", benchOut}, "bench", "bench", ExitOK},
		// Last: it deletes the runs.
		{[]string{"runs", "prune", "--keep", "0", "--yes", "--config", cfg}, "runs prune", "runs-prune", ExitOK},
	}
	covered := map[string]bool{}
	for _, tc := range cases {
		if tc.args[0] == "bench" && tc.args[1] != "--table" && testing.Short() {
			continue // scans the whole corpus
		}
		name := strings.Join(tc.args[:min(len(tc.args), 2)], " ")
		doc, stderr := runJSON(t, tc.args...)
		covered[tc.command] = true
		covered[strings.Fields(tc.command)[0]] = true
		if doc.ExitCode != tc.exit {
			t.Errorf("%s: exit %d, want %d\nstderr: %s", name, doc.ExitCode, tc.exit, stderr)
			continue
		}
		if doc.Command != tc.command || doc.Schema != MachineSchema {
			t.Errorf("%s: command %q schema %q, want %q and %q", name, doc.Command, doc.Schema, tc.command, MachineSchema)
		}
		if errs := validate(loadSchema(t, tc.schema), doc.Result, "$.result"); len(errs) > 0 {
			t.Errorf("%s: the result does not fit %s.schema.json:\n%s", name, tc.schema, strings.Join(errs, "\n"))
		}
	}
	if left := runDirs(t, stateDir); len(left) != 0 {
		t.Errorf("runs prune --keep 0 --yes --json left %d run(s)", len(left))
	}

	// These need a model or a container runtime to produce a result, and
	// the server is not a command with a result. Each must still answer
	// with a document.
	for _, args := range [][]string{
		{"verify", "latest", "--config", cfg},
		{"debug", target, "--test", "TestX", "--config", cfg, "--offline"},
		{"intel", "update", "--config", cfg, "--offline"},
		{"exposure", "breaches", "example.gov", "--breaches", "--config", cfg},
		{"recon", "example.gov", "--offline", "--config", cfg},
		{"scope", "add"},
		{"mailtest", "send", "--config", cfg},
		{"mcp"},
	} {
		doc, _ := runJSON(t, args...)
		covered[args[0]] = true
		covered[commandName(args)] = true
		if doc.ExitCode != ExitUsage || doc.Result != nil || doc.Error == nil || doc.Error.Code != "usage" || !strings.HasPrefix(doc.Error.Message, "spackle "+args[0]) {
			t.Errorf("%s: exit %d result %v error %+v, want a refusal with its reason", args[0], doc.ExitCode, doc.Result, doc.Error)
		}
	}

	// A command or subcommand added later must be added here too.
	for _, c := range commands() {
		if !covered[c.name] {
			t.Errorf("command %q has no --json test: add it to this test and its result to docs/schema", c.name)
		}
		for _, sub := range subcommands[c.name] {
			if !covered[c.name+" "+sub] {
				t.Errorf("subcommand %q has no --json test: add it to this test and its result to docs/schema", c.name+" "+sub)
			}
		}
	}
}

// Every published schema is used by a test, so none can rot unnoticed.
func TestEverySchemaIsValidJSON(t *testing.T) {
	files, err := filepath.Glob(filepath.Join(schematest.Dir(t), "*.schema.json"))
	if err != nil || len(files) == 0 {
		t.Fatalf("no schemas in %s: %v", schematest.Dir(t), err)
	}
	for _, f := range files {
		name := strings.TrimSuffix(filepath.Base(f), ".schema.json")
		s := loadSchema(t, name)
		if id, _ := s["$id"].(string); !strings.HasSuffix(id, "/"+name+".schema.json") {
			t.Errorf("%s: $id %q does not name the file", name, id)
		}
		// Validating null exercises every keyword the validator must know.
		for _, e := range validate(s, nil, "$") {
			if strings.Contains(e, "not known to this validator") {
				t.Errorf("%s: %s", name, e)
			}
		}
	}
}

func TestJSONErrors(t *testing.T) {
	cfg, _ := stateConfig(t, "none")
	for name, tc := range map[string]struct {
		args []string
		exit int
		want string
	}{
		"no command":      {nil, ExitUsage, "no command was given"},
		"unknown command": {[]string{"frobnicate"}, ExitUsage, `unknown command "frobnicate"`},
		"unknown flag":    {[]string{"scan", "--frobnicate"}, ExitUsage, "flag provided but not defined"},
		"no stored run":   {[]string{"report", "latest", "--config", cfg}, ExitUsage, "no runs found"},
		"bad run id":      {[]string{"runs", "verify", "--config", cfg}, ExitUsage, "spackle runs verify:"},
		"prune unasked":   {[]string{"runs", "prune", "--config", cfg}, ExitUsage, "--keep"},
	} {
		t.Run(name, func(t *testing.T) {
			doc, _ := runJSON(t, tc.args...)
			if doc.ExitCode != tc.exit || doc.Result != nil || doc.Error == nil || !strings.Contains(doc.Error.Message, tc.want) {
				t.Errorf("exit %d result %v error %+v, want exit %d and an error with %q", doc.ExitCode, doc.Result, doc.Error, tc.exit, tc.want)
			}
		})
	}
}

// With --json a report that would be printed is not: the formats asked for
// are still written to --out, and standard output is the one document.
func TestJSONScanStillWritesTheFormatsAskedFor(t *testing.T) {
	cfg, _ := stateConfig(t, "none")
	target := plantedTarget(t, criticalFlaw)
	out := filepath.Join(t.TempDir(), "reports")
	doc, stderr := runJSON(t, "scan", target, "--config", cfg, "--offline", "--fail-on", "never", "--format", "terminal,markdown,sarif", "--out", out)
	if doc.ExitCode != ExitOK {
		t.Fatalf("exit %d: %s", doc.ExitCode, stderr)
	}
	for _, name := range []string{"report.md", "report.sarif"} {
		if _, err := os.Stat(filepath.Join(out, name)); err != nil {
			t.Errorf("%s was not written to --out: %v", name, err)
		}
	}
	findings, _ := doc.Result.(map[string]any)["findings"].([]any)
	if len(findings) != 1 {
		t.Errorf("the result holds %d findings, want 1", len(findings))
	}
}

func TestSplitGlobal(t *testing.T) {
	rest, asJSON, noInput := splitGlobal([]string{"scan", "--json", ".", "--no-input", "--fail-on", "never"})
	if !asJSON || !noInput || strings.Join(rest, " ") != "scan . --fail-on never" {
		t.Errorf("rest=%q json=%v noInput=%v", rest, asJSON, noInput)
	}
	// After "--" nothing is a flag: a path may be named --json.
	// The boolean forms of a flag work too; a value that is not a boolean
	// is left for the command's flag set to report.
	rest, asJSON, noInput = splitGlobal([]string{"scan", "--json=true", "--json=false", "-no-input=1", "--json=maybe"})
	if asJSON || !noInput || len(rest) != 2 || rest[1] != "--json=maybe" {
		t.Fatalf("rest %q json %v no-input %v", rest, asJSON, noInput)
	}
	rest, asJSON, noInput = splitGlobal([]string{"scan", "--", "--json", "--no-input"})
	if asJSON || noInput || strings.Join(rest, " ") != "scan -- --json --no-input" {
		t.Errorf("after --: rest=%q json=%v noInput=%v", rest, asJSON, noInput)
	}
	if got := commandName([]string{"runs", "compare", "a", "b"}); got != "runs compare" {
		t.Errorf("commandName = %q", got)
	}
	if got := commandName([]string{"runs", "--config", "x"}); got != "runs" {
		t.Errorf("commandName = %q", got)
	}
}

func TestErrRecorderMessage(t *testing.T) {
	var sink bytes.Buffer
	r := &errRecorder{w: &sink}
	fmt.Fprint(r, "Mapping the target\nspackle: spackle.toml was found\nSeeding\nspackle scan: the target is \x1b[31mnot readable.\nCheck the path.\n")
	if got, want := r.message(), "spackle scan: the target is \\x1b[31mnot readable.\nCheck the path."; got != want {
		t.Errorf("message = %q, want %q", got, want)
	}
	if !strings.Contains(sink.String(), "Mapping the target") {
		t.Error("standard error was not passed through")
	}
}

func TestEventsNDJSON(t *testing.T) {
	cfg, stateDir := stateConfig(t, "none")
	target := plantedTarget(t, criticalFlaw)
	code, stdout, stderr := run("scan", target, "--config", cfg, "--offline", "--events", "ndjson")
	if code != ExitFindings {
		t.Fatalf("exit %d: %s", code, stderr)
	}
	lines := strings.Split(strings.TrimRight(stdout, "\n"), "\n")
	if len(lines) < 3 {
		t.Fatalf("event stream has %d lines:\n%s", len(lines), stdout)
	}
	eventSchema, summarySchema := loadSchema(t, "event"), loadSchema(t, "summary-event")
	var types []string
	for i, line := range lines {
		var ev map[string]any
		if err := json.Unmarshal([]byte(line), &ev); err != nil {
			t.Fatalf("line %d is not JSON: %v\n%s", i+1, err, line)
		}
		if errs := validate(eventSchema, ev, "$"); len(errs) > 0 {
			t.Errorf("line %d does not fit event.schema.json: %s", i+1, strings.Join(errs, "; "))
		}
		types = append(types, ev["type"].(string))
		if i < len(lines)-1 && ev["seq"] != float64(i+1) {
			t.Errorf("line %d has seq %v: events must come in ledger order", i+1, ev["seq"])
		}
	}
	if types[0] != ledger.TypeRunStart || types[len(types)-2] != ledger.TypeRunEnd || types[len(types)-1] != SummaryEventType {
		t.Errorf("event types = %v", types)
	}
	for _, want := range []string{ledger.TypeMap, ledger.TypeSeeder, ledger.TypeLead, ledger.TypeFinding} {
		if !slices.Contains(types, want) {
			t.Errorf("the stream has no %s event: %v", want, types)
		}
	}

	// Every line before the summary is the ledger's own line.
	runDir := onlyRunDir(t, stateDir)
	stored, err := os.ReadFile(filepath.Join(runDir, ledger.FileName))
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(lines[:len(lines)-1], "\n") + "\n"; got != string(stored) {
		t.Errorf("the stream differs from the ledger:\nstream:\n%s\nledger:\n%s", got, stored)
	}

	var summary struct {
		Data struct {
			Command  string
			ExitCode int    `json:"exit_code"`
			RunID    string `json:"run_id"`
			Outcome  string
			Findings int
			Counts   map[string]int
		}
	}
	last := lines[len(lines)-1]
	var raw any
	if err := json.Unmarshal([]byte(last), &raw); err != nil {
		t.Fatal(err)
	}
	if errs := validate(summarySchema, raw, "$"); len(errs) > 0 {
		t.Errorf("the last line does not fit summary-event.schema.json: %s", strings.Join(errs, "; "))
	}
	if err := json.Unmarshal([]byte(last), &summary); err != nil {
		t.Fatal(err)
	}
	d := summary.Data
	if d.Command != "scan" || d.ExitCode != ExitFindings || d.RunID != filepath.Base(runDir) || d.Outcome != ledger.OutcomeCompleted || d.Findings != 1 || d.Counts["critical"] != 1 || d.Counts["open"] != 1 {
		t.Errorf("summary = %+v", d)
	}
	// The report is not on standard output, and the terminal report is not lost.
	if strings.Contains(stdout, "SPK-") && !strings.Contains(stdout, `"type"`) {
		t.Error("a report was printed into the event stream")
	}
}

func TestEventsRefusalsEndWithASummary(t *testing.T) {
	cfg, _ := stateConfig(t, "none")
	target := plantedTarget(t, criticalFlaw)
	if code, _, stderr := run("scan", target, "--config", cfg, "--offline", "--fail-on", "never"); code != ExitOK {
		t.Fatalf("scan: exit %d: %s", code, stderr)
	}

	// verify is refused (no runtime): one line, the summary, with the reason.
	code, stdout, _ := run("verify", "latest", "--config", cfg, "--events", "ndjson")
	lines := strings.Split(strings.TrimRight(stdout, "\n"), "\n")
	var last struct {
		Type string
		Data struct {
			Command  string
			ExitCode int `json:"exit_code"`
			Error    string
		}
	}
	if err := json.Unmarshal([]byte(lines[len(lines)-1]), &last); err != nil {
		t.Fatalf("%v: %s", err, stdout)
	}
	if code != ExitUsage || len(lines) != 1 || last.Type != SummaryEventType || last.Data.Command != "verify" || last.Data.ExitCode != ExitUsage || !strings.HasPrefix(last.Data.Error, "spackle verify:") {
		t.Errorf("exit %d, stream:\n%s", code, stdout)
	}

	for name, tc := range map[string]struct {
		args []string
		want string
	}{
		"unknown format": {[]string{"scan", target, "--config", cfg, "--events", "xml"}, "the one format is ndjson"},
		"with json":      {[]string{"scan", target, "--config", cfg, "--events", "ndjson", "--json"}, "both write to standard output"},
		"format json":    {[]string{"scan", target, "--config", cfg, "--events", "ndjson", "--format", "json"}, "both write to standard output"},
		"dry run":        {[]string{"scan", target, "--config", cfg, "--events", "ndjson", "--dry-run"}, "--dry-run"},
		"verify json":    {[]string{"verify", "latest", "--config", cfg, "--events", "ndjson", "--format", "json"}, "both write to standard output"},
	} {
		t.Run(name, func(t *testing.T) {
			code, _, stderr := run(tc.args...)
			if code != ExitUsage || !strings.Contains(stderr, tc.want) {
				t.Errorf("exit %d, want %d with %q: %s", code, ExitUsage, tc.want, stderr)
			}
		})
	}
}

// mustNotRead fails the test when a command reads standard input.
type mustNotRead struct{ t *testing.T }

func (r mustNotRead) Read([]byte) (int, error) {
	r.t.Error("the command read standard input although it may not ask")
	return 0, io.EOF
}

func TestNoInputNeverPrompts(t *testing.T) {
	// A terminal is attached and would answer yes to everything.
	old := isTerminal
	t.Cleanup(func() { isTerminal = old })
	isTerminal = func(io.Reader) bool { return true }

	cfg, stateDir := stateConfig(t, "none")
	target := plantedTarget(t, criticalFlaw)
	if code, _, stderr := run("scan", target, "--config", cfg, "--offline", "--fail-on", "never"); code != ExitOK {
		t.Fatalf("scan: exit %d: %s", code, stderr)
	}
	exec := func(stdin io.Reader, args ...string) (int, string, string) {
		var out, errb bytes.Buffer
		code := Main(args, stdin, &out, &errb)
		return code, out.String(), errb.String()
	}

	for _, flag := range []string{"--no-input", "--json"} {
		// runs prune would ask "Delete them?".
		code, _, stderr := exec(mustNotRead{t}, "runs", "prune", "--keep", "0", "--config", cfg, flag)
		if code != ExitUsage || !strings.Contains(stderr, "pass --yes") || strings.Contains(stderr, "[y/N]") {
			t.Errorf("runs prune %s: exit %d, want %d and no question: %s", flag, code, ExitUsage, stderr)
		}
		if len(runDirs(t, stateDir)) != 1 {
			t.Fatalf("runs prune %s deleted a run without --yes", flag)
		}
		// A running target with no scope would ask for the host to be typed.
		code, _, stderr = exec(mustNotRead{t}, "scan", "http://127.0.0.1:9/", "--config", cfg, "--offline", flag)
		if code != ExitUsage || strings.Contains(stderr, "Type ") {
			t.Errorf("scan <url> %s: exit %d, want %d and no question: %s", flag, code, ExitUsage, stderr)
		}
	}

	// The cost question of a paid run is not asked either.
	var errb bytes.Buffer
	for _, env := range []Env{
		{Stdin: mustNotRead{t}, Stderr: &errb, NoInput: true},
		{Stdin: mustNotRead{t}, Stderr: &errb, NoInput: true, JSON: true},
	} {
		errb.Reset()
		if confirmer(env, false)(engine.Estimate{}) {
			t.Error("a paid run was confirmed without a question")
		}
		if !strings.Contains(errb.String(), "Pass --yes") || strings.Contains(errb.String(), "[y/N]") {
			t.Errorf("the refusal does not say what to do: %s", errb.String())
		}
		if benchConfirm(Env{Stdin: mustNotRead{t}, Stderr: io.Discard, NoInput: true}, config.Default(), 1, 1, false) {
			t.Error("a paid benchmark was confirmed without a question")
		}
	}

	// With the terminal and no flag, the question is asked: the flag is
	// what turned it off.
	code, _, stderr := exec(strings.NewReader("n\n"), "runs", "prune", "--keep", "0", "--config", cfg)
	if code != ExitOK || !strings.Contains(stderr, "[y/N]") {
		t.Errorf("runs prune on a terminal: exit %d: %s", code, stderr)
	}
}

func TestHelpNamesTheSharedFlags(t *testing.T) {
	_, out, _ := run("help")
	if !strings.Contains(out, "--json") || !strings.Contains(out, "--no-input") {
		t.Errorf("help does not name --json and --no-input:\n%s", out)
	}
	names := []string{}
	for _, c := range commands() {
		names = append(names, c.name)
	}
	sort.Strings(names)
	for _, name := range names {
		if name == "version" {
			continue // takes no flags of its own and has no help page
		}
		_, stderr, _ := run(name, "--help")
		if !strings.Contains(stderr, "--json") || !strings.Contains(stderr, "--no-input") {
			t.Errorf("spackle %s --help does not list --json and --no-input", name)
		}
	}
}

// mailTestFixture writes the manifest of a sent mail filter test into the
// state directory, and a junk folder export holding one of its messages.
func mailTestFixture(t *testing.T, stateDir string) string {
	t.Helper()
	m := mailtest.Manifest{TestID: "0a1b2c3d", Recipient: "filter-test@client.example", Relay: "127.0.0.1:25"}
	for _, test := range mailtest.Tests {
		m.Messages = append(m.Messages, mailtest.Sent{Test: test.ID, Title: test.Title, Marker: mailtest.Marker("0a1b2c3d", test.ID), Accepted: true})
	}
	dir := filepath.Join(stateDir, "mailtests", "0a1b2c3d")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(m)
	if err := os.WriteFile(filepath.Join(dir, "manifest.json"), b, 0o600); err != nil {
		t.Fatal(err)
	}
	junk := t.TempDir()
	if err := os.WriteFile(filepath.Join(junk, "1.eml"), []byte("X-Spackle-Test: "+mailtest.Marker("0a1b2c3d", "control")+"\r\n\r\nx\r\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return junk
}

// A --format that is not text or json is refused with --json as it is
// without, before --json replaces it (#312).
func TestJSONDoesNotHideABadFormat(t *testing.T) {
	cfg, _ := stateConfig(t, "none")
	for _, args := range [][]string{
		{"runs", "--config", cfg},
		{"runs", "compare", "a", "b", "--config", cfg},
		{"runs", "verify", "latest", "--config", cfg},
		{"rules"},
		{"doctor", "--config", cfg, "--offline"},
		{"verify", "latest", "--config", cfg},
	} {
		args = append(args, "--format", "xml")
		if code, _, stderr := run(args...); code != ExitUsage || !strings.Contains(stderr, `"xml"`) {
			t.Errorf("%v: exit %d, want %d\nstderr: %s", args, code, ExitUsage, stderr)
		}
		doc, _ := runJSON(t, args...)
		if doc.ExitCode != ExitUsage || doc.Error == nil || !strings.Contains(doc.Error.Message, `"xml"`) {
			t.Errorf("%v --json: exit %d error %+v, want a refusal of the format", args, doc.ExitCode, doc.Error)
		}
	}
}
