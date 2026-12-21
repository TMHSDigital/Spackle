package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"github.com/TMHSDigital/spackle/internal/textx"
	"io"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/TMHSDigital/spackle/internal/report"
)

// MachineSchema names the version of the document --json prints. It changes
// only when a field is removed or changes meaning; new fields do not change
// it. The JSON Schemas are in docs/schema.
const MachineSchema = "spackle.cli/v1"

// machineDoc is what a command prints on standard output with --json: one
// JSON document and nothing else.
type machineDoc struct {
	Schema  string `json:"schema"`
	Command string `json:"command"`
	// ExitCode is the code the process exits with.
	ExitCode int `json:"exit_code"`
	// Result is what the command produced, in the form of that command, or
	// null when it produced nothing (it was refused, or it failed).
	Result json.RawMessage `json:"result"`
	// Error says why the command exited with 2 or 3, or is null.
	Error *machineError `json:"error"`
}

type machineError struct {
	// Code is a stable word for the kind of failure, for a program to
	// branch on: "usage" (exit 2: the command did not run, for a bad flag,
	// a bad configuration, a refused target or a question it could not
	// ask), "not_ready" (doctor found a required check failing; its result
	// is still there) and "failed" (exit 3: it ran and failed).
	Code    string `json:"code"`
	Message string `json:"message"`
}

// machine is where a command that has no JSON output of its own leaves its
// result for --json.
type machine struct {
	result any
	set    bool
}

// human is where a command writes text meant for a person: standard output,
// or standard error when standard output belongs to a program (--json, or
// the event stream of --events).
func (e Env) human() io.Writer {
	if e.JSON || e.Events {
		return e.Stderr
	}
	return e.Stdout
}

// setResult records what the command produced, for --json. Without --json
// it does nothing.
func (e Env) setResult(v any) {
	if e.m != nil {
		e.m.result, e.m.set = v, true
	}
}

// interactive reports whether the command may ask a question: there is a
// terminal to answer on and neither --no-input nor --json was given.
func (e Env) interactive() bool {
	return !e.NoInput && isTerminal(e.Stdin)
}

// splitGlobal takes the flags every command shares, --json and --no-input,
// out of the arguments. They are read here and not by each command's flag
// set so that they work in any position and with every subcommand. An
// argument after "--" is never a flag.
func splitGlobal(args []string) (rest []string, asJSON, noInput bool) {
	rest = make([]string, 0, len(args))
	for i, a := range args {
		if a == "--" {
			return append(rest, args[i:]...), asJSON, noInput
		}
		name, value, hasValue := strings.Cut(strings.TrimLeft(a, "-"), "=")
		dashes := len(a) - len(strings.TrimLeft(a, "-"))
		if (dashes == 1 || dashes == 2) && (name == "json" || name == "no-input") {
			on := true
			if hasValue {
				v, err := strconv.ParseBool(value)
				if err != nil {
					// Left for the command's flag set, which says what is wrong.
					rest = append(rest, a)
					continue
				}
				on = v
			}
			if name == "json" {
				asJSON = on
			} else {
				noInput = on
			}
			continue
		}
		rest = append(rest, a)
	}
	return rest, asJSON, noInput
}

// subcommands are the subcommands the --json document names along with
// their command. A new subcommand must be added here, and to the test that
// runs every command with --json.
var subcommands = map[string][]string{"runs": {"prune", "compare", "verify"}, "intel": {"update", "status"}, "engagement": {"new", "list", "show", "report", "close"},
	"exposure": {"dmarc", "lookalikes", "breaches"}, "scope": {"add"}, "ad": {"review", "passwords"}, "m365": {"hunt", "scuba"}, "mailtest": {"send", "results"}}

// textOrJSON checks a --format value of a command whose output is text or
// json, before --json replaces it with json, so the same arguments are
// refused with and without --json (#312).
func textOrJSON(env Env, cmd string, format *string) bool {
	if *format != "text" && *format != "json" {
		fmt.Fprintf(env.Stderr, "%s: unknown format %q: choose text or json\n", cmd, *format)
		return false
	}
	if env.JSON {
		*format = "json"
	}
	return true
}

// commandName is the command as the --json document names it: the command
// and, where it has them, the subcommand.
func commandName(args []string) string {
	if len(args) == 0 {
		return ""
	}
	name := args[0]
	switch name {
	case "-h", "--help":
		name = "help"
	case "-v", "--version":
		name = "version"
	}
	if len(args) > 1 {
		for _, s := range subcommands[name] {
			if args[1] == s {
				return name + " " + s
			}
		}
	}
	return name
}

// runMachine runs a command for --json. The command gets a buffer for
// standard output, so whatever it prints there is held back, and standard
// error as it is, recorded for the error message. Exactly one document is
// then written to the real standard output.
func runMachine(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer, run func(Env, []string) int) int {
	var out bytes.Buffer
	rec := &errRecorder{w: stderr}
	m := &machine{}
	env := Env{Stdin: stdin, Stdout: &out, Stderr: rec, JSON: true, NoInput: true, m: m, ctx: ctx}
	code := run(env, args)

	doc := machineDoc{Schema: MachineSchema, Command: commandName(args), ExitCode: code, Result: json.RawMessage("null")}
	switch printed := bytes.TrimSpace(out.Bytes()); {
	case m.set:
		if b, err := json.Marshal(m.result); err == nil {
			doc.Result = b
		}
	case len(printed) > 0 && json.Valid(printed):
		doc.Result = printed
	}
	if code == ExitUsage || code == ExitError {
		doc.Error = &machineError{Code: "failed", Message: rec.message()}
		if code == ExitUsage {
			doc.Error.Code = "usage"
			if doc.Command == "doctor" && m.set {
				doc.Error.Code = "not_ready"
			}
		}
	}
	enc := json.NewEncoder(stdout)
	enc.SetIndent("", "  ")
	if err := enc.Encode(doc); err != nil {
		fmt.Fprintf(stderr, "spackle: %v\n", err)
		return ExitError
	}
	return code
}

// errRecorder passes standard error through and keeps the end of it, so the
// reason a command failed can be put in a JSON document as well.
type errRecorder struct {
	mu  sync.Mutex
	w   io.Writer
	buf []byte
}

const errRecorderKeep = 16 << 10

func (r *errRecorder) Write(p []byte) (int, error) {
	r.mu.Lock()
	r.buf = append(r.buf, p...)
	if len(r.buf) > 2*errRecorderKeep {
		r.buf = append(r.buf[:0], r.buf[len(r.buf)-errRecorderKeep:]...)
	}
	r.mu.Unlock()
	return r.w.Write(p)
}

// message is the reason the command gave for stopping: what it wrote from
// its last "spackle ...:" line on. Commands start their errors that way;
// the progress lines before it are left out. Text from a target can be in
// it, so control characters are removed.
func (r *errRecorder) message() string {
	r.mu.Lock()
	text := strings.TrimSpace(strings.ReplaceAll(string(r.buf), "\r\n", "\n"))
	r.mu.Unlock()
	lines := strings.Split(text, "\n")
	start := -1
	for i, l := range lines {
		if strings.HasPrefix(l, "spackle ") || strings.HasPrefix(l, "spackle:") {
			start = i
		}
	}
	switch {
	case start >= 0:
		text = strings.Join(lines[start:], "\n")
	case len(lines) > 0:
		// The flag package reports a bad flag on one line and prints the
		// usage after it.
		text = lines[0]
	}
	const limit = 4 << 10
	text = textx.Cut(text, limit)
	return report.CleanText(strings.TrimSpace(text))
}

// eventsFormat is the one value --events takes.
const eventsFormat = "ndjson"

// eventStream is the state of --events on one command: the summary it
// writes as the last line.
type eventStream struct {
	command string
	out     io.Writer
	rec     *errRecorder
	// run is set once a run exists.
	run    *report.Run
	runDir string
}

// summaryEvent is the last line of an event stream. It is not a ledger
// event: it has no sequence number and is not part of the hash chain.
type summaryEvent struct {
	TS   time.Time   `json:"ts"`
	Type string      `json:"type"`
	Data summaryData `json:"data"`
}

type summaryData struct {
	Command  string `json:"command"`
	ExitCode int    `json:"exit_code"`
	// RunID, RunDir, Outcome, Findings and Counts are left out when the
	// command stopped before a run existed.
	RunID    string         `json:"run_id,omitempty"`
	RunDir   string         `json:"run_dir,omitempty"`
	Outcome  string         `json:"outcome,omitempty"`
	Findings *int           `json:"findings,omitempty"`
	Counts   map[string]int `json:"counts,omitempty"`
	// Error says why the command exited with 2 or 3.
	Error string `json:"error,omitempty"`
}

// SummaryEventType is the type of the last line of an event stream.
const SummaryEventType = "run.summary"

// startEvents checks --events and, when it is set, turns the command's
// standard output into the event stream: the returned Env sends text for
// people to standard error. The caller defers finish with its exit code.
func startEvents(env Env, command, value, format string) (Env, *eventStream, error) {
	if value == "" {
		return env, nil, nil
	}
	if value != eventsFormat {
		return env, nil, fmt.Errorf("--events %q is not a format: the one format is %s", value, eventsFormat)
	}
	if env.JSON {
		return env, nil, fmt.Errorf("--events and --json both write to standard output. Use --events for the stream, or --json for one document at the end")
	}
	if format == "json" {
		return env, nil, fmt.Errorf("--events and --format json both write to standard output. Leave --format out: the last event has the summary")
	}
	rec := &errRecorder{w: env.Stderr}
	s := &eventStream{command: command, out: env.Stdout, rec: rec}
	env.Stderr = rec
	env.Events = true
	return env, s, nil
}

// writer is where the engine writes the events, or nil without --events.
func (s *eventStream) writer() io.Writer {
	if s == nil {
		return nil
	}
	return s.out
}

// ran records the run the summary describes.
func (s *eventStream) ran(run report.Run, runDir string) {
	if s == nil {
		return
	}
	s.run, s.runDir = &run, runDir
}

// finish writes the summary line. It is safe on a nil stream.
func (s *eventStream) finish(code int) {
	if s == nil {
		return
	}
	d := summaryData{Command: s.command, ExitCode: code}
	if s.run != nil {
		n := len(s.run.Findings)
		c := s.run.Count()
		d.RunID, d.RunDir, d.Outcome, d.Findings = s.run.ID, s.runDir, s.run.Outcome, &n
		d.Counts = map[string]int{
			"critical": c.Critical, "high": c.High, "medium": c.Medium, "low": c.Low,
			"open": c.Open, "patch_available": c.PatchAvailable, "accepted": c.Accepted,
			"fixed": c.Fixed, "dismissed": c.Dismissed, "demonstrated": c.Demonstrated,
		}
	}
	if code == ExitUsage || code == ExitError {
		d.Error = s.rec.message()
	}
	line, err := json.Marshal(summaryEvent{TS: time.Now().UTC(), Type: SummaryEventType, Data: d})
	if err != nil {
		return
	}
	_, _ = s.out.Write(append(line, '\n'))
}
