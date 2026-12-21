package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync"

	"github.com/TMHSDigital/spackle/internal/cli"
)

// The desktop app reaches the Spackle core through the CLI's own entry
// point, run in this process with --json: every screen gets exactly the
// validation, scope gate, budget and consent checks the command line has,
// and the result in the documented spackle.cli/v1 shape. No command line
// is built from text the frontend sends: each service names its command
// and passes the frontend's values only as the values of fixed flags.

// envelope is the spackle.cli/v1 document a --json run prints.
type envelope struct {
	Command  string          `json:"command"`
	ExitCode int             `json:"exit_code"`
	Result   json.RawMessage `json:"result"`
	Error    *struct {
		Code    string `json:"code"`
		Message string `json:"message"`
	} `json:"error"`
}

// cliMu serializes commands that are not scans. The CLI reads the working
// directory and the environment, which a running command must not see
// change under it.
var cliMu sync.Mutex

// runCLI runs one CLI command with --json and returns its result. A
// command that failed returns its error message.
func runCLI(ctx context.Context, args ...string) (json.RawMessage, error) {
	cliMu.Lock()
	defer cliMu.Unlock()
	return runCLIUnlocked(ctx, nil, args...)
}

// runCLIUnlocked is runCLI for a caller that holds no lock, such as a scan,
// which runs for minutes and streams its events to events.
func runCLIUnlocked(ctx context.Context, events io.Writer, args ...string) (json.RawMessage, error) {
	var out, errb bytes.Buffer
	full := append([]string{"--json"}, args...)
	stdout := io.Writer(&out)
	if events != nil {
		// With --events the event stream goes to standard output and the
		// machine document is not printed.
		full = args
		stdout = events
	}
	code := cli.MainContext(ctx, full, strings.NewReader(""), stdout, &errb)
	if events != nil {
		if code == cli.ExitUsage || code == cli.ExitError {
			return nil, errors.New(lastLine(errb.String()))
		}
		return nil, nil
	}
	var env envelope
	if err := json.Unmarshal(out.Bytes(), &env); err != nil {
		return nil, fmt.Errorf("spackle %s printed no result: %s", args[0], lastLine(errb.String()))
	}
	if env.Error != nil {
		return env.Result, errors.New(env.Error.Message)
	}
	return env.Result, nil
}

// lastLine is the last non-empty line of a command's standard error, which
// is where it says why it stopped.
func lastLine(s string) string {
	lines := strings.Split(strings.TrimSpace(s), "\n")
	for i := len(lines) - 1; i >= 0; i-- {
		if l := strings.TrimSpace(lines[i]); l != "" {
			return l
		}
	}
	return "it stopped without saying why"
}

// decode reads a command's result into v.
func decode[T any](raw json.RawMessage, err error) (T, error) {
	var v T
	if err != nil {
		return v, err
	}
	if len(raw) == 0 || string(raw) == "null" {
		return v, nil
	}
	if jerr := json.Unmarshal(raw, &v); jerr != nil {
		return v, fmt.Errorf("the result could not be read: %w", jerr)
	}
	return v, nil
}
