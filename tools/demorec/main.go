// Command demorec records real terminal sessions of spackle and renders them
// as an animated SVG terminal for the README and the project site. It never
// invents output: every line in the picture is a line a command printed, at
// the moment it printed it. Long waits (a model thinking, a sandbox starting)
// are shortened to keep the picture watchable, and the cast keeps the real
// times.
//
// Record one or more commands into a cast, one JSON object per line:
//
//	go run ./tools/demorec record -cast demo.cast -- spackle scan ./examples/demo-app
//	go run ./tools/demorec record -cast demo.cast -append -- spackle report latest
//
// Render the cast:
//
//	go run ./tools/demorec render -cast demo.cast -out docs/assets/demo-scan.svg
//
// With render -check nothing is written and the exit code is 1 when the SVG
// differs from what the cast gives.
package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"sync"
	"time"
)

// Event is one line of a cast: a typed command, or a line the command wrote
// to standard output or standard error, at T seconds after the session
// started.
type Event struct {
	T    float64 `json:"t"`
	Kind string  `json:"k"` // cmd, out or err
	Text string  `json:"s"`
}

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: demorec record|render [flags]")
		os.Exit(2)
	}
	var err error
	switch os.Args[1] {
	case "record":
		err = recordMain(os.Args[2:])
	case "render":
		err = renderMain(os.Args[2:])
	default:
		err = fmt.Errorf("unknown command %q: use record or render", os.Args[1])
	}
	if errors.Is(err, errStale) {
		fmt.Fprintln(os.Stderr, "demorec:", err)
		os.Exit(1)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "demorec:", err)
		os.Exit(2)
	}
}

var errStale = errors.New("the SVG is stale: render it again from the cast")

func recordMain(args []string) error {
	fs := flag.NewFlagSet("record", flag.ContinueOnError)
	cast := fs.String("cast", "", "cast file to write")
	appendTo := fs.Bool("append", false, "add to the cast instead of starting a new one")
	shown := fs.String("show", "", "the command line to show, when it differs from the one run (for example without a ./ prefix)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	cmdArgs := fs.Args()
	if *cast == "" || len(cmdArgs) == 0 {
		return errors.New("record needs -cast and a command after --")
	}
	var start float64
	if *appendTo {
		prev, err := readCast(*cast)
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		if n := len(prev); n > 0 {
			start = prev[n-1].T + 1.5
		}
	}
	display := *shown
	if display == "" {
		display = strings.Join(cmdArgs, " ")
	}
	events, err := record(cmdArgs, display, start, os.Stdout)
	flags := os.O_CREATE | os.O_WRONLY | os.O_TRUNC
	if *appendTo {
		flags = os.O_CREATE | os.O_WRONLY | os.O_APPEND
	}
	f, ferr := os.OpenFile(*cast, flags, 0o600)
	if ferr != nil {
		return ferr
	}
	werr := writeCast(f, events)
	if cerr := f.Close(); werr == nil {
		werr = cerr
	}
	if werr != nil {
		return werr
	}
	// A command that exits non-zero is still recorded: a scan that finds
	// flaws exits 1 by design.
	var exit *exec.ExitError
	if err != nil && !errors.As(err, &exit) {
		return err
	}
	return nil
}

// record runs the command and timestamps every line it prints. Output is
// echoed to echo as it arrives.
func record(args []string, display string, start float64, echo io.Writer) ([]Event, error) {
	cmd := exec.CommandContext(context.Background(), args[0], args[1:]...) //nolint:gosec // a tool run by hand with the command its user names
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	stderr, err := cmd.StderrPipe()
	if err != nil {
		return nil, err
	}
	began := time.Now()
	events := []Event{{T: start, Kind: "cmd", Text: display}}
	var mu sync.Mutex
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	var wg sync.WaitGroup
	read := func(r io.Reader, kind string) {
		defer wg.Done()
		sc := bufio.NewScanner(r)
		sc.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
		for sc.Scan() {
			line := stripANSI(sc.Text())
			mu.Lock()
			events = append(events, Event{T: start + 0.6 + time.Since(began).Seconds(), Kind: kind, Text: line})
			fmt.Fprintln(echo, line)
			mu.Unlock()
		}
	}
	wg.Add(2)
	go read(stdout, "out")
	go read(stderr, "err")
	wg.Wait()
	err = cmd.Wait()
	return events, err
}

var ansiRe = regexp.MustCompile("\x1b\\[[0-9;?]*[ -/]*[@-~]")

func stripANSI(s string) string { return strings.TrimRight(ansiRe.ReplaceAllString(s, ""), "\r") }

func writeCast(w io.Writer, events []Event) error {
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	for _, e := range events {
		e.T = float64(int64(e.T*1000+0.5)) / 1000
		if err := enc.Encode(e); err != nil {
			return err
		}
	}
	return nil
}

func readCast(path string) ([]Event, error) {
	data, err := os.ReadFile(path) //nolint:gosec // the cast its user names
	if err != nil {
		return nil, err
	}
	return parseCast(data)
}

func parseCast(data []byte) ([]Event, error) {
	var out []Event
	for i, raw := range bytes.Split(data, []byte("\n")) {
		raw = bytes.TrimSpace(raw)
		if len(raw) == 0 {
			continue
		}
		var e Event
		if err := json.Unmarshal(raw, &e); err != nil {
			return nil, fmt.Errorf("cast line %d: %w", i+1, err)
		}
		switch e.Kind {
		case "cmd", "out", "err":
		default:
			return nil, fmt.Errorf("cast line %d: unknown kind %q", i+1, e.Kind)
		}
		out = append(out, e)
	}
	if len(out) == 0 {
		return nil, errors.New("the cast is empty")
	}
	return out, nil
}

func renderMain(args []string) error {
	fs := flag.NewFlagSet("render", flag.ContinueOnError)
	cast := fs.String("cast", "", "cast file to read")
	out := fs.String("out", "", "SVG file to write")
	title := fs.String("title", "spackle", "title bar text")
	opt := defaultOptions()
	fs.IntVar(&opt.Cols, "cols", opt.Cols, "terminal width in characters; longer lines wrap")
	fs.IntVar(&opt.Rows, "rows", opt.Rows, "terminal height in lines; older lines scroll away")
	fs.Float64Var(&opt.MaxIdle, "max-idle", opt.MaxIdle, "longest pause shown, in seconds; longer waits are shortened to this")
	check := fs.Bool("check", false, "write nothing; exit 1 when the SVG differs from what the cast gives")
	keep := fs.String("keep", "", "headings of the standard output blocks to show, separated by |, with one list per command separated by ; (the last list serves later commands); the rest of the output is left out with a line that says how much")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *cast == "" || *out == "" {
		return errors.New("render needs -cast and -out")
	}
	events, err := readCast(*cast)
	if err != nil {
		return err
	}
	opt.Title = *title
	if *keep != "" {
		for _, list := range strings.Split(*keep, ";") {
			opt.Keep = append(opt.Keep, strings.Split(list, "|"))
		}
	}
	svg := Render(events, opt)
	if *check {
		cur, err := os.ReadFile(*out) //nolint:gosec // the output file its user names
		if err != nil || !bytes.Equal(cur, []byte(svg)) {
			return errStale
		}
		return nil
	}
	return os.WriteFile(*out, []byte(svg), 0o644) //nolint:gosec // a picture for the site
}
