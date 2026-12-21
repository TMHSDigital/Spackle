package seed

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"sort"
	"strings"

	"github.com/TMHSDigital/spackle/internal/finding"
)

// govulncheckSite is where govulncheck is documented, for the install hint.
const govulncheckSite = "go.dev/security/vuln"

// GoReachability checks, for every known-vulnerable Go module among leads,
// whether the project's code calls the vulnerable code, and records the
// answer on the lead (Reachability) and in its detail. It runs govulncheck
// once per Go module that has such leads. govulncheck downloads the Go
// vulnerability database and may download modules, so offline mode does
// not run it. The returned note says what was not checked and why; it is
// empty when every lead was checked or there was nothing to check.
func GoReachability(ctx context.Context, root string, leads []Lead, offline bool) string {
	byDir := map[string][]int{}
	for i, l := range leads {
		if l.Class != "vulnerable-dependency" {
			continue
		}
		if b := path.Base(l.File); b == "go.mod" || b == "go.sum" {
			byDir[path.Dir(l.File)] = append(byDir[path.Dir(l.File)], i)
		}
	}
	if len(byDir) == 0 {
		return ""
	}
	dirs := make([]string, 0, len(byDir))
	for d := range byDir {
		dirs = append(dirs, d)
	}
	sort.Strings(dirs)
	notChecked := func(idx []int, why string) {
		for _, i := range idx {
			setReach(&leads[i], finding.ReachNotChecked, why)
		}
	}
	count := 0
	for _, d := range dirs {
		count += len(byDir[d])
	}
	if offline {
		why := "offline mode does not run govulncheck, which downloads the Go vulnerability database"
		for _, d := range dirs {
			notChecked(byDir[d], why)
		}
		return fmt.Sprintf("Reachability of %d Go dependency vulnerabilit%s was not checked: %s.", count, plural(count, "y", "ies"), why)
	}
	bin, err := exec.LookPath("govulncheck")
	if err != nil {
		why := "govulncheck is not installed (" + govulncheckSite + ")"
		for _, d := range dirs {
			notChecked(byDir[d], why)
		}
		return fmt.Sprintf("Reachability of %d Go dependency vulnerabilit%s was not checked: %s.", count, plural(count, "y", "ies"), why)
	}
	absRoot, err := filepath.Abs(root)
	if err != nil {
		absRoot = root
	}
	var failures []string
	for _, d := range dirs {
		levels, err := runGovulncheck(ctx, bin, filepath.Join(absRoot, filepath.FromSlash(d)))
		if err != nil {
			why := "govulncheck failed: " + scrub(err.Error(), 200)
			notChecked(byDir[d], why)
			failures = append(failures, d+": "+scrub(err.Error(), 200))
			continue
		}
		for _, i := range byDir[d] {
			r, ok := levels.forLead(leads[i].Advisories)
			if !ok {
				setReach(&leads[i], finding.ReachNotChecked, "govulncheck reported nothing for this advisory: the Go vulnerability database may not list it, or lists it under an id the scanner did not give")
				continue
			}
			setReach(&leads[i], r.Level, r.Detail)
		}
	}
	if len(failures) > 0 {
		return fmt.Sprintf("Reachability was not checked for %d Go module(s), because govulncheck failed (the first: %s).", len(failures), failures[0])
	}
	return ""
}

func plural(n int, one, many string) string {
	if n == 1 {
		return one
	}
	return many
}

// setReach records the reachability on a lead, and says it in the detail,
// which an investigating model reads.
func setReach(l *Lead, level, detail string) {
	setReachBy(l, level, finding.ReachByGovulncheck, detail)
}

// setReachBy records a reachability level, how it was decided, and says so
// in the lead's detail.
func setReachBy(l *Lead, level, method, detail string) {
	l.Reachability = &finding.Reachability{Level: level, Method: method, Detail: detail}
	var say string
	switch {
	case method == finding.ReachByAdvisorySymbols:
		say = "Reachability: " + detail + "."
	case level == finding.ReachCalled:
		say = "govulncheck traced a call from the project's code to the vulnerable code: " + detail + "."
	case level == finding.ReachImported:
		say = "govulncheck found the vulnerable package imported, but no call from the project's code reaches its vulnerable functions."
	case level == finding.ReachRequired:
		say = "govulncheck found the module required, but none of its vulnerable packages imported by the project's code."
	case level == finding.ReachDirectImport, level == finding.ReachNotImported:
		say = "Imports: " + detail + "."
	default:
		say = "Reachability was not checked: " + detail + "."
	}
	l.Detail = strings.TrimSpace(l.Detail + " " + say)
}

// govulnFrame is one frame of a govulncheck trace (protocol v1.0.0).
type govulnFrame struct {
	Module   string `json:"module"`
	Package  string `json:"package"`
	Function string `json:"function"`
	Receiver string `json:"receiver"`
	Position *struct {
		Filename string `json:"filename"`
		Line     int    `json:"line"`
	} `json:"position"`
}

// govulnMessage is one message of govulncheck's JSON stream. Each holds
// one of these fields.
type govulnMessage struct {
	OSV *struct {
		ID      string   `json:"id"`
		Aliases []string `json:"aliases"`
	} `json:"osv"`
	Finding *struct {
		OSV   string        `json:"osv"`
		Trace []govulnFrame `json:"trace"`
	} `json:"finding"`
}

// govulnLevels is what one govulncheck run found: the reachability of each
// advisory, and every id the advisory is known by.
type govulnLevels struct {
	byOSV map[string]finding.Reachability
	ids   map[string]string // advisory id or alias -> govulncheck's id
}

var reachRank = map[string]int{finding.ReachRequired: 1, finding.ReachImported: 2, finding.ReachCalled: 3}

// forLead returns the deepest reachability govulncheck found for any of
// ids, the advisory ids and aliases of one lead.
func (g govulnLevels) forLead(ids []string) (finding.Reachability, bool) {
	best, found := finding.Reachability{}, false
	for _, id := range ids {
		osv, ok := g.ids[id]
		if !ok {
			continue
		}
		r, ok := g.byOSV[osv]
		if ok && (!found || reachRank[r.Level] > reachRank[best.Level]) {
			best, found = r, true
		}
	}
	return best, found
}

// parseGovulncheck reads govulncheck's JSON stream. For each advisory it
// keeps the deepest level a finding reached: a trace that ends in a
// function is a call, one that ends in a package an import, one with only
// a module a requirement. Everything in the stream is untrusted text.
func parseGovulncheck(data []byte) (govulnLevels, error) {
	g := govulnLevels{byOSV: map[string]finding.Reachability{}, ids: map[string]string{}}
	dec := json.NewDecoder(bytes.NewReader(data))
	seen := false
	for {
		var m govulnMessage
		err := dec.Decode(&m)
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return g, badReport("govulncheck", err)
		}
		seen = true
		if m.OSV != nil && m.OSV.ID != "" {
			id := scrub(m.OSV.ID, 60)
			g.ids[id] = id
			for _, a := range m.OSV.Aliases {
				g.ids[scrub(a, 60)] = id
			}
		}
		if m.Finding == nil || m.Finding.OSV == "" || len(m.Finding.Trace) == 0 {
			continue
		}
		id := scrub(m.Finding.OSV, 60)
		g.ids[id] = id
		r := traceReach(m.Finding.Trace)
		if old, ok := g.byOSV[id]; !ok || reachRank[r.Level] > reachRank[old.Level] {
			g.byOSV[id] = r
		}
	}
	if !seen {
		return g, badReport("govulncheck", errors.New("the output is empty"))
	}
	return g, nil
}

// traceReach turns a trace into a reachability. The first frame is the
// vulnerable symbol; the last, for a call, is the project's code calling
// toward it.
func traceReach(trace []govulnFrame) finding.Reachability {
	top := trace[0]
	switch {
	case top.Function != "":
		symbol := top.Package + "." + top.Function
		if top.Receiver != "" {
			symbol = top.Package + "." + strings.TrimPrefix(top.Receiver, "*") + "." + top.Function
		}
		detail := scrub(symbol, 200)
		if len(trace) > 1 {
			caller := trace[len(trace)-1]
			where := scrub(caller.Package+"."+caller.Function, 200)
			if caller.Position != nil && caller.Position.Filename != "" {
				where += fmt.Sprintf(" (%s:%d)", scrub(filepath.ToSlash(caller.Position.Filename), 200), caller.Position.Line)
			}
			detail += ", called from " + where
		}
		return finding.Reachability{Level: finding.ReachCalled, Detail: detail}
	case top.Package != "":
		return finding.Reachability{Level: finding.ReachImported, Detail: "imports " + scrub(top.Package, 200)}
	default:
		return finding.Reachability{Level: finding.ReachRequired, Detail: "requires " + scrub(top.Module, 200)}
	}
}

// runGovulncheck runs govulncheck in a Go module directory. It never
// builds or runs the project: cgo is off, so no C toolchain or pkg-config
// runs, the installed Go toolchain is used as it is, and a go.work file is
// ignored, so nothing outside the module is loaded.
func runGovulncheck(ctx context.Context, bin, dir string) (govulnLevels, error) {
	ctx, cancel := context.WithTimeout(ctx, scannerTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, bin, "-json", "./...") //nolint:gosec // govulncheck from PATH with a fixed argument vector
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "CGO_ENABLED=0", "GOTOOLCHAIN=local", "GOWORK=off")
	stdout := &limitedBuffer{limit: maxScannerOutput}
	stderr := &limitedBuffer{limit: 1 << 20}
	cmd.Stdout, cmd.Stderr = stdout, stderr
	err := cmd.Run()
	switch {
	case ctx.Err() != nil:
		return govulnLevels{}, fmt.Errorf("did not finish within %s: %w", scannerTimeout, ctx.Err())
	case stdout.truncated:
		return govulnLevels{}, fmt.Errorf("its output is larger than %d MiB", maxScannerOutput>>20)
	case err != nil:
		if msg := strings.TrimSpace(stderr.String()); msg != "" {
			return govulnLevels{}, errors.New(msg)
		}
		return govulnLevels{}, err
	}
	return parseGovulncheck(stdout.Bytes())
}
