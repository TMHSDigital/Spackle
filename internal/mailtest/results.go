package mailtest

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/TMHSDigital/spackle/internal/report"
)

// Outcomes of a test.
const (
	Delivered   = "delivered"    // in the inbox
	Junk        = "junk"         // in the junk or spam folder
	NotReceived = "not-received" // blocked, quarantined or lost
)

// Manifest is what a send recorded, for reading the results later.
type Manifest struct {
	TestID    string    `json:"test_id"`
	Recipient string    `json:"recipient"`
	Relay     string    `json:"relay"`
	SentAt    time.Time `json:"sent_at"`
	Messages  []Sent    `json:"messages"`
}

// Result is one test's outcome.
type Result struct {
	Test     string `json:"test"`
	Title    string `json:"title"`
	Marker   string `json:"marker"`
	Outcome  string `json:"outcome"`
	Verdict  string `json:"verdict"` // gap, partial, stopped, control-ok, control-missing, not-sent
	Severity string `json:"severity,omitempty"`
	Detail   string `json:"detail"`
	Fix      string `json:"fix,omitempty"`
}

// Report is the result of a mail filter test.
type Report struct {
	TestID    string    `json:"test_id"`
	Recipient string    `json:"recipient"`
	SentAt    time.Time `json:"sent_at"`
	Files     int       `json:"files_read"`
	Results   []Result  `json:"results"`
	Summary   string    `json:"summary"`
}

var markerRE = regexp.MustCompile(`SPACKLE-MT-[0-9a-f]{8}-[a-z-]+`)

// markersIn returns the markers found in the .eml and .msg-as-text files
// of paths (files or folders, one level deep).
func markersIn(paths []string) (map[string]bool, int, error) {
	found := map[string]bool{}
	n := 0
	for _, p := range paths {
		fi, err := os.Stat(p)
		if err != nil {
			return nil, 0, err
		}
		files := []string{p}
		if fi.IsDir() {
			entries, err := os.ReadDir(p)
			if err != nil {
				return nil, 0, err
			}
			files = nil
			for _, e := range entries {
				if !e.IsDir() {
					files = append(files, filepath.Join(p, e.Name()))
				}
			}
		}
		for _, f := range files {
			b, err := os.ReadFile(f) //nolint:gosec // the operator names the exported messages
			if err != nil {
				return nil, 0, err
			}
			n++
			// Quoted-printable can break a marker across a soft line
			// break; join those first.
			text := strings.ReplaceAll(strings.ReplaceAll(string(b), "=\r\n", ""), "=\n", "")
			for _, m := range markerRE.FindAllString(text, -1) {
				found[m] = true
			}
		}
	}
	return found, n, nil
}

// Judge reads the exported inbox and junk messages and judges each test.
func Judge(m Manifest, inbox, junk []string) (Report, error) {
	inMarkers, n1, err := markersIn(inbox)
	if err != nil {
		return Report{}, err
	}
	junkMarkers, n2, err := markersIn(junk)
	if err != nil {
		return Report{}, err
	}
	r := Report{TestID: m.TestID, Recipient: m.Recipient, SentAt: m.SentAt, Files: n1 + n2}
	tests := map[string]Test{}
	for _, t := range Tests {
		tests[t.ID] = t
	}
	controlArrived := true
	// sent counts the tests other than the control that the relay
	// accepted: the ones the filter had a chance to stop.
	sent, notSent := 0, 0
	for _, s := range m.Messages {
		t := tests[s.Test]
		res := Result{Test: s.Test, Title: s.Title, Marker: s.Marker}
		switch {
		case inMarkers[s.Marker]:
			res.Outcome = Delivered
		case junkMarkers[s.Marker]:
			res.Outcome = Junk
		default:
			res.Outcome = NotReceived
		}
		switch {
		case !s.Accepted && t.Control:
			// A control the relay refused shows nothing about the
			// filter, exactly like one that did not arrive.
			controlArrived = false
			res.Verdict, res.Detail = "control-missing", "The relay did not accept the plain control message ("+s.Error+"), so the other results do not show what the filter does with ordinary senders."
		case !s.Accepted:
			res.Verdict, res.Detail = "not-sent", "The relay did not accept this message ("+s.Error+"), so it says nothing about the filter."
		case t.Control && res.Outcome == Delivered:
			res.Verdict, res.Detail = "control-ok", "The plain control message arrived in the inbox, so the other results are meaningful."
		case t.Control:
			controlArrived = false
			res.Verdict, res.Detail = "control-missing", "The plain control message did not reach the inbox ("+res.Outcome+"). The relay or its address may be blocked or distrusted, so the other results do not show what the filter does with ordinary senders."
		case res.Outcome == Delivered:
			res.Verdict, res.Severity, res.Detail, res.Fix = "gap", t.Severity, t.Gap, t.Fix
		case res.Outcome == Junk:
			res.Verdict, res.Severity, res.Detail, res.Fix = "partial", "low", "The message was delivered to the junk folder: the user can still open it, and junk mail is often checked for lost invoices.", t.Fix
		default:
			res.Verdict, res.Detail = "stopped", "The message did not arrive: the filter blocked or quarantined it."
		}
		switch {
		case !s.Accepted:
			notSent++
		case !t.Control:
			sent++
		}
		r.Results = append(r.Results, res)
	}
	sort.SliceStable(r.Results, func(i, j int) bool { return rank(r.Results[i]) < rank(r.Results[j]) })
	gaps := 0
	for _, x := range r.Results {
		if x.Verdict == "gap" || x.Verdict == "partial" {
			gaps++
		}
	}
	unsent := ""
	if notSent > 0 {
		unsent = fmt.Sprintf(" %d test message(s) were not sent, so they say nothing about the filter.", notSent)
	}
	switch {
	case notSent == len(m.Messages):
		r.Summary = "No test message was sent: the relay accepted none of them, so the results say nothing about the filter. Check the relay settings and the errors below, and run it again."
	case !controlArrived:
		r.Summary = "The control message did not arrive or was not sent, so the results are inconclusive. Ask the client's IT to allow the relay's address for the test, or check the recipient's quarantine, and run it again."
	case gaps == 0:
		if notSent > 0 {
			r.Summary = fmt.Sprintf("Every test message that was sent was stopped.%s %d message file(s) were read.", unsent, r.Files)
		} else {
			r.Summary = fmt.Sprintf("Every test message was stopped. %d message file(s) were read.", r.Files)
		}
	default:
		r.Summary = fmt.Sprintf("%d of %d test message(s) got through the filter to the inbox or junk folder.%s", gaps, sent, unsent)
	}
	return r, nil
}

func rank(r Result) int {
	order := map[string]int{"control-missing": 0, "gap": 1, "partial": 2, "not-sent": 3, "stopped": 4, "control-ok": 5}
	sev := map[string]int{"high": 0, "medium": 1, "low": 2}
	return order[r.Verdict]*10 + sev[r.Severity]
}

// Markdown renders the report.
func Markdown(r Report) string {
	md, code := report.MarkdownInline, report.MarkdownCode
	var b strings.Builder
	fmt.Fprintf(&b, "# Mail filter test %s\n\n**Result:** %s\n\n- **Recipient:** %s\n- **Sent:** %s\n\n", md(r.TestID), md(r.Summary), code(r.Recipient), r.SentAt.Format(time.RFC3339))
	b.WriteString("| Test | Marker | Outcome | Verdict |\n| :--- | :--- | :--- | :--- |\n")
	for _, x := range r.Results {
		fmt.Fprintf(&b, "| %s | %s | %s | %s |\n", md(x.Title), code(x.Marker), x.Outcome, x.Verdict)
	}
	b.WriteString("\n")
	for _, x := range r.Results {
		if x.Verdict != "gap" && x.Verdict != "partial" && x.Verdict != "control-missing" {
			continue
		}
		sev := ""
		if x.Severity != "" {
			sev = " (" + x.Severity + ")"
		}
		fmt.Fprintf(&b, "## %s%s\n\n%s\n\n", md(x.Title), sev, md(x.Detail))
		if x.Fix != "" {
			fmt.Fprintf(&b, "**Fix:** %s\n\n", md(x.Fix))
		}
	}
	return b.String()
}
