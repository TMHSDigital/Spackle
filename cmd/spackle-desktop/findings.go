package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/wailsapp/wails/v3/pkg/application"
)

// FindingsService reads a stored run's findings and their evidence.
type FindingsService struct{}

// Report returns the run's JSON report (docs/schema/scan.schema.json),
// rendered from its ledger as spackle report --format json renders it.
func (FindingsService) Report(runID string) (json.RawMessage, error) {
	if _, err := runDir(runID); err != nil {
		return nil, err
	}
	tmp, err := os.MkdirTemp("", "spackle-desktop-report-")
	if err != nil {
		return nil, err
	}
	defer func() { _ = os.RemoveAll(tmp) }()
	if _, err := runCLI(context.Background(), "report", runID, "--format", "json", "--out", tmp); err != nil {
		return nil, err
	}
	b, err := os.ReadFile(filepath.Join(tmp, "report.json")) //nolint:gosec // a file the CLI just wrote into a directory of ours
	if err != nil {
		return nil, fmt.Errorf("the report was not written: %w", err)
	}
	return json.RawMessage(b), nil
}

// exchangeRef is the only kind of artifact the evidence pane opens: a
// recorded request and response of a running-target run.
var exchangeRef = regexp.MustCompile(`^evidence/exchanges/X-[0-9]{4,6}\.json$`)

// maxExchange bounds the size of an exchange file that is read.
const maxExchange = 1 << 20

// Exchange returns a recorded exchange of a run, by the artifact path a
// finding's proof names.
func (FindingsService) Exchange(runID, ref string) (json.RawMessage, error) {
	dir, err := runDir(runID)
	if err != nil {
		return nil, err
	}
	if !exchangeRef.MatchString(ref) {
		return nil, fmt.Errorf("%q is not a recorded exchange", ref)
	}
	p := filepath.Join(dir, filepath.FromSlash(ref))
	st, err := os.Lstat(p)
	if err != nil || !st.Mode().IsRegular() || st.Size() > maxExchange {
		return nil, errors.New("the exchange is missing or too large to show")
	}
	b, err := os.ReadFile(p) //nolint:gosec // a fixed-shape file name inside a listed run directory
	if err != nil {
		return nil, err
	}
	if !json.Valid(b) {
		return nil, errors.New("the exchange file is not valid JSON")
	}
	return json.RawMessage(b), nil
}

// reportFormats are the formats spackle report renders.
var reportFormats = []string{"terminal", "markdown", "html", "json", "sarif", "gitlab-sast", "github", "brief", "brief-markdown"}

// ReportsService renders and exports a run's reports.
type ReportsService struct {
	app *application.App
}

// Formats lists the formats a report can be rendered in.
func (ReportsService) Formats() []string { return slices.Clone(reportFormats) }

// Export renders a run in the given formats into a folder the operator
// chooses, as spackle report --format ... --out does. It returns the folder,
// or "" when the operator cancelled.
func (r ReportsService) Export(runID string, formats []string) (string, error) {
	if _, err := runDir(runID); err != nil {
		return "", err
	}
	if len(formats) == 0 {
		return "", errors.New("choose at least one format")
	}
	for _, f := range formats {
		if !slices.Contains(reportFormats, f) {
			return "", fmt.Errorf("%q is not a report format", f)
		}
	}
	dir, err := r.app.Dialog.OpenFile().CanChooseDirectories(true).CanChooseFiles(false).
		SetTitle("Choose the folder for the reports").PromptForSingleSelection()
	if err != nil || dir == "" {
		return "", err
	}
	if _, err := runCLI(context.Background(), "report", runID, "--format", strings.Join(formats, ","), "--out", dir); err != nil {
		return "", err
	}
	return dir, nil
}

// BaselinesService accepts findings into a baseline file, as spackle
// baseline does, and shows what the file accepts.
type BaselinesService struct {
	app *application.App
}

// findingID is the shape of a finding id.
var findingID = regexp.MustCompile(`^SPK-[0-9A-F]{8}$`)

// Accept adds findings of a run to a baseline file the operator chooses,
// with a reason and an optional expiry date (YYYY-MM-DD). With no finding
// ids, every unresolved finding of the run is accepted.
func (b BaselinesService) Accept(runID string, ids []string, reason, expires string) (string, error) {
	if _, err := runDir(runID); err != nil {
		return "", err
	}
	if strings.TrimSpace(reason) == "" {
		return "", errors.New("give the reason the findings are accepted")
	}
	out, err := b.app.Dialog.SaveFile().SetFilename(".spackle-baseline.json").PromptForSingleSelection()
	if err != nil || out == "" {
		return "", err
	}
	args := []string{"baseline", runID, "--out", out, "--reason", reason}
	if expires != "" {
		args = append(args, "--expires", expires)
	}
	for _, id := range ids {
		if !findingID.MatchString(id) {
			return "", fmt.Errorf("%q is not a finding id", id)
		}
		args = append(args, "--finding", id)
	}
	if _, err := runCLI(context.Background(), args...); err != nil {
		return "", err
	}
	return out, nil
}

// Read returns the entries of the workspace's baseline file
// (.spackle-baseline.json, or the one [scan] baseline names), or null when
// there is none.
func (BaselinesService) Read() (json.RawMessage, error) {
	cfg, err := decode[struct {
		Settings []struct {
			Key   string `json:"key"`
			Value string `json:"value"`
		} `json:"settings"`
	}](runCLI(context.Background(), "config"))
	if err != nil {
		return nil, err
	}
	file := ".spackle-baseline.json"
	for _, s := range cfg.Settings {
		if s.Key == "scan.baseline" && s.Value != "" && s.Value != `""` {
			file = strings.Trim(s.Value, `"`)
		}
	}
	st, err := os.Stat(file)
	if err != nil {
		return nil, nil //nolint:nilerr // no baseline file is a normal state
	}
	if st.Size() > 8<<20 {
		return nil, errors.New("the baseline file is too large to show")
	}
	raw, err := os.ReadFile(file) //nolint:gosec // the workspace's own baseline file
	if err != nil {
		return nil, err
	}
	if !json.Valid(raw) {
		return nil, fmt.Errorf("%s is not valid JSON", file)
	}
	return json.Marshal(struct {
		File     string          `json:"file"`
		Baseline json.RawMessage `json:"baseline"`
	}{file, raw})
}

// FixesService shows the fixes of a run and retests them. The fixer
// commits each checked fix to a branch of the scanned repository, as on
// the command line; merging that branch is the operator's call.
type FixesService struct {
	app *application.App
}

// Verify retests a run's findings, as spackle verify does: stored proofs
// run again and the rules that found each finding run again.
func (FixesService) Verify(runID string) (json.RawMessage, error) {
	if _, err := runDir(runID); err != nil {
		return nil, err
	}
	return runCLI(context.Background(), "verify", runID)
}

// SavePatch writes a finding's patch to a file the operator chooses.
func (f FixesService) SavePatch(runID, id string) (string, error) {
	if !findingID.MatchString(id) {
		return "", fmt.Errorf("%q is not a finding id", id)
	}
	raw, err := FindingsService{}.Report(runID)
	if err != nil {
		return "", err
	}
	var rep struct {
		Findings []struct {
			ID          string `json:"id"`
			Remediation struct {
				Patch string `json:"patch"`
			} `json:"remediation"`
		} `json:"findings"`
	}
	if err := json.Unmarshal(raw, &rep); err != nil {
		return "", err
	}
	for _, fd := range rep.Findings {
		if fd.ID != id {
			continue
		}
		if fd.Remediation.Patch == "" {
			return "", fmt.Errorf("%s has no patch", id)
		}
		out, err := f.app.Dialog.SaveFile().SetFilename(id + ".patch").PromptForSingleSelection()
		if err != nil || out == "" {
			return "", err
		}
		return out, os.WriteFile(out, []byte(fd.Remediation.Patch), 0o600)
	}
	return "", fmt.Errorf("the run has no finding %s", id)
}
