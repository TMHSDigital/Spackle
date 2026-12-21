package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"

	"github.com/wailsapp/wails/v3/pkg/application"

	"github.com/TMHSDigital/spackle/internal/config"
	"github.com/TMHSDigital/spackle/internal/engine"
	"github.com/TMHSDigital/spackle/internal/report"
)

// WorkspaceService is the folder the app works in: the directory whose
// spackle.toml and .spackle state the CLI reads, as when spackle is run
// from it in a terminal.
type WorkspaceService struct {
	app  *application.App
	scan *ScanService
}

// Current returns the workspace folder.
func (w *WorkspaceService) Current() string {
	dir, err := os.Getwd()
	if err != nil {
		return ""
	}
	return dir
}

// Choose asks for a folder and makes it the workspace. It is refused while
// a scan runs, since the scan reads the workspace.
func (w *WorkspaceService) Choose() (string, error) {
	if w.scan != nil && w.scan.Running() {
		return w.Current(), errors.New("a scan is running; change the folder when it has finished")
	}
	dir, err := w.app.Dialog.OpenFile().CanChooseDirectories(true).CanChooseFiles(false).
		SetTitle("Choose the folder to work in").PromptForSingleSelection()
	if err != nil || dir == "" {
		return w.Current(), err
	}
	cliMu.Lock()
	defer cliMu.Unlock()
	if err := os.Chdir(dir); err != nil {
		return w.Current(), fmt.Errorf("the folder cannot be opened: %w", err)
	}
	return w.Current(), nil
}

// runIDPattern is the shape of a run directory name.
var runIDPattern = regexp.MustCompile(`^[0-9]{8}-[0-9]{6}-[0-9a-f]{6}$`)

// runDir returns the directory of a stored run, which must be one the
// runs directory lists: the frontend can name a run, never a path.
func runDir(runID string) (string, error) {
	if !runIDPattern.MatchString(runID) {
		return "", fmt.Errorf("%q is not a run id", runID)
	}
	cfg, _, err := config.Load("")
	if err != nil {
		return "", err
	}
	dir := engine.RunsDir(cfg.StateDir)
	names, err := report.RunNames(dir)
	if err != nil {
		return "", err
	}
	if !slices.Contains(names, runID) {
		return "", fmt.Errorf("there is no stored run %s", runID)
	}
	return filepath.Join(dir, runID), nil
}
