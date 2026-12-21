package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/wailsapp/wails/v3/pkg/application"

	"github.com/TMHSDigital/spackle/internal/authz"
	"github.com/TMHSDigital/spackle/internal/config"
)

// DoctorService shows what spackle doctor checks.
type DoctorService struct{}

// Check runs spackle doctor, with its free round trip to a configured
// provider.
func (DoctorService) Check() (json.RawMessage, error) {
	return runCLI(context.Background(), "doctor")
}

// SettingsService shows the configuration a run in the workspace would
// use and where each value came from, and whether each provider's API key
// is present. Keys stay in the environment: the app never reads a key's
// value into the window and never writes one to a file.
type SettingsService struct{}

// KeyStatus says whether a provider's key variable is set.
type KeyStatus struct {
	Provider string `json:"provider"`
	Env      string `json:"env"`
	Set      bool   `json:"set"`
}

// Settings returns spackle config's result and the key variables.
func (SettingsService) Settings() (json.RawMessage, error) {
	cfg, err := runCLI(context.Background(), "config")
	if err != nil {
		return nil, err
	}
	var keys []KeyStatus
	for _, p := range []string{config.ProviderAnthropic, config.ProviderOpenAI} {
		env := config.DefaultKeyEnv(p)
		keys = append(keys, KeyStatus{Provider: p, Env: env, Set: os.Getenv(env) != ""})
	}
	return json.Marshal(struct {
		Config json.RawMessage `json:"config"`
		Keys   []KeyStatus     `json:"keys"`
	}{cfg, keys})
}

// EngagementsService lists and opens engagements, as spackle engagement
// does.
type EngagementsService struct {
	app *application.App
}

// List returns the workspace's engagements.
func (EngagementsService) List() (json.RawMessage, error) {
	return runCLI(context.Background(), "engagement", "list")
}

// Show returns one engagement.
func (EngagementsService) Show(name string) (json.RawMessage, error) {
	if err := checkName(name); err != nil {
		return nil, err
	}
	return runCLI(context.Background(), "engagement", "show", name)
}

// NewEngagement is what spackle engagement new needs.
type NewEngagement struct {
	Name          string `json:"name"`
	Client        string `json:"client"`
	Authorization string `json:"authorization"` // file of the signed document
	ScopeFile     string `json:"scope_file"`
	Start         string `json:"start"`
	End           string `json:"end"`
}

// New opens an engagement.
func (EngagementsService) New(e NewEngagement) (json.RawMessage, error) {
	if err := checkName(e.Name); err != nil {
		return nil, err
	}
	args := []string{"engagement", "new"}
	for flag, v := range map[string]string{"--client": e.Client, "--authorization": e.Authorization, "--scope-file": e.ScopeFile, "--start": e.Start, "--end": e.End} {
		if v = strings.TrimSpace(v); v != "" {
			args = append(args, flag, v)
		}
	}
	return runCLI(context.Background(), append(args, e.Name)...)
}

// Close closes an engagement.
func (EngagementsService) Close(name string) (json.RawMessage, error) {
	if err := checkName(name); err != nil {
		return nil, err
	}
	return runCLI(context.Background(), "engagement", "close", name)
}

// ChooseFile asks for an existing file, such as a signed authorization or
// a scope file, and returns its path.
func (e EngagementsService) ChooseFile(title string) (string, error) {
	return e.app.Dialog.OpenFile().CanChooseFiles(true).SetTitle(title).PromptForSingleSelection()
}

var namePattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)

func checkName(name string) error {
	if !namePattern.MatchString(name) {
		return fmt.Errorf("%q is not an engagement name: letters, digits, dots, dashes and underscores, starting with a letter or digit", name)
	}
	return nil
}

// ScopeService edits scope files. A scope is checked by the scope gate's
// own reader, so the editor refuses exactly what a scan would.
type ScopeService struct {
	app *application.App
}

// ScopeFile is a scope file's text and what the gate reads from it.
type ScopeFile struct {
	Path  string          `json:"path"`
	Text  string          `json:"text"`
	Scope json.RawMessage `json:"scope,omitempty"`
	Error string          `json:"error,omitempty"`
}

// maxScopeFile bounds the size of a scope file the editor opens.
const maxScopeFile = 1 << 20

// Open asks for a scope file and returns it, checked.
func (s ScopeService) Open() (ScopeFile, error) {
	path, err := s.app.Dialog.OpenFile().CanChooseFiles(true).SetTitle("Open a scope file").PromptForSingleSelection()
	if err != nil || path == "" {
		return ScopeFile{}, err
	}
	st, err := os.Stat(path)
	if err != nil {
		return ScopeFile{}, err
	}
	if st.Size() > maxScopeFile {
		return ScopeFile{}, errors.New("the file is too large to be a scope file")
	}
	b, err := os.ReadFile(path) //nolint:gosec // the file the operator chose
	if err != nil {
		return ScopeFile{}, err
	}
	return check(path, string(b)), nil
}

// Check reads a draft as the scope gate would.
func (ScopeService) Check(text string) ScopeFile { return check("", text) }

// Save writes a draft to a file, only when the gate accepts it. An empty
// path asks where.
func (s ScopeService) Save(path, text string) (ScopeFile, error) {
	got := check(path, text)
	if got.Error != "" {
		return got, errors.New("the scope is not saved: " + got.Error)
	}
	if path == "" {
		p, err := s.app.Dialog.SaveFile().SetFilename("scope.toml").PromptForSingleSelection()
		if err != nil || p == "" {
			return got, err
		}
		path = p
	}
	if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
		return got, err
	}
	got.Path = path
	return got, nil
}

func check(path, text string) ScopeFile {
	out := ScopeFile{Path: path, Text: text}
	tmp, err := os.MkdirTemp("", "spackle-desktop-scope-")
	if err != nil {
		out.Error = err.Error()
		return out
	}
	defer func() { _ = os.RemoveAll(tmp) }()
	f := filepath.Join(tmp, "scope.toml")
	if err := os.WriteFile(f, []byte(text), 0o600); err != nil { //nolint:gosec // f is in a temporary directory of our own
		out.Error = err.Error()
		return out
	}
	scope, err := authz.LoadScopeFile(f)
	if err != nil {
		// The gate names the file; the draft has none yet.
		out.Error = strings.TrimPrefix(err.Error(), "scope file "+f+": ")
		out.Error = strings.ReplaceAll(out.Error, f, "the scope")
		return out
	}
	if b, merr := json.Marshal(scope); merr == nil {
		out.Scope = b
	}
	return out
}
