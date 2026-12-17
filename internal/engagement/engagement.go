// Package engagement groups the runs of one client checkup: the client, the
// signed authorization, the scope, and every run made for it. Its findings
// are merged across the runs into one report, written with the operator's
// library of reusable finding write-ups. Everything is kept in a folder of
// the state directory; there is no server.
package engagement

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/BurntSushi/toml"

	"github.com/TMHSDigital/spackle/internal/authz"
	"github.com/TMHSDigital/spackle/internal/walk"
)

// Files of an engagement folder.
const (
	fileName     = "engagement.toml"
	runsFile     = "runs.jsonl"
	closeoutFile = "closeout.json"
	scopeName    = "scope.toml"
	libraryDir   = "library"
)

// maxAuthorizationSize bounds the authorization document that is hashed.
const maxAuthorizationSize = 64 << 20

var nameRe = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,62}$`)

// ErrNotFound is returned for an engagement that does not exist.
var ErrNotFound = errors.New("no such engagement")

// Authorization is the signed document that permits the work: where it was
// when the engagement was created, and its SHA-256, so a later change to it
// shows.
type Authorization struct {
	File   string `toml:"file" json:"file"`
	SHA256 string `toml:"sha256" json:"sha256"`
}

// Engagement is one client checkup.
type Engagement struct {
	Name     string   `toml:"name" json:"name"`
	Client   string   `toml:"client" json:"client"`
	Contacts []string `toml:"contacts,omitempty" json:"contacts"`
	// Start and End are dates, YYYY-MM-DD, or empty.
	Start         string        `toml:"start,omitempty" json:"start,omitempty"`
	End           string        `toml:"end,omitempty" json:"end,omitempty"`
	Created       time.Time     `toml:"created" json:"created"`
	Authorization Authorization `toml:"authorization" json:"authorization"`
	// Directories are the local directories a scan of the engagement may
	// target, absolute and with their links resolved.
	Directories []string `toml:"directories,omitempty" json:"directories"`
	// Hosts lists the hosts of the engagement's scope file, for display. The
	// scope itself is the copy of that file kept in the folder.
	Hosts    []string  `toml:"hosts,omitempty" json:"hosts"`
	Closed   bool      `toml:"closed" json:"closed"`
	ClosedAt time.Time `toml:"closed_at,omitzero" json:"closed_at,omitzero"`

	dir string
}

// Root is the folder that holds every engagement of a state directory.
func Root(stateDir string) string { return filepath.Join(stateDir, "engagements") }

// Folder is the engagement's own folder.
func (e Engagement) Folder() string { return e.dir }

// ScopeFile is the copy of the scope file the engagement was created with,
// or "" when it has no running-target scope.
func (e Engagement) ScopeFile() string {
	if len(e.Hosts) == 0 {
		return ""
	}
	return filepath.Join(e.dir, scopeName)
}

// NewOptions are what "spackle engagement new" takes.
type NewOptions struct {
	Name          string
	Client        string
	Contacts      []string
	Start, End    string
	Authorization string   // path of the signed authorization document
	Directories   []string // local directories in scope
	ScopeFile     string   // a scope file for running targets, or ""
}

// CheckName refuses a name that could not be a folder name on every
// system, or that could name a path.
func CheckName(name string) error {
	if !nameRe.MatchString(name) {
		return fmt.Errorf("engagement name %q is not allowed: use 1 to 63 lowercase letters, digits, dots, dashes and underscores, starting with a letter or digit, for example acme-2027-q1", name)
	}
	// Windows cannot make these folders: a trailing dot is dropped, and the
	// device names are reserved with or without an extension. They are
	// refused everywhere so engagement names stay portable.
	if strings.HasSuffix(name, ".") {
		return fmt.Errorf("engagement name %q is not allowed: it cannot end with a dot", name)
	}
	base, _, _ := strings.Cut(name, ".")
	if reservedName(base) {
		return fmt.Errorf("engagement name %q is not allowed: %s is a reserved device name on Windows", name, base)
	}
	return nil
}

// reservedName reports a Windows device name.
func reservedName(s string) bool {
	switch s {
	case "con", "prn", "aux", "nul":
		return true
	}
	if len(s) == 4 && (strings.HasPrefix(s, "com") || strings.HasPrefix(s, "lpt")) && s[3] >= '1' && s[3] <= '9' {
		return true
	}
	return false
}

// New creates an engagement folder under the state directory.
func New(stateDir string, o NewOptions, now time.Time) (Engagement, error) {
	if err := CheckName(o.Name); err != nil {
		return Engagement{}, err
	}
	e := Engagement{Name: o.Name, Client: strings.TrimSpace(o.Client), Start: o.Start, End: o.End, Created: now.UTC().Truncate(time.Second), Contacts: []string{}}
	if e.Client == "" {
		return Engagement{}, errors.New("an engagement needs a client: pass --client with the client's name")
	}
	for _, c := range o.Contacts {
		if c = strings.TrimSpace(c); c != "" {
			e.Contacts = append(e.Contacts, c)
		}
	}
	for _, d := range []struct{ flag, v string }{{"--start", o.Start}, {"--end", o.End}} {
		if d.v == "" {
			continue
		}
		if _, err := time.Parse(time.DateOnly, d.v); err != nil {
			return Engagement{}, fmt.Errorf("%s %q is not a date: write it as YYYY-MM-DD", d.flag, d.v)
		}
	}
	if o.Start != "" && o.End != "" && o.End < o.Start {
		return Engagement{}, fmt.Errorf("--end %s is before --start %s", o.End, o.Start)
	}
	if o.Authorization == "" {
		return Engagement{}, errors.New("an engagement needs the signed authorization: pass --authorization with the path of the document that permits the work. Its SHA-256 is recorded, so a later change to it shows in every report")
	}
	auth, err := hashAuthorization(o.Authorization)
	if err != nil {
		return Engagement{}, err
	}
	e.Authorization = auth
	for _, d := range o.Directories {
		dir, err := resolveDir(d)
		if err != nil {
			return Engagement{}, fmt.Errorf("--dir %q: %w", d, err)
		}
		if !slices.Contains(e.Directories, dir) {
			e.Directories = append(e.Directories, dir)
		}
	}
	var scope []byte
	if o.ScopeFile != "" {
		s, err := authz.LoadScopeFile(o.ScopeFile)
		if err != nil {
			return Engagement{}, err
		}
		if scope, err = os.ReadFile(o.ScopeFile); err != nil { //nolint:gosec // the operator names their own scope file
			return Engagement{}, err
		}
		e.Hosts = append([]string{}, s.Hosts...)
	}
	if len(e.Directories) == 0 && len(e.Hosts) == 0 {
		return Engagement{}, errors.New("an engagement needs a scope: pass --dir for each directory whose code may be scanned, --scope-file with the hosts of the running targets, or both")
	}
	if e.Directories == nil {
		e.Directories = []string{}
	}
	if e.Hosts == nil {
		e.Hosts = []string{}
	}

	root := Root(stateDir)
	if err := os.MkdirAll(root, 0o700); err != nil {
		return Engagement{}, err
	}
	e.dir = filepath.Join(root, e.Name)
	if err := os.Mkdir(e.dir, 0o700); err != nil {
		if errors.Is(err, os.ErrExist) {
			return Engagement{}, fmt.Errorf("engagement %q exists already in %s: choose another name, or use it", e.Name, filepath.ToSlash(root))
		}
		return Engagement{}, err
	}
	// Until engagement.toml is written the folder is not an engagement:
	// remove it on any error, so it does not block the name.
	done := false
	defer func() {
		if !done {
			_ = os.RemoveAll(e.dir)
		}
	}()
	if scope != nil {
		// A copy, so that editing the original file cannot widen the scope
		// of the engagement afterwards.
		if err := os.WriteFile(filepath.Join(e.dir, scopeName), scope, 0o600); err != nil { //nolint:gosec // e.dir is the state directory joined with a name CheckName allowed
			return Engagement{}, err
		}
	}
	if err := os.Mkdir(filepath.Join(e.dir, libraryDir), 0o700); err != nil {
		return Engagement{}, err
	}
	if err := e.save(); err != nil {
		return Engagement{}, err
	}
	done = true
	return e, nil
}

func hashAuthorization(path string) (Authorization, error) {
	abs, err := filepath.Abs(path)
	if err != nil {
		return Authorization{}, err
	}
	f, err := os.Open(abs) //nolint:gosec // the operator names their own document
	if err != nil {
		return Authorization{}, fmt.Errorf("the authorization document cannot be read: %w", err)
	}
	defer func() { _ = f.Close() }()
	fi, err := f.Stat()
	if err != nil {
		return Authorization{}, err
	}
	if !fi.Mode().IsRegular() || fi.Size() == 0 {
		return Authorization{}, fmt.Errorf("the authorization document %s is not a file with content", filepath.ToSlash(abs))
	}
	h := sha256.New()
	if _, err := io.Copy(h, io.LimitReader(f, maxAuthorizationSize+1)); err != nil {
		return Authorization{}, err
	}
	if fi.Size() > maxAuthorizationSize {
		return Authorization{}, fmt.Errorf("the authorization document %s is larger than %d MiB", filepath.ToSlash(abs), maxAuthorizationSize>>20)
	}
	return Authorization{File: filepath.ToSlash(abs), SHA256: hex.EncodeToString(h.Sum(nil))}, nil
}

// AuthorizationCheck says whether the authorization document is still the
// one recorded: "matches", "changed" or "missing".
func (e Engagement) AuthorizationCheck() string {
	now, err := hashAuthorization(filepath.FromSlash(e.Authorization.File))
	switch {
	case err != nil:
		return "missing"
	case now.SHA256 != e.Authorization.SHA256:
		return "changed"
	}
	return "matches"
}

func resolveDir(p string) (string, error) {
	abs, err := filepath.Abs(p)
	if err != nil {
		return "", err
	}
	resolved, err := walk.EvalLinks(abs)
	if err != nil {
		return "", fmt.Errorf("it does not exist: %w", err)
	}
	fi, err := os.Stat(resolved)
	if err != nil {
		return "", err
	}
	if !fi.IsDir() {
		return "", errors.New("it is not a directory")
	}
	return resolved, nil
}

func (e Engagement) save() error {
	var buf bytes.Buffer
	buf.WriteString("# A Spackle engagement. Written by \"spackle engagement\"; edit the client\n# and contacts if you like, but not the authorization or the scope.\n\n")
	if err := toml.NewEncoder(&buf).Encode(e); err != nil {
		return err
	}
	tmp := filepath.Join(e.dir, fileName+".tmp")
	if err := os.WriteFile(tmp, buf.Bytes(), 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, filepath.Join(e.dir, fileName))
}

// Load reads one engagement.
func Load(stateDir, name string) (Engagement, error) {
	if err := CheckName(name); err != nil {
		return Engagement{}, err
	}
	dir := filepath.Join(Root(stateDir), name)
	raw, err := os.ReadFile(filepath.Join(dir, fileName)) //nolint:gosec // a fixed name inside the state directory
	if errors.Is(err, os.ErrNotExist) {
		return Engagement{}, fmt.Errorf("%w %q in %s: \"spackle engagement list\" shows the engagements, \"spackle engagement new\" creates one", ErrNotFound, name, filepath.ToSlash(Root(stateDir)))
	}
	if err != nil {
		return Engagement{}, err
	}
	var e Engagement
	md, err := toml.Decode(string(raw), &e)
	if err != nil {
		return Engagement{}, fmt.Errorf("engagement %q: %s is not valid: %w", name, fileName, err)
	}
	if un := md.Undecoded(); len(un) > 0 {
		return Engagement{}, fmt.Errorf("engagement %q: %s has unknown keys: %v", name, fileName, un)
	}
	if e.Name != name {
		return Engagement{}, fmt.Errorf("engagement %q: %s names %q", name, fileName, e.Name)
	}
	e.dir = dir
	if e.Contacts == nil {
		e.Contacts = []string{}
	}
	if e.Directories == nil {
		e.Directories = []string{}
	}
	if e.Hosts == nil {
		e.Hosts = []string{}
	}
	return e, nil
}

// List returns every engagement of the state directory, by name. An
// engagement that cannot be read is left out and its error returned with
// the others.
func List(stateDir string) ([]Engagement, []error) {
	entries, err := os.ReadDir(Root(stateDir))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, []error{err}
	}
	var out []Engagement
	var errs []error
	for _, en := range entries {
		if !en.IsDir() || CheckName(en.Name()) != nil {
			continue
		}
		e, err := Load(stateDir, en.Name())
		if err != nil {
			errs = append(errs, err)
			continue
		}
		out = append(out, e)
	}
	return out, errs
}

// OutsideWindow says why now falls outside the engagement's dates, or ""
// when it falls within them. The dates are days in the operator's local
// time, and both are inclusive; an engagement without them has no window.
func (e Engagement) OutsideWindow(now time.Time) string {
	today := now.Local().Format(time.DateOnly)
	switch {
	case e.Start != "" && today < e.Start:
		return fmt.Sprintf("engagement %q starts on %s", e.Name, e.Start)
	case e.End != "" && today > e.End:
		return fmt.Sprintf("engagement %q ended on %s", e.Name, e.End)
	}
	return ""
}

// CheckDirectory refuses a directory that is not one of the engagement's
// directories or inside one, judged after its links are resolved.
func (e Engagement) CheckDirectory(target string) error {
	resolved, err := resolveDir(target)
	if err != nil {
		return fmt.Errorf("the target %q cannot be checked against engagement %q: %w", target, e.Name, err)
	}
	for _, d := range e.Directories {
		if resolved == d || strings.HasPrefix(resolved, d+string(filepath.Separator)) {
			return nil
		}
	}
	if len(e.Directories) == 0 {
		return fmt.Errorf("engagement %q has no directories in its scope, so no code scan is part of it", e.Name)
	}
	return fmt.Errorf("%s is outside the scope of engagement %q, which allows code scans of %s", filepath.ToSlash(resolved), e.Name, strings.Join(slashed(e.Directories), ", "))
}

func slashed(ps []string) []string {
	out := make([]string, len(ps))
	for i, p := range ps {
		out[i] = filepath.ToSlash(p)
	}
	return out
}

// Attached is one run of the engagement.
type Attached struct {
	RunID      string    `json:"run_id"`
	AttachedAt time.Time `json:"attached_at"`
}

// Attach records a run as part of the engagement. A run attached already
// is not added again.
func (e Engagement) Attach(runID string, now time.Time) error {
	if e.Closed {
		return fmt.Errorf("engagement %q was closed on %s: no run can be added to it", e.Name, e.ClosedAt.Format(time.DateOnly))
	}
	runs, err := e.Runs()
	if err != nil {
		return err
	}
	if slices.ContainsFunc(runs, func(a Attached) bool { return a.RunID == runID }) {
		return nil
	}
	line, err := json.Marshal(Attached{RunID: runID, AttachedAt: now.UTC().Truncate(time.Second)})
	if err != nil {
		return err
	}
	f, err := os.OpenFile(filepath.Join(e.dir, runsFile), os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600) //nolint:gosec // a fixed name inside the engagement folder
	if err != nil {
		return err
	}
	if _, err := f.Write(append(line, '\n')); err != nil {
		_ = f.Close()
		return err
	}
	return f.Close()
}

// Runs lists the engagement's runs in the order they were attached.
func (e Engagement) Runs() ([]Attached, error) {
	f, err := os.Open(filepath.Join(e.dir, runsFile)) //nolint:gosec // a fixed name inside the engagement folder
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	var out []Attached
	sc := bufio.NewScanner(f)
	for n := 1; sc.Scan(); n++ {
		if strings.TrimSpace(sc.Text()) == "" {
			continue
		}
		var a Attached
		if err := json.Unmarshal(sc.Bytes(), &a); err != nil || a.RunID == "" {
			return nil, fmt.Errorf("engagement %q: line %d of %s is not a run", e.Name, n, runsFile)
		}
		out = append(out, a)
	}
	return out, sc.Err()
}
