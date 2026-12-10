package engagement

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/BurntSushi/toml"

	"github.com/TMHSDigital/spackle/internal/finding"
)

// maxWriteUpSize bounds one library file.
const maxWriteUpSize = 256 << 10

var classRe = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,63}$`)

// WriteUp is the operator's reusable text for one class of finding: its
// title, what it is, how to fix it, and where to read more. An empty field
// is not used, so a later write-up (or the built-in text) fills it.
type WriteUp struct {
	Title       string   `toml:"title" json:"title"`
	Description string   `toml:"description" json:"description"`
	Remediation string   `toml:"remediation" json:"remediation"`
	References  []string `toml:"references" json:"references"`
	// Source says where each field came from: built-in, library or
	// engagement. Set when the write-ups are resolved.
	Source string `toml:"-" json:"source"`
}

// LibraryDir is the operator's library, shared by every engagement of a
// state directory: one file per class, named <class>.toml.
func LibraryDir(stateDir string) string { return filepath.Join(stateDir, "library") }

// LibraryDir is the engagement's own library, whose write-ups win over the
// shared one.
func (e Engagement) LibraryDir() string { return filepath.Join(e.dir, libraryDir) }

// LoadLibrary reads every <class>.toml in dir. A missing directory is an
// empty library.
func LoadLibrary(dir string) (map[string]WriteUp, error) {
	entries, err := os.ReadDir(dir)
	if errors.Is(err, os.ErrNotExist) {
		return map[string]WriteUp{}, nil
	}
	if err != nil {
		return nil, err
	}
	out := map[string]WriteUp{}
	for _, en := range entries {
		name := en.Name()
		class, ok := strings.CutSuffix(name, ".toml")
		if !ok || en.IsDir() {
			continue
		}
		if !classRe.MatchString(class) {
			return nil, fmt.Errorf("library %s: %s is not named after a finding class (lowercase letters, digits and dashes, such as sql-injection.toml)", filepath.ToSlash(dir), name)
		}
		p := filepath.Join(dir, name)
		fi, err := os.Lstat(p)
		if err != nil {
			return nil, err
		}
		if !fi.Mode().IsRegular() {
			return nil, fmt.Errorf("library %s: %s is not a regular file", filepath.ToSlash(dir), name)
		}
		if fi.Size() > maxWriteUpSize {
			return nil, fmt.Errorf("library %s: %s is larger than %d KiB", filepath.ToSlash(dir), name, maxWriteUpSize>>10)
		}
		raw, err := os.ReadFile(p) //nolint:gosec // a file of the operator's library
		if err != nil {
			return nil, err
		}
		var w WriteUp
		md, err := toml.Decode(string(raw), &w)
		if err != nil {
			return nil, fmt.Errorf("library %s: %w", filepath.ToSlash(p), err)
		}
		if un := md.Undecoded(); len(un) > 0 {
			return nil, fmt.Errorf("library %s: unknown keys %v: a write-up has title, description, remediation and references", filepath.ToSlash(p), un)
		}
		out[class] = w
	}
	return out, nil
}

// WriteUps returns the write-up of each class: the built-in text, then the
// shared library, then the engagement's own library, each later one
// replacing the fields it sets.
func (e Engagement) WriteUps(stateDir string, classes []string) (map[string]WriteUp, error) {
	shared, err := LoadLibrary(LibraryDir(stateDir))
	if err != nil {
		return nil, err
	}
	own, err := LoadLibrary(e.LibraryDir())
	if err != nil {
		return nil, err
	}
	out := map[string]WriteUp{}
	for _, class := range classes {
		info := finding.Info(class)
		w := WriteUp{Title: info.Name, Remediation: info.Fix, References: []string{}, Source: "built-in"}
		if w.Title == "" {
			w.Title = class
		}
		var sources []string
		for _, layer := range []struct {
			name string
			w    WriteUp
			ok   bool
		}{{"library", shared[class], has(shared, class)}, {"engagement", own[class], has(own, class)}} {
			if !layer.ok {
				continue
			}
			sources = append(sources, layer.name)
			if s := strings.TrimSpace(layer.w.Title); s != "" {
				w.Title = s
			}
			if s := strings.TrimSpace(layer.w.Description); s != "" {
				w.Description = s
			}
			if s := strings.TrimSpace(layer.w.Remediation); s != "" {
				w.Remediation = s
			}
			if len(layer.w.References) > 0 {
				w.References = slices.Clone(layer.w.References)
			}
		}
		if len(sources) > 0 {
			w.Source = strings.Join(sources, "+")
		}
		out[class] = w
	}
	return out, nil
}

func has(m map[string]WriteUp, k string) bool {
	_, ok := m[k]
	return ok
}
