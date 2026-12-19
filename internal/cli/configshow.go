package cli

import (
	"bytes"
	"fmt"
	"io"
	"os"
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/BurntSushi/toml"

	"github.com/TMHSDigital/spackle/internal/config"
)

// configSetting is one effective setting and where its value came from.
type configSetting struct {
	Key    string `json:"key"`
	Value  string `json:"value"` // as TOML writes it
	Origin string `json:"origin"`
}

// configEnv is an environment variable the configuration names. Its value
// is never shown, only whether it is set.
type configEnv struct {
	Name string `json:"name"`
	For  string `json:"for"`
	Set  bool   `json:"set"`
}

type configResult struct {
	File       string          `json:"file"`        // the file read, or ""
	Named      bool            `json:"named"`       // named with --config, not found
	Settings   []configSetting `json:"settings"`    // every effective setting
	NotApplied []string        `json:"not_applied"` // keys of a found file that were left out
	Env        []configEnv     `json:"env"`
}

// The origins of a setting.
const (
	originDefault = "default"
	originFile    = "file"
	originFlag    = "flag"
)

// runConfig prints the configuration a run would use and where each value
// came from (#317). It runs the same load path as scan, needs no network
// and never prints a secret: only the names of the variables that hold
// them, and whether each is set.
func runConfig(env Env, args []string) int {
	fs := newFlagSet(env, "config", "",
		"Show the configuration a scan run here would use, with the same --config and flags, and where each\n"+
			"value came from: the default, the file, or a flag. Keys of a spackle.toml found in the working\n"+
			"directory that are not applied are listed with the reason. Secrets are never shown: only the names\n"+
			"of the environment variables that hold them, and whether each is set. Nothing is sent anywhere.")
	var g globalFlags
	g.register(fs)
	pos, err := parseInterleaved(fs, args)
	if err != nil {
		return flagExit(err)
	}
	if len(pos) > 0 {
		fmt.Fprintf(env.Stderr, "spackle config: unexpected argument %q\n", pos[0])
		return ExitUsage
	}
	file, path, err := config.Load(g.configPath)
	if err != nil {
		fmt.Fprintf(env.Stderr, "spackle config: %v\n", err)
		return ExitUsage
	}
	final, err := g.load(io.Discard)
	if err != nil {
		fmt.Fprintf(env.Stderr, "spackle config: %v\n", err)
		return ExitUsage
	}
	res, err := effectiveConfig(config.Default(), file, final)
	if err != nil {
		fmt.Fprintf(env.Stderr, "spackle config: %v\n", err)
		return ExitError
	}
	res.File, res.Named = path, g.configPath != ""
	res.NotApplied = append([]string{}, file.Ignored...)
	env.setResult(res)
	if env.JSON {
		return ExitOK
	}
	w := env.Stdout
	switch {
	case path == "":
		fmt.Fprintln(w, "# No config file: the defaults and the flags.")
	case res.Named:
		fmt.Fprintf(w, "# Read from %s (named with --config).\n", path)
	default:
		fmt.Fprintf(w, "# Read from %s, found in the working directory.\n", path)
	}
	fmt.Fprintln(w, "# Each value is followed by where it came from.")
	width := 0
	for _, s := range res.Settings {
		width = max(width, len(s.Key)+3+len(s.Value))
	}
	for _, s := range res.Settings {
		origin := s.Origin
		if origin == originFile {
			origin = path
		}
		fmt.Fprintf(w, "%-*s  # %s\n", width, s.Key+" = "+s.Value, origin)
	}
	if len(res.NotApplied) > 0 {
		fmt.Fprintf(w, "\n# Not applied from %s, because a file found in the working directory is usually the code\n# being scanned: %s. Pass --config %s to apply them.\n", path, strings.Join(res.NotApplied, ", "), path)
	}
	if len(res.Env) > 0 {
		fmt.Fprintln(w, "\n# Environment variables the configuration names (values are never shown):")
		for _, e := range res.Env {
			state := "not set"
			if e.Set {
				state = "set"
			}
			fmt.Fprintf(w, "#   %s (%s): %s\n", e.Name, e.For, state)
		}
	}
	return ExitOK
}

// effectiveConfig lists every setting of final with its origin: a flag
// when it differs from the file's value, the file when that differs from
// the default, and the default otherwise.
func effectiveConfig(def, file, final config.Config) (configResult, error) {
	flat := func(c config.Config) (map[string]string, error) {
		var buf bytes.Buffer
		if err := toml.NewEncoder(&buf).Encode(c); err != nil {
			return nil, err
		}
		var m map[string]any
		if _, err := toml.Decode(buf.String(), &m); err != nil {
			return nil, err
		}
		out := map[string]string{}
		flatten("", m, out)
		return out, nil
	}
	d, err := flat(def)
	if err != nil {
		return configResult{}, err
	}
	f, err := flat(file)
	if err != nil {
		return configResult{}, err
	}
	x, err := flat(final)
	if err != nil {
		return configResult{}, err
	}
	res := configResult{Settings: []configSetting{}, NotApplied: []string{}, Env: []configEnv{}}
	keys := make([]string, 0, len(x))
	for k := range x {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		origin := originDefault
		switch {
		case x[k] != f[k]:
			origin = originFlag
		case f[k] != d[k]:
			origin = originFile
		}
		res.Settings = append(res.Settings, configSetting{Key: k, Value: x[k], Origin: origin})
	}
	res.Env = envNames(final, x)
	return res, nil
}

// flatten writes the leaves of a decoded TOML table as dotted keys.
func flatten(prefix string, v any, out map[string]string) {
	switch t := v.(type) {
	case map[string]any:
		for k, e := range t {
			key := k
			if prefix != "" {
				key = prefix + "." + k
			}
			flatten(key, e, out)
		}
	case []map[string]any:
		for i, e := range t {
			flatten(prefix+"["+strconv.Itoa(i)+"]", e, out)
		}
	default:
		out[prefix] = tomlValue(v)
	}
}

// tomlValue writes a leaf value as TOML does.
func tomlValue(v any) string {
	switch t := v.(type) {
	case string:
		return strconv.Quote(t)
	case []any:
		parts := make([]string, len(t))
		for i, e := range t {
			parts[i] = tomlValue(e)
		}
		return "[" + strings.Join(parts, ", ") + "]"
	default:
		return fmt.Sprint(t)
	}
}

// envNames lists the environment variables the configuration names: every
// *_env key, and the conventional key variable of a provider that names
// none.
func envNames(c config.Config, flat map[string]string) []configEnv {
	var out []configEnv
	seen := map[string]bool{}
	add := func(name, what string) {
		if name == "" || seen[name+"\x00"+what] {
			return
		}
		seen[name+"\x00"+what] = true
		v, ok := os.LookupEnv(name)
		out = append(out, configEnv{Name: name, For: what, Set: ok && v != ""})
	}
	for k, v := range flat {
		if strings.HasSuffix(k, "_env") {
			name, err := strconv.Unquote(v)
			if err == nil {
				add(name, k)
			}
		}
	}
	models := map[string]config.Model{"model": c.Model}
	for stage, m := range c.Stages {
		models["stages."+stage] = m
	}
	for where, m := range models {
		if m.Provider != "" && m.APIKeyEnv == "" {
			add(config.DefaultKeyEnv(m.Provider), where+", the default for "+m.Provider)
		}
	}
	slices.SortFunc(out, func(a, b configEnv) int {
		if c := strings.Compare(a.Name, b.Name); c != 0 {
			return c
		}
		return strings.Compare(a.For, b.For)
	})
	return out
}
