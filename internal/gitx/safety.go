// The check that refuses a repository whose own configuration names a
// program for git to run.

package gitx

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
)

// ErrUnsafeConfig is returned, instead of running git, for a repository
// whose own configuration names a program for git to run. It also matches
// ErrNotRepo, so callers treat such a directory as one that is not in git.
var ErrUnsafeConfig = errors.New("the repository's own git configuration names a program for git to run")

type unsafeConfigError struct{ key string }

func (e unsafeConfigError) Error() string {
	return fmt.Sprintf("%s (%s), so Spackle does not run git on it. Remove that setting from .git/config to scan it as a repository", ErrUnsafeConfig, e.key)
}

func (e unsafeConfigError) Is(target error) bool {
	return target == ErrUnsafeConfig || target == ErrNotRepo
}

// MinGitVersion is the oldest git whose configuration listing the check
// below can read (git config --show-scope).
const MinGitVersion = "2.26"

// uncheckedConfigError is returned for a repository whose configuration
// git could not list, so it was not checked.
type uncheckedConfigError struct{ detail string }

func (e uncheckedConfigError) Error() string {
	return fmt.Sprintf("git could not list the repository's own configuration (%s), so it was not checked and Spackle does not run git on it. Spackle needs git %s or later; check that .git/config can be read", e.detail, MinGitVersion)
}

func (e uncheckedConfigError) Is(target error) bool {
	return target == ErrUnsafeConfig || target == ErrNotRepo
}

// lazyFetchError is returned for a partial clone when the installed git
// cannot be told not to fetch missing objects on demand from the remote
// the repository names.
type lazyFetchError struct{ key string }

func (e lazyFetchError) Error() string {
	return fmt.Sprintf("the repository is a partial clone (%s) and the installed git cannot be told not to fetch missing objects from its remote, so Spackle does not run git on it. Upgrade git to 2.45 or later", e.key)
}

func (e lazyFetchError) Is(target error) bool {
	return target == ErrUnsafeConfig || target == ErrNotRepo
}

// promisorKey reports whether a configuration key makes the repository a
// partial clone, whose commands can fetch from a remote.
func promisorKey(key string) bool {
	k := strings.ToLower(key)
	return k == "extensions.partialclone" || strings.HasPrefix(k, "remote.") && strings.HasSuffix(k, ".promisor")
}

// localCommandKey reports whether a repository-level configuration key
// names a program that git runs. Overrides on the command line cannot
// cover them all (a filter or diff driver has a name the repository
// chooses), so a repository that sets one is not given to git at all.
// The network keys matter only to commands that reach a remote.
func localCommandKey(key string, network bool) bool {
	k := strings.ToLower(key)
	sub, last := "", k
	if i := strings.LastIndexByte(k, '.'); i >= 0 {
		last = k[i+1:]
	}
	if i := strings.IndexByte(k, '.'); i >= 0 {
		sub = k[:i]
	}
	switch {
	case sub == "filter" && (last == "clean" || last == "smudge" || last == "process"):
		return true
	case sub == "diff" && (k == "diff.external" || last == "textconv" || last == "command"):
		return true
	case sub == "merge" && last == "driver":
		return true
	case k == "core.alternaterefscommand", k == "uploadpack.packobjectshook":
		return true
	}
	if !network {
		return false
	}
	switch {
	case k == "core.sshcommand", k == "core.gitproxy", k == "core.askpass":
		return true
	case k == "core.fsmonitor":
		// The GitHub CLI runs git itself, without Spackle's overrides,
		// after the push of --pr.
		return true
	case sub == "credential" && last == "helper":
		return true
	case sub == "remote" && (last == "receivepack" || last == "uploadpack" || last == "proxy"):
		return true
	}
	return false
}

// canDisableLazyFetch reports whether the installed git can be told not to
// fetch missing objects of a partial clone on demand. baseEnv sets
// GIT_NO_LAZY_FETCH, which came with the --no-lazy-fetch option; a git
// that does not know the option ignores the variable. A test replaces it.
var canDisableLazyFetch = func(ctx context.Context) bool {
	lazyFetchOnce.Do(func() {
		cmd := exec.CommandContext(ctx, "git", "--no-lazy-fetch", "version") //nolint:gosec // fixed program and arguments
		cmd.Env = baseEnv()
		lazyFetchOK = cmd.Run() == nil
	})
	return lazyFetchOK
}

// CanDisableLazyFetch reports whether the installed git can be told not to
// fetch missing objects of a partial clone on demand. Without it a partial
// clone is refused.
func CanDisableLazyFetch(ctx context.Context) bool { return canDisableLazyFetch(ctx) }

var (
	lazyFetchOnce sync.Once
	lazyFetchOK   bool
)

// configListArgs list the configuration with scope and origin. A test
// replaces them to stand in for a git that does not know an option.
var configListArgs = []string{"config", "--list", "--show-scope", "--show-origin", "-z"}

// checkLocalConfig refuses a repository whose own configuration (local or
// worktree scope, includes resolved) sets a key localCommandKey names.
// Listing the configuration runs nothing. Outside a repository it returns
// nil and leaves the error to the command itself.
func checkLocalConfig(ctx context.Context, dir string, network bool) error {
	// One listing gives the keys and, with their origins, the include
	// directives: each entry is scope, origin and "key\nvalue", NUL
	// separated.
	cmd := exec.CommandContext(ctx, "git", configListArgs...) //nolint:gosec // fixed program and arguments
	cmd.Dir = dir
	cmd.Env = baseEnv()
	var stderr strings.Builder
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		// Outside a repository, or with no git, the command that follows
		// reports it. Inside one the configuration was not checked: an
		// older git that lacks an option, or a file it cannot read.
		probe := exec.CommandContext(ctx, "git", "rev-parse", "--git-dir") //nolint:gosec // fixed program and arguments
		probe.Dir = dir
		probe.Env = baseEnv()
		if probe.Run() != nil {
			return nil //nolint:nilerr // not a repository: the command that follows reports it
		}
		detail := strings.TrimSpace(stderr.String())
		if i := strings.IndexByte(detail, '\n'); i >= 0 {
			detail = detail[:i]
		}
		if detail == "" {
			detail = err.Error()
		}
		if len(detail) > 200 {
			detail = detail[:200]
		}
		return uncheckedConfigError{detail: detail}
	}
	var keys, incs []string
	// git prints the origin of the repository's own files relative to
	// the directory it works from, the top of the work tree (or the git
	// directory of a bare repository), not relative to dir. It is asked
	// for only when an include needs it.
	base := ""
	originBase := func() string {
		if base == "" {
			base = gitWorkDir(ctx, dir)
		}
		return base
	}
	parts := strings.Split(string(out), "\x00")
	for i := 0; i+2 < len(parts); i += 3 {
		scope, origin := parts[i], parts[i+1]
		key, value, _ := strings.Cut(parts[i+2], "\n")
		if scope != "local" && scope != "worktree" {
			continue
		}
		keys = append(keys, key)
		if includeKey.MatchString(key) {
			if f, ok := includeFile(originBase(), origin, value); ok && !slices.Contains(incs, f) {
				incs = append(incs, f)
			}
		}
		// In a partial clone a local command can fetch from the promisor
		// remote, so the remote's programs matter to every command, and
		// git must be able to turn that fetching off.
		if promisorKey(key) {
			network = true
			if !canDisableLazyFetch(ctx) {
				return lazyFetchError{key: strings.ToLower(key)}
			}
		}
	}
	for _, key := range keys {
		if !localCommandKey(key, network) {
			continue
		}
		// core.fsmonitor names a program unless it is a boolean, which
		// turns git's own built-in monitor on or off (Scalar sets it).
		if strings.EqualFold(key, "core.fsmonitor") && boolConfig(ctx, dir, key) {
			continue
		}
		return unsafeConfigError{key: key}
	}
	// The listing only expands a conditional include whose condition holds
	// here and now. One that holds elsewhere (on a branch Spackle creates,
	// in a fix worktree) is read directly: every file the repository's own
	// config includes, under any condition, is checked like the config.
	// The listing names every include directive of the local and worktree
	// files, whatever its condition, and also those of the files it did
	// expand; checkIncluded follows the includes of each file it reads.
	for _, inc := range incs {
		if err := checkIncluded(ctx, dir, inc, network, 0); err != nil {
			return err
		}
	}
	return nil
}

// gitWorkDir returns the directory git resolves the repository's relative
// config origins against: the top of the work tree, or the git directory
// of a bare repository. On failure it returns dir, as before.
func gitWorkDir(ctx context.Context, dir string) string {
	for _, args := range [][]string{{"rev-parse", "--show-toplevel"}, {"rev-parse", "--absolute-git-dir"}} {
		cmd := exec.CommandContext(ctx, "git", args...) //nolint:gosec // fixed program and arguments
		cmd.Dir = dir
		cmd.Env = baseEnv()
		if out, err := cmd.Output(); err == nil {
			if p := strings.TrimSpace(string(out)); p != "" {
				return filepath.FromSlash(p)
			}
		}
	}
	return dir
}

// includeKey matches the key of an include directive, plain or
// conditional, in the lower case git lists keys in.
var includeKey = regexp.MustCompile(`^include(if\..*)?\.path$`)

// includeFile resolves the value of an include directive found in the
// config file origin (as --show-origin prints it) as git resolves it.
func includeFile(dir, origin, value string) (string, bool) {
	if value == "" {
		return "", false
	}
	origin = strings.TrimPrefix(origin, "file:")
	if !filepath.IsAbs(origin) {
		origin = filepath.Join(dir, origin)
	}
	switch {
	case strings.HasPrefix(value, "~/"):
		home, err := os.UserHomeDir()
		if err != nil {
			return "", false
		}
		return filepath.Join(home, value[2:]), true
	case !filepath.IsAbs(value):
		return filepath.Join(filepath.Dir(origin), value), true
	}
	return value, true
}

// maxIncludeDepth is how deep includes are followed; git itself stops at 10.
const maxIncludeDepth = 10

// includes returns the files that the config read with scope (a scope
// flag, or "--file" with file) includes, plainly or under a condition,
// with relative paths resolved as git resolves them.
func includes(ctx context.Context, dir, scope, file string) []string {
	args := []string{"config", scope}
	if file != "" {
		args = append(args, file)
	}
	args = append(args, "-z", "--show-origin", "--get-regexp", `^include(if\..*)?\.path$`)
	cmd := exec.CommandContext(ctx, "git", args...) //nolint:gosec // fixed program, the path is an argument
	cmd.Dir = dir
	cmd.Env = baseEnv()
	out, err := cmd.Output()
	if err != nil {
		return nil // no includes (exit 1), or no config
	}
	parts := strings.Split(string(out), "\x00")
	var files []string
	for i := 0; i+1 < len(parts); i += 2 {
		_, value, _ := strings.Cut(parts[i+1], "\n")
		if f, ok := includeFile(dir, parts[i], value); ok {
			files = append(files, f)
		}
	}
	return files
}

// checkIncluded refuses an included config file that sets a key naming a
// program, and follows its own includes. A missing file is skipped, as git
// skips it.
func checkIncluded(ctx context.Context, dir, file string, network bool, depth int) error {
	if depth >= maxIncludeDepth {
		return unsafeConfigError{key: "include.path"}
	}
	if st, err := os.Stat(file); err != nil || st.IsDir() {
		return nil //nolint:nilerr // git skips an include it cannot read
	}
	cmd := exec.CommandContext(ctx, "git", "config", "--file", file, "--list", "--name-only") //nolint:gosec // fixed program, the path is an argument
	cmd.Dir = dir
	cmd.Env = baseEnv()
	out, err := cmd.Output()
	if err != nil {
		// git cannot parse it, so neither can the check: refuse.
		return unsafeConfigError{key: "include.path"}
	}
	keys := strings.Split(strings.TrimSpace(string(out)), "\n")
	for _, key := range keys {
		if promisorKey(key) {
			network = true
			if !canDisableLazyFetch(ctx) {
				return lazyFetchError{key: strings.ToLower(key)}
			}
		}
	}
	for _, key := range keys {
		if key == "" || !localCommandKey(key, network) {
			continue
		}
		if strings.EqualFold(key, "core.fsmonitor") && fileBoolConfig(ctx, dir, file, key) {
			continue
		}
		return unsafeConfigError{key: key}
	}
	for _, inc := range includes(ctx, dir, "--file", file) {
		if err := checkIncluded(ctx, dir, inc, network, depth+1); err != nil {
			return err
		}
	}
	return nil
}

// fileBoolConfig reports whether every value of key in file is a boolean.
func fileBoolConfig(ctx context.Context, dir, file, key string) bool {
	cmd := exec.CommandContext(ctx, "git", "config", "--file", file, "--get-all", key) //nolint:gosec // fixed program, the path is an argument
	cmd.Dir = dir
	cmd.Env = baseEnv()
	out, err := cmd.Output()
	return err == nil && allBooleans(string(out))
}

// allBooleans reports whether every line of out is a git boolean.
func allBooleans(out string) bool {
	for _, v := range strings.Split(strings.TrimSpace(out), "\n") {
		switch strings.ToLower(strings.TrimSpace(v)) {
		case "true", "false", "yes", "no", "on", "off", "1", "0", "":
		default:
			return false
		}
	}
	return true
}

// boolConfig reports whether every value of key that git would read in dir
// is a git boolean: every scope, the worktree config, and included files.
// A scope flag would skip includes and the worktree config. Reading a
// value runs nothing.
func boolConfig(ctx context.Context, dir, key string) bool {
	cmd := exec.CommandContext(ctx, "git", "config", "--includes", "--get-all", key) //nolint:gosec // fixed program and arguments
	cmd.Dir = dir
	cmd.Env = baseEnv()
	out, err := cmd.Output()
	return err == nil && allBooleans(string(out))
}

func networkCommand(args []string) bool {
	if len(args) == 0 {
		return false
	}
	switch args[0] {
	case "push", "fetch", "pull", "ls-remote":
		return true
	}
	return false
}
