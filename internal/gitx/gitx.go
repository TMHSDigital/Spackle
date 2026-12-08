// Package gitx wraps the git command line for the few operations Spackle
// needs: reading the commit, cloning a target, creating a worktree for
// fixes, reading history, and bisecting.
//
// Every call passes arguments as a vector, never through a shell, and
// disables hooks and prompts so a hostile repository cannot run code or
// block the run by asking for credentials.
package gitx

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/TMHSDigital/spackle/internal/textx"
)

// ErrNotRepo is returned when a directory is not inside a git work tree.
var ErrNotRepo = errors.New("not a git repository")

// Available reports whether git is on PATH.
func Available() bool {
	_, err := exec.LookPath("git")
	return err == nil
}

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

// baseArgs keep a target repository from executing code through git
// itself: hooks go to an empty location, fsmonitor and signature display
// are off, and the protocols that can run a program are refused.
var baseArgs = []string{
	"-c", "core.hooksPath=" + os.DevNull,
	"-c", "core.fsmonitor=false",
	"-c", "log.showSignature=false",
	"-c", "protocol.ext.allow=never",
	"-c", "protocol.file.allow=user",
}

// repoEnv names the variables that point git at a repository. A
// pre-commit hook runs with some of them set to the operator's
// repository, so baseEnv drops them for every gitx command. The reads of
// the staged content put the hook's index back: see indexEnv.
var repoEnv = []string{"GIT_DIR=", "GIT_WORK_TREE=", "GIT_INDEX_FILE=", "GIT_OBJECT_DIRECTORY=", "GIT_ALTERNATE_OBJECT_DIRECTORIES=", "GIT_COMMON_DIR=", "GIT_NAMESPACE=", "GIT_PREFIX="}

func baseEnv() []string {
	// Drop repository-locating variables so a call made from a git hook
	// (pre-commit sets GIT_DIR / GIT_INDEX_FILE, among others) still
	// operates on the directory passed with -C, not the hook's repository.
	env := make([]string, 0, 64)
	for _, kv := range os.Environ() {
		if slices.ContainsFunc(repoEnv, func(p string) bool { return strings.HasPrefix(kv, p) }) {
			continue
		}
		env = append(env, kv)
	}
	return append(env,
		"GIT_TERMINAL_PROMPT=0",
		"GIT_ASKPASS=",
		"GIT_CONFIG_NOSYSTEM=1",
		"GIT_ATTR_NOSYSTEM=1",
		"GIT_OPTIONAL_LOCKS=0",
		// A partial clone fetches missing objects on demand from any
		// command that reads them (show, archive, checkout), which runs the
		// remote's transport programs. Spackle never wants that.
		"GIT_NO_LAZY_FETCH=1",
		// runEnv tells "not a git repository" and a refused lazy fetch
		// apart from other failures by git's message, and git translates
		// its messages. These two make it print them untranslated; they
		// come last, so they win over the operator's own values.
		"LC_ALL=C",
		"LANGUAGE=C",
	)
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

// checkLocalConfig refuses a repository whose own configuration (local or
// worktree scope, includes resolved) sets a key localCommandKey names.
// Listing the configuration runs nothing. Outside a repository it returns
// nil and leaves the error to the command itself.
func checkLocalConfig(ctx context.Context, dir string, network bool) error {
	// One listing gives the keys and, with their origins, the include
	// directives: each entry is scope, origin and "key\nvalue", NUL
	// separated.
	cmd := exec.CommandContext(ctx, "git", "config", "--list", "--show-scope", "--show-origin", "-z") //nolint:gosec // fixed program and arguments
	cmd.Dir = dir
	cmd.Env = baseEnv()
	out, err := cmd.Output()
	if err != nil {
		// Not a repository, or no git: the command that follows reports it.
		return nil //nolint:nilerr // the listing failing is not the caller's error
	}
	var keys, incs []string
	parts := strings.Split(string(out), "\x00")
	for i := 0; i+2 < len(parts); i += 3 {
		scope, origin := parts[i], parts[i+1]
		key, value, _ := strings.Cut(parts[i+2], "\n")
		if scope != "local" && scope != "worktree" {
			continue
		}
		keys = append(keys, key)
		if includeKey.MatchString(key) {
			if f, ok := includeFile(dir, origin, value); ok && !slices.Contains(incs, f) {
				incs = append(incs, f)
			}
		}
		// In a partial clone a local command can fetch from the promisor
		// remote, so the remote's programs matter to every command.
		k := strings.ToLower(key)
		if k == "extensions.partialclone" || strings.HasPrefix(k, "remote.") && strings.HasSuffix(k, ".promisor") {
			network = true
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
	for _, key := range strings.Split(strings.TrimSpace(string(out)), "\n") {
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

// run executes git in dir and returns trimmed stdout.
func run(ctx context.Context, dir string, args ...string) (string, error) {
	return runEnv(ctx, dir, baseEnv(), args...)
}

// runIndex is run for the commands that read what is staged in the
// repository at dir: see indexEnv.
func runIndex(ctx context.Context, dir string, args ...string) (string, error) {
	return runEnv(ctx, dir, indexEnv(ctx, dir), args...)
}

// indexEnv returns baseEnv, plus the index a git hook was started with when
// that index belongs to the repository at dir. git commit -a and git commit
// <path> build the commit in a temporary index and name it to the
// pre-commit hook in GIT_INDEX_FILE; the default index does not hold what is
// being committed. The variable is kept only when it names a file in the
// git directory of dir, so the index of another repository is never read.
func indexEnv(ctx context.Context, dir string) []string {
	env := baseEnv()
	index := os.Getenv("GIT_INDEX_FILE")
	if index == "" {
		return env
	}
	// Git resolves a relative name against the directory the hook starts
	// in, which is the directory this process started in.
	abs, err := filepath.Abs(index)
	if err != nil {
		return env
	}
	gitDir, err := absoluteGitDir(ctx, dir)
	if err != nil {
		return env
	}
	holder, err := os.Stat(filepath.Dir(abs)) //nolint:gosec // G703: only compared with the repository's git directory, never opened
	if err != nil {
		return env
	}
	own, err := os.Stat(gitDir)
	if err != nil || !os.SameFile(holder, own) {
		return env
	}
	return append(env, "GIT_INDEX_FILE="+abs)
}

// gitDirs remembers the git directory of each directory indexEnv was asked
// about. A staged scan reads the index several times for one directory,
// and its git directory does not change during the run. Only an answer is
// kept: a directory that is not (yet) a repository is asked again.
var gitDirs sync.Map // dir -> absolute git directory

// absoluteGitDir returns the git directory of the repository at dir.
func absoluteGitDir(ctx context.Context, dir string) (string, error) {
	if d, ok := gitDirs.Load(dir); ok {
		return d.(string), nil
	}
	d, err := run(ctx, dir, "rev-parse", "--absolute-git-dir")
	if err != nil {
		return "", err
	}
	gitDirs.Store(dir, d)
	return d, nil
}

func runEnv(ctx context.Context, dir string, env []string, args ...string) (string, error) {
	out, _, err := runCapped(ctx, dir, env, 0, args...)
	return out, err
}

// capped keeps the first limit bytes written to it and counts the rest.
type capped struct {
	buf     bytes.Buffer
	limit   int
	dropped int
}

func (c *capped) Write(p []byte) (int, error) {
	keep := len(p)
	if c.limit > 0 {
		keep = min(keep, c.limit-c.buf.Len())
	}
	c.buf.Write(p[:keep])
	c.dropped += len(p) - keep
	return len(p), nil
}

// runCapped is runEnv that keeps at most limit bytes of git's output (all
// of it when limit is 0) and returns how many bytes it left out. git still
// runs to its end; the rest of what it prints is read and dropped.
func runCapped(ctx context.Context, dir string, env []string, limit int, args ...string) (string, int, error) {
	if dir != "" {
		if err := checkLocalConfig(ctx, dir, networkCommand(args)); err != nil {
			return "", 0, err
		}
	}
	cmd := exec.CommandContext(ctx, "git", append(append([]string{}, baseArgs...), args...)...) //nolint:gosec // fixed program, argument vector, no shell
	cmd.Dir = dir
	cmd.Env = env
	stdout := capped{limit: limit}
	var stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	if err := cmd.Run(); err != nil {
		msg := strings.TrimSpace(stderr.String())
		if strings.Contains(msg, "not a git repository") {
			return "", 0, ErrNotRepo
		}
		if msg == "" {
			msg = err.Error()
		}
		if strings.Contains(msg, "lazy fetching disabled") {
			return "", 0, fmt.Errorf("git %s: this is a partial clone and the objects it needs are not on this machine; Spackle does not fetch them, because fetching runs the remote's programs. Fetch them yourself (git fetch --refetch, or clone without --filter) and run again", scrubURLCreds(strings.Join(args, " ")))
		}
		return "", 0, fmt.Errorf("git %s: %s", scrubURLCreds(strings.Join(args, " ")), scrubURLCreds(firstLine(msg)))
	}
	return strings.TrimRight(stdout.buf.String(), "\r\n"), stdout.dropped, nil
}

func firstLine(s string) string {
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		return strings.TrimSpace(s[:i])
	}
	return s
}

// HeadSHA returns the full commit hash of HEAD, or ErrNotRepo.
func HeadSHA(ctx context.Context, dir string) (string, error) {
	if !Available() {
		return "", ErrNotRepo
	}
	return run(ctx, dir, "rev-parse", "HEAD")
}

// TopLevel returns the root of the work tree containing dir.
func TopLevel(ctx context.Context, dir string) (string, error) {
	if !Available() {
		return "", ErrNotRepo
	}
	return run(ctx, dir, "rev-parse", "--show-toplevel")
}

// Prefix returns the path of dir relative to the top of its work tree, with
// forward slashes and no trailing slash ("" at the top). Asking git avoids
// comparing path spellings, which differ on Windows (short names, case).
func Prefix(ctx context.Context, dir string) (string, error) {
	if !Available() {
		return "", ErrNotRepo
	}
	out, err := run(ctx, dir, "rev-parse", "--show-prefix")
	return strings.TrimSuffix(out, "/"), err
}

// Tracked reports whether every given path (relative to dir) is tracked by
// git. A directory can sit inside some unrelated repository without being
// part of it (a temp folder under a home directory that is itself a
// repository, for example). Spackle only treats a target as "in git" when
// its files are tracked.
func Tracked(ctx context.Context, dir string, paths ...string) bool {
	if !Available() || len(paths) == 0 {
		return false
	}
	args := append([]string{"ls-files", "--error-unmatch", "--"}, paths...)
	_, err := run(ctx, dir, args...)
	return err == nil
}

// HasTracked reports whether dir contains at least one tracked file.
func HasTracked(ctx context.Context, dir string) bool {
	if !Available() {
		return false
	}
	out, err := run(ctx, dir, "ls-files", "--", ".")
	return err == nil && strings.TrimSpace(out) != ""
}

// TrackedFiles returns the files under dir that git tracks, as paths
// relative to dir with forward slashes.
func TrackedFiles(ctx context.Context, dir string) (map[string]bool, error) {
	out, err := run(ctx, dir, "ls-files", "-z", "--", ".")
	if err != nil {
		return nil, err
	}
	tracked := map[string]bool{}
	for _, f := range splitNUL(out) {
		tracked[f] = true
	}
	return tracked, nil
}

// Status returns `git status --porcelain` output. An empty string means the
// work tree is clean.
func Status(ctx context.Context, dir string) (string, error) {
	return run(ctx, dir, "status", "--porcelain")
}

// IsClean reports whether the work tree has no uncommitted changes.
func IsClean(ctx context.Context, dir string) (bool, error) {
	out, err := Status(ctx, dir)
	return out == "", err
}

// IsCleanExcept reports whether the work tree has no uncommitted changes
// outside the named top-level directory. dir must be the top of the work
// tree.
func IsCleanExcept(ctx context.Context, dir, except string) (bool, error) {
	out, err := run(ctx, dir, "status", "--porcelain", "--", ".", ":(exclude)"+except)
	return strings.TrimSpace(out) == "", err
}

// Dirty reports whether any of the given paths (relative to dir) differs
// from HEAD: modified, staged, deleted or untracked.
func Dirty(ctx context.Context, dir string, paths ...string) (bool, error) {
	if len(paths) == 0 {
		return false, nil
	}
	out, err := run(ctx, dir, append([]string{"status", "--porcelain", "--"}, paths...)...)
	return strings.TrimSpace(out) != "", err
}

// Clone makes a shallow clone of remote into dest. Submodules are not
// fetched: they are separate code the operator did not name as the target.
func Clone(ctx context.Context, remote, dest string) error {
	return CloneRef(ctx, remote, dest, "")
}

// CloneRef is Clone for a named branch or tag instead of the remote's
// default branch. An empty ref means the default branch.
func CloneRef(ctx context.Context, remote, dest, ref string) error {
	if !Available() {
		return errors.New("git is not installed: install git to scan a repository URL, or clone it yourself and pass the directory")
	}
	if strings.HasPrefix(remote, "-") {
		return fmt.Errorf("refusing git remote %q: it starts with a dash", remote)
	}
	if strings.HasPrefix(ref, "-") || strings.ContainsAny(ref, " \t\n") {
		return fmt.Errorf("refusing git ref %q: a branch or tag name cannot start with a dash or contain spaces", ref)
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Minute)
	defer cancel()
	_, err := run(ctx, "", cloneArgs(remote, ref, dest)...)
	shown := scrubURLCreds(remote)
	if err != nil {
		if ref != "" {
			return fmt.Errorf("clone %s at %s: %w. Check the URL, that the branch or tag exists, and your access; a commit hash is not accepted here", shown, ref, err)
		}
		return fmt.Errorf("clone %s: %w. Check the URL and your access, or clone it yourself and pass the directory", shown, err)
	}
	// git records the URL as given in the clone's configuration. A
	// credential in it would stay on disk with the run, so the remote is
	// set to the URL without it.
	if shown != remote {
		if _, serr := run(ctx, dest, "remote", "set-url", "origin", "--", shown); serr != nil {
			return fmt.Errorf("clone %s: the credential in the URL could not be removed from the clone's configuration: %w", shown, serr)
		}
	}
	return nil
}

// cloneArgs is the argument vector of a shallow clone of remote at ref.
func cloneArgs(remote, ref, dest string) []string {
	var args []string
	if textx.URLHasPassword(remote) {
		// The URL carries its own password. No credential helper is
		// asked, so none stores it (credential.helper=store writes it in
		// plain text, a keychain keeps it). A user name alone, as clone
		// buttons give, keeps the operator's helpers.
		args = append(args, "-c", "credential.helper=")
	}
	args = append(args, "clone", "--depth", "1", "--no-tags", "--single-branch")
	if ref != "" {
		args = append(args, "--branch", ref)
	}
	return append(args, "--", remote, dest)
}

// scrubURLCreds removes the user information from every URL in s, so an
// error or a stored URL never holds a credential typed into a target URL.
func scrubURLCreds(s string) string { return textx.StripURLCreds(s) }

// Log returns up to n one-line history entries for path (or the whole
// repository when path is empty).
func Log(ctx context.Context, dir, path string, n int) (string, error) {
	args := []string{"log", fmt.Sprintf("-n%d", n), "--date=short", "--pretty=format:%h %ad %an: %s"}
	if path != "" {
		args = append(args, "--", path)
	}
	return run(ctx, dir, args...)
}

// MaxShow is how many bytes of a commit Show returns at most.
const MaxShow = 2 << 20

// Show returns the patch of one commit, limited to path when given. A
// vendoring or formatting commit can be many megabytes and its readers use
// a few kilobytes, so the output is cut at the last line end within MaxShow
// and its last line then says how much was left out.
func Show(ctx context.Context, dir, rev, path string) (string, error) {
	if strings.HasPrefix(rev, "-") {
		return "", fmt.Errorf("revision %q is not valid", rev)
	}
	// --no-textconv and --no-ext-diff matter: a repository can configure a
	// text conversion or external diff program in .git/config, and showing a
	// patch would run it.
	args := []string{"show", "--no-color", "--no-textconv", "--no-ext-diff", "--stat", "--patch", rev}
	if path != "" {
		args = append(args, "--", path)
	}
	out, dropped, err := runCapped(ctx, dir, baseEnv(), MaxShow, args...)
	if err != nil || dropped == 0 {
		return out, err
	}
	if i := strings.LastIndexByte(out, '\n'); i >= 0 {
		dropped += len(out) - i
		out = out[:i]
	}
	return out + fmt.Sprintf("\n[git show output cut here: %d more bytes are not shown. Pass a path to see one file]", dropped), nil
}

// AddWorktree creates a new branch at HEAD checked out in a new worktree
// at path. The caller's working tree and index are not touched.
func AddWorktree(ctx context.Context, repo, path, branch string) error {
	if strings.HasPrefix(branch, "-") {
		return fmt.Errorf("branch %q is not valid", branch)
	}
	_, err := run(ctx, repo, "worktree", "add", "-b", branch, "--", path, "HEAD")
	if err != nil {
		return fmt.Errorf("create worktree for branch %s: %w", branch, err)
	}
	return nil
}

// ApplyCheck reports whether a unified diff applies cleanly in dir.
func ApplyCheck(ctx context.Context, dir, patchFile string) error {
	_, err := run(ctx, dir, "apply", "--check", "--whitespace=nowarn", "--", patchFile)
	return err
}

// Apply applies a unified diff in dir. It works in a plain directory too,
// not only inside a repository.
func Apply(ctx context.Context, dir, patchFile string) error {
	_, err := run(ctx, dir, "apply", "--whitespace=nowarn", "--", patchFile)
	return err
}

// RemoveWorktree removes a disposable fix worktree and its registration, even
// when a failed fix left untracked files behind.
func RemoveWorktree(ctx context.Context, repo, path string) error {
	_, err := run(ctx, repo, "worktree", "remove", "--force", "--", path)
	return err
}

// DeleteBranch removes a disposable fix branch after its worktree is gone.
func DeleteBranch(ctx context.Context, repo, branch string) error {
	_, err := run(ctx, repo, "branch", "-D", "--", branch)
	return err
}

// CommitAll stages everything in dir and commits with the given message.
// It is only ever called inside a Spackle worktree, never the operator's
// working tree.
func CommitAll(ctx context.Context, dir, message string) error {
	if _, err := run(ctx, dir, "add", "-A"); err != nil {
		return err
	}
	_, err := run(ctx, dir,
		"-c", "user.name=Spackle", "-c", "user.email=spackle@localhost", "-c", "commit.gpgsign=false",
		"commit", "--no-verify", "-m", message)
	return err
}

// ResetWorktree throws away every uncommitted change in dir. It is only
// ever called inside a Spackle worktree, never the operator's working tree.
func ResetWorktree(ctx context.Context, dir string) error {
	if _, err := run(ctx, dir, "reset", "-q", "--hard", "HEAD"); err != nil {
		return err
	}
	_, err := run(ctx, dir, "clean", "-q", "-fd")
	return err
}

// RevList returns the commits from good (exclusive) to bad (inclusive),
// oldest first.
func RevList(ctx context.Context, dir, good, bad string) ([]string, error) {
	for _, r := range []string{good, bad} {
		if strings.HasPrefix(r, "-") || r == "" {
			return nil, fmt.Errorf("revision %q is not valid", r)
		}
	}
	out, err := run(ctx, dir, "rev-list", "--reverse", "--first-parent", good+".."+bad)
	if err != nil {
		return nil, err
	}
	if out == "" {
		return nil, nil
	}
	return strings.Split(strings.ReplaceAll(out, "\r\n", "\n"), "\n"), nil
}

// ChangedSince lists the files under dir that were added, copied, modified
// or renamed between the merge base of rev and HEAD, and HEAD. It is the
// set of files a pull request against rev changes. Paths use forward
// slashes and are relative to dir; a change outside dir is not listed, and
// neither is a deleted file or a change that is not committed.
func ChangedSince(ctx context.Context, dir, rev string) ([]string, error) {
	if rev == "" || strings.HasPrefix(rev, "-") {
		return nil, fmt.Errorf("revision %q is not valid", rev)
	}
	return changedFiles(ctx, dir, rev+"...HEAD")
}

// ChangedUncommitted returns the files under dir, relative to it, that
// differ from HEAD (staged or not) plus the untracked files git does not
// ignore: what a commit made now could add. Deleted files are left out.
// Before the first commit every file in the index counts as changed.
// exclude names directories under dir, relative to it, that are left out,
// such as the state directory.
func ChangedUncommitted(ctx context.Context, dir string, exclude ...string) ([]string, error) {
	pathspec := []string{"--", "."}
	for _, e := range exclude {
		pathspec = append(pathspec, ":(exclude)"+filepath.ToSlash(e))
	}
	var files []string
	if _, err := run(ctx, dir, "rev-parse", "--verify", "-q", "HEAD"); err == nil {
		if files, err = changedFiles(ctx, dir, "HEAD", pathspec...); err != nil {
			return nil, err
		}
	} else {
		if errors.Is(err, ErrNotRepo) {
			return nil, err
		}
		out, err := run(ctx, dir, append([]string{"ls-files", "-z"}, pathspec...)...)
		if err != nil {
			return nil, err
		}
		files = splitNUL(out)
	}
	out, err := run(ctx, dir, append([]string{"ls-files", "-z", "--others", "--exclude-standard"}, pathspec...)...)
	if err != nil {
		return nil, err
	}
	return append(files, splitNUL(out)...), nil
}

// ChangedStaged returns the files under dir, relative to it, whose staged
// version differs from HEAD: what the next commit would add or change.
// Before the first commit every staged file counts. Unstaged edits and
// untracked files are left out, and so are deleted files. exclude names
// directories under dir, relative to it, that are left out.
func ChangedStaged(ctx context.Context, dir string, exclude ...string) ([]string, error) {
	return changedFiles(ctx, dir, "--cached", excludeSpec(exclude)...)
}

// UnstagedFiles returns the files under dir, relative to it, whose working
// tree differs from the index: edits that are not staged.
func UnstagedFiles(ctx context.Context, dir string, exclude ...string) ([]string, error) {
	args := append([]string{"diff", "--name-only", "-z", "--relative", "--no-textconv", "--no-ext-diff", "--diff-filter=ACMR"}, excludeSpec(exclude)...)
	out, err := runIndex(ctx, dir, args...)
	if err != nil {
		return nil, err
	}
	return splitNUL(out), nil
}

// excludeSpec is the pathspec of dir that leaves out the exclude
// directories.
func excludeSpec(exclude []string) []string {
	spec := []string{"--", "."}
	for _, e := range exclude {
		spec = append(spec, ":(exclude)"+filepath.ToSlash(e))
	}
	return spec
}

// splitNUL splits git -z output into its non-empty entries.
func splitNUL(out string) []string {
	var entries []string
	for _, f := range strings.Split(out, "\x00") {
		if f != "" {
			entries = append(entries, f)
		}
	}
	return entries
}

// runDiff runs a git diff against spec. A diff of the staged content
// (--cached) reads the index, so it goes through runIndex.
func runDiff(ctx context.Context, dir, spec string, args ...string) (string, error) {
	if spec == "--cached" {
		return runIndex(ctx, dir, args...)
	}
	return run(ctx, dir, args...)
}

// changedFiles lists the files under dir that git diff against spec reports
// as added, copied, modified or renamed.
func changedFiles(ctx context.Context, dir, spec string, pathspec ...string) ([]string, error) {
	if len(pathspec) == 0 {
		pathspec = []string{"--"}
	}
	// -z keeps a file name with a quote, a newline or a non-ASCII character
	// intact. --no-textconv and --no-ext-diff keep the repository's own
	// configuration from starting a program.
	args := append([]string{"diff", "--name-only", "-z", "--relative", "--no-textconv", "--no-ext-diff", "--diff-filter=ACMR", spec}, pathspec...)
	out, err := runDiff(ctx, dir, spec, args...)
	if err != nil {
		return nil, err
	}
	return splitNUL(out), nil
}

// Archive exports the tree at rev into dest (which must exist), without any
// .git directory. It is how a specific commit is handed to the sandbox. Run
// in a subdirectory of a repository, it exports that subdirectory, at the
// paths relative to it, as git archive would.
//
// The tree is listed with ls-tree and its blobs read with cat-file, as
// ExportIndex reads the index: git archive would apply the export-ignore
// and export-subst attributes and leave out or rewrite committed files.
// Only the object database is read: the operator's index and working tree
// are not touched, and no filter or end-of-line conversion runs, so the
// export holds the bytes that were committed. Symlinks and submodules are
// left out, and each file is capped at maxExportFile.
func Archive(ctx context.Context, dir, rev, dest string) error {
	if strings.HasPrefix(rev, "-") {
		return fmt.Errorf("revision %q is not valid", rev)
	}
	out, err := run(ctx, dir, "ls-tree", "-r", "-z", rev)
	if err != nil {
		if errors.Is(err, ErrUnsafeConfig) {
			return err
		}
		return fmt.Errorf("export %s: %s", rev, strings.TrimPrefix(err.Error(), "git ls-tree -r -z "+rev+": "))
	}
	var entries []indexEntry
	for _, rec := range splitNUL(out) {
		meta, path, ok := strings.Cut(rec, "\t")
		f := strings.Fields(meta) // mode, type, object
		if !ok || len(f) != 3 || f[1] != "blob" {
			continue
		}
		switch f[0] {
		case "100644":
			entries = append(entries, indexEntry{oid: f[2], path: path})
		case "100755":
			entries = append(entries, indexEntry{oid: f[2], path: path, exec: true})
		}
	}
	root, err := filepath.Abs(dest)
	if err != nil {
		return err
	}
	if err := catBlobs(ctx, dir, root, entries); err != nil {
		return fmt.Errorf("export %s: %w", rev, err)
	}
	return nil
}

// mkdirAllReadable creates dir and any missing parents below root with mode
// 0755, whatever the umask is. made holds the directories already created
// or found during one export, so the files of one directory cost one
// Mkdir per path segment in all, not one per file.
func mkdirAllReadable(root, dir string, made map[string]bool) error {
	if made[dir] {
		return nil
	}
	rel, err := filepath.Rel(root, dir)
	if err != nil {
		return err
	}
	cur := root
	for _, seg := range strings.Split(rel, string(filepath.Separator)) {
		if seg == "." || seg == "" {
			continue
		}
		cur = filepath.Join(cur, seg)
		if made[cur] {
			continue
		}
		made[cur] = true
		err := os.Mkdir(cur, 0o755) //nolint:gosec // G301: readable by the unprivileged sandbox user by design
		if err != nil && !errors.Is(err, os.ErrExist) {
			return err
		}
		if err == nil {
			if cerr := os.Chmod(cur, 0o755); cerr != nil && runtime.GOOS != "windows" { //nolint:gosec // G302: see above
				return cerr
			}
		}
	}
	return nil
}

// ExportDir creates a world-readable directory named "src" inside parent
// (which stays private to the operator) for Archive to export into. The
// sandbox user must be able to traverse and read the export, and a
// directory made by os.MkdirTemp is mode 0700.
func ExportDir(parent string) (string, error) {
	dir := filepath.Join(parent, "src")
	if err := os.Mkdir(dir, 0o755); err != nil { //nolint:gosec // G301: readable by the unprivileged sandbox user by design
		return "", err
	}
	if err := os.Chmod(dir, 0o755); err != nil && runtime.GOOS != "windows" { //nolint:gosec // G302: see above
		return "", err
	}
	return dir, nil
}

// maxExportFile caps each file ExportIndex and Archive write, so a crafted
// index or commit cannot fill the disk.
const maxExportFile = 64 << 20

// indexEntry is one file of the index that ExportIndex writes.
type indexEntry struct {
	oid, path string
	exec      bool
}

// ExportIndex writes the staged version of every file under dir into
// dest, at its path relative to dir: what the next commit would contain.
// The bytes are the blobs git stores, read with cat-file, so no filter,
// textconv or end-of-line conversion runs. Symlinks, submodules and
// unmerged entries are left out, and so are the exclude directories
// under dir (relative to it). The operator's index and working tree are
// only read. dest is made an empty repository of its own, so a scanner
// that looks for the enclosing repository finds it and applies the
// exported ignore files, not the ones of a repository dest sits in.
func ExportIndex(ctx context.Context, dir, dest string, exclude ...string) error {
	out, err := runIndex(ctx, dir, append([]string{"ls-files", "--stage", "-z"}, excludeSpec(exclude)...)...)
	if err != nil {
		return err
	}
	var entries []indexEntry
	for _, rec := range splitNUL(out) {
		meta, path, ok := strings.Cut(rec, "\t")
		f := strings.Fields(meta) // mode, object, stage
		if !ok || len(f) != 3 || f[2] != "0" {
			continue
		}
		switch f[0] {
		case "100644":
			entries = append(entries, indexEntry{oid: f[1], path: path})
		case "100755":
			entries = append(entries, indexEntry{oid: f[1], path: path, exec: true})
		}
	}
	root, err := filepath.Abs(dest)
	if err != nil {
		return err
	}
	if err := initExport(ctx, root); err != nil {
		return err
	}
	if err := catBlobs(ctx, dir, root, entries); err != nil {
		return fmt.Errorf("export the index: %w", err)
	}
	return nil
}

// catBlobs reads the blobs of entries from the object database of the
// repository at dir with one cat-file process and writes each under root
// (see writeBlobs).
func catBlobs(ctx context.Context, dir, root string, entries []indexEntry) error {
	if len(entries) == 0 {
		return nil
	}
	cmd := exec.CommandContext(ctx, "git", append(append([]string{}, baseArgs...), "cat-file", "--batch")...) //nolint:gosec // fixed program, argument vector, no shell
	cmd.Dir = dir
	cmd.Env = baseEnv()
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	stdin, err := cmd.StdinPipe()
	if err != nil {
		return err
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return err
	}
	if err := cmd.Start(); err != nil {
		return err
	}
	go func() {
		w := bufio.NewWriter(stdin)
		for _, e := range entries {
			_, _ = w.WriteString(e.oid + "\n")
		}
		_ = w.Flush()
		_ = stdin.Close()
	}()
	rerr := writeBlobs(bufio.NewReader(stdout), root, entries)
	// Drain what is left, or git blocks on a full pipe and Wait never
	// returns.
	_, _ = io.Copy(io.Discard, stdout)
	werr := cmd.Wait()
	if rerr != nil {
		return rerr
	}
	if werr != nil {
		return errors.New(firstLine(strings.TrimSpace(stderr.String())))
	}
	return nil
}

// writeBlobs reads the cat-file --batch output for entries, in order, and
// writes each blob under root. A path that would leave root, or a blob over
// maxExportFile, is read and dropped.
func writeBlobs(r *bufio.Reader, root string, entries []indexEntry) error {
	made := map[string]bool{}
	for _, e := range entries {
		header, err := r.ReadString('\n')
		if err != nil {
			return err
		}
		f := strings.Fields(header) // object, type, size
		if len(f) != 3 || f[1] != "blob" {
			return fmt.Errorf("%s: the staged content is not available (%s)", e.path, strings.TrimSpace(header))
		}
		size, err := strconv.ParseInt(f[2], 10, 64)
		if err != nil || size < 0 {
			return fmt.Errorf("%s: unexpected cat-file header %q", e.path, strings.TrimSpace(header))
		}
		target := filepath.Join(root, filepath.FromSlash(e.path))
		rel, rerr := filepath.Rel(root, target)
		if rerr != nil || rel == "." || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) || size > maxExportFile {
			if _, err := io.CopyN(io.Discard, r, size+1); err != nil {
				return err
			}
			continue
		}
		if err := writeBlob(r, root, target, size, e.exec, made); err != nil {
			return err
		}
		// Each blob is followed by a newline.
		if _, err := r.Discard(1); err != nil {
			return err
		}
	}
	return nil
}

// writeBlob copies size bytes of r to target, a new file under root that
// the sandbox user can read.
func writeBlob(r io.Reader, root, target string, size int64, executable bool, made map[string]bool) error {
	if err := mkdirAllReadable(root, filepath.Dir(target), made); err != nil {
		return err
	}
	mode := os.FileMode(0o644)
	if executable {
		mode = 0o755
	}
	f, err := os.OpenFile(target, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, mode) //nolint:gosec // target is confined to root by the caller; world-readable for the sandbox user by design
	if err != nil {
		return err
	}
	if err := f.Chmod(mode); err != nil && runtime.GOOS != "windows" {
		_ = f.Close()
		return err
	}
	_, cerr := io.CopyN(f, r, size)
	if clerr := f.Close(); cerr == nil {
		cerr = clerr
	}
	return cerr
}

// initExport creates root, if needed, as an empty repository with no hook
// templates.
func initExport(ctx context.Context, root string) error {
	if err := os.MkdirAll(root, 0o755); err != nil { //nolint:gosec // G301: readable by the unprivileged sandbox user by design
		return err
	}
	cmd := exec.CommandContext(ctx, "git", append(append([]string{}, baseArgs...), "init", "-q", "--template=", root)...) //nolint:gosec // fixed program, argument vector, no shell
	cmd.Dir = root
	cmd.Env = baseEnv()
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("git init %s: %s", root, firstLine(strings.TrimSpace(string(out))))
	}
	return nil
}
