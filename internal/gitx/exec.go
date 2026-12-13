// How git is started: the arguments and environment every call gets, and
// the runners that capture its output.

package gitx

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
)

// baseArgs keep a target repository from executing code through git
// itself: hooks go to an empty location, fsmonitor and signature display
// are off, the protocols that can run a program are refused, and no
// command descends into a submodule, whose own configuration the check of
// the repository's configuration does not read.
var baseArgs = []string{
	"-c", "core.hooksPath=" + os.DevNull,
	"-c", "core.fsmonitor=false",
	"-c", "diff.ignoreSubmodules=all",
	"-c", "submodule.recurse=false",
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

// noSubmodules keeps git status and a diff against the work tree out of
// populated submodules. Looking at a submodule's work tree starts a git in
// it that reads the submodule's own configuration, filters included, and
// the check of the repository's configuration covers only the top one.
// The flag wins over any submodule.<name>.ignore the repository sets.
const noSubmodules = "--ignore-submodules=all"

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
