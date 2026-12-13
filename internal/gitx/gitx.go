// Package gitx wraps the git command line for the few operations Spackle
// needs: reading the commit, cloning a target, creating a worktree for
// fixes, reading history, and bisecting.
//
// Every call passes arguments as a vector, never through a shell, and
// disables hooks and prompts so a hostile repository cannot run code or
// block the run by asking for credentials.
package gitx

import (
	"context"
	"errors"
	"fmt"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/TMHSDigital/spackle/internal/textx"
)

// ErrNotRepo is returned when a directory is not inside a git work tree.
var ErrNotRepo = errors.New("not a git repository")

// Version returns the installed git's version, such as "2.46.0", or "".
func Version(ctx context.Context) string {
	cmd := exec.CommandContext(ctx, "git", "version") //nolint:gosec // fixed program and arguments
	cmd.Env = baseEnv()
	out, err := cmd.Output()
	if err != nil {
		return ""
	}
	m := gitVersionRe.FindStringSubmatch(string(out))
	if m == nil {
		return ""
	}
	return m[1]
}

var gitVersionRe = regexp.MustCompile(`git version (\d+\.\d+(?:\.\d+)?)`)

// VersionAtLeast reports whether version v (as Version returns it) is at
// least floor ("2.26").
func VersionAtLeast(v, floor string) bool {
	a, b := strings.Split(v, "."), strings.Split(floor, ".")
	for i := 0; i < len(b); i++ {
		x, y := 0, 0
		if i < len(a) {
			x, _ = strconv.Atoi(a[i])
		}
		y, _ = strconv.Atoi(b[i])
		if x != y {
			return x > y
		}
	}
	return true
}

// Available reports whether git is on PATH.
func Available() bool {
	_, err := exec.LookPath("git")
	return err == nil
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
	return run(ctx, dir, "status", "--porcelain", noSubmodules)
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
	out, err := run(ctx, dir, "status", "--porcelain", noSubmodules, "--", ".", ":(exclude)"+except)
	return strings.TrimSpace(out) == "", err
}

// Dirty reports whether any of the given paths (relative to dir) differs
// from HEAD: modified, staged, deleted or untracked.
func Dirty(ctx context.Context, dir string, paths ...string) (bool, error) {
	if len(paths) == 0 {
		return false, nil
	}
	out, err := run(ctx, dir, append([]string{"status", "--porcelain", noSubmodules, "--"}, paths...)...)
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
func Log(ctx context.Context, dir, path string, n int, exclude ...string) (string, error) {
	args := []string{"log", fmt.Sprintf("-n%d", n), "--date=short", "--pretty=format:%h %ad %an: %s"}
	return run(ctx, dir, append(args, pathspecWithout(path, exclude)...)...)
}

// pathspecWithout returns the pathspec of path (the whole directory when
// empty) that leaves out what the walk exclude patterns match: a pattern
// with no slash matches a name anywhere, and a pattern that matches a
// directory covers everything below it, as in walk.Match.
func pathspecWithout(path string, exclude []string) []string {
	if path == "" && len(exclude) == 0 {
		return nil
	}
	if path == "" {
		path = "."
	}
	spec := []string{"--", path}
	for _, e := range exclude {
		e = strings.TrimSuffix(strings.TrimPrefix(e, "./"), "/")
		if e == "" {
			continue
		}
		if !strings.Contains(e, "/") {
			e = "**/" + e
		}
		spec = append(spec, ":(exclude,glob)"+e)
		if !strings.HasSuffix(e, "/**") {
			spec = append(spec, ":(exclude,glob)"+e+"/**")
		}
	}
	return spec
}

// MaxShow is how many bytes of a commit Show returns at most.
const MaxShow = 2 << 20

// Show returns the patch of one commit, limited to path when given. A
// vendoring or formatting commit can be many megabytes and its readers use
// a few kilobytes, so the output is cut at the last line end within MaxShow
// and its last line then says how much was left out.
func Show(ctx context.Context, dir, rev, path string, exclude ...string) (string, error) {
	if strings.HasPrefix(rev, "-") {
		return "", fmt.Errorf("revision %q is not valid", rev)
	}
	// --no-textconv and --no-ext-diff matter: a repository can configure a
	// text conversion or external diff program in .git/config, and showing a
	// patch would run it.
	// --relative names files relative to dir, the target root, and leaves
	// out changes outside it, and the fixed prefixes keep the file headers
	// "a/<path>" and "b/<path>" whatever the repository configures:
	// readers key what they hide in a file by these names.
	args := []string{"show", "--no-color", "--no-textconv", "--no-ext-diff", "--relative", "--src-prefix=a/", "--dst-prefix=b/", "--stat", "--patch", rev}
	args = append(args, pathspecWithout(path, exclude)...)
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
	args := append([]string{"diff", noSubmodules, "--name-only", "-z", "--relative", "--no-textconv", "--no-ext-diff", "--diff-filter=ACMR"}, excludeSpec(exclude)...)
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
	args := append([]string{"diff", noSubmodules, "--name-only", "-z", "--relative", "--no-textconv", "--no-ext-diff", "--diff-filter=ACMR", spec}, pathspec...)
	out, err := runDiff(ctx, dir, spec, args...)
	if err != nil {
		return nil, err
	}
	return splitNUL(out), nil
}

// StagedReadableInPlace reports whether the staged content under dir can be
// read from the working tree instead of an export of the index (#183): no
// tracked file under dir differs between the working tree and the index
// (an unstaged edit or deletion), and no staged file has a filter, ident or
// working-tree-encoding attribute. Those make the working tree's bytes
// differ from the staged blob while git diff shows no change, so a file
// with one is read from the index. Line endings are not checked: every
// reader normalizes them. exclude is as for ChangedStaged.
func StagedReadableInPlace(ctx context.Context, dir string, staged []string, exclude ...string) (bool, error) {
	args := append([]string{"diff", noSubmodules, "--name-only", "-z", "--relative", "--no-textconv", "--no-ext-diff"}, excludeSpec(exclude)...)
	out, err := runIndex(ctx, dir, args...)
	if err != nil {
		return false, err
	}
	if out != "" {
		return false, nil
	}
	// A bounded number of paths per call keeps the command line short.
	const perCall = 100
	for start := 0; start < len(staged); start += perCall {
		chunk := staged[start:min(start+perCall, len(staged))]
		out, err := runIndex(ctx, dir, append([]string{"check-attr", "-z", "filter", "ident", "working-tree-encoding", "--"}, chunk...)...)
		if err != nil {
			return false, err
		}
		// -z output is path, attribute, value, each NUL-terminated.
		fields := strings.Split(out, "\x00")
		for i := 2; i < len(fields); i += 3 {
			if v := fields[i]; v != "unspecified" && v != "unset" {
				return false, nil
			}
		}
	}
	return true, nil
}
