package gitx

import (
	"context"
	"fmt"
	"strings"
)

// AddedHunk is one run of lines that a commit added to a file.
type AddedHunk struct {
	// Commit is the full hash of the commit that added the lines.
	Commit string
	// Path is the file, forward-slash and relative to the directory.
	Path string
	// Start is the line number of the first added line in that commit's
	// version of the file, counted from 1.
	Start int
	// Lines are the added lines, without their "+" and line ending.
	Lines []string
}

// History bounds. A long-lived branch can have thousands of commits; past
// these the oldest are not read, and AddedLinesSince says so.
const (
	// MaxHistoryCommits is how many commits AddedLinesSince reads.
	MaxHistoryCommits = 500
	// MaxHistoryBytes is how much of git's output AddedLinesSince reads.
	MaxHistoryBytes = 32 << 20
)

// AddedLinesSince returns the lines that each commit between the merge
// base of rev and HEAD added under dir, newest commit first. It is what a
// pull request against rev pushed, including lines a later commit of it
// removed again. Merge commits are left out. The second result is true when
// the commit or byte bound left older commits out.
//
// --no-textconv and --no-ext-diff keep the repository's configuration from
// starting a program, as in changedFiles, and the prefixes and quotePath
// are set so it cannot change how file names are written.
func AddedLinesSince(ctx context.Context, dir, rev string) ([]AddedHunk, bool, error) {
	if rev == "" || strings.HasPrefix(rev, "-") {
		return nil, false, fmt.Errorf("revision %q is not valid", rev)
	}
	base, err := run(ctx, dir, "merge-base", rev, "HEAD")
	if err != nil {
		return nil, false, err
	}
	base = strings.TrimSpace(base)
	count, err := run(ctx, dir, "rev-list", "--count", "--no-merges", base+"..HEAD")
	if err != nil {
		return nil, false, err
	}
	args := []string{"-c", "core.quotePath=false", "log", "--no-color", "--no-textconv", "--no-ext-diff", "--no-merges",
		"-p", "-U0", "--relative", "--src-prefix=a/", "--dst-prefix=b/", "--diff-filter=ACMR",
		"--format=%x00%H", fmt.Sprintf("--max-count=%d", MaxHistoryCommits), base + "..HEAD", "--"}
	out, dropped, err := runCapped(ctx, dir, baseEnv(), MaxHistoryBytes, args...)
	if err != nil {
		return nil, false, err
	}
	n := 0
	_, _ = fmt.Sscan(strings.TrimSpace(count), &n)
	hunks := parseAddedLines(out)
	return hunks, dropped > 0 || n > MaxHistoryCommits, nil
}

// parseAddedLines reads git log -p -U0 output with a "\x00<hash>" line
// before each commit. As in parseChangedLines, the content lines of a hunk
// are skipped by the counts in its header, never by their first
// characters, so an added line that reads "+++ b/x" or holds a NUL is not
// taken for a header. Output cut by the byte bound ends in a partial hunk,
// which keeps the lines it has.
func parseAddedLines(out string) []AddedHunk {
	var res []AddedHunk
	lines := strings.Split(out, "\n")
	commit, file := "", ""
	for i := 0; i < len(lines); i++ {
		ln := strings.TrimSuffix(lines[i], "\r")
		switch {
		case strings.HasPrefix(ln, "\x00"):
			commit, file = ln[1:], ""
		case strings.HasPrefix(ln, "diff --git "):
			file = ""
		case file == "" && strings.HasPrefix(ln, "+++ "):
			file = diffPath(ln[len("+++ "):])
		case strings.HasPrefix(ln, "@@ "):
			m := hunkHeader.FindStringSubmatch(ln)
			if m == nil {
				continue
			}
			oldCount, start, newCount := hunkCount(m[2]), atoi(m[3]), hunkCount(m[4])
			h := AddedHunk{Commit: commit, Path: file, Start: start}
			for left := oldCount + newCount; left > 0 && i+1 < len(lines); {
				i++
				body := strings.TrimSuffix(lines[i], "\r")
				if strings.HasPrefix(body, `\`) { // "\ No newline at end of file"
					continue
				}
				left--
				if strings.HasPrefix(body, "+") {
					h.Lines = append(h.Lines, body[1:])
				}
			}
			if file != "" && commit != "" && len(h.Lines) > 0 {
				res = append(res, h)
			}
		}
	}
	return res
}
