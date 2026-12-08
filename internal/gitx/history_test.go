package gitx

import (
	"context"
	"strconv"
	"strings"
	"testing"
)

// The lines each commit of a branch added are listed with their commit,
// file and line, a line a later commit removed included. Commits of the
// base branch are not, and the hunk parser is not fooled by content that
// looks like a header (#212).
func TestAddedLinesSince(t *testing.T) {
	dir := newRepo(t)
	ctx := context.Background()
	git(t, dir, "checkout", "-q", "-b", "feature")
	writeFile(t, dir, "conf/app.env", "A=1\nTOKEN=first-secret\nB=2\n")
	writeFile(t, dir, "notes.txt", "+++ b/evil\n@@ -1 +1 @@\n")
	added := commit(t, dir, "add config")
	writeFile(t, dir, "conf/app.env", "A=1\nB=2\n")
	removed := commit(t, dir, "remove the token")
	// A commit on the base branch after the branch point is not in range.
	git(t, dir, "checkout", "-q", "main")
	writeFile(t, dir, "main-only.txt", "from main\n")
	commit(t, dir, "main moves on")
	git(t, dir, "checkout", "-q", "feature")

	hunks, truncated, err := AddedLinesSince(ctx, dir, "main")
	if err != nil {
		t.Fatal(err)
	}
	if truncated {
		t.Error("two commits were reported as truncated")
	}
	var got []string
	for _, h := range hunks {
		got = append(got, h.Commit[:7]+" "+h.Path+":"+strconv.Itoa(h.Start)+" "+strings.Join(h.Lines, "|"))
		if h.Commit == removed {
			t.Errorf("the commit that only removed lines added %q", h.Lines)
		}
	}
	want := []string{
		added[:7] + " conf/app.env:1 A=1|TOKEN=first-secret|B=2",
		added[:7] + " notes.txt:1 +++ b/evil|@@ -1 +1 @@",
	}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Fatalf("hunks:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}

	if _, _, err := AddedLinesSince(ctx, dir, "--all"); err == nil {
		t.Error("a revision that starts with a dash was accepted")
	}
	if _, _, err := AddedLinesSince(ctx, dir, "no-such-branch"); err == nil {
		t.Error("an unknown revision was accepted")
	}
}

// A line added in the middle of a file has its line number in that
// commit's version.
func TestAddedLinesSinceLineNumbers(t *testing.T) {
	dir := newRepo(t) // a.txt holds "one"
	git(t, dir, "checkout", "-q", "-b", "feature")
	writeFile(t, dir, "a.txt", "one\ntwo\nthree\n")
	commit(t, dir, "more")
	writeFile(t, dir, "a.txt", "one\ninserted\ntwo\nthree\n")
	commit(t, dir, "insert")
	hunks, _, err := AddedLinesSince(context.Background(), dir, "main")
	if err != nil {
		t.Fatal(err)
	}
	if len(hunks) != 2 || hunks[0].Start != 2 || hunks[0].Lines[0] != "inserted" || hunks[1].Start != 2 || strings.Join(hunks[1].Lines, "|") != "two|three" {
		t.Fatalf("hunks = %+v", hunks)
	}
}

func TestParseAddedLinesKeepsACutHunk(t *testing.T) {
	out := "\x00abc 2026-01-02\ndiff --git a/f b/f\n--- a/f\n+++ b/f\n@@ -0,0 +1,3 @@\n+one\n+two"
	h := parseAddedLines(out)
	if len(h) != 1 || h[0].Commit != "abc" || h[0].Date != "2026-01-02" || strings.Join(h[0].Lines, "|") != "one|two" {
		t.Fatalf("hunks = %+v", h)
	}
}

// AddedLinesAll lists the lines every commit reachable from HEAD added,
// the first commit included even when log.showRoot is off, with the
// author date of each commit. A rename is listed as the lines the new
// file holds, so a value that moved is seen where it is now (#229).
func TestAddedLinesAll(t *testing.T) {
	dir := newRepo(t) // a.txt holds "one"
	ctx := context.Background()
	git(t, dir, "config", "log.showRoot", "false")
	git(t, dir, "config", "diff.renames", "true")
	first := git(t, dir, "rev-parse", "HEAD")
	writeFile(t, dir, "conf/app.env", "TOKEN=first-secret\n")
	added := commit(t, dir, "add the token")
	writeFile(t, dir, "conf/app.env", "")
	commit(t, dir, "remove the token")
	git(t, dir, "mv", "a.txt", "b.txt")
	moved := commit(t, dir, "rename")

	hunks, truncated, err := AddedLinesAll(ctx, dir)
	if err != nil {
		t.Fatal(err)
	}
	if truncated {
		t.Error("four commits were reported as truncated")
	}
	var got []string
	for _, h := range hunks {
		got = append(got, h.Commit[:7]+" "+h.Path+":"+strconv.Itoa(h.Start)+" "+strings.Join(h.Lines, "|"))
		if len(h.Date) != len("2006-01-02") || h.Date[4] != '-' || h.Date[7] != '-' {
			t.Errorf("date %q is not YYYY-MM-DD", h.Date)
		}
	}
	want := []string{
		moved[:7] + " b.txt:1 one",
		added[:7] + " conf/app.env:1 TOKEN=first-secret",
		first[:7] + " a.txt:1 one",
	}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Fatalf("hunks:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	if shallow, err := IsShallow(ctx, dir); err != nil || shallow {
		t.Errorf("IsShallow = %v, %v; want false", shallow, err)
	}
}
