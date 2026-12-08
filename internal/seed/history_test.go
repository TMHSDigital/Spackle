package seed

import (
	"strconv"
	"strings"
	"testing"

	"github.com/TMHSDigital/spackle/internal/gitx"
)

// A secret that a commit added and the current file no longer holds is a
// lead at that commit's path and line; one still in the file is left to the
// tree scan; one added twice is reported once, at the oldest commit; the
// value is never in the lead (#212).
func TestHistorySecretLeads(t *testing.T) {
	const older, newer = "1111111111111111111111111111111111111111", "2222222222222222222222222222222222222222"
	hunks := []gitx.AddedHunk{ // newest first, as git log lists them
		{Commit: newer, Path: "app/settings.py", Start: 7, Lines: []string{"STRIPE = '" + testStripe + "'"}},
		{Commit: newer, Path: "deploy/.env", Start: 3, Lines: []string{"x=1", "GITHUB_TOKEN=" + testGitHub}},
		{Commit: older, Path: "app/settings.py", Start: 2, Lines: []string{"DEBUG = True", "STRIPE = '" + testStripe + "'"}},
		{Commit: older, Path: "kept.py", Start: 1, Lines: []string{"AWS = '" + testAWSKeyID + "'"}},
		{Commit: older, Path: "package-lock.json", Start: 1, Lines: []string{`"t": "` + testGitHub + `"`}},
	}
	current := map[string]string{
		"app/settings.py": "DEBUG = True\n",
		"kept.py":         "AWS = '" + testAWSKeyID + "'\n",
		// deploy/.env is gone.
	}
	leads := HistorySecretLeads(hunks, func(rel string) (string, bool) {
		s, ok := current[rel]
		return s, ok
	})
	var got []string
	for _, l := range leads {
		got = append(got, l.File+":"+strconv.Itoa(l.Line)+" "+l.RuleID+" "+l.Severity)
		if l.Source != HistorySource || l.ID == "" || l.Class != "hardcoded-secret" || !strings.HasPrefix(l.Title, "Secret in git history") {
			t.Errorf("lead = %+v", l)
		}
		if !strings.Contains(l.Fix, "rotate") || !strings.Contains(l.Detail, "no longer holds it") {
			t.Errorf("detail %q / fix %q", l.Detail, l.Fix)
		}
	}
	if len(leads) != 2 || !strings.HasPrefix(got[0], "app/settings.py:3 ") || !strings.HasPrefix(got[1], "deploy/.env:4 ") {
		t.Fatalf("leads:\n%s", strings.Join(got, "\n"))
	}
	if !strings.Contains(leads[0].Detail, "Commit "+older[:12]) || !strings.Contains(leads[1].Detail, "Commit "+newer[:12]) {
		t.Fatalf("details name the wrong commit: %q / %q", leads[0].Detail, leads[1].Detail)
	}
	assertNoSecret(t, leads)
}

// A value added by several commits is one lead at the oldest of them,
// dated, that counts the others; a value some file still holds at HEAD,
// even one other than where it was first added, is left to the tree scan
// (#229).
func TestHistorySecretLeadsCountsTheCommitsThatAddedAValue(t *testing.T) {
	const c1, c2, c3 = "1111111111111111111111111111111111111111", "2222222222222222222222222222222222222222", "3333333333333333333333333333333333333333"
	hunks := []gitx.AddedHunk{ // newest first
		{Commit: c3, Date: "2026-03-03", Path: "moved/.env", Start: 1, Lines: []string{"AWS=" + testAWSKeyID}},
		{Commit: c3, Date: "2026-03-03", Path: "deploy.env", Start: 1, Lines: []string{"GITHUB_TOKEN=" + testGitHub}},
		{Commit: c2, Date: "2026-02-02", Path: "deploy.env", Start: 2, Lines: []string{"GITHUB_TOKEN=" + testGitHub}},
		{Commit: c1, Date: "2026-01-01", Path: "old.env", Start: 1, Lines: []string{"AWS=" + testAWSKeyID}},
		{Commit: c1, Date: "2026-01-01", Path: "deploy.env", Start: 4, Lines: []string{"GITHUB_TOKEN=" + testGitHub}},
	}
	current := map[string]string{"deploy.env": "", "moved/.env": "AWS=" + testAWSKeyID + "\n"}
	leads := HistorySecretLeads(hunks, func(rel string) (string, bool) {
		s, ok := current[rel]
		return s, ok
	})
	if len(leads) != 1 {
		t.Fatalf("leads = %+v", leads)
	}
	l := leads[0]
	if l.File != "deploy.env" || l.Line != 4 {
		t.Fatalf("lead at %s:%d, want deploy.env:4", l.File, l.Line)
	}
	for _, want := range []string{"Commit " + c1[:12] + " (2026-01-01)", "2 other commits added it", "deploy.env:4"} {
		if !strings.Contains(l.Detail, want) {
			t.Errorf("detail %q does not say %q", l.Detail, want)
		}
	}
	if !strings.Contains(l.Fix, "otate") || !strings.Contains(l.Fix, "optional") {
		t.Errorf("fix %q", l.Fix)
	}
	assertNoSecret(t, leads)

	// One commit that adds it in two files is one commit.
	twice := []gitx.AddedHunk{
		{Commit: c1, Date: "2026-01-01", Path: "b.env", Start: 1, Lines: []string{"GITHUB_TOKEN=" + testGitHub}},
		{Commit: c1, Date: "2026-01-01", Path: "a.env", Start: 1, Lines: []string{"GITHUB_TOKEN=" + testGitHub}},
	}
	leads = HistorySecretLeads(twice, func(string) (string, bool) { return "", false })
	if len(leads) != 1 || strings.Contains(leads[0].Detail, "other commit") {
		t.Fatalf("leads = %+v", leads)
	}
}
