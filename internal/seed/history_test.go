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
