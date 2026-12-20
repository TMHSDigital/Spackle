package engine

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/TMHSDigital/spackle/internal/finding"
	"github.com/TMHSDigital/spackle/internal/seed"
)

// inlineTarget writes app.py with a spackle:ignore comment above the line
// the SQL lead points at, and one that matches nothing.
func inlineTarget(t *testing.T, comment string) string {
	t.Helper()
	root := filepath.Join(t.TempDir(), "app")
	if err := os.MkdirAll(root, 0o755); err != nil {
		t.Fatal(err)
	}
	src := "import sqlite3\n\ndef find(q):\n" + comment + "\n    return db.execute(f\"SELECT * FROM t WHERE a = '{q}'\")\n# spackle:ignore xss -- nothing renders here\n"
	if err := os.WriteFile(filepath.Join(root, "app.py"), []byte(src), 0o644); err != nil {
		t.Fatal(err)
	}
	return root
}

// A spackle:ignore comment accepts the finding below it, like a baseline
// entry: still reported, with the reason and the comment's place, listed
// in the run's notes, and suppressed in SARIF as inSource. A comment that
// matched nothing is noted too (#320).
func TestInlineSuppressionAcceptsAFinding(t *testing.T) {
	lead := sqlLead()
	lead.Line = 5
	o := opts(t, fakeSeeder{name: "fake", leads: []seed.Lead{lead}})
	o.Target = inlineTarget(t, "    # spackle:ignore py-sql-fstring -- q is an integer id checked by the router")
	res, err := Run(context.Background(), o)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Run.Findings) != 1 {
		t.Fatalf("%d findings", len(res.Run.Findings))
	}
	f := res.Run.Findings[0]
	if f.Status != finding.StatusAccepted || f.AcceptReason != "q is an integer id checked by the router" || f.AcceptedInSource != "app.py:4" {
		t.Errorf("finding status %q reason %q in source %q", f.Status, f.AcceptReason, f.AcceptedInSource)
	}
	notes := strings.Join(res.Run.Notes, "\n")
	for _, want := range []string{"app.py:4 py-sql-fstring accepts " + f.ID, "matched no finding", "app.py:6 xss"} {
		if !strings.Contains(notes, want) {
			t.Errorf("notes lack %q:\n%s", want, notes)
		}
	}
	sarif, err := os.ReadFile(filepath.Join(res.RunDir, "reports", "report.sarif"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(sarif), `"kind": "inSource"`) {
		t.Error("the SARIF suppression is not inSource")
	}
	md, err := os.ReadFile(filepath.Join(res.RunDir, "reports", "report.md"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(md), "spackle:ignore comment at app.py:4") {
		t.Error("the report does not say which comment accepted the finding")
	}
}

// [scan] inline_suppressions = false leaves acceptance to the baseline.
func TestInlineSuppressionsCanBeTurnedOff(t *testing.T) {
	lead := sqlLead()
	lead.Line = 5
	o := opts(t, fakeSeeder{name: "fake", leads: []seed.Lead{lead}})
	o.Target = inlineTarget(t, "    # spackle:ignore sql-injection -- trusted")
	off := false
	o.Config.Scan.InlineSuppressions = &off
	res, err := Run(context.Background(), o)
	if err != nil {
		t.Fatal(err)
	}
	if f := res.Run.Findings[0]; f.Status != finding.StatusOpen || f.AcceptedInSource != "" {
		t.Errorf("status %q in source %q with inline suppressions off", f.Status, f.AcceptedInSource)
	}
	if strings.Contains(strings.Join(res.Run.Notes, "\n"), "spackle:ignore") {
		t.Error("notes mention spackle:ignore with inline suppressions off")
	}
}
