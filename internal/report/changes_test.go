package report

import (
	"bytes"
	"encoding/json"
	"github.com/TMHSDigital/spackle/internal/schematest"
	"strings"
	"testing"
	"time"

	"github.com/TMHSDigital/spackle/internal/finding"
)

func changesFixture() Changes {
	at := time.Date(2026, 12, 1, 6, 0, 0, 0, time.UTC)
	older := Run{ID: "old", Target: "/srv/app", StartedAt: at, Findings: []finding.Finding{
		cmpFinding("SPK-00000001", finding.StatusOpen, "high"),   // fixed
		cmpFinding("SPK-00000002", finding.StatusOpen, "high"),   // severity changes
		cmpFinding("SPK-00000003", finding.StatusOpen, "medium"), // unchanged
	}}
	hostile := cmpFinding("SPK-00000004", finding.StatusOpen, "critical")
	hostile.Title = "<script>alert(1)</script> | [x](http://evil.example) \x1b[31m"
	newer := Run{ID: "new", Target: "/srv/app", StartedAt: at.Add(24 * time.Hour), Findings: []finding.Finding{
		cmpFinding("SPK-00000002", finding.StatusOpen, "low"),
		cmpFinding("SPK-00000003", finding.StatusOpen, "medium"),
		hostile,
	}}
	return NewChanges(older, newer, nil)
}

func ids(rows []ComparedFinding) string {
	var out []string
	for _, r := range rows {
		out = append(out, r.ID)
	}
	return strings.Join(out, ",")
}

func TestNewChangesGroups(t *testing.T) {
	c := changesFixture()
	if ids(c.New) != "SPK-00000004" || ids(c.Fixed) != "SPK-00000001" || ids(c.Changed) != "SPK-00000002" || ids(c.StillOpen) != "SPK-00000003" {
		t.Fatalf("new=%q fixed=%q changed=%q still=%q", ids(c.New), ids(c.Fixed), ids(c.Changed), ids(c.StillOpen))
	}
	if c.Changed[0].Change != "severity high to low" {
		t.Errorf("Change = %q", c.Changed[0].Change)
	}
	if !c.Any() || c.Headline() != "1 new, 1 fixed, 0 not found again, 1 changed, 1 still open" || c.TargetsDiffer {
		t.Errorf("Any=%v Headline=%q TargetsDiffer=%v", c.Any(), c.Headline(), c.TargetsDiffer)
	}

	same := NewChanges(Run{ID: "a", Target: "x"}, Run{ID: "b", Target: "y"}, nil)
	if same.Any() || !same.TargetsDiffer {
		t.Errorf("two empty runs of different targets: Any=%v TargetsDiffer=%v", same.Any(), same.TargetsDiffer)
	}
}

func TestRenderChangesJSON(t *testing.T) {
	var buf bytes.Buffer
	if err := RenderChanges("json", changesFixture(), &buf); err != nil {
		t.Fatal(err)
	}
	var got map[string]json.RawMessage
	if err := json.Unmarshal(buf.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	var doc any
	if err := json.Unmarshal(buf.Bytes(), &doc); err != nil {
		t.Fatal(err)
	}
	schematest.Check(t, "changes", doc)
	for _, key := range []string{"target", "older", "newer", "older_started", "newer_started", "new", "fixed", "changed", "still_open"} {
		if _, ok := got[key]; !ok {
			t.Errorf("changes.json lacks %q: %s", key, buf.String())
		}
	}
	// An empty group is an empty list, never null, so a reader can count it.
	buf.Reset()
	if err := RenderChanges("json", NewChanges(Run{ID: "a"}, Run{ID: "b"}, nil), &buf); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(buf.String(), "null") {
		t.Errorf("an empty change report has a null list: %s", buf.String())
	}
}

func TestRenderChangesEscapesTargetText(t *testing.T) {
	c := changesFixture()
	var md, html bytes.Buffer
	if err := RenderChanges("md", c, &md); err != nil {
		t.Fatal(err)
	}
	if err := RenderChanges("html", c, &html); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"# Spackle change report", "## New (1)", "## Fixed (1)", "## Changed (1)", "## Still open (1)", "severity high to low", "2026-12-02 06:00 UTC"} {
		if !strings.Contains(md.String(), want) {
			t.Errorf("Markdown lacks %q:\n%s", want, md.String())
		}
	}
	// The hostile title must not open a tag, a link or a table cell.
	if strings.Contains(md.String(), "<script>") || strings.Contains(md.String(), "[x](http") || strings.Contains(md.String(), "</script> | ") {
		t.Errorf("Markdown passes target text through unescaped:\n%s", md.String())
	}
	if strings.Contains(html.String(), "<script>") || !strings.Contains(html.String(), "&lt;script&gt;") {
		t.Errorf("HTML passes target text through unescaped:\n%s", html.String())
	}
	if !strings.Contains(html.String(), "default-src 'none'") || strings.Contains(html.String(), "<script") {
		t.Errorf("the HTML change report must load nothing and run nothing")
	}
	if text := c.Text(0); strings.Contains(text, "\x1b") || !strings.Contains(text, "New: 1") || strings.Contains(text, "Still open") {
		t.Errorf("Text() = %q", text)
	}
	if err := RenderChanges("pdf", c, &md); err == nil {
		t.Error("an unknown format is not refused")
	}
}

func TestChangesTextLimit(t *testing.T) {
	var newer Run
	for _, id := range []string{"SPK-0000000a", "SPK-0000000b", "SPK-0000000c"} {
		newer.Findings = append(newer.Findings, cmpFinding(id, finding.StatusOpen, "low"))
	}
	text := NewChanges(Run{}, newer, nil).Text(2)
	if !strings.Contains(text, "SPK-0000000b") || strings.Contains(text, "SPK-0000000c") || !strings.Contains(text, "and 1 more") {
		t.Errorf("Text(2) = %q", text)
	}
}
