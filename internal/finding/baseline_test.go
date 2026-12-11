package finding

import (
	"strings"
	"testing"
	"time"
)

func TestNewBaselineTakesOnlyUnresolvedFindings(t *testing.T) {
	open := valid()
	open.Fingerprint = "00000000000000aa"
	patched := valid()
	patched.ID, patched.Status = "SPK-00000002", StatusPatchAvailable
	fixed := valid()
	fixed.ID, fixed.Status = "SPK-00000003", StatusFixed
	dismissed := valid()
	dismissed.ID, dismissed.Status, dismissed.DismissReason = "SPK-00000004", StatusDismissed, "refuted"

	b := NewBaseline([]Finding{open, patched, fixed, dismissed}, "legacy code")
	if b.Version != BaselineVersion || len(b.Entries) != 2 {
		t.Fatalf("baseline = %+v", b)
	}
	e := b.Entries[0]
	if e.ID != open.ID || e.Fingerprint != "00000000000000aa" || e.Class != "sql-injection" || e.Location != "app/db.py:12-14" || e.Reason != "legacy code" {
		t.Errorf("entry = %+v", e)
	}
	if b.Entries[1].ID != "SPK-00000002" {
		t.Errorf("second entry = %+v", b.Entries[1])
	}
}

func TestParseBaselineRejectsBadFiles(t *testing.T) {
	for name, raw := range map[string]string{
		"not json":      `{`,
		"wrong version": `{"version": 2, "entries": []}`,
		"unknown field": `{"version": 1, "entries": [], "extra": true}`,
		"empty entry":   `{"version": 1, "entries": [{"title": "x"}]}`,
		"bad expiry":    `{"version": 1, "entries": [{"id": "SPK-00000001", "expires": "next week"}]}`,
	} {
		if _, err := ParseBaseline([]byte(raw)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if _, err := ParseBaseline([]byte(`{"version": 1, "entries": [{"id": "SPK-00000001", "expires": "2027-01-31"}]}`)); err != nil {
		t.Errorf("a valid baseline was refused: %v", err)
	}
}

// An entry matches by fingerprint when both sides have one, and by id
// otherwise. Only open findings and findings with a patch are accepted,
// an expired entry accepts nothing, and the entries left over are listed.
func TestBaselineMatcher(t *testing.T) {
	b := Baseline{Version: 1, Entries: []BaselineEntry{
		{ID: "SPK-OLDLINE1", Fingerprint: "fp-moved", Reason: "known"}, // the finding moved: new id, same fingerprint
		{ID: "SPK-00000002"},                          // matched by id, no reason given
		{ID: "SPK-00000003", Fingerprint: "fp-stale"}, // matches nothing
		{ID: "SPK-00000004", Expires: "2026-11-27"},   // expired today
		{ID: "SPK-00000005", Fingerprint: "fp-other"}, // same id, other fingerprint: no match
	}}
	m := NewBaselineMatcher(b, time.Date(2026, 11, 27, 9, 0, 0, 0, time.UTC))
	mk := func(id, fp, status string) *Finding {
		f := valid()
		f.ID, f.Fingerprint, f.Status = id, fp, status
		return &f
	}
	moved := mk("SPK-NEWLINE1", "fp-moved", StatusOpen)
	byID := mk("SPK-00000002", "", StatusPatchAvailable)
	expired := mk("SPK-00000004", "", StatusOpen)
	otherFP := mk("SPK-00000005", "fp-changed", StatusOpen)
	fixed := mk("SPK-00000002", "", StatusFixed)

	if !m.Apply(moved) || moved.Status != StatusAccepted || moved.AcceptReason != "known" {
		t.Errorf("moved finding: %s %q", moved.Status, moved.AcceptReason)
	}
	if !m.Apply(byID) || byID.Status != StatusAccepted || !strings.Contains(byID.AcceptReason, "baseline") {
		t.Errorf("finding matched by id: %s %q", byID.Status, byID.AcceptReason)
	}
	for name, f := range map[string]*Finding{"expired": expired, "other fingerprint": otherFP, "fixed": fixed} {
		if m.Apply(f) || f.Status == StatusAccepted {
			t.Errorf("%s: accepted", name)
		}
	}
	if err := moved.Validate(); err != nil {
		t.Errorf("an accepted finding does not validate: %v", err)
	}
	stale, exp := m.Unused()
	if len(stale) != 2 || stale[0].ID != "SPK-00000003" || stale[1].ID != "SPK-00000005" {
		t.Errorf("stale = %+v", stale)
	}
	if len(exp) != 1 || exp[0].ID != "SPK-00000004" {
		t.Errorf("expired = %+v", exp)
	}
	var none *BaselineMatcher
	if none.Apply(mk("SPK-00000009", "", StatusOpen)) {
		t.Error("a nil matcher accepted a finding")
	}
}

// An expiry date is a calendar day in UTC, on every machine: the entry
// accepts through the day before and nothing from 00:00 UTC of the day
// written. The time zone of the machine that runs the scan plays no part,
// so a baseline behaves the same in CI and on a laptop.
func TestBaselineExpiryIsADayInUTC(t *testing.T) {
	e := BaselineEntry{ID: "SPK-00000001", Expires: "2026-12-03"}
	west := time.FixedZone("UTC-8", -8*3600)
	east := time.FixedZone("UTC+9", 9*3600)
	for _, c := range []struct {
		name    string
		now     time.Time
		expired bool
	}{
		{"the last second of the day before, in UTC", time.Date(2026, 12, 2, 23, 59, 59, 0, time.UTC), false},
		{"midnight UTC of the day written", time.Date(2026, 12, 3, 0, 0, 0, 0, time.UTC), true},
		// 15:59 on the 2nd in UTC-8 is 23:59 UTC on the 2nd.
		{"the afternoon before, west of UTC", time.Date(2026, 12, 2, 15, 59, 0, 0, west), false},
		// 16:00 on the 2nd in UTC-8 is midnight UTC on the 3rd.
		{"the evening before, west of UTC", time.Date(2026, 12, 2, 16, 0, 0, 0, west), true},
		// 08:59 on the 3rd in UTC+9 is still the 2nd in UTC.
		{"the morning of the day written, east of UTC", time.Date(2026, 12, 3, 8, 59, 0, 0, east), false},
		{"later that morning, east of UTC", time.Date(2026, 12, 3, 9, 0, 0, 0, east), true},
	} {
		if got := e.expired(c.now); got != c.expired {
			t.Errorf("%s (%s): expired = %v, want %v", c.name, c.now.Format(time.RFC3339), got, c.expired)
		}
	}
	if (BaselineEntry{}).expired(time.Now()) {
		t.Error("an entry with no date expired")
	}
}

// Lookup feeds earlier decisions into a run, so it matches on the
// fingerprint only: an id names a place, and changed code at the same
// place must not match. An expired entry is not returned, and a lookup
// does not count as a use of the entry.
func TestBaselineLookup(t *testing.T) {
	now := time.Date(2026, 11, 22, 12, 0, 0, 0, time.UTC)
	f := valid()
	f.Fingerprint = "00000000000000aa"
	b := Baseline{Version: BaselineVersion, Entries: []BaselineEntry{
		{ID: f.ID, Reason: "id only"},
		{ID: "SPK-OTHER", Fingerprint: "00000000000000bb", Reason: "other code"},
		{ID: "SPK-OLD", Fingerprint: f.Fingerprint, Reason: "expired", Expires: "2026-11-01"},
		{ID: "SPK-KEEP", Fingerprint: f.Fingerprint, Reason: "kept on purpose", Expires: "2027-01-01"},
	}}
	m := NewBaselineMatcher(b, now)
	e, ok := m.Lookup(f)
	if !ok || e.Reason != "kept on purpose" {
		t.Fatalf("Lookup = %+v, %v", e, ok)
	}
	f.Fingerprint = "00000000000000cc"
	if e, ok := m.Lookup(f); ok {
		t.Fatalf("changed code matched %+v", e)
	}
	if stale, _ := m.Unused(); len(stale) != 3 {
		t.Fatalf("a lookup counted as a use: stale = %v", stale)
	}
	var none *BaselineMatcher
	if _, ok := none.Lookup(f); ok {
		t.Fatal("a nil matcher matched")
	}
}

// A baseline written before 0.4.1 holds the prior form of a fingerprint. It
// still accepts the finding, the matcher reports it for re-keying, and
// writing the baseline again stores the current form.
func TestBaselineAcceptsPriorFingerprints(t *testing.T) {
	now := time.Date(2026, 12, 11, 0, 0, 0, 0, time.UTC)
	f := Finding{ID: "SPK-00000001", Class: "hardcoded-secret", Status: StatusOpen, Fingerprint: "newform", PriorFingerprints: []string{"oldform"}}
	old := Baseline{Version: BaselineVersion, Entries: []BaselineEntry{{ID: "SPK-0000000A", Fingerprint: "oldform", Reason: "test key, rotated"}}}
	m := NewBaselineMatcher(old, now)
	g := f
	if !m.Apply(&g) || g.Status != StatusAccepted || g.AcceptReason != "test key, rotated" {
		t.Fatalf("an entry with the prior form did not accept the finding: %+v", g)
	}
	if prior := m.Prior(); len(prior) != 1 || prior[0].Fingerprint != "oldform" {
		t.Fatalf("Prior() = %+v", prior)
	}
	if stale, _ := m.Unused(); len(stale) != 0 {
		t.Fatalf("a matched entry was reported stale: %+v", stale)
	}
	if _, ok := m.Lookup(f); !ok {
		t.Fatal("Lookup missed the prior form")
	}

	// The current form matches without being reported.
	cur := NewBaselineMatcher(Baseline{Version: BaselineVersion, Entries: []BaselineEntry{{Fingerprint: "newform"}}}, now)
	h := f
	if !cur.Apply(&h) || len(cur.Prior()) != 0 {
		t.Fatalf("current form: accepted %v, prior %+v", h.Status, cur.Prior())
	}

	// Writing the baseline again re-keys the entry and keeps its reason.
	g.Status = StatusAccepted
	merged, kept := MergeBaseline(Baseline{Version: BaselineVersion, Entries: []BaselineEntry{}}, old, []Finding{g})
	if kept != 1 || len(merged.Entries) != 1 || merged.Entries[0].Fingerprint != "newform" || merged.Entries[0].Reason != "test key, rotated" {
		t.Fatalf("merged %+v", merged.Entries)
	}
	updated, added, changed := AcceptFindings(old, []Finding{f}, "", "")
	if added != 0 || changed != 1 || updated.Entries[0].Fingerprint != "newform" {
		t.Fatalf("AcceptFindings: %+v added %d updated %d", updated.Entries, added, changed)
	}
}
