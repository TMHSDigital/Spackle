package m365

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// Rows whose sign-in time cannot be parsed carry the zero time. They must
// not raise impossible-travel or password-spray findings, and the count
// must reach the report (#276).
func TestUnreadableTimesRaiseNoTravelOrSprayFinding(t *testing.T) {
	base := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	d := &Data{
		Files:           []string{"signins.csv (sign-in log)"},
		UnreadableTimes: 12,
		Events: []Event{
			{Source: "signin", Time: base, User: "alice@example.test", IP: "203.0.113.1", Country: "US", OK: true},
			{Source: "signin", User: "alice@example.test", IP: "203.0.113.2", Country: "DE", OK: true},
		},
	}
	// Ten failures from one address, every timestamp unreadable.
	for i := range 10 {
		d.Events = append(d.Events, Event{
			Source: "signin", User: fmt.Sprintf("user%d@example.test", i),
			IP: "198.51.100.9", OK: false,
		})
	}

	r := Hunt(d, Options{Countries: []string{"US", "DE"}})

	if got := findings(r, "impossible-travel"); len(got) != 0 {
		t.Errorf("unreadable-time sign-in raised %d impossible-travel finding(s)", len(got))
	}
	if got := findings(r, "password-spray"); len(got) != 0 {
		t.Errorf("unreadable-time failures raised %d password-spray finding(s)", len(got))
	}
	if r.UnreadableTimes != 12 {
		t.Errorf("report unreadable_times = %d, want 12", r.UnreadableTimes)
	}
}

// The loaders count the rows whose time does not parse instead of dropping
// the parse error and keeping a year-1 timestamp.
func TestLoadCountsUnreadableSigninTimes(t *testing.T) {
	dir := t.TempDir()
	csv := "date (utc),username,ip address,location,client app,status\n" +
		"2026-12-01T10:00:00Z,alice@example.test,203.0.113.1,\"Seattle, United States\",browser,success\n" +
		"not-a-time,bob@example.test,203.0.113.2,\"Berlin, Germany\",browser,success\n"
	if err := os.WriteFile(filepath.Join(dir, "signins.csv"), []byte(csv), 0o600); err != nil {
		t.Fatal(err)
	}

	d, skipped, err := Load([]string{dir})
	if err != nil {
		t.Fatalf("load: %v (skipped %v)", err, skipped)
	}
	if d.UnreadableTimes != 1 {
		t.Errorf("unreadable times counted = %d, want 1", d.UnreadableTimes)
	}
	if len(d.Events) != 2 {
		t.Errorf("events = %d, want both rows kept", len(d.Events))
	}
}
