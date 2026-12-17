package m365

import (
	"encoding/json"
	"strings"
	"testing"
)

// ualCSV returns a unified audit log export with one row per AuditData.
func ualCSV(auditData ...string) string {
	var b strings.Builder
	b.WriteString("CreationDate,UserIds,Operations,AuditData\n")
	for _, a := range auditData {
		b.WriteString("2027-03-01 09:10:00,pat@corp.test,New-InboxRule,\"" + strings.ReplaceAll(a, `"`, `""`) + "\"\n")
	}
	return b.String()
}

// A row whose AuditData is not JSON is counted, so a clean result does not
// claim to cover rows that were thrown away. One cut at 32,767 characters,
// the most a cell holds in Excel, is named as such.
func TestUnreadableAuditDataIsCounted(t *testing.T) {
	long := map[string]any{"CreationTime": "2027-03-01T09:10:00", "Operation": "New-InboxRule", "UserId": "pat@corp.test",
		"Parameters": []map[string]string{{"Name": "Name", "Value": "rule"}, {"Name": "SubjectContainsWords", "Value": strings.Repeat("invoice;", 5000)}}}
	b, err := json.Marshal(long)
	if err != nil {
		t.Fatal(err)
	}
	cut := string(b[:excelCellLimit])

	r := huntFiles(t, map[string]string{"ual.csv": ualCSV(cut)}, Options{})
	if r.UnreadableAudit != 1 || !strings.Contains(r.Result, "1 unified audit log row(s)") || !strings.Contains(r.Result, "Excel") {
		t.Fatalf("unreadable %d, result %q", r.UnreadableAudit, r.Result)
	}
	if strings.HasPrefix(r.Result, "No indicators found") && !strings.Contains(r.Result, "could not be read") {
		t.Fatalf("a clean result does not say rows were left out: %q", r.Result)
	}

	r = huntFiles(t, map[string]string{"ual.csv": ualCSV("not json", "{broken")}, Options{})
	if r.UnreadableAudit != 2 || !strings.Contains(r.Result, "2 unified audit log row(s)") || strings.Contains(r.Result, "Excel") {
		t.Fatalf("unreadable %d, result %q", r.UnreadableAudit, r.Result)
	}
}
