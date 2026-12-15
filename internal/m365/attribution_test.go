package m365

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// huntFiles writes the named exports to a temporary folder and hunts it.
func huntFiles(t *testing.T, files map[string]string, opts Options) Report {
	t.Helper()
	dir := t.TempDir()
	for name, body := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	d, skipped, err := Load([]string{dir})
	if err != nil || len(skipped) != 0 {
		t.Fatalf("load: %v skipped %v", err, skipped)
	}
	return Hunt(d, opts)
}

// Sign-ins of pat@corp.test from the US and, five minutes later, from NG.
const travelSignIns = `{"value": [
 {"createdDateTime": "2027-03-01T09:00:00Z", "userPrincipalName": "pat@corp.test", "ipAddress": "192.0.2.10",
  "clientAppUsed": "Browser", "location": {"city": "Denver", "countryOrRegion": "US"}, "status": {"errorCode": 0}},
 {"createdDateTime": "2027-03-01T09:05:00Z", "userPrincipalName": "pat@corp.test", "ipAddress": "203.0.113.50",
  "clientAppUsed": "Browser", "location": {"city": "Lagos", "countryOrRegion": "NG"}, "status": {"errorCode": 0}}
]}`

func oneFinding(t *testing.T, r Report, check string) Finding {
	t.Helper()
	got := findings(r, check)
	if len(got) != 1 {
		for _, f := range r.Findings {
			t.Log(f.Check, f.User, f.Title)
		}
		t.Fatalf("%d %s finding(s), want 1", len(got), check)
	}
	return got[0]
}

// A consent in the Entra audit log names the application as its first
// target. The consent belongs to the user who gave it, so it joins that
// user's suspicious sign-in.
func TestEntraConsentIsCreditedToTheUserWhoConsented(t *testing.T) {
	audit := `{"value": [{
  "activityDateTime": "2027-03-01T09:10:00Z",
  "activityDisplayName": "Consent to application",
  "initiatedBy": {"user": {"userPrincipalName": "Pat@corp.test"}},
  "targetResources": [{"displayName": "Mail Sync Pro", "modifiedProperties": [
    {"displayName": "ConsentAction.Permissions", "newValue": "\"Scope: Mail.Read Mail.Send\""}]}]
}]}`
	r := huntFiles(t, map[string]string{"audit.json": audit, "signins.json": travelSignIns}, Options{Countries: []string{"US"}})
	f := oneFinding(t, r, "oauth-consent")
	if f.User != "pat@corp.test" {
		t.Errorf("consent credited to %q, want pat@corp.test", f.User)
	}
	if !strings.Contains(f.Title, "mail sync pro") || f.Severity != "high" {
		t.Errorf("consent finding %+v", f)
	}
	if lt := oneFinding(t, r, "likely-takeover"); lt.User != "pat@corp.test" || lt.Severity != "critical" {
		t.Errorf("likely-takeover %+v", lt)
	}
}

// A role grant in the Entra audit log still goes to the account that
// gained the role, not to the administrator who gave it.
func TestEntraRoleGrantStaysWithTheTarget(t *testing.T) {
	audit := `{"value": [{
  "activityDateTime": "2027-03-01T09:10:00Z",
  "activityDisplayName": "Add member to role",
  "initiatedBy": {"user": {"userPrincipalName": "admin@corp.test"}},
  "targetResources": [{"userPrincipalName": "newadmin@corp.test", "modifiedProperties": [
    {"displayName": "Role.DisplayName", "newValue": "\"Global Administrator\""}]}]
}]}`
	r := huntFiles(t, map[string]string{"audit.json": audit}, Options{})
	f := oneFinding(t, r, "admin-role")
	if f.User != "newadmin@corp.test" || f.Title != "newadmin@corp.test was added to Global Administrator by admin@corp.test" {
		t.Errorf("role finding %q: %s", f.User, f.Title)
	}
}

// In the unified audit log the acting administrator is UserId and the
// account that gained the role is the ObjectId or a Target entry.
func TestUALRoleGrantIsCreditedToTheAccountThatGainedIt(t *testing.T) {
	row := func(objectID, target string) string {
		data := `{"CreationTime": "2027-03-01T09:10:00", "Operation": "Add member to role.", "UserId": "admin@corp.test", ` +
			`"ClientIP": "198.51.100.7", "Workload": "AzureActiveDirectory", "ObjectId": "` + objectID + `", ` +
			`"Target": [{"ID": "User_2f7e1c4a", "Type": 2}` + target + `], ` +
			`"ModifiedProperties": [{"Name": "Role.DisplayName", "NewValue": "Global Administrator"}]}`
		return "CreationDate,UserIds,Operations,AuditData\n2027-03-01 09:10:00,admin@corp.test,Add member to role.,\"" +
			strings.ReplaceAll(data, `"`, `""`) + "\"\n"
	}
	for name, ual := range map[string]string{
		"object id":    row("NewAdmin@corp.test", ""),
		"target entry": row("2f7e1c4a-0000-0000-0000-000000000000", `, {"ID": "NewAdmin@corp.test", "Type": 5}`),
	} {
		t.Run(name, func(t *testing.T) {
			r := huntFiles(t, map[string]string{"ual.csv": ual}, Options{})
			f := oneFinding(t, r, "admin-role")
			if f.User != "newadmin@corp.test" || f.Title != "newadmin@corp.test was added to Global Administrator by admin@corp.test" {
				t.Errorf("role finding %q: %s", f.User, f.Title)
			}
		})
	}
}
