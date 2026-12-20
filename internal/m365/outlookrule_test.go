package m365

import (
	"encoding/json"
	"strings"
	"testing"
)

// outlookRuleRow is a unified audit log export with one UpdateInboxRules
// record by pat@corp.test, the way Outlook, MAPI and EWS clients are
// audited: the rule is in OperationProperties, not in Parameters.
func outlookRuleRow(t *testing.T, props map[string]string) string {
	t.Helper()
	type nv struct{ Name, Value string }
	var list []nv
	for _, k := range []string{"RuleOperation", "RuleName", "RuleCondition", "RuleActions"} {
		if v, ok := props[k]; ok {
			list = append(list, nv{k, v})
		}
	}
	rec := map[string]any{"CreationTime": "2027-03-01T09:10:00", "Operation": "UpdateInboxRules", "UserId": "pat@corp.test",
		"ClientIP": "203.0.113.50", "Workload": "Exchange", "ObjectId": "", "OperationProperties": list}
	b, err := json.Marshal(rec)
	if err != nil {
		t.Fatal(err)
	}
	return "CreationDate,UserIds,Operations,AuditData\n2027-03-01 09:10:00,pat@corp.test,UpdateInboxRules,\"" +
		strings.ReplaceAll(string(b), `"`, `""`) + "\"\n"
}

// A forward-and-delete rule made in Outlook is found, and with the
// suspicious sign-in it makes a likely takeover.
func TestOutlookRuleThatForwardsAndDeletesIsFound(t *testing.T) {
	ual := outlookRuleRow(t, map[string]string{
		"RuleOperation": "AddMailboxRule",
		"RuleName":      ".",
		"RuleActions":   `[{"ActionType":"Forward","Recipients":["collect@attacker.example"]},{"ActionType":"Delete"}]`,
	})
	r := huntFiles(t, map[string]string{"ual.csv": ual, "signins.json": travelSignIns}, Options{Countries: []string{"US"}})
	fwd := oneFinding(t, r, "inbox-rule-forward")
	if fwd.User != "pat@corp.test" || !strings.Contains(fwd.Title, "collect@attacker.example") {
		t.Errorf("forward finding %q: %s", fwd.User, fwd.Title)
	}
	if !strings.Contains(strings.Join(fwd.Contain, "\n"), "-Identity '.'") {
		t.Errorf("containment does not name the rule: %v", fwd.Contain)
	}
	hide := oneFinding(t, r, "inbox-rule-hide")
	if hide.User != "pat@corp.test" || !strings.Contains(hide.Title, "deletes messages") || !strings.Contains(hide.Title, "punctuation only") {
		t.Errorf("hide finding %q: %s", hide.User, hide.Title)
	}
	if lt := oneFinding(t, r, "likely-takeover"); lt.User != "pat@corp.test" || lt.Severity != "critical" {
		t.Errorf("likely-takeover %+v", lt)
	}
}

// Each hiding action of an Outlook rule is read, in the shapes clients
// write them.
func TestOutlookRuleHidingActions(t *testing.T) {
	cases := []struct {
		name, actions, want string
	}{
		{"move and mark read", `[{"ActionType":"MoveToFolder","Folder":"RSS Feeds"},{"ActionType":"MarkAsRead"}]`, "moves messages to RSS Feeds, marks them read"},
		{"nested actions", `{"Actions":[{"ActionType":"MoveToFolder","FolderName":"Conversation History"}]}`, "moves messages to Conversation History"},
		{"permanent delete", `[{"ActionType":"PermanentDelete"}]`, "deletes messages"},
		{"plain text", `MoveToFolder: Junk Email; MarkAsRead`, "moves messages to Junk Email, marks them read"},
		{"folder path", `[{"ActionType":"MoveToFolder","Folder":"pat@corp.test\\Archive"}]`, "moves messages to pat@corp.test\\Archive"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			ual := outlookRuleRow(t, map[string]string{"RuleOperation": "AddMailboxRule", "RuleName": "Newsletters", "RuleActions": c.actions})
			r := huntFiles(t, map[string]string{"ual.csv": ual}, Options{})
			f := oneFinding(t, r, "inbox-rule-hide")
			if !strings.Contains(f.Title, "("+c.want+")") {
				t.Errorf("title %q, want the reason %q", f.Title, c.want)
			}
		})
	}
}

// A rule that only files mail into an ordinary folder, a rule forwarding
// inside the organization, and the removal of a rule raise nothing.
func TestOutlookRulesThatDoNotHideOrLeak(t *testing.T) {
	for name, props := range map[string]map[string]string{
		"ordinary folder": {"RuleOperation": "AddMailboxRule", "RuleName": "Projects",
			"RuleActions": `[{"ActionType":"MoveToFolder","Folder":"Projects"},{"ActionType":"MarkAsRead"}]`},
		// a folder that only contains the name of a well-known one (#353)
		"own archive folder": {"RuleOperation": "AddMailboxRule", "RuleName": "Newsletters",
			"RuleActions": `[{"ActionType":"MoveToFolder","Folder":"Project Archive 2026"}]`},
		"own archive folder, plain text": {"RuleOperation": "AddMailboxRule", "RuleName": "Newsletters",
			"RuleActions": `MoveToFolder: Project Archive 2026; MarkAsRead`},
		"internal forward": {"RuleOperation": "AddMailboxRule", "RuleName": "Cover",
			"RuleActions": `[{"ActionType":"Forward","Recipients":["sam@corp.test"]}]`},
		"removed rule": {"RuleOperation": "RemoveMailboxRule", "RuleName": ".",
			"RuleActions": `[{"ActionType":"Forward","Recipients":["collect@attacker.example"]},{"ActionType":"Delete"}]`},
	} {
		t.Run(name, func(t *testing.T) {
			r := huntFiles(t, map[string]string{"ual.csv": outlookRuleRow(t, props)}, Options{})
			for _, f := range r.Findings {
				t.Errorf("unexpected %s: %s", f.Check, f.Title)
			}
		})
	}
}
