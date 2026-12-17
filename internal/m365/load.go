// Package m365 looks for signs of an account takeover in exported
// Microsoft 365 and Entra ID logs and mailbox settings. It reads files the
// operator exported and never connects to the tenant: it has no network
// code and calls no model, and a test checks its imports. Every check is
// deterministic; a clean result says which logs and dates it covered,
// never that the tenant is not compromised.
package m365

import (
	"bytes"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/TMHSDigital/spackle/internal/textx"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
	"unicode/utf8"
)

const maxFile = 512 << 20

// Event is one log record, whatever export it came from.
type Event struct {
	Source  string // ual, signin, audit
	Time    time.Time
	User    string // lower-case UPN
	Op      string // UAL Operations, or the Entra activity
	IP      string
	Country string
	City    string
	Client  string // sign-in client app
	OK      bool   // a sign-in that succeeded
	Params  map[string]string
	Raw     string // the line or record, for evidence
}

// Rule is one inbox rule from a Get-InboxRule export.
type Rule struct {
	Mailbox, Name                                            string
	Enabled                                                  bool
	ForwardTo, RedirectTo, ForwardAsAttachment, MoveToFolder string
	Delete, MarkRead                                         bool
	Raw                                                      string
}

// Forward is one mailbox's forwarding setting from a Get-Mailbox export.
type Forward struct {
	Mailbox, Address string
	Raw              string
}

// Data is everything read.
type Data struct {
	Events   []Event
	Rules    []Rule
	Forwards []Forward
	Files    []string // "name (kind)"
	// UnreadableAudit counts unified audit log rows whose AuditData is not
	// JSON, and ExcelCut those among them exactly excelCellLimit characters
	// long: cut by Excel when the export was opened and saved there.
	UnreadableAudit, ExcelCut int
}

// excelCellLimit is the most characters an Excel cell holds. Excel cuts a
// longer cell when it saves the file.
const excelCellLimit = 32767

// Load reads every export among paths (files, or folders one level deep).
func Load(paths []string) (*Data, []string, error) {
	var files []string
	for _, p := range paths {
		fi, err := os.Stat(p)
		if err != nil {
			return nil, nil, err
		}
		if !fi.IsDir() {
			files = append(files, p)
			continue
		}
		entries, err := os.ReadDir(p)
		if err != nil {
			return nil, nil, err
		}
		for _, e := range entries {
			if !e.IsDir() {
				files = append(files, filepath.Join(p, e.Name()))
			}
		}
	}
	sort.Strings(files)
	d := &Data{}
	var skipped []string
	for _, f := range files {
		fi, err := os.Stat(f)
		if err != nil {
			return nil, nil, err
		}
		if fi.Size() > maxFile {
			skipped = append(skipped, filepath.Base(f)+": larger than 512 MiB")
			continue
		}
		raw, err := os.ReadFile(f) //nolint:gosec // the operator names the export files
		if err != nil {
			return nil, nil, err
		}
		kind, err := d.loadOne(textx.DecodeBOM(raw))
		if err != nil {
			skipped = append(skipped, filepath.Base(f)+": "+err.Error())
			continue
		}
		d.Files = append(d.Files, filepath.Base(f)+" ("+kind+")")
	}
	if len(d.Files) == 0 {
		return nil, skipped, errors.New("no Microsoft 365 or Entra export was found: give the Unified Audit Log CSV, Entra sign-in or audit log exports, or Get-InboxRule and Get-Mailbox CSV exports, or a folder of them")
	}
	sort.SliceStable(d.Events, func(i, j int) bool { return d.Events[i].Time.Before(d.Events[j].Time) })
	return d, skipped, nil
}

func (d *Data) loadOne(raw []byte) (string, error) {
	trim := bytes.TrimSpace(raw)
	if len(trim) > 0 && (trim[0] == '[' || trim[0] == '{') {
		return d.loadJSON(trim)
	}
	r := csv.NewReader(bytes.NewReader(raw))
	r.FieldsPerRecord = -1
	r.LazyQuotes = true
	header, err := r.Read()
	if err != nil {
		return "", errors.New("not a CSV or JSON export")
	}
	// Export-Csv may write a "#TYPE ..." line first.
	if len(header) > 0 && strings.HasPrefix(header[0], "#TYPE") {
		if header, err = r.Read(); err != nil {
			return "", errors.New("an empty CSV export")
		}
	}
	col := map[string]int{}
	for i, h := range header {
		col[strings.ToLower(strings.TrimSpace(h))] = i
	}
	has := func(names ...string) bool {
		for _, n := range names {
			if _, ok := col[n]; !ok {
				return false
			}
		}
		return true
	}
	rows, err := r.ReadAll()
	if err != nil {
		return "", fmt.Errorf("the CSV cannot be read: %w", err)
	}
	get := func(row []string, name string) string {
		if i, ok := col[name]; ok && i < len(row) {
			return strings.TrimSpace(row[i])
		}
		return ""
	}
	switch {
	case has("auditdata") && (has("operations") || has("operation")):
		for _, row := range rows {
			d.addUAL(get(row, "auditdata"), strings.Join(row, ","))
		}
		return "unified audit log", nil
	case has("forwardto") || has("redirectto") || has("forwardasattachmentto"):
		for _, row := range rows {
			d.Rules = append(d.Rules, Rule{Mailbox: strings.ToLower(first(get(row, "mailboxownerid"), get(row, "identity"))), Name: get(row, "name"),
				Enabled: !strings.EqualFold(get(row, "enabled"), "false"), ForwardTo: get(row, "forwardto"), RedirectTo: get(row, "redirectto"),
				ForwardAsAttachment: get(row, "forwardasattachmentto"), MoveToFolder: get(row, "movetofolder"),
				Delete: strings.EqualFold(get(row, "deletemessage"), "true"), MarkRead: strings.EqualFold(get(row, "markasread"), "true"),
				Raw: strings.Join(row, ",")})
		}
		return "inbox rules", nil
	case has("forwardingsmtpaddress") || has("forwardingaddress"):
		for _, row := range rows {
			addr := first(get(row, "forwardingsmtpaddress"), get(row, "forwardingaddress"))
			if addr != "" {
				d.Forwards = append(d.Forwards, Forward{Mailbox: strings.ToLower(first(get(row, "userprincipalname"), get(row, "primarysmtpaddress"), get(row, "identity"))),
					Address: strings.TrimPrefix(strings.ToLower(addr), "smtp:"), Raw: strings.Join(row, ",")})
			}
		}
		return "mailbox forwarding", nil
	case has("date (utc)") && (has("user") || has("username")) && has("ip address"):
		for _, row := range rows {
			t, _ := parseTime(get(row, "date (utc)"))
			loc := get(row, "location")
			country := loc
			if i := strings.LastIndex(loc, ","); i >= 0 {
				country = strings.TrimSpace(loc[i+1:])
			}
			d.Events = append(d.Events, Event{Source: "signin", Time: t, User: strings.ToLower(first(get(row, "username"), get(row, "user"))), IP: get(row, "ip address"),
				Country: country, City: loc, Client: get(row, "client app"), OK: strings.EqualFold(get(row, "status"), "success"), Raw: strings.Join(row, ",")})
		}
		return "sign-in log", nil
	}
	return "", errors.New("the CSV columns are not those of a known export")
}

func first(vs ...string) string {
	for _, v := range vs {
		if v != "" {
			return v
		}
	}
	return ""
}

func parseTime(s string) (time.Time, error) {
	for _, layout := range []string{time.RFC3339Nano, "2006-01-02T15:04:05", "2006-01-02 15:04:05", "1/2/2006 3:04:05 PM", "1/2/2006 15:04"} {
		if t, err := time.Parse(layout, strings.TrimSpace(s)); err == nil {
			return t.UTC(), nil
		}
	}
	return time.Time{}, fmt.Errorf("unknown time %q", s)
}

// ualRecord is the part of an AuditData record that is read.
type ualRecord struct {
	CreationTime string `json:"CreationTime"`
	Operation    string `json:"Operation"`
	UserID       string `json:"UserId"`
	ClientIP     string `json:"ClientIP"`
	Parameters   []struct {
		Name  string `json:"Name"`
		Value string `json:"Value"`
	} `json:"Parameters"`
	// OperationProperties holds the rule of an UpdateInboxRules record,
	// which Outlook, MAPI and EWS clients write: RuleName, RuleActions,
	// RuleCondition and RuleOperation.
	OperationProperties []struct {
		Name  string `json:"Name"`
		Value string `json:"Value"`
	} `json:"OperationProperties"`
	ModifiedProperties []struct {
		Name     string `json:"Name"`
		NewValue string `json:"NewValue"`
	} `json:"ModifiedProperties"`
	Target []struct {
		ID string `json:"ID"`
	} `json:"Target"`
	ObjectID string `json:"ObjectId"`
}

func (d *Data) addUAL(auditData, raw string) {
	var a ualRecord
	if json.Unmarshal([]byte(auditData), &a) != nil {
		d.UnreadableAudit++
		if utf8.RuneCountInString(auditData) == excelCellLimit {
			d.ExcelCut++
		}
		return
	}
	t, _ := parseTime(a.CreationTime)
	e := Event{Source: "ual", Time: t, User: strings.ToLower(a.UserID), Op: a.Operation, IP: a.ClientIP, Params: map[string]string{}, Raw: raw}
	for _, p := range a.Parameters {
		e.Params[strings.ToLower(p.Name)] = p.Value
	}
	for _, p := range a.ModifiedProperties {
		e.Params[strings.ToLower(p.Name)] = p.NewValue
	}
	for _, p := range a.OperationProperties {
		if k := strings.ToLower(p.Name); e.Params[k] == "" {
			e.Params[k] = p.Value
		}
	}
	if a.ObjectID != "" {
		e.Params["objectid"] = a.ObjectID
	}
	// In a role grant UserId is the administrator who acted. The account
	// that gained the role is the ObjectId, or the Target entry that holds
	// a user principal name when the ObjectId is an object id.
	if opIs(a.Operation, "add member to role", "add eligible member to role") {
		target := ""
		if strings.Contains(a.ObjectID, "@") {
			target = a.ObjectID
		}
		for _, tg := range a.Target {
			if target == "" && strings.Contains(tg.ID, "@") {
				target = tg.ID
			}
		}
		e.Params["initiatedby"] = strings.ToLower(a.UserID)
		e.Params["target"] = strings.ToLower(first(target, a.ObjectID))
	}
	d.Events = append(d.Events, e)
}

// entraRecord covers the sign-in and audit log records the Entra portal
// and Graph export as JSON.
type entraRecord struct {
	CreatedDateTime   string `json:"createdDateTime"`
	ActivityDateTime  string `json:"activityDateTime"`
	UserPrincipalName string `json:"userPrincipalName"`
	IPAddress         string `json:"ipAddress"`
	ClientAppUsed     string `json:"clientAppUsed"`
	AppDisplayName    string `json:"appDisplayName"`
	Location          struct {
		City            string `json:"city"`
		CountryOrRegion string `json:"countryOrRegion"`
	} `json:"location"`
	Status struct {
		ErrorCode *int `json:"errorCode"`
	} `json:"status"`
	ActivityDisplayName string `json:"activityDisplayName"`
	InitiatedBy         struct {
		User struct {
			UserPrincipalName string `json:"userPrincipalName"`
		} `json:"user"`
	} `json:"initiatedBy"`
	TargetResources []struct {
		UserPrincipalName  string `json:"userPrincipalName"`
		DisplayName        string `json:"displayName"`
		ModifiedProperties []struct {
			DisplayName string `json:"displayName"`
			NewValue    string `json:"newValue"`
		} `json:"modifiedProperties"`
	} `json:"targetResources"`
}

func (d *Data) loadJSON(raw []byte) (string, error) {
	var list []json.RawMessage
	if raw[0] == '{' {
		var wrap struct {
			Value []json.RawMessage `json:"value"`
		}
		if err := json.Unmarshal(raw, &wrap); err != nil || wrap.Value == nil {
			return "", errors.New("not an Entra export (no value array)")
		}
		list = wrap.Value
	} else if err := json.Unmarshal(raw, &list); err != nil {
		return "", errors.New("not a JSON array of records")
	}
	kind := ""
	for _, item := range list {
		var r entraRecord
		if json.Unmarshal(item, &r) != nil {
			continue
		}
		switch {
		case r.CreatedDateTime != "" && r.UserPrincipalName != "":
			t, _ := parseTime(r.CreatedDateTime)
			ok := r.Status.ErrorCode != nil && *r.Status.ErrorCode == 0
			d.Events = append(d.Events, Event{Source: "signin", Time: t, User: strings.ToLower(r.UserPrincipalName), IP: r.IPAddress, Country: r.Location.CountryOrRegion,
				City: r.Location.City, Client: r.ClientAppUsed, OK: ok, Op: r.AppDisplayName, Raw: compact(item)})
			kind = "sign-in log"
		case r.ActivityDateTime != "" && r.ActivityDisplayName != "":
			t, _ := parseTime(r.ActivityDateTime)
			target, targetUser := "", ""
			params := map[string]string{"initiatedby": strings.ToLower(r.InitiatedBy.User.UserPrincipalName)}
			for i, tr := range r.TargetResources {
				if i == 0 {
					target = strings.ToLower(first(tr.UserPrincipalName, tr.DisplayName))
					targetUser = strings.ToLower(tr.UserPrincipalName)
				}
				for _, mp := range tr.ModifiedProperties {
					params[strings.ToLower(mp.DisplayName)] = strings.Trim(mp.NewValue, `"`)
				}
			}
			params["target"] = target
			// The event belongs to the account it changed when that is a
			// user (a role or MFA change). When the first target is not a
			// user, such as the application of a consent or a grant, it
			// belongs to the user who acted; the target name stays in the
			// params for the title.
			d.Events = append(d.Events, Event{Source: "audit", Time: t, User: first(targetUser, params["initiatedby"], target),
				Op: r.ActivityDisplayName, Params: params, Raw: compact(item)})
			kind = "audit log"
		}
	}
	if kind == "" {
		return "", errors.New("the JSON records are not Entra sign-ins or audit events")
	}
	return kind, nil
}

func compact(raw []byte) string {
	var b bytes.Buffer
	if json.Compact(&b, raw) != nil {
		return string(raw)
	}
	return b.String()
}
