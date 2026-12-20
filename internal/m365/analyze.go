package m365

import (
	"encoding/json"
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/TMHSDigital/spackle/internal/redact"
)

// Finding is one indicator of a takeover.
type Finding struct {
	Check    string    `json:"check"`
	Severity string    `json:"severity"`
	Title    string    `json:"title"`
	User     string    `json:"user"`
	Time     time.Time `json:"time"`
	Detail   string    `json:"detail"`
	Evidence []string  `json:"evidence"`
	Contain  []string  `json:"containment"`
}

// Report is the result of a hunt.
type Report struct {
	Files      []string  `json:"files"`
	Covered    []string  `json:"covered"`
	NotCovered []string  `json:"not_covered"`
	From       time.Time `json:"from"`
	To         time.Time `json:"to"`
	Countries  []string  `json:"expected_countries"`
	// CountriesInferred is true when the expected countries were inferred
	// from the sign-ins because no --country was given.
	CountriesInferred bool      `json:"expected_countries_inferred"`
	Findings          []Finding `json:"findings"`
	Result            string    `json:"result"`
	// UnreadableTimes counts log rows whose time could not be read. They
	// are left out of the sign-in and download checks, which compare times.
	UnreadableTimes int `json:"unreadable_times,omitempty"`
	// UnreadableAudit counts unified audit log rows whose AuditData could
	// not be read. Every check misses them.
	UnreadableAudit int    `json:"unreadable_audit_rows,omitempty"`
	Summary         string `json:"summary,omitempty"`
}

// Options tune a hunt.
type Options struct {
	// Domains are the organization's own mail domains, in addition to
	// those of the accounts in the logs.
	Domains []string
	// Countries are the countries sign-ins are expected from. When empty,
	// they are inferred from the accounts that sign in successfully: see
	// inferCountries.
	Countries []string
}

// Thresholds of the checks.
const (
	travelWindow   = time.Hour
	downloadsPerHr = 100
	sprayUsers     = 10
	// A country is inferred as expected when at least expectUsers accounts,
	// or expectShare of the accounts, sign in from it, and never when only
	// one account does.
	expectUsers     = 3
	expectShare     = 0.2
	maxEvidence     = 5
	maxEvidenceLine = 600
)

var kinds = []string{"unified audit log", "sign-in log", "audit log", "inbox rules", "mailbox forwarding"}

var emailRE = regexp.MustCompile(`(?i)[a-z0-9._%+'-]+@[a-z0-9.-]+\.[a-z]{2,}`)

// legacyClients are the sign-in client apps that cannot do modern
// authentication, so MFA does not protect them.
var legacyClients = []string{"imap", "pop", "smtp", "activesync", "other clients", "exchange web services", "outlook anywhere", "mapi", "autodiscover", "offline address book", "reporting web services"}

// hideFolders are the well-known folders attackers move mail to so the
// owner misses it. A folder matches only by its whole name, so a user's own
// "Project Archive 2026" is not one of them.
var hideFolders = map[string]bool{
	"rss": true, "rss feeds": true, "rss subscriptions": true,
	"conversation history": true, "archive": true,
	"junk": true, "junk email": true, "junk e-mail": true, "deleted items": true,
}

// isHideFolder reports whether a folder, given by name or by path (such as
// mailbox:\Junk Email), is one of the hideFolders.
func isHideFolder(folder string) bool {
	if i := strings.LastIndexAny(folder, `\/`); i >= 0 {
		folder = folder[i+1:]
	}
	return hideFolders[lower(folder)]
}

// riskyScopes are consent permissions that give mail or file access.
var riskyScopes = []string{"mail.read", "mail.readwrite", "mail.send", "mailboxsettings.readwrite", "files.read.all", "files.readwrite.all", "full_access_as_app", "sites.readwrite.all", "ews.accessasuser.all"}

func lower(s string) string { return strings.ToLower(strings.TrimSpace(s)) }

func opIs(op string, names ...string) bool {
	op = strings.TrimSuffix(lower(op), ".")
	for _, n := range names {
		if op == n {
			return true
		}
	}
	return false
}

func containsAny(s string, list []string) bool {
	s = lower(s)
	for _, x := range list {
		if strings.Contains(s, x) {
			return true
		}
	}
	return false
}

func domainOf(addr string) string {
	if i := strings.LastIndex(addr, "@"); i >= 0 {
		return lower(addr[i+1:])
	}
	return ""
}

// evidence returns a log line with any secret in it masked, shortened.
func evidence(raw string) string {
	s, _ := redact.Apply(raw)
	s = strings.Map(func(r rune) rune {
		if r == '\n' || r == '\r' {
			return ' '
		}
		return r
	}, s)
	if len(s) > maxEvidenceLine {
		s = s[:maxEvidenceLine] + "..."
	}
	return s
}

type hunter struct {
	d       *Data
	own     map[string]bool
	r       *Report
	expectC map[string]bool
	signIns int // successful sign-ins with a readable time
}

func (h *hunter) external(addrs string) []string {
	var out []string
	for _, a := range emailRE.FindAllString(addrs, -1) {
		if d := domainOf(a); d != "" && !h.own[d] {
			out = append(out, lower(a))
		}
	}
	return out
}

func (h *hunter) add(f Finding) {
	if f.Evidence == nil {
		f.Evidence = []string{}
	}
	h.r.Findings = append(h.r.Findings, f)
}

// Hunt runs every check over the data.
func Hunt(d *Data, opts Options) Report {
	r := Report{Files: d.Files, Findings: []Finding{}, Covered: []string{}, NotCovered: []string{}, Countries: []string{}}
	h := &hunter{d: d, own: map[string]bool{}, r: &r, expectC: map[string]bool{}}
	for _, dm := range opts.Domains {
		h.own[lower(strings.TrimPrefix(dm, "@"))] = true
	}
	for _, e := range d.Events {
		if dm := domainOf(e.User); dm != "" {
			h.own[dm] = true
		}
	}
	for _, x := range d.Rules {
		if dm := domainOf(x.Mailbox); dm != "" {
			h.own[dm] = true
		}
	}
	for _, x := range d.Forwards {
		if dm := domainOf(x.Mailbox); dm != "" {
			h.own[dm] = true
		}
	}
	for _, k := range kinds {
		found := false
		for _, f := range d.Files {
			if strings.HasSuffix(f, "("+k+")") {
				found = true
			}
		}
		if found {
			r.Covered = append(r.Covered, k)
		} else {
			r.NotCovered = append(r.NotCovered, k)
		}
	}
	for _, e := range d.Events {
		if e.Time.IsZero() {
			r.UnreadableTimes++
			continue
		}
		if r.From.IsZero() || e.Time.Before(r.From) {
			r.From = e.Time
		}
		if e.Time.After(r.To) {
			r.To = e.Time
		}
	}
	h.rules()
	h.forwarding()
	h.ual()
	h.signInChecks(opts.Countries)
	h.correlate()
	order := map[string]int{"critical": 0, "high": 1, "medium": 2, "low": 3}
	sort.SliceStable(r.Findings, func(i, j int) bool {
		a, b := r.Findings[i], r.Findings[j]
		if order[a.Severity] != order[b.Severity] {
			return order[a.Severity] < order[b.Severity]
		}
		return a.Time.Before(b.Time)
	})
	if len(r.Findings) == 0 {
		r.Result = "No indicators found in the supplied logs, which cover " + strings.Join(r.Covered, ", ")
		if !r.From.IsZero() {
			r.Result += " from " + r.From.Format("2006-01-02") + " to " + r.To.Format("2006-01-02")
		}
		r.Result += ". This is not proof that no account was taken over: logs outside these files and dates were not reviewed."
	} else {
		r.Result = fmt.Sprintf("%d indicator(s) found in the supplied logs.", len(r.Findings))
	}
	if r.CountriesInferred && h.signIns > 0 {
		if len(r.Countries) > 0 {
			r.Result += " The expected countries (" + strings.Join(r.Countries, ", ") + ") were inferred from the sign-ins"
		} else {
			r.Result += " No country was inferred as expected, so sign-ins were not checked for unusual countries"
		}
		r.Result += fmt.Sprintf(": a country counts when at least %d accounts, or %d%% of the accounts, sign in from it, and never when only one account does. Name the countries the organization works from with --country to replace them.", expectUsers, int(expectShare*100))
	}
	if r.UnreadableTimes > 0 {
		r.Result += fmt.Sprintf(" %d log row(s) had a time in a form that could not be read; they were left out of the sign-in and download checks. Export with ISO 8601 times (for example 2026-12-01T09:30:00Z) to include them.", r.UnreadableTimes)
	}
	if r.UnreadableAudit = d.UnreadableAudit; r.UnreadableAudit > 0 {
		r.Result += fmt.Sprintf(" %d unified audit log row(s) had AuditData that could not be read, so no check saw them.", r.UnreadableAudit)
		if d.ExcelCut > 0 {
			r.Result += fmt.Sprintf(" %d of them end at %d characters, the most an Excel cell holds: the export was probably opened and saved in Excel, which cuts longer cells. Use the file as downloaded.", d.ExcelCut, excelCellLimit)
		}
	}
	return r
}

func ruleContain(mailbox, name string) []string {
	return []string{
		"Reset the password of " + mailbox + " and revoke its sessions (Revoke-MgUserSignInSession).",
		fmt.Sprintf("Remove the rule after saving a copy: Remove-InboxRule -Mailbox '%s' -Identity '%s'", psq(mailbox), psq(name)),
		"Check the mailbox's sent items and the external recipient for what was already forwarded.",
	}
}

func psq(s string) string {
	s = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return -1
		}
		return r
	}, s)
	return strings.ReplaceAll(s, "'", "''")
}

// rules checks the Get-InboxRule export.
func (h *hunter) rules() {
	for _, x := range h.d.Rules {
		if !x.Enabled {
			continue
		}
		if ext := h.external(x.ForwardTo + " " + x.RedirectTo + " " + x.ForwardAsAttachment); len(ext) > 0 {
			h.add(Finding{Check: "inbox-rule-forward", Severity: "high", User: x.Mailbox,
				Title:    fmt.Sprintf("Inbox rule %q of %s forwards mail to %s", x.Name, x.Mailbox, strings.Join(ext, ", ")),
				Detail:   "Attackers who take over a mailbox add a rule that sends copies of incoming mail outside the organization, so they keep reading it after the password is changed.",
				Evidence: []string{evidence(x.Raw)}, Contain: ruleContain(x.Mailbox, x.Name)})
		}
		if why := hideReason(x.Name, x.Delete, x.MarkRead, x.MoveToFolder); why != "" {
			h.add(Finding{Check: "inbox-rule-hide", Severity: "high", User: x.Mailbox,
				Title:    fmt.Sprintf("Inbox rule %q of %s hides mail (%s)", x.Name, x.Mailbox, why),
				Detail:   "A rule that deletes mail, marks it read or moves it to a folder nobody opens is how attackers hide replies and security alerts from the owner.",
				Evidence: []string{evidence(x.Raw)}, Contain: ruleContain(x.Mailbox, x.Name)})
		}
	}
}

// ruleActions is what an Outlook rule does, read from the RuleActions
// property of an UpdateInboxRules record.
type ruleActions struct {
	forward       string // text holding the forward and redirect recipients
	del, markRead bool
	folder        string // the folder mail is moved to: its name, or its id
}

func sortedKeys(m map[string]any) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

// readRuleActions reads RuleActions. Clients write it as JSON, a list of
// actions or an object holding one, each with an ActionType; the exact
// shape varies, so every object with an ActionType is read wherever it
// sits. Text that is not JSON is read as words: every address in it is a
// recipient, since the rule's conditions are kept in another property.
func readRuleActions(s string) ruleActions {
	var a ruleActions
	if strings.TrimSpace(s) == "" {
		return a
	}
	var v any
	if json.Unmarshal([]byte(s), &v) != nil {
		low := lower(s)
		a.forward = s
		a.del = strings.Contains(low, "delete")
		a.markRead = strings.Contains(low, "markasread") || strings.Contains(low, "mark as read")
		// Each action is one clause, such as "MoveToFolder: Junk Email";
		// the folder is what follows the last colon of a move clause.
		for _, clause := range strings.FieldsFunc(s, func(r rune) bool { return r == ';' || r == ',' || r == '\n' }) {
			if !strings.Contains(lower(clause), "move") {
				continue
			}
			folder := clause
			if i := strings.LastIndex(clause, ":"); i >= 0 {
				folder = clause[i+1:]
			}
			if isHideFolder(folder) {
				a.folder = strings.TrimSpace(folder)
				break
			}
		}
		return a
	}
	a.walk(v)
	return a
}

func (a *ruleActions) walk(v any) {
	switch x := v.(type) {
	case []any:
		for _, item := range x {
			a.walk(item)
		}
	case map[string]any:
		kind := ""
		for k, val := range x {
			if s, ok := val.(string); ok && strings.EqualFold(k, "actiontype") {
				kind = lower(s)
			}
		}
		switch {
		case kind == "":
		case strings.Contains(kind, "forward") || strings.Contains(kind, "redirect"):
			a.forward += " " + strings.Join(leaves(x), " ")
		case strings.Contains(kind, "delete"):
			a.del = true
		case strings.Contains(kind, "markasread") || strings.Contains(kind, "markread"):
			a.markRead = true
		case strings.Contains(kind, "move"):
			if a.folder == "" || !isHideFolder(a.folder) {
				a.folder = folderName(x)
			}
		}
		for _, k := range sortedKeys(x) {
			a.walk(x[k])
		}
	}
}

// folderName returns the name of the folder a move action names, or its
// id when only that is given.
func folderName(m map[string]any) string {
	id := ""
	for _, k := range sortedKeys(m) {
		s, ok := m[k].(string)
		if !ok || !strings.Contains(lower(k), "folder") {
			continue
		}
		if strings.HasSuffix(lower(k), "id") {
			id = first(id, s)
			continue
		}
		return s
	}
	return id
}

// leaves returns every string inside v, the recipients of an action among
// them.
func leaves(v any) []string {
	var out []string
	switch x := v.(type) {
	case string:
		out = append(out, x)
	case []any:
		for _, item := range x {
			out = append(out, leaves(item)...)
		}
	case map[string]any:
		for _, k := range sortedKeys(x) {
			out = append(out, leaves(x[k])...)
		}
	}
	return out
}

func hideReason(name string, del, markRead bool, folder string) string {
	var why []string
	if del {
		why = append(why, "deletes messages")
	}
	if folder != "" && isHideFolder(folder) {
		why = append(why, "moves messages to "+strings.TrimSpace(folder))
	}
	if markRead && len(why) > 0 {
		why = append(why, "marks them read")
	}
	if len(why) == 0 {
		return ""
	}
	if n := strings.TrimSpace(name); len(n) <= 2 && strings.IndexFunc(n, func(r rune) bool { return r >= '0' && r <= '9' || r >= 'A' && r <= 'z' }) < 0 {
		why = append(why, "with a name of punctuation only")
	}
	return strings.Join(why, ", ")
}

// forwarding checks the Get-Mailbox export.
func (h *hunter) forwarding() {
	for _, f := range h.d.Forwards {
		if ext := h.external(f.Address); len(ext) > 0 {
			h.add(Finding{Check: "smtp-forwarding", Severity: "high", User: f.Mailbox,
				Title:    fmt.Sprintf("Mailbox %s forwards all mail to %s", f.Mailbox, strings.Join(ext, ", ")),
				Detail:   "Mailbox forwarding sends every message outside the organization, without a rule the owner would see in Outlook.",
				Evidence: []string{evidence(f.Raw)},
				Contain: []string{fmt.Sprintf("Clear the forwarding: Set-Mailbox '%s' -ForwardingSmtpAddress $null -ForwardingAddress $null -DeliverToMailboxAndForward $false", psq(f.Mailbox)),
					"Block automatic external forwarding in the outbound spam filter policy unless the organization needs it."}})
		}
	}
}

// ual checks the audit events: mailbox changes, consents, roles, MFA and
// downloads.
func (h *hunter) ual() {
	downloads := map[string][]Event{}
	for _, e := range h.d.Events {
		p := e.Params
		switch {
		case opIs(e.Op, "new-inboxrule", "set-inboxrule", "updateinboxrules"):
			if strings.Contains(lower(p["ruleoperation"]), "remove") {
				continue
			}
			name := first(p["name"], p["rulename"], p["identity"], p["objectid"])
			acts := readRuleActions(p["ruleactions"])
			del := strings.EqualFold(p["deletemessage"], "true") || acts.del
			markRead := strings.EqualFold(p["markasread"], "true") || acts.markRead
			if ext := h.external(p["forwardto"] + " " + p["redirectto"] + " " + p["forwardasattachmentto"] + " " + acts.forward); len(ext) > 0 {
				h.add(Finding{Check: "inbox-rule-forward", Severity: "high", User: e.User, Time: e.Time,
					Title:    fmt.Sprintf("%s created a rule that forwards mail to %s, from %s", e.User, strings.Join(ext, ", "), orUnknown(e.IP)),
					Detail:   "Attackers who take over a mailbox add a rule that sends copies of incoming mail outside the organization.",
					Evidence: []string{evidence(e.Raw)}, Contain: ruleContain(e.User, name)})
			}
			if why := hideReason(first(p["name"], p["rulename"]), del, markRead, first(p["movetofolder"], acts.folder)); why != "" {
				h.add(Finding{Check: "inbox-rule-hide", Severity: "high", User: e.User, Time: e.Time,
					Title:    fmt.Sprintf("%s created a rule that hides mail (%s), from %s", e.User, why, orUnknown(e.IP)),
					Detail:   "A rule that deletes mail or moves it to a folder nobody opens is how attackers hide replies and security alerts.",
					Evidence: []string{evidence(e.Raw)}, Contain: ruleContain(e.User, name)})
			}
		case opIs(e.Op, "set-mailbox"):
			if ext := h.external(p["forwardingsmtpaddress"] + " " + p["forwardingaddress"]); len(ext) > 0 {
				mbx := first(lower(p["identity"]), e.User)
				h.add(Finding{Check: "smtp-forwarding", Severity: "high", User: mbx, Time: e.Time,
					Title:    fmt.Sprintf("%s set mailbox forwarding of %s to %s", e.User, mbx, strings.Join(ext, ", ")),
					Detail:   "Mailbox forwarding sends every message outside the organization, without a rule the owner would see.",
					Evidence: []string{evidence(e.Raw)},
					Contain:  []string{fmt.Sprintf("Clear the forwarding: Set-Mailbox '%s' -ForwardingSmtpAddress $null -DeliverToMailboxAndForward $false", psq(mbx))}})
			}
		case opIs(e.Op, "add-mailboxpermission", "add-recipientpermission", "add-mailboxfolderpermission"):
			who := first(p["user"], p["trustee"])
			h.add(Finding{Check: "mailbox-delegate", Severity: "medium", User: first(lower(p["identity"]), e.User), Time: e.Time,
				Title:    fmt.Sprintf("%s gave %s %s on mailbox %s", e.User, orUnknown(who), first(p["accessrights"], "access"), orUnknown(p["identity"])),
				Detail:   "A delegate can read or send as the mailbox. Attackers add one to keep access through another account.",
				Evidence: []string{evidence(e.Raw)},
				Contain:  []string{"Confirm the delegation with the mailbox owner; if nobody asked for it, remove it with Remove-MailboxPermission or Remove-RecipientPermission."}})
		case opIs(e.Op, "consent to application", "add delegated permission grant", "add app role assignment grant to user"):
			scopes := first(p["consentaction.permissions"], p["delegatedpermissiongrant.scope"], p["consentcontext.isadminconsent"])
			sev := "medium"
			if containsAny(scopes, riskyScopes) {
				sev = "high"
			}
			app := first(p["target"], p["objectid"], "an application")
			h.add(Finding{Check: "oauth-consent", Severity: sev, User: e.User, Time: e.Time,
				Title:    fmt.Sprintf("%s granted %s access to their data", e.User, app),
				Detail:   "Consent phishing gets a user to grant a malicious application access to mail or files. The access survives a password reset and MFA.",
				Evidence: []string{evidence(e.Raw)},
				Contain:  []string{"Review the application under Entra ID > Enterprise applications; if it is not known, revoke its permission grants and disable it.", "Restrict user consent to verified publishers and low-risk permissions."}})
		case opIs(e.Op, "add member to role", "add eligible member to role"):
			role := first(p["role.displayname"], p["role.templateid"], "a role")
			h.add(Finding{Check: "admin-role", Severity: "high", User: first(p["target"], e.User), Time: e.Time,
				Title:    fmt.Sprintf("%s was added to %s by %s", first(p["target"], e.User), role, orUnknown(p["initiatedby"])),
				Detail:   "An attacker with an administrator account adds roles to keep control of the tenant.",
				Evidence: []string{evidence(e.Raw)},
				Contain:  []string{"Confirm the change with the person who made it; if it was not planned, remove the role and investigate the initiating account."}})
		case containsAny(e.Op, []string{"security info", "strongauthentication", "disable strong authentication"}) || hasKeyContaining(p, "strongauthentication"):
			h.add(Finding{Check: "mfa-change", Severity: "medium", User: e.User, Time: e.Time,
				Title:    fmt.Sprintf("MFA methods of %s changed (%s)", e.User, e.Op),
				Detail:   "Attackers register their own MFA method after a takeover so they can sign in again.",
				Evidence: []string{evidence(e.Raw)},
				Contain:  []string{"Confirm the change with the user; if they did not make it, remove the method, reset the password and revoke sessions."}})
		case opIs(e.Op, "filedownloaded", "filesyncdownloadedfull") && !e.Time.IsZero():
			downloads[e.User] = append(downloads[e.User], e)
		}
	}
	users := make([]string, 0, len(downloads))
	for u := range downloads {
		users = append(users, u)
	}
	sort.Strings(users)
	for _, u := range users {
		evs := downloads[u]
		for i := range evs {
			j := i
			for j < len(evs) && evs[j].Time.Sub(evs[i].Time) < time.Hour {
				j++
			}
			if j-i >= downloadsPerHr {
				h.add(Finding{Check: "mass-download", Severity: "medium", User: u, Time: evs[i].Time,
					Title:    fmt.Sprintf("%s downloaded %d files within an hour", u, j-i),
					Detail:   "Downloading many files at once is how data is taken after a takeover.",
					Evidence: evidenceOf(evs[i:j]),
					Contain:  []string{"Ask the user whether they did this; if not, revoke their sessions and review what was downloaded."}})
				break
			}
		}
	}
}

func hasKeyContaining(m map[string]string, s string) bool {
	for k := range m {
		if strings.Contains(k, s) {
			return true
		}
	}
	return false
}

func evidenceOf(evs []Event) []string {
	var out []string
	for i, e := range evs {
		if i == maxEvidence {
			out = append(out, fmt.Sprintf("and %d more", len(evs)-maxEvidence))
			break
		}
		out = append(out, evidence(e.Raw))
	}
	return out
}

func orUnknown(s string) string {
	if s == "" {
		return "an unknown address"
	}
	return s
}

// inferCountries picks the expected countries when none were given. It
// counts accounts, not sign-ins: one attacker replaying a session signs in
// often, from one account, and must not make their own country expected. A
// country is expected when at least expectUsers accounts, or expectShare of
// all accounts with a located sign-in, sign in from it, and never when only
// one account does.
func inferCountries(byCountry map[string]map[string]bool) []string {
	all := map[string]bool{}
	for _, users := range byCountry {
		for u := range users {
			all[u] = true
		}
	}
	var out []string
	for c, users := range byCountry {
		n := len(users)
		if n >= 2 && (n >= expectUsers || float64(n) >= expectShare*float64(len(all))) {
			out = append(out, c)
		}
	}
	sort.Strings(out)
	return out
}

func isLegacy(client string) bool {
	return client != "" && containsAny(client, legacyClients)
}

// signInChecks checks the sign-in log: countries, travel, legacy protocols and
// password spraying.
func (h *hunter) signInChecks(expected []string) {
	var ok []Event
	defer func() { h.signIns = len(ok) }()
	byCountry := map[string]map[string]bool{} // country -> accounts signing in from it
	failsByIP := map[string]map[string]bool{}
	failEv := map[string][]Event{}
	for _, e := range h.d.Events {
		// A sign-in whose time could not be read cannot be placed among
		// the others, so it would make travel and spraying up.
		if e.Source != "signin" || e.Time.IsZero() {
			continue
		}
		if !e.OK {
			if e.IP != "" {
				if failsByIP[e.IP] == nil {
					failsByIP[e.IP] = map[string]bool{}
				}
				failsByIP[e.IP][e.User] = true
				failEv[e.IP] = append(failEv[e.IP], e)
			}
			continue
		}
		ok = append(ok, e)
		if e.Country != "" {
			c := strings.ToUpper(e.Country)
			if byCountry[c] == nil {
				byCountry[c] = map[string]bool{}
			}
			byCountry[c][e.User] = true
		}
	}
	for _, c := range expected {
		h.expectC[strings.ToUpper(strings.TrimSpace(c))] = true
	}
	if len(expected) == 0 {
		h.r.CountriesInferred = true
		for _, c := range inferCountries(byCountry) {
			h.expectC[c] = true
		}
	}
	for c := range h.expectC {
		h.r.Countries = append(h.r.Countries, c)
	}
	sort.Strings(h.r.Countries)
	type key struct{ user, country string }
	unusual := map[key][]Event{}
	var keys []key
	last := map[string]Event{}
	travelSeen := map[string]bool{}
	legacy := map[string][]Event{}
	var legacyUsers []string
	for _, e := range ok {
		c := strings.ToUpper(e.Country)
		// With no expected country at all (none given, none inferred) there
		// is nothing to compare with: the result says so instead.
		if c != "" && len(h.expectC) > 0 && !h.expectC[c] {
			k := key{e.User, c}
			if unusual[k] == nil {
				keys = append(keys, k)
			}
			unusual[k] = append(unusual[k], e)
		}
		if prev, seen := last[e.User]; seen && c != "" && prev.Country != "" && !strings.EqualFold(prev.Country, c) &&
			e.Time.Sub(prev.Time) < travelWindow && !travelSeen[e.User+prev.Country+c] {
			travelSeen[e.User+prev.Country+c] = true
			mins := int(e.Time.Sub(prev.Time).Minutes())
			h.add(Finding{Check: "impossible-travel", Severity: "high", User: e.User, Time: e.Time,
				Title: fmt.Sprintf("%s signed in from %s and from %s %d minute(s) apart", e.User, strings.ToUpper(prev.Country), c, mins),
				Detail: "Two successful sign-ins from different countries closer together than travel allows usually mean someone else has the account's password or session. " +
					"The countries are those Entra recorded for each sign-in; a VPN or a mobile network can also cause this.",
				Evidence: []string{evidence(prev.Raw), evidence(e.Raw)}, Contain: signinContain(e.User)})
		}
		if c != "" {
			last[e.User] = e
		}
		if isLegacy(e.Client) {
			if legacy[e.User] == nil {
				legacyUsers = append(legacyUsers, e.User)
			}
			legacy[e.User] = append(legacy[e.User], e)
		}
	}
	for _, k := range keys {
		evs := unusual[k]
		h.add(Finding{Check: "unusual-country", Severity: "medium", User: k.user, Time: evs[0].Time,
			Title:    fmt.Sprintf("%s signed in successfully from %s (%d time(s)), outside the expected countries", k.user, k.country, len(evs)),
			Detail:   "A successful sign-in from a country the organization does not work from is a common first sign of a stolen password.",
			Evidence: evidenceOf(evs), Contain: signinContain(k.user)})
	}
	for _, u := range legacyUsers {
		evs := legacy[u]
		h.add(Finding{Check: "legacy-auth", Severity: "medium", User: u, Time: evs[0].Time,
			Title:    fmt.Sprintf("%s signed in with a legacy protocol (%s), %d time(s)", u, evs[0].Client, len(evs)),
			Detail:   "Legacy protocols such as IMAP, POP and SMTP authentication cannot use MFA, so a stolen password is enough.",
			Evidence: evidenceOf(evs),
			Contain:  []string{"Block legacy authentication with a Conditional Access policy.", "Confirm with " + u + " whether the client is theirs; if not, reset the password."}})
	}
	ips := make([]string, 0, len(failsByIP))
	for ip := range failsByIP {
		ips = append(ips, ip)
	}
	sort.Strings(ips)
	for _, ip := range ips {
		if n := len(failsByIP[ip]); n >= sprayUsers {
			evs := failEv[ip]
			h.add(Finding{Check: "password-spray", Severity: "medium", User: "", Time: evs[0].Time,
				Title:    fmt.Sprintf("Failed sign-ins for %d accounts from %s", n, ip),
				Detail:   "Many accounts failing from one address is password spraying: one or two common passwords tried against every account.",
				Evidence: evidenceOf(evs),
				Contain:  []string{"Check for any successful sign-in from " + ip + ".", "Make sure every account has MFA and that legacy authentication is blocked."}})
		}
	}
}

func signinContain(user string) []string {
	return []string{"Confirm with " + user + " whether the sign-in was theirs.",
		"If not: reset the password, revoke sessions (Revoke-MgUserSignInSession), review MFA methods, and check the mailbox for new rules and forwarding."}
}

// correlate raises the users with both a sign-in anomaly and a mailbox or
// MFA change to a likely takeover.
func (h *hunter) correlate() {
	signin := map[string]bool{}
	persist := map[string][]string{}
	for _, f := range h.r.Findings {
		switch f.Check {
		case "unusual-country", "impossible-travel", "legacy-auth":
			signin[f.User] = true
		case "inbox-rule-forward", "inbox-rule-hide", "smtp-forwarding", "mfa-change", "oauth-consent":
			persist[f.User] = append(persist[f.User], f.Check)
		}
	}
	users := make([]string, 0, len(persist))
	for u := range persist {
		users = append(users, u)
	}
	sort.Strings(users)
	for _, u := range users {
		if !signin[u] || u == "" {
			continue
		}
		checks := dedupe(persist[u])
		h.add(Finding{Check: "likely-takeover", Severity: "critical", User: u,
			Title:    fmt.Sprintf("%s shows both a suspicious sign-in and %s", u, strings.Join(checks, ", ")),
			Detail:   "A suspicious sign-in followed by changes that keep access is the usual pattern of a business email compromise. Treat the account as compromised until shown otherwise.",
			Evidence: []string{"See the " + strconv.Itoa(len(checks)+1) + " related findings for " + u + "."},
			Contain: []string{"Disable sign-in for " + u + " and revoke sessions now.", "Remove the rules, forwarding, consents and MFA methods listed, then reset the password and re-enable the account.",
				"Tell the people the mailbox wrote to during the period that messages may not have come from its owner."}})
	}
}

func dedupe(in []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, s := range in {
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	sort.Strings(out)
	return out
}
