package ad

import (
	"fmt"
	"sort"
	"strings"
	"time"
)

// Finding is one problem of the directory.
type Finding struct {
	Check    string   `json:"check"`
	Category string   `json:"category"`
	Severity string   `json:"severity"`
	Title    string   `json:"title"`
	Detail   string   `json:"detail"`
	Accounts []string `json:"accounts"`
	Fix      string   `json:"fix"`
}

// Hop is one step of an attack path: From has Right over To.
type Hop struct {
	From  string `json:"from"`
	Right string `json:"right"`
	To    string `json:"to"`
}

// Path is the shortest way from a principal to Domain Admins.
type Path struct {
	Start string `json:"start"`
	Hops  []Hop  `json:"hops"`
}

// Review is the result of a review.
type Review struct {
	Domain          string         `json:"domain"`
	FunctionalLevel string         `json:"functional_level"`
	Sources         []string       `json:"sources"`
	Counts          map[string]int `json:"counts"`
	Findings        []Finding      `json:"findings"`
	Paths           []Path         `json:"attack_paths"`
	// PathAccounts counts every account with a path; Paths lists the
	// shortest maxPaths of them.
	PathAccounts int            `json:"attack_path_accounts"`
	Scores       map[string]int `json:"scores"`
	NotAssessed  []string       `json:"not_assessed"`
	Generated    time.Time      `json:"generated"`
}

// Categories of the score.
var categories = []string{"privileged-access", "accounts", "kerberos", "delegation", "hygiene"}

// staleAfter and krbtgtMaxAge are the thresholds of the stale-account and
// krbtgt checks.
const (
	staleAfter   = 90 * 24 * time.Hour
	krbtgtMaxAge = 180 * 24 * time.Hour
	maxPaths     = 25
)

// privilegedRIDs are the relative ids (domain groups) and builtin SIDs of
// the groups that control the domain, with their names for exports that
// carry no SIDs.
var privileged = []struct{ suffix, name string }{
	{"-512", "Domain Admins"}, {"-519", "Enterprise Admins"}, {"-518", "Schema Admins"}, {"S-1-5-32-544", "Administrators"},
	{"S-1-5-32-548", "Account Operators"}, {"S-1-5-32-551", "Backup Operators"}, {"S-1-5-32-549", "Server Operators"}, {"S-1-5-32-550", "Print Operators"},
}

func (d *Directory) isPrivilegedGroup(p *Principal) bool {
	if p.Kind != "group" {
		return false
	}
	for _, g := range privileged {
		if strings.HasSuffix(p.ID, g.suffix) || strings.HasPrefix(p.ID, "CN="+strings.ToUpper(g.name)+",") || strings.EqualFold(p.Name, g.name) {
			return true
		}
	}
	return false
}

// domainAdmins returns the Domain Admins groups, by ID: every group whose
// SID ends in -512 (an export can cover several domains), or, when no
// group has such a SID (an LDIF export, keyed by DN), every group named
// Domain Admins. A group that is only named Domain Admins next to one
// with the -512 SID is not Domain Admins.
func (d *Directory) domainAdmins() []*Principal {
	var bySID, byName []*Principal
	for _, id := range d.sortedIDs() {
		p := d.Principals[id]
		if p.Kind != "group" {
			continue
		}
		if strings.HasSuffix(p.ID, "-512") {
			bySID = append(bySID, p)
		} else if strings.EqualFold(p.Name, "Domain Admins") {
			byName = append(byName, p)
		}
	}
	if len(bySID) > 0 {
		return bySID
	}
	return byName
}

// effectiveMembers returns every principal that is a member of g, through
// nested groups, and whether any nesting was followed.
func (d *Directory) effectiveMembers(g *Principal) (map[string]bool, bool) {
	out := map[string]bool{}
	nested := false
	var walk func(id string, depth int)
	walk = func(id string, depth int) {
		grp := d.Principals[id]
		if grp == nil || depth > 20 {
			return
		}
		for _, m := range grp.Members {
			if out[m] {
				continue
			}
			out[m] = true
			if mp := d.Principals[m]; mp != nil && mp.Kind == "group" {
				nested = true
				walk(m, depth+1)
			}
		}
	}
	walk(g.ID, 0)
	return out, nested
}

func (d *Directory) name(id string) string {
	if p := d.Principals[id]; p != nil && p.Name != "" {
		return p.Name
	}
	return id
}

// Analyze reviews the directory as of now.
func Analyze(d *Directory, now time.Time) Review {
	r := Review{Domain: d.Domain, FunctionalLevel: d.FunctionalLevel, Sources: d.Sources, Counts: map[string]int{}, Scores: map[string]int{},
		Findings: []Finding{}, Paths: []Path{}, Generated: now.UTC().Truncate(time.Second)}
	privUsers := map[string]bool{}
	for _, g := range d.sortedPrincipals("group") {
		if !d.isPrivilegedGroup(g) {
			continue
		}
		members, nested := d.effectiveMembers(g)
		var names []string
		for id := range members {
			if p := d.Principals[id]; p != nil && p.Kind == "user" {
				privUsers[id] = true
				if p.Enabled {
					names = append(names, p.Name)
				}
			}
		}
		sort.Strings(names)
		if len(names) > 0 {
			r.add(Finding{Check: "privileged-membership", Category: "privileged-access", Severity: "low",
				Title:    fmt.Sprintf("%d enabled account(s) are effective members of %s", len(names), g.Name),
				Detail:   "Every member of this group can take over the domain. Keep it to a few named administrator accounts used only for administration.",
				Accounts: names, Fix: "Remove accounts that do not need the membership; give administrators separate accounts for daily work."})
		}
		if nested {
			r.add(Finding{Check: "privileged-nested-groups", Category: "privileged-access", Severity: "medium",
				Title:    g.Name + " contains other groups",
				Detail:   "Membership reaches this privileged group through nested groups, so whoever manages a nested group controls who is an administrator, and the membership is easy to overlook.",
				Accounts: names, Fix: "Add administrator accounts to the privileged group directly and remove the nested groups."})
		}
	}
	type acct struct {
		check, cat, sev, title, detail, fix string
		test                                func(p *Principal) bool
		kinds                               []string
		// needs is the account attribute the check reads, when the export
		// may leave it out.
		needs string
	}
	checks := []acct{
		{"password-never-expires", "accounts", "medium", "Enabled accounts whose password never expires", "A password that never expires is never changed after a leak.", "Clear the setting and let the password policy apply; use group managed service accounts for services.",
			func(p *Principal) bool { return p.PwdNever }, []string{"user"}, "useraccountcontrol"},
		{"password-not-required", "accounts", "high", "Enabled accounts that may have an empty password", "PASSWD_NOTREQD lets the account have an empty password whatever the policy says.", "Clear PASSWD_NOTREQD and set a password.",
			func(p *Principal) bool { return p.PwdNotReq }, []string{"user", "computer"}, "useraccountcontrol"},
		{"reversible-encryption", "accounts", "high", "Passwords stored with reversible encryption", "The password is stored in a form that can be decrypted to clear text by anyone who obtains the directory database.", "Clear the setting and have the users change their passwords.",
			func(p *Principal) bool { return p.Reversible }, []string{"user"}, "useraccountcontrol"},
		{"kerberoastable", "kerberos", "high", "User accounts with service principal names (Kerberoastable)", "Any domain user can request a service ticket for these accounts and guess their passwords offline.", "Use group managed service accounts, or give the accounts long random passwords (25+ characters) and AES-only encryption.",
			func(p *Principal) bool { return len(p.SPNs) > 0 && !strings.EqualFold(p.Name, "krbtgt") }, []string{"user"}, ""},
		{"asrep-roastable", "kerberos", "high", "Accounts that do not require Kerberos pre-authentication (AS-REP roastable)", "Anyone on the network can request authentication data for these accounts and guess their passwords offline, without an account of their own.", "Require pre-authentication.",
			func(p *Principal) bool { return p.NoPreauth }, []string{"user"}, "useraccountcontrol"},
		{"unconstrained-delegation", "delegation", "high", "Unconstrained delegation outside the domain controllers", "Whoever controls such an account or computer receives the Kerberos tickets of everyone who authenticates to it, including administrators, and can use them anywhere.", "Remove unconstrained delegation; use constrained or resource-based delegation to named services.",
			func(p *Principal) bool { return p.Unconstr && !p.IsDC }, []string{"user", "computer"}, "useraccountcontrol"},
		{"constrained-delegation-any-protocol", "delegation", "medium", "Constrained delegation with protocol transition", "The account can obtain tickets to its delegated services as any user, without that user authenticating.", "Turn off protocol transition (use Kerberos only) unless the service needs it, and review the delegated services.",
			func(p *Principal) bool { return p.T2A4D }, []string{"user", "computer"}, "useraccountcontrol"},
		{"stale-accounts", "hygiene", "low", "Enabled accounts not used for 90 days", "Unused accounts keep working credentials that nobody watches.", "Disable the accounts, and delete them after a waiting period.",
			func(p *Principal) bool { return stale(p, now) }, []string{"user", "computer"}, "lastlogontimestamp"},
	}
	for _, c := range checks {
		if c.needs != "" && d.Missing[c.needs] {
			r.NotAssessed = append(r.NotAssessed, fmt.Sprintf("%s (the export has no %s attribute)", c.check, c.needs))
			continue
		}
		var names []string
		privHit := false
		for _, kind := range c.kinds {
			for _, p := range d.sortedPrincipals(kind) {
				if p.Enabled && c.test(p) {
					names = append(names, p.Name)
					if privUsers[p.ID] || p.AdminCnt {
						privHit = true
					}
				}
			}
		}
		if len(names) == 0 {
			continue
		}
		sev := c.sev
		title := fmt.Sprintf("%s (%d)", c.title, len(names))
		if privHit && sev != "critical" {
			sev = raise(sev)
			title += ", including privileged accounts"
		}
		detail := c.detail
		if c.check == "stale-accounts" {
			if never := neverLoggedOn(d, now); len(never) > 0 {
				detail += fmt.Sprintf(" Never logged on, with a password set or the account created more than 90 days ago: %s. An account created with an initial password and never used is a common way in.", strings.Join(never, ", "))
			}
		}
		r.add(Finding{Check: c.check, Category: c.cat, Severity: sev, Title: title, Detail: detail, Accounts: names, Fix: c.fix})
	}
	if d.Missing["pwdlastset"] {
		r.NotAssessed = append(r.NotAssessed, "krbtgt password age (the export has no pwdLastSet attribute)")
	}
	if d.Missing["laps"] {
		r.NotAssessed = append(r.NotAssessed, "LAPS coverage (no computer in the export has a LAPS attribute; export ms-Mcs-AdmPwdExpirationTime or msLAPS-PasswordExpirationTime to assess it)")
	}
	if k := d.byName("krbtgt"); k != nil && !k.PwdLastSet.IsZero() && now.Sub(k.PwdLastSet) > krbtgtMaxAge {
		r.add(Finding{Check: "krbtgt-password-age", Category: "kerberos", Severity: "medium",
			Title:    fmt.Sprintf("The krbtgt password was last set %d days ago", int(now.Sub(k.PwdLastSet).Hours()/24)),
			Detail:   "A copy of the krbtgt key, from any past compromise, lets an attacker forge tickets for any account (a golden ticket) until the password is changed twice.",
			Accounts: []string{"krbtgt"}, Fix: "Reset the krbtgt password twice, with replication in between, using Microsoft's documented procedure (New-KrbtgtKeys.ps1)."})
	}
	if d.Has["laps"] {
		var names []string
		for _, p := range d.sortedPrincipals("computer") {
			if p.Enabled && !p.IsDC && !p.LAPS {
				names = append(names, p.Name)
			}
		}
		if len(names) > 0 {
			r.add(Finding{Check: "laps-missing", Category: "hygiene", Severity: "medium", Title: fmt.Sprintf("Computers without LAPS (%d)", len(names)),
				Detail:   "Without LAPS, local administrator passwords are usually the same on many computers, so one compromised computer gives the others.",
				Accounts: names, Fix: "Deploy Windows LAPS to every workstation and member server."})
		}
	} else {
		r.NotAssessed = append(r.NotAssessed, "LAPS coverage (the export has no LAPS data)")
	}
	if lvl := d.FunctionalLevel; lvl != "" && !strings.Contains(lvl, "2016") && !strings.Contains(lvl, "2025") {
		r.add(Finding{Check: "functional-level", Category: "hygiene", Severity: "low", Title: "Domain functional level " + lvl,
			Detail:   "Levels below 2016 lack protections such as automatic rolling of NTLM secrets for smart-card accounts and make older, weaker Kerberos settings available.",
			Accounts: []string{}, Fix: "Raise the domain and forest functional level once every domain controller runs a supported Windows Server version."})
	}
	if names := d.dcsyncHolders(privUsers); len(names) > 0 {
		r.add(Finding{Check: "dcsync-rights", Category: "privileged-access", Severity: "critical",
			Title:    fmt.Sprintf("%d non-administrator principal(s) can replicate every password hash (DCSync)", len(names)),
			Detail:   "These principals hold Replicating Directory Changes and Replicating Directory Changes All on the domain object (directly, or through GenericAll or AllExtendedRights). Whoever controls one can request the password hash of any account, krbtgt included, as a domain controller would, which is a direct takeover of the domain.",
			Accounts: names, Fix: "Remove the replication rights from these principals on the domain object. If one is a directory synchronization account you know (Microsoft Entra Connect), keep it and protect it like a Domain Admin."})
	}
	var starts []string
	r.Paths, starts = d.attackPaths(privUsers)
	r.PathAccounts = len(starts)
	if len(starts) > 0 {
		title := fmt.Sprintf("%d non-administrator account(s) have a path to Domain Admins", len(starts))
		if len(starts) > len(r.Paths) {
			title += fmt.Sprintf(" (the %d shortest paths are shown)", len(r.Paths))
		}
		r.add(Finding{Check: "attack-paths", Category: "privileged-access", Severity: "critical",
			Title:    title,
			Detail:   "Each path below is a chain of group memberships, permissions, local administrator rights and logon sessions that lets the account at its start take over Domain Admins.",
			Accounts: starts, Fix: "Break each path at its weakest link: remove the permission or membership of a hop, or stop administrators logging on to the computers in it."})
	}
	if !d.Has["acl"] {
		r.NotAssessed = append(r.NotAssessed, "permissions in attack paths (no ACL data: use BloodHound collector output)")
	}
	if !d.Has["localadmins"] {
		r.NotAssessed = append(r.NotAssessed, "local administrator rights in attack paths (not collected)")
	}
	if !d.Has["sessions"] {
		r.NotAssessed = append(r.NotAssessed, "logon sessions in attack paths (not collected)")
	}
	r.NotAssessed = append(r.NotAssessed, "SMB and LDAP signing policy", "GPO permissions", "AD Certificate Services templates and CAs")
	for _, p := range d.Principals {
		r.Counts[p.Kind]++
	}
	for _, c := range categories {
		score := 100
		for _, f := range r.Findings {
			if f.Category == c {
				score -= map[string]int{"critical": 40, "high": 25, "medium": 10, "low": 5}[f.Severity]
			}
		}
		r.Scores[c] = max(score, 0)
	}
	order := map[string]int{"critical": 0, "high": 1, "medium": 2, "low": 3}
	sort.SliceStable(r.Findings, func(i, j int) bool { return order[r.Findings[i].Severity] < order[r.Findings[j].Severity] })
	return r
}

func (r *Review) add(f Finding) {
	if f.Accounts == nil {
		f.Accounts = []string{}
	}
	r.Findings = append(r.Findings, f)
}

func raise(sev string) string {
	switch sev {
	case "low":
		return "medium"
	case "medium":
		return "high"
	}
	return "critical"
}

// dcsyncHolders returns the names of the principals that hold both
// replication rights on a domain object, other than domain controllers,
// the administrator groups and their members. A group is named itself;
// its members inherit the right.
func (d *Directory) dcsyncHolders(privUsers map[string]bool) []string {
	var names []string
	for _, id := range d.sortedIDs() {
		rights := d.Replication[id]
		both := rights["GetChanges"] && rights["GetChangesAll"]
		if !rights["GenericAll"] && !rights["AllExtendedRights"] && !both {
			continue
		}
		p := d.Principals[id]
		if p == nil || privUsers[id] || p.Kind == "computer" && p.IsDC || d.isPrivilegedGroup(p) || isDCGroup(id) {
			continue
		}
		names = append(names, d.name(id))
	}
	sort.SliceStable(names, func(i, j int) bool { return strings.ToLower(names[i]) < strings.ToLower(names[j]) })
	return names
}

// isDCGroup reports the groups of domain controllers, which replicate by
// design: Domain Controllers (-516), Read-only Domain Controllers (-521),
// Enterprise Read-only Domain Controllers (-498) and Enterprise Domain
// Controllers (S-1-5-9, which BloodHound prefixes with the domain name).
func isDCGroup(id string) bool {
	for _, s := range []string{"-516", "-521", "-498"} {
		if strings.HasPrefix(id, "S-1-5-21-") && strings.HasSuffix(id, s) {
			return true
		}
	}
	return id == "S-1-5-9" || strings.HasSuffix(id, "-S-1-5-9")
}

// attackPaths finds the shortest path from each enabled user who is not
// already privileged to a Domain Admins group. It returns the shortest
// maxPaths paths and the names of every user with a path.
//
// One breadth-first search from every Domain Admins group at once, over
// the reversed edges, gives every principal's distance to the nearest of
// them, so the whole search is linear in the size of the graph. A principal's next hop is its first edge, in the order
// the edges were read, to a principal one step closer. Of the shortest
// paths from a user, that picks the one a forward breadth-first search from
// the user would find.
func (d *Directory) attackPaths(privUsers map[string]bool) ([]Path, []string) {
	das := d.domainAdmins()
	if len(das) == 0 {
		return nil, nil
	}
	in := map[string][]int{}
	for i, e := range d.Edges {
		in[e.To] = append(in[e.To], i)
	}
	dist := map[string]int{}
	var queue []string
	for _, da := range das {
		dist[da.ID] = 0
		queue = append(queue, da.ID)
	}
	for len(queue) > 0 {
		cur := queue[0]
		queue = queue[1:]
		for _, i := range in[cur] {
			if from := d.Edges[i].From; !hasKey(dist, from) {
				dist[from] = dist[cur] + 1
				queue = append(queue, from)
			}
		}
	}
	next := map[string]int{}
	for i, e := range d.Edges {
		to, ok := dist[e.To]
		if from, okFrom := dist[e.From]; ok && okFrom && from == to+1 && !hasKey(next, e.From) {
			next[e.From] = i
		}
	}
	var starts []*Principal
	for _, u := range d.sortedPrincipals("user") {
		if u.Enabled && !privUsers[u.ID] && !u.AdminCnt && hasKey(next, u.ID) {
			starts = append(starts, u)
		}
	}
	sort.SliceStable(starts, func(i, j int) bool { return dist[starts[i].ID] < dist[starts[j].ID] })
	names := make([]string, 0, len(starts))
	for _, u := range starts {
		names = append(names, u.Name)
	}
	if len(starts) > maxPaths {
		starts = starts[:maxPaths]
	}
	paths := make([]Path, 0, len(starts))
	for _, u := range starts {
		var hops []Hop
		for at := u.ID; dist[at] > 0; {
			e := d.Edges[next[at]]
			hops = append(hops, Hop{From: d.name(e.From), Right: e.Right, To: d.name(e.To)})
			at = e.To
		}
		paths = append(paths, Path{Start: u.Name, Hops: hops})
	}
	if len(paths) == 0 {
		return nil, nil
	}
	return paths, names
}

func hasKey[V any](m map[string]V, k string) bool {
	_, ok := m[k]
	return ok
}

// PrivilegedAccounts returns the lower-case names of the enabled users who
// are effective members of a privileged group or have adminCount set.
func PrivilegedAccounts(d *Directory) map[string]bool {
	out := map[string]bool{}
	for _, g := range d.sortedPrincipals("group") {
		if !d.isPrivilegedGroup(g) {
			continue
		}
		members, _ := d.effectiveMembers(g)
		for id := range members {
			if p := d.Principals[id]; p != nil && p.Kind == "user" && p.Name != "" {
				out[strings.ToLower(p.Name)] = true
			}
		}
	}
	for _, p := range d.Principals {
		if p.Kind == "user" && p.AdminCnt && p.Name != "" {
			out[strings.ToLower(p.Name)] = true
		}
	}
	return out
}

// stale reports whether an enabled account has gone unused for longer than
// staleAfter. The check runs only when the export carries lastLogonTimestamp,
// so an account without one has never logged on; it is stale when its
// password was set, or the account created, longer ago than that.
func stale(p *Principal, now time.Time) bool {
	if !p.LastLogon.IsZero() {
		return now.Sub(p.LastLogon) > staleAfter
	}
	return neverUsedAndOld(p, now)
}

func neverUsedAndOld(p *Principal, now time.Time) bool {
	if !p.LastLogon.IsZero() {
		return false
	}
	return (!p.PwdLastSet.IsZero() && now.Sub(p.PwdLastSet) > staleAfter) ||
		(!p.Created.IsZero() && now.Sub(p.Created) > staleAfter)
}

// neverLoggedOn names the enabled accounts that are stale because they were
// never used.
func neverLoggedOn(d *Directory, now time.Time) []string {
	var names []string
	for _, kind := range []string{"user", "computer"} {
		for _, p := range d.sortedPrincipals(kind) {
			if p.Enabled && neverUsedAndOld(p, now) {
				names = append(names, p.Name)
			}
		}
	}
	return names
}
