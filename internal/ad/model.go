// Package ad reviews an Active Directory domain from exported data only:
// BloodHound CE collector JSON and LDIF from Microsoft's ldifde. It never
// connects to a domain controller: it has no network code at all, and a
// test checks that it imports none. The review finds risky account
// settings, delegation, stale accounts, privileged membership and attack
// paths to Domain Admins, and writes PowerShell remediation for the
// operator to review and run; nothing here runs it.
package ad

import (
	"sort"
	"strings"
	"time"
)

// userAccountControl flags, as Active Directory stores them.
const (
	uacDisabled            = 0x2
	uacPasswdNotReqd       = 0x20
	uacEncryptedText       = 0x80 // reversible encryption allowed
	uacDontExpirePassword  = 0x10000
	uacTrustedForDeleg     = 0x80000
	uacDontReqPreauth      = 0x400000
	uacTrustedToAuthForDel = 0x1000000
)

// Principal is a user, computer or group of the directory.
type Principal struct {
	ID         string // SID, or the DN when the export has no SID
	Kind       string // user, computer or group
	Name       string // sAMAccountName or name
	Enabled    bool
	AdminCnt   bool
	SPNs       []string
	PwdNever   bool
	PwdNotReq  bool
	Reversible bool
	NoPreauth  bool
	Unconstr   bool // unconstrained delegation
	T2A4D      bool // constrained delegation with protocol transition
	DelegTo    []string
	PwdLastSet time.Time
	LastLogon  time.Time
	Created    time.Time // whenCreated
	LAPS       bool      // a computer with a LAPS password
	IsDC       bool
	OS         string
	Members    []string // group members, by ID
}

// Edge is a relation that gives control: MemberOf, an ACE right, AdminTo
// or HasSession.
type Edge struct {
	From, To string
	Right    string
}

// Directory is the imported domain.
type Directory struct {
	Domain          string
	FunctionalLevel string
	Principals      map[string]*Principal
	Edges           []Edge
	// Replication holds, by principal ID, the replication rights it has on
	// a domain object (GetChanges, GetChangesAll, or a right that includes
	// them).
	Replication map[string]map[string]bool
	// Sources names the files read, and Has what kinds of data they held.
	Sources []string
	Has     map[string]bool // "acl", "sessions", "localadmins", "laps"
	// Missing names account attributes an export left out (an LDIF export
	// made without them), so the checks that need them are not assessed
	// rather than reported clean.
	Missing map[string]bool
	// primary holds, by account ID, the group its primaryGroupID names.
	// Active Directory leaves that membership out of the group's member
	// attribute, so Load adds it once every file is read.
	primary map[string]string
}

func newDirectory() *Directory {
	return &Directory{Principals: map[string]*Principal{}, Replication: map[string]map[string]bool{}, Has: map[string]bool{}, Missing: map[string]bool{}, primary: map[string]string{}}
}

func (d *Directory) replication(id string) map[string]bool {
	r := d.Replication[id]
	if r == nil {
		r = map[string]bool{}
		d.Replication[id] = r
	}
	return r
}

func (d *Directory) principal(id, kind string) *Principal {
	id = normID(id)
	p := d.Principals[id]
	if p == nil {
		p = &Principal{ID: id, Kind: kind}
		d.Principals[id] = p
	}
	if p.Kind == "" {
		p.Kind = kind
	}
	return p
}

func normID(id string) string { return strings.ToUpper(strings.TrimSpace(id)) }

// byName returns the principal with a name, case-insensitively. When
// several have it (an export covering two domains), it returns the one
// with the lowest ID, so the choice does not depend on map order.
func (d *Directory) byName(name string) *Principal {
	var out *Principal
	for _, p := range d.Principals {
		if strings.EqualFold(p.Name, name) && (out == nil || p.ID < out.ID) {
			out = p
		}
	}
	return out
}

// sortedPrincipals returns the principals of a kind, by name, and by ID
// among principals with the same name.
func (d *Directory) sortedPrincipals(kind string) []*Principal {
	var out []*Principal
	for _, p := range d.Principals {
		if kind == "" || p.Kind == kind {
			out = append(out, p)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if a, b := strings.ToLower(out[i].Name), strings.ToLower(out[j].Name); a != b {
			return a < b
		}
		return out[i].ID < out[j].ID
	})
	return out
}

// sortedIDs returns the IDs of every principal, in order.
func (d *Directory) sortedIDs() []string {
	ids := make([]string, 0, len(d.Principals))
	for id := range d.Principals {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	return ids
}

// linkMembers adds a MemberOf edge for every group member. It walks the
// groups by ID, so the edges, and the attack paths that follow them, come
// out in the same order on every run.
func (d *Directory) linkMembers() {
	seen := map[Edge]bool{}
	for _, e := range d.Edges {
		seen[e] = true
	}
	for _, id := range d.sortedIDs() {
		g := d.Principals[id]
		for _, m := range g.Members {
			e := Edge{From: normID(m), To: g.ID, Right: "MemberOf"}
			if !seen[e] {
				seen[e] = true
				d.Edges = append(d.Edges, e)
			}
		}
	}
}

// filetime converts an Active Directory FILETIME (100 ns since 1601) or
// a Unix time to a time; 0 and the "never" value are the zero time.
func filetime(v int64) time.Time {
	switch {
	case v <= 0 || v == 0x7FFFFFFFFFFFFFFF:
		return time.Time{}
	case v > 1e15: // FILETIME
		return time.Unix((v-116444736000000000)/10000000, 0).UTC()
	default: // Unix seconds, as BloodHound writes them
		return time.Unix(v, 0).UTC()
	}
}

// generalizedTime reads an LDAP GeneralizedTime such as 20120315093000.0Z,
// the form whenCreated has in an LDIF export. Anything else is the zero time.
func generalizedTime(v string) time.Time {
	if len(v) < 14 {
		return time.Time{}
	}
	t, err := time.Parse("20060102150405", v[:14])
	if err != nil {
		return time.Time{}
	}
	return t.UTC()
}
