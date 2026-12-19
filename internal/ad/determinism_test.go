package ad

import (
	"strings"
	"testing"
)

// tiedDomain builds an export covering two domains, with ties the review
// must break the same way every run: two groups named Domain Admins, two
// shortest paths from one user, and two krbtgt accounts.
func tiedDomain() *Directory {
	d := newDirectory()
	d.Has["acl"] = true
	group := func(id, name string) *Principal {
		g := d.principal(id, "group")
		g.Name = name
		return g
	}
	user := func(id, name string) *Principal {
		u := d.principal(id, "user")
		u.Name, u.Enabled = name, true
		return u
	}
	da1 := group("S-1-5-21-1-512", "Domain Admins")
	da2 := group("S-1-5-21-2-512", "Domain Admins")
	hx := group("S-1-5-21-1-1101", "HelpdeskX")
	hy := group("S-1-5-21-1-1102", "HelpdeskY")
	n1 := group("S-1-5-21-1-1103", "Tier0A")
	n2 := group("S-1-5-21-2-1103", "Tier0B")
	mallory := user("S-1-5-21-1-1201", "mallory")
	eve := user("S-1-5-21-1-1202", "eve")
	frank := user("S-1-5-21-2-1202", "frank")
	hx.Members = []string{mallory.ID}
	hy.Members = []string{mallory.ID}
	n1.Members = []string{eve.ID}
	n2.Members = []string{frank.ID}
	da1.Members = []string{n1.ID}
	da2.Members = []string{n2.ID}
	d.Edges = append(d.Edges,
		Edge{From: hx.ID, To: da1.ID, Right: "GenericAll"},
		Edge{From: hy.ID, To: da1.ID, Right: "GenericAll"})
	old := user("S-1-5-21-1-502", "krbtgt")
	old.Enabled, old.PwdLastSet = false, now.AddDate(-3, 0, 0)
	recent := user("S-1-5-21-2-502", "krbtgt")
	recent.Enabled, recent.PwdLastSet = false, now.AddDate(0, -1, 0)
	d.linkMembers()
	return d
}

// The review of one export is the same on every run, whatever order Go
// walks the principals map in (#368).
func TestReviewIsDeterministic(t *testing.T) {
	render := func() (Review, string) {
		r := Analyze(tiedDomain(), now)
		return r, Markdown(r) + "\n---\n" + Script(r)
	}
	first, want := render()
	for i := range 50 {
		if _, got := render(); got != want {
			t.Fatalf("run %d differs from the first run:\n%s\n--- first ---\n%s", i, got, want)
		}
	}
	if len(first.Paths) != 1 || first.Paths[0].Start != "mallory" {
		t.Fatalf("paths = %+v, want one path from mallory", first.Paths)
	}
	if hop := first.Paths[0].Hops[0]; hop.To != "HelpdeskX" {
		t.Errorf("first hop = %+v, want the membership read first (HelpdeskX)", hop)
	}
	if _, ok := byCheck(first)["krbtgt-password-age"]; !ok {
		t.Errorf("no krbtgt-password-age finding: the oldest krbtgt (lowest ID) should be checked")
	}
}

// A path to any group that is Domain Admins counts, whichever of them a
// map walk would meet first.
func TestAttackPathsSearchEveryDomainAdminsGroup(t *testing.T) {
	for i := range 50 {
		d := tiedDomain()
		mallet := d.principal("S-1-5-21-2-1301", "user")
		mallet.Name, mallet.Enabled = "mallet", true
		d.Edges = append(d.Edges, Edge{From: mallet.ID, To: "S-1-5-21-2-512", Right: "AddMember"})
		var starts []string
		for _, p := range firstOf(d.attackPaths(map[string]bool{})) {
			starts = append(starts, p.Start)
		}
		if got := strings.Join(starts, ","); got != "mallet,eve,frank,mallory" {
			t.Fatalf("run %d: path starts = %q, want mallet,eve,frank,mallory", i, got)
		}
	}
}

// When the export has SIDs, a group is Domain Admins by its -512 RID: a
// group that is only named Domain Admins is not a target.
func TestDomainAdminsPrefersTheSID(t *testing.T) {
	d := newDirectory()
	da := d.principal("S-1-5-21-1-512", "group")
	da.Name = "Admins du domaine"
	decoy := d.principal("S-1-5-21-1-4000", "group")
	decoy.Name = "Domain Admins"
	u := d.principal("S-1-5-21-1-1201", "user")
	u.Name, u.Enabled = "zed", true
	d.Edges = append(d.Edges, Edge{From: u.ID, To: decoy.ID, Right: "GenericAll"})
	for range 20 {
		if got := firstOf(d.attackPaths(map[string]bool{})); len(got) != 0 {
			t.Fatalf("paths = %+v, want none: the decoy group is not Domain Admins", got)
		}
	}
}
