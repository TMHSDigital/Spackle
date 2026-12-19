package ad

import (
	"fmt"
	"math/rand"
	"path/filepath"
	"reflect"
	"sort"
	"testing"
	"time"
)

// largeDomain builds a directory shaped like a mid-size BloodHound export:
// every user is in Domain Users, Domain Users is local administrator on
// every workstation, and each workstation holds sessions of
// sessionsPerHost users. One administrator is in Domain Admins and no
// session of theirs is recorded, so no user has a path to it.
func largeDomain(users, hosts, sessionsPerHost int) *Directory {
	d := newDirectory()
	d.Has["acl"], d.Has["sessions"] = true, true
	du := d.principal("S-1-5-21-1-513", "group")
	du.Name = "Domain Users"
	da := d.principal("S-1-5-21-1-512", "group")
	da.Name = "Domain Admins"
	adm := d.principal("S-1-5-21-1-500", "user")
	adm.Name, adm.Enabled, adm.AdminCnt = "admin", true, true
	da.Members = append(da.Members, adm.ID)
	ids := make([]string, users)
	for i := range users {
		u := d.principal(fmt.Sprintf("S-1-5-21-1-%d", 10000+i), "user")
		u.Name, u.Enabled = fmt.Sprintf("user%06d", i), true
		ids[i] = u.ID
		du.Members = append(du.Members, u.ID)
	}
	for h := range hosts {
		c := d.principal(fmt.Sprintf("S-1-5-21-1-%d", 1000000+h), "computer")
		c.Name = fmt.Sprintf("WS%05d$", h)
		d.Edges = append(d.Edges, Edge{From: du.ID, To: c.ID, Right: "AdminTo"})
		for s := range sessionsPerHost {
			d.Edges = append(d.Edges, Edge{From: c.ID, To: ids[(h*sessionsPerHost+s)%users], Right: "HasSession"})
		}
	}
	d.linkMembers()
	return d
}

// The attack-path search on a large, well-connected domain takes time in
// proportion to its size, not to its size times its number of users.
func TestAttackPathsScaleWithDomainSize(t *testing.T) {
	users, hosts, bound := 100000, 2000, 30*time.Second
	if testing.Short() {
		users, hosts, bound = 20000, 400, 10*time.Second
	}
	d := largeDomain(users, hosts, 50)
	done := make(chan []Path, 1)
	start := time.Now()
	go func() { done <- firstOf(d.attackPaths(map[string]bool{})) }()
	select {
	case p := <-done:
		if len(p) != 0 {
			t.Errorf("paths = %+v, want none", p)
		}
		t.Logf("%d users, %d edges: %v", users, len(d.Edges), time.Since(start))
	case <-time.After(bound):
		t.Fatalf("attack-path search on %d users and %d edges still running after %v", users, len(d.Edges), bound)
	}
}

func firstOf(p []Path, _ []string) []Path { return p }

func BenchmarkAttackPaths(b *testing.B) {
	d := largeDomain(100000, 2000, 50)
	b.ResetTimer()
	for b.Loop() {
		d.attackPaths(map[string]bool{})
	}
}

// forwardPaths is the earlier search, one forward breadth-first search per
// user, kept to check that the faster search finds the same paths and
// breaks ties between paths of equal length the same way.
func (d *Directory) forwardPaths(privUsers map[string]bool) []Path {
	das := d.domainAdmins()
	if len(das) == 0 {
		return nil
	}
	target := map[string]bool{}
	for _, da := range das {
		target[da.ID] = true
	}
	out := map[string][]Edge{}
	for _, e := range d.Edges {
		out[e.From] = append(out[e.From], e)
	}
	var paths []Path
	for _, u := range d.sortedPrincipals("user") {
		if !u.Enabled || privUsers[u.ID] || u.AdminCnt {
			continue
		}
		prev := map[string]Edge{}
		seen := map[string]bool{u.ID: true}
		queue := []string{u.ID}
		found, end := false, ""
		for len(queue) > 0 && !found {
			cur := queue[0]
			queue = queue[1:]
			for _, e := range out[cur] {
				if seen[e.To] {
					continue
				}
				seen[e.To] = true
				prev[e.To] = e
				if target[e.To] {
					found, end = true, e.To
					break
				}
				queue = append(queue, e.To)
			}
		}
		if !found {
			continue
		}
		var hops []Hop
		for at := end; at != u.ID; {
			e := prev[at]
			hops = append([]Hop{{From: d.name(e.From), Right: e.Right, To: d.name(e.To)}}, hops...)
			at = e.From
		}
		paths = append(paths, Path{Start: u.Name, Hops: hops})
	}
	sort.SliceStable(paths, func(i, j int) bool { return len(paths[i].Hops) < len(paths[j].Hops) })
	if len(paths) > maxPaths {
		paths = paths[:maxPaths]
	}
	return paths
}

// randomDomain builds a directory with random edges, many of them parallel
// paths of equal length, repeated edges and self loops, so ties are common.
func randomDomain(rng *rand.Rand, users, others, edges int) *Directory {
	d := newDirectory()
	da := d.principal("S-1-5-21-9-512", "group")
	da.Name = "Domain Admins"
	var ids []string
	for i := range users {
		u := d.principal(fmt.Sprintf("S-1-5-21-9-%d", 2000+i), "user")
		// Names are distinct even case-insensitively, so the user order
		// does not depend on map order.
		u.Name, u.Enabled, u.AdminCnt = fmt.Sprintf("u%03d", i), rng.Intn(10) > 0, rng.Intn(10) == 0
		ids = append(ids, u.ID)
	}
	kinds := []string{"group", "computer"}
	for i := range others {
		p := d.principal(fmt.Sprintf("S-1-5-21-9-%d", 5000+i), kinds[i%2])
		p.Name = fmt.Sprintf("n%03d", i)
		ids = append(ids, p.ID)
	}
	ids = append(ids, da.ID)
	rights := []string{"MemberOf", "GenericAll", "AdminTo", "HasSession", "AddMember"}
	for range edges {
		from, to := ids[rng.Intn(len(ids))], ids[rng.Intn(len(ids))]
		if rng.Intn(8) == 0 {
			to = da.ID
		}
		d.Edges = append(d.Edges, Edge{From: from, To: to, Right: rights[rng.Intn(len(rights))]})
	}
	return d
}

// The search gives the same paths as one forward search per user, in the
// same order and with the same choice among paths of equal length.
func TestAttackPathsMatchPerUserSearch(t *testing.T) {
	d, _, err := Load([]string{filepath.Join("testdata", "bloodhound")})
	if err != nil {
		t.Fatal(err)
	}
	priv := map[string]bool{}
	for name := range PrivilegedAccounts(d) {
		if p := d.byName(name); p != nil {
			priv[p.ID] = true
		}
	}
	if got, want := firstOf(d.attackPaths(priv)), d.forwardPaths(priv); len(want) == 0 || !reflect.DeepEqual(got, want) {
		t.Errorf("fixture paths = %+v\nwant %+v", got, want)
	}
	rng := rand.New(rand.NewSource(344))
	for i := range 400 {
		users, others := 1+rng.Intn(40), rng.Intn(40)
		d := randomDomain(rng, users, others, rng.Intn(4*(users+others)+1))
		priv := map[string]bool{}
		for _, p := range d.Principals {
			if rng.Intn(15) == 0 {
				priv[p.ID] = true
			}
		}
		if got, want := firstOf(d.attackPaths(priv)), d.forwardPaths(priv); !reflect.DeepEqual(got, want) {
			t.Fatalf("case %d: paths = %+v\nwant %+v", i, got, want)
		}
	}
}
