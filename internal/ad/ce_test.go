package ad

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// bhExport writes BloodHound collector files, one per type, holding the
// given objects (JSON text), and loads them.
func bhExport(t *testing.T, files map[string][]string) *Directory {
	t.Helper()
	dir := t.TempDir()
	for typ, objs := range files {
		body := fmt.Sprintf(`{"data":[%s],"meta":{"type":%q,"version":6,"count":%d}}`, strings.Join(objs, ","), typ, len(objs))
		if err := os.WriteFile(filepath.Join(dir, typ+".json"), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	d, skipped, err := Load([]string{dir})
	if err != nil || len(skipped) != 0 {
		t.Fatalf("load: %v, skipped %v", err, skipped)
	}
	return d
}

const sidBase = "S-1-5-21-1-2-3"

func user(rid int, name string) string {
	return fmt.Sprintf(`{"ObjectIdentifier":"%s-%d","Properties":{"samaccountname":%q,"enabled":true}}`, sidBase, rid, name)
}

func group(rid int, name string, members ...int) string {
	var ms []string
	for _, m := range members {
		ms = append(ms, fmt.Sprintf(`{"ObjectIdentifier":"%s-%d","ObjectType":"User"}`, sidBase, m))
	}
	return fmt.Sprintf(`{"ObjectIdentifier":"%s-%d","Properties":{"samaccountname":%q},"Members":[%s]}`, sidBase, rid, name, strings.Join(ms, ","))
}

func pathHops(r Review, start string) []Hop {
	for _, p := range r.Paths {
		if p.Start == start {
			return p.Hops
		}
	}
	return nil
}

// SharpHound CE writes local group membership under LocalGroups (the -544
// entry is Administrators) and logged-on users also under
// PrivilegedSessions and RegistrySessions. The path helpdesk, AdminTo
// WS01, HasSession da1, MemberOf Domain Admins is found from that layout.
func TestSharpHoundCELocalGroupsAndSessions(t *testing.T) {
	for _, sessions := range []string{"Sessions", "PrivilegedSessions", "RegistrySessions"} {
		t.Run(sessions, func(t *testing.T) {
			computer := fmt.Sprintf(`{"ObjectIdentifier":"%[1]s-2001","Properties":{"samaccountname":"WS01","enabled":true},
				"LocalGroups":[
					{"ObjectIdentifier":"%[1]s-2001-555","Name":"REMOTE DESKTOP USERS@WS01","Collected":true,"Results":[{"ObjectIdentifier":"%[1]s-1107","ObjectType":"User"}]},
					{"ObjectIdentifier":"%[1]s-2001-544","Name":"ADMINISTRATORS@WS01","Collected":true,"Results":[{"ObjectIdentifier":"%[1]s-1106","ObjectType":"User"}]}],
				%[2]q:{"Collected":true,"Results":[{"UserSID":"%[1]s-1105","ComputerSID":"%[1]s-2001"}]}}`, sidBase, sessions)
			d := bhExport(t, map[string][]string{
				"users":     {user(1105, "da1"), user(1106, "helpdesk"), user(1107, "rdpuser")},
				"groups":    {group(512, "Domain Admins", 1105)},
				"computers": {computer},
			})
			r := Analyze(d, now)
			want := []Hop{{"helpdesk", "AdminTo", "WS01"}, {"WS01", "HasSession", "da1"}, {"da1", "MemberOf", "Domain Admins"}}
			if got := pathHops(r, "helpdesk"); !slices.Equal(got, want) {
				t.Errorf("helpdesk path = %+v\nwant %+v\nall paths %+v", got, want, r.Paths)
			}
			if got := pathHops(r, "rdpuser"); got != nil {
				t.Errorf("a Remote Desktop user is treated as a local administrator: %+v", got)
			}
			for _, n := range r.NotAssessed {
				if strings.Contains(n, "local administrator") || strings.Contains(n, "logon sessions") {
					t.Errorf("collected data reported as not assessed: %q", n)
				}
			}
		})
	}
}

// An export with neither LocalAdmins nor LocalGroups says that local
// administrator rights were not assessed, instead of finding no paths
// through them.
func TestMissingLocalAdminsIsNotAssessed(t *testing.T) {
	d := bhExport(t, map[string][]string{
		"users":     {user(1105, "da1")},
		"groups":    {group(512, "Domain Admins", 1105)},
		"computers": {fmt.Sprintf(`{"ObjectIdentifier":"%s-2001","Properties":{"name":"WS01"}}`, sidBase)},
	})
	r := Analyze(d, now)
	if !slices.ContainsFunc(r.NotAssessed, func(s string) bool { return strings.Contains(s, "local administrator rights") }) {
		t.Errorf("not assessed = %v", r.NotAssessed)
	}
}

func domainWithACEs(aces ...string) string {
	return fmt.Sprintf(`{"ObjectIdentifier":"%s","Properties":{"name":"EXAMPLE.TEST"},"Aces":[%s]}`, sidBase, strings.Join(aces, ","))
}

func ace(sid, typ, right string) string {
	return fmt.Sprintf(`{"PrincipalSID":%q,"PrincipalType":%q,"RightName":%q}`, sid, typ, right)
}

// A non-administrator holding GetChanges and GetChangesAll on the domain
// (DCSync) is a critical finding. Domain controllers, their groups and the
// administrator groups replicate by design and are not reported, and
// GetChanges alone is not enough.
func TestDCSyncRights(t *testing.T) {
	sid := func(rid int) string { return fmt.Sprintf("%s-%d", sidBase, rid) }
	d := bhExport(t, map[string][]string{
		"users": {user(1105, "da1"), user(1110, "svc_sync"), user(1111, "half"), user(1112, "everything")},
		"groups": {group(512, "Domain Admins", 1105), group(516, "Domain Controllers"), group(1200, "SyncOps"),
			`{"ObjectIdentifier":"EXAMPLE.TEST-S-1-5-9","Properties":{"name":"ENTERPRISE DOMAIN CONTROLLERS@EXAMPLE.TEST"}}`},
		"computers": {fmt.Sprintf(`{"ObjectIdentifier":"%s-1000","Properties":{"samaccountname":"DC01$","enabled":true},"IsDC":true}`, sidBase)},
		"domains": {domainWithACEs(
			ace(sid(1110), "User", "GetChanges"), ace(sid(1110), "User", "GetChangesAll"),
			ace(sid(1111), "User", "GetChanges"),
			ace(sid(1112), "User", "AllExtendedRights"),
			ace(sid(1200), "Group", "GetChanges"), ace(sid(1200), "Group", "GetChangesAll"),
			ace(sid(512), "Group", "GetChanges"), ace(sid(512), "Group", "GetChangesAll"),
			ace(sid(516), "Group", "GetChanges"), ace(sid(516), "Group", "GetChangesAll"),
			ace("EXAMPLE.TEST-S-1-5-9", "Group", "GetChanges"), ace("EXAMPLE.TEST-S-1-5-9", "Group", "GetChangesAll"),
			ace(sid(1000), "Computer", "GetChanges"), ace(sid(1000), "Computer", "GetChangesAll"),
			ace(sid(1105), "User", "GetChanges"), ace(sid(1105), "User", "GetChangesAll"),
		)},
	})
	r := Analyze(d, now)
	f, ok := byCheck(r)["dcsync-rights"]
	if !ok {
		t.Fatalf("no dcsync-rights finding: %+v", r.Findings)
	}
	if want := []string{"everything", "svc_sync", "SyncOps"}; !slices.Equal(f.Accounts, want) || f.Severity != "critical" {
		t.Errorf("dcsync-rights = %s %v, want critical %v", f.Severity, f.Accounts, want)
	}
	if s := Script(r); !strings.Contains(s, "svc_sync can replicate password hashes") {
		t.Errorf("script lacks the DCSync review line:\n%s", s)
	}
}

// ReadLAPSPassword, ReadGMSAPassword, AddAllowedToAct and
// WriteAccountRestrictions ACEs, AllowedToAct and HasSIDHistory are edges
// of the attack-path graph.
func TestTakeoverRightsAreEdges(t *testing.T) {
	sid := func(rid int) string { return fmt.Sprintf("%s-%d", sidBase, rid) }
	withSession := func(rid int, name, extra string) string {
		return fmt.Sprintf(`{"ObjectIdentifier":"%s","Properties":{"samaccountname":%q,"enabled":true},%s
			"Sessions":{"Collected":true,"Results":[{"UserSID":"%s","ComputerSID":"%s"}]}}`, sid(rid), name, extra, sid(1105), sid(rid))
	}
	d := bhExport(t, map[string][]string{
		"users": {user(1105, "da1"), user(1120, "laps_reader"), user(1121, "rbcd_writer"), user(1122, "restrictions"), user(1123, "delegate"),
			fmt.Sprintf(`{"ObjectIdentifier":"%s","Properties":{"samaccountname":"gmsa_reader","enabled":true}}`, sid(1124)),
			fmt.Sprintf(`{"ObjectIdentifier":"%s","Properties":{"samaccountname":"svc_gmsa$","enabled":true},"Aces":[%s]}`, sid(1125), ace(sid(1124), "User", "ReadGMSAPassword")),
			fmt.Sprintf(`{"ObjectIdentifier":"%s","Properties":{"samaccountname":"migrated","enabled":true},"HasSIDHistory":[{"ObjectIdentifier":"%s","ObjectType":"Group"}]}`, sid(1126), sid(512))},
		"groups": {group(512, "Domain Admins", 1105, 1125)},
		"computers": {
			withSession(2001, "WS01$", fmt.Sprintf(`"Aces":[%s],`, ace(sid(1120), "User", "ReadLAPSPassword"))),
			withSession(2002, "WS02$", fmt.Sprintf(`"Aces":[%s],`, ace(sid(1121), "User", "AddAllowedToAct"))),
			withSession(2003, "WS03$", fmt.Sprintf(`"Aces":[%s],`, ace(sid(1122), "User", "WriteAccountRestrictions"))),
			withSession(2004, "WS04$", fmt.Sprintf(`"AllowedToAct":[{"ObjectIdentifier":"%s","ObjectType":"User"}],`, sid(1123))),
		},
	})
	r := Analyze(d, now)
	for start, right := range map[string]string{"laps_reader": "ReadLAPSPassword", "rbcd_writer": "AddAllowedToAct",
		"restrictions": "WriteAccountRestrictions", "delegate": "AllowedToAct", "gmsa_reader": "ReadGMSAPassword", "migrated": "HasSIDHistory"} {
		hops := pathHops(r, start)
		if len(hops) == 0 || hops[0].Right != right {
			t.Errorf("%s: path %+v, want a first hop by %s", start, hops, right)
		}
	}
}

// The attack-path finding counts every account with a path; only the
// list of paths is cut to the shortest maxPaths.
func TestAttackPathCountIsNotCapped(t *testing.T) {
	users := []string{user(1105, "da1")}
	var aces []string
	for i := range 40 {
		users = append(users, user(3000+i, fmt.Sprintf("u%02d", i)))
		aces = append(aces, ace(fmt.Sprintf("%s-%d", sidBase, 3000+i), "User", "GenericAll"))
	}
	da := fmt.Sprintf(`{"ObjectIdentifier":"%s-512","Properties":{"samaccountname":"Domain Admins"},"Members":[{"ObjectIdentifier":"%s-1105","ObjectType":"User"}],"Aces":[%s]}`,
		sidBase, sidBase, strings.Join(aces, ","))
	d := bhExport(t, map[string][]string{"users": users, "groups": {da}})
	r := Analyze(d, now)
	f := byCheck(r)["attack-paths"]
	if len(r.Paths) != maxPaths || r.PathAccounts != 40 || len(f.Accounts) != 40 {
		t.Errorf("paths %d, path accounts %d, finding accounts %d; want %d, 40, 40", len(r.Paths), r.PathAccounts, len(f.Accounts), maxPaths)
	}
	if want := "40 non-administrator account(s) have a path to Domain Admins (the 25 shortest paths are shown)"; f.Title != want {
		t.Errorf("title = %q\nwant %q", f.Title, want)
	}
	if md := Markdown(r); !strings.Contains(md, "Showing the 25 shortest of 40 paths") {
		t.Errorf("markdown does not say the list is cut:\n%s", md)
	}
}
