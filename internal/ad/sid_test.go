package ad

import (
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// sidBytes encodes a SID string the way Active Directory stores objectSid.
func sidBytes(t *testing.T, sid string) []byte {
	t.Helper()
	parts := strings.Split(sid, "-")
	auth, err := strconv.ParseUint(parts[2], 10, 48)
	if err != nil || parts[0] != "S" || parts[1] != "1" {
		t.Fatalf("bad SID %q", sid)
	}
	b := []byte{1, byte(len(parts) - 3), 0, 0, 0, 0, 0, 0}
	binary.BigEndian.PutUint16(b[2:], uint16(auth>>32))
	binary.BigEndian.PutUint32(b[4:], uint32(auth))
	for _, p := range parts[3:] {
		n, err := strconv.ParseUint(p, 10, 32)
		if err != nil {
			t.Fatalf("bad SID %q", sid)
		}
		b = binary.LittleEndian.AppendUint32(b, uint32(n))
	}
	return b
}

func TestSIDString(t *testing.T) {
	// RID 536870913 is 0x20000001: its last byte is a space, which must
	// survive the LDIF reader.
	for _, sid := range []string{"S-1-5-21-1004336348-1177238915-682003330-512", "S-1-5-32-544", "S-1-5-21-1-2-3-536870913", "S-1-5-9"} {
		if got := sidString(sidBytes(t, sid)); got != sid {
			t.Errorf("sidString(%s) = %q", sid, got)
		}
	}
	for _, bad := range [][]byte{nil, {1}, {2, 0, 0, 0, 0, 0, 0, 5}, {1, 2, 0, 0, 0, 0, 0, 5, 1, 0, 0, 0}} {
		if got := sidString(bad); got != "" {
			t.Errorf("sidString(%v) = %q, want empty", bad, got)
		}
	}
}

const domSID = "S-1-5-21-1004336348-1177238915-682003330"

// ldifEntry writes an entry with a base64 objectSid, as ldifde does.
func ldifEntry(t *testing.T, dn, class string, rid int, lines ...string) string {
	t.Helper()
	sid := base64.StdEncoding.EncodeToString(sidBytes(t, fmt.Sprintf("%s-%d", domSID, rid)))
	return fmt.Sprintf("dn: %s\nobjectClass: top\nobjectClass: %s\nobjectSid:: %s\n%s\n", dn, class, sid, strings.Join(lines, "\n"))
}

func loadLDIFText(t *testing.T, entries ...string) *Directory {
	t.Helper()
	path := filepath.Join(t.TempDir(), "domain.ldf")
	text := "dn: DC=corp,DC=example,DC=de\nobjectClass: domainDNS\n\n" + strings.Join(entries, "\n")
	if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	d, _, err := Load([]string{path})
	if err != nil {
		t.Fatal(err)
	}
	return d
}

// A localized Domain Admins group ("Domänen-Admins", written base64 by
// ldifde because of the umlaut) is known by its SID, so its members are
// privileged and paths to it are searched.
func TestLocalizedDomainAdminsIsPrivileged(t *testing.T) {
	name := base64.StdEncoding.EncodeToString([]byte("Domänen-Admins"))
	d := loadLDIFText(t,
		ldifEntry(t, "CN=Dom\\C3\\A4nen-Admins,CN=Users,DC=corp,DC=example,DC=de", "group", 512,
			"sAMAccountName:: "+name, "member: CN=Chef,CN=Users,DC=corp,DC=example,DC=de"),
		ldifEntry(t, "CN=Chef,CN=Users,DC=corp,DC=example,DC=de", "user", 1105, "sAMAccountName: chef", "userAccountControl: 512"),
	)
	r := Analyze(d, now)
	f, ok := byCheck(r)["privileged-membership"]
	if !ok || !slices.Contains(f.Accounts, "chef") || !strings.Contains(f.Title, "Domänen-Admins") {
		t.Errorf("privileged-membership = %+v (found %v); findings %+v", f, ok, r.Findings)
	}
	if !PrivilegedAccounts(d)["chef"] {
		t.Errorf("privileged accounts = %v, want chef", PrivilegedAccounts(d))
	}
}

// An account whose primaryGroupID is 512 is a Domain Admin even though
// the group's member attribute does not list it: in LDIF and in
// BloodHound output.
func TestPrimaryGroupMembershipCounts(t *testing.T) {
	t.Run("ldif", func(t *testing.T) {
		d := loadLDIFText(t,
			ldifEntry(t, "CN=Domain Admins,CN=Users,DC=corp,DC=example,DC=de", "group", 512,
				"sAMAccountName: Domain Admins", "member: CN=admin1,CN=Users,DC=corp,DC=example,DC=de"),
			ldifEntry(t, "CN=admin1,CN=Users,DC=corp,DC=example,DC=de", "user", 1105, "sAMAccountName: admin1", "userAccountControl: 512", "primaryGroupID: 513"),
			ldifEntry(t, "CN=hidden,CN=Users,DC=corp,DC=example,DC=de", "user", 1106, "sAMAccountName: hidden", "userAccountControl: 512", "primaryGroupID: 512"),
		)
		priv := PrivilegedAccounts(d)
		if !priv["hidden"] || !priv["admin1"] {
			t.Errorf("privileged accounts = %v, want admin1 and hidden", priv)
		}
		if f := byCheck(Analyze(d, now))["privileged-membership"]; !slices.Contains(f.Accounts, "hidden") {
			t.Errorf("privileged-membership accounts = %v, want hidden", f.Accounts)
		}
	})
	t.Run("bloodhound", func(t *testing.T) {
		d := bhExport(t, map[string][]string{
			"users": {user(1105, "admin1"),
				fmt.Sprintf(`{"ObjectIdentifier":"%s-1106","PrimaryGroupSID":"%s-512","Properties":{"samaccountname":"hidden","enabled":true}}`, sidBase, sidBase)},
			"groups": {group(512, "Domain Admins", 1105)},
		})
		priv := PrivilegedAccounts(d)
		if !priv["hidden"] {
			t.Errorf("privileged accounts = %v, want hidden", priv)
		}
		for _, p := range Analyze(d, now).Paths {
			if p.Start == "hidden" {
				t.Errorf("a Domain Admin by primary group has an attack path: %+v", p)
			}
		}
	})
}
