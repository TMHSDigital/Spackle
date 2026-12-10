package seed

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/TMHSDigital/spackle/internal/redact"
)

// The secrets planted in the sample configurations. None may appear in a
// lead, and each is hidden when the file is read.
var netSecrets = []string{"Pfsense-Admin-Pw-77", "Psk-Branch-Office-31", "Forti-Admin-Hash-42", "Fg-Vpn-Psk-Secret-55", "Cisco-Enable-9921", "Cisco-User-Pw-3388", "Isakmp-Key-6612", "Snmp-Comm-Priv-7"}

const pfsenseConfig = `<?xml version="1.0"?>
<pfsense>
	<system>
		<user><name>admin</name><password>Pfsense-Admin-Pw-77</password></user>
		<webgui><protocol>http</protocol></webgui>
	</system>
	<filter>
		<rule><tracker>1700000001</tracker><type>pass</type><interface>wan</interface><source><any/></source><destination><any/></destination><descr>temporary allow all</descr></rule>
		<rule><tracker>1700000002</tracker><type>pass</type><interface>wan</interface><source><any/></source><destination><network>(self)</network><port>443</port></destination><descr>remote admin</descr></rule>
		<rule><tracker>1700000003</tracker><type>pass</type><interface>lan</interface><source><any/></source><destination><any/></destination><descr>default LAN</descr></rule>
	</filter>
	<nat>
		<rule><interface>wan</interface><destination><port>3389</port></destination><target>10.0.0.20</target><local-port>3389</local-port><descr>front desk RDP</descr></rule>
	</nat>
	<ipsec>
		<phase1><ikeid>2</ikeid><descr>branch office</descr><pre-shared-key>Psk-Branch-Office-31</pre-shared-key>
			<encryption><item><encryption-algorithm><name>3des</name></encryption-algorithm><hash-algorithm>md5</hash-algorithm><dhgroup>2</dhgroup></item></encryption>
		</phase1>
	</ipsec>
</pfsense>
`

const fortigateConfig = `#config-version=FGT60F-7.2.5-FW-build1517:opmode=0:vdom=0
config system global
    set hostname "town-fw"
end
config system admin
    edit "admin"
        set password ENC Forti-Admin-Hash-42
    next
end
config system interface
    edit "wan1"
        set ip 203.0.113.2 255.255.255.0
        set allowaccess ping https ssh http
        set role wan
    next
    edit "internal"
        set allowaccess ping https ssh
    next
end
config firewall vip
    edit "rdp-forward"
        set extintf "wan1"
        set extport 3389
        set mappedip "10.0.0.20"
        set portforward enable
    next
end
config firewall policy
    edit 7
        set name "allow everything"
        set srcintf "wan1"
        set dstintf "internal"
        set srcaddr "all"
        set dstaddr "all"
        set action accept
        set service "ALL"
    next
end
config vpn ipsec phase1-interface
    edit "branch"
        set interface "wan1"
        set proposal 3des-md5 des-sha1
        set dhgrp 2 5
        set psksecret ENC Fg-Vpn-Psk-Secret-55
    next
end
`

const ciscoConfig = `!
version 15.4
hostname town-router
!
enable password Cisco-Enable-9921
username admin privilege 15 password 0 Cisco-User-Pw-3388
!
crypto isakmp policy 10
 encryption 3des
 hash md5
 authentication pre-share
 group 2
crypto isakmp key Isakmp-Key-6612 address 198.51.100.7
!
interface GigabitEthernet0/0
 ip address 203.0.113.9 255.255.255.0
 ip nat outside
!
ip http server
ip nat inside source static tcp 10.0.0.30 3389 interface GigabitEthernet0/0 3389
!
ip access-list extended OUTSIDE-IN
 permit ip any any
!
snmp-server community Snmp-Comm-Priv-7 RW
!
line vty 0 4
 password Cisco-Enable-9921
 transport input telnet
!
end
`

func netRules(leads []Lead) map[string][]Lead {
	out := map[string][]Lead{}
	for _, l := range leads {
		out[l.RuleID] = append(out[l.RuleID], l)
	}
	return out
}

func assertNoSecrets(t *testing.T, leads []Lead) {
	t.Helper()
	raw, err := json.Marshal(leads)
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range netSecrets {
		if strings.Contains(string(raw), s) {
			t.Errorf("a lead holds the secret %s", s)
		}
	}
}

func assertHiddenWhenRead(t *testing.T, rel, text string, secrets ...string) {
	t.Helper()
	out, _ := redact.ApplyIn(rel, text)
	for _, s := range secrets {
		if strings.Contains(out, s) {
			t.Errorf("%s: %s is not hidden when the file is read", rel, s)
		}
	}
}

func TestPfSenseChecks(t *testing.T) {
	leads := infraRun(t, "backups/config-fw.xml", pfsenseConfig)
	r := netRules(leads)
	for rule, wantIdent := range map[string]string{
		"fw-any-any":            "firewall rule 1700000001 \"temporary allow all\"",
		"fw-admin-on-wan":       "firewall rule 1700000002 \"remote admin\"",
		"fw-risky-port-forward": "port forward of 3389 (Remote Desktop) to 10.0.0.20",
		"fw-weak-vpn":           "IPsec phase 1 2 \"branch office\"",
		"fw-plaintext-admin":    "system webgui protocol http",
	} {
		if len(r[rule]) != 1 || !strings.Contains(r[rule][0].Title, wantIdent) {
			t.Errorf("%s: %+v, want one naming %q", rule, r[rule], wantIdent)
		}
	}
	if len(leads) != 5 {
		t.Errorf("%d leads, want 5 (the LAN rule is not reported)", len(leads))
	}
	assertNoSecrets(t, leads)
	assertHiddenWhenRead(t, "backups/config-fw.xml", pfsenseConfig, "Pfsense-Admin-Pw-77", "Psk-Branch-Office-31")
}

func TestFortiGateChecks(t *testing.T) {
	leads := infraRun(t, "fortigate.conf", fortigateConfig)
	r := netRules(leads)
	for rule, wantIdent := range map[string]string{
		"fw-admin-on-wan":       `system interface "wan1" allowaccess ping https ssh http`,
		"fw-any-any":            "firewall policy 7",
		"fw-risky-port-forward": `firewall vip "rdp-forward" extport 3389 (Remote Desktop)`,
		"fw-weak-vpn":           `vpn ipsec phase1-interface "branch"`,
		"fw-plaintext-admin":    `system interface "wan1"`,
	} {
		if len(r[rule]) != 1 || !strings.Contains(r[rule][0].Title, wantIdent) {
			t.Errorf("%s: %+v, want one naming %q", rule, r[rule], wantIdent)
		}
	}
	if !strings.Contains(r["fw-admin-on-wan"][0].Fix, `set allowaccess ping`) {
		t.Errorf("fix = %q", r["fw-admin-on-wan"][0].Fix)
	}
	assertNoSecrets(t, leads)
	assertHiddenWhenRead(t, "fortigate.conf", fortigateConfig, "Forti-Admin-Hash-42", "Fg-Vpn-Psk-Secret-55")
}

func TestCiscoIOSChecks(t *testing.T) {
	leads := infraRun(t, "router/running-config.txt", ciscoConfig)
	r := netRules(leads)
	for rule, wantIdent := range map[string]string{
		"fw-plaintext-admin":    "ip http server",
		"fw-weak-vpn":           "crypto isakmp policy 10 encryption 3des",
		"fw-any-any":            "permit ip any any",
		"fw-risky-port-forward": "static NAT of 10.0.0.30 port 3389 (Remote Desktop)",
		"fw-admin-on-wan":       "line vty 0 4 has no access-class",
	} {
		if len(r[rule]) == 0 || !strings.Contains(r[rule][0].Title, wantIdent) {
			t.Errorf("%s: %+v, want one naming %q", rule, r[rule], wantIdent)
		}
	}
	if len(r["fw-plaintext-admin"]) != 2 {
		t.Errorf("plaintext admin = %d leads, want ip http server and telnet", len(r["fw-plaintext-admin"]))
	}
	assertNoSecrets(t, leads)
	assertHiddenWhenRead(t, "router/running-config.txt", ciscoConfig, "Cisco-Enable-9921", "Cisco-User-Pw-3388", "Isakmp-Key-6612", "Snmp-Comm-Priv-7")
}

func TestOtherFilesAreNotNetworkConfigs(t *testing.T) {
	for rel, text := range map[string]string{
		"notes.txt":    "hostname is printed in the logs; config system global is a phrase",
		"pom.xml":      "<project><modelVersion>4.0.0</modelVersion></project>",
		"settings.cfg": "[main]\nport = 3389\n",
	} {
		if leads := infraRun(t, rel, text); len(leads) != 0 {
			t.Errorf("%s: %+v", rel, leads)
		}
	}
}
