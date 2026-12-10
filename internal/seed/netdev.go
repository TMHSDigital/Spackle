package seed

import (
	"encoding/xml"
	"fmt"
	"regexp"
	"slices"
	"strings"
)

// Checks of exported firewall and router configurations: pfSense and
// OPNsense XML, FortiGate CLI configuration, and Cisco IOS running
// configuration. Each lead names the rule, policy or setting by its
// identifier in the vendor's configuration, and its fix is the change to
// make there. Every secret of the configuration (passwords, pre-shared
// keys, SNMP communities) is registered for redaction before any lead is
// built, so it is hidden in snippets and wherever a model reads the file.
var (
	fwAdminWAN = infraCheck{
		id: "fw-admin-on-wan", title: "Device administration reachable from the internet",
		class: "network-exposure", cwe: "CWE-284", severity: "high",
		detail: "The device's management interface (web, SSH or Telnet) accepts connections on its internet-facing side, so anyone can try passwords on it and reach any flaw in its management software.",
		fix:    "Allow administration only from the internal network or a management VPN.",
	}
	fwAnyAny = infraCheck{
		id: "fw-any-any", title: "Firewall rule allows any traffic from the internet",
		class: "network-exposure", cwe: "CWE-284", severity: "high",
		detail: "A rule on the internet-facing side accepts traffic from any source to any destination on any service, which removes the protection of the firewall for everything behind it.",
		fix:    "Replace the rule with rules that allow only the services that must be reachable, to the hosts that offer them.",
	}
	fwPortForward = infraCheck{
		id: "fw-risky-port-forward", title: "Port forward exposes a risky service to the internet",
		class: "network-exposure", cwe: "CWE-284", severity: "high",
		detail: "The device forwards a port of a service that should never face the internet (Remote Desktop, file sharing, Telnet or a database) from its public address to an internal host, where it is scanned for and attacked within hours.",
		fix:    "Remove the forward, and reach the service through a VPN with multi-factor authentication instead.",
	}
	fwWeakVPN = infraCheck{
		id: "fw-weak-vpn", title: "VPN uses outdated encryption",
		class: "weak-crypto", cwe: "CWE-327", severity: "medium",
		detail: "The IPsec settings allow DES, 3DES, MD5 or a Diffie-Hellman group of 1024 bits or less, which current guidance no longer considers safe.",
		fix:    "Use AES-GCM or AES with SHA-256 or better, and Diffie-Hellman group 14 or higher (19, 20 or 21 where both ends support it).",
	}
	fwPlainAdmin = infraCheck{
		id: "fw-plaintext-admin", title: "Device administration over an unencrypted protocol",
		class: "insecure-transport", cwe: "CWE-319", severity: "medium",
		detail: "The device can be managed over HTTP or Telnet, which send the administrator's password and session in clear text over the network.",
		fix:    "Turn off HTTP and Telnet administration and use HTTPS and SSH only.",
	}
)

// riskyPorts are services that should never be forwarded from the internet.
var riskyPorts = map[string]string{"3389": "Remote Desktop", "445": "SMB file sharing", "139": "NetBIOS", "23": "Telnet",
	"1433": "Microsoft SQL Server", "3306": "MySQL", "5432": "PostgreSQL", "1521": "Oracle", "5900": "VNC", "27017": "MongoDB", "6379": "Redis"}

// netdevLeads recognizes an exported configuration by its content and runs
// the checks of its vendor. Any other file gives no lead.
func netdevLeads(rel, text string) []Lead {
	low := strings.ToLower(text)
	switch {
	case strings.Contains(low, "<pfsense>") || strings.Contains(low, "<opnsense>"):
		return pfsenseLeads(rel, text)
	case strings.Contains(low, "config system global") || strings.Contains(low, "#config-version=fg"):
		return fortigateLeads(rel, text)
	case strings.Contains(low, "\nhostname ") && (strings.Contains(low, "\nline vty") || strings.Contains(low, "\ninterface ")):
		return ciscoLeads(rel, text)
	}
	return nil
}

// isNetdevPath is a file name an exported configuration may have.
func isNetdevPath(rel string) bool {
	low := strings.ToLower(rel)
	return slices.ContainsFunc([]string{".xml", ".conf", ".cfg", ".txt", ".cli"}, func(ext string) bool { return strings.HasSuffix(low, ext) })
}

// netLead builds a lead naming the setting, with a vendor fix.
func netLead(c infraCheck, rel string, line int, snip, ident, fix string) Lead {
	l := c.lead(rel, line, snip)
	l.Title = c.title + " (" + ident + ")"
	if fix != "" {
		l.Fix = c.fix + " " + fix
	}
	return l
}

func netLineOf(text, needle string, from int) int {
	i := strings.Index(text[min(from, len(text)):], needle)
	if i < 0 {
		return 1
	}
	return strings.Count(text[:from+i], "\n") + 1
}

// hideSecrets registers every value that follows a secret keyword on a
// line, and returns the lines with those values replaced by markers.
func hideSecrets(rel string, lines []string, keyword *regexp.Regexp) []string {
	out := make([]string, len(lines))
	for i, l := range lines {
		out[i] = l
		m := keyword.FindStringSubmatchIndex(l)
		if m == nil || m[2] < 0 {
			continue
		}
		value := strings.Trim(l[m[2]:m[3]], `"' `)
		if value == "" {
			continue
		}
		out[i] = l[:m[2]] + redactedValue(rel, "config-secret", value) + l[m[3]:]
	}
	return out
}

// --- pfSense and OPNsense ---------------------------------------------

type pfAddr struct {
	Any     *struct{} `xml:"any"`
	Network string    `xml:"network"`
	Address string    `xml:"address"`
	Port    string    `xml:"port"`
}

type pfConfig struct {
	System struct {
		WebGUI struct {
			Protocol string `xml:"protocol"`
		} `xml:"webgui"`
	} `xml:"system"`
	Rules []struct {
		Tracker   string    `xml:"tracker"`
		Type      string    `xml:"type"`
		Interface string    `xml:"interface"`
		Disabled  *struct{} `xml:"disabled"`
		Source    pfAddr    `xml:"source"`
		Dest      pfAddr    `xml:"destination"`
		Descr     string    `xml:"descr"`
	} `xml:"filter>rule"`
	NAT []struct {
		Interface string    `xml:"interface"`
		Dest      pfAddr    `xml:"destination"`
		Target    string    `xml:"target"`
		LocalPort string    `xml:"local-port"`
		Descr     string    `xml:"descr"`
		Disabled  *struct{} `xml:"disabled"`
	} `xml:"nat>rule"`
	Phase1 []struct {
		IKEID      string `xml:"ikeid"`
		Descr      string `xml:"descr"`
		Encryption []struct {
			Algorithm string `xml:"encryption-algorithm>name"`
			Hash      string `xml:"hash-algorithm"`
			DHGroup   string `xml:"dhgroup"`
		} `xml:"encryption>item"`
	} `xml:"ipsec>phase1"`
}

var pfSecret = regexp.MustCompile(`(?i)<(?:password|pre-shared-key|bcrypt-hash|sha512-hash|secret|psk|community|ldap_bindpw|radius_secret)>([^<]+)</`)

func pfsenseLeads(rel, text string) []Lead {
	lines := hideSecrets(rel, strings.Split(text, "\n"), pfSecret)
	var c pfConfig
	if err := xml.Unmarshal([]byte(text), &c); err != nil {
		return nil
	}
	snip := func(line int) string { return lines[min(line, len(lines))-1] }
	var out []Lead
	if strings.EqualFold(c.System.WebGUI.Protocol, "http") {
		ln := netLineOf(text, "<protocol>", strings.Index(text, "<webgui>"))
		out = append(out, netLead(fwPlainAdmin, rel, ln, snip(ln), "system webgui protocol http", "In System > Advanced > Admin Access, set Protocol to HTTPS."))
	}
	at := 0
	for _, r := range c.Rules {
		if r.Disabled != nil || !strings.EqualFold(r.Type, "pass") || !strings.EqualFold(r.Interface, "wan") {
			continue
		}
		ident := "firewall rule " + r.Tracker
		if r.Descr != "" {
			ident += " \"" + r.Descr + "\""
		}
		ln := netLineOf(text, "<tracker>"+r.Tracker+"</tracker>", at)
		switch {
		case r.Source.Any != nil && r.Dest.Any != nil && r.Dest.Port == "":
			out = append(out, netLead(fwAnyAny, rel, ln, snip(ln), ident, "In Firewall > Rules > WAN, delete or narrow "+ident+"."))
		case (r.Dest.Network == "(self)" || r.Dest.Network == "wanip") && slices.Contains([]string{"80", "443", "22", "23"}, r.Dest.Port):
			out = append(out, netLead(fwAdminWAN, rel, ln, snip(ln), ident, "In Firewall > Rules > WAN, remove "+ident+" and manage the device from the LAN or a VPN."))
		}
	}
	for _, n := range c.NAT {
		port := n.LocalPort
		if port == "" {
			port = n.Dest.Port
		}
		svc, risky := riskyPorts[port]
		if n.Disabled != nil || !risky || !strings.EqualFold(n.Interface, "wan") {
			continue
		}
		ident := fmt.Sprintf("port forward of %s (%s) to %s", port, svc, n.Target)
		if n.Descr != "" {
			ident += " \"" + n.Descr + "\""
		}
		ln := netLineOf(text, "<local-port>"+port+"</local-port>", strings.Index(text, "<nat>"))
		out = append(out, netLead(fwPortForward, rel, ln, snip(ln), ident, "In Firewall > NAT > Port Forward, delete the "+ident+"."))
	}
	for _, p := range c.Phase1 {
		for _, e := range p.Encryption {
			if weakCipher(e.Algorithm) || weakHash(e.Hash) || weakGroup(e.DHGroup) {
				ident := "IPsec phase 1 " + p.IKEID
				if p.Descr != "" {
					ident += " \"" + p.Descr + "\""
				}
				ln := netLineOf(text, "<ikeid>"+p.IKEID+"</ikeid>", strings.Index(text, "<ipsec>"))
				out = append(out, netLead(fwWeakVPN, rel, ln, snip(ln), ident+": "+strings.Trim(strings.Join([]string{e.Algorithm, e.Hash, "group " + e.DHGroup}, ", "), ", "),
					"In VPN > IPsec, edit "+ident+" and change its encryption algorithms."))
				break
			}
		}
	}
	return out
}

func weakCipher(s string) bool {
	s = strings.ToLower(s)
	return s == "des" || s == "3des" || strings.Contains(s, "des-") || strings.Contains(s, "3des")
}
func weakHash(s string) bool  { return strings.Contains(strings.ToLower(s), "md5") }
func weakGroup(s string) bool { return slices.Contains([]string{"1", "2", "5"}, strings.TrimSpace(s)) }

// --- FortiGate -----------------------------------------------------------

type fgEntry struct {
	name string
	line int
	sets map[string]string
	at   map[string]int
}

var fgSecret = regexp.MustCompile(`(?i)^\s*set\s+(?:password|passwd|psksecret|secret|private-key|key|passphrase|login-passwd|ppk-secret)\s+(?:ENC\s+)?(.+)$`)

// fortigateSections reads a FortiGate configuration into its sections, by
// path ("system interface", "firewall policy"), each a list of entries.
func fortigateSections(lines []string) map[string][]fgEntry {
	out := map[string][]fgEntry{}
	var stack []string
	var cur *fgEntry
	var curSection string
	for i, raw := range lines {
		l := strings.TrimSpace(raw)
		switch {
		case strings.HasPrefix(l, "config "):
			stack = append(stack, strings.TrimSpace(strings.TrimPrefix(l, "config ")))
		case l == "end":
			if len(stack) > 0 {
				stack = stack[:len(stack)-1]
			}
		case strings.HasPrefix(l, "edit "):
			curSection = strings.Join(stack, " / ")
			e := fgEntry{name: strings.Trim(strings.TrimSpace(strings.TrimPrefix(l, "edit ")), `"`), line: i + 1, sets: map[string]string{}, at: map[string]int{}}
			out[curSection] = append(out[curSection], e)
			cur = &out[curSection][len(out[curSection])-1]
		case l == "next":
			cur = nil
		case strings.HasPrefix(l, "set ") && cur != nil && strings.Join(stack, " / ") == curSection:
			k, v, _ := strings.Cut(strings.TrimPrefix(l, "set "), " ")
			cur.sets[k], cur.at[k] = strings.TrimSpace(v), i+1
		}
	}
	return out
}

func fgList(v string) []string {
	var out []string
	for _, f := range strings.Fields(v) {
		out = append(out, strings.ToLower(strings.Trim(f, `"`)))
	}
	return out
}

func fortigateLeads(rel, text string) []Lead {
	raw := strings.Split(text, "\n")
	lines := hideSecrets(rel, raw, fgSecret)
	sec := fortigateSections(raw)
	snip := func(line int) string { return lines[min(line, len(lines))-1] }
	var out []Lead
	wanIfaces := map[string]bool{}
	for _, e := range sec["system interface"] {
		if strings.Contains(strings.ToLower(e.name), "wan") || strings.EqualFold(e.sets["role"], "wan") {
			wanIfaces[strings.ToLower(e.name)] = true
			access := fgList(e.sets["allowaccess"])
			ln := e.at["allowaccess"]
			if slices.ContainsFunc(access, func(a string) bool { return a == "http" || a == "https" || a == "ssh" || a == "telnet" }) {
				out = append(out, netLead(fwAdminWAN, rel, ln, snip(ln), "system interface \""+e.name+"\" allowaccess "+strings.Join(access, " "),
					"Run: config system interface / edit \""+e.name+"\" / set allowaccess ping / end."))
			}
		}
	}
	for _, e := range sec["system interface"] {
		access := fgList(e.sets["allowaccess"])
		if slices.Contains(access, "http") || slices.Contains(access, "telnet") {
			ln := e.at["allowaccess"]
			out = append(out, netLead(fwPlainAdmin, rel, ln, snip(ln), "system interface \""+e.name+"\" allowaccess "+strings.Join(access, " "),
				"Remove http and telnet from allowaccess of interface \""+e.name+"\"."))
		}
	}
	for _, e := range sec["firewall policy"] {
		if !strings.EqualFold(e.sets["action"], "accept") {
			continue
		}
		from := fgList(e.sets["srcintf"])
		if !slices.ContainsFunc(from, func(i string) bool { return wanIfaces[i] || strings.Contains(i, "wan") }) {
			continue
		}
		if slices.Contains(fgList(e.sets["srcaddr"]), "all") && slices.Contains(fgList(e.sets["dstaddr"]), "all") && slices.Contains(fgList(e.sets["service"]), "all") {
			out = append(out, netLead(fwAnyAny, rel, e.line, snip(e.line), "firewall policy "+e.name,
				"Run: config firewall policy / edit "+e.name+" / set dstaddr <the servers> / set service <the services> / end, or delete the policy."))
		}
	}
	for _, e := range sec["firewall vip"] {
		port := strings.SplitN(e.sets["extport"], "-", 2)[0]
		if svc, ok := riskyPorts[port]; ok {
			ln := e.at["extport"]
			out = append(out, netLead(fwPortForward, rel, ln, snip(ln), "firewall vip \""+e.name+"\" extport "+port+" ("+svc+")",
				"Run: config firewall vip / delete \""+e.name+"\" / end, after removing the policies that use it."))
		}
	}
	for _, e := range sec["vpn ipsec phase1-interface"] {
		prop := strings.ToLower(e.sets["proposal"])
		groups := strings.Fields(e.sets["dhgrp"])
		weak := strings.Contains(prop, "des") && !strings.Contains(prop, "aes") || strings.Contains(prop, "3des") || strings.Contains(prop, "md5") ||
			slices.ContainsFunc(groups, weakGroup)
		if weak {
			out = append(out, netLead(fwWeakVPN, rel, e.line, snip(e.line), "vpn ipsec phase1-interface \""+e.name+"\" proposal "+e.sets["proposal"]+" dhgrp "+e.sets["dhgrp"],
				"Run: config vpn ipsec phase1-interface / edit \""+e.name+"\" / set proposal aes256-sha256 / set dhgrp 14 19 / end, and the same on the other end."))
		}
	}
	return out
}

// --- Cisco IOS -----------------------------------------------------------

var ciscoSecret = regexp.MustCompile(`(?i)^\s*(?:enable\s+(?:password|secret)(?:\s+level\s+\d+)?(?:\s+[0-9])?|username\s+\S+(?:\s+privilege\s+\d+)?\s+(?:password|secret)(?:\s+[0-9])?|snmp-server\s+community|crypto\s+isakmp\s+key|\s*key-string(?:\s+[0-9])?|\s*pre-shared-key(?:\s+\S+)?|\s*password(?:\s+[0-9])?)\s+(\S+)`)

func ciscoLeads(rel, text string) []Lead {
	raw := strings.Split(strings.ReplaceAll(text, "\r\n", "\n"), "\n")
	lines := hideSecrets(rel, raw, ciscoSecret)
	var out []Lead
	inVTY, vtyLine, vtyName, vtyACL := false, 0, "", false
	inISAKMP, isakmpLine, isakmpName := false, 0, ""
	closeVTY := func() {
		if inVTY && !vtyACL {
			out = append(out, netLead(fwAdminWAN, rel, vtyLine, lines[vtyLine-1], vtyName+" has no access-class",
				"Under "+vtyName+", add: access-class MGMT in, with an access list MGMT that permits only the management network."))
		}
		inVTY = false
	}
	for i, l := range raw {
		t := strings.TrimSpace(l)
		indented := strings.HasPrefix(l, " ")
		if !indented {
			closeVTY()
			inISAKMP = false
		}
		switch {
		case t == "ip http server":
			out = append(out, netLead(fwPlainAdmin, rel, i+1, lines[i], "ip http server", "In configuration mode: no ip http server, and ip http secure-server if web management is needed."))
		case strings.HasPrefix(t, "line vty"):
			inVTY, vtyLine, vtyName, vtyACL = true, i+1, t, false
		case inVTY && strings.HasPrefix(t, "access-class"):
			vtyACL = true
		case inVTY && (t == "transport input telnet" || t == "transport input all" || t == "transport input telnet ssh"):
			out = append(out, netLead(fwPlainAdmin, rel, i+1, lines[i], vtyName+" "+t, "Under "+vtyName+": transport input ssh."))
		case strings.HasPrefix(t, "crypto isakmp policy"):
			inISAKMP, isakmpLine, isakmpName = true, i+1, t
		case inISAKMP && (t == "encryption des" || t == "encryption 3des" || t == "hash md5" || t == "group 1" || t == "group 2" || t == "group 5"):
			out = append(out, netLead(fwWeakVPN, rel, isakmpLine, lines[isakmpLine-1], isakmpName+" "+t, "Under "+isakmpName+": encryption aes 256, hash sha256, group 14."))
			inISAKMP = false
		case strings.Contains(t, "permit ip any any") && !strings.HasPrefix(t, "!"):
			out = append(out, netLead(fwAnyAny, rel, i+1, lines[i], strings.TrimSpace(t), "Replace the entry with entries that permit only the needed services, and check where the access list is applied."))
		case strings.HasPrefix(t, "ip nat inside source static tcp") || strings.HasPrefix(t, "ip nat inside source static udp"):
			f := strings.Fields(t)
			// ip nat inside source static tcp <local ip> <local port> <global> <port>
			if len(f) >= 8 {
				if svc, ok := riskyPorts[f[7]]; ok {
					out = append(out, netLead(fwPortForward, rel, i+1, lines[i], "static NAT of "+f[6]+" port "+f[7]+" ("+svc+")", "In configuration mode: no "+t+"."))
				}
			}
		}
	}
	closeVTY()
	return out
}
