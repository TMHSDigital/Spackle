package ad

import (
	"bufio"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/TMHSDigital/spackle/internal/textx"
	"io"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
)

// maxImportFile bounds one imported file.
const maxImportFile = 512 << 20

// Load reads every BloodHound CE JSON file (users, groups, computers,
// domains) and LDIF file (ldifde output) among paths, which may be files
// or folders (one level deep). A file of another kind is skipped and
// returned in skipped.
func Load(paths []string) (*Directory, []string, error) {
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
	d := newDirectory()
	var skipped []string
	for _, f := range files {
		fi, err := os.Stat(f)
		if err != nil {
			return nil, nil, err
		}
		if fi.Size() > maxImportFile {
			skipped = append(skipped, filepath.Base(f)+": larger than 512 MiB")
			continue
		}
		raw, err := os.ReadFile(f) //nolint:gosec // the operator names the export files
		if err != nil {
			return nil, nil, err
		}
		kind, err := loadOne(d, raw)
		if err != nil {
			skipped = append(skipped, filepath.Base(f)+": "+err.Error())
			continue
		}
		d.Sources = append(d.Sources, filepath.Base(f)+" ("+kind+")")
	}
	if len(d.Principals) == 0 {
		return nil, skipped, errors.New("no directory data was found: give the JSON files a BloodHound CE collector wrote (users, groups, computers, domains), or an LDIF export from ldifde, or a folder of them")
	}
	for _, id := range sortedKeys(d.primary) {
		d.addPrimaryMember(id, d.primary[id])
	}
	d.linkMembers()
	return d, skipped, nil
}

func loadOne(d *Directory, raw []byte) (string, error) {
	// ldifde -u and Windows PowerShell 5.1 write UTF-16.
	trim := strings.TrimSpace(strings.TrimPrefix(string(textx.DecodeBOM(raw)), "\ufeff"))
	switch {
	case strings.HasPrefix(trim, "{"):
		return loadBloodHound(d, []byte(trim))
	case strings.HasPrefix(trim, "dn:") || strings.Contains(trim, "\ndn:") || strings.HasPrefix(trim, "version:"):
		return "ldif", loadLDIF(d, strings.NewReader(trim))
	}
	return "", errors.New("not BloodHound JSON or LDIF")
}

// --- BloodHound CE ------------------------------------------------------------

type bhFile struct {
	Data []json.RawMessage `json:"data"`
	Meta struct {
		Type    string `json:"type"`
		Version int    `json:"version"`
	} `json:"meta"`
}

type bhACE struct {
	PrincipalSID  string `json:"PrincipalSID"`
	PrincipalType string `json:"PrincipalType"`
	RightName     string `json:"RightName"`
}

type bhObject struct {
	ObjectIdentifier  string         `json:"ObjectIdentifier"`
	Properties        map[string]any `json:"Properties"`
	Aces              []bhACE        `json:"Aces"`
	Members           []bhMember     `json:"Members"`
	AllowedToDelegate []bhMember     `json:"AllowedToDelegate"`
	// AllowedToAct lists who may delegate to this computer
	// (resource-based constrained delegation), and HasSIDHistory the
	// principals whose SIDs this one carries in sIDHistory.
	AllowedToAct  []bhMember `json:"AllowedToAct"`
	HasSIDHistory []bhMember `json:"HasSIDHistory"`
	// LocalAdmins is the legacy SharpHound layout. SharpHound CE writes
	// local groups under LocalGroups instead, one entry per group.
	LocalAdmins        bhResults      `json:"LocalAdmins"`
	LocalGroups        []bhLocalGroup `json:"LocalGroups"`
	Sessions           bhSessions     `json:"Sessions"`
	PrivilegedSessions bhSessions     `json:"PrivilegedSessions"`
	RegistrySessions   bhSessions     `json:"RegistrySessions"`
	PrimaryGroupSID    string         `json:"PrimaryGroupSID"`
	IsDC               *bool          `json:"IsDC"`
}

// bhLocalGroup is a local group of a computer as SharpHound CE writes it.
// The Administrators group is the one whose ObjectIdentifier ends in -544.
type bhLocalGroup struct {
	ObjectIdentifier string     `json:"ObjectIdentifier"`
	Name             string     `json:"Name"`
	Results          []bhMember `json:"Results"`
	Collected        bool       `json:"Collected"`
}

type bhMember struct {
	ObjectIdentifier string `json:"ObjectIdentifier"`
	ObjectType       string `json:"ObjectType"`
}

type bhResults struct {
	Results   []bhMember `json:"Results"`
	Collected bool       `json:"Collected"`
}

type bhSessions struct {
	Results []struct {
		UserSID     string `json:"UserSID"`
		ComputerSID string `json:"ComputerSID"`
	} `json:"Results"`
	Collected bool `json:"Collected"`
}

// controlRights are the ACE rights that give control of the target.
// ReadLAPSPassword and ReadGMSAPassword read the account's password;
// AddAllowedToAct and WriteAccountRestrictions let the holder set up
// resource-based constrained delegation to the computer.
var controlRights = map[string]bool{"GenericAll": true, "GenericWrite": true, "WriteDacl": true, "WriteOwner": true, "Owns": true,
	"AddMember": true, "ForceChangePassword": true, "AllExtendedRights": true, "AddSelf": true, "WriteSPN": true, "AddKeyCredentialLink": true,
	"ReadLAPSPassword": true, "ReadGMSAPassword": true, "AddAllowedToAct": true, "WriteAccountRestrictions": true}

// replicationRights are the rights on the domain object that, together,
// let the holder replicate every password hash (DCSync). GenericAll and
// AllExtendedRights include both extended rights.
var replicationRights = map[string]bool{"GetChanges": true, "GetChangesAll": true, "GenericAll": true, "AllExtendedRights": true}

func loadBloodHound(d *Directory, raw []byte) (string, error) {
	var f bhFile
	if err := json.Unmarshal(raw, &f); err != nil || f.Meta.Type == "" {
		return "", errors.New("not a BloodHound collector file (no meta.type)")
	}
	kind := strings.TrimSuffix(strings.ToLower(f.Meta.Type), "s")
	switch kind {
	case "user", "computer", "group", "domain":
	default:
		return "", fmt.Errorf("BloodHound %s data is not used", f.Meta.Type)
	}
	for _, rawObj := range f.Data {
		var o bhObject
		if err := json.Unmarshal(rawObj, &o); err != nil || o.ObjectIdentifier == "" {
			continue
		}
		props := o.Properties
		if kind == "domain" {
			if n := str(props["name"]); n != "" {
				d.Domain = n
			}
			if fl := str(props["functionallevel"]); fl != "" {
				d.FunctionalLevel = fl
			}
		}
		p := d.principal(o.ObjectIdentifier, kind)
		if n := str(props["samaccountname"]); n != "" {
			p.Name = n
		} else if n := str(props["name"]); n != "" {
			p.Name = strings.SplitN(n, "@", 2)[0]
		}
		p.Enabled = boolOr(props["enabled"], true)
		p.AdminCnt = boolOr(props["admincount"], false)
		p.PwdNever = boolOr(props["pwdneverexpires"], false)
		p.PwdNotReq = boolOr(props["passwordnotreqd"], false)
		p.Reversible = boolOr(props["encryptedtextpwdallowed"], false)
		p.NoPreauth = boolOr(props["dontreqpreauth"], false)
		p.Unconstr = boolOr(props["unconstraineddelegation"], false)
		p.T2A4D = boolOr(props["trustedtoauth"], false)
		p.OS = str(props["operatingsystem"])
		if v, ok := props["haslaps"]; ok {
			p.LAPS = boolOr(v, false)
			d.Has["laps"] = true
		}
		if o.IsDC != nil {
			p.IsDC = *o.IsDC
		} else {
			p.IsDC = boolOr(props["isdc"], false)
		}
		if g := normID(o.PrimaryGroupSID); g != "" && g != p.ID {
			d.primary[p.ID] = g
		}
		p.SPNs = append(p.SPNs, strs(props["serviceprincipalnames"])...)
		p.PwdLastSet = filetime(num(props["pwdlastset"]))
		p.LastLogon = filetime(num(props["lastlogontimestamp"]))
		p.Created = filetime(num(props["whencreated"]))
		for _, m := range o.Members {
			p.Members = append(p.Members, normID(m.ObjectIdentifier))
			d.principal(m.ObjectIdentifier, strings.ToLower(m.ObjectType))
		}
		for _, m := range o.AllowedToDelegate {
			p.DelegTo = append(p.DelegTo, normID(m.ObjectIdentifier))
		}
		if len(o.Aces) > 0 {
			d.Has["acl"] = true
		}
		for _, a := range o.Aces {
			if kind == "domain" && replicationRights[a.RightName] {
				d.principal(a.PrincipalSID, strings.ToLower(a.PrincipalType))
				d.replication(normID(a.PrincipalSID))[a.RightName] = true
			}
			if controlRights[a.RightName] {
				d.principal(a.PrincipalSID, strings.ToLower(a.PrincipalType))
				d.Edges = append(d.Edges, Edge{From: normID(a.PrincipalSID), To: p.ID, Right: a.RightName})
			}
		}
		for _, m := range o.AllowedToAct {
			d.principal(m.ObjectIdentifier, strings.ToLower(m.ObjectType))
			d.Edges = append(d.Edges, Edge{From: normID(m.ObjectIdentifier), To: p.ID, Right: "AllowedToAct"})
		}
		for _, m := range o.HasSIDHistory {
			// The account is treated as the principal whose SID it carries.
			d.principal(m.ObjectIdentifier, strings.ToLower(m.ObjectType))
			d.Edges = append(d.Edges, Edge{From: p.ID, To: normID(m.ObjectIdentifier), Right: "HasSIDHistory"})
		}
		admins := []bhResults{o.LocalAdmins}
		for _, g := range o.LocalGroups {
			if strings.HasSuffix(normID(g.ObjectIdentifier), "-544") {
				admins = append(admins, bhResults{Results: g.Results, Collected: g.Collected})
			}
		}
		for _, a := range admins {
			if a.Collected {
				d.Has["localadmins"] = true
			}
			for _, m := range a.Results {
				d.principal(m.ObjectIdentifier, strings.ToLower(m.ObjectType))
				d.Edges = append(d.Edges, Edge{From: normID(m.ObjectIdentifier), To: p.ID, Right: "AdminTo"})
			}
		}
		for _, ss := range []bhSessions{o.Sessions, o.PrivilegedSessions, o.RegistrySessions} {
			if ss.Collected {
				d.Has["sessions"] = true
			}
			for _, s := range ss.Results {
				// A session leaves the user's credentials on the computer, so
				// control of the computer gives control of the user.
				d.principal(s.UserSID, "user")
				d.Edges = append(d.Edges, Edge{From: p.ID, To: normID(s.UserSID), Right: "HasSession"})
			}
		}
	}
	return "bloodhound " + kind + "s", nil
}

func str(v any) string {
	s, _ := v.(string)
	return s
}

func boolOr(v any, def bool) bool {
	b, ok := v.(bool)
	if !ok {
		return def
	}
	return b
}

func num(v any) int64 {
	switch n := v.(type) {
	case float64:
		return int64(n)
	case string:
		i, _ := strconv.ParseInt(n, 10, 64)
		return i
	}
	return 0
}

func strs(v any) []string {
	list, _ := v.([]any)
	var out []string
	for _, x := range list {
		if s, ok := x.(string); ok && s != "" {
			out = append(out, s)
		}
	}
	return out
}

// --- LDIF (ldifde) ------------------------------------------------------------------

// loadLDIF reads entries of an LDIF export. Folded lines (a leading space)
// are joined, and base64 values ("attr:: ...") decoded.
func loadLDIF(d *Directory, r io.Reader) error {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64<<10), 8<<20)
	var lines []string
	for sc.Scan() {
		l := strings.TrimRight(sc.Text(), "\r")
		if strings.HasPrefix(l, " ") && len(lines) > 0 {
			lines[len(lines)-1] += l[1:]
			continue
		}
		lines = append(lines, l)
	}
	if err := sc.Err(); err != nil {
		return err
	}
	type pending struct {
		dn    string
		attrs map[string][]string
	}
	var entries []pending
	cur := pending{attrs: map[string][]string{}}
	flush := func() {
		if cur.dn != "" {
			entries = append(entries, cur)
		}
		cur = pending{attrs: map[string][]string{}}
	}
	for _, l := range append(lines, "") {
		if strings.TrimSpace(l) == "" {
			flush()
			continue
		}
		if strings.HasPrefix(l, "#") {
			continue
		}
		k, v, ok := strings.Cut(l, ":")
		if !ok {
			continue
		}
		if strings.HasPrefix(v, ":") {
			// A base64 value is kept byte for byte: objectSid is binary,
			// and trimming would cut a byte that happens to be a space.
			b, err := base64.StdEncoding.DecodeString(strings.TrimSpace(v[1:]))
			if err != nil {
				continue
			}
			v = string(b)
		} else {
			v = strings.TrimSpace(v)
		}
		k = strings.ToLower(strings.TrimSpace(k))
		if k == "dn" {
			cur.dn = v
			continue
		}
		cur.attrs[k] = append(cur.attrs[k], v)
	}
	// An entry is keyed by its SID when the export has objectSid, so the
	// privileged groups are known by RID whatever their name (a localized
	// or renamed Domain Admins), and by its DN otherwise.
	dnToID := map[string]string{}
	for _, e := range entries {
		id := normID(e.dn)
		if sids := e.attrs["objectsid"]; len(sids) > 0 {
			if sid := sidString([]byte(sids[0])); sid != "" {
				id = sid
			}
		}
		dnToID[normID(e.dn)] = id
	}
	idOf := func(dn string) string {
		if id, ok := dnToID[normID(dn)]; ok {
			return id
		}
		return normID(dn)
	}
	accounts, computers := 0, 0
	seen := map[string]bool{}
	defer func() {
		// An attribute no account carries was left out of the export.
		if accounts > 0 {
			for _, a := range []string{"useraccountcontrol", "pwdlastset", "lastlogontimestamp"} {
				if !seen[a] {
					d.Missing[a] = true
				}
			}
		}
		if computers > 0 && !seen["laps"] {
			d.Missing["laps"] = true
		}
	}()
	for _, e := range entries {
		classes := strings.ToLower(strings.Join(e.attrs["objectclass"], " "))
		first := func(k string) string {
			if v := e.attrs[k]; len(v) > 0 {
				return v[0]
			}
			return ""
		}
		var kind string
		switch {
		case strings.Contains(classes, "computer"):
			kind = "computer"
		case strings.Contains(classes, "group"):
			kind = "group"
		case strings.Contains(classes, "user"):
			kind = "user"
		case strings.Contains(classes, "domaindns"):
			d.Domain = dnToDomain(e.dn)
			if v := first("msds-behavior-version"); v != "" {
				d.FunctionalLevel = functionalLevelName(v)
			}
			continue
		default:
			continue
		}
		p := d.principal(idOf(e.dn), kind)
		if rid := first("primarygroupid"); rid != "" && strings.HasPrefix(p.ID, "S-1-5-21-") {
			if i := strings.LastIndex(p.ID, "-"); i > 0 {
				d.primary[p.ID] = p.ID[:i] + "-" + rid
			}
		}
		if kind == "user" || kind == "computer" {
			accounts++
			for _, a := range []string{"useraccountcontrol", "pwdlastset", "lastlogontimestamp"} {
				if len(e.attrs[a]) > 0 {
					seen[a] = true
				}
			}
		}
		p.Name = first("samaccountname")
		if p.Name == "" {
			p.Name = first("cn")
		}
		uac, _ := strconv.ParseInt(first("useraccountcontrol"), 10, 64)
		p.Enabled = uac&uacDisabled == 0
		p.PwdNotReq = uac&uacPasswdNotReqd != 0
		p.Reversible = uac&uacEncryptedText != 0
		p.PwdNever = uac&uacDontExpirePassword != 0
		p.Unconstr = uac&uacTrustedForDeleg != 0
		p.NoPreauth = uac&uacDontReqPreauth != 0
		p.T2A4D = uac&uacTrustedToAuthForDel != 0
		p.AdminCnt = first("admincount") == "1"
		p.SPNs = e.attrs["serviceprincipalname"]
		p.DelegTo = e.attrs["msds-allowedtodelegateto"]
		p.OS = first("operatingsystem")
		pls, _ := strconv.ParseInt(first("pwdlastset"), 10, 64)
		p.PwdLastSet = filetime(pls)
		ll, _ := strconv.ParseInt(first("lastlogontimestamp"), 10, 64)
		p.LastLogon = filetime(ll)
		p.Created = generalizedTime(first("whencreated"))
		if kind == "computer" {
			p.IsDC = uac&0x2000 != 0 // SERVER_TRUST_ACCOUNT
			computers++
			if first("ms-mcs-admpwdexpirationtime") != "" || first("mslaps-passwordexpirationtime") != "" {
				p.LAPS = true
				seen["laps"] = true
				d.Has["laps"] = true
			}
		}
		for _, m := range e.attrs["member"] {
			p.Members = append(p.Members, idOf(m))
		}
	}
	return nil
}

// addPrimaryMember makes an account a member of its primary group, when
// that group is in the export and does not list it already.
func (d *Directory) addPrimaryMember(id, group string) {
	g := d.Principals[normID(group)]
	if g == nil || g.Kind != "group" || slices.Contains(g.Members, id) {
		return
	}
	g.Members = append(g.Members, id)
}

func sortedKeys(m map[string]string) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

// sidString converts a binary SID to its string form (S-1-5-21-...), or
// returns "" when b is not a well-formed SID.
func sidString(b []byte) string {
	if len(b) < 8 || b[0] != 1 || len(b) != 8+4*int(b[1]) {
		return ""
	}
	var auth uint64
	for _, x := range b[2:8] {
		auth = auth<<8 | uint64(x)
	}
	s := "S-1-" + strconv.FormatUint(auth, 10)
	for i := 0; i < int(b[1]); i++ {
		s += "-" + strconv.FormatUint(uint64(binary.LittleEndian.Uint32(b[8+4*i:])), 10)
	}
	return s
}

func dnToDomain(dn string) string {
	var parts []string
	for _, rdn := range strings.Split(dn, ",") {
		k, v, ok := strings.Cut(strings.TrimSpace(rdn), "=")
		if ok && strings.EqualFold(k, "DC") {
			parts = append(parts, v)
		}
	}
	return strings.ToUpper(strings.Join(parts, "."))
}

func functionalLevelName(v string) string {
	switch v {
	case "0":
		return "2000"
	case "1":
		return "2003 Interim"
	case "2":
		return "2003"
	case "3":
		return "2008"
	case "4":
		return "2008 R2"
	case "5":
		return "2012"
	case "6":
		return "2012 R2"
	case "7":
		return "2016"
	case "10":
		return "2025"
	}
	return v
}
