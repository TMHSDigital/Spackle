// Package pwaudit audits the password quality of a domain from a hash
// export the operator made with an established tool (impacket's
// secretsdump or DSInternals). It never decrypts a directory database and
// has no network code. Hashes are compared in memory and never written,
// logged or given to a model: the report holds counts and account names.
package pwaudit

import (
	"bufio"
	"bytes"
	"encoding/hex"
	"errors"
	"fmt"
	"github.com/TMHSDigital/spackle/internal/textx"
	"io"
	"os"
	"regexp"
	"sort"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

// Account is one account of the export. Its hashes stay in this struct.
type Account struct {
	Name     string // the account name without the domain
	nt       [16]byte
	lm       bool // an LM hash is stored
	Disabled bool
}

var (
	// impacket secretsdump and DSInternals PWDump: domain\user:rid:lm:nt:::,
	// followed by any number of (key=value) groups: secretsdump writes
	// (pwdLastSet=...) for -pwd-last-set and (status=...) for -user-status.
	pwdumpRE = regexp.MustCompile(`^([^:]+):(\d+):([0-9a-fA-F]{32}):([0-9a-fA-F]{32}):::((?:\s*\([^()]*\))*)\s*$`)
	statusRE = regexp.MustCompile(`\(status=(\w+)\)`)
	// historyRE is the name secretsdump gives a password-history entry:
	// <name>_history<N>.
	historyRE = regexp.MustCompile(`(?i)_history\d+$`)
	// DSInternals HashcatNT and similar: user:nt
	userNTRE = regexp.MustCompile(`^([^:]+):([0-9a-fA-F]{32})\s*$`)
)

const emptyLM = "aad3b435b51404eeaad3b435b51404ee"

var emptyNT = ntHash("")

// Export is the parsed hash export.
type Export struct {
	Accounts []Account
	// Machine counts computer accounts, which have random passwords and
	// are left out; History counts password history entries, left out.
	Machine, History, Unreadable int
}

// Load reads a hash export: impacket secretsdump or DSInternals PWDump
// lines (domain\user:rid:lm:nt:::), or user:nt lines.
func Load(r io.Reader) (*Export, error) {
	e := &Export{}
	// Windows PowerShell 5.1 saves with > and Out-File as UTF-16.
	raw, err := io.ReadAll(r)
	if err != nil {
		return nil, err
	}
	sc := bufio.NewScanner(bytes.NewReader(textx.DecodeBOM(raw)))
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	for sc.Scan() {
		line := strings.TrimSpace(strings.TrimPrefix(sc.Text(), "\ufeff"))
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "[*]") {
			continue
		}
		var name, lmHex, ntHex, status string
		if m := pwdumpRE.FindStringSubmatch(line); m != nil {
			name, lmHex, ntHex = m[1], m[3], m[4]
			if st := statusRE.FindStringSubmatch(m[5]); st != nil {
				status = st[1]
			}
		} else if m := userNTRE.FindStringSubmatch(line); m != nil {
			name, ntHex = m[1], m[2]
		} else {
			e.Unreadable++
			continue
		}
		if i := strings.LastIndexAny(name, `\/`); i >= 0 {
			name = name[i+1:]
		}
		switch {
		case strings.HasSuffix(name, "$"):
			e.Machine++
			continue
		case historyRE.MatchString(name):
			e.History++
			continue
		}
		var a Account
		a.Name = name
		if _, err := hex.Decode(a.nt[:], []byte(ntHex)); err != nil {
			e.Unreadable++
			continue
		}
		a.lm = lmHex != "" && !strings.EqualFold(lmHex, emptyLM) && strings.Trim(lmHex, "0") != ""
		a.Disabled = strings.EqualFold(status, "disabled")
		e.Accounts = append(e.Accounts, a)
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	if len(e.Accounts) == 0 {
		return nil, errors.New("no account hashes were found: give the output of impacket secretsdump (domain\\user:rid:lm:nt:::), DSInternals Get-ADDBAccount with -View PWDump or HashcatNT, or user:nthash lines")
	}
	return e, nil
}

// Consent is the authorization the operator records for every audit. It
// holds no hash.
type Consent struct {
	AuthorizedBy string    `json:"authorized_by"`
	Date         string    `json:"authorization_date"`
	Domain       string    `json:"domain"`
	RecordedAt   time.Time `json:"recorded_at"`
}

// Check refuses an incomplete consent record.
func (c Consent) Check(now time.Time) error {
	var missing []string
	if strings.TrimSpace(c.AuthorizedBy) == "" {
		missing = append(missing, "--authorized-by (who authorized the audit)")
	}
	if strings.TrimSpace(c.Date) == "" {
		missing = append(missing, "--authorization-date (when, as YYYY-MM-DD)")
	}
	if strings.TrimSpace(c.Domain) == "" {
		missing = append(missing, "--domain (the domain the authorization covers)")
	}
	if len(missing) > 0 {
		return fmt.Errorf("a password audit needs a consent record every run; missing: %s", strings.Join(missing, ", "))
	}
	if _, err := time.Parse(time.DateOnly, c.Date); err != nil {
		return fmt.Errorf("--authorization-date %q is not YYYY-MM-DD", c.Date)
	}
	// Compare calendar days in the operator's own time zone: today's date
	// is not in the future, wherever the operator is.
	if c.Date > now.Format(time.DateOnly) {
		return fmt.Errorf("--authorization-date %s is in the future", c.Date)
	}
	return nil
}

// Options tune an audit.
type Options struct {
	// Breached is a Have I Been Pwned NTLM file ordered by hash, searched
	// in place. Empty leaves the breached check not assessed.
	Breached string
	// Words are the organization's own words (its name, town, product),
	// tried with common suffixes and years.
	Words []string
	// Extra are more weak passwords from the operator, one per entry.
	Extra []string
	// Privileged are the account names, lower case, of privileged
	// accounts, to call them out.
	Privileged map[string]bool
	Now        time.Time
}

// Category is one kind of weak password, with the accounts in it.
type Category struct {
	Check      string   `json:"check"`
	Title      string   `json:"title"`
	Count      int      `json:"count"`
	Accounts   []string `json:"accounts"`
	Privileged []string `json:"privileged"`
	Fix        string   `json:"fix"`
	Assessed   bool     `json:"assessed"`
}

// Group is a set of accounts that share one password.
type Group struct {
	Accounts   []string `json:"accounts"`
	Privileged []string `json:"privileged"`
}

// Report is the result of an audit: counts and names, never a hash.
type Report struct {
	Consent    Consent    `json:"consent"`
	Accounts   int        `json:"accounts"`
	Disabled   int        `json:"disabled_skipped"`
	Machine    int        `json:"machine_accounts_skipped"`
	History    int        `json:"history_entries_skipped"`
	Unreadable int        `json:"unreadable_lines"`
	Categories []Category `json:"categories"`
	Shared     []Group    `json:"shared_groups"`
	Generated  time.Time  `json:"generated"`
}

var builtinWeak = []string{
	"password", "Password", "Password1", "Password123", "Password1!", "P@ssw0rd", "P@ssword1", "Passw0rd", "Passw0rd!", "password1",
	"123456", "12345678", "123456789", "1234567890", "qwerty", "Qwerty123", "Qwerty123!", "letmein", "Letmein1", "welcome",
	"Welcome1", "Welcome123", "Welcome1!", "changeme", "Changeme1", "Changeme123", "abc123", "iloveyou", "admin", "Admin123",
	"Administrator1", "monkey", "dragon", "football", "baseball", "trustno1", "sunshine", "master", "Company1", "Temp1234",
}

func capitalize(s string) string {
	if s == "" {
		return s
	}
	r, n := utf8.DecodeRuneInString(s)
	return string(unicode.ToUpper(r)) + strings.ToLower(s[n:])
}

// candidates are the weak passwords tried: the built-in list, the
// operator's, and the organization's words and seasons with years.
func candidates(o Options) []string {
	seen := map[string]bool{}
	var out []string
	add := func(s string) {
		if s != "" && !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	for _, w := range builtinWeak {
		add(w)
	}
	for _, w := range o.Extra {
		add(strings.TrimSpace(w))
	}
	year := o.Now.Year()
	words := append([]string{"Spring", "Summer", "Autumn", "Fall", "Winter", "Welcome", "Password", "Passw0rd"}, o.Words...)
	for _, w := range words {
		w = strings.TrimSpace(w)
		if w == "" {
			continue
		}
		for _, form := range []string{w, strings.ToLower(w), capitalize(w), strings.ToUpper(w)} {
			for _, suf := range []string{"", "1", "12", "123", "1234", "!", "1!", "123!", "@", "#"} {
				add(form + suf)
			}
			for y := year - 4; y <= year+1; y++ {
				ys := fmt.Sprint(y)
				for _, suf := range []string{"", "!", "@", "#"} {
					add(form + ys + suf)
					add(form + ys[2:] + suf)
				}
			}
		}
	}
	return out
}

func usernameVariants(name string) []string {
	var out []string
	for _, f := range []string{name, strings.ToLower(name), capitalize(name), strings.ToUpper(name)} {
		for _, suf := range []string{"", "1", "123", "!"} {
			out = append(out, f+suf)
		}
	}
	return out
}

// Audit compares the export with the candidate passwords and, when
// given, the breached-password file.
func Audit(e *Export, c Consent, o Options) (Report, error) {
	r := Report{Consent: c, Machine: e.Machine, History: e.History, Unreadable: e.Unreadable, Generated: o.Now.UTC().Truncate(time.Second), Shared: []Group{}}
	var active []Account
	for _, a := range e.Accounts {
		if a.Disabled {
			r.Disabled++
			continue
		}
		active = append(active, a)
	}
	r.Accounts = len(active)
	weak := map[[16]byte]bool{}
	for _, p := range candidates(o) {
		weak[ntHash(p)] = true
	}
	cats := map[string]*Category{}
	order := []Category{
		{Check: "empty", Title: "Empty password", Fix: "Set a password and clear PASSWD_NOTREQD on these accounts; disable those nobody uses."},
		{Check: "username", Title: "Password equal to the account name", Fix: "Force a reset at next logon, and add account names to the banned-password list."},
		{Check: "weak", Title: "Common or organization-specific password", Fix: "Force a reset at next logon. Turn on Entra Password Protection or a banned-password list with the organization's name, town and seasons, and require passphrases of 14 characters or more."},
		{Check: "breached", Title: "Password in the breached-password list", Fix: "Force a reset at next logon; these passwords are in public breach corpora and are tried first by attackers."},
		{Check: "shared", Title: "Password shared with another account", Fix: "Reset each account to its own password. An administrator's privileged account sharing a password with their daily account gives one to whoever gets the other."},
		{Check: "lm", Title: "LM hash stored", Fix: "Set \"Network security: Do not store LAN Manager hash value on next password change\" and have these accounts change their password. LM hashes are cracked in minutes."},
	}
	for i := range order {
		order[i].Assessed = true
		order[i].Accounts = []string{}
		order[i].Privileged = []string{}
		cats[order[i].Check] = &order[i]
	}
	priv := func(name string) bool { return o.Privileged[strings.ToLower(name)] }
	hit := func(check, name string) {
		c := cats[check]
		c.Accounts = append(c.Accounts, name)
		if priv(name) {
			c.Privileged = append(c.Privileged, name)
		}
	}
	byHash := map[[16]byte][]string{}
	for _, a := range active {
		if a.lm {
			hit("lm", a.Name)
		}
		if a.nt == emptyNT {
			hit("empty", a.Name)
			continue
		}
		byHash[a.nt] = append(byHash[a.nt], a.Name)
		matchedName := false
		for _, v := range usernameVariants(a.Name) {
			if ntHash(v) == a.nt {
				matchedName = true
				break
			}
		}
		if matchedName {
			hit("username", a.Name)
		} else if weak[a.nt] {
			hit("weak", a.Name)
		}
	}
	for _, names := range byHash {
		if len(names) < 2 {
			continue
		}
		sort.Strings(names)
		g := Group{Accounts: names, Privileged: []string{}}
		for _, n := range names {
			hit("shared", n)
			if priv(n) {
				g.Privileged = append(g.Privileged, n)
			}
		}
		r.Shared = append(r.Shared, g)
	}
	sort.Slice(r.Shared, func(i, j int) bool {
		if len(r.Shared[i].Privileged) != len(r.Shared[j].Privileged) {
			return len(r.Shared[i].Privileged) > len(r.Shared[j].Privileged)
		}
		if len(r.Shared[i].Accounts) != len(r.Shared[j].Accounts) {
			return len(r.Shared[i].Accounts) > len(r.Shared[j].Accounts)
		}
		return r.Shared[i].Accounts[0] < r.Shared[j].Accounts[0]
	})
	if o.Breached == "" {
		cats["breached"].Assessed = false
	} else {
		found, err := searchBreached(o.Breached, active)
		if err != nil {
			return Report{}, err
		}
		for _, n := range found {
			hit("breached", n)
		}
	}
	for i := range order {
		sort.Strings(order[i].Accounts)
		sort.Strings(order[i].Privileged)
		order[i].Count = len(order[i].Accounts)
	}
	r.Categories = order
	return r, nil
}

var hibpLineRE = regexp.MustCompile(`^[0-9A-Fa-f]{32}(:\d+)?$`)

// searchBreached binary-searches the sorted breached-password file in
// place for each account's hash. The file is never loaded whole.
func searchBreached(path string, accounts []Account) ([]string, error) {
	f, err := os.Open(path) //nolint:gosec // the operator names the breach list
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	fi, err := f.Stat()
	if err != nil {
		return nil, err
	}
	first, _, _, ok := lineAt(f, fi.Size(), 0)
	if !ok || !hibpLineRE.MatchString(first) {
		return nil, fmt.Errorf("%s is not a Have I Been Pwned NTLM file: each line must be a 32-digit hash and a count (HASH:COUNT), sorted by hash", path)
	}
	notSorted := func() error {
		return fmt.Errorf("%s is not sorted by hash, so a search in it would miss hashes it holds: download the list ordered by hash (pwned-passwords-ntlm-ordered-by-hash), not by prevalence", path)
	}
	if !sampleSorted(f, fi.Size()) {
		return nil, notSorted()
	}
	var out []string
	cache := map[[16]byte]bool{}
	for _, a := range accounts {
		if a.nt == emptyNT {
			continue
		}
		in, seen := cache[a.nt]
		if !seen {
			in, err = sortedContains(f, fi.Size(), strings.ToUpper(hex.EncodeToString(a.nt[:])))
			if errors.Is(err, errNotSorted) {
				return nil, notSorted()
			}
			if err != nil {
				return nil, err
			}
			cache[a.nt] = in
		}
		if in {
			out = append(out, a.Name)
		}
	}
	return out, nil
}

// lineAt returns the first whole line that starts at or after off.
func lineAt(r io.ReaderAt, size, off int64) (line string, start, next int64, ok bool) {
	buf := make([]byte, 256)
	start = off
	if off > 0 {
		// Find the end of the line that holds off-1.
		pos := off - 1
		for {
			if pos >= size {
				return "", 0, 0, false
			}
			n, err := r.ReadAt(buf, pos)
			if n == 0 && err != nil {
				return "", 0, 0, false
			}
			if i := bytes.IndexByte(buf[:n], '\n'); i >= 0 {
				start = pos + int64(i) + 1
				break
			}
			pos += int64(n)
		}
	}
	if start >= size {
		return "", 0, 0, false
	}
	var b []byte
	pos := start
	for {
		n, err := r.ReadAt(buf, pos)
		if i := bytes.IndexByte(buf[:n], '\n'); i >= 0 {
			b = append(b, buf[:i]...)
			next = pos + int64(i) + 1
			break
		}
		b = append(b, buf[:n]...)
		pos += int64(n)
		if err != nil || n == 0 {
			next = size
			break
		}
	}
	return strings.TrimRight(string(b), "\r"), start, next, true
}

// errNotSorted is returned when keys read from a file that must be sorted
// by hash are out of order.
var errNotSorted = errors.New("the file is not sorted by hash")

// keyAt returns the upper-case hash of the first whole line at or after
// off, and where the line after it starts.
func keyAt(r io.ReaderAt, size, off int64) (key string, next int64, ok bool) {
	line, _, next, ok := lineAt(r, size, off)
	if !ok {
		return "", 0, false
	}
	key, _, _ = strings.Cut(line, ":")
	return strings.ToUpper(key), next, true
}

// sampleSorted reads lines spread evenly over the file and reports
// whether their hashes are in order. A list ordered by prevalence fails it
// at once.
func sampleSorted(r io.ReaderAt, size int64) bool {
	const samples = 64
	prev := ""
	for i := int64(0); i < samples; i++ {
		key, _, ok := keyAt(r, size, size*i/samples)
		if !ok {
			break
		}
		if key < prev {
			return false
		}
		prev = key
	}
	return true
}

// sortedContains binary-searches r, which must be sorted by hash, for
// target. A binary search gives wrong answers on a file that is not sorted,
// so every key it reads must fall between the keys read before it on
// either side, and a search that ends without the target checks that the
// line it ends on and the one after it are in order. Either failure is
// errNotSorted.
func sortedContains(r io.ReaderAt, size int64, target string) (bool, error) {
	lo, hi := int64(0), size
	below, above := "", "" // the greatest key read below target, the least above
	for lo < hi {
		mid := lo + (hi-lo)/2
		key, next, ok := keyAt(r, size, mid)
		if !ok {
			hi = mid
			continue
		}
		if key < below || (above != "" && key > above) {
			return false, errNotSorted
		}
		switch cmp := strings.Compare(key, target); {
		case cmp == 0:
			return true, nil
		case cmp < 0:
			lo, below = next, key
		default:
			hi, above = mid, key
		}
	}
	if key, next, ok := keyAt(r, size, lo); ok {
		if key < target {
			return false, errNotSorted
		}
		if after, _, ok := keyAt(r, size, next); ok && after < key {
			return false, errNotSorted
		}
	}
	return false, nil
}
