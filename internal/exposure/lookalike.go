package exposure

import (
	"context"
	"errors"
	"fmt"
	"net"
	"sort"
	"strings"
	"time"
	"unicode"

	"golang.org/x/net/idna"
	"golang.org/x/net/publicsuffix"
	"golang.org/x/text/unicode/norm"
)

// Lookalike kinds, in the order they are generated.
const (
	KindOmission      = "omission"         // a letter left out: exmple
	KindRepetition    = "repetition"       // a letter doubled: exxample
	KindTransposition = "transposition"    // two neighbouring letters swapped: abc becomes bac
	KindReplacement   = "replacement"      // a letter replaced by a neighbouring key: exanple
	KindHomoglyph     = "homoglyph"        // a letter replaced by one that looks alike: examp1e
	KindScript        = "script-homoglyph" // a Latin letter replaced by the Cyrillic or Greek letter that looks the same
	KindASCII         = "ascii-form"       // an internationalized name without its accents: bucher for bücher
	KindBitsquatting  = "bitsquatting"     // one bit of one letter flipped: exampme
	KindHyphenation   = "hyphenation"      // a hyphen inserted: ex-ample
	KindTLD           = "tld"              // the same name under another public suffix
)

// kindOrder is the order of the kinds in the output.
var kindOrder = map[string]int{KindOmission: 0, KindRepetition: 1, KindTransposition: 2, KindReplacement: 3, KindHomoglyph: 4,
	KindScript: 5, KindASCII: 6, KindBitsquatting: 7, KindHyphenation: 8, KindTLD: 9}

// Variant is one lookalike name.
type Variant struct {
	// Name is the name as DNS knows it, internationalized labels in
	// punycode (xn--).
	Name string `json:"name"`
	Kind string `json:"kind"`
	// Unicode is the name as a reader sees it, set when it differs from
	// Name.
	Unicode string `json:"unicode,omitempty"`
}

// keyboard lists, for each letter and digit, its neighbours on a QWERTY
// keyboard.
var keyboard = map[rune]string{
	'q': "12wa", 'w': "23qesa", 'e': "34wrds", 'r': "45etfd", 't': "56rygf", 'y': "67tuhg", 'u': "78yijh", 'i': "89uokj", 'o': "90iplk", 'p': "0ol",
	'a': "qwsz", 's': "weadzx", 'd': "erfscx", 'f': "rtgdvc", 'g': "tyhfbv", 'h': "yujgnb", 'j': "uikhmn", 'k': "iojlm", 'l': "opk",
	'z': "asx", 'x': "zsdc", 'c': "xdfv", 'v': "cfgb", 'b': "vghn", 'n': "bhjm", 'm': "njk",
	'1': "2q", '2': "13wq", '3': "24ew", '4': "35re", '5': "46tr", '6': "57yt", '7': "68uy", '8': "79iu", '9': "80oi", '0': "9po",
}

// homoglyphs are letter sequences and what they can be mistaken for.
var homoglyphs = [][2]string{
	{"o", "0"}, {"0", "o"}, {"l", "1"}, {"1", "l"}, {"i", "1"}, {"i", "l"}, {"l", "i"},
	{"m", "rn"}, {"rn", "m"}, {"w", "vv"}, {"vv", "w"}, {"d", "cl"}, {"cl", "d"}, {"g", "q"}, {"q", "g"}, {"e", "3"}, {"a", "4"}, {"s", "5"},
}

// scriptHomoglyphs are, for Latin letters, the Cyrillic and Greek letters
// that look the same in most fonts.
var scriptHomoglyphs = map[rune][]rune{
	'a': {'\u0430'},           // Cyrillic a
	'c': {'\u0441'},           // Cyrillic es
	'e': {'\u0435'},           // Cyrillic ie
	'i': {'\u0456'},           // Cyrillic byelorussian-ukrainian i
	'j': {'\u0458'},           // Cyrillic je
	'o': {'\u043e', '\u03bf'}, // Cyrillic o, Greek omicron
	'p': {'\u0440'},           // Cyrillic er
	's': {'\u0455'},           // Cyrillic dze
	'u': {'\u03c5'},           // Greek upsilon
	'v': {'\u03bd'},           // Greek nu
	'x': {'\u0445'},           // Cyrillic ha
	'y': {'\u0443'},           // Cyrillic u
}

// otherTLDs are the top-level domains a lookalike may move the name to.
var otherTLDs = []string{"com", "net", "org", "co", "us", "info", "biz", "io", "app", "online"}

// Lookalikes generates the lookalike names of a domain. It varies the
// label left of the public suffix (example in example.gov, client in
// mail.client.co.uk), keeps the labels before it, and for the tld kind
// replaces the whole suffix. An internationalized label (xn--) is varied
// in its Unicode form and each variant encoded back to punycode; its
// unaccented ASCII form is a variant too. The output is deterministic:
// sorted by kind in the order of the Kind constants, then by name,
// without duplicates and without the domain itself.
func Lookalikes(domain string) ([]Variant, error) {
	domain = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(domain)), ".")
	if a, err := idna.Lookup.ToASCII(domain); err == nil {
		domain = a
	}
	bad := fmt.Errorf("%q is not a domain: give a name such as example.gov", domain)
	if dot := strings.LastIndex(domain, "."); dot <= 0 || dot == len(domain)-1 || strings.Contains(domain, "..") {
		return nil, bad
	}
	reg, err := publicsuffix.EffectiveTLDPlusOne(domain)
	if err != nil {
		return nil, fmt.Errorf("%q is a public suffix, under which anyone registers names, not an organization's domain: give a name such as example.gov", domain)
	}
	head := strings.TrimSuffix(domain, reg)
	ascii, suffix, _ := strings.Cut(reg, ".")
	rest := "." + suffix
	label := ascii
	if strings.HasPrefix(ascii, "xn--") {
		if u, err := idna.Lookup.ToUnicode(ascii); err == nil {
			label = u
		}
	}
	seen := map[string]bool{domain: true}
	var out []Variant
	add := func(kind, l string) {
		enc, ok := encodeLabel(l)
		if !ok {
			return
		}
		name := head + enc + rest
		if seen[name] {
			return
		}
		seen[name] = true
		v := Variant{Name: name, Kind: kind}
		if enc != l {
			v.Unicode = head + l + rest
		}
		out = append(out, v)
	}
	r := []rune(label)
	for i := range r {
		add(KindOmission, string(r[:i])+string(r[i+1:]))
	}
	for i := range r {
		add(KindRepetition, string(r[:i+1])+string(r[i:]))
	}
	for i := 0; i+1 < len(r); i++ {
		s := append([]rune{}, r...)
		s[i], s[i+1] = s[i+1], s[i]
		add(KindTransposition, string(s))
	}
	for i, c := range r {
		for _, n := range keyboard[c] {
			s := append([]rune{}, r...)
			s[i] = n
			add(KindReplacement, string(s))
		}
	}
	for _, h := range homoglyphs {
		for i := 0; ; {
			j := strings.Index(label[i:], h[0])
			if j < 0 {
				break
			}
			at := i + j
			add(KindHomoglyph, label[:at]+h[1]+label[at+len(h[0]):])
			i = at + 1
		}
	}
	// One letter at a time, then every letter that has a Cyrillic
	// lookalike at once: a name in a single script is the one a browser
	// shows in Unicode rather than as punycode.
	all := append([]rune{}, r...)
	for i, c := range r {
		for _, h := range scriptHomoglyphs[c] {
			s := append([]rune{}, r...)
			s[i] = h
			add(KindScript, string(s))
		}
		if hs := scriptHomoglyphs[c]; len(hs) > 0 {
			all[i] = hs[0]
		}
	}
	add(KindScript, string(all))
	if a := unaccented(label); a != label {
		add(KindASCII, a)
	}
	for i, c := range r {
		if c >= 0x80 {
			continue
		}
		for bit := 0; bit < 7; bit++ {
			f := c ^ (1 << bit)
			if (f >= 'a' && f <= 'z') || (f >= '0' && f <= '9') || f == '-' {
				s := append([]rune{}, r...)
				s[i] = f
				add(KindBitsquatting, string(s))
			}
		}
	}
	for i := 1; i < len(r); i++ {
		add(KindHyphenation, string(r[:i])+"-"+string(r[i:]))
	}
	tlds := append([]string{}, otherTLDs...)
	if i := strings.LastIndex(suffix, "."); i >= 0 {
		tlds = append(tlds, suffix[i+1:]) // client.uk for client.co.uk
	}
	for _, t := range tlds {
		name := head + ascii + "." + t
		if t == suffix || seen[name] {
			continue
		}
		seen[name] = true
		v := Variant{Name: name, Kind: KindTLD}
		if label != ascii {
			v.Unicode = head + label + "." + t
		}
		out = append(out, v)
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Kind != out[j].Kind {
			return kindOrder[out[i].Kind] < kindOrder[out[j].Kind]
		}
		return out[i].Name < out[j].Name
	})
	return out, nil
}

// encodeLabel returns a label as DNS knows it: an ASCII label as it is, an
// internationalized one in punycode. ok is false for a label DNS or IDNA
// does not allow.
func encodeLabel(l string) (string, bool) {
	ascii := true
	for i := 0; i < len(l); i++ {
		if l[i] >= 0x80 {
			ascii = false
			break
		}
	}
	if ascii {
		return l, validLabel(l)
	}
	enc, err := idna.Lookup.ToASCII(l)
	if err != nil || strings.Contains(enc, ".") || !strings.HasPrefix(enc, "xn--") || !validLabel(enc) {
		return "", false
	}
	return enc, true
}

// unaccented removes the accents of a label: bücher becomes bucher.
func unaccented(l string) string {
	var b strings.Builder
	for _, c := range norm.NFD.String(l) {
		if !unicode.Is(unicode.Mn, c) {
			b.WriteRune(c)
		}
	}
	return b.String()
}

func validLabel(l string) bool {
	if len(l) == 0 || len(l) > 63 || l[0] == '-' || l[len(l)-1] == '-' {
		return false
	}
	for _, c := range l {
		if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '-' {
			return false
		}
	}
	return true
}

// NameResolver answers the lookups of Resolve. net.DefaultResolver
// satisfies it.
type NameResolver interface {
	LookupHost(ctx context.Context, host string) ([]string, error)
	LookupMX(ctx context.Context, name string) ([]*net.MX, error)
}

// Registered is a lookalike that resolves.
type Registered struct {
	Variant
	Addresses []string `json:"addresses"`
	MX        []string `json:"mx"`
}

// Resolve looks every variant up in DNS (addresses and MX) and returns the
// ones that exist. It sends DNS queries only: no request reaches the
// lookalike sites. A lookup error other than "no such host" is returned as
// a note.
func Resolve(ctx context.Context, vs []Variant, r NameResolver) ([]Registered, []string) {
	if r == nil {
		r = net.DefaultResolver
	}
	var out []Registered
	var notes []string
	failed := 0
	for _, v := range vs {
		if ctx.Err() != nil {
			notes = append(notes, "Stopped before every lookalike was looked up.")
			break
		}
		qctx, cancel := context.WithTimeout(ctx, 5*time.Second)
		addrs, aerr := r.LookupHost(qctx, v.Name)
		mxs, merr := r.LookupMX(qctx, v.Name)
		cancel()
		if hardErr(aerr) && hardErr(merr) {
			failed++
			continue
		}
		reg := Registered{Variant: v, Addresses: []string{}, MX: []string{}}
		if aerr == nil {
			reg.Addresses = append(reg.Addresses, addrs...)
			sort.Strings(reg.Addresses)
		}
		if merr == nil {
			for _, m := range mxs {
				reg.MX = append(reg.MX, strings.TrimSuffix(strings.ToLower(m.Host), "."))
			}
			sort.Strings(reg.MX)
		}
		switch {
		case len(reg.Addresses) > 0 || len(reg.MX) > 0:
			out = append(out, reg)
		case hardErr(aerr) || hardErr(merr):
			// One lookup said "no such name" and the other failed: the
			// name may still exist, so it is counted, not dropped (#328).
			failed++
		}
	}
	if failed > 0 {
		notes = append(notes, fmt.Sprintf("%d lookalike(s) could not be looked up because DNS failed; they are left out.", failed))
	}
	return out, notes
}

// hardErr is an error other than "no such name".
func hardErr(err error) bool {
	if err == nil {
		return false
	}
	var dnsErr *net.DNSError
	return !errors.As(err, &dnsErr) || !dnsErr.IsNotFound
}
