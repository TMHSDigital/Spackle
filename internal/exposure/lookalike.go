package exposure

import (
	"context"
	"errors"
	"fmt"
	"net"
	"sort"
	"strings"
	"time"
)

// Lookalike kinds, in the order they are generated.
const (
	KindOmission      = "omission"      // a letter left out: exmple
	KindRepetition    = "repetition"    // a letter doubled: exxample
	KindTransposition = "transposition" // two neighbouring letters swapped: abc becomes bac
	KindReplacement   = "replacement"   // a letter replaced by a neighbouring key: exanple
	KindHomoglyph     = "homoglyph"     // a letter replaced by one that looks alike: examp1e
	KindBitsquatting  = "bitsquatting"  // one bit of one letter flipped: exampme
	KindHyphenation   = "hyphenation"   // a hyphen inserted: ex-ample
	KindTLD           = "tld"           // the same name under another top-level domain
)

// Variant is one lookalike name.
type Variant struct {
	Name string `json:"name"`
	Kind string `json:"kind"`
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

// otherTLDs are the top-level domains a lookalike may move the name to.
var otherTLDs = []string{"com", "net", "org", "co", "us", "info", "biz", "io", "app", "online"}

// Lookalikes generates the lookalike names of a domain. It changes the
// label left of the last dot (example in example.gov) and keeps the rest;
// for a name under a two-part suffix such as example.co.uk it therefore
// varies "co". The output is deterministic: sorted by kind in the order of
// the Kind constants, then by name, without duplicates and without the
// domain itself.
func Lookalikes(domain string) ([]Variant, error) {
	domain = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(domain)), ".")
	dot := strings.LastIndex(domain, ".")
	if dot <= 0 || dot == len(domain)-1 {
		return nil, fmt.Errorf("%q is not a domain: give a name such as example.gov", domain)
	}
	prefix, rest := domain[:dot], domain[dot:] // rest is ".gov"
	head, label := "", prefix
	if i := strings.LastIndex(prefix, "."); i >= 0 {
		head, label = prefix[:i+1], prefix[i+1:]
	}
	seen := map[string]bool{domain: true}
	var out []Variant
	add := func(kind, l string) {
		if l == "" || !validLabel(l) {
			return
		}
		name := head + l + rest
		if seen[name] {
			return
		}
		seen[name] = true
		out = append(out, Variant{Name: name, Kind: kind})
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
	for i := 0; i < len(label); i++ {
		for bit := 0; bit < 8; bit++ {
			c := label[i] ^ (1 << bit)
			if (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' {
				add(KindBitsquatting, label[:i]+string(c)+label[i+1:])
			}
		}
	}
	for i := 1; i < len(label); i++ {
		add(KindHyphenation, label[:i]+"-"+label[i:])
	}
	tld := rest[1:]
	for _, t := range otherTLDs {
		if t == tld {
			continue
		}
		name := head + label + "." + t
		if !seen[name] {
			seen[name] = true
			out = append(out, Variant{Name: name, Kind: KindTLD})
		}
	}
	order := map[string]int{KindOmission: 0, KindRepetition: 1, KindTransposition: 2, KindReplacement: 3, KindHomoglyph: 4, KindBitsquatting: 5, KindHyphenation: 6, KindTLD: 7}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Kind != out[j].Kind {
			return order[out[i].Kind] < order[out[j].Kind]
		}
		return out[i].Name < out[j].Name
	})
	return out, nil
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
		if len(reg.Addresses) > 0 || len(reg.MX) > 0 {
			out = append(out, reg)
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
