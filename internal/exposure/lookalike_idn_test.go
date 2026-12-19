package exposure

import (
	"slices"
	"strings"
	"testing"
)

func byName(vs []Variant) map[string]Variant {
	out := map[string]Variant{}
	for _, v := range vs {
		out[v.Name] = v
	}
	return out
}

// Under a two-part public suffix the organization's label is varied, not
// the suffix's, and the tld kind replaces the whole suffix.
func TestLookalikesUnderATwoPartSuffix(t *testing.T) {
	vs, err := Lookalikes("client.co.uk")
	if err != nil {
		t.Fatal(err)
	}
	got := byName(vs)
	for name, kind := range map[string]string{
		"clent.co.uk": KindOmission, "cliient.co.uk": KindRepetition, "client.com": KindTLD, "client.uk": KindTLD,
	} {
		if got[name].Kind != kind {
			t.Errorf("%s: kind %q, want %q", name, got[name].Kind, kind)
		}
	}
	for _, v := range vs {
		if v.Kind != KindTLD && !strings.HasSuffix(v.Name, ".co.uk") {
			t.Errorf("%s (%s) changed the suffix", v.Name, v.Kind)
		}
		if strings.HasPrefix(v.Name, "client.") && v.Kind != KindTLD {
			t.Errorf("%s (%s) varied the suffix, not the name", v.Name, v.Kind)
		}
	}
	sub, err := Lookalikes("mail.client.co.uk")
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := byName(sub)["mail.clent.co.uk"]; !ok {
		t.Error("a subdomain keeps its head and varies the organization's label")
	}
	for _, d := range []string{"co.uk", "github.io"} {
		if _, err := Lookalikes(d); err == nil || !strings.Contains(err.Error(), "public suffix") {
			t.Errorf("%s: err = %v, want a public suffix error", d, err)
		}
	}
}

// An internationalized name is varied in its Unicode form, every variant
// is valid punycode or ASCII, and the unaccented form is a variant.
func TestLookalikesOfAnInternationalizedName(t *testing.T) {
	vs, err := Lookalikes("xn--bcher-kva.de")
	if err != nil {
		t.Fatal(err)
	}
	uni, err := Lookalikes("bücher.de")
	if err != nil || !slices.Equal(vs, uni) {
		t.Errorf("the Unicode and punycode forms give different lists (%v)", err)
	}
	got := byName(vs)
	if got["bucher.de"].Kind != KindASCII {
		t.Errorf("bucher.de: kind %q, want %q", got["bucher.de"].Kind, KindASCII)
	}
	if v := got["xn--bcher-kva.com"]; v.Kind != KindTLD || v.Unicode != "bücher.com" {
		t.Errorf("xn--bcher-kva.com: %+v, want a tld variant shown as bücher.com", v)
	}
	if _, ok := got["bcher.de"]; !ok {
		t.Error("leaving out ü gives no omission")
	}
	for _, v := range vs {
		label, _, _ := strings.Cut(v.Name, ".")
		if strings.HasPrefix(label, "xn--") != (v.Unicode != "") {
			t.Errorf("%s: unicode %q", v.Name, v.Unicode)
		}
		if strings.HasPrefix(v.Name, "n--") || strings.HasPrefix(v.Name, "x--") || strings.HasPrefix(v.Name, "xn-b") {
			t.Errorf("%s varies the punycode, not the name", v.Name)
		}
		if !validLabel(label) {
			t.Errorf("%s is not a valid DNS label", v.Name)
		}
	}
}

// Latin letters are replaced by the Cyrillic and Greek letters that look
// the same, one at a time and all at once, and the result is punycode.
func TestScriptHomoglyphs(t *testing.T) {
	vs, err := Lookalikes("example.gov")
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]bool{
		"\u0435xample.gov":                     false, // Cyrillic e
		"exam\u0440le.gov":                     false, // Cyrillic er
		"\u0435\u0445\u0430m\u0440l\u0435.gov": false, // every letter that has a Cyrillic lookalike
	}
	for _, v := range vs {
		if v.Kind != KindScript {
			continue
		}
		if !strings.HasPrefix(v.Name, "xn--") {
			t.Errorf("%s is not punycode", v.Name)
		}
		if _, ok := want[v.Unicode]; ok {
			want[v.Unicode] = true
		}
	}
	for u, found := range want {
		if !found {
			t.Errorf("no script homoglyph shown as %s", u)
		}
	}
}
