package posture

import (
	"context"
	"net"
	"slices"
	"strings"
	"testing"
)

// failingMX answers TXT from a table and fails every MX lookup the way a
// timeout does.
type failingMX struct{ fakeDNS }

func (f *failingMX) LookupMX(context.Context, string) ([]*net.MX, error) {
	return nil, &net.DNSError{Err: "i/o timeout", Name: "example.test", IsTimeout: true}
}

// The mail checks that depend on MX: a null MX is a domain that takes no
// mail, a failed MX lookup is noted rather than read as clean, Microsoft
// 365's .mx.microsoft hosts are recognized, and a revoked DKIM key (p=
// with no value) is not a key.
func TestMXDependentChecks(t *testing.T) {
	good := map[string][]string{"example.test": {"v=spf1 -all"}, "_dmarc.example.test": {"v=DMARC1; p=reject; rua=mailto:d@example.test"}}
	with := func(extra map[string][]string) map[string][]string {
		out := map[string][]string{}
		for k, v := range good {
			out[k] = v
		}
		for k, v := range extra {
			out[k] = v
		}
		return out
	}
	for name, tc := range map[string]struct {
		dns   Resolver
		want  []string
		note  string
		asked string
	}{
		"null MX": {
			dns:  &fakeDNS{txt: good, mx: map[string][]*net.MX{"example.test": {{Host: ".", Pref: 0}}}},
			note: "null MX record",
		},
		"MX lookup fails": {
			dns:  &failingMX{fakeDNS{txt: good}},
			note: "MX records of example.test could not be read",
		},
		"microsoft 365 DNSSEC inbound, no DKIM": {
			dns:   &fakeDNS{txt: with(map[string][]string{"_mta-sts.example.test": {"v=STSv1; id=1"}}), mx: map[string][]*net.MX{"example.test": {{Host: "example-test.l-v1.mx.microsoft.", Pref: 0}}}},
			want:  []string{"dkim-missing"},
			asked: "TXT selector1._domainkey.example.test",
		},
		"revoked google DKIM key": {
			dns: &fakeDNS{txt: with(map[string][]string{"_mta-sts.example.test": {"v=STSv1; id=1"}, "google._domainkey.example.test": {"v=DKIM1; k=rsa; p="}}),
				mx: map[string][]*net.MX{"example.test": {{Host: "aspmx.l.google.com.", Pref: 1}}}},
			want: []string{"dkim-missing"},
		},
		"google DKIM key": {
			dns: &fakeDNS{txt: with(map[string][]string{"_mta-sts.example.test": {"v=STSv1; id=1"}, "google._domainkey.example.test": {"v=DKIM1; k=rsa; p=MIIBIjAN"}}),
				mx: map[string][]*net.MX{"example.test": {{Host: "aspmx.l.google.com.", Pref: 1}}}},
		},
	} {
		t.Run(name, func(t *testing.T) {
			res, err := Check(context.Background(), Options{Domain: "example.test", Grant: grantFor(t, `domains = ["example.test"]`), Resolver: tc.dns})
			if err != nil {
				t.Fatal(err)
			}
			if got := rules(res); !slices.Equal(got, tc.want) {
				t.Errorf("rules = %v, want %v", got, tc.want)
			}
			if tc.note != "" && !slices.ContainsFunc(res.Notes, func(n string) bool { return strings.Contains(n, tc.note) }) {
				t.Errorf("notes = %q, want one with %q", res.Notes, tc.note)
			}
			if tc.asked != "" {
				var asked []string
				for _, q := range res.Queries {
					asked = append(asked, q.Type+" "+q.Name)
				}
				if !slices.Contains(asked, tc.asked) {
					t.Errorf("queries = %v, want %s", asked, tc.asked)
				}
			}
		})
	}
}

func TestDKIMKey(t *testing.T) {
	for rec, want := range map[string]bool{
		"v=DKIM1; k=rsa; p=MIIBIjAN":  true,
		"v=DKIM1; k=rsa; p=MIIB IjAN": true,
		"v=DKIM1; k=rsa; p=":          false,
		"v=DKIM1; k=rsa; p= ;":        false,
		"v=DKIM1; k=rsa":              false,
		"v=DKIM1; P=abc":              true,
	} {
		if got := dkimKey(rec); got != want {
			t.Errorf("dkimKey(%q) = %v, want %v", rec, got, want)
		}
	}
}
