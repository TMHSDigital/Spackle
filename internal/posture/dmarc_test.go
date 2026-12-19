package posture

import (
	"context"
	"slices"
	"strings"
	"testing"
)

// The DMARC record is judged the way a receiver applies it: several
// records, an invalid policy, pct below 100 and sp=none are leads, and a
// subdomain without a record of its own is judged by its organizational
// domain's record, when the scope permits querying it.
func TestDMARCRecords(t *testing.T) {
	const spf = "v=spf1 -all"
	const good = "v=DMARC1; p=reject; rua=mailto:d@example.test"
	for name, tc := range map[string]struct {
		domain, scope string
		txt           map[string][]string
		want          []string
		note          string // a note that must be present
		notAsked      string // a name that must not be queried
	}{
		"one good record": {
			txt: map[string][]string{"_dmarc.example.test": {good}},
		},
		"two records": {
			txt:  map[string][]string{"_dmarc.example.test": {good, "v=DMARC1; p=none"}},
			want: []string{"dmarc-multiple"},
		},
		"pct=0": {
			txt:  map[string][]string{"_dmarc.example.test": {good + "; pct=0"}},
			want: []string{"dmarc-partial-pct"},
		},
		"pct=50": {
			txt:  map[string][]string{"_dmarc.example.test": {good + "; pct=50"}},
			want: []string{"dmarc-partial-pct"},
		},
		"pct=100": {
			txt: map[string][]string{"_dmarc.example.test": {good + "; pct=100"}},
		},
		"sp=none": {
			txt:  map[string][]string{"_dmarc.example.test": {good + "; sp=none"}},
			want: []string{"dmarc-subdomain-none"},
		},
		"misspelled p": {
			txt:  map[string][]string{"_dmarc.example.test": {"v=DMARC1; p=rejct; rua=mailto:d@example.test"}},
			want: []string{"dmarc-policy-invalid"},
		},
		"subdomain covered by the organizational domain": {
			domain: "mail.example.test",
			txt:    map[string][]string{"_dmarc.example.test": {good}},
		},
		"subdomain under sp=none": {
			domain: "mail.example.test",
			txt:    map[string][]string{"_dmarc.example.test": {good + "; sp=none"}},
			want:   []string{"dmarc-policy-none"},
		},
		"subdomain under sp=reject and p=none": {
			domain: "mail.example.test",
			txt:    map[string][]string{"_dmarc.example.test": {"v=DMARC1; p=none; sp=reject; rua=mailto:d@example.test"}},
		},
		"subdomain with a record of its own": {
			domain:   "mail.example.test",
			txt:      map[string][]string{"_dmarc.mail.example.test": {"v=DMARC1; p=none; rua=mailto:d@example.test"}, "_dmarc.example.test": {good}},
			want:     []string{"dmarc-policy-none"},
			notAsked: "_dmarc.example.test",
		},
		"subdomain and organizational domain without a record": {
			domain: "mail.example.test",
			want:   []string{"dmarc-missing"},
		},
		"organizational domain outside the scope": {
			domain:   "mail.example.test",
			scope:    `domains = ["mail.example.test"]`,
			txt:      map[string][]string{"_dmarc.example.test": {good}},
			note:     "organizational domain example.test, which the scope's domains do not include",
			notAsked: "_dmarc.example.test",
		},
		"two-part public suffix": {
			domain: "mail.client.co.uk",
			scope:  `domains = ["client.co.uk"]`,
			txt:    map[string][]string{"_dmarc.client.co.uk": {good}},
		},
		"registrable domain under a two-part suffix is not a subdomain": {
			domain:   "client.co.uk",
			scope:    `domains = ["client.co.uk"]`,
			want:     []string{"dmarc-missing"},
			notAsked: "_dmarc.co.uk",
		},
	} {
		t.Run(name, func(t *testing.T) {
			domain, scope := tc.domain, tc.scope
			if domain == "" {
				domain = "example.test"
			}
			if scope == "" {
				scope = `domains = ["example.test"]`
			}
			txt := map[string][]string{domain: {spf}}
			for k, v := range tc.txt {
				txt[k] = v
			}
			dns := &fakeDNS{txt: txt}
			res, err := Check(context.Background(), Options{Domain: domain, Grant: grantFor(t, scope), Resolver: dns})
			if err != nil {
				t.Fatal(err)
			}
			if got := rules(res); !slices.Equal(got, tc.want) {
				t.Errorf("rules = %v, want %v", got, tc.want)
			}
			if tc.note != "" && !slices.ContainsFunc(res.Notes, func(n string) bool { return strings.Contains(n, tc.note) }) {
				t.Errorf("notes = %q, want one containing %q", res.Notes, tc.note)
			}
			if tc.notAsked != "" && slices.Contains(dns.asked, "TXT "+tc.notAsked) {
				t.Errorf("queried %s: %v", tc.notAsked, dns.asked)
			}
			for _, q := range res.Queries {
				if strings.HasPrefix(q.Error, "not sent") {
					t.Errorf("query %s %s was refused by the scope: the check must not build it", q.Type, q.Name)
				}
			}
		})
	}
}
