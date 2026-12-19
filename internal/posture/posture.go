// Package posture checks the outside of an organization's domain: its email
// authentication records, its website's transport security and its exposed
// administration pages. Every DNS query is checked against the scope's
// domains before it is sent, and every web request goes through the
// scope-bound client of package dast; each query and answer is recorded as
// evidence.
package posture

import (
	"context"
	"errors"
	"fmt"
	"github.com/TMHSDigital/spackle/internal/textx"
	"net"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"golang.org/x/net/publicsuffix"

	"github.com/TMHSDigital/spackle/internal/authz"
	"github.com/TMHSDigital/spackle/internal/dast"
	"github.com/TMHSDigital/spackle/internal/finding"
	"github.com/TMHSDigital/spackle/internal/seed"
)

// Source is the seeder name of posture leads.
const Source = "posture"

// Resolver answers the DNS queries. net.DefaultResolver satisfies it.
type Resolver interface {
	LookupTXT(ctx context.Context, name string) ([]string, error)
	LookupMX(ctx context.Context, name string) ([]*net.MX, error)
}

// Query is one DNS query and its answer, recorded as evidence.
type Query struct {
	ID     string    `json:"id"` // "D-0001", sequential per run
	Type   string    `json:"type"`
	Name   string    `json:"name"`
	Answer []string  `json:"answer"`
	Error  string    `json:"error,omitempty"`
	At     time.Time `json:"at"`
}

// Options configure Check.
type Options struct {
	Domain string
	// Grant decides which names may be queried. It is the grant the scope
	// gate gave for the domain's https URL.
	Grant *authz.Grant
	// Client sends the web requests within the grant. Nil skips them.
	Client *dast.Client
	// HTTPS and HTTP are the website's addresses; empty means
	// https://<Domain>/ and http://<Domain>/.
	HTTPS, HTTP string
	// Resolver answers DNS queries; nil means net.DefaultResolver.
	Resolver Resolver
	Now      func() time.Time
	// Record stores each query as it is answered.
	Record func(Query) error
}

// Result is what a posture check found.
type Result struct {
	Leads   []seed.Lead
	Queries []Query
	Notes   []string
}

type checker struct {
	ctx   context.Context
	o     Options
	res   Result
	err   error // the first recording error
	nextQ int
}

// Check runs the posture checks of one domain. It returns an error only
// when nothing could be checked or evidence could not be stored; a check
// that fails is a note.
func Check(ctx context.Context, o Options) (Result, error) {
	if o.Grant == nil {
		return Result{}, fmt.Errorf("%w: a posture check needs a grant from the scope gate", authz.ErrNotAuthorized)
	}
	if err := o.Grant.PermitsName(o.Domain); err != nil {
		return Result{}, err
	}
	if o.Resolver == nil {
		o.Resolver = net.DefaultResolver
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	if o.HTTPS == "" {
		o.HTTPS = "https://" + o.Domain + "/"
	}
	if o.HTTP == "" {
		o.HTTP = "http://" + o.Domain + "/"
	}
	c := &checker{ctx: ctx, o: o}
	c.checkEmail()
	if o.Client != nil {
		c.checkWeb()
	} else {
		c.note("The website checks were skipped: no host of the scope was given for them.")
	}
	return c.res, c.err
}

func (c *checker) note(format string, a ...any) {
	c.res.Notes = append(c.res.Notes, fmt.Sprintf(format, a...))
}

// query sends one DNS query, after checking the name against the scope.
func (c *checker) query(typ, name string) Query {
	q := Query{Type: typ, Name: name, Answer: []string{}, At: c.o.Now().UTC()}
	c.nextQ++
	q.ID = fmt.Sprintf("D-%04d", c.nextQ)
	if err := c.o.Grant.PermitsName(name); err != nil {
		// Never reached for the names this package builds; kept so a
		// change that builds a name outside the scope fails closed.
		q.Error = "not sent: " + err.Error()
		c.store(q)
		return q
	}
	ctx, cancel := context.WithTimeout(c.ctx, 10*time.Second)
	defer cancel()
	var err error
	switch typ {
	case "TXT":
		var txt []string
		txt, err = c.o.Resolver.LookupTXT(ctx, name)
		q.Answer = append(q.Answer, txt...)
	case "MX":
		var mx []*net.MX
		mx, err = c.o.Resolver.LookupMX(ctx, name)
		for _, m := range mx {
			q.Answer = append(q.Answer, fmt.Sprintf("%d %s", m.Pref, strings.TrimSuffix(strings.ToLower(m.Host), ".")))
		}
	}
	if err != nil {
		var dnsErr *net.DNSError
		if errors.As(err, &dnsErr) && dnsErr.IsNotFound {
			err = nil // no such record: an empty answer
		} else {
			q.Error = err.Error()
		}
	}
	c.store(q)
	return q
}

func (c *checker) store(q Query) {
	c.res.Queries = append(c.res.Queries, q)
	if c.o.Record != nil && c.err == nil {
		c.err = c.o.Record(q)
	}
}

// lead adds a lead about a DNS name.
func (c *checker) dnsLead(rule, class, severity, title, detail, fix string, q Query) {
	snippet := strings.Join(q.Answer, " | ")
	if snippet == "" {
		snippet = "(no record)"
	}
	l := seed.Lead{Source: Source, RuleID: rule, Class: class, Surface: finding.SurfaceDAST, Severity: severity, Title: title,
		Method: q.Type, Endpoint: q.Name, Detail: detail, Fix: fix, Snippet: q.Type + " " + q.Name + ": " + clip(snippet, 300), Evidence: []string{q.ID}}
	c.res.Leads = append(c.res.Leads, l)
}

// clip bounds s to n bytes without splitting a UTF-8 character.
func clip(s string, n int) string { return textx.Clip(s, n) }

// checkEmail checks SPF, DMARC, MX, MTA-STS and, for the two large hosted
// mail providers, DKIM.
func (c *checker) checkEmail() {
	d := c.o.Domain
	spfQ := c.query("TXT", d)
	if spfQ.Error != "" {
		c.note("The TXT records of %s could not be read (%s), so SPF was not checked.", d, spfQ.Error)
	} else {
		var spf []string
		for _, t := range spfQ.Answer {
			if strings.HasPrefix(strings.ToLower(strings.TrimSpace(t)), "v=spf1") {
				spf = append(spf, t)
			}
		}
		switch {
		case len(spf) == 0:
			c.dnsLead("spf-missing", "email-authentication", "medium", "No SPF record",
				"The domain publishes no SPF record, so receiving mail servers cannot tell which servers may send its email.",
				"Publish a TXT record v=spf1 listing the organization's mail senders and ending in -all (or ~all while you check).", spfQ)
		case len(spf) > 1:
			c.dnsLead("spf-multiple", "email-authentication", "medium", "More than one SPF record",
				"The domain publishes several SPF records. Receivers treat that as an error and ignore SPF for the domain.",
				"Merge them into one v=spf1 record.", spfQ)
		default:
			all := spfAll(spf[0])
			switch all {
			case "+all":
				c.dnsLead("spf-pass-all", "email-authentication", "high", "SPF allows every sender (+all)",
					"The SPF record ends in +all, which tells receivers that any server in the world may send the domain's email.",
					"End the record in -all (or ~all) after listing the real senders.", spfQ)
			case "?all":
				c.dnsLead("spf-neutral-all", "email-authentication", "medium", "SPF makes no statement about other senders (?all)",
					"The SPF record ends in ?all, so mail from servers it does not list is neither accepted nor rejected by SPF.",
					"End the record in -all (or ~all) after listing the real senders.", spfQ)
			case "":
				if !strings.Contains(strings.ToLower(spf[0]), "redirect=") {
					c.dnsLead("spf-no-all", "email-authentication", "low", "SPF record has no all mechanism",
						"The SPF record does not end in an all mechanism, so mail from servers it does not list gets a neutral result.",
						"End the record in -all (or ~all).", spfQ)
				}
			}
		}
	}

	c.checkDMARC()

	mxQ := c.query("MX", d)
	if mxQ.Error != "" {
		c.note("The MX records of %s could not be read (%s), so MTA-STS and DKIM were not checked.", d, mxQ.Error)
		return
	}
	var hosts []string
	nullMX := false
	for _, a := range mxQ.Answer {
		_, h, _ := strings.Cut(a, " ")
		// A null MX ("0 .", RFC 7505) says the domain accepts no mail.
		if h = strings.TrimSuffix(strings.TrimSpace(h), "."); h == "" {
			nullMX = true
			continue
		}
		hosts = append(hosts, h)
	}
	if len(hosts) == 0 {
		if nullMX {
			c.note("%s publishes a null MX record (RFC 7505): it receives no mail, so MTA-STS and DKIM were not checked.", d)
		}
		return
	}
	stsQ := c.query("TXT", "_mta-sts."+d)
	if stsQ.Error == "" && !slices.ContainsFunc(stsQ.Answer, func(t string) bool { return strings.HasPrefix(strings.ToLower(t), "v=stsv1") }) {
		c.dnsLead("mta-sts-missing", "email-authentication", "low", "No MTA-STS policy",
			"The domain receives mail but publishes no MTA-STS policy, so mail sent to it can be downgraded to an unencrypted connection by an attacker on the path.",
			"Publish an MTA-STS policy (a TXT record at _mta-sts."+d+" and the policy file at https://mta-sts."+d+"/.well-known/mta-sts.txt).", stsQ)
	}
	// DKIM keys sit under selectors the sender chooses. For the two large
	// hosted providers the selectors are known, so their absence means
	// the provider's signing is not switched on.
	var selectors []string
	switch {
	case slices.ContainsFunc(hosts, func(h string) bool {
		// .mx.microsoft is Microsoft 365's DNSSEC-signed inbound host.
		return strings.HasSuffix(h, ".mail.protection.outlook.com") || strings.HasSuffix(h, ".mx.microsoft")
	}):
		selectors = []string{"selector1", "selector2"}
	case slices.ContainsFunc(hosts, func(h string) bool {
		return strings.HasSuffix(h, ".google.com") || strings.HasSuffix(h, ".googlemail.com")
	}):
		selectors = []string{"google"}
	}
	if len(selectors) > 0 {
		found := false
		var last Query
		for _, sel := range selectors {
			last = c.query("TXT", sel+"._domainkey."+d)
			if slices.ContainsFunc(last.Answer, dkimKey) {
				found = true
			}
		}
		if !found && last.Error == "" {
			c.dnsLead("dkim-missing", "email-authentication", "medium", "No DKIM key for the domain's mail provider",
				"The domain's mail goes through a hosted provider whose DKIM key is not published under its usual selector ("+strings.Join(selectors, ", ")+"), so outgoing mail is probably not signed for this domain.",
				"Turn on DKIM signing for the domain in the mail provider and publish the keys it gives.", last)
		}
	}
}

// dkimKey reports whether a DKIM record publishes a key: a p= tag with a
// value. An empty p= is how RFC 6376 revokes a key, so it does not count.
func dkimKey(rec string) bool {
	for _, tag := range strings.Split(rec, ";") {
		k, v, ok := strings.Cut(tag, "=")
		if ok && strings.EqualFold(strings.TrimSpace(k), "p") {
			return strings.Join(strings.Fields(v), "") != ""
		}
	}
	return false
}

// spfAll returns the all mechanism that ends an SPF record ("-all", "~all",
// "?all", "+all"), or "".
func spfAll(rec string) string {
	for _, term := range strings.Fields(strings.ToLower(rec)) {
		switch term {
		case "all", "+all":
			return "+all"
		case "-all", "~all", "?all":
			return term
		}
	}
	return ""
}

// dmarcRecords returns the answers of a DMARC query that are DMARC records.
func dmarcRecords(q Query) []string {
	var out []string
	for _, t := range q.Answer {
		if strings.HasPrefix(strings.ToLower(strings.TrimSpace(t)), "v=dmarc1") {
			out = append(out, t)
		}
	}
	return out
}

// checkDMARC checks the DMARC record that receivers apply to the domain:
// its own, or, for a domain below its organizational domain that has none,
// the organizational domain's (RFC 7489 section 6.6.3).
func (c *checker) checkDMARC() {
	d := c.o.Domain
	q := c.query("TXT", "_dmarc."+d)
	if q.Error != "" {
		c.note("The DMARC record of %s could not be read (%s).", d, q.Error)
		return
	}
	recs := dmarcRecords(q)
	org, err := publicsuffix.EffectiveTLDPlusOne(d)
	if err != nil {
		org = d
	}
	if len(recs) == 0 && org != d {
		name := "_dmarc." + org
		if perr := c.o.Grant.PermitsName(name); perr != nil {
			c.note("%s publishes no DMARC record of its own, so receivers apply the record of its organizational domain %s, which the scope's domains do not include; DMARC was not judged.", d, org)
			return
		}
		oq := c.query("TXT", name)
		if oq.Error != "" {
			c.note("%s publishes no DMARC record of its own, and the record of its organizational domain %s could not be read (%s).", d, org, oq.Error)
			return
		}
		if orecs := dmarcRecords(oq); len(orecs) > 0 {
			c.judgeDMARC(oq, orecs, org, true)
			return
		}
	}
	if len(recs) == 0 {
		c.dnsLead("dmarc-missing", "email-authentication", "high", "No DMARC record",
			"The domain publishes no DMARC record, so receivers have no instruction for mail that fails SPF and DKIM, and the domain owner gets no reports of mail sent in its name.",
			"Publish a TXT record at _dmarc."+d+" with v=DMARC1; p=quarantine (or p=reject) and rua=mailto: an address that reads the reports.", q)
		return
	}
	c.judgeDMARC(q, recs, d, org == d)
}

// judgeDMARC judges the DMARC records found by q, published by owner. When
// owner is not the checked domain, it is the checked domain's
// organizational domain and its subdomain policy (sp=, or else p=)
// applies. orgLevel is true when owner is an organizational domain, the
// only place an sp= tag has an effect.
func (c *checker) judgeDMARC(q Query, recs []string, owner string, orgLevel bool) {
	inherited := owner != c.o.Domain
	of := "The DMARC record"
	if inherited {
		of = "The DMARC record of the organizational domain " + owner + ", which receivers apply to " + c.o.Domain + ","
	}
	if len(recs) > 1 {
		c.dnsLead("dmarc-multiple", "email-authentication", "high", "More than one DMARC record",
			owner+" publishes several DMARC records. Receivers treat that as having none and apply no DMARC policy (RFC 7489 section 6.6.3).",
			"Keep one v=DMARC1 record at _dmarc."+owner+".", q)
		return
	}
	tags := dmarcTags(recs[0])
	policy, key := tags["p"], "p"
	if inherited {
		if sp, ok := tags["sp"]; ok {
			policy, key = sp, "sp"
		}
	}
	switch policy {
	case "none", "":
		c.dnsLead("dmarc-policy-none", "email-authentication", "medium", "DMARC policy does nothing ("+key+"=none)",
			of+" asks receivers to take no action on mail that fails authentication, so spoofed mail is still delivered.",
			"Move the policy to "+key+"=quarantine, then "+key+"=reject, once the reports show that all real mail passes.", q)
	case "quarantine", "reject":
		if pct, err := strconv.Atoi(tags["pct"]); err == nil && pct >= 0 && pct < 100 {
			sev := "low"
			if pct == 0 {
				sev = "medium"
			}
			c.dnsLead("dmarc-partial-pct", "email-authentication", sev, fmt.Sprintf("DMARC policy applies to %d%% of failing mail (pct=%d)", pct, pct),
				fmt.Sprintf("%s sets pct=%d, so receivers apply the %s policy to only %d%% of the mail that fails authentication and deliver the rest.", of, pct, policy, pct),
				"Remove the pct tag (or set pct=100) once the reports show that all real mail passes.", q)
		}
		if !inherited && orgLevel && tags["sp"] == "none" {
			c.dnsLead("dmarc-subdomain-none", "email-authentication", "medium", "DMARC leaves subdomains unprotected (sp=none)",
				"The DMARC record sets sp=none, so mail that fails authentication from any subdomain of "+owner+" is delivered, and an attacker can spoof an address such as billing."+owner+".",
				"Remove the sp tag, so subdomains get the p= policy, or set sp=quarantine or sp=reject.", q)
		}
	default:
		c.dnsLead("dmarc-policy-invalid", "email-authentication", "medium", "DMARC policy is not valid ("+key+"="+clip(policy, 40)+")",
			of+" sets "+key+"="+clip(policy, 40)+", which is not none, quarantine or reject. Receivers then apply no policy at all, or at best act as if it were "+key+"=none.",
			"Set "+key+"=quarantine or "+key+"=reject.", q)
	}
	if tags["rua"] == "" {
		c.dnsLead("dmarc-no-reports", "email-authentication", "low", "DMARC record asks for no reports",
			of+" has no rua address, so nobody learns of mail that fails authentication or is sent in the domain's name.",
			"Add rua=mailto:<address> to the DMARC record at _dmarc."+owner+" and read the reports.", q)
	}
}

// dmarcTags parses a DMARC record's tags.
func dmarcTags(rec string) map[string]string {
	out := map[string]string{}
	for _, part := range strings.Split(rec, ";") {
		k, v, ok := strings.Cut(strings.TrimSpace(part), "=")
		if ok {
			out[strings.ToLower(strings.TrimSpace(k))] = strings.ToLower(strings.TrimSpace(v))
		}
	}
	return out
}

// adminPaths are the administration pages of common platforms.
var adminPaths = []string{"/wp-admin/", "/wp-login.php", "/phpmyadmin/", "/admin/", "/administrator/", "/user/login"}

// checkWeb checks the website's plain HTTP redirect and its admin pages.
// The security headers and the rest of the baseline are the dast
// baseline's work, which the engine runs on the same client.
func (c *checker) checkWeb() {
	// The certificate and TLS versions are the dast baseline's checks: it
	// starts from the same HTTPS address on the same client.
	d := c.o.Domain
	hops, err := c.o.Client.DoHops(c.ctx, "GET", c.o.HTTP, nil)
	if len(hops) > 0 && hops[0].Error == "" {
		first := hops[0]
		loc := first.RespHeaders["Location"]
		redirectsToHTTPS := first.Status >= 300 && first.Status < 400 && strings.HasPrefix(strings.ToLower(loc), "https://")
		if !redirectsToHTTPS && first.Status > 0 {
			c.webLead("http-no-redirect", "insecure-transport", "medium", "The website is served over plain HTTP",
				fmt.Sprintf("A request to %s was answered with status %d instead of a redirect to HTTPS, so visitors who type the address get an unencrypted page.", c.o.HTTP, first.Status),
				"Redirect every plain HTTP request to the HTTPS address with status 301, and send Strict-Transport-Security on HTTPS.", first)
		}
	} else if err != nil && len(hops) == 0 {
		c.note("The HTTP check of %s sent nothing: %v", d, err)
	}

	for _, p := range adminPaths {
		if c.o.Client.AtCap() {
			c.note("The request cap was reached before every administration path was checked.")
			return
		}
		hops, _ := c.o.Client.DoHops(c.ctx, "GET", strings.TrimSuffix(c.o.HTTPS, "/")+p, nil)
		if len(hops) == 0 {
			continue
		}
		last := hops[len(hops)-1]
		if last.Status != 200 || !looksLikeLogin(last.RespBody) {
			continue
		}
		u, _ := url.Parse(last.URL)
		path := p
		if u != nil {
			path = u.Path
		}
		c.webLead("admin-exposed", "exposed-admin-interface", "medium", "Administration login reachable from the internet ("+path+")",
			strings.TrimSuffix(c.o.HTTPS, "/")+p+" leads to a login page for administrators that anyone on the internet can reach and try passwords on.",
			"Allow the administration path only from known networks or through a VPN, and require multi-factor authentication for administrators.", last)
	}
}

// looksLikeLogin reports whether a page has a password field.
func looksLikeLogin(body string) bool {
	b := strings.ToLower(body)
	return strings.Contains(b, `type="password"`) || strings.Contains(b, `type='password'`) || strings.Contains(b, "type=password")
}

func (c *checker) webLead(rule, class, severity, title, detail, fix string, ex dast.Exchange) {
	u, _ := url.Parse(ex.URL)
	endpoint := ex.URL
	if u != nil {
		endpoint = u.Scheme + "://" + u.Host + u.Path
	}
	snippet := fmt.Sprintf("%s %s -> %d", ex.Method, ex.URL, ex.Status)
	if ex.TLS != nil {
		snippet += " (" + ex.TLS.Version + ")"
	}
	if ex.Error != "" {
		snippet += ": " + clip(ex.Error, 200)
	}
	var evidence []string
	if ex.ID != "" {
		evidence = []string{ex.ID}
	}
	c.res.Leads = append(c.res.Leads, seed.Lead{Source: Source, RuleID: rule, Class: class, Surface: finding.SurfaceDAST, Severity: severity,
		Title: title, Method: ex.Method, Endpoint: endpoint, Detail: detail, Fix: fix, Snippet: snippet, Evidence: evidence})
}
