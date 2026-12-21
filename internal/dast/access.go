package dast

import (
	"fmt"
	"net/http"
	"strings"
	"unicode"

	"github.com/TMHSDigital/spackle/internal/seed"
)

const (
	// maxAccessURLs bounds how many pages of one identity are replayed as
	// each other identity. The replays share the request cap with the
	// crawl and the probes.
	maxAccessURLs = 30
	// accessSimilar is how alike two responses must be to count as the
	// same page: equal but for a token, a timestamp or a greeting.
	accessSimilar = 0.9
	// accessMinBody is the shortest response worth comparing. An empty
	// body, or "ok", is the same for everybody and proves nothing.
	accessMinBody = 16
)

// view is what one identity's crawl found: the GET URLs it was shown.
type view struct {
	who  *session // nil for the anonymous view
	urls map[string]bool
	// order keeps the URLs in the order the crawl found them.
	order []string
}

// collect records the fetched GET targets of a crawl as a view.
func collect(who *session, targets []*target) *view {
	v := &view{who: who, urls: map[string]bool{}}
	for _, t := range targets {
		if t.ep.Method != http.MethodGet || !t.fetched {
			continue
		}
		raw, _, _ := t.request(t.values)
		if !v.urls[raw] {
			v.urls[raw] = true
			v.order = append(v.order, raw)
		}
	}
	return v
}

// crawlAs crawls the target from its start page as another identity (nil
// for nobody) and returns what that identity is shown. Only the crawl
// runs: the probes are sent once, as the first identity. The passive
// checks still read every page, and report into the main scanner.
func (s *scanner) crawlAs(who *session, start string, maxPages int) *view {
	sub := &scanner{ctx: s.ctx, c: s.c, seen: s.seen, known: map[string]bool{}, headersChecked: s.headersChecked, as: who, asSet: true}
	first, ok := sub.fetch(http.MethodGet, start, nil, nil)
	if ok {
		u := first[0].url
		root := newTarget(http.MethodGet, u, nil, "start")
		sub.known[root.key()] = true
		sub.targets = append(sub.targets, root)
		sub.crawl(first, maxPages)
	}
	s.leads = append(s.leads, sub.leads...)
	s.capped = s.capped || sub.capped
	s.failed += sub.failed
	return collect(who, sub.targets)
}

// checkAccess looks for broken access control between the identities of
// the run. The application decides what it shows each user by what it
// links for them, so a page one identity's crawl reached and another's did
// not is a page meant for the first. Each such page is requested again as
// its owner and then as the other identity, and without any login: when
// the other gets the same page, it can read what was shown only to the
// owner. A target that answers the other with a refusal, a login page or
// a different page is working as intended and is not reported.
//
// Only GET requests are replayed, so nothing is changed on the target.
func (s *scanner) checkAccess(start string, maxPages int) {
	sessions := s.c.sessionList()
	if len(sessions) == 0 || !s.usable() {
		return
	}
	// The main crawl ran as the first identity.
	views := []*view{collect(sessions[0], s.targets)}
	for _, other := range sessions[1:] {
		views = append(views, s.crawlAs(other, start, maxPages))
	}
	views = append(views, s.crawlAs(nil, start, maxPages))

	owned := map[string]hop{} // owner name + URL -> the owner's own response
	compared, truncated := 0, 0
	s.reached = map[string][]string{}
	for _, v := range views {
		name := "anonymous"
		if v.who != nil {
			name = v.who.login.Identity.Name
		}
		for _, raw := range v.order {
			s.reached[raw] = append(s.reached[raw], name)
		}
	}
	for _, owner := range views {
		if owner.who == nil {
			continue // nothing is shown only to nobody
		}
		for _, other := range views {
			if other == owner {
				continue
			}
			n := 0
			for _, raw := range owner.order {
				if other.urls[raw] {
					continue // shown to both: not a page of the owner alone
				}
				if n == maxAccessURLs {
					truncated++
					continue
				}
				n++
				if !s.usable() {
					break
				}
				mine, ok := owned[owner.who.name()+" "+raw]
				if !ok {
					hops, fetched := s.fetchAs(owner.who, raw)
					if !fetched {
						continue
					}
					mine = hops[len(hops)-1]
					owned[owner.who.name()+" "+raw] = mine
				}
				if mine.ex.Status != http.StatusOK || len(strings.TrimSpace(string(mine.body))) < accessMinBody {
					continue
				}
				hops, fetched := s.fetchAs(other.who, raw)
				if !fetched {
					continue
				}
				compared++
				theirs := hops[len(hops)-1]
				if theirs.ex.Status == http.StatusOK && theirs.url.Path == mine.url.Path && similarity(mine.body, theirs.body) >= accessSimilar {
					s.accessLead(owner.who, other.who, mine, theirs)
				}
			}
		}
	}
	names := make([]string, 0, len(sessions))
	for _, x := range sessions {
		names = append(names, x.name())
	}
	note := fmt.Sprintf("Access control was checked between the identities %s and a visitor who is not logged in: each one crawled the target, and %d page(s) shown to only one of them were requested again as another. Only GET requests were replayed.", strings.Join(names, ", "), compared)
	if truncated > 0 {
		note += fmt.Sprintf(" %d more such page(s) were not replayed: at most %d are replayed for each pair.", truncated, maxAccessURLs)
	}
	s.notes = append(s.notes, note)
}

// fetchAs sends a GET as who and runs the passive checks on the response.
func (s *scanner) fetchAs(who *session, rawURL string) ([]hop, bool) {
	as, asSet := s.as, s.asSet
	s.as, s.asSet = who, true
	defer func() { s.as, s.asSet = as, asSet }()
	return s.fetch(http.MethodGet, rawURL, nil, nil)
}

// accessLead reports that other received the page shown only to owner.
func (s *scanner) accessLead(owner, other *session, mine, theirs hop) {
	p := mine.url.EscapedPath()
	if mine.url.RawQuery != "" {
		p += "?" + mine.url.RawQuery
	}
	lead := seed.Lead{
		RuleID: "access-other-identity", Class: "broken-access-control", Severity: "high",
		CWE: []string{"CWE-639"}, OWASP: []string{"A01:2021 Broken Access Control"},
		Title:    fmt.Sprintf("%s can read a page shown only to %s: %s", other.name(), owner.name(), show(p, 80)),
		Method:   http.MethodGet,
		Endpoint: mine.url.EscapedPath(),
		Detail: fmt.Sprintf("The application links %s for the identity %s and not for %s. Requested as %s (exchange %s) and as %s (exchange %s), it answered both with status 200 and the same content, so %s can read what belongs to %s by asking for its address. The address is the only thing that kept it apart.",
			show(p, 80), owner.name(), other.name(), owner.name(), mine.ex.ID, other.name(), theirs.ex.ID, other.name(), owner.name()),
		Fix:      "Check on the server, for every request, that the logged-in user owns the record or has a role that may read it, and answer 403 or 404 otherwise. Do not rely on the id in the address being hard to guess or on the page not being linked.",
		Snippet:  oneLine(fmt.Sprintf("GET %s as %s: HTTP %d, %d bytes; as %s: HTTP %d, %d bytes, %d%% the same", show(p, 80), owner.name(), mine.ex.Status, len(mine.body), other.name(), theirs.ex.Status, len(theirs.body), int(similarity(mine.body, theirs.body)*100)), 300),
		Evidence: []string{mine.ex.ID, theirs.ex.ID},
	}
	if other == nil {
		lead.RuleID, lead.CWE = "access-without-login", []string{"CWE-306"}
		lead.Title = fmt.Sprintf("A page shown only to %s can be read without logging in: %s", owner.name(), show(p, 80))
		lead.Detail = fmt.Sprintf("The application links %s for the identity %s and not for a visitor who is not logged in. Requested as %s (exchange %s) and with no session at all (exchange %s), it answered both with status 200 and the same content, so anyone who knows or guesses the address can read it.",
			show(p, 80), owner.name(), owner.name(), mine.ex.ID, theirs.ex.ID)
		lead.Fix = "Require a logged-in session for the page on the server and check that the user may read the record, answering 401, 403 or 404 otherwise."
	}
	s.add(lead.RuleID+"|"+owner.name()+"|"+other.name()+"|"+mine.url.Host+p, lead)
}

// similarity is how much of two response bodies is the same, from 0 to 1:
// the share of their words that both hold, counting repeats. Two equal
// bodies give 1. It is a comparison of content, blind to order, which is
// enough to tell "the same record" from "an error page" and survives a
// timestamp or a token that differs between two responses.
func similarity(a, b []byte) float64 {
	if string(a) == string(b) {
		return 1
	}
	wa, wb := words(a), words(b)
	if len(wa)+len(wb) == 0 {
		return 0
	}
	count := map[string]int{}
	for _, w := range wa {
		count[w]++
	}
	common := 0
	for _, w := range wb {
		if count[w] > 0 {
			count[w]--
			common++
		}
	}
	return 2 * float64(common) / float64(len(wa)+len(wb))
}

func words(b []byte) []string {
	return strings.FieldsFunc(string(b), func(r rune) bool { return !unicode.IsLetter(r) && !unicode.IsDigit(r) })
}

// sessionList returns the logged-in identities in login order.
func (c *Client) sessionList() []*session {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]*session(nil), c.sessions...)
}
