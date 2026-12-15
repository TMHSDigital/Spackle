package browser

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"path"
	"regexp"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/TMHSDigital/spackle/internal/dast"
)

// CrawlOptions bound one browser crawl. Every request also counts against
// the client's request cap.
type CrawlOptions struct {
	MaxPages    int           // pages loaded; default 20
	MaxClicks   int           // clicks per page; default 15
	Timeout     time.Duration // the whole crawl; default 3 minutes
	PageTimeout time.Duration // one page load; default 20 seconds
}

func (o CrawlOptions) withDefaults() CrawlOptions {
	if o.MaxPages <= 0 {
		o.MaxPages = 20
	}
	if o.MaxClicks <= 0 {
		o.MaxClicks = 15
	}
	if o.Timeout <= 0 {
		o.Timeout = 3 * time.Minute
	}
	if o.PageTimeout <= 0 {
		o.PageTimeout = 20 * time.Second
	}
	return o
}

// Shot is a screenshot of one rendered page.
type Shot struct {
	URL string // the page as the browser showed it
	PNG []byte
}

// CrawlResult is what a browser crawl found.
type CrawlResult struct {
	Discovered []dast.Discovered
	Shots      []Shot
	Pages      int
	// Blocked lists the distinct URLs the pages tried to reach and the
	// client refused (outside the scope, or past the request cap).
	Blocked []string
	Notes   []string
}

// collectScript reads what the rendered page links to and submits.
const collectScript = `(() => {
  const out = {links: [], forms: [], location: location.href};
  for (const a of document.querySelectorAll("a[href], area[href]")) {
    if (out.links.length >= 500) break;
    out.links.push(a.href);
  }
  for (const f of document.querySelectorAll("form")) {
    if (out.forms.length >= 50) break;
    const fields = [];
    for (const el of f.elements) {
      if (el.name && fields.length < 40) fields.push([el.name, String(el.value || "")]);
    }
    out.forms.push({method: (f.getAttribute("method") || "GET").toUpperCase(), action: f.action || location.href, fields});
  }
  return out;
})()`

// clickSelector picks the elements the crawler may click: tabs, menu
// items, and links that do not name another page (a client-side route
// handler or an in-page toggle). Buttons and form controls are never
// clicked, and an element that names a destructive or session-ending
// action (actionPattern) is left alone. What a click still makes the page
// send is limited by crawler.fetch.
const clickSelector = `[role="tab"], [role="menuitem"], [role="link"]:not(a), a:not([href]), a[href^="#"]`

// actionPattern finds a word that names a destructive or session-ending
// action in an element's label, after normalize. The first group matches
// anywhere (inside an id such as "btn delete user" too); the second only
// as whole words, because "close" or "reset" are also parts of other words.
// The same pattern runs in the page (clickScript) and in Go (actionWord).
const actionPattern = `(logout|logoff|signout|signoff|delete|destroy|remove|revoke|deactivate|unsubscribe|purge|erase|terminate|archive)|(?:^| )(log out|log off|sign out|sign off|close|cancel|reset|disable|wipe)(?: |$)`

var actionRE = regexp.MustCompile(actionPattern)

var (
	camelRE = regexp.MustCompile(`([a-z])([A-Z])`)
	nonWord = regexp.MustCompile(`[^a-z0-9]+`)
)

// normalize turns a label into lower-case words separated by one space:
// "btnDeleteUser" and "log-out" become "btn delete user" and "log out".
func normalize(s string) string {
	s = strings.ToLower(camelRE.ReplaceAllString(s, "$1 $2"))
	return strings.TrimSpace(nonWord.ReplaceAllString(s, " "))
}

// actionWord returns the word in label that names a destructive or
// session-ending action, or "" when there is none.
func actionWord(label string) string {
	m := actionRE.FindStringSubmatch(normalize(label))
	switch {
	case m == nil:
		return ""
	case m[1] != "":
		return m[1]
	}
	return m[2]
}

// clickScript clicks the i-th clickable element that names no destructive
// or session-ending action. It returns how many such elements there are
// (n, -1 when there is no i-th one) and the action word of each element it
// left alone (skipped). The label it reads is the element's text and its
// aria-label, title, id, class, href, name, value, onclick and data-action.
const clickScript = `((i) => {
  const re = new RegExp(%q);
  const norm = s => String(s || "").slice(0, 400).replace(/([a-z])([A-Z])/g, "$1 $2").toLowerCase().replace(/[^a-z0-9]+/g, " ").trim();
  const safe = [], skipped = [];
  for (const el of document.querySelectorAll(%q)) {
    const label = [el.innerText || el.textContent, ...["aria-label", "title", "id", "class", "href", "name", "value", "onclick", "data-action"].map(a => el.getAttribute(a))].map(norm).join(" ");
    const m = label.match(re);
    if (m) skipped.push(m[1] || m[2]); else safe.push(el);
  }
  if (i >= safe.length) return {n: -1, skipped};
  safe[i].click();
  return {n: safe.length, skipped};
})(%d)`

type clicked struct {
	N       int      `json:"n"`
	Skipped []string `json:"skipped"`
}

type collected struct {
	Links    []string `json:"links"`
	Location string   `json:"location"`
	Forms    []struct {
		Method string     `json:"method"`
		Action string     `json:"action"`
		Fields [][]string `json:"fields"`
	} `json:"forms"`
}

// crawler is the state of one crawl.
type crawler struct {
	c      *dast.Client
	p      *Page
	opts   CrawlOptions
	res    CrawlResult
	queue  []string
	queued map[string]bool
	found  map[string]bool

	// clicking is set while the crawler clicks a page's elements: what
	// the page requests then was caused by a click.
	clicking atomic.Bool
	// skippedClicks counts the elements left alone for the action they
	// name; skippedWords holds those action words.
	skippedClicks int
	skippedWords  map[string]bool

	mu sync.Mutex
	// held are the requests crawler.fetch did not send although the
	// scope allows them, by method and URL.
	held map[string]holdReason
}

// holdReason says why crawler.fetch did not send a request.
type holdReason int

const (
	// heldUnsafe is a DELETE, or another state-changing request a click
	// made.
	heldUnsafe holdReason = iota + 1
	// heldAction is a request a click made to a URL that looks like it
	// ends the session or deletes something (actionURL).
	heldAction
)

// fetch wraps the client's fetcher. The crawl discovers; it does not act.
// A DELETE is never sent, and while the crawler clicks, a state-changing
// request and a request to a URL that looks like it ends the session or
// deletes something are not sent either. The page sees them blocked. A
// request the scope refuses anyway goes to next, which refuses it.
func (cr *crawler) fetch(next Fetcher) Fetcher {
	return func(ctx context.Context, r Request) (Response, error) {
		var why holdReason
		switch {
		case !cr.c.InScope(r.URL, r.Method):
		case r.Method == http.MethodDelete:
			why = heldUnsafe
		case r.ResourceType == "Document" && actionURL(parsed(r.URL)):
			// The crawler never loads such a page itself, so a page that
			// navigates there was sent by a click (or a script or a
			// redirect), however late it starts.
			why = heldAction
		case !cr.clicking.Load():
		case r.Method != http.MethodGet && r.Method != http.MethodHead && r.Method != http.MethodOptions:
			why = heldUnsafe
		case actionURL(parsed(r.URL)):
			why = heldAction
		}
		if why == 0 {
			return next(ctx, r)
		}
		cr.mu.Lock()
		cr.held[r.Method+" "+r.URL] = why
		cr.mu.Unlock()
		return Response{}, ErrBlocked
	}
}

// Crawl loads start in the browser and follows what the rendered pages
// show: in-scope links, client-side route changes after clicking tabs and
// menus, forms, and every request the pages' scripts make. Every request
// goes through c, so it is scope-checked, capped and recorded.
func Crawl(ctx context.Context, b *Browser, c *dast.Client, start *url.URL, opts CrawlOptions) (CrawlResult, error) {
	opts = opts.withDefaults()
	ctx, cancel := context.WithTimeout(ctx, opts.Timeout)
	defer cancel()
	cr := &crawler{c: c, opts: opts, queued: map[string]bool{}, found: map[string]bool{}, skippedWords: map[string]bool{}, held: map[string]holdReason{}}
	p, err := b.NewPage(ctx, cr.fetch(ClientFetcher(c)))
	if err != nil {
		return CrawlResult{}, err
	}
	cr.p = p
	cr.enqueue(start.String())
	for len(cr.queue) > 0 && ctx.Err() == nil && !c.AtCap() {
		if cr.res.Pages >= opts.MaxPages {
			cr.res.Notes = append(cr.res.Notes, fmt.Sprintf("The browser crawl stopped at %d pages with %d more not loaded.", opts.MaxPages, len(cr.queue)))
			break
		}
		next := cr.queue[0]
		cr.queue = cr.queue[1:]
		cr.visit(ctx, next)
	}
	p.Close()
	if ctx.Err() != nil {
		cr.res.Notes = append(cr.res.Notes, fmt.Sprintf("The browser crawl stopped at its %s time limit.", opts.Timeout))
	}
	for _, r := range p.Requests() {
		cr.addRequest(r)
	}
	seen := map[string]bool{}
	unsafe := 0
	heldUnsafeN := 0
	var heldURLs []string
	cr.mu.Lock()
	held := cr.held
	cr.mu.Unlock()
	for _, r := range p.Blocked() {
		key := r.Method + " " + r.URL
		switch held[key] {
		case heldUnsafe:
			// Not sent, but the endpoint is recorded: the probes decide
			// what to send to it, under the scope's rules.
			if !seen[key] {
				seen[key] = true
				heldUnsafeN++
				cr.addRequest(r)
			}
			continue
		case heldAction:
			if !seen[key] {
				seen[key] = true
				heldURLs = append(heldURLs, clip(r.URL))
			}
			continue
		}
		if r.Method != http.MethodGet && r.Method != http.MethodHead && cr.c.InScope(r.URL, http.MethodGet) {
			// In scope, refused only for its method: the endpoint is
			// recorded, and the probes send to it only when the scope
			// allows unsafe methods.
			if key := r.Method + " " + r.URL; !seen[key] {
				seen[key] = true
				unsafe++
				cr.addRequest(r)
			}
			continue
		}
		if !seen[r.URL] {
			seen[r.URL] = true
			cr.res.Blocked = append(cr.res.Blocked, r.URL)
		}
	}
	if cr.skippedClicks > 0 {
		words := make([]string, 0, len(cr.skippedWords))
		for w := range cr.skippedWords {
			words = append(words, w)
		}
		sort.Strings(words)
		cr.res.Notes = append(cr.res.Notes, fmt.Sprintf("The browser crawl did not click %d element(s) whose text or attributes name a destructive or session-ending action (%s).", cr.skippedClicks, strings.Join(words, ", ")))
	}
	if heldUnsafeN > 0 {
		cr.res.Notes = append(cr.res.Notes, fmt.Sprintf("The browser crawl did not send %d state-changing request(s) that a click made or that used DELETE, although the scope allows unsafe methods; their endpoints were recorded.", heldUnsafeN))
	}
	if len(heldURLs) > 0 {
		cr.res.Notes = append(cr.res.Notes, fmt.Sprintf("The browser crawl did not send %d request(s) that a click or a page navigation made to a URL that looks like it ends the session or deletes something: %s.", len(heldURLs), strings.Join(heldURLs, ", ")))
	}
	if unsafe > 0 {
		cr.res.Notes = append(cr.res.Notes, fmt.Sprintf("The pages made %d state-changing request(s) that were not sent, because the scope allows safe methods only; their endpoints were recorded.", unsafe))
	}
	if n := len(cr.res.Blocked); n > 0 {
		cr.res.Notes = append(cr.res.Notes, fmt.Sprintf("The pages tried to reach %d URL(s) outside the scope or past the request cap; the browser was not allowed to send them.", n))
	}
	return cr.res, nil
}

// visit loads one page, screenshots it, reads its links and forms, and
// clicks its tabs and menus.
func (cr *crawler) visit(ctx context.Context, rawURL string) {
	if err := cr.p.Navigate(ctx, rawURL, cr.opts.PageTimeout); err != nil {
		cr.res.Notes = append(cr.res.Notes, "The browser could not load "+clip(rawURL)+": "+clip(err.Error()))
		return
	}
	cr.res.Pages++
	page := cr.read(ctx)
	if png, err := cr.p.Screenshot(ctx); err == nil {
		shotURL := page.Location
		if shotURL == "" {
			shotURL = rawURL
		}
		cr.res.Shots = append(cr.res.Shots, Shot{URL: shotURL, PNG: png})
	}
	defer cr.clicking.Store(false)
	for i := 0; i < cr.opts.MaxClicks && ctx.Err() == nil && !cr.c.AtCap(); i++ {
		var got clicked
		cr.clicking.Store(true)
		if err := cr.p.Eval(ctx, fmt.Sprintf(clickScript, actionPattern, clickSelector, i), &got); err != nil {
			break
		}
		if i == 0 {
			cr.skippedClicks += len(got.Skipped)
			for _, w := range got.Skipped {
				cr.skippedWords[w] = true
			}
		}
		if got.N < 0 {
			break
		}
		cr.p.touch()
		_ = cr.p.Settle(ctx, 300*time.Millisecond)
		cr.clicking.Store(false)
		after := cr.read(ctx)
		if after.Location != "" && after.Location != page.Location {
			// The click changed the route (or loaded another page): go back
			// to the page to try the next element.
			if err := cr.p.Navigate(ctx, rawURL, cr.opts.PageTimeout); err != nil {
				break
			}
		}
	}
}

// read collects the rendered page's links and forms, queues the links and
// records the forms and the current location.
func (cr *crawler) read(ctx context.Context) collected {
	var got collected
	if err := cr.p.Eval(ctx, collectScript, &got); err != nil {
		return got
	}
	if got.Location != "" {
		cr.enqueue(got.Location)
		cr.addGET(got.Location)
	}
	for _, l := range got.Links {
		cr.enqueue(l)
		cr.addGET(l)
	}
	for _, f := range got.Forms {
		u, err := url.Parse(f.Action)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") {
			continue
		}
		method := http.MethodGet
		if f.Method == http.MethodPost {
			method = http.MethodPost
		}
		values := url.Values{}
		for _, kv := range f.Fields {
			if len(kv) == 2 {
				values.Add(kv[0], kv[1])
			}
		}
		if method == http.MethodGet {
			q := u.Query()
			for k, v := range values {
				q[k] = v
			}
			u.RawQuery = q.Encode()
			cr.add(dast.Discovered{Method: method, URL: u})
			continue
		}
		cr.add(dast.Discovered{Method: method, URL: u, Values: values})
	}
	return got
}

// enqueue adds an in-scope page URL to the crawl.
func (cr *crawler) enqueue(raw string) {
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") {
		return
	}
	u.Fragment, u.RawFragment = "", ""
	key := u.String()
	if cr.queued[key] || skipPage(u) || !cr.c.InScope(key, http.MethodGet) {
		return
	}
	cr.queued[key] = true
	cr.queue = append(cr.queue, key)
}

// addGET records an in-scope page or route as a GET endpoint.
func (cr *crawler) addGET(raw string) {
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || skipPage(u) {
		return
	}
	cr.add(dast.Discovered{Method: http.MethodGet, URL: u})
}

// addRequest records a request a page's script made (or a page load) as
// an endpoint. Static assets are left out.
func (cr *crawler) addRequest(r Request) {
	switch r.ResourceType {
	case "Document", "XHR", "Fetch", "":
	default:
		return
	}
	u, err := url.Parse(r.URL)
	if err != nil || staticPath(u.Path) {
		return
	}
	d := dast.Discovered{Method: r.Method, URL: u}
	if r.Method != http.MethodGet && len(r.Body) > 0 {
		ct := strings.ToLower(r.Headers["Content-Type"] + r.Headers["content-type"])
		switch {
		case strings.Contains(ct, "json"):
			var obj map[string]any
			if json.Unmarshal(r.Body, &obj) == nil {
				d.JSON = true
				d.Values = url.Values{}
				for k, v := range obj {
					d.Values.Set(k, jsonValue(v))
				}
			}
		case strings.Contains(ct, "x-www-form-urlencoded"):
			if v, perr := url.ParseQuery(string(r.Body)); perr == nil {
				d.Values = v
			}
		}
	}
	cr.add(d)
}

// add records an endpoint once, by method, path and parameter names.
func (cr *crawler) add(d dast.Discovered) {
	u := *d.URL
	u.Fragment, u.RawFragment = "", ""
	d.URL = &u
	names := []string{}
	for k := range u.Query() {
		names = append(names, k)
	}
	for k := range d.Values {
		names = append(names, k)
	}
	sort.Strings(names)
	key := d.Method + " " + u.Scheme + "://" + u.Host + u.Path + " " + strings.Join(names, "&")
	if cr.found[key] {
		return
	}
	cr.found[key] = true
	cr.res.Discovered = append(cr.res.Discovered, d)
}

// jsonValue is a JSON value as the string a probe replaces.
func jsonValue(v any) string {
	switch x := v.(type) {
	case string:
		return x
	case nil:
		return ""
	}
	b, _ := json.Marshal(v)
	return string(b)
}

// skipPage reports pages the crawler does not load: static files, and
// links that look like they end the session or delete something.
func skipPage(u *url.URL) bool {
	return staticPath(u.Path) || actionURL(u)
}

// parsed is rawURL parsed, or nil.
func parsed(rawURL string) *url.URL {
	u, err := url.Parse(rawURL)
	if err != nil {
		return nil
	}
	return u
}

// actionURL reports a URL whose path or query looks like it ends the
// session or deletes something. A nil URL does not.
func actionURL(u *url.URL) bool {
	if u == nil {
		return false
	}
	low := strings.ToLower(u.Path + "?" + u.RawQuery)
	for _, w := range []string{"logout", "log-out", "signout", "sign-out", "logoff", "delete", "remove", "destroy"} {
		if strings.Contains(low, w) {
			return true
		}
	}
	return false
}

var staticExt = map[string]bool{
	".js": true, ".mjs": true, ".css": true, ".map": true, ".png": true, ".jpg": true, ".jpeg": true, ".gif": true,
	".svg": true, ".ico": true, ".webp": true, ".woff": true, ".woff2": true, ".ttf": true, ".eot": true,
	".mp4": true, ".webm": true, ".mp3": true, ".pdf": true, ".zip": true,
}

func staticPath(p string) bool { return staticExt[strings.ToLower(path.Ext(p))] }

func clip(s string) string {
	if len(s) > 200 {
		return s[:200] + "..."
	}
	return s
}
