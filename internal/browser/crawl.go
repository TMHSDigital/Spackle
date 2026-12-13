package browser

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"path"
	"sort"
	"strings"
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

// clickSelector picks the elements the crawler clicks: tabs, menu items,
// and links that do not name another page (a client-side route handler or
// an in-page toggle). Buttons and form controls are never clicked, so the
// crawl submits nothing.
const clickSelector = `[role="tab"], [role="menuitem"], [role="link"]:not(a), a:not([href]), a[href^="#"]`

// clickScript clicks the i-th clickable element and returns how many
// there are, or -1 when there is no i-th one.
const clickScript = `((i) => {
  const els = [...document.querySelectorAll(%q)];
  if (i >= els.length) return -1;
  els[i].click();
  return els.length;
})(%d)`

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
}

// Crawl loads start in the browser and follows what the rendered pages
// show: in-scope links, client-side route changes after clicking tabs and
// menus, forms, and every request the pages' scripts make. Every request
// goes through c, so it is scope-checked, capped and recorded.
func Crawl(ctx context.Context, b *Browser, c *dast.Client, start *url.URL, opts CrawlOptions) (CrawlResult, error) {
	opts = opts.withDefaults()
	ctx, cancel := context.WithTimeout(ctx, opts.Timeout)
	defer cancel()
	p, err := b.NewPage(ctx, ClientFetcher(c))
	if err != nil {
		return CrawlResult{}, err
	}
	cr := &crawler{c: c, p: p, opts: opts, queued: map[string]bool{}, found: map[string]bool{}}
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
	for _, r := range p.Blocked() {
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
	for i := 0; i < cr.opts.MaxClicks && ctx.Err() == nil && !cr.c.AtCap(); i++ {
		var n int
		if err := cr.p.Eval(ctx, fmt.Sprintf(clickScript, clickSelector, i), &n); err != nil || n < 0 {
			break
		}
		_ = cr.p.Settle(ctx, 300*time.Millisecond)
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
	if staticPath(u.Path) {
		return true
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
