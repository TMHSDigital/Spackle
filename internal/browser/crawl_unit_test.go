package browser

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

// TestCrawlLogicWithAScriptedBrowser runs Crawl against the fake browser:
// what the pages "render" comes from evalFn and what they "request" from
// the paused list, answered by a real scoped client.
func TestCrawlLogicWithAScriptedBrowser(t *testing.T) {
	app := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "{}")
	}))
	defer app.Close()
	base := app.URL
	s := &scripted{paused: []map[string]any{
		paused("d1", "GET", base+"/", "Document", nil),
		paused("x1", "GET", base+"/api/items?sort=asc", "XHR", nil),
		paused("x2", "POST", base+"/api/save", "Fetch", map[string]any{
			"postData": `{"title":"a","tags":["x"],"draft":null}`,
			"headers":  map[string]any{"Content-Type": "application/json"},
		}),
		paused("x3", "POST", base+"/api/form", "XHR", map[string]any{
			"postData": "a=1&b=2",
			"headers":  map[string]any{"Content-Type": "application/x-www-form-urlencoded"},
		}),
		paused("x4", "GET", "http://192.0.2.5/track", "Image", nil),
		paused("x5", "GET", base+"/app.js", "Script", nil),
	}}
	clicks := 0
	s.evalFn = func(expr string) any {
		if strings.Contains(expr, "els[i].click()") {
			clicks++
			if strings.HasSuffix(strings.TrimSpace(expr), "(0)") {
				return 1
			}
			return -1
		}
		return map[string]any{
			"location": base + "/",
			"links": []string{
				base + "/about", base + "/contact#top", base + "/logout", base + "/static/app.css",
				"http://192.0.2.5/elsewhere", "mailto:x@example.com",
			},
			"forms": []map[string]any{
				{"method": "POST", "action": base + "/subscribe", "fields": [][]string{{"email", ""}}},
				{"method": "GET", "action": base + "/search", "fields": [][]string{{"q", "x"}}},
				{"method": "GET", "action": "javascript:void(0)", "fields": [][]string{}},
			},
		}
	}
	b := fakeBrowser(t, s)
	start, _ := url.Parse(base + "/")
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	res, err := Crawl(ctx, b, scopedClient(t, base), start, CrawlOptions{MaxPages: 2, MaxClicks: 3, PageTimeout: 3 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for _, d := range res.Discovered {
		got[d.Method+" "+d.URL.Path] = d.URL.RawQuery + "|" + d.Values.Encode()
		if d.Method+" "+d.URL.Path == "POST /api/save" && !d.JSON {
			t.Error("the JSON body was not marked JSON")
		}
	}
	for key, want := range map[string]string{
		"GET /about":      "|",
		"GET /contact":    "|",
		"GET /api/items":  "sort=asc|",
		"POST /api/save":  "|draft=&tags=%5B%22x%22%5D&title=a",
		"POST /api/form":  "|a=1&b=2",
		"POST /subscribe": "|email=",
		"GET /search":     "q=x|",
	} {
		if got[key] != want {
			t.Errorf("%s = %q, want %q", key, got[key], want)
		}
	}
	for key := range got {
		if strings.Contains(key, "logout") || strings.Contains(key, ".css") || strings.Contains(key, ".js") || strings.Contains(key, "192.0.2.5") {
			t.Errorf("%s should not be an endpoint", key)
		}
	}
	if len(res.Blocked) != 1 || res.Blocked[0] != "http://192.0.2.5/track" {
		t.Errorf("blocked = %v", res.Blocked)
	}
	if res.Pages != 2 || len(res.Shots) != 2 || clicks == 0 {
		t.Errorf("pages %d, shots %d, clicks %d", res.Pages, len(res.Shots), clicks)
	}
	notes := strings.Join(res.Notes, "\n")
	for _, want := range []string{"stopped at 2 pages", "state-changing request(s) that were not sent", "outside the scope"} {
		if !strings.Contains(notes, want) {
			t.Errorf("notes lack %q:\n%s", want, notes)
		}
	}
}

func TestSkipPageAndJSONValue(t *testing.T) {
	for raw, skip := range map[string]bool{
		"http://a/x.PNG": true, "http://a/account/delete?id=1": true, "http://a/sign-out": true,
		"http://a/products": false, "http://a/api/v1": false,
	} {
		u, _ := url.Parse(raw)
		if skipPage(u) != skip {
			t.Errorf("skipPage(%s) = %v", raw, !skip)
		}
	}
	if jsonValue("s") != "s" || jsonValue(nil) != "" || jsonValue(3.0) != "3" || jsonValue(true) != "true" {
		t.Error("jsonValue")
	}
	if clip(strings.Repeat("a", 300)) == strings.Repeat("a", 300) {
		t.Error("clip")
	}
}
