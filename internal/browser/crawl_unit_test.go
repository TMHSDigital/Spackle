package browser

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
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
		if strings.Contains(expr, ".click()") {
			clicks++
			if strings.HasSuffix(strings.TrimSpace(expr), "(0)") {
				return map[string]any{"n": 1, "skipped": []string{}}
			}
			return map[string]any{"n": -1, "skipped": []string{}}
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

// TestCrawlSendsNoDestructiveRequestFromAClick runs the crawl with a scope
// that allows unsafe methods. The page's click makes a DELETE, a POST and a
// navigation to a logout page, and an ordinary API call. Only the API call
// reaches the server; the others are recorded in the notes, and the
// state-changing endpoints are still discovered for the probes.
func TestCrawlSendsNoDestructiveRequestFromAClick(t *testing.T) {
	var mu sync.Mutex
	var got []string
	app := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		got = append(got, r.Method+" "+r.URL.Path)
		mu.Unlock()
		_, _ = io.WriteString(w, "{}")
	}))
	defer app.Close()
	base := app.URL
	s := &scripted{
		paused: []map[string]any{paused("d1", "GET", base+"/", "Document", nil)},
		clickPaused: []map[string]any{
			paused("c1", "DELETE", base+"/api/records/all", "Fetch", nil),
			paused("c2", "POST", base+"/api/account/close", "Fetch", map[string]any{
				"postData": `{"confirm":true}`,
				"headers":  map[string]any{"Content-Type": "application/json"},
			}),
			paused("c3", "GET", base+"/logout", "Document", nil),
			paused("c4", "GET", base+"/api/items", "XHR", nil),
		},
	}
	s.evalFn = func(expr string) any {
		if strings.Contains(expr, ".click()") {
			skipped := []string{"delete", "log out", "delete"}
			if strings.HasSuffix(strings.TrimSpace(expr), "(0)") {
				return map[string]any{"n": 1, "skipped": skipped}
			}
			return map[string]any{"n": -1, "skipped": skipped}
		}
		return map[string]any{"location": base + "/"}
	}
	b := fakeBrowser(t, s)
	start, _ := url.Parse(base + "/")
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	client := scopedClientWith(t, base, "allow_unsafe_methods = true\n")
	res, err := Crawl(ctx, b, client, start, CrawlOptions{MaxPages: 1, MaxClicks: 3, PageTimeout: 3 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	sent := strings.Join(got, "\n")
	mu.Unlock()
	for _, bad := range []string{"DELETE /api/records/all", "POST /api/account/close", "GET /logout"} {
		if strings.Contains(sent, bad) {
			t.Errorf("%s reached the server:\n%s", bad, sent)
		}
	}
	if !strings.Contains(sent, "GET /api/items") {
		t.Errorf("the ordinary API call was not sent:\n%s", sent)
	}
	for _, key := range []string{"DELETE /api/records/all", "POST /api/account/close"} {
		found := false
		for _, d := range res.Discovered {
			if d.Method+" "+d.URL.Path == key {
				found = true
			}
		}
		if !found {
			t.Errorf("%s was not recorded as an endpoint", key)
		}
	}
	for _, d := range res.Discovered {
		if d.URL.Path == "/logout" {
			t.Error("/logout was recorded as an endpoint")
		}
	}
	if len(res.Blocked) != 0 {
		t.Errorf("held requests were listed as outside the scope: %v", res.Blocked)
	}
	notes := strings.Join(res.Notes, "\n")
	for _, want := range []string{
		"did not click 3 element(s)", "(delete, log out)",
		"2 state-changing request(s) that a click made", "1 request(s) that a click or a page navigation made to a URL that looks like it ends the session or deletes something",
		"/logout",
	} {
		if !strings.Contains(notes, want) {
			t.Errorf("notes lack %q:\n%s", want, notes)
		}
	}
}

func TestActionWordNamesDestructiveAndSessionEndingLabels(t *testing.T) {
	for label, want := range map[string]string{
		"Delete all records":      "delete",
		"btnDeleteUser":           "delete",
		"Log out":                 "log out",
		"log-out":                 "log out",
		"menu-item logoutLink":    "logout",
		"Sign Out":                "sign out",
		"Close account":           "close",
		"Revoke key":              "revoke",
		"Archive":                 "archive",
		"Reset password":          "reset",
		"Cancel subscription":     "cancel",
		"Disable 2FA":             "disable",
		"Unsubscribe":             "unsubscribe",
		"Products":                "",
		"disclosure":              "",
		"menu-item disabled":      "",
		"Settings #account":       "",
		"Closest stores":          "",
		"Dropdown":                "",
		"Log in":                  "",
		"Recently removed? never": "remove",
	} {
		if got := actionWord(label); got != want {
			t.Errorf("actionWord(%q) = %q, want %q", label, got, want)
		}
	}
}
