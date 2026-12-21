package dast

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// A 429 with Retry-After is honored: the next request is not sent before
// the client has waited that long.
func TestRetryAfterIsHonoredBeforeTheNextRequest(t *testing.T) {
	var hits atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if hits.Add(1) == 3 {
			w.Header().Set("Retry-After", "7")
			w.WriteHeader(http.StatusTooManyRequests)
			_, _ = io.WriteString(w, "slow down")
			return
		}
		_, _ = io.WriteString(w, "ok")
	}))
	t.Cleanup(srv.Close)
	var mu sync.Mutex
	type sleep struct {
		d      time.Duration
		served int64
	}
	var sleeps []sleep
	c := clientFor(t, srv.URL, "requests_per_second = 50", ClientOptions{Sleep: func(d time.Duration) {
		mu.Lock()
		sleeps = append(sleeps, sleep{d, hits.Load()})
		mu.Unlock()
	}})
	var exs []Exchange
	for i := 0; i < 4; i++ {
		ex, err := c.Do(context.Background(), http.MethodGet, srv.URL+fmt.Sprintf("/p%d", i), nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		exs = append(exs, ex)
	}
	if !exs[2].Throttled || !strings.Contains(exs[2].Note, "waited 7s as its Retry-After asked") || exs[1].Throttled {
		t.Fatalf("exchanges: %+v", exs)
	}
	waited := false
	for _, s := range sleeps {
		if s.d >= 7*time.Second-50*time.Millisecond && s.served == 3 {
			waited = true
		}
	}
	if !waited {
		t.Fatalf("no wait of 7s before the 4th request: %+v", sleeps)
	}
	if pb := c.PushBack(); pb.Throttled != 1 || pb.Waited != 7*time.Second || pb.Slowed != 2 || pb.Stopped != "" {
		t.Fatalf("push-back: %+v", pb)
	}
}

func TestThrottleLimitAndLongRetryAfterStopTheScan(t *testing.T) {
	for name, tc := range map[string]struct {
		retry string
		scope string
		sent  int64
		want  string
	}{
		"stop_after_throttled":  {"", "stop_after_throttled = 3", 3, "answered 429 or 503 3 times (stop_after_throttled is 3"},
		"long Retry-After":      {"600", "", 1, "asked to wait 2m1s"},
		"long Retry-After date": {time.Now().Add(time.Hour).UTC().Format(http.TimeFormat), "", 1, "asked to wait"},
	} {
		t.Run(name, func(t *testing.T) {
			var hits atomic.Int64
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				hits.Add(1)
				if tc.retry != "" {
					w.Header().Set("Retry-After", tc.retry)
				}
				w.WriteHeader(http.StatusTooManyRequests)
			}))
			t.Cleanup(srv.Close)
			c := clientFor(t, srv.URL, tc.scope, ClientOptions{})
			var err error
			for i := 0; i < 10 && err == nil; i++ {
				_, err = c.Do(context.Background(), http.MethodGet, srv.URL+"/", nil, nil)
			}
			if !errors.Is(err, ErrPushBack) || !errors.Is(err, ErrRequestCap) || !strings.Contains(err.Error(), "does not try to get around") {
				t.Fatalf("err = %v", err)
			}
			if hits.Load() != tc.sent {
				t.Fatalf("the server got %d requests, want %d", hits.Load(), tc.sent)
			}
			if pb := c.PushBack(); !strings.Contains(pb.Stopped, tc.want) || !c.AtCap() {
				t.Fatalf("stopped = %q, want it to contain %q", pb.Stopped, tc.want)
			}
		})
	}
}

// A target that switches to one block page partway through stops the
// baseline with the reason; nothing is sent after that, and the probes
// after the switch count as not tested.
func TestBlockPageMidwayStopsTheBaseline(t *testing.T) {
	var hits atomic.Int64
	var afterStop atomic.Int64
	links := ""
	for i := 0; i < 40; i++ {
		links += fmt.Sprintf(`<a href="/page%d">p</a>`, i)
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if hits.Add(1) > 12 {
			afterStop.Add(1)
			w.WriteHeader(http.StatusForbidden)
			_, _ = io.WriteString(w, "<html>Access denied by the web application firewall</html>")
			return
		}
		w.Header().Set("Content-Type", "text/html")
		_, _ = io.WriteString(w, "<html><body>"+r.URL.Path+links+"</body></html>")
	}))
	t.Cleanup(srv.Close)
	c := clientFor(t, srv.URL, "max_requests = 400", ClientOptions{})
	res := baseline(t, c, srv.URL+"/", Options{})
	notes := strings.Join(res.Notes, "\n")
	if !strings.Contains(notes, "is blocking the scan") || !strings.Contains(notes, "not tested") || !strings.Contains(notes, "word with the system's owner") {
		t.Fatalf("notes:\n%s", notes)
	}
	// The stop comes after eight identical refusals, then nothing more.
	if afterStop.Load() != blockRun {
		t.Fatalf("%d requests after the switch, want %d", afterStop.Load(), blockRun)
	}
	for _, l := range res.Leads {
		if strings.Contains(l.Snippet, "Access denied") {
			t.Fatalf("a lead was read from the block page: %+v", l)
		}
	}
}

// A throttled answer is not read by the checks: a 503 page that shows a
// stack trace produces no lead.
func TestThrottledAnswersProduceNoLeads(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		if r.URL.Path != "/" {
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = io.WriteString(w, "Traceback (most recent call last):\n  File \"/srv/app/views.py\", line 12, in handler\n    raise Busy()\nBusy: try later\n")
			return
		}
		_, _ = io.WriteString(w, `<html><a href="/a/">a</a><a href="/b/">b</a></html>`)
	}))
	t.Cleanup(srv.Close)
	c := clientFor(t, srv.URL, "stop_after_throttled = 100", ClientOptions{})
	res := baseline(t, c, srv.URL+"/", Options{})
	for _, l := range res.Leads {
		if l.RuleID == "stack-trace" {
			t.Fatalf("a lead came from a throttled answer: %+v", l)
		}
	}
	if !strings.Contains(strings.Join(res.Notes, " "), "tested nothing") {
		t.Fatalf("notes: %v", res.Notes)
	}
}

func TestPaceRecoversAfterCalmAnswers(t *testing.T) {
	c := clientFor(t, "http://127.0.0.1:1", "", ClientOptions{})
	u, _ := url.Parse("http://127.0.0.1:1/x")
	answer := func(status int) {
		h := hop{url: u, header: http.Header{}, ex: Exchange{Status: status}}
		c.notePushBack(&h)
	}
	answer(429)
	answer(503)
	if c.pb.slow != 2 {
		t.Fatalf("slow = %d after two throttled answers", c.pb.slow)
	}
	for i := 0; i < calmToRecover-1; i++ {
		answer(200)
	}
	if c.pb.slow != 2 {
		t.Fatal("the pace recovered too early")
	}
	answer(200)
	if c.pb.slow != 1 {
		t.Fatalf("slow = %d after %d calm answers, want 1", c.pb.slow, calmToRecover)
	}
	for i := 0; i < 10; i++ {
		answer(429)
	}
	if c.pb.slow != maxSlow {
		t.Fatalf("slow = %d, want the cap %d", c.pb.slow, maxSlow)
	}
}

func TestRetryAfterParsing(t *testing.T) {
	now := time.Date(2026, 12, 21, 0, 0, 0, 0, time.UTC)
	for v, want := range map[string]time.Duration{
		"7": 7 * time.Second, "0": 0, "99999999999999999": maxRetryAfter + time.Second,
		now.Add(30 * time.Second).Format(http.TimeFormat): 30 * time.Second,
		now.Add(-time.Hour).Format(http.TimeFormat):       0,
	} {
		if got, ok := retryAfter(v, now); !ok || got != want {
			t.Errorf("retryAfter(%q) = %s, %v; want %s", v, got, ok, want)
		}
	}
	for _, v := range []string{"", "-5", "soon"} {
		if _, ok := retryAfter(v, now); ok {
			t.Errorf("retryAfter(%q) was read", v)
		}
	}
}
