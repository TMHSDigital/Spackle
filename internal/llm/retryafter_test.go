package llm

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

// recordSleeps replaces the retry wait with one that returns at once and
// records what was asked for.
func recordSleeps(t *testing.T) *[]time.Duration {
	t.Helper()
	noBackoff(t)
	old := sleep
	var asked []time.Duration
	sleep = func(ctx context.Context, d time.Duration) error {
		asked = append(asked, d)
		return ctx.Err()
	}
	t.Cleanup(func() { sleep = old })
	return &asked
}

// serveRetryAfter answers the first request with status and a Retry-After
// header of value, and every later one with 200.
func serveRetryAfter(t *testing.T, status int, value string) (string, *atomic.Int64) {
	t.Helper()
	var calls atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if calls.Add(1) == 1 {
			w.Header().Set("Retry-After", value)
			w.WriteHeader(status)
			_, _ = w.Write([]byte(`{"error":{"message":"slow down"}}`))
			return
		}
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	t.Cleanup(srv.Close)
	return srv.URL, &calls
}

func TestParseRetryAfter(t *testing.T) {
	now := time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)
	for _, tc := range []struct {
		in   string
		want time.Duration
	}{
		{"", 0},
		{"5", 5 * time.Second},
		{" 7 ", 7 * time.Second},
		{"0", 0},
		{"-3", 0},
		{"soon", 0},
		{"3600", maxRetryAfter},
		{"99999999999999999999", 0},
		{now.Add(20 * time.Second).Format(http.TimeFormat), 20 * time.Second},
		{now.Add(time.Hour).Format(http.TimeFormat), maxRetryAfter},
		{now.Add(-time.Minute).Format(http.TimeFormat), 0},
	} {
		if got := parseRetryAfter(tc.in, now); got != tc.want {
			t.Errorf("parseRetryAfter(%q) = %v, want %v", tc.in, got, tc.want)
		}
	}
}

// A 429 that names a wait is retried after that wait, not the fixed backoff.
func TestDoJSONWaitsForRetryAfter(t *testing.T) {
	for _, status := range []int{429, 503} {
		asked := recordSleeps(t)
		url, calls := serveRetryAfter(t, status, "5")
		var out pingResponse
		err := doJSON(context.Background(), http.DefaultClient, "anthropic", http.MethodPost, url, nil, pingRequest{Model: "m"}, &out)
		if err != nil || !out.OK {
			t.Fatalf("HTTP %d: err = %v, out = %+v, want the retry to succeed", status, err, out)
		}
		if n := calls.Load(); n != 2 {
			t.Fatalf("HTTP %d: calls = %d, want 2", status, n)
		}
		if len(*asked) != 1 || (*asked)[0] != 5*time.Second {
			t.Fatalf("HTTP %d: waits = %v, want [5s]", status, *asked)
		}
	}
}

// A shorter Retry-After than the fixed backoff does not shorten it, and a
// longer one than the cap is cut to the cap.
func TestDoJSONRetryAfterIsBoundedBelowAndAbove(t *testing.T) {
	old := retryWait
	t.Cleanup(func() { retryWait = old })
	for _, tc := range []struct {
		header string
		want   time.Duration
	}{
		{"1", 2 * time.Second},
		{"86400", maxRetryAfter},
	} {
		asked := recordSleeps(t)
		retryWait = func(int) time.Duration { return 2 * time.Second }
		url, _ := serveRetryAfter(t, 429, tc.header)
		if err := doJSON(context.Background(), http.DefaultClient, "openai", http.MethodPost, url, nil, nil, &pingResponse{}); err != nil {
			t.Fatal(err)
		}
		if len(*asked) != 1 || (*asked)[0] != tc.want {
			t.Errorf("Retry-After %s: waits = %v, want [%v]", tc.header, *asked, tc.want)
		}
	}
}

// When the deadline comes before the provider's wait ends, the provider's
// error is returned at once instead of a wait that ends in a timeout.
func TestDoJSONDoesNotWaitPastTheDeadline(t *testing.T) {
	asked := recordSleeps(t)
	url, calls := serveRetryAfter(t, 429, "30")
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	err := doJSON(ctx, http.DefaultClient, "anthropic", http.MethodPost, url, nil, nil, &pingResponse{})
	var apiErr *APIError
	if !errors.As(err, &apiErr) || apiErr.Status != 429 || apiErr.RetryAfter != 30*time.Second {
		t.Fatalf("err = %v, want the 429 with its Retry-After", err)
	}
	if n := calls.Load(); n != 1 || len(*asked) != 0 {
		t.Fatalf("calls = %d, waits = %v: want one call and no wait", n, *asked)
	}
}

// A rate limit, a server error and a network failure are the provider's;
// a request the provider refuses as wrong and a cancelled run are not.
func TestIsProviderFailure(t *testing.T) {
	noBackoff(t)
	for _, c := range []struct {
		err  error
		want bool
	}{
		{&APIError{Status: 429}, true},
		{&APIError{Status: 503}, true},
		{&APIError{Status: 400}, false},
		{&APIError{Status: 401}, false},
		{errors.New("decode failed"), false},
		{context.Canceled, false},
	} {
		if got := IsProviderFailure(c.err); got != c.want {
			t.Errorf("IsProviderFailure(%v) = %v, want %v", c.err, got, c.want)
		}
	}
	// A server that is gone: the request never gets an answer.
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	url := srv.URL
	srv.Close()
	err := doJSON(context.Background(), http.DefaultClient, "fake", http.MethodPost, url, nil, map[string]string{}, &struct{}{})
	if err == nil || !IsProviderFailure(err) {
		t.Fatalf("a refused connection: err = %v, provider failure = %v", err, IsProviderFailure(err))
	}
	if !IsProviderFailure(fmt.Errorf("investigate: %w", err)) {
		t.Fatal("a wrapped network failure is not recognized")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := doJSON(ctx, http.DefaultClient, "fake", http.MethodPost, url, nil, map[string]string{}, &struct{}{}); IsProviderFailure(err) {
		t.Fatalf("a cancelled run is a provider failure: %v", err)
	}
}
