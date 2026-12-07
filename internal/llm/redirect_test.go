package llm

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
)

// A provider API has no reason to redirect, and following one would replay
// the API key to the other host. Every provider must return an error and
// the second server must receive nothing, online and offline (#202).
func TestProvidersDoNotFollowRedirects(t *testing.T) {
	noBackoff(t)
	var hits atomic.Int64
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(other.Close)
	redirector := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, other.URL+r.URL.Path, http.StatusTemporaryRedirect)
	}))
	t.Cleanup(redirector.Close)

	for _, offline := range []bool{false, true} {
		client := NewHTTPClient(offline)
		providers := []Provider{
			NewAnthropic("m", redirector.URL, "k-secret", client),
			NewOpenAI("openai", "m", redirector.URL+"/v1", "k-secret", client),
			NewOllama("m", redirector.URL, client),
		}
		for _, p := range providers {
			if _, err := p.Complete(context.Background(), toolReq()); err == nil {
				t.Errorf("%s (offline=%v): a 307 answer returned no error", p.Name(), offline)
			}
		}
	}
	if n := hits.Load(); n != 0 {
		t.Fatalf("the redirect target received %d requests, want 0", n)
	}
}
