package dast

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"

	"github.com/TMHSDigital/spackle/internal/authz"
	"github.com/TMHSDigital/spackle/internal/ledger"
)

// pathLog is a server that records the paths it is asked for.
type pathLog struct {
	mu    sync.Mutex
	paths []string
}

func (r *pathLog) saw(path string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, p := range r.paths {
		if p == path {
			return true
		}
	}
	return false
}

func ruleServer(t *testing.T) (*httptest.Server, *pathLog) {
	t.Helper()
	rec := &pathLog{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rec.mu.Lock()
		rec.paths = append(rec.paths, r.URL.Path)
		rec.mu.Unlock()
		w.Header().Set("Content-Type", "text/html")
		_, _ = io.WriteString(w, `<html><body><a href="/api/payments/charge?amount=1">pay</a> <a href="/admin/users">admin</a> <a href="/api/items?id=2">items</a></body></html>`)
	}))
	t.Cleanup(srv.Close)
	return srv, rec
}

const denyPayments = `requests_per_second = 50
[[rule]]
id = "no-payments"
action = "deny"
path = "/api/payments/**"
reason = "the client excluded the payments API"
`

const askAdmin = `
[[rule]]
id = "ask-admin"
action = "ask"
path = "/admin/*"
reason = "the admin area needs a word first"
`

// A deny rule blocks the baseline crawl and probes: the path is never
// requested, the decision is recorded, and the coverage map names it.
func TestDenyRuleBlocksTheBaseline(t *testing.T) {
	srv, rec := ruleServer(t)
	var got []ledger.RuleDecision
	c := clientFor(t, srv.URL, denyPayments, ClientOptions{OnRule: func(d ledger.RuleDecision) { got = append(got, d) }})
	start, _ := url.Parse(srv.URL + "/")
	res, err := Baseline(context.Background(), c, start, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if rec.saw("/api/payments/charge") {
		t.Fatal("the denied path was requested")
	}
	if !rec.saw("/api/items") {
		t.Fatal("an allowed path was not requested: the rule blocked too much")
	}
	if len(got) == 0 || got[0].Rule != "no-payments" || got[0].Decision != "denied" || got[0].Sender != "the baseline check" {
		t.Fatalf("decisions = %+v", got)
	}
	found := false
	for _, e := range res.Coverage {
		if strings.HasSuffix(e.URL, "/api/payments/charge") {
			found = true
			if e.Status != ledger.CoverageNotChecked || len(e.Skipped) == 0 || e.Skipped[0].Reason != ledger.SkipScopeRule {
				t.Fatalf("coverage = %+v", e)
			}
		}
	}
	if !found {
		t.Fatalf("the denied endpoint is missing from the coverage map: %+v", res.Coverage)
	}
}

// A deny rule blocks a target the API description gives, and says so.
func TestDenyRuleBlocksTheAPIDescription(t *testing.T) {
	srv, rec := ruleServer(t)
	spec, err := ParseAPISpec([]byte(`{"openapi":"3.0.0","info":{"title":"t","version":"1"},"paths":{"/api/payments/refund":{"get":{"parameters":[{"name":"id","in":"query"}]}}}}`))
	if err != nil {
		t.Fatal(err)
	}
	var got []ledger.RuleDecision
	c := clientFor(t, srv.URL, denyPayments, ClientOptions{OnRule: func(d ledger.RuleDecision) { got = append(got, d) }})
	start, _ := url.Parse(srv.URL + "/")
	if _, err := Baseline(context.Background(), c, start, Options{Spec: spec}); err != nil {
		t.Fatal(err)
	}
	if rec.saw("/api/payments/refund") {
		t.Fatal("the denied path from the API description was requested")
	}
	for _, d := range got {
		if strings.Contains(d.URL, "/refund") && d.Sender == "the API description" {
			return
		}
	}
	t.Fatalf("no decision names the API description: %+v", got)
}

// The model investigator's http_request is held to the rules too.
func TestDenyRuleBlocksTheModelInvestigator(t *testing.T) {
	srv, rec := ruleServer(t)
	var got []ledger.RuleDecision
	c := clientFor(t, srv.URL, denyPayments, ClientOptions{OnRule: func(d ledger.RuleDecision) { got = append(got, d) }})
	base, _ := url.Parse(srv.URL)
	args, _ := json.Marshal(map[string]string{"method": "GET", "url": "/api/payments/charge?amount=1"})
	out, err := HTTPTool(c, base).Run(context.Background(), args)
	if err == nil && !strings.Contains(out, "no-payments") {
		t.Fatalf("the tool reported %q, %v", out, err)
	}
	if err != nil && !strings.Contains(err.Error(), "no-payments") {
		t.Fatalf("the tool error does not name the rule: %v", err)
	}
	if rec.saw("/api/payments/charge") {
		t.Fatal("the denied path was requested by the investigator")
	}
	if len(got) != 1 || got[0].Sender != "a model investigator" {
		t.Fatalf("decisions = %+v", got)
	}
}

// An ask rule with nobody to ask is a deny, recorded as such.
func TestAskRuleWithoutAnOperatorActsAsDeny(t *testing.T) {
	srv, rec := ruleServer(t)
	var got []ledger.RuleDecision
	c := clientFor(t, srv.URL, "requests_per_second = 50\n"+askAdmin, ClientOptions{OnRule: func(d ledger.RuleDecision) { got = append(got, d) }})
	_, err := c.Do(context.Background(), http.MethodGet, srv.URL+"/admin/users", nil, nil)
	if !errors.Is(err, ErrScopeRule) || !errors.Is(err, authz.ErrNotAuthorized) {
		t.Fatalf("err = %v", err)
	}
	if rec.saw("/admin/users") {
		t.Fatal("the ask path was requested with nobody to ask")
	}
	if len(got) != 1 || got[0].Decision != "refused" || !strings.Contains(got[0].By, "nobody to ask") {
		t.Fatalf("decisions = %+v", got)
	}
}

// --approve-asks approves an ask rule and never a deny rule.
func TestApproveAsksDoesNotLiftADeny(t *testing.T) {
	srv, rec := ruleServer(t)
	var got []ledger.RuleDecision
	c := clientFor(t, srv.URL, denyPayments+askAdmin, ClientOptions{ApproveAsks: true, OnRule: func(d ledger.RuleDecision) { got = append(got, d) }})
	if _, err := c.Do(context.Background(), http.MethodGet, srv.URL+"/admin/users", nil, nil); err != nil {
		t.Fatalf("the approved ask was not sent: %v", err)
	}
	if _, err := c.Do(context.Background(), http.MethodGet, srv.URL+"/api/payments/charge", nil, nil); !errors.Is(err, ErrScopeRule) {
		t.Fatalf("the deny was lifted: %v", err)
	}
	if !rec.saw("/admin/users") || rec.saw("/api/payments/charge") {
		t.Fatalf("paths = %v", rec.paths)
	}
	if len(got) != 2 || got[0].By != "--approve-asks" || got[1].Decision != "denied" {
		t.Fatalf("decisions = %+v", got)
	}
}

// The operator's answers: yes once, no, and no for the rest of the run.
func TestAskRuleAnswers(t *testing.T) {
	srv, rec := ruleServer(t)
	answers := []RuleAnswer{AnswerYes, AnswerNo, AnswerNoForRun}
	var asked []RuleRequest
	c := clientFor(t, srv.URL, "requests_per_second = 50\n"+askAdmin, ClientOptions{Ask: func(r RuleRequest) RuleAnswer {
		asked = append(asked, r)
		a := answers[0]
		answers = answers[1:]
		return a
	}})
	do := func() error {
		_, err := c.Do(context.Background(), http.MethodGet, srv.URL+"/admin/users?token=s3cr3tvalue", nil, nil)
		return err
	}
	if err := do(); err != nil {
		t.Fatalf("yes: %v", err)
	}
	for i := 0; i < 3; i++ {
		if err := do(); !errors.Is(err, ErrScopeRule) {
			t.Fatalf("request %d after no: %v", i, err)
		}
	}
	if len(asked) != 3 {
		t.Fatalf("asked %d times; after 'no for the run' nothing more is asked", len(asked))
	}
	if strings.Contains(asked[0].URL, "s3cr3tvalue") || asked[0].Sender != "the baseline check" {
		t.Fatalf("request shown = %+v", asked[0])
	}
	if counts := c.RuleCounts(); counts["ask-admin approved"] != 1 || counts["ask-admin refused"] != 3 {
		t.Fatalf("counts = %v", counts)
	}
	_ = rec
}
