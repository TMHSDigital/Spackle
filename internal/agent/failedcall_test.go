package agent

import (
	"context"
	"encoding/json"
	"errors"
	"testing"

	"github.com/TMHSDigital/spackle/internal/budget"
	"github.com/TMHSDigital/spackle/internal/ledger"
	"github.com/TMHSDigital/spackle/internal/llm"
)

// A call that fails after the provider did, and charged for, work (the
// claude CLI giving up on structured output after several turns) is
// charged to the budget and recorded with its usage in the ledger.
func TestFailedCallUsageIsCharged(t *testing.T) {
	f := setup(t, budget.Caps{})
	f.fake.Remote = true
	f.fake.Handler = func(llm.Request, int) (llm.Response, error) {
		return llm.Response{Usage: llm.Usage{InputTokens: 900, OutputTokens: 300, CostUSD: 0.75, CostKnown: true}},
			errors.New("claude-code: the claude CLI reported an error (error_max_structured_output_retries)")
	}
	if _, err := Investigate(context.Background(), f.runner, 0, f.root, f.sealer, f.reg, intent, leads); err == nil {
		t.Fatal("the failed call was not returned as an error")
	}
	s := f.runner.Budget.Spent()
	if s.InputTokens != 900 || s.OutputTokens != 300 || s.USD != 0.75 || s.ModelCalls != 1 {
		t.Errorf("spent = %+v, want the failed call's 900 in, 300 out, $0.75", s)
	}
	_ = f.led.Close()
	evs, err := ledger.Read(f.ledDir)
	if err != nil {
		t.Fatal(err)
	}
	var rec ledger.ModelCall
	for _, e := range evs {
		if e.Type == ledger.TypeModelCall {
			if err := json.Unmarshal(e.Data, &rec); err != nil {
				t.Fatal(err)
			}
		}
	}
	if rec.Error == "" || rec.InputTokens != 900 || rec.OutputTokens != 300 || rec.CostUSD != 0.75 || !rec.CostKnown {
		t.Errorf("ledger record = %+v, want the error with the usage", rec)
	}
}

// A call that failed before the provider did anything charges nothing.
func TestFailedCallWithoutUsageChargesNothing(t *testing.T) {
	f := setup(t, budget.Caps{})
	f.fake.Remote = true
	f.fake.Handler = func(llm.Request, int) (llm.Response, error) {
		return llm.Response{}, errors.New("dial tcp: connection refused")
	}
	if _, err := Investigate(context.Background(), f.runner, 0, f.root, f.sealer, f.reg, intent, leads); err == nil {
		t.Fatal("the failed call was not returned as an error")
	}
	if s := f.runner.Budget.Spent(); s.InputTokens != 0 || s.USD != 0 || s.ModelCalls != 0 {
		t.Errorf("spent = %+v, want nothing", s)
	}
}
