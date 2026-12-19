package llm

import (
	"context"
	"testing"
)

// The claude CLI reports what a call cost even when the call ends in an
// error or a reply Spackle cannot use: that usage comes back with the
// error, so it can be charged.
func TestClaudeCodeErrorKeepsTheUsage(t *testing.T) {
	for name, stdout := range map[string]string{
		"cli error": cliResult("", map[string]any{"is_error": true, "subtype": "error_max_structured_output_retries", "result": "", "total_cost_usd": 0.75}),
		"api error": cliResult("", map[string]any{"is_error": true, "api_error_status": 529, "result": "API Error: overloaded", "total_cost_usd": 0.75}),
		"not json":  cliResult("", map[string]any{"stop_reason": "end_turn", "result": "not json at all", "total_cost_usd": 0.75}),
	} {
		t.Run(name, func(t *testing.T) {
			p, _ := fakeClaudeProvider(t, "1", stdout)
			resp, err := p.Complete(context.Background(), Request{System: "s", Messages: []Message{{Role: RoleUser, Text: "hi"}}})
			if err == nil {
				t.Fatalf("no error: %+v", resp)
			}
			if !resp.Usage.CostKnown || resp.Usage.CostUSD != 0.75 || resp.Usage.InputTokens != 3210 || resp.Usage.OutputTokens != 40 {
				t.Errorf("usage = %+v, want the CLI's $0.75, 3210 in, 40 out", resp.Usage)
			}
			if resp.Text != "" || len(resp.ToolCalls) != 0 {
				t.Errorf("an error response carries more than its usage: %+v", resp)
			}
		})
	}
}

// A provider that answers 200 with a body that cannot be decoded did the
// work: the request's input is counted, estimated. A provider that
// answered with an error status did nothing to charge.
func TestUndecodableReplyCountsTheInput(t *testing.T) {
	noBackoff(t)
	req := Request{System: "you review code", Messages: []Message{{Role: RoleUser, Text: "please read this file and report"}}, MaxTokens: 100}
	for _, c := range []struct {
		name   string
		answer reply
		want   bool
	}{
		{"cut body", reply{200, `{"id":"msg_1","content":[{"type":"text","text":"half`}, true},
		{"bad request", reply{400, `{"error":{"type":"invalid_request_error","message":"bad"}}`}, false},
	} {
		for _, kind := range []string{"anthropic", "openai"} {
			s := serveSequence(t, c.answer)
			var p Provider = NewAnthropic("claude-opus-5-5", s.srv.URL, "k", s.srv.Client())
			if kind == "openai" {
				p = NewOpenAI("openai", "gpt-5", s.srv.URL, "k", s.srv.Client())
			}
			resp, err := p.Complete(context.Background(), req)
			if err == nil {
				t.Fatalf("%s %s: no error", kind, c.name)
			}
			got := resp.Usage.InputTokens > 0 && resp.Usage.Estimated && resp.Usage.OutputTokens == 0
			if got != c.want || (!c.want && resp.Usage != (Usage{})) {
				t.Errorf("%s %s: usage = %+v, want counted input = %v", kind, c.name, resp.Usage, c.want)
			}
		}
	}
}
