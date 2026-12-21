package dast

import (
	"context"
	"errors"
	"fmt"
	"net/url"

	"github.com/TMHSDigital/spackle/internal/authz"
	"github.com/TMHSDigital/spackle/internal/config"
	"github.com/TMHSDigital/spackle/internal/ledger"
)

// ErrScopeRule is returned for a request a [[scope.rule]] blocked: a deny
// rule, or an ask rule the operator refused or nobody could answer. It
// also matches authz.ErrNotAuthorized, so every caller treats it as a
// request that was not sent.
var ErrScopeRule = errors.New("a scope rule blocked the request")

type ruleError struct {
	rule config.ScopeRule
	by   string
}

func (e ruleError) Error() string {
	return fmt.Sprintf("the request was not sent: scope rule %q (%s) blocked it (%s)", e.rule.ID, show(e.rule.Reason, 200), e.by)
}

func (e ruleError) Is(target error) bool {
	return target == ErrScopeRule || target == authz.ErrNotAuthorized
}

// RuleRequest is what the operator is shown for an ask rule.
type RuleRequest struct {
	Rule   config.ScopeRule
	Method string
	URL    string // with secrets masked
	Sender string
}

// RuleAnswer is the operator's answer to an ask rule.
type RuleAnswer int

// The answers to an ask rule.
const (
	AnswerNo       RuleAnswer = iota // not this request
	AnswerYes                        // this request, once
	AnswerNoForRun                   // not this request, nor any other the rule matches in this run
)

type senderKey struct{}

// WithSender names what wants to send the requests made with ctx: the
// baseline check, a browser page, the API description, a model
// investigator. An ask rule shows it, and the ledger records it.
func WithSender(ctx context.Context, sender string) context.Context {
	return context.WithValue(ctx, senderKey{}, sender)
}

func senderOf(ctx context.Context) string {
	if s, ok := ctx.Value(senderKey{}).(string); ok && s != "" {
		return s
	}
	return "the baseline check"
}

// checkRules applies the scope's rules to one request before it is sent.
func (c *Client) checkRules(ctx context.Context, method string, u *url.URL, body []byte, contentType string) error {
	r := c.grant.Rule(method, u, body, contentType)
	if r == nil {
		return nil
	}
	rec := ledger.RuleDecision{Rule: r.ID, Action: r.Action, Method: method, URL: redacted(c.hide(u.String())), Sender: senderOf(ctx), Reason: r.Reason}
	refuse := func(decision, by string) error {
		rec.Decision, rec.By = decision, by
		c.noteRule(rec)
		return ruleError{rule: *r, by: by}
	}
	if r.Action == config.RuleDeny {
		return refuse("denied", "the rule")
	}
	if c.approveAsks {
		rec.Decision, rec.By = "approved", "--approve-asks"
		c.noteRule(rec)
		return nil
	}
	c.mu.Lock()
	refused := c.ruleRefused[r.ID]
	c.mu.Unlock()
	switch {
	case refused:
		return refuse("refused", "the operator, for the rest of the run")
	case c.ask == nil:
		return refuse("refused", "nobody to ask (--yes, --no-input, CI or MCP), so the ask rule acts as deny")
	}
	switch c.ask(RuleRequest{Rule: *r, Method: method, URL: rec.URL, Sender: rec.Sender}) {
	case AnswerYes:
		rec.Decision, rec.By = "approved", "the operator, once"
		c.noteRule(rec)
		return nil
	case AnswerNoForRun:
		c.mu.Lock()
		if c.ruleRefused == nil {
			c.ruleRefused = map[string]bool{}
		}
		c.ruleRefused[r.ID] = true
		c.mu.Unlock()
		return refuse("refused", "the operator, for the rest of the run")
	default:
		return refuse("refused", "the operator")
	}
}

func (c *Client) noteRule(rec ledger.RuleDecision) {
	c.mu.Lock()
	if c.ruleCounts == nil {
		c.ruleCounts = map[string]int{}
	}
	c.ruleCounts[rec.Rule+" "+rec.Decision]++
	c.mu.Unlock()
	if c.onRule != nil {
		c.onRule(rec)
	}
}

// RuleCounts returns, by "<rule id> <decision>", how many requests each
// scope rule decided.
func (c *Client) RuleCounts() map[string]int {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := make(map[string]int, len(c.ruleCounts))
	for k, v := range c.ruleCounts {
		out[k] = v
	}
	return out
}
