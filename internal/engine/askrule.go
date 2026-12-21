package engine

import (
	"fmt"
	"strings"

	"github.com/TMHSDigital/spackle/internal/authz"
	"github.com/TMHSDigital/spackle/internal/dast"
)

// askOperator returns how an ask rule of the scope is put to the
// operator, or nil when nobody can answer: with --yes, without a
// terminal, in CI and over MCP an ask rule then acts as deny.
func askOperator(opts Options) func(dast.RuleRequest) dast.RuleAnswer {
	if opts.Yes || !opts.Interactive || opts.Stdin == nil || opts.Progress == nil {
		return nil
	}
	return func(r dast.RuleRequest) dast.RuleAnswer {
		_, err := fmt.Fprintf(opts.Progress, "\nScope rule %q asks first (%s).\n  %s %s\n  wanted by %s\nSend it? y = yes, this once; n = no; r = no, and refuse this rule for the rest of the run: ",
			r.Rule.ID, r.Rule.Reason, r.Method, r.URL, r.Sender)
		if err != nil {
			return dast.AnswerNo
		}
		line, err := authz.ReadLine(opts.Stdin)
		if err != nil {
			return dast.AnswerNoForRun
		}
		switch strings.ToLower(strings.TrimSpace(line)) {
		case "y", "yes":
			return dast.AnswerYes
		case "r":
			return dast.AnswerNoForRun
		}
		return dast.AnswerNo
	}
}
