package report

import (
	"fmt"
	"strings"

	"github.com/TMHSDigital/spackle/internal/ledger"
)

// ruleNotes sums up what the scope's rules did, one note per rule and
// decision, in the order each first happened.
func ruleNotes(ds []ledger.RuleDecision) []string {
	type key struct{ rule, decision, by string }
	var order []key
	count := map[key]int{}
	reason := map[string]string{}
	var bulk bool
	for _, d := range ds {
		if d.Rule == "" {
			// The bulk approval itself (--approve-asks).
			bulk = true
			continue
		}
		k := key{d.Rule, d.Decision, d.By}
		if count[k] == 0 {
			order = append(order, k)
		}
		count[k]++
		reason[d.Rule] = d.Reason
	}
	var out []string
	if bulk {
		out = append(out, "--approve-asks approved every ask rule of the scope for this run; deny rules still applied.")
	}
	for _, k := range order {
		verb := map[string]string{"denied": "denied", "refused": "not sent", "approved": "sent after approval"}[k.decision]
		if verb == "" {
			verb = k.decision
		}
		out = append(out, fmt.Sprintf("Scope rule %q (%s): %d request(s) %s (%s).", k.rule, strings.TrimSuffix(reason[k.rule], "."), count[k], verb, k.by))
	}
	return out
}
