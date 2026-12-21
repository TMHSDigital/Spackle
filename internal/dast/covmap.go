package dast

import (
	"net/http"
	"slices"
	"strings"

	"github.com/TMHSDigital/spackle/internal/ledger"
)

// skip records why a parameter was not probed.
func (t *target) skip(param, reason string) {
	if t.paramSkip == nil {
		t.paramSkip = map[string]string{}
	}
	t.paramSkip[param] = reason
}

// stopReason says why nothing more was sent, or "" when the run did not
// stop early.
func (s *scanner) stopReason() string {
	switch {
	case s.c.PushBack().Stopped != "":
		return ledger.SkipPushedBack
	case s.capped || s.c.atCap():
		return ledger.SkipRequestCap
	case s.ctx.Err() != nil:
		return ledger.SkipCancelled
	}
	return ""
}

// coverage builds the coverage map of the run: every endpoint the crawl,
// the seeds and the API description gave, what ran on it, and why the
// rest did not. The order is fixed (URL, then method), so the same run
// gives the same map.
func (s *scanner) coverage() []ledger.EndpointCoverage {
	stop := s.stopReason()
	unsafeOK := s.c.grant.Scope().AllowUnsafeMethods
	out := make([]ledger.EndpointCoverage, 0, len(s.targets))
	for _, t := range s.targets {
		e := ledger.EndpointCoverage{
			Method: t.ep.Method,
			URL:    t.u.Scheme + "://" + t.u.Host + t.u.Path,
			Source: t.ep.Source,
			Status: ledger.CoverageNotChecked,
		}
		unsafe := t.ep.Method != http.MethodGet && t.ep.Method != http.MethodHead && t.ep.Method != http.MethodOptions && !unsafeOK
		requestReason := ""
		switch {
		case t.fetched:
			e.Ran = append(e.Ran, ledger.CheckResponse)
		case t.ruleBlocked:
			requestReason = ledger.SkipScopeRule
		case unsafe:
			requestReason = ledger.SkipUnsafeMethod
		case t.throttled:
			requestReason = ledger.SkipThrottled
		case t.tried:
			requestReason = ledger.SkipNoAnswer
		case stop != "":
			requestReason = stop
		default:
			requestReason = ledger.SkipNotReached
		}
		if requestReason != "" {
			e.Skipped = append(e.Skipped, ledger.CoverageSkip{Check: ledger.CheckResponse, Reason: requestReason})
		}
		probed, unprobed := 0, ""
		for _, p := range t.ep.Params {
			pc := ledger.ParamCoverage{Name: p, Probed: t.probed[p]}
			if pc.Probed {
				probed++
			} else {
				switch {
				case t.paramSkip[p] != "":
					pc.Reason = t.paramSkip[p]
				case requestReason != "":
					pc.Reason = requestReason
				case stop != "":
					pc.Reason = stop
				default:
					pc.Reason = ledger.SkipNotReached
				}
				if unprobed == "" {
					unprobed = pc.Reason
				}
			}
			e.Params = append(e.Params, pc)
		}
		if probed > 0 {
			e.Ran = append(e.Ran, ledger.CheckProbes)
		}
		if unprobed != "" && requestReason == "" {
			e.Skipped = append(e.Skipped, ledger.CoverageSkip{Check: ledger.CheckProbes, Reason: unprobed})
		}
		raw, _, _ := t.request(t.values)
		if ids := s.reached[raw]; len(ids) > 0 {
			e.Identities = slices.Clone(ids)
			if len(ids) > 1 {
				e.Ran = append(e.Ran, ledger.CheckAccess)
			}
		}
		switch {
		case !t.fetched:
		case unprobed == "":
			e.Status = ledger.CoverageChecked
		default:
			e.Status = ledger.CoveragePartly
		}
		out = append(out, e)
	}
	slices.SortStableFunc(out, func(a, b ledger.EndpointCoverage) int {
		if c := strings.Compare(a.URL, b.URL); c != 0 {
			return c
		}
		return strings.Compare(a.Method, b.Method)
	})
	return out
}
