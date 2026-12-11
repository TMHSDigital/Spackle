package engine

import (
	"context"
	"fmt"
	"net/http"
	"sort"
	"strings"

	"github.com/TMHSDigital/spackle/internal/authz"
	"github.com/TMHSDigital/spackle/internal/finding"
	"github.com/TMHSDigital/spackle/internal/redact"
	"github.com/TMHSDigital/spackle/internal/secretcheck"
	"github.com/TMHSDigital/spackle/internal/seed"
)

// secretTransport carries identity checks; tests replace it. The hosts
// are fixed in package secretcheck whatever carries the request.
var secretTransport http.RoundTripper

// maxSecretChecks caps the identity calls of one run.
const maxSecretChecks = 50

// secretVerifyAllowed checks the second switch of --verify-secrets: a
// statement in the trusted config or the scope file that found
// credentials may be used, and no --offline.
func secretVerifyAllowed(opts Options) error {
	if opts.Config.Offline {
		return fmt.Errorf("%w: --verify-secrets sends each found credential to its issuer, and --offline forbids any request off this machine", ErrRefused)
	}
	if opts.Config.Scope.AllowSecretVerification {
		return nil
	}
	if opts.ScopeFile != "" {
		s, err := authz.LoadScopeFile(opts.ScopeFile)
		if err != nil {
			return fmt.Errorf("%w: %w", ErrRefused, err)
		}
		if s.AllowSecretVerification {
			return nil
		}
	}
	return fmt.Errorf("%w: %w", ErrRefused, secretcheck.ErrNotAllowed)
}

// verifySecrets runs an identity check for every built-in secret lead of
// a kind that has one, sets each lead's SecretCheck and severity, and
// returns the note for the report that lists every host contacted.
func verifySecrets(ctx context.Context, leads []seed.Lead) string {
	v := secretcheck.Verifier{Transport: secretTransport}
	done := map[string]secretcheck.Result{}
	perHost := map[string]int{}
	counts := map[string]int{}
	skipped := 0
	for i := range leads {
		l := &leads[i]
		if l.Class != "hardcoded-secret" || l.Source == seed.HistorySource {
			continue
		}
		value, ok := seed.SecretValue(*l)
		if !ok {
			continue
		}
		kind := secretcheck.Classify(l.RuleID, value)
		if !kind.Verifiable {
			continue
		}
		key := redact.Hash(value)
		res, seen := done[key]
		if !seen {
			if len(done) >= maxSecretChecks {
				skipped++
				continue
			}
			res = v.Verify(ctx, kind, value)
			done[key] = res
			if res.Host != "" {
				perHost[res.Host]++
			}
			counts[res.Status]++
		}
		l.SecretCheck = &seed.SecretCheck{Status: res.Status, Kind: kind.Type, Account: res.Account, Endpoint: res.Endpoint, Detail: res.Detail}
		switch {
		case res.Status == secretcheck.Live && !kind.Test:
			l.Severity = "critical"
		case res.Status == secretcheck.Revoked:
			l.Severity = "low"
		}
	}
	if len(done) == 0 {
		return "Secret identity checks (--verify-secrets): no secret of a kind with an identity check was found, so no host was contacted."
	}
	hosts := make([]string, 0, len(perHost))
	for h, n := range perHost {
		hosts = append(hosts, fmt.Sprintf("%s (%d request(s))", h, n))
	}
	sort.Strings(hosts)
	note := fmt.Sprintf("Secret identity checks (--verify-secrets): %d secret(s) checked, %d live, %d revoked, %d unknown. Hosts contacted: %s.",
		len(done), counts[secretcheck.Live], counts[secretcheck.Revoked], counts[secretcheck.Unknown], strings.Join(hosts, ", "))
	if skipped > 0 {
		note += fmt.Sprintf(" %d more were not checked: a run checks at most %d.", skipped, maxSecretChecks)
	}
	return note
}

// applySecretCheck sets the proof and confidence of a secret finding from
// its identity check.
func applySecretCheck(f *finding.Finding, c *seed.SecretCheck) {
	who := ""
	if c.Account != "" {
		who = " Account: " + c.Account + "."
	}
	switch c.Status {
	case secretcheck.Live:
		f.Proof = finding.Proof{Status: finding.ProofDemonstrated, Kind: "identity-check", Command: c.Endpoint,
			Result: c.Detail + who, Artifacts: []string{"identity-check:" + c.Endpoint}}
		f.Confidence = finding.Confidence{Level: finding.ConfidenceDemonstrated,
			Reason: "The issuer's read-only identity check (" + c.Endpoint + ") answered that this credential works. Nothing else was done with it."}
		f.Flaw.Description += " The credential works: " + c.Detail + who
	case secretcheck.Revoked:
		f.Proof = finding.Proof{Status: finding.ProofNotRun, Reason: "Not investigated: the issuer says the credential no longer works (" + c.Detail + ")."}
		f.Confidence = finding.Confidence{Level: finding.ConfidenceHigh,
			Reason: "The value is in the code, and the issuer's identity check (" + c.Endpoint + ") answered that it no longer works. Remove it as housekeeping."}
		f.Flaw.Description += " The issuer says it no longer works: " + c.Detail
	default:
		f.Flaw.Description += " The identity check could not tell whether it works: " + c.Detail
	}
}
