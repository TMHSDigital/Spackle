package exposure

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"
)

// HIBPURL is the Have I Been Pwned API the breach lookup calls.
const HIBPURL = "https://haveibeenpwned.com/api/v3/"

// ErrBreachNotAllowed is returned when a breach lookup was not asked for
// explicitly, or no key is set.
var ErrBreachNotAllowed = errors.New("breach lookup not allowed")

// BreachOptions configure a breach lookup.
type BreachOptions struct {
	Domain string
	// Allowed is the operator's explicit request (the --breaches flag).
	// Without it nothing is sent.
	Allowed bool
	// Key is the API key, read from the environment variable the config
	// names. Without it nothing is sent.
	Key string
	// KeyEnv names that variable, for messages.
	KeyEnv string
	// ShowEmails keeps the account names in the result; otherwise each is
	// masked as its first letter and the domain.
	ShowEmails bool
	// BaseURL replaces HIBPURL, for tests.
	BaseURL string
	HTTP    *http.Client
}

// Account is one account of the domain that appears in breaches.
type Account struct {
	Email    string   `json:"email"`
	Breaches []string `json:"breaches"`
}

// BreachResult is what the breach service knows about the domain.
type BreachResult struct {
	Domain   string         `json:"domain"`
	Accounts []Account      `json:"accounts"`
	Breaches map[string]int `json:"accounts_per_breach"`
	Masked   bool           `json:"emails_masked"`
}

// Breaches asks Have I Been Pwned which accounts of the domain appear in
// known breaches. The service answers only for a domain whose control the
// key's owner verified with it. Nothing is sent unless the lookup is
// allowed and a key is set.
func Breaches(ctx context.Context, o BreachOptions) (BreachResult, error) {
	if !o.Allowed {
		return BreachResult{}, fmt.Errorf("%w: a breach lookup sends the domain to a third-party service, so it runs only with --breaches", ErrBreachNotAllowed)
	}
	if strings.TrimSpace(o.Key) == "" {
		return BreachResult{}, fmt.Errorf("%w: no API key is set: put a Have I Been Pwned key in the environment variable %s", ErrBreachNotAllowed, o.KeyEnv)
	}
	base := o.BaseURL
	if base == "" {
		base = HIBPURL
	}
	// The key travels in a custom header, which a followed redirect would
	// carry to the next host, so a redirect is never followed. A client
	// the caller passes is copied, not changed.
	hc := &http.Client{Timeout: 30 * time.Second}
	if o.HTTP != nil {
		c := *o.HTTP
		hc = &c
	}
	hc.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimSuffix(base, "/")+"/breacheddomain/"+url.PathEscape(o.Domain), nil)
	if err != nil {
		return BreachResult{}, err
	}
	req.Header.Set("hibp-api-key", o.Key)
	req.Header.Set("User-Agent", "spackle (authorized security testing)")
	resp, err := hc.Do(req)
	if err != nil {
		return BreachResult{}, fmt.Errorf("the breach service could not be reached: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 16<<20))
	if err != nil {
		return BreachResult{}, err
	}
	switch resp.StatusCode {
	case http.StatusOK:
	case http.StatusNotFound:
		body = []byte("{}") // no account of the domain is in a breach
	case http.StatusUnauthorized:
		return BreachResult{}, errors.New("the breach service refused the key: check the key in " + o.KeyEnv)
	case http.StatusForbidden:
		return BreachResult{}, errors.New("the breach service refused the domain: verify control of " + o.Domain + " in your Have I Been Pwned dashboard first")
	case http.StatusTooManyRequests:
		return BreachResult{}, errors.New("the breach service rate-limited the request: try again later")
	case http.StatusMovedPermanently, http.StatusFound, http.StatusSeeOther, http.StatusTemporaryRedirect, http.StatusPermanentRedirect:
		return BreachResult{}, fmt.Errorf("the breach service answered with a redirect (status %d), which is not followed", resp.StatusCode)
	default:
		return BreachResult{}, fmt.Errorf("the breach service answered with status %d", resp.StatusCode)
	}
	var raw map[string][]string
	if err := json.Unmarshal(body, &raw); err != nil {
		return BreachResult{}, fmt.Errorf("the breach service's answer is not what was expected: %w", err)
	}
	out := BreachResult{Domain: o.Domain, Accounts: []Account{}, Breaches: map[string]int{}, Masked: !o.ShowEmails}
	for alias, names := range raw {
		email := strings.ToLower(alias) + "@" + o.Domain
		if !o.ShowEmails {
			email = MaskEmail(email)
		}
		sort.Strings(names)
		out.Accounts = append(out.Accounts, Account{Email: email, Breaches: names})
		for _, n := range names {
			out.Breaches[n]++
		}
	}
	sort.Slice(out.Accounts, func(i, j int) bool {
		if len(out.Accounts[i].Breaches) != len(out.Accounts[j].Breaches) {
			return len(out.Accounts[i].Breaches) > len(out.Accounts[j].Breaches)
		}
		return out.Accounts[i].Email < out.Accounts[j].Email
	})
	return out, nil
}

// MaskEmail keeps the first character of the local part and the domain:
// "jane.doe@example.gov" becomes "j***@example.gov".
func MaskEmail(email string) string {
	local, domain, ok := strings.Cut(email, "@")
	if !ok || local == "" {
		return "***"
	}
	return string([]rune(local)[:1]) + "***@" + domain
}
