package llm

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/TMHSDigital/spackle/internal/textx"
)

// maxResponseBytes caps a provider response so a faulty endpoint cannot
// exhaust memory. It is a variable only so tests can lower it.
var maxResponseBytes int64 = 32 << 20

// retryWait returns how long doJSON waits before the given attempt, counted
// from 1. It is a variable only so tests can shorten the wait.
var retryWait = func(attempt int) time.Duration {
	return time.Duration(attempt-1) * 2 * time.Second
}

// maxRetryAfter caps the wait a provider can ask for with Retry-After. A
// longer request is cut to it: the retry may still fail, but a run is never
// held for minutes by one header.
const maxRetryAfter = 60 * time.Second

// sleep waits for d or until ctx ends. It is a variable only so tests can
// see the wait without taking it.
var sleep = func(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		return ctx.Err()
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

// parseRetryAfter reads a Retry-After header, either a number of seconds or
// an HTTP date, as a wait from now. A missing, malformed or past value is 0.
func parseRetryAfter(v string, now time.Time) time.Duration {
	v = strings.TrimSpace(v)
	if v == "" {
		return 0
	}
	if secs, err := strconv.ParseInt(v, 10, 64); err == nil {
		if secs <= 0 {
			return 0
		}
		if secs > int64(maxRetryAfter/time.Second) {
			return maxRetryAfter
		}
		return time.Duration(secs) * time.Second
	}
	if at, err := http.ParseTime(v); err == nil {
		if d := at.Sub(now); d > 0 {
			return min(d, maxRetryAfter)
		}
	}
	return 0
}

// transportError marks a request that did not reach the provider or got no
// answer from it: a network failure, not an answer the provider gave.
type transportError struct{ err error }

func (e *transportError) Error() string { return e.err.Error() }
func (e *transportError) Unwrap() error { return e.err }

// IsProviderFailure reports whether err is the provider failing rather than
// the request being wrong: a rate limit, a server error or overload, or a
// network failure on the way, once the retries are spent. The same request
// can succeed later. A cancelled or timed-out run is not one.
func IsProviderFailure(err error) bool {
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return false
	}
	var apiErr *APIError
	if errors.As(err, &apiErr) {
		return apiErr.Retryable()
	}
	var te *transportError
	return errors.As(err, &te)
}

// errUndecodable marks a response with a success status whose body could not
// be decoded. The provider has already done, and charged for, the work, so
// doJSON does not send the request again.
type errUndecodable struct{ err error }

func (e *errUndecodable) Error() string { return e.err.Error() }
func (e *errUndecodable) Unwrap() error { return e.err }

// spentOn returns what a failed call still used. When the provider
// answered with a success status and a body that could not be decoded, it
// did the work and charged for it: the request's input is counted,
// estimated from its length, and the output, which cannot be read, is not.
// Any other failure used nothing.
func spentOn(err error, req Request) Usage {
	var u *errUndecodable
	if errors.As(err, &u) {
		return Usage{InputTokens: EstimateRequestTokens(req), Estimated: true}
	}
	return Usage{}
}

// doJSON sends a JSON request and decodes a JSON response, retrying
// transient failures with backoff. headers must not be logged: they carry
// the API key.
func doJSON(ctx context.Context, client *http.Client, provider, method, url string, headers map[string]string, body, out any) error {
	var payload []byte
	if body != nil {
		var err error
		if payload, err = json.Marshal(body); err != nil {
			return fmt.Errorf("encode %s request: %w", provider, err)
		}
	}
	const attempts = 3
	var lastErr error
	for attempt := 1; attempt <= attempts; attempt++ {
		if attempt > 1 {
			// A provider that says when to come back (a rate limit, most
			// often) is waited for, up to maxRetryAfter; the fixed backoff
			// is the least wait either way.
			wait := retryWait(attempt)
			var apiErr *APIError
			if errors.As(lastErr, &apiErr) && apiErr.RetryAfter > wait {
				wait = apiErr.RetryAfter
			}
			// A wait that would outlast the deadline ends in no answer:
			// report the provider's error now instead.
			if deadline, ok := ctx.Deadline(); ok && time.Until(deadline) <= wait {
				return lastErr
			}
			if err := sleep(ctx, wait); err != nil {
				return err
			}
		}
		err := doOnce(ctx, client, provider, method, url, headers, payload, out)
		if err == nil {
			return nil
		}
		lastErr = err
		var apiErr *APIError
		if errors.As(err, &apiErr) && !apiErr.Retryable() {
			return err
		}
		var undecodable *errUndecodable
		if errors.As(err, &undecodable) {
			return err
		}
		if errors.Is(err, ErrOffline) || errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
			return err
		}
	}
	return lastErr
}

func doOnce(ctx context.Context, client *http.Client, provider, method, url string, headers map[string]string, payload []byte, out any) error {
	var rd io.Reader
	if payload != nil {
		rd = bytes.NewReader(payload)
	}
	req, err := http.NewRequestWithContext(ctx, method, url, rd)
	if err != nil {
		// The parse error quotes the whole URL, query included, and a key
		// may be in the query. It is not repeated.
		return fmt.Errorf("build %s request: the endpoint URL is not valid; check base_url (it must be an absolute http or https URL)", provider)
	}
	if payload != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "spackle")
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := client.Do(req)
	if err != nil {
		if errors.Is(err, ErrOffline) {
			return err
		}
		// The run was stopped or ran out of time while the request was in
		// flight: report that, not a network failure. The context's own
		// error is wrapped so callers can still match it.
		if cerr := ctx.Err(); cerr != nil {
			return fmt.Errorf("%s request stopped: %w", provider, cerr)
		}
		return &transportError{fmt.Errorf("%s request failed: %w. Check the network and base_url", provider, textx.TrimSuffixPeriod(scrubURLError(err)))}
	}
	defer func() { _ = resp.Body.Close() }()
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes))
	if err != nil {
		return fmt.Errorf("read %s response: %w", provider, err)
	}
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return &APIError{Provider: provider, Status: resp.StatusCode, Message: errorMessage(data), RetryAfter: parseRetryAfter(resp.Header.Get("Retry-After"), time.Now())}
	}
	if out == nil {
		return nil
	}
	if err := json.Unmarshal(data, out); err != nil {
		return &errUndecodable{fmt.Errorf("%s returned a response that is not the expected JSON: %w. Check that base_url points at the API root", provider, err)}
	}
	return nil
}

// scrubURLError keeps a transport error from echoing a URL that might hold
// credentials in its query string (some Azure-style endpoints do).
func scrubURLError(err error) error {
	return errors.New(urlQuery.ReplaceAllString(err.Error(), "$1?[query removed]"))
}

// urlQuery matches the query string of every URL in a message, up to a
// quote, white space or the end. A colon does not end it: a query value
// can itself be a URL or a time.
var urlQuery = regexp.MustCompile(`([A-Za-z][A-Za-z0-9+.-]*://[^\s"?#]*)\?[^\s"]*`)

// errorMessage extracts a human-readable message from a provider error body.
func errorMessage(data []byte) string {
	var shapes struct {
		Error json.RawMessage `json:"error"`
		Msg   string          `json:"message"`
	}
	if json.Unmarshal(data, &shapes) == nil {
		if len(shapes.Error) > 0 {
			var obj struct {
				Message string `json:"message"`
				Type    string `json:"type"`
			}
			if json.Unmarshal(shapes.Error, &obj) == nil && obj.Message != "" {
				return textx.Clip(obj.Message, 400)
			}
			var s string
			if json.Unmarshal(shapes.Error, &s) == nil && s != "" {
				return textx.Clip(s, 400)
			}
		}
		if shapes.Msg != "" {
			return textx.Clip(shapes.Msg, 400)
		}
	}
	return textx.Clip(strings.TrimSpace(string(data)), 400)
}
