package dast

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
)

// browseRead bounds how much of one response a browser page gets. A page's
// script bundle can be several megabytes, more than the probes ever read.
const browseRead = 16 << 20

// BrowseResponse is what Browse returns for one request a browser page made.
type BrowseResponse struct {
	Status int
	Header http.Header
	// Body is the response body, up to 16 MiB, with every operator
	// credential replaced by its marker.
	Body []byte
	// ExchangeID is the recorded exchange.
	ExchangeID string
}

// InScope reports whether the scope allows method on rawURL, without
// sending anything.
func (c *Client) InScope(rawURL, method string) bool {
	u, err := url.Parse(rawURL)
	if err != nil {
		return false
	}
	return c.grant.Permits(sendable(u), method) == nil
}

// Browse sends one request a browser page made, for the browser crawler
// (#243). It is the same path as Do: the scope check, the request cap, the
// rate limit, the operator's credentials and the active identity's session,
// and the recorded exchange. Two things differ: a redirect is not followed
// but returned, because the browser follows it itself and asks again, and
// the body is read up to a larger limit. A request outside the scope
// returns an error wrapping authz.ErrNotAuthorized and sends nothing.
func (c *Client) Browse(ctx context.Context, method, rawURL string, headers map[string]string, body []byte) (BrowseResponse, error) {
	u, err := url.Parse(rawURL)
	if err != nil {
		return BrowseResponse{}, fmt.Errorf("the URL %s could not be parsed, so nothing was sent", show(rawURL, 120))
	}
	u = sendable(u)
	if err := c.grant.Permits(u, method); err != nil {
		return BrowseResponse{}, fmt.Errorf("the request was not sent: %w", err)
	}
	extra, err := cleanHeaders(headers)
	if err != nil {
		return BrowseResponse{}, fmt.Errorf("the request was not sent: %w", err)
	}
	delete(extra, "User-Agent")
	c.mu.Lock()
	who := c.active
	c.mu.Unlock()

	c.sendMu.Lock()
	defer c.sendMu.Unlock()
	h, err := c.send(ctx, who, method, u, extra, body, browseRead)
	if h.ex.Method == "" {
		// Refused before anything was sent (the request cap).
		return BrowseResponse{}, err
	}
	h.ex.Note = "requested by a browser page"
	c.record(&h)
	if err != nil {
		return BrowseResponse{ExchangeID: h.ex.ID}, err
	}
	return BrowseResponse{Status: h.ex.Status, Header: h.header, Body: h.body, ExchangeID: h.ex.ID}, nil
}
