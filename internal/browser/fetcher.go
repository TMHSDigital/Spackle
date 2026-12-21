package browser

import (
	"context"
	"errors"

	"github.com/TMHSDigital/spackle/internal/authz"
	"github.com/TMHSDigital/spackle/internal/dast"
)

// ClientFetcher answers a page's requests through the scope-bound client:
// each one is checked against the scope, counted against the request cap,
// paced and recorded like any other request of the run. A request outside
// the scope, or one the cap no longer allows, is blocked.
func ClientFetcher(c *dast.Client) Fetcher {
	return func(ctx context.Context, r Request) (Response, error) {
		resp, err := c.Browse(dast.WithSender(ctx, "a page the browser rendered"), r.Method, r.URL, r.Headers, r.Body)
		switch {
		case errors.Is(err, authz.ErrNotAuthorized), errors.Is(err, dast.ErrRequestCap):
			return Response{}, ErrBlocked
		case err != nil:
			return Response{}, err
		}
		return Response{Status: resp.Status, Header: resp.Header, Body: resp.Body}, nil
	}
}
