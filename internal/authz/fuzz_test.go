package authz

import (
	"net/url"
	"path"
	"strings"
	"testing"
)

// FuzzRequestPath checks the path the scope gate compares with the scope
// prefixes: whatever the request URL holds, an accepted path is clean,
// absolute and free of "..", so a prefix match cannot be escaped by a
// spelling the gate let through (#203).
func FuzzRequestPath(f *testing.F) {
	for _, s := range []string{
		"/", "", "/api/v1/users", "/api/../admin", "/api/%2e%2e/admin", "/a/%252e%252e/b",
		"/app/..;/admin", "/a/%2fb", "/a\\b", "/a/.%00./b", "/a/․․/b", "/a/..%20/b",
		"//double//slash", "/a/./b/", "/a/b/..", "/%C0%AE%C0%AE/x", "/x;jsessionid=1", "relative",
	} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, raw string) {
		u, err := url.Parse("http://example.test" + raw)
		if err != nil {
			return
		}
		p, err := requestPath(u)
		if err != nil {
			return
		}
		if !strings.HasPrefix(p, "/") {
			t.Fatalf("requestPath(%q) = %q, which does not start with /", raw, p)
		}
		if path.Clean(p) != p {
			t.Fatalf("requestPath(%q) = %q, which is not clean", raw, p)
		}
		for _, seg := range strings.Split(p, "/") {
			if seg == ".." {
				t.Fatalf("requestPath(%q) = %q, which holds a .. segment", raw, p)
			}
		}
	})
}
