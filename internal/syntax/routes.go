package syntax

import (
	"path"
	"strings"
)

// Route is an HTTP route the code registers.
type Route struct {
	// Method is the HTTP method in upper case, or "" when the route
	// answers any method (http.HandleFunc, Flask's @route without methods).
	Method string
	// Path is the route as registered, with the prefix of the group or
	// router it is registered on when that is visible in the same file.
	Path string
	// Handler names the function that serves it, as written, or
	// "<inline>" for a function written in place.
	Handler string
	Line    int
	// From says how the route was found: "decorator", "router-call",
	// "group", "url-pattern" or "file-convention".
	From string
}

// routeMethods maps a registration method name to its HTTP method, for
// the routers of the four languages: net/http and chi (Get), gin and echo
// (GET), Express, Koa and Fastify (get), Flask and FastAPI (get, route).
var routeMethods = map[string]string{
	"get": "GET", "post": "POST", "put": "PUT", "patch": "PATCH", "delete": "DELETE", "head": "HEAD", "options": "OPTIONS",
	"all": "", "route": "", "api_route": "", "websocket": "", "any": "", "handle": "", "handlefunc": "", "use": "",
}

// routeMethod returns the HTTP method of a registration call by its name,
// and whether the name registers a route at all.
func routeMethod(name string) (string, bool) {
	m, ok := routeMethods[strings.ToLower(name)]
	return m, ok
}

// splitPattern splits a Go 1.22 ServeMux pattern ("GET /items/{id}") into
// its method and path.
func splitPattern(p string) (string, string) {
	if i := strings.IndexByte(p, ' '); i > 0 && !strings.HasPrefix(p, "/") {
		m := strings.ToUpper(p[:i])
		return m, strings.TrimSpace(p[i+1:])
	}
	return "", p
}

// joinRoute puts a group prefix and a route path together.
func joinRoute(prefix, p string) string {
	if prefix == "" {
		return p
	}
	if p == "" || p == "/" {
		return prefix
	}
	return strings.TrimSuffix(prefix, "/") + "/" + strings.TrimPrefix(p, "/")
}

// nextRoute is the route path of a Next.js route handler or API route,
// from where its file sits: app/users/[id]/route.ts serves /users/[id],
// pages/api/users.ts serves /api/users. It is "" for any other file.
func nextRoute(rel string) string {
	p := strings.TrimSuffix(rel, path.Ext(rel))
	segs := strings.Split(p, "/")
	for i, s := range segs {
		switch {
		case s == "app" && segs[len(segs)-1] == "route":
			var out []string
			for _, d := range segs[i+1 : len(segs)-1] {
				// A route group "(admin)" is not part of the URL.
				if strings.HasPrefix(d, "(") && strings.HasSuffix(d, ")") {
					continue
				}
				out = append(out, d)
			}
			return "/" + strings.Join(out, "/")
		case s == "pages" && i+1 < len(segs) && segs[i+1] == "api":
			r := "/" + strings.Join(segs[i+1:], "/")
			return strings.TrimSuffix(r, "/index")
		}
	}
	return ""
}
