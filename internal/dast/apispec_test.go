package dast

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

// ops renders the operations of a spec as "METHOD base|path?query form=... body unsupported".
func ops(spec *APISpec) []string {
	var out []string
	for _, op := range spec.Operations {
		line := op.Method + " " + strings.Join(op.Bases, ",") + "|" + op.Path
		if len(op.Query) > 0 {
			line += "?" + op.Query.Encode()
		}
		if len(op.Form) > 0 {
			line += " form=" + op.Form.Encode()
		}
		if op.OtherBody {
			line += " body"
		}
		if op.Unsupported != "" {
			line += " unsupported"
		}
		out = append(out, line)
	}
	sort.Strings(out)
	return out
}

func parseFixture(t *testing.T, name, host string) *APISpec {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("testdata", "apispec", name))
	if err != nil {
		t.Fatal(err)
	}
	spec, err := ParseAPISpec([]byte(strings.ReplaceAll(string(raw), "TEST_HOST", host)))
	if err != nil {
		t.Fatalf("ParseAPISpec(%s): %v", name, err)
	}
	return spec
}

func wantOps(t *testing.T, spec *APISpec, want ...string) {
	t.Helper()
	sort.Strings(want)
	if got := ops(spec); strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Fatalf("operations:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

func TestParseOpenAPI3(t *testing.T) {
	spec := parseFixture(t, "openapi.yaml", "")
	if spec.Format != "OpenAPI 3.0.3" || spec.Found != 8 {
		t.Fatalf("format = %q, found = %d", spec.Format, spec.Found)
	}
	// The server variable takes its default, a local $ref is resolved for
	// a parameter, a request body and a schema, a path-level parameter
	// applies to every method, header parameters are left out, and an
	// external $ref makes the operation unsupported.
	wantOps(t, spec,
		"GET /api|/items?limit=1&q=test",
		"POST /api|/items form=count=1&name=widget",
		"GET /api|/items/7",
		"PUT /api|/items/7 body",
		"DELETE /api|/items/7",
		"GET /api|/users/alice/orders?status=open",
		"GET http://outside.test/api|/partners",
		"GET /api|/shared unsupported",
	)
}

func TestParseSwagger2(t *testing.T) {
	spec := parseFixture(t, "swagger.json", "")
	if spec.Format != "Swagger 2.0" || spec.Found != 6 {
		t.Fatalf("format = %q, found = %d", spec.Format, spec.Found)
	}
	wantOps(t, spec,
		"GET /api|/items?limit=1&q=hello",
		"POST /api|/items form=name=widget",
		"GET /api|/items/1",
		"PUT /api|/items/1 body",
		"GET /api|/users/alice/orders?status=open",
		"GET /api|/shared unsupported",
	)
}

func TestParseSwagger2HostAndSchemes(t *testing.T) {
	spec, err := ParseAPISpec([]byte(`{"swagger":"2.0","host":"api.example.test:8443","basePath":"/v1/","schemes":["https","http"],"paths":{"/ping":{"get":{}}}}`))
	if err != nil {
		t.Fatal(err)
	}
	wantOps(t, spec, "GET https://api.example.test:8443/v1/,http://api.example.test:8443/v1/|/ping")
}

func TestParsePostman(t *testing.T) {
	spec := parseFixture(t, "postman.json", "app.test:8080")
	if spec.Format != "Postman collection v2.1" || spec.Found != 6 {
		t.Fatalf("format = %q, found = %d", spec.Format, spec.Found)
	}
	// Collection variables fill {{baseUrl}}, :name path variables take
	// their values, a disabled query entry is left out, a urlencoded body
	// becomes form fields and a raw body is one the probe cannot send.
	wantOps(t, spec,
		"GET http://app.test:8080|/api/items?limit=10&q=hello",
		"GET http://app.test:8080|/api/items/7",
		"POST http://app.test:8080|/api/items form=name=widget",
		"PUT http://app.test:8080|/api/items/7 body",
		"GET http://app.test:8080|/api/users/alice/orders",
		"GET http://outside.test|/api/partners",
	)
}

func TestParsePostmanUnknownVariable(t *testing.T) {
	// A host that is an unknown variable leaves the path, on the start URL.
	spec, err := ParseAPISpec([]byte(`{"info":{"schema":"https://schema.getpostman.com/json/collection/v2.0.0/collection.json"},
		"item":[{"request":{"method":"get","url":"{{host}}/a/{{id}}?x={{v}}"}}]}`))
	if err != nil {
		t.Fatal(err)
	}
	if spec.Format != "Postman collection v2.0" {
		t.Fatalf("format = %q", spec.Format)
	}
	wantOps(t, spec, "GET |/a/test?x=test")
}

func TestParseOpenAPIServerVariablesAndValues(t *testing.T) {
	// JSON, with CRLF line ends and a byte order mark; an absolute server
	// with a variable for the port; an unsafe example falls back to the
	// typed placeholder; a number example keeps its form.
	doc := "\ufeff{\r\n" + `"openapi": "3.1.0",
	"servers": [{"url": "https://{host}:{port}/base", "variables": {"host": {"default": "api.example.test"}, "port": {"default": "8443"}}}],
	"paths": {
		"/files/{name}": {"get": {"parameters": [
			{"name": "name", "in": "path", "schema": {"type": "string", "example": "../etc/passwd"}},
			{"name": "n", "in": "query", "schema": {"type": ["number", "null"], "default": 2.5}},
			{"name": "on", "in": "query", "schema": {"type": "boolean"}},
			{"name": "tag", "in": "query", "examples": {"b": {"value": "second"}, "a": {"value": "first"}}}
		]}},
		"/files/{name}/raw": {"get": {"parameters": [
			{"name": "name", "in": "path", "example": "report 1.pdf"}
		]}}
	}` + "\r\n}"
	spec, err := ParseAPISpec([]byte(doc))
	if err != nil {
		t.Fatal(err)
	}
	if spec.Format != "OpenAPI 3.1.0" {
		t.Fatalf("format = %q", spec.Format)
	}
	wantOps(t, spec,
		"GET https://api.example.test:8443/base|/files/test?n=2.5&on=true&tag=first",
		"GET https://api.example.test:8443/base|/files/report%201.pdf/raw",
	)
}

func TestParseRefLoopIsUnsupported(t *testing.T) {
	doc := `openapi: "3.0.0"
paths:
  /a:
    get:
      parameters:
        - $ref: "#/components/parameters/A"
  /b:
    get:
      parameters:
        - $ref: "#/components/parameters/Missing"
components:
  parameters:
    A:
      $ref: "#/components/parameters/B"
    B:
      $ref: "#/components/parameters/A"
`
	spec, err := ParseAPISpec([]byte(doc))
	if err != nil {
		t.Fatal(err)
	}
	wantOps(t, spec, "GET |/a unsupported", "GET |/b unsupported")
}

func TestParseAPISpecRefusesOtherFiles(t *testing.T) {
	for name, doc := range map[string]string{
		"empty":          "",
		"not a mapping":  "- a\n- b\n",
		"openapi 2":      `{"openapi": "2.0", "paths": {}}`,
		"swagger 1.2":    `{"swagger": "1.2", "apis": []}`,
		"postman v1":     `{"id": "x", "name": "old", "requests": []}`,
		"broken yaml":    "openapi: [3.0\n",
		"something else": `{"name": "package", "version": "1.0.0"}`,
	} {
		if _, err := ParseAPISpec([]byte(doc)); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
}

func TestParseAPISpecOperationCap(t *testing.T) {
	var b strings.Builder
	b.WriteString("openapi: 3.0.0\npaths:\n")
	for i := 0; i < maxSpecOperations+1; i++ {
		fmt.Fprintf(&b, "  /p%04d:\n    get: {}\n", i)
	}
	spec, err := ParseAPISpec([]byte(b.String()))
	if err != nil {
		t.Fatal(err)
	}
	if spec.Found != maxSpecOperations+1 || len(spec.Operations) != maxSpecOperations {
		t.Fatalf("found = %d, kept = %d", spec.Found, len(spec.Operations))
	}
	// Path order: the last path is the one cut.
	if last := spec.Operations[len(spec.Operations)-1].Path; last != fmt.Sprintf("/p%04d", maxSpecOperations-1) {
		t.Fatalf("last kept path = %s", last)
	}
}

func TestReadAPISpecSizeCap(t *testing.T) {
	dir := t.TempDir()
	big := filepath.Join(dir, "big.yaml")
	body := "openapi: 3.0.0\npaths: {}\n# " + strings.Repeat("x", MaxAPISpecBytes) + "\n"
	if err := os.WriteFile(big, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadAPISpec(big); err == nil || !strings.Contains(err.Error(), "larger than") {
		t.Fatalf("err = %v", err)
	}
	if _, err := ReadAPISpec(filepath.Join(dir, "missing.yaml")); err == nil {
		t.Fatal("a missing file was read")
	}
	if _, err := ReadAPISpec(dir); err == nil {
		t.Fatal("a directory was read")
	}
	spec, err := ReadAPISpec(filepath.Join("testdata", "apispec", "openapi.yaml"))
	if err != nil || spec.Found != 8 {
		t.Fatalf("spec = %+v, err = %v", spec, err)
	}
}

// itemAPI answers what the fixtures describe under /api. GET /api/items
// and POST /api/items write a parameter into HTML unescaped.
func itemAPI(t *testing.T) (*httptest.Server, *hitLog) {
	t.Helper()
	log := &hitLog{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		log.add(r)
		_ = r.ParseForm()
		switch {
		case r.URL.Path == "/":
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"service":"items"}`)
		case r.URL.Path == "/api/items" && r.Method == http.MethodGet:
			w.Header().Set("Content-Type", "text/html")
			_, _ = io.WriteString(w, "<html><body>Results for "+r.Form.Get("q")+"</body></html>")
		case r.URL.Path == "/api/items" && r.Method == http.MethodPost:
			w.Header().Set("Content-Type", "text/html")
			_, _ = io.WriteString(w, "<html><body>Created "+r.PostForm.Get("name")+"</body></html>")
		case strings.HasPrefix(r.URL.Path, "/api/items/"), strings.HasPrefix(r.URL.Path, "/api/users/"):
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"ok":true}`)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	return srv, log
}

func specEndpoints(res Result) []string {
	var out []string
	for _, ep := range res.Endpoints {
		if ep.Source == "spec" {
			out = append(out, ep.Method+" "+ep.Path)
		}
	}
	sort.Strings(out)
	return out
}

func TestBaselineSeedsAPISpec(t *testing.T) {
	for _, tc := range []struct {
		file  string
		gets  []string
		notes []string
	}{
		{"openapi.yaml", []string{"GET /api/items", "GET /api/items/7", "GET /api/users/alice/orders"},
			[]string{"8 operation(s) found, 3 added to the crawl, 1 refused by the scope, 3 skipped as unsafe", "1 skipped for an unsupported feature", "3 of 8 operation(s)"}},
		{"swagger.json", []string{"GET /api/items", "GET /api/items/1", "GET /api/users/alice/orders"},
			[]string{"6 operation(s) found, 3 added to the crawl, 0 refused by the scope, 2 skipped as unsafe", "1 skipped for an unsupported feature"}},
		{"postman.json", []string{"GET /api/items", "GET /api/items/7", "GET /api/users/alice/orders"},
			[]string{"6 operation(s) found, 3 added to the crawl, 1 refused by the scope, 2 skipped as unsafe"}},
	} {
		t.Run(tc.file, func(t *testing.T) {
			srv, log := itemAPI(t)
			spec := parseFixture(t, tc.file, hostOf(t, srv.URL))
			res := baseline(t, clientFor(t, srv.URL, "", ClientOptions{}), srv.URL+"/", Options{Spec: spec})
			if got := specEndpoints(res); strings.Join(got, ",") != strings.Join(tc.gets, ",") {
				t.Fatalf("spec endpoints = %v, want %v", got, tc.gets)
			}
			// Every GET operation was requested, and the query parameters
			// were probed: q is written into the page unescaped.
			for _, p := range tc.gets {
				if log.count(p) == 0 {
					t.Errorf("%s was not requested", p)
				}
			}
			xss := one(t, res.Leads, "xss", "")
			if xss.Endpoint != "/api/items" || xss.Param != "q" || xss.Method != http.MethodGet {
				t.Fatalf("xss lead = %+v", xss)
			}
			if n := log.count("POST ") + log.count("PUT ") + log.count("DELETE "); n != 0 {
				t.Fatalf("%d unsafe request(s) were sent with a safe scope: %v", n, log.paths)
			}
			if log.count("GET /api/shared") != 0 || log.count("GET /api/partners") != 0 {
				t.Fatalf("an unsupported or off-scope operation was requested: %v", log.paths)
			}
			notes := strings.Join(res.Notes, "\n")
			for _, want := range tc.notes {
				if !strings.Contains(notes, want) {
					t.Errorf("notes lack %q:\n%s", want, notes)
				}
			}
		})
	}
}

func TestBaselineAPISpecUnsafeMethodsWhenAllowed(t *testing.T) {
	srv, log := itemAPI(t)
	spec := parseFixture(t, "openapi.yaml", "")
	res := baseline(t, clientFor(t, srv.URL, "allow_unsafe_methods = true", ClientOptions{}), srv.URL+"/", Options{Spec: spec})
	got := specEndpoints(res)
	want := "GET /api/items,GET /api/items/7,GET /api/users/alice/orders,POST /api/items,PUT /api/items/7"
	if strings.Join(got, ",") != want {
		t.Fatalf("spec endpoints = %v, want %s", got, want)
	}
	// The form body of POST /api/items is probed; the JSON body of PUT is
	// recorded but not sent, and DELETE is never added.
	if log.count("POST /api/items") == 0 {
		t.Fatal("the form operation was not probed")
	}
	if log.count("PUT ") != 0 || log.count("DELETE ") != 0 {
		t.Fatalf("a JSON body or a DELETE was sent: %v", log.paths)
	}
	var post bool
	for _, l := range find(res.Leads, "xss", "") {
		if l.Method == http.MethodPost && l.Param == "name" && l.Endpoint == "/api/items" {
			post = true
		}
	}
	if !post {
		t.Fatalf("the reflected form field was not found:\n%s", describe(res.Leads))
	}
	notes := strings.Join(res.Notes, "\n")
	for _, w := range []string{"8 operation(s) found, 5 added to the crawl, 1 refused by the scope, 0 skipped as unsafe", "1 not added", "1 operation(s) take a body that is not a form"} {
		if !strings.Contains(notes, w) {
			t.Errorf("notes lack %q:\n%s", w, notes)
		}
	}
}

func TestBaselineAPISpecPathPrefixes(t *testing.T) {
	// A path prefix narrows the spec as it narrows links: /api/users is
	// outside /api/items and is refused by the scope.
	srv, log := itemAPI(t)
	spec := parseFixture(t, "openapi.yaml", "")
	c := clientFor(t, srv.URL+"/api/items", `path_prefixes = ["/api/items"]`, ClientOptions{})
	u, _ := url.Parse(srv.URL + "/api/items")
	res, err := Baseline(context.Background(), c, u, Options{Spec: spec})
	if err != nil {
		t.Fatal(err)
	}
	if log.count("GET /api/users") != 0 {
		t.Fatal("an operation outside the path prefixes was requested")
	}
	if log.count("GET /api/items/7") == 0 {
		t.Fatal("an operation inside the path prefixes was not requested")
	}
	if !strings.Contains(strings.Join(res.Notes, "\n"), "2 refused by the scope") {
		t.Fatalf("notes = %v", res.Notes)
	}
}

func TestBaselineAPISpecCapNote(t *testing.T) {
	srv, _ := itemAPI(t)
	spec := &APISpec{Format: "OpenAPI 3.0.0", Found: maxSpecOperations + 5}
	spec.Operations = []SpecOperation{{Method: "GET", Path: "/api/items/1"}}
	res := baseline(t, clientFor(t, srv.URL, "", ClientOptions{}), srv.URL+"/", Options{Spec: spec})
	if !strings.Contains(strings.Join(res.Notes, "\n"), fmt.Sprintf("Only the first %d of %d API operations were read", maxSpecOperations, maxSpecOperations+5)) {
		t.Fatalf("notes = %v", res.Notes)
	}
}
