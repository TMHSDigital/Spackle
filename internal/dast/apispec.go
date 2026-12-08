package dast

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"go.yaml.in/yaml/v4"
)

// Bounds on an API description. The file is the operator's, but it is often
// generated or downloaded, and its size decides how much the crawl does.
const (
	// MaxAPISpecBytes is the largest API description that is read.
	MaxAPISpecBytes = 4 << 20
	// maxSpecOperations is how many operations one description may add.
	maxSpecOperations = 2000
	// maxRefHops bounds a chain of local $ref, which may also loop.
	maxRefHops = 16
	// maxPostmanDepth bounds how deeply Postman folders are followed.
	maxPostmanDepth = 32
)

// APISpec is what the crawl takes from an OpenAPI 3, Swagger 2.0 or Postman
// collection v2 file: one entry per operation, with the values needed to
// request it. The file's text (descriptions, examples) is target-adjacent
// content: it is only read for these values, never executed, and none of it
// reaches a model except through the requests and responses it leads to.
type APISpec struct {
	// Format names the kind of file, for example "OpenAPI 3.0.3".
	Format string
	// Operations holds at most maxSpecOperations entries, in path order
	// for OpenAPI and Swagger and in file order for Postman.
	Operations []SpecOperation
	// Found is the number of operations in the file, before the cap.
	Found int
}

// SpecOperation is one method on one path of an API description.
type SpecOperation struct {
	Method string
	// Bases are the base URLs to try, in order: absolute, or relative to
	// the start URL. The first one the scope permits is used. Empty means
	// the start URL's host.
	Bases []string
	// Path is the escaped path below a base, with path parameters filled
	// in from the file's examples or with typed placeholders.
	Path string
	// Query and Form hold the query and form parameters by name, with the
	// file's example value or a typed placeholder.
	Query url.Values
	Form  url.Values
	// OtherBody is set when the operation takes a body that is not a
	// form (JSON, XML, a file), which the probe does not send.
	OtherBody bool
	// Unsupported says why the operation cannot be requested (an external
	// or unresolved $ref, a path that does not parse), or is empty.
	Unsupported string
}

// ReadAPISpec reads and parses the API description in file. The file is read
// from this machine only; nothing is fetched from the target or elsewhere.
func ReadAPISpec(file string) (*APISpec, error) {
	f, err := os.Open(file) //nolint:gosec // the operator names their own API description
	if err != nil {
		return nil, fmt.Errorf("the API description %q cannot be read: %w. Give the path of an OpenAPI, Swagger or Postman file on this machine", show(file, 200), err)
	}
	defer func() { _ = f.Close() }()
	if st, err := f.Stat(); err != nil || st.IsDir() {
		return nil, fmt.Errorf("the API description %q is not a file. Give the path of an OpenAPI, Swagger or Postman file on this machine", show(file, 200))
	}
	data, err := io.ReadAll(io.LimitReader(f, MaxAPISpecBytes+1))
	if err != nil {
		return nil, fmt.Errorf("the API description %q cannot be read: %w", show(file, 200), err)
	}
	if len(data) > MaxAPISpecBytes {
		return nil, fmt.Errorf("the API description %q is larger than %d MiB, the most that is read. Split it, or keep the paths you want tested", show(file, 200), MaxAPISpecBytes>>20)
	}
	spec, err := ParseAPISpec(data)
	if err != nil {
		return nil, fmt.Errorf("the API description %q: %w", show(file, 200), err)
	}
	return spec, nil
}

// ParseAPISpec reads an OpenAPI 3, Swagger 2.0 or Postman collection v2
// document, in JSON or YAML. The format is told by the content, not by a
// file name. Fields the crawl does not use are ignored.
func ParseAPISpec(data []byte) (*APISpec, error) {
	data = bytes.TrimPrefix(data, []byte{0xEF, 0xBB, 0xBF})
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 {
		return nil, errors.New("the file is empty")
	}
	var raw any
	if trimmed[0] == '{' || trimmed[0] == '[' {
		if err := json.Unmarshal(trimmed, &raw); err != nil {
			return nil, fmt.Errorf("the file is not valid JSON: %w", err)
		}
	} else if err := yaml.Unmarshal(data, &raw); err != nil {
		return nil, fmt.Errorf("the file is not valid YAML or JSON: %w", err)
	}
	root := mapOf(plain(raw))
	if root == nil {
		return nil, errors.New("the file does not hold a mapping at the top level, so it is not an OpenAPI, Swagger or Postman document")
	}
	d := &specDoc{root: root, spec: &APISpec{}}
	switch {
	case root["openapi"] != nil:
		v := scalar(root["openapi"])
		if !strings.HasPrefix(v, "3") {
			return nil, fmt.Errorf("the OpenAPI version %q is not supported. Use an OpenAPI 3.x, Swagger 2.0 or Postman collection v2 file", show(v, 20))
		}
		d.spec.Format = "OpenAPI 3"
		if openAPIVersion.MatchString(v) {
			d.spec.Format = "OpenAPI " + v
		}
		d.paths(true)
	case root["swagger"] != nil:
		if v := scalar(root["swagger"]); v != "2.0" && v != "2" {
			return nil, fmt.Errorf("the Swagger version %q is not supported. Use an OpenAPI 3.x, Swagger 2.0 or Postman collection v2 file", show(v, 20))
		}
		d.spec.Format = "Swagger 2.0"
		d.paths(false)
	case postmanVersion(root) != "":
		d.spec.Format = "Postman collection " + postmanVersion(root)
		d.postman()
	default:
		return nil, errors.New("the file is not an OpenAPI 3.x, Swagger 2.0 or Postman collection v2 document (it has no openapi or swagger key, and no Postman collection schema)")
	}
	return d.spec, nil
}

var openAPIVersion = regexp.MustCompile(`^3\.\d+(\.\d+)?$`)

// specDoc is one document being read.
type specDoc struct {
	root obj
	spec *APISpec
}

type obj = map[string]any

func mapOf(v any) obj    { m, _ := v.(obj); return m }
func listOf(v any) []any { l, _ := v.([]any); return l }
func strOf(v any) string { s, _ := v.(string); return s }
func sortedKeys(m obj) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

// plain turns YAML's maps with non-string keys (a response code written
// as 200) into maps with string keys, so the walk sees one shape.
func plain(v any) any {
	switch t := v.(type) {
	case map[string]any:
		for k, e := range t {
			t[k] = plain(e)
		}
		return t
	case map[any]any:
		m := make(obj, len(t))
		for k, e := range t {
			m[fmt.Sprint(k)] = plain(e)
		}
		return m
	case []any:
		for i, e := range t {
			t[i] = plain(e)
		}
		return t
	}
	return v
}

// scalar returns a string, number or boolean as text, and "" for anything
// else.
func scalar(v any) string {
	switch t := v.(type) {
	case string:
		return t
	case bool:
		return strconv.FormatBool(t)
	case int:
		return strconv.Itoa(t)
	case int64:
		return strconv.FormatInt(t, 10)
	case uint64:
		return strconv.FormatUint(t, 10)
	case float64:
		return strconv.FormatFloat(t, 'f', -1, 64)
	}
	return ""
}

// add records one operation, keeping at most maxSpecOperations.
func (d *specDoc) add(op SpecOperation) {
	d.spec.Found++
	if len(d.spec.Operations) < maxSpecOperations {
		d.spec.Operations = append(d.spec.Operations, op)
	}
}

var (
	errExternalRef   = errors.New("an external $ref")
	errUnresolvedRef = errors.New("a $ref that does not resolve")
)

// deref follows local $ref ("#/components/parameters/x") to what they name.
// An external reference (another file, a URL) is never followed.
func (d *specDoc) deref(v any) (any, error) {
	for range maxRefHops {
		m := mapOf(v)
		ref, ok := m["$ref"].(string)
		if !ok {
			return v, nil
		}
		if !strings.HasPrefix(ref, "#/") {
			return nil, errExternalRef
		}
		var cur any = d.root
		for _, tok := range strings.Split(ref[2:], "/") {
			tok = strings.NewReplacer("~1", "/", "~0", "~").Replace(tok)
			if un, err := url.PathUnescape(tok); err == nil {
				tok = un
			}
			switch c := cur.(type) {
			case obj:
				cur, ok = c[tok]
			case []any:
				i, err := strconv.Atoi(tok)
				ok = err == nil && i >= 0 && i < len(c)
				if ok {
					cur = c[i]
				}
			default:
				ok = false
			}
			if !ok {
				return nil, errUnresolvedRef
			}
		}
		v = cur
	}
	return nil, errUnresolvedRef
}

// methods are the operation keys of an OpenAPI or Swagger path item.
var methods = []string{"get", "head", "options", "post", "put", "patch", "delete", "trace"}

// paths reads the operations of an OpenAPI 3 (oa3) or Swagger 2.0 document.
func (d *specDoc) paths(oa3 bool) {
	var rootBases []string
	if oa3 {
		rootBases = openAPIServers(d.root["servers"])
	} else {
		rootBases = swaggerBases(d.root)
	}
	paths := mapOf(d.root["paths"])
	for _, p := range sortedKeys(paths) {
		v, err := d.deref(paths[p])
		item := mapOf(v)
		if err != nil || item == nil {
			d.add(SpecOperation{Method: http.MethodGet, Path: p, Unsupported: "a path item that cannot be read"})
			continue
		}
		bases := rootBases
		if oa3 && item["servers"] != nil {
			bases = openAPIServers(item["servers"])
		}
		for _, m := range methods {
			o := mapOf(item[m])
			if o == nil {
				continue
			}
			opBases := bases
			if oa3 && o["servers"] != nil {
				opBases = openAPIServers(o["servers"])
			}
			d.add(d.operation(strings.ToUpper(m), p, opBases, item["parameters"], o, oa3))
		}
	}
}

// operation builds one OpenAPI or Swagger operation.
func (d *specDoc) operation(method, tmpl string, bases []string, shared any, o obj, oa3 bool) SpecOperation {
	op := SpecOperation{Method: method, Bases: bases, Query: url.Values{}, Form: url.Values{}}
	fail := func(err error) SpecOperation {
		op.Path, op.Unsupported = tmpl, err.Error()
		return op
	}
	// Operation parameters override path-level ones with the same name
	// and location.
	byKey := map[string]obj{}
	var order []string
	for _, list := range []any{shared, o["parameters"]} {
		for _, raw := range listOf(list) {
			v, err := d.deref(raw)
			if err != nil {
				return fail(err)
			}
			p := mapOf(v)
			name, in := strOf(p["name"]), strOf(p["in"])
			if name == "" {
				continue
			}
			key := in + ":" + name
			if _, ok := byKey[key]; !ok {
				order = append(order, key)
			}
			byKey[key] = p
		}
	}
	pathValues := map[string]string{}
	for _, key := range order {
		p := byKey[key]
		name := strOf(p["name"])
		schema := p // Swagger 2.0 keeps type, default and enum on the parameter
		if oa3 {
			v, err := d.deref(p["schema"])
			if err != nil {
				return fail(err)
			}
			schema = mapOf(v)
		}
		switch strOf(p["in"]) {
		case "path":
			pathValues[name] = url.PathEscape(paramValue(p, schema))
		case "query":
			op.Query.Set(name, paramValue(p, schema))
		case "formData":
			op.Form.Set(name, paramValue(p, schema))
		case "body":
			op.OtherBody = true
		}
	}
	if oa3 && o["requestBody"] != nil {
		v, err := d.deref(o["requestBody"])
		if err != nil {
			return fail(err)
		}
		content := mapOf(mapOf(v)["content"])
		form := false
		for _, ct := range sortedKeys(content) {
			mt := strings.ToLower(strings.TrimSpace(strings.SplitN(ct, ";", 2)[0]))
			if mt != "application/x-www-form-urlencoded" && mt != "multipart/form-data" {
				continue
			}
			form = true
			sv, err := d.deref(mapOf(content[ct])["schema"])
			if err != nil {
				return fail(err)
			}
			props := mapOf(mapOf(sv)["properties"])
			for _, name := range sortedKeys(props) {
				pv, err := d.deref(props[name])
				if err != nil {
					return fail(err)
				}
				op.Form.Set(name, paramValue(nil, mapOf(pv)))
			}
			break
		}
		if !form && len(content) > 0 {
			op.OtherBody = true
		}
	}
	filled := pathParam.ReplaceAllStringFunc(tmpl, func(m string) string {
		if v, ok := pathValues[m[1:len(m)-1]]; ok {
			return v
		}
		return "test"
	})
	p, ok := cleanSpecPath(filled)
	if !ok {
		return fail(errors.New("a path that does not parse"))
	}
	op.Path = p
	return op
}

var pathParam = regexp.MustCompile(`\{[^{}/]*\}`)

// cleanSpecPath returns path in its escaped form, or false when it is not a
// plain path (it holds a query, a fragment or something that does not
// parse).
func cleanSpecPath(p string) (string, bool) {
	if !strings.HasPrefix(p, "/") {
		p = "/" + p
	}
	if strings.ContainsAny(p, "?#") || strings.HasPrefix(p, "//") {
		return "", false
	}
	u, err := url.Parse("http://h" + p)
	if err != nil || u.Host != "h" {
		return "", false
	}
	return u.EscapedPath(), true
}

// openAPIServers returns the URLs of an OpenAPI servers list, with each
// {variable} set to its default.
func openAPIServers(v any) []string {
	var out []string
	for _, raw := range listOf(v) {
		s := mapOf(raw)
		u := strOf(s["url"])
		vars := mapOf(s["variables"])
		u = pathParam.ReplaceAllStringFunc(u, func(m string) string {
			return scalar(mapOf(vars[m[1:len(m)-1]])["default"])
		})
		if u != "" {
			out = append(out, u)
		}
	}
	return out
}

// swaggerBases returns the base URLs of a Swagger 2.0 document: host and
// basePath under each scheme, or basePath alone (on the start URL's host)
// when the document names no host.
func swaggerBases(root obj) []string {
	host, basePath := strOf(root["host"]), strOf(root["basePath"])
	if host == "" {
		if basePath == "" {
			return nil
		}
		return []string{basePath}
	}
	var out []string
	for _, s := range listOf(root["schemes"]) {
		if s := strOf(s); s == "http" || s == "https" {
			out = append(out, s+"://"+host+basePath)
		}
	}
	if len(out) == 0 {
		// No scheme: the start URL's scheme applies.
		out = append(out, "//"+host+basePath)
	}
	return out
}

// paramValue picks the value to send for a parameter: an example, a
// default or the first enum value when one is usable, otherwise a typed
// placeholder. p is the parameter, schema its schema (they are the same
// map for Swagger 2.0); either may be nil.
func paramValue(p, schema obj) string {
	var candidates []any
	if p != nil {
		candidates = append(candidates, p["example"])
		ex := mapOf(p["examples"])
		for _, k := range sortedKeys(ex) {
			candidates = append(candidates, mapOf(ex[k])["value"])
			break
		}
		candidates = append(candidates, p["x-example"])
	}
	if schema != nil {
		candidates = append(candidates, schema["example"], schema["default"])
		if e := listOf(schema["enum"]); len(e) > 0 {
			candidates = append(candidates, e[0])
		}
	}
	for _, c := range candidates {
		if v := scalar(c); safeValue(v) {
			return v
		}
	}
	return placeholder(schema)
}

// safeValue reports whether a value from the file may be sent as it is: a
// short single line that cannot step out of a path segment.
func safeValue(v string) bool {
	if v == "" || len(v) > 100 || !utf8.ValidString(v) || v == "." || v == ".." {
		return false
	}
	if strings.ContainsAny(v, `/\`) || strings.Contains(v, "{{") {
		return false
	}
	return strings.IndexFunc(v, unicode.IsControl) < 0
}

// placeholder is the value sent for a parameter with no usable example.
func placeholder(schema obj) string {
	t := strOf(schema["type"])
	for _, e := range listOf(schema["type"]) {
		// OpenAPI 3.1 allows a list of types, such as ["integer", "null"].
		if s := strOf(e); s != "null" {
			t = s
			break
		}
	}
	switch t {
	case "integer", "number":
		return "1"
	case "boolean":
		return "true"
	}
	return "test"
}

// postmanVersion returns "v2.0" or "v2.1" for a Postman collection, "v2"
// for one whose schema does not say which, and "" for anything else.
func postmanVersion(root obj) string {
	info := mapOf(root["info"])
	schema := strOf(info["schema"])
	switch {
	case strings.Contains(schema, "/v2.1"):
		return "v2.1"
	case strings.Contains(schema, "/v2.0"):
		return "v2.0"
	case strings.Contains(schema, "getpostman.com"):
		return ""
	case info["_postman_id"] != nil && listOf(root["item"]) != nil:
		return "v2"
	}
	return ""
}

var postmanVar = regexp.MustCompile(`\{\{([^{}]*)\}\}`)

// postman reads the requests of a Postman collection, folders included.
func (d *specDoc) postman() {
	vars := map[string]string{}
	for _, raw := range listOf(d.root["variable"]) {
		v := mapOf(raw)
		if k := strOf(v["key"]); k != "" && v["disabled"] != true {
			vars[k] = scalar(v["value"])
		}
	}
	var walk func(items []any, depth int)
	walk = func(items []any, depth int) {
		for _, raw := range items {
			it := mapOf(raw)
			if sub, ok := it["item"].([]any); ok {
				if depth < maxPostmanDepth {
					walk(sub, depth+1)
				}
				continue
			}
			if it["request"] != nil {
				d.add(postmanRequest(it["request"], vars))
			}
		}
	}
	walk(listOf(d.root["item"]), 0)
}

// postmanRequest builds one operation from a Postman request.
func postmanRequest(raw any, vars map[string]string) SpecOperation {
	op := SpecOperation{Method: http.MethodGet, Query: url.Values{}, Form: url.Values{}}
	req := mapOf(raw)
	urlField := raw
	if req != nil {
		if m := strings.ToUpper(strings.TrimSpace(strOf(req["method"]))); m != "" {
			op.Method = m
		}
		urlField = req["url"]
	}
	sub := func(s string) string {
		return postmanVar.ReplaceAllStringFunc(s, func(m string) string {
			if v, ok := vars[m[2:len(m)-2]]; ok {
				return v
			}
			return m
		})
	}
	// The URL is a string, or an object with raw, or with its parts.
	var rawURL string
	pathVars := map[string]string{}
	u := mapOf(urlField)
	if u == nil {
		rawURL = sub(strOf(urlField))
	} else {
		rawURL = strOf(u["raw"])
		if rawURL == "" {
			host := strOf(u["host"])
			var parts []string
			for _, h := range listOf(u["host"]) {
				parts = append(parts, strOf(h))
			}
			if len(parts) > 0 {
				host = strings.Join(parts, ".")
			}
			if port := scalar(u["port"]); port != "" {
				host += ":" + port
			}
			path := strOf(u["path"])
			parts = nil
			for _, p := range listOf(u["path"]) {
				parts = append(parts, scalar(p))
			}
			if len(parts) > 0 {
				path = strings.Join(parts, "/")
			}
			rawURL = host + "/" + strings.TrimPrefix(path, "/")
			if proto := strOf(u["protocol"]); proto != "" && !strings.Contains(sub(rawURL), "://") && !strings.HasPrefix(rawURL, "{{") {
				rawURL = proto + "://" + rawURL
			}
		}
		rawURL = sub(rawURL)
		for _, raw := range listOf(u["variable"]) {
			v := mapOf(raw)
			if k := strOf(v["key"]); k != "" {
				pathVars[k] = sub(scalar(v["value"]))
			}
		}
	}
	// A host left as an unknown variable falls back to the start URL;
	// any other unknown variable becomes a placeholder.
	if strings.HasPrefix(rawURL, "{{") {
		if end := strings.Index(rawURL, "}}"); end >= 0 {
			rawURL = rawURL[end+2:]
		}
	}
	rawURL = postmanVar.ReplaceAllString(rawURL, "test")
	fail := func(why string) SpecOperation {
		op.Path, op.Unsupported = rawURL, why
		return op
	}
	if !strings.Contains(rawURL, "://") && !strings.HasPrefix(rawURL, "/") {
		rawURL = "/" + rawURL
	}
	parsed, err := url.Parse(rawURL)
	if err != nil {
		return fail("a URL that does not parse")
	}
	if parsed.Scheme != "" {
		if parsed.Host == "" {
			return fail("a URL with no host")
		}
		op.Bases = []string{parsed.Scheme + "://" + parsed.Host}
	}
	segs := strings.Split(parsed.EscapedPath(), "/")
	for i, s := range segs {
		if len(s) > 1 && s[0] == ':' {
			v := pathVars[s[1:]]
			if !safeValue(v) {
				v = "test"
			}
			segs[i] = url.PathEscape(v)
		}
	}
	p, ok := cleanSpecPath(strings.Join(segs, "/"))
	if !ok {
		return fail("a path that does not parse")
	}
	op.Path = p
	if q, ok := u["query"].([]any); ok {
		for _, raw := range q {
			e := mapOf(raw)
			if k := strOf(e["key"]); k != "" && e["disabled"] != true {
				op.Query.Add(k, postmanVar.ReplaceAllString(sub(scalar(e["value"])), "test"))
			}
		}
	} else {
		op.Query = parsed.Query()
	}
	body := mapOf(req["body"])
	switch strOf(body["mode"]) {
	case "urlencoded", "formdata":
		for _, raw := range listOf(body[strOf(body["mode"])]) {
			e := mapOf(raw)
			if k := strOf(e["key"]); k != "" && e["disabled"] != true && strOf(e["type"]) != "file" {
				op.Form.Add(k, postmanVar.ReplaceAllString(sub(scalar(e["value"])), "test"))
			}
		}
	case "raw", "file", "graphql":
		op.OtherBody = true
	}
	return op
}
