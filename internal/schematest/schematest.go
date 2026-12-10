// Package schematest checks JSON values against the JSON Schemas published
// in docs/schema. It is used by tests only: the CLI's --json output and the
// MCP tools' results are both checked against the same files.
package schematest

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"testing"
)

// Dir returns docs/schema of the module, found from the working directory
// of the test upward.
func Dir(t testing.TB) string {
	t.Helper()
	dir, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	for {
		if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
			return filepath.Join(dir, "docs", "schema")
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			t.Fatal("no go.mod above the test's directory")
		}
		dir = parent
	}
}

// Load reads one published schema by name, such as "runs" for
// runs.schema.json.
func Load(t testing.TB, name string) map[string]any {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(Dir(t), name+".schema.json")) //nolint:gosec // a schema of the module, named by the test
	if err != nil {
		t.Fatal(err)
	}
	var s map[string]any
	if err := json.Unmarshal(b, &s); err != nil {
		t.Fatalf("%s.schema.json: %v", name, err)
	}
	return s
}

// Check marshals v, decodes it as generic JSON and validates it against the
// named schema, failing the test with every problem found.
func Check(t testing.TB, name string, v any) {
	t.Helper()
	raw, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	var doc any
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	for _, e := range Validate(Load(t, name), doc, "$") {
		t.Errorf("%s.schema.json: %s", name, e)
	}
}

// Validate checks a decoded JSON value against a schema and returns what is
// wrong with it. It knows the keywords the published schemas use: type,
// properties, required, items, additionalProperties, enum, const and anyOf.
// A keyword it does not know is an error, so a schema cannot gain a rule
// the tests silently do not apply.
func Validate(schema map[string]any, v any, path string) []string {
	var errs []string
	bad := func(format string, args ...any) {
		errs = append(errs, path+": "+fmt.Sprintf(format, args...))
	}
	for key, rule := range schema {
		switch key {
		case "$schema", "$id", "title", "description":
		case "type":
			if got := jsonType(v); got != rule && (rule != "number" || got != "integer") {
				bad("is %s, want %s", got, rule)
			}
		case "const":
			if !jsonEqual(v, rule) {
				bad("is %v, want %v", v, rule)
			}
		case "enum":
			if !slices.ContainsFunc(rule.([]any), func(e any) bool { return jsonEqual(v, e) }) {
				bad("is %v, not one of %v", v, rule)
			}
		case "required":
			if obj, ok := v.(map[string]any); ok {
				for _, name := range rule.([]any) {
					if _, has := obj[name.(string)]; !has {
						bad("lacks %q", name)
					}
				}
			}
		case "properties":
			if obj, ok := v.(map[string]any); ok {
				for name, sub := range rule.(map[string]any) {
					if val, has := obj[name]; has {
						errs = append(errs, Validate(sub.(map[string]any), val, path+"."+name)...)
					}
				}
			}
		case "additionalProperties":
			if obj, ok := v.(map[string]any); ok {
				known, _ := schema["properties"].(map[string]any)
				for name, val := range obj {
					if _, declared := known[name]; !declared {
						errs = append(errs, Validate(rule.(map[string]any), val, path+"."+name)...)
					}
				}
			}
		case "items":
			if list, ok := v.([]any); ok {
				for i, item := range list {
					errs = append(errs, Validate(rule.(map[string]any), item, fmt.Sprintf("%s[%d]", path, i))...)
				}
			}
		case "anyOf":
			ok := false
			for _, alt := range rule.([]any) {
				if len(Validate(alt.(map[string]any), v, path)) == 0 {
					ok = true
				}
			}
			if !ok {
				bad("matches none of anyOf")
			}
		default:
			bad("schema keyword %q is not known to this validator", key)
		}
	}
	return errs
}

func jsonType(v any) string {
	switch x := v.(type) {
	case nil:
		return "null"
	case bool:
		return "boolean"
	case string:
		return "string"
	case float64:
		if x == float64(int64(x)) {
			return "integer"
		}
		return "number"
	case []any:
		return "array"
	case map[string]any:
		return "object"
	}
	return "unknown"
}

func jsonEqual(a, b any) bool {
	x, _ := json.Marshal(a)
	y, _ := json.Marshal(b)
	return bytes.Equal(x, y)
}
