package schematest

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

func decode(t *testing.T, s string) any {
	t.Helper()
	var v any
	if err := json.Unmarshal([]byte(s), &v); err != nil {
		t.Fatal(err)
	}
	return v
}

func TestValidate(t *testing.T) {
	schema := decode(t, `{
		"type": "object",
		"required": ["name", "kind"],
		"properties": {
			"name": {"type": "string"},
			"kind": {"enum": ["a", "b"]},
			"version": {"const": 1},
			"score": {"type": "number"},
			"tags": {"type": "array", "items": {"type": "string"}},
			"cost": {"anyOf": [{"type": "number"}, {"type": "null"}]}
		},
		"additionalProperties": {"type": "integer"}
	}`).(map[string]any)

	if errs := Validate(schema, decode(t, `{"name":"x","kind":"a","version":1,"score":2,"tags":["t"],"cost":null,"extra":3}`), "$"); len(errs) != 0 {
		t.Errorf("a valid document: %v", errs)
	}
	for doc, want := range map[string]string{
		`[]`:                                   "is array, want object",
		`{"kind":"a"}`:                         `lacks "name"`,
		`{"name":1,"kind":"a"}`:                "$.name: is integer, want string",
		`{"name":"x","kind":"c"}`:              "not one of",
		`{"name":"x","kind":"a","version":2}`:  "want 1",
		`{"name":"x","kind":"a","tags":[1]}`:   "$.tags[0]: is integer",
		`{"name":"x","kind":"a","cost":"x"}`:   "matches none of anyOf",
		`{"name":"x","kind":"a","extra":1.5}`:  "$.extra: is number, want integer",
		`{"name":"x","kind":"a","score":true}`: "is boolean, want number",
	} {
		errs := Validate(schema, decode(t, doc), "$")
		if !strings.Contains(strings.Join(errs, "\n"), want) {
			t.Errorf("%s: errors %v, want one with %q", doc, errs, want)
		}
	}
	if errs := Validate(map[string]any{"pattern": "x"}, "y", "$"); len(errs) != 1 || !strings.Contains(errs[0], "not known") {
		t.Errorf("an unknown keyword: %v", errs)
	}
}

func TestLoadAndCheckUseThePublishedSchemas(t *testing.T) {
	s := Load(t, "version")
	if s["$id"] == nil {
		t.Fatalf("version.schema.json has no $id: %v", s)
	}
	Check(t, "version", map[string]any{"version": "1.0.0", "commit": "abc", "date": "2027-01-01"})

	rec := &recorder{TB: t}
	Check(rec, "version", map[string]any{"version": 1})
	if len(rec.errors) == 0 {
		t.Error("Check did not fail on a document that does not fit")
	}
}

// recorder records the errors a check reports instead of failing the test.
type recorder struct {
	testing.TB
	errors []string
}

func (r *recorder) Helper() {}

func (r *recorder) Errorf(format string, args ...any) {
	r.errors = append(r.errors, fmt.Sprintf(format, args...))
}
