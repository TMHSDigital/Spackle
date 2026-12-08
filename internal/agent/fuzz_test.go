package agent

import (
	"encoding/json"
	"strings"
	"testing"
)

// FuzzExtractJSON feeds arbitrary model replies to extractJSON (#203). It
// must not panic, and what it returns is a JSON object that parses and is
// a part of the reply.
func FuzzExtractJSON(f *testing.F) {
	for _, s := range []string{
		`{"a":1}`,
		"Here it is:\n```json\n{\"title\": \"x\", \"steps\": [\"a\", \"b\"]}\n```\nDone.",
		`{"s": "a } brace in a string"}`,
		`{"s": "an escaped \" quote {"}`,
		`{"a": {"b": {"c": [1, 2, {"d": null}]}}} trailing {"second": true}`,
		`{"cut": "off`,
		`{bad json}`,
		`no object at all`,
		`}{`,
		"{\"\\\\\": \"\\\\\"}",
	} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, text string) {
		obj, err := extractJSON(text)
		if err != nil {
			return
		}
		if !json.Valid(obj) || len(obj) == 0 || obj[0] != '{' || obj[len(obj)-1] != '}' {
			t.Fatalf("extractJSON(%q) = %q, which is not a JSON object", text, obj)
		}
		if !strings.Contains(text, string(obj)) {
			t.Fatalf("extractJSON(%q) = %q, which is not part of the reply", text, obj)
		}
	})
}
