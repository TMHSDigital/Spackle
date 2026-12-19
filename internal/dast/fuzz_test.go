package dast

import (
	"os"
	"path/filepath"
	"testing"
)

// API descriptions (OpenAPI JSON and YAML with $ref, Swagger, Postman) may
// come from the target's own repository (#357).
func FuzzParseAPISpec(f *testing.F) {
	for _, name := range []string{"openapi.yaml", "swagger.json", "postman.json"} {
		raw, err := os.ReadFile(filepath.Join("testdata", "apispec", name))
		if err != nil {
			f.Fatal(err)
		}
		f.Add(raw)
	}
	f.Add([]byte(`{"openapi":"3.0.0","paths":{"/a":{"$ref":"#/paths/~1a"}}}`))
	f.Fuzz(func(_ *testing.T, b []byte) { _, _ = ParseAPISpec(b) })
}
