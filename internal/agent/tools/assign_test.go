package tools

import (
	"strings"
	"testing"
)

// Unquoted assignments in .env, YAML and .properties files reach the model
// with their values replaced, through every tool that shows file text.
func TestUnquotedConfigValuesAreRedacted(t *testing.T) {
	root, _ := newTarget(t)
	envValue := "Xk9vQ2" + "mPz7Lw4Rt8"
	exportValue := "Qw3rTy7u" + "Io9pAs2dFg5h"
	yamlValue := "Xk9vQ2" + "mPz7Lw4Rt8Yb3N"
	propsValue := "Pq8wE3" + "rT6yU1iO4pZ7"
	write(t, root, ".env", "DB_PASSWORD="+envValue+"\r\nexport STRIPE_SECRET="+exportValue+"\r\n")
	write(t, root, "config.yaml", "db:\n  password: "+yamlValue+"\n")
	write(t, root, "application.properties", "spring.datasource.password="+propsValue+"\n")
	r := newReg(t, root, 0)
	leaks := []string{envValue, exportValue, yamlValue, propsValue}
	check := func(what, body string) {
		t.Helper()
		for _, l := range leaks {
			if strings.Contains(body, l) {
				t.Errorf("%s leaked a value of %d bytes:\n%s", what, len(l), body)
			}
		}
	}
	for _, p := range []string{".env", "config.yaml", "application.properties"} {
		body := sealed(t, call(r, "read_file", map[string]any{"path": p}))
		check("read_file "+p, body)
		if !strings.Contains(body, "[REDACTED:") {
			t.Errorf("read_file %s has no marker:\n%s", p, body)
		}
	}
	check("grep", sealed(t, call(r, "grep", map[string]any{"pattern": "(?i)password|secret"})))
	check("grep everything", sealed(t, call(r, "grep", map[string]any{"pattern": "."})))
}
