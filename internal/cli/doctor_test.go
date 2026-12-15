package cli

import (
	"strings"
	"testing"
)

// doctor names the git version, and warns when git cannot check a
// repository's configuration or cannot turn off on-demand fetching.
func TestDoctorGitCheck(t *testing.T) {
	for _, c := range []struct {
		version   string
		lazyOff   bool
		status    string
		mentioned []string
	}{
		{"2.46.0", true, "ok", []string{"git 2.46.0"}},
		{"2.43.0", false, "warn", []string{"git 2.43.0", "partial clones are refused", "2.45"}},
		{"2.25.1", false, "warn", []string{"git 2.25.1", "older than 2.26"}},
		{"", false, "warn", []string{"could not be read"}},
	} {
		got := gitCheck(c.version, c.lazyOff)
		if got.name != "git" || got.status != c.status {
			t.Errorf("%q: %+v", c.version, got)
		}
		for _, s := range c.mentioned {
			if !strings.Contains(got.note, s) {
				t.Errorf("%q: detail %q lacks %q", c.version, got.note, s)
			}
		}
	}
}
