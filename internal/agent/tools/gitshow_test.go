package tools

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/TMHSDigital/spackle/internal/redact"
)

// A value the checks found in one file of the target is hidden wherever a
// patch shows that file, when the target is a subdirectory of the
// repository, and whatever prefixes the repository configures for diffs.
func TestGitShowHidesFileValuesInASubdirectoryTarget(t *testing.T) {
	needGit(t)
	for name, cfg := range map[string][]string{"default prefixes": nil, "no prefix": {"diff.noprefix", "true"}, "mnemonic prefix": {"diff.mnemonicPrefix", "true"}} {
		t.Run(name, func(t *testing.T) {
			root, parent := newTarget(t)
			git(t, parent, "init", "-q")
			if cfg != nil {
				git(t, parent, "config", cfg[0], cfg[1])
			}
			value := "pa!ss-" + strings.ReplaceAll(name, " ", "-") + "-w0rd"
			// The value is not last on the line, so no pattern rule takes it
			// in a patch: only the value remembered for the file hides it.
			write(t, root, "deploy/Dockerfile", "FROM scratch\nENV DB_PASSWORD="+value+" LOG_LEVEL=info\n")
			git(t, parent, "add", filepath.Join("my target", "deploy", "Dockerfile"))
			git(t, parent, "commit", "-q", "-m", "add the image")
			rev := git(t, parent, "rev-parse", "HEAD")
			// As the Dockerfile check does: relative to the target root.
			redact.Remember("deploy/Dockerfile", value)
			r := newReg(t, root, 0)

			for _, args := range []map[string]any{{"rev": rev}, {"rev": rev, "path": "deploy"}, {"rev": rev, "path": "deploy/Dockerfile"}} {
				body := sealed(t, call(r, "git_show", args))
				if strings.Contains(body, value) {
					t.Errorf("git_show %v shows the value:\n%s", args, body)
				}
				if !strings.Contains(body, "+ENV DB_PASSWORD=") {
					t.Errorf("git_show %v lost the line:\n%s", args, body)
				}
			}
		})
	}
}

// git quotes a file name that holds a byte outside printable ASCII in a
// patch header ("b/d\303\251ploy/Dockerfile"). The name is read through
// the quoting, so the values remembered for that file are still hidden.
func TestGitShowHidesFileValuesUnderAQuotedName(t *testing.T) {
	needGit(t)
	root, parent := newTarget(t)
	git(t, parent, "init", "-q")
	value := "pa!ss-" + "quoted-w0rd"
	write(t, root, "d\u00e9ploy/Dockerfile", "FROM scratch\nENV DB_PASSWORD="+value+" LOG_LEVEL=info\n")
	git(t, parent, "add", "my target")
	git(t, parent, "commit", "-q", "-m", "add the image")
	rev := git(t, parent, "rev-parse", "HEAD")
	redact.Remember("d\u00e9ploy/Dockerfile", value)
	r := newReg(t, root, 0)
	for _, args := range []map[string]any{{"rev": rev}, {"rev": rev, "path": "d\u00e9ploy/Dockerfile"}} {
		body := sealed(t, call(r, "git_show", args))
		if strings.Contains(body, value) {
			t.Errorf("git_show %v shows the value:\n%s", args, body)
		}
		if !strings.Contains(body, "+ENV DB_PASSWORD=") {
			t.Errorf("git_show %v lost the line:\n%s", args, body)
		}
	}
}

func TestPatchNameUnquoting(t *testing.T) {
	for in, want := range map[string]string{
		`"b/d\303\251ploy/Dockerfile"`: "d\u00e9ploy/Dockerfile",
		`"a/tab\there"`:                "tab\there",
		`"b/q\"uote\\x"`:               "q\"uote\\x",
		"b/plain/name.txt":             "plain/name.txt",
	} {
		if got, ok := patchName(in); !ok || got != want {
			t.Errorf("patchName(%q) = %q, %v; want %q", in, got, ok, want)
		}
	}
	for _, in := range []string{`"b/bad\9"`, `"b/open`, "/dev/null", "c/x"} {
		if got, ok := patchName(in); ok {
			t.Errorf("patchName(%q) = %q, want refused", in, got)
		}
	}
}
