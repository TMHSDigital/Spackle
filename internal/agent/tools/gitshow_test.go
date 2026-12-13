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
			write(t, root, "deploy/Dockerfile", "FROM scratch\nENV DB_PASSWORD="+value+"\n")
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
