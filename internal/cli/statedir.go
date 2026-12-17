package cli

import (
	"fmt"
	"path/filepath"

	"github.com/TMHSDigital/spackle/internal/config"
	"github.com/TMHSDigital/spackle/internal/engine"
)

// ignoreState makes the state directory ignore itself in git after a
// command that is not a run wrote to it (runs do it in the engine). It
// only warns when it cannot: the command's own work is done.
func ignoreState(env Env, cfg config.Config) {
	if err := engine.IgnoreStateDir(cfg.StateDir); err != nil {
		fmt.Fprintf(env.Stderr, "Warning: could not write %s, so git does not ignore the state directory: %v. Add %s to the project's .gitignore.\n",
			filepath.ToSlash(filepath.Join(cfg.StateDir, ".gitignore")), err, filepath.ToSlash(cfg.StateDir))
	}
}
