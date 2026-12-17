package engine

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
)

// stateEntries are the names Spackle creates at the top of a state
// directory. A directory that holds nothing else is Spackle's own.
var stateEntries = map[string]bool{
	"cache": true, "clones": true, "engagements": true, "library": true, "mailtests": true,
	"password-audits": true, "runs": true, "staged": true, "worktrees": true, ".gitignore": true,
}

// IgnoreStateDir writes a .gitignore holding "*" into the state directory,
// so git add -A after a scan or the pre-commit hook does not commit runs,
// which quote source and hold proofs. It writes only into a directory that
// is Spackle's own: one named .spackle (the default), or one that holds
// nothing but what Spackle puts there, since state_dir may name a folder
// the user keeps other files in. It never replaces an existing .gitignore,
// and a state directory that does not exist yet is left for the caller to
// create.
func IgnoreStateDir(stateDir string) error {
	entries, err := os.ReadDir(stateDir)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if filepath.Base(filepath.Clean(stateDir)) != ".spackle" {
		for _, e := range entries {
			if !stateEntries[e.Name()] {
				return nil
			}
		}
	}
	f, err := os.OpenFile(filepath.Join(stateDir, ".gitignore"), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644) //nolint:gosec // G302: a .gitignore holds no secret and git must read it
	if errors.Is(err, fs.ErrExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if _, err := f.WriteString("*\n"); err != nil {
		_ = f.Close()
		return err
	}
	return f.Close()
}
