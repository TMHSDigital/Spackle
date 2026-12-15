package agent

import (
	"errors"
	"path/filepath"

	"github.com/TMHSDigital/spackle/internal/agent/tools"
	"github.com/TMHSDigital/spackle/internal/walk"
)

var (
	errMetadataPath = errors.New("is inside version control or Spackle state, which is not part of this scan")
	errExcludedPath = errors.New("is excluded by the operator's configuration ([scan] exclude), so it is not part of this scan")
)

// checkReached judges the file abs, which walk.Resolve returned for a path under root, by
// its own stored name relative to the real root, whatever spelling reached it. It returns
// errMetadataPath or errExcludedPath when the scan does not read that file.
func checkReached(root, abs string) error {
	realRoot, err := filepath.EvalSymlinks(root)
	if err == nil {
		realRoot, err = filepath.Abs(realRoot)
	}
	if err != nil {
		return errors.New("cannot be placed inside the target")
	}
	rel, err := walk.StoredRel(realRoot, abs)
	if err != nil {
		return errors.New("cannot be placed inside the target")
	}
	if tools.MetadataPath(rel) {
		return errMetadataPath
	}
	if walk.Excluded(root, rel) {
		return errExcludedPath
	}
	return nil
}
