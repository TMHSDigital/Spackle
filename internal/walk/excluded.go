package walk

import (
	"path"
	"path/filepath"
	"slices"
	"strings"
	"sync"
)

// excludedBy holds, per target root, the [scan] exclude patterns of the
// run reading it. The model-driven readers outside the tool registry (the
// quote check of a drafted finding, the fixer) are given only the root, and
// look the patterns up here.
var excludedBy sync.Map // root key -> []string

// rootKeys returns the forms root is looked up by: as given, made
// absolute, and with links resolved.
func rootKeys(root string) []string {
	keys := []string{filepath.Clean(root)}
	if abs, err := filepath.Abs(root); err == nil && !slices.Contains(keys, abs) {
		keys = append(keys, abs)
	}
	if resolved, err := filepath.EvalSymlinks(root); err == nil {
		if abs, err := filepath.Abs(resolved); err == nil && !slices.Contains(keys, abs) {
			keys = append(keys, abs)
		}
	}
	return keys
}

// SetExcluded records the exclude patterns that apply to reads of root.
func SetExcluded(root string, patterns []string) {
	p := slices.Clone(patterns)
	for _, k := range rootKeys(root) {
		excludedBy.Store(k, p)
	}
}

// Excluded reports whether rel, a path relative to root as a model wrote
// it, is excluded by the patterns recorded for root. The root itself never
// is.
func Excluded(root, rel string) bool {
	return ExcludedBy(ExcludePatterns(root), rel)
}

// ExcludePatterns returns the exclude patterns recorded for root, or nil.
func ExcludePatterns(root string) []string {
	for _, k := range rootKeys(root) {
		if v, ok := excludedBy.Load(k); ok {
			return slices.Clone(v.([]string))
		}
	}
	return nil
}

// ExcludedBy reports whether rel is excluded by patterns, in its cleaned
// forward-slash form.
func ExcludedBy(patterns []string, rel string) bool {
	if len(patterns) == 0 {
		return false
	}
	rel = path.Clean(strings.ReplaceAll(strings.TrimSpace(rel), `\`, "/"))
	rel = strings.TrimPrefix(rel, "./")
	if rel == "." || rel == "" || rel == "/" {
		return false
	}
	return Match(patterns, rel)
}
