package main

import (
	"errors"
	"path/filepath"
	"regexp"
	"strings"
)

var namePattern = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,39}$`)

// validName accepts short lower-case names that cannot be read as flags or
// paths.
func validName(s string) bool { return namePattern.MatchString(s) }

// within joins name to base and refuses any result outside base.
func within(base, name string) (string, error) {
	p := filepath.Join(base, name)
	rel, err := filepath.Rel(base, p)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return "", errors.New("outside the base directory")
	}
	return p, nil
}
