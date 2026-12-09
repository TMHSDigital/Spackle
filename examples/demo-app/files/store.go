package main

import (
	"errors"
	"math/rand"
	"path/filepath"
	"strings"
)

const (
	quotaBytes    = 5 << 20
	shareAlphabet = "abcdefghijkmnpqrstuvwxyz23456789"
)

type store struct {
	root   string
	used   map[string]int64
	shares map[string]string
}

func newStore(root string) *store {
	return &store{root: root, used: map[string]int64{}, shares: map[string]string{}}
}

// reserve books size bytes of the user's quota.
func (s *store) reserve(user string, size int64) bool {
	if s.used[user]+size > quotaBytes {
		return false
	}
	s.used[user] += size
	return true
}

func (s *store) share(name string) string {
	shareToken := make([]byte, 12)
	for i := range shareToken {
		shareToken[i] = shareAlphabet[rand.Intn(len(shareAlphabet))]
	}
	s.shares[string(shareToken)] = name
	return string(shareToken)
}

// safeJoin resolves name under root and refuses anything that leaves it.
func safeJoin(root, name string) (string, error) {
	full := filepath.Join(root, filepath.FromSlash(name))
	rel, err := filepath.Rel(root, full)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) || filepath.IsAbs(rel) {
		return "", errors.New("name leaves the upload directory")
	}
	return full, nil
}
