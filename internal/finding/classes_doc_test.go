package finding

import (
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// docs/findings.md lists every class a finding may have, which is every
// class with a default vector (#343).
func TestFindingsDocListsEveryClass(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "docs", "findings.md"))
	if err != nil {
		t.Fatal(err)
	}
	var list string
	for _, l := range strings.Split(string(raw), "\n") {
		if strings.HasPrefix(l, "`auth-bypass`, ") {
			list = l
		}
	}
	if list == "" {
		t.Fatal("docs/findings.md has no class list starting with `auth-bypass`; update this test if it moved")
	}
	var doc []string
	for _, m := range regexp.MustCompile("`([a-z-]+)`").FindAllStringSubmatch(list, -1) {
		doc = append(doc, m[1])
	}
	var code []string
	for c := range classVectors {
		code = append(code, c)
	}
	slices.Sort(code)
	if !slices.IsSorted(doc) {
		t.Errorf("the class list in docs/findings.md is not sorted: %v", doc)
	}
	slices.Sort(doc)
	if !slices.Equal(doc, code) {
		t.Errorf("docs/findings.md lists %v\nthe code defines %v", doc, code)
	}
}
