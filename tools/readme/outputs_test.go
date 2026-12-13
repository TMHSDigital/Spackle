package main

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// Every output action.yml declares has a row in the Outputs table of
// docs/ci.md, so a new output cannot ship undocumented.

var outputKey = regexp.MustCompile(`(?m)^  ([a-z][a-z0-9-]*):\s*$`)

func TestDocsListEveryActionOutput(t *testing.T) {
	root := filepath.Join("..", "..")
	action, err := os.ReadFile(filepath.Join(root, "action.yml"))
	if err != nil {
		t.Fatal(err)
	}
	_, outputs, ok := strings.Cut(strings.ReplaceAll(string(action), "\r\n", "\n"), "\noutputs:\n")
	if !ok {
		t.Fatal("action.yml has no outputs: block")
	}
	// The block ends at the next top-level key.
	if i := regexp.MustCompile(`(?m)^\S`).FindStringIndex(outputs); i != nil {
		outputs = outputs[:i[0]]
	}
	keys := outputKey.FindAllStringSubmatch(outputs, -1)
	if len(keys) == 0 {
		t.Fatal("found no outputs in action.yml; update this test if the file's layout changed")
	}

	doc, err := os.ReadFile(filepath.Join(root, "docs", "ci.md"))
	if err != nil {
		t.Fatal(err)
	}
	_, table, ok := strings.Cut(strings.ReplaceAll(string(doc), "\r\n", "\n"), "\n### Outputs\n")
	if !ok {
		t.Fatal("docs/ci.md has no ### Outputs section")
	}
	if i := strings.Index(table, "\n#"); i >= 0 {
		table = table[:i]
	}
	var rows strings.Builder
	for line := range strings.SplitSeq(table, "\n") {
		if first, _, ok := strings.Cut(strings.TrimPrefix(line, "| "), " | "); ok && strings.HasPrefix(line, "| ") {
			rows.WriteString(first + "\n")
		}
	}
	for _, k := range keys {
		if !strings.Contains(rows.String(), "`"+k[1]+"`") {
			t.Errorf("output %q of action.yml has no row in the Outputs table of docs/ci.md", k[1])
		}
	}
}
