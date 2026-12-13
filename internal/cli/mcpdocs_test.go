package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// docs/mcp.md says every command has a tool or is listed with the reason it
// has none. Each command in commands() needs a row in that table, so a new
// command cannot be added without one.
func TestMCPDocsListEveryCommand(t *testing.T) {
	b, err := os.ReadFile(filepath.Join("..", "..", "docs", "mcp.md"))
	if err != nil {
		t.Fatal(err)
	}
	_, table, ok := strings.Cut(strings.ReplaceAll(string(b), "\r\n", "\n"), "\n## Commands and tools\n")
	if !ok {
		t.Fatal("docs/mcp.md has no Commands and tools section")
	}
	if i := strings.Index(table, "\n## "); i >= 0 {
		table = table[:i]
	}
	rows := map[string]bool{}
	for line := range strings.SplitSeq(table, "\n") {
		rest, ok := strings.CutPrefix(line, "| `")
		if !ok {
			continue
		}
		cell, _, _ := strings.Cut(rest, "`")
		if name, _, _ := strings.Cut(cell, " "); name != "" {
			rows[name] = true
		}
	}
	for _, c := range commands() {
		if !rows[c.name] {
			t.Errorf("command %q has no row in the Commands and tools table of docs/mcp.md", c.name)
		}
	}
}
