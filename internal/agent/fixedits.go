package agent

import (
	"fmt"
	"strings"

	"github.com/TMHSDigital/spackle/internal/redact"
	"github.com/TMHSDigital/spackle/internal/walk"
)

// FileEdit is one change of a fixer reply: Old, which must occur exactly
// once in the file, is replaced by New. Both are text as the model read the
// file: LF line endings, no byte order mark, secrets as their markers.
type FileEdit struct {
	Path string `json:"path"`
	Old  string `json:"old"`
	New  string `json:"new"`
}

// replyFiles turns a fixer reply into the full new content of each file it
// changes, as the model would have written it whole: the edits are applied
// in order to the text the read tools showed the model. That content then
// goes through the same checks, line ending and secret handling as a
// whole-file reply, so an edit can do nothing a whole file could not.
func replyFiles(root string, reply fixerReply) (map[string]string, error) {
	if len(reply.Edits) == 0 {
		return reply.Files, nil
	}
	whole := map[string]bool{}
	for name := range reply.Files {
		whole[fixPath(name)] = true
	}
	var order []string
	edited := map[string][]int{}
	for i, e := range reply.Edits {
		if strings.TrimSpace(e.Path) == "" {
			return nil, fmt.Errorf("edit %d has no path; give the file path relative to the target root", i+1)
		}
		rel := fixPath(e.Path)
		if whole[rel] {
			return nil, fmt.Errorf("%s is given both as edits and as whole content; send one or the other for a file", rel)
		}
		if _, seen := edited[rel]; !seen {
			order = append(order, rel)
		}
		edited[rel] = append(edited[rel], i)
	}
	if n := len(reply.Files) + len(order); n > 3 {
		return nil, fmt.Errorf("the reply changes %d files; at most 3 are allowed", n)
	}
	files := make(map[string]string, len(reply.Files)+len(order))
	for name, content := range reply.Files {
		files[name] = content
	}
	for _, rel := range order {
		_, orig, err := targetFile(root, reply.Edits[edited[rel][0]].Path)
		if err != nil {
			return nil, err
		}
		// The text the read tools showed the model: see Registry.text.
		content := redact.KeepLinesIn(rel, walk.Text([]byte(orig)))
		for _, i := range edited[rel] {
			if content, err = applyEdit(content, rel, i+1, reply.Edits[i]); err != nil {
				return nil, err
			}
		}
		files[rel] = content
	}
	return files, nil
}

// applyEdit applies edit number n to content, the current text of file rel.
func applyEdit(content, rel string, n int, e FileEdit) (string, error) {
	old := strings.ReplaceAll(e.Old, "\r\n", "\n")
	repl := strings.ReplaceAll(e.New, "\r\n", "\n")
	if old == "" {
		return "", fmt.Errorf("edit %d for %s has an empty old; copy the exact text to replace from the file", n, rel)
	}
	if old == repl {
		return "", fmt.Errorf("edit %d for %s changes nothing: its old and new are the same", n, rel)
	}
	switch c := strings.Count(content, old); c {
	case 1:
		return strings.Replace(content, old, repl, 1), nil
	case 0:
		return "", fmt.Errorf("edit %d: its old text was not found in %s. Copy it exactly as read_file shows it, without the line numbers and with the same indentation, and remember that earlier edits to the file have already been applied", n, rel)
	default:
		return "", fmt.Errorf("edit %d: its old text occurs %d times in %s; include more of the surrounding lines so it occurs exactly once", n, c, rel)
	}
}
