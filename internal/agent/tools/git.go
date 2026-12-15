package tools

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"path"
	"regexp"
	"slices"
	"strings"

	"github.com/TMHSDigital/spackle/internal/gitx"
	"github.com/TMHSDigital/spackle/internal/llm"
	"github.com/TMHSDigital/spackle/internal/redact"
	"github.com/TMHSDigital/spackle/internal/textx"
)

const (
	defaultLogEntries = 15
	maxLogEntries     = 50
)

// commitHash is the only revision syntax git_show accepts. Refs, ranges
// ("a..b"), reflog and path syntax ("HEAD@{1}", "rev:path") and anything
// starting with "-" are all excluded by construction.
var commitHash = regexp.MustCompile(`^[0-9a-fA-F]{7,40}$`)

// gitPath validates a model-supplied path for use as a git pathspec and
// returns it in forward-slash form. It is checked lexically, not with
// walk.Resolve, because history legitimately names files that no longer
// exist. The result always stays under the target root: git runs with the
// root as its working directory and a relative pathspec cannot leave it.
func gitPath(p string) (string, error) {
	if p == "" {
		// "." keeps history limited to the target even when the target is
		// a subdirectory of a larger repository.
		return ".", nil
	}
	fix := "; pass a path relative to the target root, such as src/app.py"
	s := strings.ReplaceAll(p, `\`, "/")
	switch {
	case strings.ContainsRune(s, 0):
		return "", errors.New("path contains a NUL byte" + fix)
	case strings.HasPrefix(s, "/") || (len(s) >= 2 && s[1] == ':'):
		return "", fmt.Errorf("path %s is absolute%s", quote(p), fix)
	case strings.HasPrefix(s, ":"):
		// ":/", ":(top)" and friends are pathspec magic that can address
		// the repository root above the target.
		return "", fmt.Errorf("path %s starts with a colon, which git treats as special syntax%s", quote(p), fix)
	}
	clean := path.Clean(s)
	if clean == ".." || strings.HasPrefix(clean, "../") {
		return "", fmt.Errorf("path %s leaves the target%s", quote(p), fix)
	}
	if strings.HasPrefix(clean, ":") {
		return "", fmt.Errorf("path %s starts with a colon, which git treats as special syntax%s", quote(p), fix)
	}
	return clean, nil
}

// gitError turns a gitx failure into advice. gitx errors repeat the
// arguments and git's own message, so the text is clipped as a whole.
func gitError(err error) error {
	if errors.Is(err, gitx.ErrNotRepo) {
		return errors.New("history is unavailable: the target is not a git repository; continue with read_file and grep")
	}
	return fmt.Errorf("git failed (%s); check the arguments, or continue without history", textx.Clip(err.Error(), 200))
}

func gitReady() error {
	if !gitx.Available() {
		return errors.New("history is unavailable: git is not installed on this machine; continue with read_file and grep")
	}
	return nil
}

type gitLogArgs struct {
	Path string `json:"path"`
	Max  int    `json:"max"`
}

func (r *Registry) gitLogTool() builtin {
	return builtin{
		def: llm.ToolDef{
			Name:        "git_log",
			Description: "Show recent commits of the target, one per line (short hash, date, author, subject), optionally limited to a path.",
			Schema: schema(`"path":{"type":"string","description":"File or directory relative to the target root. Default: the whole target."},` +
				`"max":{"type":"integer","minimum":1,"maximum":50,"description":"Commits to return. Default 15, at most 50."}`),
		},
		fn: func(ctx context.Context, raw json.RawMessage) (string, string, error) {
			var a gitLogArgs
			if err := decode(raw, &a); err != nil {
				return "", "", err
			}
			spec, err := gitPath(a.Path)
			if err != nil {
				return "", "", err
			}
			if r.rootErr != nil {
				return "", "", r.rootErr
			}
			if err := gitReady(); err != nil {
				return "", "", err
			}
			n := a.Max
			if n <= 0 {
				n = defaultLogEntries
			}
			if r.excluded(spec) {
				return "", "", excludedError(spec)
			}
			out, err := gitx.Log(ctx, r.realRoot, spec, min(n, maxLogEntries), r.env.Walk.Exclude...)
			if err != nil {
				return "", "", gitError(err)
			}
			if out == "" {
				out = "[no commits found for this path]"
			}
			return "git_log " + spec, out + "\n", nil
		},
	}
}

// patchFile finds a file in a patch header: "--- a/path" or "+++ b/path",
// with the name in double quotes when git quoted it (see patchName).
var patchFile = regexp.MustCompile(`(?m)^(?:---|\+\+\+) ("(?:[^"\\\n]|\\.)*"|[ab]/.+?)\s*$`)

type gitShowArgs struct {
	Rev  string `json:"rev"`
	Path string `json:"path"`
}

func (r *Registry) gitShowTool() builtin {
	return builtin{
		def: llm.ToolDef{
			Name:        "git_show",
			Description: "Show one commit of the target (message, stat and patch), optionally limited to a path. The commit is named by its hash, as printed by git_log.",
			Schema: schema(`"rev":{"type":"string","pattern":"^[0-9a-fA-F]{7,40}$","description":"Commit hash, 7 to 40 hex digits. Branch names, HEAD and ranges are not accepted."},`+
				`"path":{"type":"string","description":"File or directory relative to the target root. Default: the whole target."}`, "rev"),
		},
		fn: func(ctx context.Context, raw json.RawMessage) (string, string, error) {
			var a gitShowArgs
			if err := decode(raw, &a); err != nil {
				return "", "", err
			}
			if !commitHash.MatchString(a.Rev) {
				return "", "", fmt.Errorf("rev %s is not a commit hash; pass 7 to 40 hex digits copied from git_log (branch names, HEAD, ranges and options are not accepted)", quote(a.Rev))
			}
			spec, err := gitPath(a.Path)
			if err != nil {
				return "", "", err
			}
			if r.rootErr != nil {
				return "", "", r.rootErr
			}
			if err := gitReady(); err != nil {
				return "", "", err
			}
			if r.excluded(spec) {
				return "", "", excludedError(spec)
			}
			out, err := gitx.Show(ctx, r.realRoot, a.Rev, spec, r.env.Walk.Exclude...)
			if err != nil {
				return "", "", gitError(err)
			}
			if out == "" {
				out = "[the commit has no changes under this path]"
			}
			if out, err = redactPatch(ctx, out); err != nil {
				return "", "", err
			}
			return "git_show " + a.Rev + " " + spec, out + "\n", nil
		},
	}
}

// patchPart starts the part of a patch that belongs to one file.
const patchPart = "diff --git "

// redactPatch hides the values the infrastructure checks found in the files
// a patch touches: a patch shows lines of those files. Each file's part is
// scanned once, with the names in its own header, and the text before the
// first part (the commit message and the stat) with the names of every
// file. The cost is one pass over the patch, however many files it has.
func redactPatch(ctx context.Context, out string) (string, error) {
	// The first part starts at the first line that begins with patchPart.
	first := len(out)
	if strings.HasPrefix(out, patchPart) {
		first = 0
	} else if i := strings.Index(out, "\n"+patchPart); i >= 0 {
		first = i + 1
	}
	head, rest := out[:first], out[first:]
	var b strings.Builder
	b.Grow(len(out))
	names := map[string]bool{}
	var parts []string
	for rest != "" {
		if err := ctx.Err(); err != nil {
			return "", err
		}
		end := len(rest)
		if i := strings.Index(rest, "\n"+patchPart); i >= 0 {
			end = i + 1
		}
		part := rest[:end]
		rest = rest[end:]
		// The two header lines come before the hunks, so the first two
		// matches are the header and never a changed line that looks
		// like one. A rename names two files.
		done := ""
		for _, m := range patchFile.FindAllStringSubmatch(part, 2) {
			name, ok := patchName(m[1])
			if !ok || name == done {
				continue
			}
			done = name
			names[name] = true
			part, _ = redact.ApplyIn(name, part)
		}
		parts = append(parts, part)
	}
	for _, name := range slices.Sorted(maps.Keys(names)) {
		head, _ = redact.ApplyIn(name, head)
	}
	b.WriteString(head)
	for _, part := range parts {
		b.WriteString(part)
	}
	return b.String(), nil
}

// patchName returns the file a patch header names, s being what follows
// "--- " or "+++ ": "a/<path>" or "b/<path>", or the same in the double
// quotes git puts around a name that holds a byte outside printable ASCII,
// a quote or a backslash, with C escapes and octal bytes. It refuses
// anything else, such as /dev/null.
func patchName(s string) (string, bool) {
	if strings.HasPrefix(s, `"`) {
		if len(s) < 2 || !strings.HasSuffix(s, `"`) {
			return "", false
		}
		var b strings.Builder
		body := s[1 : len(s)-1]
		for i := 0; i < len(body); i++ {
			c := body[i]
			if c != '\\' {
				b.WriteByte(c)
				continue
			}
			i++
			if i >= len(body) {
				return "", false
			}
			switch e := body[i]; e {
			case 'a':
				b.WriteByte('\a')
			case 'b':
				b.WriteByte('\b')
			case 't':
				b.WriteByte('\t')
			case 'n':
				b.WriteByte('\n')
			case 'v':
				b.WriteByte('\v')
			case 'f':
				b.WriteByte('\f')
			case 'r':
				b.WriteByte('\r')
			case '"', '\\':
				b.WriteByte(e)
			default:
				if i+2 >= len(body) || !isOctal(e) || !isOctal(body[i+1]) || !isOctal(body[i+2]) || e > '3' {
					return "", false
				}
				b.WriteByte((e-'0')<<6 | (body[i+1]-'0')<<3 | (body[i+2] - '0'))
				i += 2
			}
		}
		s = b.String()
	}
	if !strings.HasPrefix(s, "a/") && !strings.HasPrefix(s, "b/") || len(s) == 2 {
		return "", false
	}
	return s[2:], true
}

func isOctal(c byte) bool { return c >= '0' && c <= '7' }
