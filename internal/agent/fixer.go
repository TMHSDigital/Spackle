package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"strings"

	"github.com/TMHSDigital/spackle/internal/agent/tools"
	"github.com/TMHSDigital/spackle/internal/diffx"
	"github.com/TMHSDigital/spackle/internal/envelope"
	"github.com/TMHSDigital/spackle/internal/finding"
	"github.com/TMHSDigital/spackle/internal/redact"
	"github.com/TMHSDigital/spackle/internal/textx"
	"github.com/TMHSDigital/spackle/internal/walk"
)

// FixResult is the outcome of trying to fix a finding.
type FixResult struct {
	// Files maps a target-relative path to its full new content.
	Files map[string]string
	// Patch is the unified diff Spackle computed from Files.
	Patch string
	Why   string
	// Verified is true only when a proof of concept that used to succeed no
	// longer does, and nothing that was checked got worse.
	Verified bool
	// Verification says, in a sentence, exactly what was and was not checked.
	Verification string
	Attempts     int
	// Reason explains a failure to produce any acceptable patch.
	Reason string
}

// FixInput is what the fixer needs besides the finding.
type FixInput struct {
	Language string
	Image    string
	// PoC is the proof that demonstrated the finding, or nil.
	PoC *PoC
	// TestCmd is the project's test command as an argument vector, or nil.
	TestCmd []string
	// BaselineTestsPass says whether TestCmd passed on the unmodified code.
	// A patch is only held to the suite when the suite was green to begin
	// with: a suite that already fails cannot tell a regression from noise.
	BaselineTestsPass bool
	MaxAttempts       int
}

func fixerSystem(s *envelope.Sealer) string {
	return roleFrame + "\n\n" + s.Preamble() + `

Your job in this step is to fix one finding. Write the smallest change that removes the flaw at
its cause: parameterize the query, pass an argument vector instead of a shell string, resolve and
confine the path, verify the signature. Do not refactor, rename, reformat or "improve" anything
else, and do not weaken or delete tests. Keep the code's existing style and behavior for
legitimate input. A change that makes the program stop working is not a fix.

Your patch is checked in a sandbox: the changed files must still compile or parse, the project's
tests must still pass when it has a passing suite, and when a proof of concept demonstrated the
flaw, that same proof must stop working.

Reply with one JSON object and nothing else:
{"edits":[{"path":"relative/path.py","old":"the exact text to replace","new":"the text to put in its place"}],
 "why":"why this change closes the flaw, in one or two sentences"}
Each old is copied exactly from the file as read_file shows it, without the line numbers and with the
same indentation, and must occur exactly once in the file: include a few surrounding lines when a
shorter piece would match more than once. Edits to one file are applied in order, each to the
result of the ones before it. Send only the lines you change and their context, never the whole
file in an edit. To rewrite a whole file instead, send "files":{"relative/path.py":"the COMPLETE new
content"} for it and no edits for that file. Change at most three files, and only files that
already exist. Secret values were replaced by [REDACTED:...] markers before you read the files:
copy each marker exactly where it was, in old and in new, and the real value is put back.`
}

type fixerReply struct {
	Edits []FileEdit        `json:"edits"`
	Files map[string]string `json:"files"`
	Why   string            `json:"why"`
}

// loadOriginals validates the fixer's files and returns the original content
// of each, read as raw bytes so line endings are preserved.
func loadOriginals(root string, files map[string]string) (clean, originals map[string]string, err error) {
	if len(files) == 0 {
		return nil, nil, errors.New("the reply changes no files")
	}
	if len(files) > 3 {
		return nil, nil, fmt.Errorf("the reply changes %d files; at most 3 are allowed", len(files))
	}
	clean, originals = map[string]string{}, map[string]string{}
	for name, content := range files {
		if len(content) > walk.MaxFileSize {
			return nil, nil, fmt.Errorf("file %q is larger than the %d byte limit", name, walk.MaxFileSize)
		}
		rel, orig, terr := targetFile(root, name)
		if terr != nil {
			return nil, nil, terr
		}
		// A fix is written as UTF-8. Written into a UTF-16 file it would
		// change the encoding of the whole file, so such a file is left
		// for the operator to change by hand.
		if textx.HasUTF16BOM([]byte(orig)) {
			return nil, nil, fmt.Errorf("file %q is UTF-16, and a fix would rewrite it in another encoding: change it by hand", name)
		}
		// Keep the file's own line endings so the patch touches only what
		// the fix changes.
		content = strings.ReplaceAll(content, "\r\n", "\n")
		if strings.Contains(orig, "\r\n") {
			content = strings.ReplaceAll(content, "\n", "\r\n")
		}
		if orig != "" && strings.HasSuffix(orig, "\n") && !strings.HasSuffix(content, "\n") {
			content += "\n"
			if strings.Contains(orig, "\r\n") {
				content = strings.TrimSuffix(content, "\n") + "\r\n"
			}
		}
		content, rerr := restoreSecrets(rel, orig, content)
		if rerr != nil {
			return nil, nil, fmt.Errorf("file %q: %w", name, rerr)
		}
		// The model read the file without its byte order mark, so the mark
		// is put back: removing it is not part of any fix.
		if strings.HasPrefix(orig, walk.BOM) && !strings.HasPrefix(content, walk.BOM) {
			content = walk.BOM + content
		}
		if content == orig {
			return nil, nil, fmt.Errorf("file %q is unchanged", name)
		}
		clean[rel], originals[rel] = content, orig
	}
	return clean, originals, nil
}

// fixPath is the target-relative form of a path the model wrote.
func fixPath(name string) string {
	return path.Clean(strings.ReplaceAll(strings.TrimSpace(name), `\`, "/"))
}

// targetFile checks that name is a file a fix may change and returns its
// clean relative path and its content, read as raw bytes so line endings
// are preserved.
func targetFile(root, name string) (rel, orig string, err error) {
	rel = fixPath(name)
	abs, rerr := walk.Resolve(root, rel)
	if rerr != nil {
		return "", "", fmt.Errorf("file %q: %w. A fix may only change files that exist in the target", name, rerr)
	}
	if strings.HasPrefix(rel, pocPrefix) || walk.IsTestPath(rel) {
		return "", "", fmt.Errorf("file %q is a test or proof file; fix the code, not the check", name)
	}
	if tools.MetadataPath(rel) {
		return "", "", fmt.Errorf("file %q is inside version control or Spackle state, which a fix may not change", name)
	}
	if walk.Excluded(root, rel) {
		return "", "", fmt.Errorf("file %q is excluded by the operator's configuration ([scan] exclude), so a fix may not change it", name)
	}
	// The same checks on the file the name reaches, whatever its spelling.
	switch err := checkReached(root, abs); {
	case errors.Is(err, errMetadataPath):
		return "", "", fmt.Errorf("file %q is inside version control or Spackle state, which a fix may not change", name)
	case errors.Is(err, errExcludedPath):
		return "", "", fmt.Errorf("file %q is excluded by the operator's configuration ([scan] exclude), so a fix may not change it", name)
	case err != nil:
		return "", "", fmt.Errorf("file %q %w", name, err)
	}
	// The fix is later written by this name into the fix worktree, where a
	// link is checked out as a link. Only a path with no link anywhere
	// below the root names the same file in both places.
	if link := LinkOnPath(root, rel); link != "" {
		return "", "", fmt.Errorf("file %q passes through the link %s; a fix may only change a file that is not reached through a link", name, link)
	}
	// The original is diffed line by line, so it gets the same bound as
	// every other source file Spackle reads.
	if st, serr := os.Stat(abs); serr != nil || !st.Mode().IsRegular() {
		return "", "", fmt.Errorf("file %q is not a regular file", name)
	} else if st.Size() > walk.MaxFileSize {
		return "", "", fmt.Errorf("file %q is larger than the %d byte limit, so it cannot be patched here", name, walk.MaxFileSize)
	}
	raw, oerr := os.ReadFile(abs) //nolint:gosec // abs comes from walk.Resolve
	if oerr != nil {
		return "", "", fmt.Errorf("file %q cannot be read", name)
	}
	return rel, string(raw), nil
}

// LinkOnPath returns the first component of rel (relative to root, with
// forward slashes) that is a symbolic link or not a plain directory or
// file, or "" when there is none. Components that do not exist end the
// walk: there is nothing to follow.
func LinkOnPath(root, rel string) string {
	cur := root
	parts := strings.Split(rel, "/")
	for i, part := range parts {
		cur = filepath.Join(cur, part)
		st, err := os.Lstat(cur)
		if err != nil {
			return ""
		}
		last := i == len(parts)-1
		if st.Mode()&os.ModeSymlink != 0 || (!last && !st.IsDir()) || (last && !st.Mode().IsRegular() && !st.IsDir()) {
			return strings.Join(parts[:i+1], "/")
		}
	}
	return ""
}

// restoreSecrets puts the original values back where the model's content
// kept a redaction marker. The model only ever sees a secret as its marker,
// so a line it left alone must be written back as it was, not as the
// marker text. A marker that matches no secret of the original file is
// refused: writing it would replace working configuration with a stand-in.
func restoreSecrets(file, orig, content string) (string, error) {
	eol := "\n"
	if strings.Contains(orig, "\r\n") {
		eol = "\r\n"
	}
	// The secrets are looked for in the text the model was shown, which is
	// the file as walk.Text reads it (LF line endings), not in the raw
	// bytes: the marker of a secret that spans lines carries the hash of
	// that form of the value, and the raw form of a CRLF file has another.
	view := walk.Text([]byte(orig))
	for _, m := range redact.MatchesIn(file, view) {
		// The value goes back with the file's own line endings.
		value := strings.ReplaceAll(view[m.Start:m.End], "\n", eol)
		marker := redact.Marker(m.Rule, m.Hash)
		// A secret that spans lines is shown as its marker followed by
		// the same number of line breaks, so the lines around it keep
		// their numbers. Those breaks belong to the value.
		if n := strings.Count(value, "\n"); n > 0 {
			content = strings.ReplaceAll(content, marker+strings.Repeat(eol, n), value)
		}
		content = strings.ReplaceAll(content, marker, value)
	}
	if strings.Contains(content, "[REDACTED:") {
		return "", errors.New("it holds a redaction marker that stands for no secret in the file. Keep each [REDACTED:...] marker exactly as it was read, or replace the whole value with a reference to the environment")
	}
	return content, nil
}

// storedPatch is the patch of a fix as it is recorded and shown: the diff of
// the redacted original and the redacted new content, so the ledger, the
// reports and MCP replies hold a secret only as its marker. The files
// themselves, written to the fix branch, keep the real values.
func storedPatch(names []string, originals, files map[string]string) string {
	var diff strings.Builder
	for _, n := range names {
		diff.WriteString(diffx.UnifiedEdit(n, redact.KeepLinesIn(n, hideKnownSecrets(n, originals[n], originals[n])), redact.KeepLinesIn(n, hideKnownSecrets(n, originals[n], files[n]))))
	}
	return diff.String()
}

// hideAllKnownSecrets redacts sandbox output and also hides every secret
// value of the patched files' originals. A patch can print a value that was
// restored into a file, in a form no rule recognizes, and that output goes
// back to the model and into the report.
func hideAllKnownSecrets(originals map[string]string, out string) string {
	out, _ = redact.Apply(out)
	for name, orig := range originals {
		out = hideKnownSecrets(name, orig, out)
	}
	return out
}

// hideKnownSecrets replaces every secret value of the original file with its
// marker wherever it appears in the new content. The model may move a
// marker into a context no rule recognizes (a comment, a print, a renamed
// variable), and restoreSecrets has then put the value there; the patch
// must still not show it. A short value is left to the rules, which hide it
// where it is a secret: see redact.HideValuesOf.
func hideKnownSecrets(file, orig, content string) string {
	return redact.HideValuesOf(file, orig, content, true)
}

// Fix asks the model for a patch and verifies it in the sandbox, up to
// MaxAttempts times. Each rejected attempt is sent back with the reason. A
// patch that fails verification is never returned.
func Fix(ctx context.Context, r *Runner, parent int64, sealer *envelope.Sealer, reg *tools.Registry, box *Box, in FixInput, f finding.Finding) (FixResult, error) {
	res := FixResult{}
	attempts := in.MaxAttempts
	if attempts <= 0 {
		attempts = 3
	}
	brief := map[string]any{
		"title": f.Title, "class": f.Class, "location": f.Location.String(), "description": f.Flaw.Description,
		"flow": f.Flaw.Flow, "suggested_fix": f.Remediation.Summary,
	}
	raw, err := json.MarshalIndent(brief, "", " ")
	if err != nil {
		return res, err
	}
	system := fixerSystem(sealer)
	base := "Fix this finding.\n\n" + sealer.Wrap("finding to fix", string(raw))
	user := base
	// A reply that fails the checks needing no sandbox (an edit whose old
	// text does not match, a path outside the target) goes back in the same
	// conversation, so the model fixes it with what it has already read.
	// The reason can quote the model's own JSON error, so it is enveloped.
	static := func(answer string) string {
		if _, problem := fixCandidate(box.Root, answer); problem != "" {
			return "Your patch was rejected before it was run, for the reason below.\n" + sealer.Wrap("rejection details", textx.Clip(problem, 1500)) +
				"\n\nCorrect it and reply again in the same JSON format."
		}
		return ""
	}

	for attempt := 1; attempt <= attempts; attempt++ {
		res.Attempts = attempt
		out, err := r.RunChecked(ctx, parent, system, user, reg, static)
		if err != nil {
			return res, err
		}
		if out.Stopped == StopRefusal || out.Stopped == StopTruncated {
			res.Reason = "The model did not produce a patch (" + out.Stopped + ")."
			return res, nil
		}
		problem, files, patch, verification, verified, err := verifyFix(ctx, box, in, out.Text)
		if err != nil {
			return res, err
		}
		if problem == "" {
			var reply fixerReply
			_ = decodeReply(out.Text, &reply)
			res.Files, res.Patch, res.Why = files, patch, textx.Clip(strings.TrimSpace(reply.Why), 800)
			res.Verified, res.Verification, res.Reason = verified, verification, ""
			return res, nil
		}
		res.Reason = fmt.Sprintf("No patch passed verification in %d attempt(s). Last problem: %s", attempt, textx.Clip(problem, 400))
		// The reason can hold output of the target's own compiler and tests,
		// which is target content, so it goes inside an envelope.
		user = "Your previous patch was rejected for the reason below.\n" + sealer.Wrap("rejection details", textx.Clip(problem, 1500)) +
			"\n\nWrite a different patch and reply again in the same JSON format.\n\n" + base
	}
	return res, nil
}

// verifyFix parses a fixer reply and checks it in the sandbox with the
// shared FixCheck. A non-empty problem means the patch is rejected and why.
func verifyFix(ctx context.Context, box *Box, in FixInput, replyText string) (problem string, files map[string]string, patch, verification string, verified bool, err error) {
	c, problem := fixCandidate(box.Root, replyText)
	if problem != "" {
		return problem, nil, "", "", false, nil
	}
	check := FixCheck{Box: box, Language: in.Language, Image: in.Image, PoC: in.PoC, TestCmd: in.TestCmd, BaselineTestsPass: in.BaselineTestsPass}
	problem, verification, verified, err = check.Check()(ctx, c)
	if err != nil || problem != "" {
		return problem, nil, "", "", false, err
	}
	return "", c.Files, c.Patch, verification, verified, nil
}

// fixCandidate parses a fixer reply and runs the checks that need no
// sandbox: the reply's shape, its paths, its edits, its redaction markers
// and the size of the patch. A non-empty problem rejects the reply.
func fixCandidate(root, replyText string) (Candidate, string) {
	var reply fixerReply
	if derr := decodeReply(replyText, &reply); derr != nil {
		return Candidate{}, derr.Error()
	}
	files, err := replyFiles(root, reply)
	if err != nil {
		return Candidate{}, err.Error()
	}
	c, lines, problem := buildCandidate(root, files)
	if problem == "" {
		problem = patchTooLarge(lines, "finding", "flaw")
	}
	if problem != "" {
		return Candidate{}, problem
	}
	return c, ""
}
