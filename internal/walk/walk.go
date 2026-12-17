// Package walk lists the files of a target safely. It is the only way
// Spackle enumerates target source, so the safety rules live in one place:
// never follow a symlink out of the root, never read huge or binary files,
// and skip dependency and VCS directories.
package walk

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/TMHSDigital/spackle/internal/textx"
)

// MaxFileSize is the largest file Spackle reads as source. Larger files are
// reported as skipped, not silently ignored. The same holds for directories
// that are pruned by default.
const MaxFileSize = 1 << 20

// File is one readable text file in the target.
type File struct {
	Rel  string // forward-slash path relative to the root
	Abs  string // absolute path on this machine
	Size int64
	Lang string // see LangOf; empty when not recognized
}

// Skip records a path that was not listed, and why.
type Skip struct {
	Rel    string
	Reason string
}

// metaDirs hold version control data and Spackle's own state. They are
// never source, so they are pruned without a skip record.
var metaDirs = map[string]bool{".git": true, ".hg": true, ".svn": true, ".spackle": true}

// IsMetaDir reports whether name, one path segment, names version control
// data or Spackle's own state, in any case.
func IsMetaDir(name string) bool {
	for d := range metaDirs {
		if strings.EqualFold(name, d) {
			return true
		}
	}
	return false
}

// skipDirs are pruned wherever they appear: their names are specific to
// dependency trees, caches and editor state.
var skipDirs = map[string]bool{
	"node_modules": true, ".venv": true, "venv": true,
	"__pycache__": true, ".tox": true, ".mypy_cache": true, ".pytest_cache": true,
	".next": true, ".nuxt": true, ".terraform": true, ".idea": true, ".vscode": true,
}

// outputDirs are names that usually hold dependencies or build output but
// are also ordinary names for first-party code (a "target" or "build"
// package). They are pruned at the target root, and deeper only when a
// marker confirms what they are: one of the listed files inside the
// directory ("in"), or beside it in its parent ("beside").
var outputDirs = map[string]struct{ in, beside []string }{
	"vendor":   {in: []string{"modules.txt", "autoload.php"}, beside: []string{"go.mod", "composer.json", "Gemfile"}},
	"target":   {in: []string{"CACHEDIR.TAG"}, beside: []string{"Cargo.toml", "pom.xml", "build.sbt"}},
	"dist":     {beside: []string{"package.json", "pyproject.toml", "setup.py"}},
	"build":    {beside: []string{"package.json", "pyproject.toml", "setup.py", "build.gradle", "build.gradle.kts", "CMakeLists.txt"}},
	"coverage": {beside: []string{"package.json"}},
}

// SkippedDirReason is the skip reason of a directory pruned by default.
const SkippedDirReason = "dependency, cache or build output directory, not scanned by default; name it in [scan] include to read it"

// prunedByDefault reports whether the directory at abs (rel from the root)
// is one Spackle does not read unless asked to.
// linkDestinationSkipped says why the walk would not read the file at
// resolved (inside realRoot), or "": it is inside version control or
// Spackle state, excluded by configuration, or in a directory pruned by
// default and not included.
func linkDestinationSkipped(realRoot, resolved string, opts Options) string {
	// The stored name, not the spelling the link's target used: where one
	// file has several spellings they would judge it differently.
	rel, err := StoredRel(realRoot, resolved)
	if err != nil {
		return "symlink destination cannot be placed in the target"
	}
	segs := strings.Split(rel, "/")
	for _, seg := range segs {
		if IsMetaDir(seg) {
			return "symlink into version control or Spackle state"
		}
	}
	if Match(opts.Exclude, rel) {
		return "symlink to a path excluded by configuration"
	}
	abs := realRoot
	for i, seg := range segs[:len(segs)-1] {
		abs = filepath.Join(abs, seg)
		dirRel := strings.Join(segs[:i+1], "/")
		if prunedByDefault(abs, dirRel, seg) && !Match(opts.Include, dirRel) {
			return "symlink into a directory that is not scanned by default"
		}
	}
	return ""
}

func prunedByDefault(abs, rel, name string) bool {
	if skipDirs[name] {
		return true
	}
	markers, ok := outputDirs[name]
	if !ok {
		return false
	}
	if !strings.Contains(rel, "/") {
		return true // directly under the target root
	}
	exists := func(dir, file string) bool {
		st, err := os.Stat(filepath.Join(dir, file))
		return err == nil && st.Mode().IsRegular()
	}
	for _, f := range markers.in {
		if exists(abs, f) {
			return true
		}
	}
	for _, f := range markers.beside {
		if exists(filepath.Dir(abs), f) {
			return true
		}
	}
	return false
}

var langByExt = map[string]string{
	".go": "go", ".py": "python", ".pyw": "python",
	".js": "javascript", ".mjs": "javascript", ".cjs": "javascript", ".jsx": "javascript",
	".ts": "typescript", ".tsx": "typescript", ".mts": "typescript", ".cts": "typescript",
	".java": "java", ".kt": "kotlin", ".cs": "csharp", ".rb": "ruby", ".php": "php",
	".rs": "rust", ".c": "c", ".h": "c", ".cc": "cpp", ".cpp": "cpp", ".hpp": "cpp",
	".swift": "swift", ".scala": "scala", ".sh": "shell", ".bash": "shell", ".ps1": "powershell",
	".tf": "terraform", ".tfvars": "terraform", ".hcl": "terraform",
	".yml": "yaml", ".yaml": "yaml", ".json": "json", ".toml": "toml",
	".html": "html", ".htm": "html", ".sql": "sql", ".env": "dotenv",
	".xml": "xml", ".ini": "ini", ".cfg": "ini", ".conf": "ini", ".properties": "ini",
}

// LangOf returns the language of a path by name and extension. It
// recognizes Dockerfiles ("dockerfile") and dotenv files ("dotenv") by name.
func LangOf(rel string) string {
	base := strings.ToLower(filepath.Base(filepath.FromSlash(rel)))
	switch {
	case base == "dockerfile" || strings.HasPrefix(base, "dockerfile.") || strings.HasSuffix(base, ".dockerfile") || base == "containerfile":
		return "dockerfile"
	case base == ".env" || strings.HasPrefix(base, ".env."):
		return "dotenv"
	}
	return langByExt[filepath.Ext(base)]
}

// Result is the outcome of listing a target.
type Result struct {
	Files   []File
	Skipped []Skip
}

// Options narrow or widen what List reads. Patterns are forward-slash globs
// relative to the root: "*" and "?" match within one path segment and "**"
// matches any number of segments. A pattern with no slash is also matched
// against the file or directory name alone, so "*.min.js" works anywhere.
type Options struct {
	// Exclude lists paths that are not read. A pattern that matches a
	// directory excludes everything beneath it.
	Exclude []string
	// Include lists directories that are read although they are pruned by
	// default (node_modules, a root build or dist, a vendor tree).
	Include []string
}

// CheckPattern reports whether p is a usable Options pattern.
func CheckPattern(p string) error {
	if strings.TrimSpace(p) == "" {
		return errors.New("pattern is empty")
	}
	if strings.Contains(p, `\`) || strings.HasPrefix(p, "/") {
		return fmt.Errorf("pattern %q must be a forward-slash path relative to the target root", p)
	}
	for _, seg := range strings.Split(p, "/") {
		if seg == ".." {
			return fmt.Errorf("pattern %q must not contain a .. segment", p)
		}
		if _, err := path.Match(seg, ""); err != nil {
			return fmt.Errorf("pattern %q: %w", p, err)
		}
	}
	return nil
}

// Match reports whether the forward-slash relative path rel matches one of
// the patterns, either itself or through one of its parent directories.
func Match(patterns []string, rel string) bool {
	segs := strings.Split(rel, "/")
	for _, p := range patterns {
		p = strings.TrimSuffix(strings.TrimPrefix(p, "./"), "/")
		for n := 1; n <= len(segs); n++ {
			if matchOne(p, segs[:n]) {
				return true
			}
		}
	}
	return false
}

// matchOne matches one pattern against a whole path given as segments.
func matchOne(p string, segs []string) bool {
	if !strings.Contains(p, "/") && p != "**" {
		ok, _ := path.Match(p, segs[len(segs)-1])
		return ok
	}
	// "dir/**" also matches dir itself, so a directory can be cut off
	// without walking into it.
	return matchSegs(strings.Split(p, "/"), segs) || (strings.HasSuffix(p, "/**") && matchSegs(strings.Split(strings.TrimSuffix(p, "/**"), "/"), segs))
}

func matchSegs(pat, segs []string) bool {
	if len(pat) == 0 {
		return len(segs) == 0
	}
	if pat[0] == "**" {
		for i := 0; i <= len(segs); i++ {
			if matchSegs(pat[1:], segs[i:]) {
				return true
			}
		}
		return false
	}
	if len(segs) == 0 {
		return false
	}
	if ok, _ := path.Match(pat[0], segs[0]); !ok {
		return false
	}
	return matchSegs(pat[1:], segs[1:])
}

// List returns every readable text file under root, sorted by relative path.
// Problems with individual files are recorded in Skipped; only a problem with
// root itself is an error.
func List(root string) (Result, error) { return ListWith(root, Options{}) }

// ListWith is List with configured exclusions and inclusions. Every
// excluded path is recorded in Skipped, so a report can say what was not
// covered.
func ListWith(root string, opts Options) (Result, error) {
	absRoot, err := filepath.Abs(root)
	if err != nil {
		return Result{}, fmt.Errorf("resolve target %s: %w", root, err)
	}
	realRoot, err := EvalLinks(absRoot)
	if err != nil {
		return Result{}, fmt.Errorf("target %s cannot be read: %w", root, err)
	}
	info, err := os.Stat(realRoot)
	if err != nil {
		return Result{}, fmt.Errorf("target %s cannot be read: %w", root, err)
	}
	if !info.IsDir() {
		return Result{}, fmt.Errorf("target %s is a file; pass the directory that contains it", root)
	}

	var res Result
	skip := func(rel, reason string) { res.Skipped = append(res.Skipped, Skip{Rel: rel, Reason: reason}) }
	var candidates []File

	err = filepath.WalkDir(realRoot, func(abs string, d fs.DirEntry, werr error) error {
		rel := "."
		if abs != realRoot {
			r, rerr := filepath.Rel(realRoot, abs)
			if rerr != nil {
				return rerr
			}
			rel = filepath.ToSlash(r)
		}
		if werr != nil {
			skip(rel, "unreadable: "+werr.Error())
			if d != nil && d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		if abs != realRoot && Match(opts.Exclude, rel) {
			skip(rel, "excluded by configuration")
			if d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		if d.IsDir() {
			switch {
			case abs == realRoot:
			case IsMetaDir(d.Name()):
				return filepath.SkipDir
			case prunedByDefault(abs, rel, d.Name()) && !Match(opts.Include, rel):
				skip(rel, SkippedDirReason)
				return filepath.SkipDir
			}
			return nil
		}
		if d.Type()&fs.ModeSymlink != 0 {
			// WalkDir does not follow symlinks. Resolve it ourselves and
			// accept only regular files that stay inside the root.
			resolved, rerr := EvalLinks(abs)
			if errors.Is(rerr, ErrNetworkLink) {
				skip(rel, SkipNetworkLink)
				return nil
			}
			if rerr != nil {
				skip(rel, "broken symlink")
				return nil
			}
			if !Inside(realRoot, resolved) {
				skip(rel, "symlink points outside the target")
				return nil
			}
			// The destination is judged as the walk judges a path: a link
			// is no way into what the walk itself does not read.
			if why := linkDestinationSkipped(realRoot, resolved, opts); why != "" {
				skip(rel, why)
				return nil
			}
			st, serr := os.Stat(resolved)
			if serr != nil || !st.Mode().IsRegular() {
				skip(rel, "symlink to a directory or special file")
				return nil
			}
		} else if !d.Type().IsRegular() {
			skip(rel, "not a regular file")
			return nil
		}
		// The directory entry already has the file's size. Only a symlink
		// needs a stat of its own, to see the file it points at.
		var fi fs.FileInfo
		var ierr error
		if d.Type()&fs.ModeSymlink != 0 {
			fi, ierr = os.Stat(abs)
		} else {
			fi, ierr = d.Info()
		}
		if ierr != nil {
			skip(rel, "unreadable: "+ierr.Error())
			return nil
		}
		if fi.Size() > MaxFileSize {
			skip(rel, fmt.Sprintf("larger than %d bytes", MaxFileSize))
			return nil
		}
		// Whether it is binary is decided after the walk, on several
		// files at once.
		candidates = append(candidates, File{Rel: rel, Abs: abs, Size: fi.Size(), Lang: LangOf(rel)})
		return nil
	})
	if err != nil {
		return Result{}, fmt.Errorf("walk target %s: %w", root, err)
	}
	for i, s := range sniffAll(candidates) {
		switch {
		case s.err != nil:
			skip(candidates[i].Rel, "unreadable: "+s.err.Error())
		case s.binary:
			// binaries are expected and not worth a note
		default:
			res.Files = append(res.Files, candidates[i])
		}
	}
	sort.Slice(res.Files, func(i, j int) bool { return res.Files[i].Rel < res.Files[j].Rel })
	sort.Slice(res.Skipped, func(i, j int) bool { return res.Skipped[i].Rel < res.Skipped[j].Rel })
	return res, nil
}

// SameDir reports whether two paths are the same directory. It compares
// file identity, not spelling: on Windows the same directory can be written
// with a short (8.3) name, a different case, or forward slashes. When
// either path cannot be stat'ed (it was moved or deleted) there is no
// identity to compare, and the cleaned spellings are compared instead.
func SameDir(a, b string) bool {
	sa, err1 := os.Stat(a)
	sb, err2 := os.Stat(b)
	if err1 != nil || err2 != nil {
		return filepath.Clean(a) == filepath.Clean(b)
	}
	return os.SameFile(sa, sb)
}

// Inside reports whether path is root or lies beneath it. Both must be
// absolute and already cleaned of symlinks by the caller.
func Inside(root, path string) bool {
	rel, err := filepath.Rel(root, path)
	if err != nil {
		return false
	}
	return rel == "." || (rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) && !filepath.IsAbs(rel))
}

// Resolve turns a path supplied by an untrusted party (a model, a scanner)
// into an absolute path inside root, or returns an error. It rejects
// absolute paths, parent traversal, and symlinks that leave the root.
func Resolve(root, untrusted string) (string, error) {
	if untrusted == "" {
		return "", fmt.Errorf("path is empty")
	}
	clean := filepath.FromSlash(strings.ReplaceAll(untrusted, `\`, "/"))
	if filepath.IsAbs(clean) || filepath.VolumeName(clean) != "" || strings.HasPrefix(clean, string(filepath.Separator)) {
		return "", fmt.Errorf("path %q is absolute; only paths relative to the target are allowed", untrusted)
	}
	realRoot, err := EvalLinks(root)
	if err != nil {
		return "", fmt.Errorf("target root: %w", err)
	}
	realRoot, err = filepath.Abs(realRoot)
	if err != nil {
		return "", fmt.Errorf("target root: %w", err)
	}
	joined := filepath.Join(realRoot, clean)
	if !Inside(realRoot, joined) {
		return "", fmt.Errorf("path %q leaves the target", untrusted)
	}
	resolved, err := EvalLinks(joined)
	if err != nil {
		if errors.Is(err, ErrNetworkLink) {
			return "", fmt.Errorf("path %q leads through a link to a network location, which is never followed", untrusted)
		}
		if os.IsNotExist(err) {
			return "", fmt.Errorf("path %q does not exist in the target", untrusted)
		}
		return "", fmt.Errorf("path %q: %w", untrusted, err)
	}
	if !Inside(realRoot, resolved) {
		return "", fmt.Errorf("path %q resolves outside the target through a symlink", untrusted)
	}
	return resolved, nil
}

// ReadText reads a listed file and normalizes CRLF to LF so that line
// numbers and quoted lines are the same on every platform.
func ReadText(abs string) (string, error) {
	fi, err := os.Stat(abs)
	if err != nil {
		return "", err
	}
	if fi.Size() > MaxFileSize {
		return "", fmt.Errorf("%s is larger than %d bytes", abs, MaxFileSize)
	}
	b, err := os.ReadFile(abs) //nolint:gosec // callers pass paths from List or Resolve
	if err != nil {
		return "", err
	}
	return Text(b), nil
}

// BOM is the UTF-8 byte order mark some editors put at the start of a file.
const BOM = "\xEF\xBB\xBF"

// Text is the form in which a file's bytes are read everywhere: UTF-16 with a
// byte order mark decoded (Windows saves PowerShell scripts and .reg exports
// that way), without a leading byte order mark, and with CRLF as LF. Code
// that maps what a model was shown back onto the file uses it to rebuild
// that view.
func Text(b []byte) string {
	b = textx.DecodeBOM(b)
	return strings.ReplaceAll(string(b), "\r\n", "\n")
}

// sniff is the result of looksBinary for one file.
type sniff struct {
	binary bool
	err    error
}

// maxSniffers bounds the files sniffed at once. Each costs an open, a read
// of 8000 bytes and a close; on Windows, with real-time antivirus, the open
// is the slow part and runs well in parallel.
const maxSniffers = 8

// sniffAll runs looksBinary on every file, a few at a time, and returns the
// results in the order of files.
func sniffAll(files []File) []sniff {
	out := make([]sniff, len(files))
	workers := min(maxSniffers, runtime.NumCPU(), len(files))
	var next atomic.Int64
	var wg sync.WaitGroup
	for range workers {
		wg.Go(func() {
			for {
				i := int(next.Add(1)) - 1
				if i >= len(files) {
					return
				}
				out[i].binary, out[i].err = looksBinary(files[i].Abs)
			}
		})
	}
	wg.Wait()
	return out
}

func looksBinary(path string) (bool, error) {
	f, err := os.Open(path) //nolint:gosec // path comes from walking the target root
	if err != nil {
		return false, err
	}
	defer func() { _ = f.Close() }()
	buf := make([]byte, 8000)
	n, err := io.ReadFull(f, buf)
	if err != nil && !errors.Is(err, io.EOF) && !errors.Is(err, io.ErrUnexpectedEOF) {
		return false, err
	}
	b := buf[:n]
	// UTF-16 has a NUL in every ASCII character, but with a byte order mark
	// it is text: what decides is a NUL in the decoded characters.
	if textx.HasUTF16BOM(b) {
		b = textx.DecodeBOM(b[:n&^1])
	}
	return bytes.IndexByte(b, 0) >= 0, nil
}

// IsTestPath reports whether a forward-slash relative path is test code: a
// file in a test directory, or a file named the way a test runner expects.
// It is the one definition every stage uses, so the seeders (test code is
// not attack surface), the mapper (a test is not an entry point) and the
// fixer (fix the code, not the check) agree on what a test is.
func IsTestPath(rel string) bool {
	lower := strings.ToLower(strings.ReplaceAll(rel, `\`, "/"))
	segs := strings.Split(lower, "/")
	base := segs[len(segs)-1]
	for _, dir := range segs[:len(segs)-1] {
		switch dir {
		case "test", "tests", "spec", "specs", "__tests__", "testdata":
			return true
		}
	}
	switch {
	case strings.HasSuffix(base, "_test.go"), strings.HasSuffix(base, "_test.py"), strings.HasSuffix(base, "_spec.rb"), strings.HasSuffix(base, "_test.rb"):
		return true
	case strings.HasPrefix(base, "test_"), base == "conftest.py":
		return true
	case strings.Contains(base, ".test."), strings.Contains(base, ".spec."):
		return true
	}
	return false
}
