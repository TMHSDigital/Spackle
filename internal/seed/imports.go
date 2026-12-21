package seed

import (
	"context"
	"fmt"
	"path"
	"regexp"
	"slices"
	"sort"
	"strings"

	"github.com/TMHSDigital/spackle/internal/finding"
	"github.com/TMHSDigital/spackle/internal/walk"
)

// Lockfiles and manifests by ecosystem, for the import check of
// vulnerable dependencies that are not Go modules.
var (
	npmManifests  = []string{"package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml", "bun.lock", "package.json"}
	pypiManifests = []string{"poetry.lock", "Pipfile.lock", "Pipfile", "pyproject.toml", "uv.lock", "pdm.lock", "setup.py", "setup.cfg"}
)

func ecosystemOf(manifest string) string {
	b := path.Base(manifest)
	switch {
	case slices.Contains(npmManifests, b):
		return "npm"
	case slices.Contains(pypiManifests, b), strings.HasPrefix(b, "requirements") && strings.HasSuffix(b, ".txt"):
		return "pypi"
	}
	return ""
}

var (
	jsFromRe    = regexp.MustCompile(`\bfrom\s*['"]([^'"\s]+)['"]`)
	jsBareRe    = regexp.MustCompile(`^\s*import\s*['"]([^'"\s]+)['"]`)
	jsRequireRe = regexp.MustCompile(`\b(?:require|import)\s*\(\s*['"]([^'"\s]+)['"]\s*\)`)
	pyImportRe  = regexp.MustCompile(`^\s*import\s+([A-Za-z_][\w.]*(?:\s*(?:as\s+\w+)?\s*,\s*[A-Za-z_][\w.]*)*)`)
	pyFromRe    = regexp.MustCompile(`^\s*from\s+([A-Za-z_][\w.]*)\s+import\b`)
)

// npmPackage returns the package an import specifier names: "@scope/name"
// or the first path segment, or "" for a relative path or a Node built-in.
func npmPackage(spec string) string {
	if spec == "" || strings.HasPrefix(spec, ".") || strings.HasPrefix(spec, "/") || strings.HasPrefix(spec, "node:") {
		return ""
	}
	parts := strings.Split(spec, "/")
	if strings.HasPrefix(spec, "@") {
		if len(parts) < 2 {
			return ""
		}
		return strings.ToLower(parts[0] + "/" + parts[1])
	}
	return strings.ToLower(parts[0])
}

// pypiAliases are distributions whose import name is not their name with
// dashes and dots turned into underscores.
var pypiAliases = map[string][]string{
	"pyyaml": {"yaml"}, "pillow": {"pil"}, "beautifulsoup4": {"bs4"}, "scikit-learn": {"sklearn"},
	"python-dateutil": {"dateutil"}, "opencv-python": {"cv2"}, "opencv-python-headless": {"cv2"},
	"protobuf": {"google"}, "pyjwt": {"jwt"}, "python-jose": {"jose"}, "attrs": {"attr", "attrs"},
	"pycryptodome": {"crypto"}, "pycryptodomex": {"cryptodome"}, "pyopenssl": {"openssl"},
	"python-multipart": {"multipart"}, "setuptools": {"setuptools", "pkg_resources"},
	"psycopg2-binary": {"psycopg2"}, "mysqlclient": {"mysqldb"}, "msgpack-python": {"msgpack"},
	"python-magic": {"magic"}, "pyzmq": {"zmq"}, "pymongo": {"pymongo", "bson", "gridfs"},
	"python-ldap": {"ldap"}, "pysaml2": {"saml2"}, "ruamel.yaml": {"ruamel"}, "dnspython": {"dns"},
}

// pypiImportNames returns the import names a distribution may be imported
// under, lower case.
func pypiImportNames(dist string) []string {
	d := strings.ToLower(dist)
	if a, ok := pypiAliases[d]; ok {
		return a
	}
	if strings.HasPrefix(d, "google-cloud-") || strings.HasPrefix(d, "google-api-") {
		return []string{"google"}
	}
	return []string{strings.NewReplacer("-", "_", ".", "_").Replace(d)}
}

// commentLine reports whether a line is only a comment.
func commentLine(lang, line string) bool {
	t := strings.TrimSpace(line)
	if lang == "python" {
		return strings.HasPrefix(t, "#")
	}
	return strings.HasPrefix(t, "//") || strings.HasPrefix(t, "/*") || strings.HasPrefix(t, "*")
}

// importSite is where a package is imported.
type importSite struct {
	rel  string
	line int
}

// imports lists, per package (npm) or top-level module (Python), lower
// case, the first place each file imports it.
func importsOf(lang, text string) map[string]int {
	out := map[string]int{}
	add := func(name string, n int) {
		if name != "" {
			if _, ok := out[name]; !ok {
				out[name] = n
			}
		}
	}
	for i, line := range strings.Split(text, "\n") {
		if commentLine(lang, line) {
			continue
		}
		n := i + 1
		if lang == "python" {
			if m := pyFromRe.FindStringSubmatch(line); m != nil {
				add(strings.ToLower(strings.Split(m[1], ".")[0]), n)
			}
			if m := pyImportRe.FindStringSubmatch(line); m != nil {
				for _, part := range strings.Split(m[1], ",") {
					mod := strings.Fields(strings.TrimSpace(part))
					if len(mod) > 0 {
						add(strings.ToLower(strings.Split(mod[0], ".")[0]), n)
					}
				}
			}
			continue
		}
		for _, re := range []*regexp.Regexp{jsFromRe, jsBareRe, jsRequireRe} {
			for _, m := range re.FindAllStringSubmatch(line, -1) {
				add(npmPackage(m[1]), n)
			}
		}
	}
	return out
}

// ImportReachability labels each vulnerable npm or PyPI dependency with
// whether the project's own code imports it: an import statement in a
// JavaScript or TypeScript file (npm), or a Python file (PyPI), under the
// directory of the lockfile or manifest the lead points at. The import
// alone does not say whether a vulnerable function is called, so it
// changes neither the confidence nor the rank of a finding; it explains it.
// When the advisory names the vulnerable functions and the package is
// imported, the importing files' calls are checked against them: a call
// makes the level called, and no mention of any of them makes it imported,
// which ranks the finding lower. Leads that already carry reachability (Go)
// are left as they are. read returns a listed file's text. The note says
// how many were labeled.
func ImportReachability(ctx context.Context, files []walk.File, read func(walk.File) (string, bool), leads []Lead) string {
	langs := map[string][]string{"npm": {"javascript", "typescript"}, "pypi": {"python"}}
	type cached struct {
		text    string
		imports map[string]int
	}
	parsed := map[string]*cached{}
	load := func(f walk.File) *cached {
		if c, ok := parsed[f.Rel]; ok {
			return c
		}
		c := &cached{}
		if text, ok := read(f); ok {
			c.text, c.imports = text, importsOf(f.Lang, text)
		}
		parsed[f.Rel] = c
		return c
	}
	direct, indirect, called, unreferenced := 0, 0, 0, 0
	for i := range leads {
		l := &leads[i]
		if l.Class != "vulnerable-dependency" || l.Reachability != nil {
			continue
		}
		eco := ecosystemOf(l.File)
		if eco == "" {
			continue
		}
		_, pkg, ok := strings.Cut(l.RuleID, ":")
		if !ok || pkg == "" {
			continue
		}
		names := []string{strings.ToLower(pkg)}
		if eco == "pypi" {
			names = pypiImportNames(pkg)
		}
		dir := path.Dir(l.File)
		var sites []importSite
		var importers []importerFile
		sources := 0
		for _, f := range files {
			if !slices.Contains(langs[eco], f.Lang) || (dir != "." && !strings.HasPrefix(f.Rel, dir+"/")) {
				continue
			}
			sources++
			c := load(f)
			for _, n := range names {
				if line, ok := c.imports[n]; ok {
					sites = append(sites, importSite{f.Rel, line})
					importers = append(importers, importerFile{rel: f.Rel, lang: f.Lang, text: c.text, name: n})
					break
				}
			}
		}
		if sources == 0 {
			continue
		}
		code := map[string]string{"npm": "JavaScript or TypeScript", "pypi": "Python"}[eco]
		if len(sites) > 0 {
			sort.Slice(sites, func(a, b int) bool { return sites[a].rel < sites[b].rel })
			where := fmt.Sprintf("%s:%d", sites[0].rel, sites[0].line)
			if len(sites) > 1 {
				where += fmt.Sprintf(" and %d other file(s)", len(sites)-1)
			}
			if len(l.Symbols) > 0 {
				// The advisory names the vulnerable functions: look for
				// calls to them.
				if level, ok := applySymbols(ctx, l, eco, pkg, importers, where); ok {
					if level == finding.ReachCalled {
						called++
					} else {
						unreferenced++
					}
					continue
				}
				setReachBy(l, finding.ReachDirectImport, finding.ReachByImports, fmt.Sprintf("the project's %s code imports %s (%s) and refers to a name the advisory lists as vulnerable (%s), but no call to it could be resolved", code, scrub(pkg, 100), where, symbolNames(l.Symbols)))
				direct++
				continue
			}
			setReachBy(l, finding.ReachDirectImport, finding.ReachByImports, fmt.Sprintf("the project's %s code imports %s (%s); whether it calls the vulnerable code was not checked", code, scrub(pkg, 100), where))
			direct++
			continue
		}
		detail := fmt.Sprintf("no %s file under %s imports %s: the project's own code does not load it, but a package that depends on it can still reach it", code, dirLabel(dir), scrub(pkg, 100))
		if eco == "pypi" {
			detail = fmt.Sprintf("no Python file under %s imports %s (looked for %s): the project's own code does not load it, but a package that depends on it can still reach it; a package imported under a name Spackle does not know would be missed", dirLabel(dir), scrub(pkg, 100), strings.Join(names, ", "))
		}
		setReachBy(l, finding.ReachNotImported, finding.ReachByImports, detail)
		indirect++
	}
	total := direct + indirect + called + unreferenced
	if total == 0 {
		return ""
	}
	note := fmt.Sprintf("Imports were checked for %d npm or PyPI dependency vulnerabilit%s: %d imported by the project's code, %d not imported by it.", total, plural(total, "y", "ies"), direct+called+unreferenced, indirect)
	if called+unreferenced > 0 {
		note += fmt.Sprintf(" For %d whose advisory names the vulnerable functions, the project's calls were checked: %d call one, %d never refer to any.", called+unreferenced, called, unreferenced)
	}
	if direct > 0 {
		note += " Where the advisory names no function, whether the vulnerable code is called was not checked."
	}
	return note
}

func dirLabel(dir string) string {
	if dir == "." {
		return "the target"
	}
	return dir + "/"
}
