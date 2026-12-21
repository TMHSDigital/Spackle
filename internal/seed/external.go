package seed

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/TMHSDigital/spackle/internal/config"
	"github.com/TMHSDigital/spackle/internal/finding"
	"github.com/TMHSDigital/spackle/internal/redact"
	"github.com/TMHSDigital/spackle/internal/walk"
)

// scannerTimeout bounds one scanner run so a hung tool cannot hang a scan.
const scannerTimeout = 10 * time.Minute

// Noter is implemented by seeders that have something to say about their
// last Run beyond the leads, such as how many scanner results were dropped
// because they could not be classified. Callers may type-assert a Seeder to
// Noter after Run.
type Noter interface {
	Note() string
}

// parseStats counts scanner results that did not become leads. Dropping is
// reported, never silent, so an operator can tell a clean scan from one
// whose results were not understood.
type parseStats struct {
	unclassified int // no class in finding.DefaultVector fits
	outside      int // path missing or not inside the target
	// toolErrors counts the errors the scanner listed in its own report
	// (a rule that did not load, a file it could not parse), and
	// firstToolError is the first one's message.
	toolErrors     int
	firstToolError string
}

func (s parseStats) note() string {
	var parts []string
	if s.toolErrors > 0 {
		part := fmt.Sprintf("the scanner listed %d error(s) in its report, so its results can be incomplete", s.toolErrors)
		if s.firstToolError != "" {
			part += " (the first: " + s.firstToolError + ")"
		}
		parts = append(parts, part)
	}
	if s.unclassified > 0 {
		parts = append(parts, fmt.Sprintf("%d result(s) skipped because no Spackle class fits them", s.unclassified))
	}
	if s.outside > 0 {
		parts = append(parts, fmt.Sprintf("%d result(s) skipped because their path is not a file inside the target", s.outside))
	}
	return strings.Join(parts, "; ")
}

// external adapts one installed scanner. All scanner output is untrusted
// input: paths are validated against the target root and every text field
// is redacted before it enters a lead.
type external struct {
	name string
	bin  string
	site string // the project's canonical domain, for the install hint
	// args builds the argument vector; ok is false when the target has
	// nothing this scanner looks at. work is the empty directory the
	// scanner runs in, which holds the configuration files Spackle passes
	// (see neutralConfigs), so none is read from the target. An error
	// means the configured arguments cannot be used, and the scanner is
	// not run.
	args func(root string, files []walk.File, work string) (argv []string, ok bool, err error)
	// rules, when set, says which rules the scanner was configured to run;
	// it starts the seeder note.
	rules string
	// targetIgnore names an ignore file the scanner reads from the target
	// whatever its arguments. When the target has one, the seeder status
	// says so, because the paths it lists were not scanned.
	targetIgnore string
	// leads converts the scanner's JSON to leads.
	leads func(data []byte, root string, st *parseStats) ([]Lead, error)
	// quietExit lists exit codes that mean "nothing to scan" for this tool
	// when it printed no JSON.
	quietExit []int
	// okExit lists the exit codes that mean the scanner ran to its end and
	// its report is whole: a clean run and, for a tool that signals
	// findings through its exit status, that status. Any other code is a
	// failed run, also when the tool printed a report that decodes, which
	// is then often an empty one.
	okExit []int
	// versionArgs prints the tool's version, for the run's seeder status
	// and spackle doctor.
	versionArgs []string
	// network says whether the tool reaches out when it runs. Every adapter
	// states it; one that does not counts as using the network, so a new
	// adapter is kept out of offline mode until someone decides otherwise.
	network netUse
	// rawReport, when set, is given the argument vector and everything the
	// scanner printed on standard output, before it is parsed. Only tests
	// set it: the scanners job saves real reports with it.
	rawReport func(argv []string, stdout []byte)

	mu   sync.Mutex
	note string
}

// netUse says whether a scanner uses the network when it runs.
type netUse int

const (
	netUnstated  netUse = iota // not declared: treated as downloads
	netLocal                   // works on local files only
	netDownloads               // fetches rules or a vulnerability database
)

// NetworkUser is implemented by a seeder that may use the network when it
// runs. Offline mode promises that nothing leaves the machine, so it does
// not run a seeder that reports true.
type NetworkUser interface {
	UsesNetwork() bool
}

// UsesNetwork implements NetworkUser.
func (e *external) UsesNetwork() bool { return e.network != netLocal }

// IsExternal reports whether name is one of the external scanners.
func IsExternal(name string) bool {
	for _, s := range External() {
		if s.Name() == name {
			return true
		}
	}
	return false
}

// newSemgrep returns the semgrep adapter running entries, the [scan.semgrep]
// config list (nil means the default). A registry entry is passed as
// written; a path is resolved inside the target when the scan runs, so it
// cannot name a file outside it. With only paths, semgrep reads nothing
// from the network and may run offline.
func newSemgrep(entries []string) *external {
	if len(entries) == 0 {
		entries = config.DefaultSemgrepConfig
	}
	entries = slices.Clone(entries)
	network := netLocal
	for _, e := range entries {
		if config.IsSemgrepPack(e) {
			network = netDownloads
		}
	}
	rules := ""
	if !slices.Equal(entries, config.DefaultSemgrepConfig) {
		rules = "Rules: " + strings.Join(entries, ", ") + "."
	}
	return &external{
		name: "semgrep", bin: "semgrep", network: network, site: "semgrep.dev", leads: semgrepLeads,
		// Without --error Semgrep exits 0 with or without findings; 1 is
		// its findings status. 2 and above are failures (a fatal error,
		// rules that could not be loaded or parsed).
		okExit:       []int{0, 1},
		versionArgs:  []string{"--version"},
		targetIgnore: ".semgrepignore",
		rules:        rules,
		note:         rules, // what Note says before a run, for spackle doctor
		args: func(root string, _ []walk.File, _ string) ([]string, bool, error) {
			argv := []string{"scan", "--json", "--quiet"}
			for _, e := range entries {
				if config.IsSemgrepPack(e) {
					argv = append(argv, "--config", e)
					continue
				}
				p, err := walk.Resolve(root, e)
				if err != nil {
					return nil, false, fmt.Errorf("[scan.semgrep] config: %w", err)
				}
				argv = append(argv, "--config", p)
			}
			argv = append(argv, "--metrics", "off")
			if network == netLocal {
				// The version check is semgrep's only remaining call out.
				argv = append(argv, "--disable-version-check")
			}
			return append(argv, root), true, nil
		},
	}
}

// WithSemgrepConfig returns seeders with the semgrep adapter set to run
// entries, the [scan.semgrep] config list. Other seeders are kept as they
// are.
func WithSemgrepConfig(seeders []Seeder, entries []string) []Seeder {
	out := slices.Clone(seeders)
	for i, s := range out {
		if x, ok := s.(*external); ok && x.name == "semgrep" {
			out[i] = newSemgrep(entries)
		}
	}
	return out
}

// External returns the adapters for scanners the operator may have installed.
func External() []Seeder {
	return []Seeder{
		newSemgrep(nil),
		&external{
			name: "gitleaks", bin: "gitleaks", network: netLocal, site: "gitleaks.io", leads: gitleaksLeads,
			// --exit-code 0 below makes findings exit 0, so 1 is an error.
			okExit:      []int{0},
			versionArgs: []string{"version"},
			// gitleaks also reads .gitleaksignore from the scanned
			// directory, which no flag turns off; the status names it.
			targetIgnore: ".gitleaksignore",
			// gitleaks reads .gitleaks.toml from the scanned directory unless
			// --config names a file, and .gitleaksignore from its working
			// directory. The file Spackle passes only extends the defaults.
			args: func(root string, _ []walk.File, work string) ([]string, bool, error) {
				return []string{"dir", "--config", filepath.Join(work, "gitleaks.toml"), "--report-format", "json", "--report-path", "-", "--redact", "--no-banner", "--exit-code", "0", root}, true, nil
			},
		},
		&external{
			name: "osv-scanner", bin: "osv-scanner", network: netDownloads, site: "google.github.io/osv-scanner", leads: osvLeads,
			versionArgs: []string{"--version"},
			// 128 is osv-scanner's "no package sources found", and 1 is
			// "vulnerabilities found". 127 is its general error.
			quietExit: []int{128},
			okExit:    []int{0, 1, 128},
			// --config overrides the osv-scanner.toml it would read next to
			// each manifest.
			args: func(root string, _ []walk.File, work string) ([]string, bool, error) {
				return []string{"scan", "source", "--config", filepath.Join(work, "osv-scanner.toml"), "--format", "json", "-r", root}, true, nil
			},
		},
		&external{
			name: "trivy", bin: "trivy", network: netDownloads, site: "trivy.dev", leads: trivyLeads,
			// Without --exit-code trivy exits 0 whatever it finds.
			okExit:      []int{0},
			versionArgs: []string{"--version"},
			// trivy reads trivy.yaml and .trivyignore from its working
			// directory, which is the empty work directory.
			args: func(root string, _ []walk.File, _ string) ([]string, bool, error) {
				return []string{"fs", "--format", "json", "--quiet", "--scanners", "vuln,misconfig", root}, true, nil
			},
		},
		&external{
			name: "hadolint", bin: "hadolint", network: netLocal, site: "hadolint.github.io/hadolint", leads: hadolintLeads,
			// hadolint exits 1 when a rule fired.
			okExit:      []int{0, 1},
			versionArgs: []string{"--version"},
			// hadolint reads .hadolint.yaml from its working directory, which
			// is the empty work directory, so the files are named in full.
			args: func(root string, files []walk.File, _ string) ([]string, bool, error) {
				argv := []string{"--format", "json"}
				for _, f := range files {
					if f.Lang == "dockerfile" {
						argv = append(argv, filepath.Join(root, filepath.FromSlash(f.Rel)))
					}
				}
				return argv, len(argv) > 2, nil
			},
		},
		newCheckov(nil),
	}
}

func (e *external) Name() string { return e.name }

// TestedVersions are the scanner versions the adapters are tested
// against: the pins of .github/scanners/pins.env, which a test keeps
// equal to this table. Another version may rename a flag or a field, and
// the adapter would then read nothing from it.
var TestedVersions = map[string]string{
	"gitleaks":    "8.30.1",
	"hadolint":    "2.16.1",
	"osv-scanner": "2.7.1",
	"semgrep":     "1.189.0",
	"trivy":       "0.77.0",
	"checkov":     "3.4.15",
	// nuclei runs against running targets (internal/dast), not as a
	// seeder of External.
	"nuclei": "3.11.1",
}

// Versioner is implemented by a seeder that can say which version of its
// tool is installed.
type Versioner interface {
	// Version returns the installed version, such as "8.30.1", or "" when
	// it cannot be told.
	Version(ctx context.Context) string
}

// versionTimeout bounds a version command.
const versionTimeout = 10 * time.Second

// versionWaitDelay bounds the wait for a version command's output once the
// command has exited or been killed.
const versionWaitDelay = 2 * time.Second

// versionPattern finds a version number in a tool's version output.
var versionPattern = regexp.MustCompile(`\bv?(\d+\.\d+\.\d+)\b`)

// Version implements Versioner by running the tool's version command.
func (e *external) Version(ctx context.Context) string {
	if len(e.versionArgs) == 0 {
		return ""
	}
	binPath, err := exec.LookPath(e.bin)
	if err != nil {
		return ""
	}
	ctx, cancel := context.WithTimeout(ctx, versionTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, binPath, e.versionArgs...) //nolint:gosec // fixed scanner binary from PATH with a fixed argument vector
	out := &limitedBuffer{limit: 64 << 10}
	cmd.Stdout, cmd.Stderr = out, out
	// A process the tool leaves behind holding its output open must not
	// keep the wait going after the tool exits or the timeout kills it.
	cmd.WaitDelay = versionWaitDelay
	if err := cmd.Run(); err != nil && !errors.Is(err, exec.ErrWaitDelay) {
		return ""
	}
	return parseVersion(out.String())
}

// parseVersion returns the first version number in a tool's version
// output, or "". Only digits and dots come out, so the untrusted output
// cannot put anything else into a report.
func parseVersion(out string) string {
	if m := versionPattern.FindStringSubmatch(out); m != nil {
		return m[1]
	}
	return ""
}

// Note returns what there is to say about the scanner beyond its leads, or
// "": before a run the rules it is configured with, and after one also what
// the run dropped, the errors the scanner listed in its report, and the
// ignore files of the target it honored.
func (e *external) Note() string {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.note
}

func (e *external) Available() (bool, string) {
	if _, err := exec.LookPath(e.bin); err != nil {
		return false, fmt.Sprintf("%s is not installed or not on PATH. Follow the official install guide at %s, then run the scan again. Spackle works without it using the built-in rules.", e.bin, e.site)
	}
	return true, ""
}

func (e *external) Run(ctx context.Context, root string, files []walk.File) ([]Lead, error) {
	e.setNote(e.rules)
	absRoot, err := filepath.Abs(root)
	if err != nil {
		return nil, fmt.Errorf("%s was not run: the target path %s cannot be made absolute: %w; pass an existing directory", e.name, root, err)
	}
	// The scanner runs in an empty directory of its own with configuration
	// files Spackle writes, never in the target: a scanner reads its
	// configuration from its working directory, and the target's could
	// redirect the report, change the rules or silence the scanner.
	work, err := os.MkdirTemp("", "spackle-"+e.name+"-")
	if err != nil {
		return nil, fmt.Errorf("%s was not run: %w", e.name, err)
	}
	defer func() { _ = os.RemoveAll(work) }()
	if err := writeNeutralConfigs(work); err != nil {
		return nil, fmt.Errorf("%s was not run: %w", e.name, err)
	}
	argv, ok, err := e.args(absRoot, files, work)
	if err != nil {
		return nil, fmt.Errorf("%s was not run: %w; fix the entry in spackle.toml", e.name, err)
	}
	if !ok {
		return nil, nil
	}
	binPath, err := exec.LookPath(e.bin)
	if err != nil {
		return nil, fmt.Errorf("%s was not run: it is not on PATH: %w; install it from %s, or leave it out of [scan] scanners in spackle.toml", e.name, err, e.site)
	}
	ctx, cancel := context.WithTimeout(ctx, scannerTimeout)
	defer cancel()

	// An argument vector, never a shell: the target path and file names are
	// passed as single arguments and cannot be reinterpreted.
	cmd := exec.CommandContext(ctx, binPath, argv...) //nolint:gosec // fixed scanner binary from PATH with a fixed argument vector; only the target path and listed file names vary
	cmd.Dir = work
	// A scanner's report is held in memory and decoded in one piece, so it
	// is bounded: past the limit the rest is dropped and the run is
	// reported as failed instead of exhausting memory.
	stdout := &limitedBuffer{limit: maxScannerOutput}
	stderr := &limitedBuffer{limit: 1 << 20}
	cmd.Stdout, cmd.Stderr = stdout, stderr
	runErr := cmd.Run()
	if e.rawReport != nil {
		e.rawReport(argv, stdout.Bytes())
	}

	if ctx.Err() != nil {
		return nil, fmt.Errorf("%s did not finish within %s or the scan was cancelled: %w; rerun, or scan a smaller target", e.name, scannerTimeout, ctx.Err())
	}
	if stdout.truncated {
		return nil, fmt.Errorf("%s produced a report larger than %d MiB, which is not read; exclude generated or vendored paths with [scan] exclude, or run %s by hand", e.name, maxScannerOutput>>20, e.bin)
	}
	if len(bytes.TrimSpace(stdout.Bytes())) == 0 {
		var exitErr *exec.ExitError
		if runErr == nil || (errors.As(runErr, &exitErr) && slices.Contains(e.quietExit, exitErr.ExitCode())) {
			return nil, nil
		}
		return nil, fmt.Errorf("%s failed without producing a report: %w; its error output was: %s; run %s by hand on the target to see the full message", e.name, runErr, scrub(stderr.String(), 300), e.bin)
	}
	var st parseStats
	leads, err := e.leads(stdout.Bytes(), absRoot, &st)
	if err != nil {
		if runErr != nil {
			return nil, fmt.Errorf("%s failed (%w) and its output is not a readable report: %w; its error output was: %s; run %s by hand on the target to see the full message", e.name, runErr, err, scrub(stderr.String(), 300), e.bin)
		}
		return nil, err
	}
	// Some scanners exit non-zero when they find something, so a non-zero
	// status alone is not a failure. One that is not in okExit is: the
	// scanner stopped early, and a report it still printed (often with no
	// results) must not be read as a clean scan.
	if runErr != nil {
		var exitErr *exec.ExitError
		if !errors.As(runErr, &exitErr) {
			return nil, fmt.Errorf("%s failed: %w; its error output was: %s; run %s by hand on the target to see the full message", e.name, runErr, scrub(stderr.String(), 300), e.bin)
		}
		if code := exitErr.ExitCode(); !slices.Contains(e.okExit, code) {
			return nil, fmt.Errorf("%s exited with status %d, which is not a finished scan, after printing a report with %d result(s) that is not used; its error output was: %s; run %s by hand on the target to see the full message", e.name, code, len(leads), scrub(stderr.String(), 300), e.bin)
		}
	}
	note := st.note()
	var found []string
	for _, name := range strings.Split(e.targetIgnore, ",") {
		found = append(found, ignoreFiles(absRoot, name, files)...)
	}
	if len(found) > 0 {
		ign := fmt.Sprintf("the target's %s was honored (%s), so what it lists was not reported by %s", strings.ReplaceAll(e.targetIgnore, ",", " or "), strings.Join(found, ", "), e.name)
		if note != "" {
			note += "; " + ign
		} else {
			note = ign
		}
	}
	e.setNote(strings.TrimSpace(e.rules + " " + note))
	return leads, nil
}

// ignoreFiles lists, relative to root, every file named name in the target:
// at the root and in any directory of the listing. Scanners such as Semgrep
// read nested ones too.
func ignoreFiles(root, name string, files []walk.File) []string {
	if name == "" {
		return nil
	}
	seen := map[string]bool{}
	var out []string
	add := func(rel string) {
		if !seen[rel] {
			seen[rel] = true
			out = append(out, rel)
		}
	}
	if _, err := os.Stat(filepath.Join(root, name)); err == nil {
		add(name)
	}
	// Many listed files share a directory: each is looked in once.
	checked := map[string]bool{}
	for _, f := range files {
		if path.Base(f.Rel) == name {
			add(f.Rel)
		}
		if dir := path.Dir(f.Rel); dir != "." && !checked[dir] {
			checked[dir] = true
			if _, err := os.Stat(filepath.Join(root, filepath.FromSlash(dir), name)); err == nil {
				add(dir + "/" + name)
			}
		}
	}
	sort.Strings(out)
	if len(out) > 5 {
		out = append(out[:5], fmt.Sprintf("and %d more", len(out)-5))
	}
	return out
}

// neutralConfigs are the configuration files a scanner is given in place of
// any the target holds: gitleaks keeps its default rules, osv-scanner gets
// no ignores.
var neutralConfigs = map[string]string{
	"gitleaks.toml":    "[extend]\nuseDefault = true\n",
	"osv-scanner.toml": "",
}

func writeNeutralConfigs(dir string) error {
	for name, content := range neutralConfigs {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o600); err != nil {
			return err
		}
	}
	return nil
}

func (e *external) setNote(n string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.note = n
}

// scrub prepares scanner text for a lead or an error: redacted, collapsed
// to one line, and bounded.
func scrub(s string, limit int) string {
	out, _ := redact.Apply(strings.Join(strings.Fields(s), " "))
	return truncate(out, limit)
}

// scannerPath converts a path printed by a scanner to a forward-slash path
// relative to root. It reports false for anything that is not an existing
// file inside the target, because scanner output is untrusted and a lead
// must never point Spackle at a file outside the target.
func scannerPath(root, p string) (string, bool) {
	p = strings.TrimSpace(p)
	if p == "" {
		return "", false
	}
	native := filepath.FromSlash(strings.ReplaceAll(p, `\`, "/"))
	if filepath.IsAbs(native) {
		rel, ok := relToRoot(root, native)
		if !ok {
			return "", false
		}
		native = rel
	}
	rel := path.Clean(filepath.ToSlash(native))
	if rel == "." {
		return "", false
	}
	if _, err := walk.Resolve(root, rel); err != nil {
		return "", false
	}
	return rel, true
}

// relToRoot makes an absolute scanner path relative to root. Scanners print
// either the path they were given or its symlink-free form, so both
// spellings of the root are tried.
func relToRoot(root, abs string) (string, bool) {
	bases := []string{root}
	if a, err := filepath.Abs(root); err == nil {
		bases = append(bases, a)
		if r, err := walk.EvalLinks(a); err == nil {
			bases = append(bases, r)
		}
	}
	for _, base := range bases {
		if !filepath.IsAbs(base) || !walk.Inside(base, abs) {
			continue
		}
		if rel, err := filepath.Rel(base, abs); err == nil {
			return rel, true
		}
	}
	return "", false
}

var cweNumber = regexp.MustCompile(`(?i)CWE-(\d+)`)

// normalizeCWE returns "CWE-<n>" for any spelling that contains one, such
// as semgrep's "CWE-89: Improper Neutralization ...", or "".
func normalizeCWE(s string) string {
	m := cweNumber.FindStringSubmatch(s)
	if m == nil {
		return ""
	}
	return "CWE-" + m[1]
}

var cweClasses = map[string]string{
	"89": "sql-injection", "564": "sql-injection", "943": "sql-injection",
	"77": "command-injection", "78": "command-injection", "88": "command-injection",
	// Generic and less common injection CWEs fall back to code-injection:
	// the weakness is still "input interpreted as code or query".
	"74": "code-injection", "75": "code-injection", "90": "code-injection", "91": "code-injection",
	"94": "code-injection", "95": "code-injection", "96": "code-injection", "643": "code-injection",
	"917":  "code-injection",
	"502":  "unsafe-deserialization",
	"1336": "template-injection",
	"22":   "path-traversal", "23": "path-traversal", "36": "path-traversal", "73": "path-traversal",
	"918": "ssrf",
	"79":  "xss", "80": "xss", "116": "xss",
	"601": "open-redirect",
	"259": "hardcoded-secret", "321": "hardcoded-secret", "798": "hardcoded-secret",
	"326": "weak-crypto", "327": "weak-crypto",
	"328": "weak-hash", "916": "weak-hash",
	"330": "insecure-random", "331": "insecure-random", "338": "insecure-random",
	"295": "tls-verification", "297": "tls-verification",
	"345": "jwt-verification", "347": "jwt-verification",
	"287": "auth-bypass", "306": "auth-bypass",
	"284": "broken-access-control", "285": "broken-access-control", "639": "broken-access-control",
	"862": "broken-access-control", "863": "broken-access-control",
	"346": "cors-misconfiguration", "942": "cors-misconfiguration",
	"215": "debug-enabled", "489": "debug-enabled",
	"200": "information-disclosure", "209": "information-disclosure", "532": "information-disclosure",
	"1021": "missing-security-header",
	"614":  "insecure-cookie", "1004": "insecure-cookie",
	"362": "race-condition", "367": "race-condition",
	"937": "vulnerable-dependency", "1035": "vulnerable-dependency", "1395": "vulnerable-dependency",
	"250": "container-privilege", "269": "container-privilege",
	"494": "supply-chain", "829": "supply-chain", "1357": "supply-chain",
	"311": "unencrypted-storage", "312": "unencrypted-storage",
	"400": "denial-of-service", "770": "denial-of-service", "1333": "denial-of-service",
	"611": "xxe", "776": "xxe",
	"1321": "prototype-pollution",
	"915":  "mass-assignment",
	"548":  "directory-listing",
}

// classForCWE maps a CWE to the closest class that has a default vector.
// It returns "" for a CWE it does not know: an unclassified result is
// skipped and counted rather than filed under a class that would give it a
// misleading score.
func classForCWE(cwe string) string {
	return cweClasses[strings.TrimPrefix(normalizeCWE(cwe), "CWE-")]
}

// severityWord maps the severity vocabularies of the scanners to Spackle's.
func severityWord(s, fallback string) string {
	switch strings.ToUpper(strings.TrimSpace(s)) {
	case "CRITICAL":
		return "critical"
	case "HIGH", "ERROR":
		return "high"
	case "MEDIUM", "MODERATE", "WARNING":
		return "medium"
	case "LOW", "INFO", "STYLE", "UNKNOWN":
		return "low"
	}
	return fallback
}

// stringList decodes a JSON value that tools emit either as one string or
// as a list of strings.
type stringList []string

func (l *stringList) UnmarshalJSON(b []byte) error {
	var one string
	if json.Unmarshal(b, &one) == nil {
		*l = []string{one}
		return nil
	}
	var many []string
	if err := json.Unmarshal(b, &many); err != nil {
		// An unexpected shape in optional metadata is not worth failing
		// the whole report for.
		*l = nil
		return nil //nolint:nilerr // tolerated on purpose, see above
	}
	*l = many
	return nil
}

func badReport(tool string, err error) error {
	return fmt.Errorf("%s output is not the JSON report Spackle expects: %w; check that the installed %s is a current release", tool, err, tool)
}

// ---- semgrep ----

type semgrepReport struct {
	// Errors is what Semgrep says went wrong during the scan.
	Errors  []json.RawMessage `json:"errors"`
	Results []struct {
		CheckID string `json:"check_id"`
		Path    string `json:"path"`
		Start   struct {
			Line int `json:"line"`
		} `json:"start"`
		End struct {
			Line int `json:"line"`
		} `json:"end"`
		// extra.lines is deliberately not decoded: it is target source
		// that may hold a secret.
		Extra struct {
			Message  string `json:"message"`
			Severity string `json:"severity"`
			Metadata struct {
				CWE   stringList `json:"cwe"`
				OWASP stringList `json:"owasp"`
			} `json:"metadata"`
		} `json:"extra"`
	} `json:"results"`
}

// parseSemgrep converts `semgrep scan --json` output to leads. The class
// comes from the first CWE in the rule's metadata that classForCWE knows;
// results with no such CWE are skipped.
func parseSemgrep(data []byte, root string) ([]Lead, error) {
	return semgrepLeads(data, root, &parseStats{})
}

func semgrepLeads(data []byte, root string, st *parseStats) ([]Lead, error) {
	var rep semgrepReport
	if err := json.Unmarshal(data, &rep); err != nil {
		return nil, badReport("semgrep", err)
	}
	// An entry's shape differs between error kinds and Semgrep versions,
	// so each is counted whatever it holds and only a plain message is
	// read from it.
	for _, raw := range rep.Errors {
		st.toolErrors++
		var e struct {
			Message string `json:"message"`
		}
		if st.firstToolError == "" && json.Unmarshal(raw, &e) == nil {
			st.firstToolError = scrub(e.Message, 200)
		}
	}
	var leads []Lead
	for _, r := range rep.Results {
		class, cwes := "", []string(nil)
		for _, raw := range r.Extra.Metadata.CWE {
			c := normalizeCWE(raw)
			if c == "" {
				continue
			}
			cwes = append(cwes, c)
			if class == "" {
				class = classForCWE(c)
			}
		}
		if c, ok := semgrepRuleClasses[ruleName(r.CheckID)]; ok && class != "" {
			class = c
		}
		if class == "" {
			st.unclassified++
			continue
		}
		rel, ok := scannerPath(root, r.Path)
		if !ok {
			st.outside++
			continue
		}
		l := Lead{
			RuleID:   scrub(r.CheckID, 200),
			Title:    ruleTitle(r.CheckID),
			Class:    class,
			Surface:  finding.SurfaceOf(class),
			CWE:      cwes,
			Severity: severityWord(r.Extra.Severity, "medium"),
			File:     rel,
			Line:     r.Start.Line,
			Detail:   scrub(r.Extra.Message, 500),
			Fix:      "Review the flagged code against the guidance of this semgrep rule and apply the fix it recommends.",
		}
		for _, o := range r.Extra.Metadata.OWASP {
			l.OWASP = append(l.OWASP, scrub(o, 100))
		}
		if r.End.Line > r.Start.Line {
			l.EndLine = r.End.Line
		}
		leads = append(leads, l)
	}
	return leads, nil
}

// ruleTitle turns a dotted rule id into a short title using its last
// segment, which is the part a rule author chose to be descriptive.
func ruleTitle(id string) string {
	t := strings.TrimSpace(strings.NewReplacer("-", " ", "_", " ").Replace(ruleName(id)))
	if t == "" {
		t = "semgrep finding"
	}
	return scrub(t, 100)
}

// ruleName is the last dotted part of a semgrep rule id, the rule's own
// name without the path of the pack it came from.
func ruleName(id string) string {
	return id[strings.LastIndex(id, ".")+1:]
}

// semgrepRuleClasses places the rules whose first CWE leads to a class
// other than the one the same flaw gets from the other checks. Semgrep
// tags a Dockerfile whose last USER is root with CWE-250, which maps to
// container-privilege, while the built-in Dockerfile check, hadolint
// DL3002 and Trivy DS-0002 call it container-hardening. With one class,
// the leads of every scanner on that line are one finding.
var semgrepRuleClasses = map[string]string{
	"last-user-is-root": "container-hardening",
}

// ---- gitleaks ----

// gitleaksFinding has no Secret and no Match field on purpose: what is not
// decoded cannot leak into a lead.
type gitleaksFinding struct {
	RuleID      string `json:"RuleID"`
	Description string `json:"Description"`
	File        string `json:"File"`
	StartLine   int    `json:"StartLine"`
	EndLine     int    `json:"EndLine"`
	StartColumn int    `json:"StartColumn"`
	EndColumn   int    `json:"EndColumn"`
}

// parseGitleaks converts a gitleaks JSON report to leads. Every result is
// a hardcoded secret, so there is no fallback class.
func parseGitleaks(data []byte, root string) ([]Lead, error) {
	return gitleaksLeads(data, root, &parseStats{})
}

func gitleaksLeads(data []byte, root string, st *parseStats) ([]Lead, error) {
	var found []gitleaksFinding
	if err := json.Unmarshal(data, &found); err != nil {
		return nil, badReport("gitleaks", err)
	}
	var leads []Lead
	lines := map[string][]string{}
	for _, f := range found {
		rel, ok := scannerPath(root, f.File)
		if !ok {
			st.outside++
			continue
		}
		rememberGitleaksValue(root, rel, f, lines)
		rule := scrub(f.RuleID, 100)
		detail := scrub(f.Description, 300)
		if detail == "" {
			detail = "gitleaks rule " + rule + " matched a credential"
		}
		l := Lead{
			RuleID:   rule,
			Title:    "Hardcoded secret (" + rule + ")",
			Class:    "hardcoded-secret",
			Surface:  finding.SurfaceCode,
			CWE:      []string{"CWE-798"},
			OWASP:    []string{owaspAuth},
			Severity: "high",
			File:     rel,
			Line:     f.StartLine,
			Detail:   strings.TrimSuffix(detail, ".") + ". A credential stored in the repository is readable by everyone with access to the code and its history.",
			Fix:      "Revoke and rotate this credential, then load the new one from the environment or a secret manager. Removing the line is not enough because the value stays in version control history.",
		}
		if f.EndLine > f.StartLine {
			l.EndLine = f.EndLine
		}
		leads = append(leads, l)
	}
	return leads, nil
}

// maxGitleaksFile bounds the file read back to find a reported value.
const maxGitleaksFile = 8 << 20

// gitleaksAssignment is a match that names its value: key = "value",
// key: value, key => value.
var gitleaksAssignment = regexp.MustCompile(`^[\w.\-]+["']?\s*(?::=|=>|=|:)\s*(.+)$`)

// rememberGitleaksValue hides in rel the value gitleaks located there.
// gitleaks runs with --redact, so its report holds no value; the value is
// read back from the file at the reported line and columns (1-based,
// inclusive bytes), and given to redaction as the infrastructure checks
// give theirs. A location that spans lines or does not fit the line is
// passed over, as is a value with a space or under 8 bytes. lines caches
// the lines of each file read.
func rememberGitleaksValue(root, rel string, f gitleaksFinding, lines map[string][]string) {
	if f.StartLine < 1 || f.EndLine > f.StartLine || f.StartColumn < 1 || f.EndColumn < f.StartColumn {
		return
	}
	ls, ok := lines[rel]
	if !ok {
		ls = readLinesForValue(root, rel)
		lines[rel] = ls
	}
	if f.StartLine > len(ls) {
		return
	}
	line := ls[f.StartLine-1]
	if f.EndColumn > len(line) {
		return
	}
	value := strings.TrimSpace(line[f.StartColumn-1 : f.EndColumn])
	if m := gitleaksAssignment.FindStringSubmatch(value); m != nil {
		value = strings.TrimSpace(m[1])
	}
	value = strings.TrimRight(value, ";,")
	if len(value) >= 2 && strings.ContainsRune("\"'`", rune(value[0])) && value[len(value)-1] == value[0] {
		value = value[1 : len(value)-1]
	}
	if len(value) < 8 || strings.ContainsAny(value, " \t") {
		return
	}
	redact.Remember(rel, value)
}

// readLinesForValue returns the lines of rel without their line ends, or
// nil when the file cannot be read or is too large.
func readLinesForValue(root, rel string) []string {
	abs, err := walk.Resolve(root, rel)
	if err != nil {
		return nil
	}
	if fi, err := os.Stat(abs); err != nil || !fi.Mode().IsRegular() || fi.Size() > maxGitleaksFile {
		return nil
	}
	data, err := os.ReadFile(abs) //nolint:gosec // resolved inside the target root
	if err != nil {
		return nil
	}
	ls := strings.Split(string(data), "\n")
	for i, l := range ls {
		ls[i] = strings.TrimSuffix(l, "\r")
	}
	return ls
}

// ---- osv-scanner ----

type osvReport struct {
	Results []struct {
		Source struct {
			Path string `json:"path"`
		} `json:"source"`
		Packages []struct {
			Package struct {
				Name    string `json:"name"`
				Version string `json:"version"`
			} `json:"package"`
			Vulnerabilities []struct {
				ID       string   `json:"id"`
				Aliases  []string `json:"aliases"`
				Summary  string   `json:"summary"`
				Affected []struct {
					Package struct {
						Name string `json:"name"`
					} `json:"package"`
					Ranges []struct {
						Events []struct {
							Fixed string `json:"fixed"`
						} `json:"events"`
					} `json:"ranges"`
					EcosystemSpecific json.RawMessage `json:"ecosystem_specific"`
					DatabaseSpecific  json.RawMessage `json:"database_specific"`
				} `json:"affected"`
			} `json:"vulnerabilities"`
			Groups []struct {
				IDs         []string `json:"ids"`
				MaxSeverity string   `json:"max_severity"`
			} `json:"groups"`
		} `json:"packages"`
	} `json:"results"`
}

// parseOSV converts `osv-scanner --format json` output to leads. Every
// result is a known-vulnerable dependency, so there is no fallback class.
func parseOSV(data []byte, root string) ([]Lead, error) {
	return osvLeads(data, root, &parseStats{})
}

func osvLeads(data []byte, root string, st *parseStats) ([]Lead, error) {
	var rep osvReport
	if err := json.Unmarshal(data, &rep); err != nil {
		return nil, badReport("osv-scanner", err)
	}
	var leads []Lead
	for _, res := range rep.Results {
		rel, ok := scannerPath(root, res.Source.Path)
		for _, p := range res.Packages {
			if !ok {
				st.outside += len(p.Vulnerabilities)
				continue
			}
			name, version := scrub(p.Package.Name, 100), scrub(p.Package.Version, 50)
			scores := map[string]string{}
			for _, g := range p.Groups {
				for _, id := range g.IDs {
					scores[id] = g.MaxSeverity
				}
			}
			for _, v := range p.Vulnerabilities {
				id := scrub(v.ID, 60)
				fixed := ""
				var syms []VulnSymbol
				for _, a := range v.Affected {
					if a.Package.Name != p.Package.Name {
						continue
					}
					for _, s := range osvSymbols(a.EcosystemSpecific, a.DatabaseSpecific) {
						if !slices.Contains(syms, s) && len(syms) < maxSymbols {
							syms = append(syms, s)
						}
					}
					for _, r := range a.Ranges {
						for _, ev := range r.Events {
							if fixed == "" && ev.Fixed != "" {
								fixed = scrub(ev.Fixed, 50)
							}
						}
					}
				}
				summary := scrub(v.Summary, 300)
				if summary == "" {
					summary = "No summary was published"
				}
				fix := fmt.Sprintf("Upgrade %s to a release that is not affected by %s and rebuild the lockfile.", name, id)
				if fixed != "" {
					fix = fmt.Sprintf("Upgrade %s to %s or later, which fixes %s, and rebuild the lockfile.", name, fixed, id)
				}
				leads = append(leads, Lead{
					// The package is part of the rule id so the same
					// advisory on two packages of one lockfile stays two leads.
					RuleID:     id + ":" + name,
					Advisories: advisoryIDs(append([]string{v.ID}, v.Aliases...)),
					Title:      fmt.Sprintf("%s %s is affected by %s", name, version, id),
					Class:      "vulnerable-dependency",
					Surface:    finding.SurfaceCode,
					CWE:        []string{"CWE-1395"},
					OWASP:      []string{"A06:2021 Vulnerable and Outdated Components"},
					Severity:   cvssWord(scores[v.ID]),
					File:       rel,
					Detail:     fmt.Sprintf("%s %s: %s.", name, version, strings.TrimSuffix(summary, ".")),
					Fix:        fix,
					Symbols:    syms,
				})
			}
		}
	}
	return leads, nil
}

// maxAdvisories bounds the advisory ids kept for one lead.
const maxAdvisories = 20

// advisoryIDs keeps the ids that look like advisory ids (letters, digits,
// '-', '_', '.' and ':', at most 60 bytes), each once, in the order given.
// They come from the scanner's report, which the target can influence.
func advisoryIDs(ids []string) []string {
	var out []string
	seen := map[string]bool{}
	for _, id := range ids {
		id = strings.TrimSpace(id)
		if id == "" || len(id) > 60 || seen[id] || len(out) == maxAdvisories {
			continue
		}
		plain := strings.IndexFunc(id, func(r rune) bool {
			alnum := r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9'
			return !alnum && !strings.ContainsRune("-_.:", r)
		}) < 0
		if plain {
			seen[id] = true
			out = append(out, id)
		}
	}
	return out
}

// cvssWord turns a CVSS base score into a severity word. A missing score
// becomes medium: the advisory is real, its impact is just not rated.
func cvssWord(score string) string {
	f, err := strconv.ParseFloat(strings.TrimSpace(score), 64)
	switch {
	case err != nil || f <= 0:
		return "medium"
	case f >= 9:
		return "critical"
	case f >= 7:
		return "high"
	case f >= 4:
		return "medium"
	}
	return "low"
}

// ---- trivy ----

type trivyReport struct {
	Results []struct {
		Target          string `json:"Target"`
		Type            string `json:"Type"`
		Vulnerabilities []struct {
			VulnerabilityID  string `json:"VulnerabilityID"`
			PkgName          string `json:"PkgName"`
			InstalledVersion string `json:"InstalledVersion"`
			FixedVersion     string `json:"FixedVersion"`
			Title            string `json:"Title"`
			Severity         string `json:"Severity"`
		} `json:"Vulnerabilities"`
		Misconfigurations []struct {
			ID            string `json:"ID"`
			Title         string `json:"Title"`
			Description   string `json:"Description"`
			Message       string `json:"Message"`
			Resolution    string `json:"Resolution"`
			Severity      string `json:"Severity"`
			CauseMetadata struct {
				StartLine int `json:"StartLine"`
				EndLine   int `json:"EndLine"`
			} `json:"CauseMetadata"`
		} `json:"Misconfigurations"`
	} `json:"Results"`
}

// parseTrivy converts `trivy fs --format json` output to leads.
// Vulnerabilities are always vulnerable-dependency. Misconfigurations have
// no CWE, so trivyMisconfigClass picks the class from the file type and
// the check's title; checks it cannot place are skipped.
func parseTrivy(data []byte, root string) ([]Lead, error) {
	return trivyLeads(data, root, &parseStats{})
}

func trivyLeads(data []byte, root string, st *parseStats) ([]Lead, error) {
	var rep trivyReport
	if err := json.Unmarshal(data, &rep); err != nil {
		return nil, badReport("trivy", err)
	}
	var leads []Lead
	for _, res := range rep.Results {
		rel, ok := scannerPath(root, res.Target)
		if !ok {
			st.outside += len(res.Vulnerabilities) + len(res.Misconfigurations)
			continue
		}
		for _, v := range res.Vulnerabilities {
			id, name, version := scrub(v.VulnerabilityID, 60), scrub(v.PkgName, 100), scrub(v.InstalledVersion, 50)
			title := scrub(v.Title, 300)
			if title == "" {
				title = "No summary was published"
			}
			fix := fmt.Sprintf("Upgrade %s to a release that is not affected by %s and rebuild the lockfile.", name, id)
			if fv := scrub(v.FixedVersion, 80); fv != "" {
				fix = fmt.Sprintf("Upgrade %s to %s or later, which fixes %s, and rebuild the lockfile.", name, fv, id)
			}
			leads = append(leads, Lead{
				RuleID:     id + ":" + name,
				Advisories: advisoryIDs([]string{v.VulnerabilityID}),
				Title:      fmt.Sprintf("%s %s is affected by %s", name, version, id),
				Class:      "vulnerable-dependency",
				Surface:    finding.SurfaceCode,
				CWE:        []string{"CWE-1395"},
				OWASP:      []string{"A06:2021 Vulnerable and Outdated Components"},
				Severity:   severityWord(v.Severity, "medium"),
				File:       rel,
				Detail:     fmt.Sprintf("%s %s: %s.", name, version, strings.TrimSuffix(title, ".")),
				Fix:        fix,
			})
		}
		for _, m := range res.Misconfigurations {
			class, cwe := trivyMisconfigClass(res.Type, m.Title+" "+m.Description)
			if class == "" {
				st.unclassified++
				continue
			}
			detail := scrub(m.Message, 400)
			if detail == "" {
				detail = scrub(m.Description, 400)
			}
			fix := scrub(m.Resolution, 300)
			if fix == "" {
				fix = "Apply the remediation described for this check in the Trivy documentation."
			}
			l := Lead{
				RuleID:   scrub(m.ID, 60),
				Title:    strings.TrimSuffix(scrub(m.Title, 120), "."),
				Class:    class,
				Surface:  finding.SurfaceInfra,
				CWE:      []string{cwe},
				OWASP:    []string{owaspMisconfig},
				Severity: severityWord(m.Severity, "low"),
				File:     rel,
				Line:     m.CauseMetadata.StartLine,
				Detail:   detail,
				Fix:      fix,
			}
			if m.CauseMetadata.EndLine > m.CauseMetadata.StartLine {
				l.EndLine = m.CauseMetadata.EndLine
			}
			leads = append(leads, l)
		}
	}
	return leads, nil
}

var (
	trivyPrivRe    = regexp.MustCompile(`(?i)privileged|host ?(?:network|pid|ipc|path)|capabilit|docker\.sock`)
	trivyLatestRe  = regexp.MustCompile(`(?i):latest|latest tag|image tag`)
	trivyPublicRe  = regexp.MustCompile(`(?i)public(?:ly)?[ -](?:read|write|access|acl)|public access block|bucket.*public|public.*bucket`)
	trivyEncryptRe = regexp.MustCompile(`(?i)encrypt`)
	trivyNetworkRe = regexp.MustCompile(`(?i)ingress|egress|security group|0\.0\.0\.0|public ip|publicly accessible|open to the internet|firewall`)
)

// trivyMisconfigClass places a misconfiguration check. Container file
// types default to container-hardening because every Trivy check on a
// Dockerfile or manifest is a hardening check; cloud configuration has no
// such safe default, so unrecognized checks there return "".
func trivyMisconfigClass(fileType, text string) (class, cwe string) {
	switch strings.ToLower(fileType) {
	case "dockerfile", "kubernetes", "helm":
		switch {
		case trivyPrivRe.MatchString(text):
			return "container-privilege", "CWE-250"
		case trivyLatestRe.MatchString(text):
			return "supply-chain", "CWE-1357"
		}
		return "container-hardening", "CWE-250"
	}
	switch {
	case trivyPublicRe.MatchString(text):
		return "public-storage", "CWE-732"
	case trivyEncryptRe.MatchString(text):
		return "unencrypted-storage", "CWE-311"
	case trivyNetworkRe.MatchString(text):
		return "network-exposure", "CWE-284"
	}
	return "", ""
}

// ---- hadolint ----

type hadolintFinding struct {
	Code    string `json:"code"`
	File    string `json:"file"`
	Level   string `json:"level"`
	Line    int    `json:"line"`
	Message string `json:"message"`
}

// hadolintClasses lists the hadolint rules with a security meaning. The
// rest are style and build hygiene (and shellcheck codes), which are not
// leads; they are skipped and counted.
var hadolintClasses = map[string][2]string{
	"DL3002": {"container-hardening", "CWE-250"}, // last USER should not be root
	"DL3004": {"container-hardening", "CWE-250"}, // do not use sudo
	"DL3006": {"supply-chain", "CWE-1357"},       // always tag the image
	"DL3007": {"supply-chain", "CWE-1357"},       // do not use latest
	"DL3008": {"supply-chain", "CWE-1357"},       // pin versions in apt-get install
	"DL3013": {"supply-chain", "CWE-1357"},       // pin versions in pip install
	"DL3016": {"supply-chain", "CWE-1357"},       // pin versions in npm install
	"DL3018": {"supply-chain", "CWE-1357"},       // pin versions in apk add
	"DL3028": {"supply-chain", "CWE-1357"},       // pin versions in gem install
}

// parseHadolint converts `hadolint --format json` output to leads using
// hadolintClasses; rules outside that table are skipped.
func parseHadolint(data []byte, root string) ([]Lead, error) {
	return hadolintLeads(data, root, &parseStats{})
}

func hadolintLeads(data []byte, root string, st *parseStats) ([]Lead, error) {
	var found []hadolintFinding
	if err := json.Unmarshal(data, &found); err != nil {
		return nil, badReport("hadolint", err)
	}
	var leads []Lead
	for _, f := range found {
		cc, ok := hadolintClasses[strings.ToUpper(strings.TrimSpace(f.Code))]
		if !ok {
			st.unclassified++
			continue
		}
		rel, ok := scannerPath(root, f.File)
		if !ok {
			st.outside++
			continue
		}
		msg := strings.TrimSuffix(scrub(f.Message, 300), ".")
		sev := "low"
		if strings.EqualFold(f.Level, "error") {
			sev = "medium"
		}
		leads = append(leads, Lead{
			RuleID:   strings.ToUpper(strings.TrimSpace(f.Code)),
			Title:    truncate(msg, 100),
			Class:    cc[0],
			Surface:  finding.SurfaceInfra,
			CWE:      []string{cc[1]},
			Severity: sev,
			File:     rel,
			Line:     f.Line,
			Detail:   "hadolint: " + msg + ".",
			Fix:      "Change the instruction as the message describes; the hadolint wiki page for this rule shows a corrected example.",
		})
	}
	return leads, nil
}

// maxScannerOutput bounds the report one external scanner may write. It is a
// variable only so that tests can lower it; nothing else changes it.
var maxScannerOutput = 256 << 20

// limitedBuffer is a bytes.Buffer that stops growing at limit and records
// that it had to drop output. Writes always succeed, so the scanner is not
// killed by a closed pipe and can finish and exit normally.
//
// The buffer is a named field, not embedded: an embedded bytes.Buffer would
// bring its ReadFrom method along, and io.Copy (which os/exec uses to fill a
// non-file Stdout) prefers ReadFrom over Write, so the limit would never run.
type limitedBuffer struct {
	buf       bytes.Buffer
	limit     int
	truncated bool
}

func (b *limitedBuffer) Write(p []byte) (int, error) {
	if room := b.limit - b.buf.Len(); room < len(p) {
		b.truncated = true
		if room > 0 {
			b.buf.Write(p[:room])
		}
		return len(p), nil
	}
	return b.buf.Write(p)
}

// Bytes returns the output kept so far.
func (b *limitedBuffer) Bytes() []byte { return b.buf.Bytes() }

// String returns the output kept so far.
func (b *limitedBuffer) String() string { return b.buf.String() }
