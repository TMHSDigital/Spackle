package seed

import (
	"bytes"
	"encoding/json"
	"fmt"
	"regexp"
	"slices"
	"strings"

	"github.com/TMHSDigital/spackle/internal/config"
	"github.com/TMHSDigital/spackle/internal/finding"
	"github.com/TMHSDigital/spackle/internal/walk"
)

// DefaultCheckovFrameworks are the Checkov frameworks a scan runs when
// [scan.checkov] frameworks is not set: the infrastructure formats the
// built-in rules and the other scanners do not read. Terraform,
// Kubernetes, Dockerfiles and CI workflows have built-in checks; adding
// them in config runs Checkov on them too, and its leads that a built-in
// rule already reported are dropped (see dropCovered).
var DefaultCheckovFrameworks = []string{"cloudformation", "bicep", "arm", "ansible", "serverless", "azure_pipelines"}

func newCheckov(frameworks []string) *external {
	if len(frameworks) == 0 {
		frameworks = DefaultCheckovFrameworks
	}
	frameworks = slices.Clone(frameworks)
	rules := ""
	if !slices.Equal(frameworks, DefaultCheckovFrameworks) {
		rules = "Frameworks: " + strings.Join(frameworks, ", ") + "."
	}
	return &external{
		// Checkov may look up a newer release of itself and, with an API
		// key, Prisma Cloud; --skip-download turns off the policy
		// download, but it stays out of offline mode.
		name: "checkov", bin: "checkov", network: netDownloads, site: "www.checkov.io", leads: checkovLeads,
		// 1 is "failed checks"; other statuses are errors.
		okExit:      []int{0, 1},
		versionArgs: []string{"--version"},
		rules:       rules,
		note:        rules,
		// Checkov reads .checkov.yaml or .checkov.yml from the scanned
		// directory, and no flag turns that off (--config-file does
		// not); the status names the file when the target has one.
		targetIgnore: ".checkov.yaml,.checkov.yml",
		args: func(root string, _ []walk.File, _ string) ([]string, bool, error) {
			for _, f := range frameworks {
				if !slices.Contains(config.CheckovFrameworks, f) {
					return nil, false, fmt.Errorf("[scan.checkov] frameworks: %q is not a Checkov framework", f)
				}
			}
			return []string{"-d", root, "-o", "json", "--quiet", "--compact", "--skip-download",
				"--framework", strings.Join(frameworks, ",")}, true, nil
		},
	}
}

// WithCheckovFrameworks returns seeders with the checkov adapter set to run
// frameworks, the [scan.checkov] list. Other seeders are kept as they are.
func WithCheckovFrameworks(seeders []Seeder, frameworks []string) []Seeder {
	out := slices.Clone(seeders)
	for i, s := range out {
		if x, ok := s.(*external); ok && x.name == "checkov" {
			out[i] = newCheckov(frameworks)
		}
	}
	return out
}

type checkovReport struct {
	CheckType string `json:"check_type"`
	Results   struct {
		FailedChecks []struct {
			CheckID       string `json:"check_id"`
			CheckName     string `json:"check_name"`
			FileAbsPath   string `json:"file_abs_path"`
			FileLineRange []int  `json:"file_line_range"`
			Resource      string `json:"resource"`
			Severity      string `json:"severity"`
			Guideline     string `json:"guideline"`
		} `json:"failed_checks"`
	} `json:"results"`
}

// checkovSeverity is the severity of a class when Checkov gives none, which
// it does not without a Prisma Cloud key: the built-in rule's for the class.
var checkovSeverity = map[string]string{
	"public-storage": "high", "network-exposure": "high", "unencrypted-storage": "medium",
	"container-privilege": "high", "container-hardening": "medium", "supply-chain": "medium",
}

// checkovLeads converts `checkov -o json` output to leads. Checkov prints
// one report object for one framework and a list for several. A check is
// placed in a class from its name, as Trivy's are; one that cannot be
// placed is counted and skipped.
func checkovLeads(data []byte, root string, st *parseStats) ([]Lead, error) {
	var reps []checkovReport
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) > 0 && trimmed[0] == '{' {
		var one checkovReport
		if err := json.Unmarshal(trimmed, &one); err != nil {
			return nil, badReport("checkov", err)
		}
		reps = []checkovReport{one}
	} else if err := json.Unmarshal(trimmed, &reps); err != nil {
		return nil, badReport("checkov", err)
	}
	var leads []Lead
	for _, rep := range reps {
		kind := strings.ToLower(rep.CheckType)
		for _, c := range rep.Results.FailedChecks {
			rel, ok := scannerPath(root, c.FileAbsPath)
			if !ok {
				st.outside++
				continue
			}
			name := strings.TrimSuffix(scrub(c.CheckName, 200), ".")
			class, cwe := checkovClass(kind, name)
			if class == "" {
				st.unclassified++
				continue
			}
			id, resource := scrub(c.CheckID, 40), scrub(c.Resource, 160)
			want := strings.TrimPrefix(strings.TrimPrefix(name, "Ensure that "), "Ensure ")
			l := Lead{
				RuleID:   id,
				Title:    "Not met: " + want,
				Class:    class,
				Surface:  finding.SurfaceInfra,
				CWE:      []string{cwe},
				OWASP:    []string{owaspMisconfig},
				Severity: severityWord(c.Severity, checkovSeverity[class]),
				File:     rel,
				Detail:   fmt.Sprintf("Checkov check %s (%s) failed for %s: %s.", id, kind, resource, name),
				Fix:      "Change " + resource + " so that the check holds: " + want + ".",
			}
			if g := scrub(c.Guideline, 200); strings.HasPrefix(g, "https://") {
				l.Fix += " See " + g + "."
			}
			if len(c.FileLineRange) == 2 && c.FileLineRange[0] > 0 {
				l.Line = c.FileLineRange[0]
				if c.FileLineRange[1] > l.Line {
					l.EndLine = c.FileLineRange[1]
				}
			}
			leads = append(leads, l)
		}
	}
	return leads, nil
}

// checkovEveryoneRe is how Checkov names a resource open to anyone
// without the word public: "does not allow READ permissions to everyone".
var checkovEveryoneRe = regexp.MustCompile(`(?i)\bto everyone\b|\ball ?users\b|\banonymous(?:ly)?\b`)

// checkovClass places a Checkov check: as Trivy's are, from the framework
// and the check's name, with Checkov's own wording for public access.
func checkovClass(kind, name string) (class, cwe string) {
	if checkovEveryoneRe.MatchString(name) {
		return "public-storage", "CWE-732"
	}
	return trivyMisconfigClass(kind, name)
}

// dropCovered removes the checkov leads that a built-in rule already
// reports: the same class in the same file, at a line inside the resource
// Checkov flagged. The built-in lead points at the line itself, so it is
// the one kept. It returns how many were dropped.
func dropCovered(leads []Lead) ([]Lead, int) {
	type spot struct{ class, file string }
	builtin := map[spot][]int{}
	for _, l := range leads {
		if strings.HasPrefix(l.Source, "builtin-") && l.File != "" {
			k := spot{l.Class, l.File}
			builtin[k] = append(builtin[k], l.Line)
		}
	}
	out := leads[:0:0]
	dropped := 0
	for _, l := range leads {
		if l.Source == "checkov" {
			end := max(l.EndLine, l.Line)
			if slices.ContainsFunc(builtin[spot{l.Class, l.File}], func(line int) bool { return line >= l.Line && line <= end }) {
				dropped++
				continue
			}
		}
		out = append(out, l)
	}
	return out, dropped
}
