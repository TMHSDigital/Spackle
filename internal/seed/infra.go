package seed

import (
	"context"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"

	"github.com/TMHSDigital/spackle/internal/finding"
	"github.com/TMHSDigital/spackle/internal/redact"
	"github.com/TMHSDigital/spackle/internal/walk"
)

// infraSeeder checks deployment files: Dockerfiles, Kubernetes manifests,
// Terraform, GitHub workflows and GitLab CI pipelines. Each kind lives in
// its own file.
type infraSeeder struct {
	// unparsed, when set, holds the YAML documents of the last run that
	// did not parse, so the run says which were not checked.
	unparsed *unparsedDocs
}

// unparsedDocs collects "file (the document at line N)" for the YAML
// documents a run could not parse. Files are checked concurrently.
type unparsedDocs struct {
	mu    sync.Mutex
	files []string
}

func (u *unparsedDocs) add(rel string, lines []int) {
	if u == nil || len(lines) == 0 {
		return
	}
	var at []string
	for _, l := range lines {
		at = append(at, "the document at line "+strconv.Itoa(l))
	}
	u.mu.Lock()
	u.files = append(u.files, rel+" ("+strings.Join(at, ", ")+")")
	u.mu.Unlock()
}

func (u *unparsedDocs) reset() {
	if u == nil {
		return
	}
	u.mu.Lock()
	u.files = nil
	u.mu.Unlock()
}

// Note names the YAML documents of the last run that were not checked
// because they did not parse.
func (s infraSeeder) Note() string {
	if s.unparsed == nil {
		return ""
	}
	s.unparsed.mu.Lock()
	defer s.unparsed.mu.Unlock()
	if len(s.unparsed.files) == 0 {
		return ""
	}
	files := slices.Clone(s.unparsed.files)
	slices.Sort(files)
	return "YAML that did not parse was not checked (a template, or a half-written file): " + strings.Join(files, "; ") + "."
}

// RememberSecrets runs the infrastructure checks over files only so the
// credentials they find are registered for redaction (see redact.Remember),
// and drops the leads. Modes that read files without seeding them all
// (debug mode, a diff scan) call it first, so a credential in a file that
// is not seeded is still hidden when the model reads that file.
func RememberSecrets(ctx context.Context, files []walk.File) {
	_, _ = infraSeeder{}.Run(ctx, "", files)
}

func (infraSeeder) Name() string { return "builtin-infra" }

func (infraSeeder) Available() (bool, string) { return true, "" }

func isWorkflowPath(rel string) bool {
	low := strings.ToLower(rel)
	if !strings.HasSuffix(low, ".yml") && !strings.HasSuffix(low, ".yaml") {
		return false
	}
	return strings.HasPrefix(low, ".github/workflows/") || strings.Contains(low, "/.github/workflows/")
}

func isTerraformPath(rel string) bool {
	low := strings.ToLower(rel)
	return strings.HasSuffix(low, ".tf") || strings.HasSuffix(low, ".tfvars")
}

func (s infraSeeder) Run(ctx context.Context, _ string, files []walk.File) ([]Lead, error) {
	return runAlone(ctx, s, files)
}

func (infraSeeder) label() string { return "built-in infrastructure checks" }

func (s infraSeeder) checks(context.Context) func(walk.File) func(string) []Lead {
	s.unparsed.reset()
	return func(f walk.File) func(string) []Lead {
		var check func(rel, text string) []Lead
		// A YAML check also says which documents did not parse.
		var yamlCheck func(rel, text string) ([]Lead, []int)
		switch {
		case f.Lang == "dockerfile":
			check = dockerLeads
		case isTerraformPath(f.Rel):
			check = terraformLeads
		case isWorkflowPath(f.Rel):
			yamlCheck = workflowLeadsBroken
		case isGitLabCIPath(f.Rel):
			yamlCheck = gitlabLeadsBroken
		case f.Lang == "yaml":
			yamlCheck = k8sLeadsBroken
		case isNetdevPath(f.Rel):
			check = netdevLeads
		default:
			return nil
		}
		aliasTarget(f)
		if yamlCheck != nil {
			return func(text string) []Lead {
				leads, broken := yamlCheck(f.Rel, text)
				s.unparsed.add(f.Rel, broken)
				return leads
			}
		}
		return func(text string) []Lead { return check(f.Rel, text) }
	}
}

// aliasTarget tells redaction that a file reached through a symbolic link
// is the same file under its target's path, so a value found in it is
// hidden when the agent reads it by either path.
func aliasTarget(f walk.File) {
	abs := filepath.ToSlash(f.Abs)
	if !strings.HasSuffix(abs, "/"+f.Rel) {
		return
	}
	root := filepath.FromSlash(strings.TrimSuffix(abs, "/"+f.Rel))
	realRoot, err := walk.EvalLinks(root)
	if err != nil {
		return
	}
	target, err := walk.EvalLinks(f.Abs)
	if err != nil {
		return
	}
	rel, err := filepath.Rel(realRoot, target)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return
	}
	redact.Alias(f.Rel, rel)
}

// infraCheck is the fixed part of an infrastructure lead.
type infraCheck struct {
	id, title, class, cwe, severity, detail, fix string
}

// lead builds a lead for check at line. snip is the text to show; it is
// redacted and truncated here so no check can forget to.
func (c infraCheck) lead(rel string, line int, snip string) Lead {
	return Lead{
		RuleID:   c.id,
		Title:    c.title,
		Class:    c.class,
		Surface:  finding.SurfaceInfra,
		CWE:      []string{c.cwe},
		Severity: c.severity,
		File:     rel,
		Line:     line,
		Snippet:  snippet(snip),
		Detail:   c.detail,
		Fix:      c.fix,
	}
}
