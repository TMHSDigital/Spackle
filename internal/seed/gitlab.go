package seed

import (
	"path"
	"regexp"
	"strings"

	"go.yaml.in/yaml/v4"
)

var (
	glScriptInjection = infraCheck{
		id: "gitlab-ci-script-injection", title: "Attacker-controlled CI variable evaluated as code in a script",
		class: "ci-injection", cwe: "CWE-94", severity: "high",
		detail: "The variable holds text the author of a commit or merge request chooses (a title, a description, a message, a branch or tag name). The line hands it to eval, to a shell or interpreter started with a command string, or to a shell through a pipe, so a crafted value runs as commands in the job, with the job's variables and token.",
		fix:    "Use the variable only as quoted data (\"$CI_COMMIT_REF_NAME\" as an argument of a command), never inside text that is evaluated again. Where a command string is needed, pass the value as an argument or an environment variable of that command.",
	}
	glUnpinnedImage = infraCheck{
		id: "gitlab-ci-unpinned-image", title: "CI job image is not pinned to a digest",
		class: "supply-chain", cwe: "CWE-829", severity: "low",
		detail: "A tag can be moved, so the image the job runs in, with the job's variables and token, can change without any change to the pipeline file, including after the image's registry account is compromised.",
		fix:    "Pin the image to a digest (name:tag@sha256:...) and update the digest when you take a new version.",
	}
	glUnpinnedInclude = infraCheck{
		id: "gitlab-ci-unpinned-include", title: "Included pipeline configuration is not pinned",
		class: "supply-chain", cwe: "CWE-829", severity: "low",
		detail: "The included file becomes part of this pipeline and its jobs get this project's variables. A remote file, a project's branch or tag, or a component version can change without any change here.",
		fix:    "Include another project's file at a full commit SHA (ref: <40 hex characters>), give a remote include an integrity hash, and pin a component to a commit SHA.",
	}
	glMergeRequestCredential = infraCheck{
		id: "gitlab-ci-merge-request-credential", title: "Merge request pipeline job uses a credential variable",
		class: "ci-injection", cwe: "CWE-829", severity: "medium",
		detail: "The job runs in merge request pipelines, which run the code of the merge request, and its script reads a variable named like a credential. A variable that reaches a merge request pipeline is not limited to protected branches (or the project lets merge request pipelines read protected variables), so whoever can change the code under test can print it.",
		fix:    "Mark the variable as protected and use it only in jobs limited to protected branches or tags (rules: if: $CI_COMMIT_REF_PROTECTED == \"true\"). Keep merge request jobs to steps that need no credential.",
	}

	// glUntrustedRe matches the predefined variables whose value the author
	// of a commit, tag or merge request writes.
	glUntrustedRe = regexp.MustCompile(`\$\{?(?:CI_MERGE_REQUEST_(?:TITLE|DESCRIPTION|SOURCE_BRANCH_NAME|LABELS)|CI_COMMIT_(?:MESSAGE|TITLE|DESCRIPTION|REF_NAME|BRANCH|TAG|TAG_MESSAGE|AUTHOR)|CI_EXTERNAL_PULL_REQUEST_SOURCE_BRANCH_NAME)\b`)
	// glEvalRe matches the ways a script line turns text into code again.
	glEvalRe = regexp.MustCompile(`(?:^|[\s;&|(])eval\s|\b(?:ba|z|da|k)?sh\s+-c\b|\|\s*(?:ba|z|da|k)?sh\b|\b(?:python[0-9.]*|perl|ruby|php|node|pwsh|powershell)\s+(?:-c|-e|-r|-Command)\b|(?i:\binvoke-expression\b|\biex\s)`)
	// glVarRe matches a variable reference in a script; the name is group 1.
	glVarRe = regexp.MustCompile(`\$\{?([A-Za-z_][A-Za-z0-9_]*)`)
	// glCredentialNameRe matches variable names that say they hold a secret.
	glCredentialNameRe = regexp.MustCompile(`(?i)(?:TOKEN|SECRET|PASSWORD|PASSWD|PRIVATE_KEY|API_KEY|ACCESS_KEY|CREDENTIAL)`)

	// glReserved are the top-level keys of a pipeline file that are not jobs.
	glReserved = map[string]bool{
		"default": true, "include": true, "stages": true, "variables": true, "workflow": true, "spec": true,
		"image": true, "services": true, "before_script": true, "after_script": true, "cache": true,
	}
	glScriptKeys = []string{"before_script", "script", "after_script"}
)

// isGitLabCIPath reports whether rel is a GitLab pipeline file: the
// .gitlab-ci.yml of a project or of a directory, a file named
// <something>.gitlab-ci.yml, or a file under .gitlab/ci/, where projects
// keep the files the main one includes.
func isGitLabCIPath(rel string) bool {
	low := strings.ToLower(rel)
	if !strings.HasSuffix(low, ".yml") && !strings.HasSuffix(low, ".yaml") {
		return false
	}
	base := path.Base(low)
	return strings.HasSuffix(base, ".gitlab-ci.yml") || strings.HasSuffix(base, ".gitlab-ci.yaml") ||
		strings.HasPrefix(low, ".gitlab/ci/") || strings.Contains(low, "/.gitlab/ci/")
}

// gitlabLeadsBroken returns the leads of a GitLab CI file, with the lines of
// the documents that did not parse.
func gitlabLeadsBroken(rel, text string) ([]Lead, []int) {
	docs, broken := yamlDocs(text)
	if len(docs) == 0 {
		return nil, broken
	}
	// A file with a spec: header has the pipeline in its second document.
	root := docs[len(docs)-1]
	if root.Kind != yaml.MappingNode {
		return nil, broken
	}
	var leads []Lead
	lines := strings.Split(text, "\n")
	at := func(c infraCheck, line int) {
		leads = append(leads, c.lead(rel, line, lineAt(lines, line)))
	}

	checkImages := func(owner *yaml.Node) {
		if k, v := yamlGet(owner, "image"); k != nil {
			if line := glImageLine(k, v); line > 0 {
				at(glUnpinnedImage, line)
			}
		}
		for _, svc := range yamlSeq(yamlPath(owner, "services")) {
			if line := glImageLine(svc, svc); line > 0 {
				at(glUnpinnedImage, line)
			}
		}
	}
	checkScripts := func(owner *yaml.Node) {
		for _, key := range glScriptKeys {
			_, v := yamlGet(owner, key)
			for _, item := range glScriptItems(v) {
				for _, line := range glMatchingLines(lines, item, glInjects) {
					at(glScriptInjection, line)
				}
			}
		}
	}

	if k, v := yamlGet(root, "include"); k != nil {
		for _, line := range glIncludeLines(k, v) {
			at(glUnpinnedInclude, line)
		}
	}
	checkImages(root)
	checkScripts(root)
	if d := yamlPath(root, "default"); d != nil {
		checkImages(d)
		checkScripts(d)
	}
	pipelineOnMR := glRulesNameMergeRequests(yamlPath(root, "workflow"))

	for i := 0; i+1 < len(root.Content); i += 2 {
		name := root.Content[i].Value
		job := yamlDeref(root.Content[i+1])
		if glReserved[name] || job == nil || job.Kind != yaml.MappingNode {
			continue
		}
		checkImages(job)
		checkScripts(job)
		if !glJobRunsOnMergeRequests(job, pipelineOnMR) {
			continue
		}
		// One lead per job, at the first line that reads a credential.
	credential:
		for _, key := range glScriptKeys {
			_, v := yamlGet(job, key)
			for _, item := range glScriptItems(v) {
				if found := glMatchingLines(lines, item, glReadsCredential); len(found) > 0 {
					at(glMergeRequestCredential, found[0])
					break credential
				}
			}
		}
	}
	return leads, broken
}

// glImageLine returns the line to report for an image or a service that is
// not pinned to a digest, or 0 when it is pinned or cannot be judged. The
// value is a name, or a mapping with a name. A name built from a variable
// is not judged: what it resolves to is not in the file.
func glImageLine(key, value *yaml.Node) int {
	value = yamlDeref(value)
	line := key.Line
	name := yamlScalar(value)
	if value != nil && value.Kind == yaml.MappingNode {
		k, v := yamlGet(value, "name")
		if k == nil {
			return 0
		}
		line, name = k.Line, yamlScalar(v)
	}
	name = strings.TrimSpace(name)
	if name == "" || strings.Contains(name, "$") || strings.Contains(name, "@sha256:") {
		return 0
	}
	return line
}

var glSHARe = regexp.MustCompile(`^[0-9a-fA-F]{40}$`)

// glIncludeLines returns the lines of the includes that can change under
// the pipeline: a remote file without an integrity hash, another project's
// file at a branch or tag (or at no ref, which is its default branch), and
// a component at a version. Local files and GitLab's own templates are part
// of the repository or of the GitLab release.
func glIncludeLines(key, value *yaml.Node) []int {
	value = yamlDeref(value)
	if value == nil {
		return nil
	}
	entries := []*yaml.Node{value}
	if value.Kind == yaml.SequenceNode {
		entries = value.Content
	}
	var out []int
	for _, e := range entries {
		e = yamlDeref(e)
		if e == nil {
			continue
		}
		line := e.Line
		if value.Kind != yaml.SequenceNode {
			line = key.Line
		}
		switch e.Kind {
		case yaml.ScalarNode:
			if glIsURL(e.Value) {
				out = append(out, line)
			}
		case yaml.MappingNode:
			if k, v := yamlGet(e, "remote"); k != nil && glIsURL(yamlScalar(v)) {
				if ik, _ := yamlGet(e, "integrity"); ik == nil {
					out = append(out, k.Line)
				}
			}
			if k, _ := yamlGet(e, "project"); k != nil {
				if _, ref := yamlGet(e, "ref"); !glSHARe.MatchString(strings.TrimSpace(yamlScalar(ref))) {
					out = append(out, k.Line)
				}
			}
			if k, v := yamlGet(e, "component"); k != nil {
				if _, ref, ok := strings.Cut(yamlScalar(v), "@"); !ok || !glSHARe.MatchString(strings.TrimSpace(ref)) {
					out = append(out, k.Line)
				}
			}
		}
	}
	return out
}

func glIsURL(s string) bool {
	s = strings.ToLower(strings.TrimSpace(s))
	return strings.HasPrefix(s, "http://") || strings.HasPrefix(s, "https://")
}

// glScriptItems returns the scalar entries of a script: a string, a list of
// strings, or lists nested one level, which GitLab flattens.
func glScriptItems(v *yaml.Node) []*yaml.Node {
	v = yamlDeref(v)
	if v == nil {
		return nil
	}
	if v.Kind == yaml.ScalarNode {
		return []*yaml.Node{v}
	}
	var out []*yaml.Node
	for _, item := range yamlSeq(v) {
		item = yamlDeref(item)
		switch {
		case item == nil:
		case item.Kind == yaml.ScalarNode:
			out = append(out, item)
		case item.Kind == yaml.SequenceNode:
			for _, inner := range item.Content {
				if inner = yamlDeref(inner); inner != nil && inner.Kind == yaml.ScalarNode {
					out = append(out, inner)
				}
			}
		}
	}
	return out
}

// glMatchingLines returns the source lines of one script entry that match.
// A block scalar's node only records where it starts, so its lines are
// searched from there; when the entry matches as a whole and no single
// source line does (a folded or quoted entry), its first line is reported.
func glMatchingLines(lines []string, item *yaml.Node, match func(string) bool) []int {
	var out []int
	// A plain or quoted entry starts on its own line; the text of a block
	// scalar starts on the line after its | or >. Neither reaches into the
	// next entry.
	first, last := item.Line, item.Line+strings.Count(item.Value, "\n")
	if item.Style&(yaml.LiteralStyle|yaml.FoldedStyle) != 0 {
		first, last = item.Line+1, item.Line+1+strings.Count(strings.TrimRight(item.Value, "\n"), "\n")
	}
	for n := first; n <= len(lines) && n <= last; n++ {
		if match(lines[n-1]) {
			out = append(out, n)
		}
	}
	if len(out) == 0 {
		for _, l := range strings.Split(item.Value, "\n") {
			if match(l) {
				return []int{item.Line}
			}
		}
	}
	return out
}

// glInjects reports whether a script line evaluates text again and that
// text holds an attacker-controlled variable. A variable inside single
// quotes reaches the evaluating command unexpanded, which then reads it as
// a variable, not as code, so it does not count.
func glInjects(line string) bool {
	if !glEvalRe.MatchString(line) {
		return false
	}
	for _, loc := range glUntrustedRe.FindAllStringIndex(line, -1) {
		if !inSingleQuotes(line, loc[0]) {
			return true
		}
	}
	return false
}

// inSingleQuotes reports whether position pos of a shell line is inside a
// single-quoted string.
func inSingleQuotes(line string, pos int) bool {
	single, double := false, false
	for i := 0; i < pos && i < len(line); i++ {
		switch c := line[i]; {
		case c == '\\' && !single:
			i++
		case c == '\'' && !double:
			single = !single
		case c == '"' && !single:
			double = !double
		}
	}
	return single
}

// glReadsCredential reports whether a script line reads a variable named
// like a credential. The predefined CI_ variables are left out: the job
// token and the registry password are made for the job and end with it.
func glReadsCredential(line string) bool {
	for _, m := range glVarRe.FindAllStringSubmatch(line, -1) {
		name := m[1]
		if !strings.HasPrefix(name, "CI_") && glCredentialNameRe.MatchString(name) {
			return true
		}
	}
	return false
}

// glJobRunsOnMergeRequests reports whether a job runs in merge request
// pipelines: its own rules or only: say so, or it has neither and the
// pipeline's workflow rules do.
func glJobRunsOnMergeRequests(job *yaml.Node, pipelineOnMR bool) bool {
	rulesKey, _ := yamlGet(job, "rules")
	onlyKey, only := yamlGet(job, "only")
	if rulesKey != nil {
		return glRulesNameMergeRequests(job)
	}
	if onlyKey != nil {
		only = yamlDeref(only)
		refs := yamlSeq(only)
		if only != nil && only.Kind == yaml.MappingNode {
			refs = yamlSeq(yamlPath(only, "refs"))
		}
		for _, r := range refs {
			if yamlScalar(r) == "merge_requests" {
				return true
			}
		}
		return false
	}
	return pipelineOnMR
}

// glRulesNameMergeRequests reports whether a rules: list of owner has an
// if: that selects merge request pipelines and does not turn them off.
func glRulesNameMergeRequests(owner *yaml.Node) bool {
	for _, rule := range yamlSeq(yamlPath(owner, "rules")) {
		cond := yamlScalar(yamlPath(rule, "if"))
		if !strings.Contains(cond, "merge_request_event") && !strings.Contains(cond, "$CI_MERGE_REQUEST_") {
			continue
		}
		// `!=` excludes merge requests, and when: never drops the job.
		if strings.Contains(cond, "!=") || yamlScalar(yamlPath(rule, "when")) == "never" {
			continue
		}
		return true
	}
	return false
}
