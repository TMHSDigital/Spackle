package seed

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"go.yaml.in/yaml/v4"

	"github.com/TMHSDigital/spackle/internal/walk"
)

// renderSeeder runs the Kubernetes checks on Helm charts and Kustomize
// overlays after rendering them, because most cluster configuration is
// written in one of those forms and the checks read only plain manifests.
// It uses helm, kustomize or kubectl when they are installed and says what
// it could not check when they are not. Rendering never uses the network:
// an overlay that loads anything remote is not rendered, and the tools run
// with proxies that go nowhere and no git transport but local files.
type renderSeeder struct {
	mu   sync.Mutex
	note string
}

func (*renderSeeder) Name() string { return "builtin-k8s-render" }

func (*renderSeeder) Available() (bool, string) { return true, "" }

// Note implements Noter.
func (s *renderSeeder) Note() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.note
}

func (s *renderSeeder) setNote(n string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.note = n
}

// renderTimeout bounds one chart or overlay render.
var renderTimeout = 2 * time.Minute

// unreachableProxy is set as every proxy variable of a render, so a tool
// that tries to fetch something over HTTP fails at once instead of
// reaching the network. Nothing listens there; port 9 is discard.
const unreachableProxy = "http://127.0.0.1:9"

// kustomizationNames are the file names kustomize reads in a directory.
var kustomizationNames = []string{"kustomization.yaml", "kustomization.yml", "Kustomization"}

func (s *renderSeeder) Run(ctx context.Context, root string, files []walk.File) ([]Lead, error) {
	s.setNote("")
	fileSet := map[string]walk.File{}
	for _, f := range files {
		fileSet[f.Rel] = f
	}
	charts := chartRoots(files)
	kusts, refused := kustomizeRoots(fileSet)
	if len(charts) == 0 && len(kusts) == 0 && len(refused) == 0 {
		return nil, nil
	}
	absRoot, err := filepath.Abs(root)
	if err != nil {
		return nil, fmt.Errorf("charts and overlays were not rendered: the target path %s cannot be made absolute: %w", root, err)
	}
	work, err := os.MkdirTemp("", "spackle-render-")
	if err != nil {
		return nil, fmt.Errorf("charts and overlays were not rendered: %w", err)
	}
	defer func() { _ = os.RemoveAll(work) }()
	env := renderEnv(os.Environ(), work)
	texts := &renderTexts{files: fileSet, text: map[string]string{}, plain: map[string]map[string]bool{}}

	var leads []Lead
	var rendered, failed int
	var firstFail string
	fail := func(dir string, err error) {
		failed++
		if firstFail == "" {
			firstFail = dir + ": " + scrub(err.Error(), 200)
		}
	}
	var notes []string

	helm, helmErr := exec.LookPath("helm")
	if len(charts) > 0 && helmErr != nil {
		notes = append(notes, fmt.Sprintf("%d Helm chart(s) were not checked: helm is not installed.", len(charts)))
	}
	if helmErr == nil {
		for _, dir := range charts {
			out, err := runRender(ctx, helm, []string{"template", "spackle", filepath.Join(absRoot, filepath.FromSlash(dir))}, work, env)
			if err != nil {
				fail(dir, err)
				continue
			}
			rendered++
			leads = append(leads, helmLeads(dir, out, texts)...)
		}
	}

	bin, args := kustomizeTool()
	if len(kusts) > 0 && bin == "" {
		notes = append(notes, fmt.Sprintf("%d Kustomize overlay(s) were not checked: neither kustomize nor kubectl is installed.", len(kusts)))
	}
	if bin != "" {
		for _, k := range kusts {
			out, err := runRender(ctx, bin, append(args, filepath.Join(absRoot, filepath.FromSlash(k.dir))), work, env)
			if err != nil {
				fail(k.dir, err)
				continue
			}
			rendered++
			leads = append(leads, kustomizeLeads(k, out, texts)...)
		}
	}

	if len(refused) > 0 {
		notes = append(notes, fmt.Sprintf("%d Kustomize overlay(s) were not rendered because they load resources from the network or from outside the target (%s); rendering is offline only.", len(refused), strings.Join(refused, ", ")))
	}
	if failed > 0 {
		notes = append(notes, fmt.Sprintf("%d render(s) failed, so their manifests were not checked (the first: %s).", failed, firstFail))
	}
	if rendered > 0 {
		notes = append([]string{fmt.Sprintf("Rendered %d chart(s) or overlay(s) and ran the Kubernetes checks on the output.", rendered)}, notes...)
	}
	s.setNote(strings.Join(notes, " "))
	return leads, nil
}

// chartRoots lists the directories that hold a Chart.yaml, leaving out
// subcharts under another chart's charts/ directory: they are rendered as
// part of their parent.
func chartRoots(files []walk.File) []string {
	var dirs []string
	for _, f := range files {
		if path.Base(f.Rel) == "Chart.yaml" {
			dirs = append(dirs, path.Dir(f.Rel))
		}
	}
	sort.Strings(dirs)
	var out []string
	for _, d := range dirs {
		sub := false
		for _, p := range dirs {
			if p != d && strings.HasPrefix(d+"/", chartsPrefix(p)) {
				sub = true
				break
			}
		}
		if !sub {
			out = append(out, d)
		}
	}
	return out
}

func chartsPrefix(dir string) string {
	if dir == "." {
		return "charts/"
	}
	return dir + "/charts/"
}

// kustomization is the part of a kustomization file that says what it loads.
type kustomization struct {
	Resources       []string `yaml:"resources"`
	Bases           []string `yaml:"bases"`
	Components      []string `yaml:"components"`
	Generators      []string `yaml:"generators"`
	Transformers    []string `yaml:"transformers"`
	PatchesSM       []any    `yaml:"patchesStrategicMerge"`
	HelmCharts      []any    `yaml:"helmCharts"`
	HelmGenerators  []any    `yaml:"helmChartInflationGenerator"`
	Patches         []patch  `yaml:"patches"`
	PatchesJSON6902 []patch  `yaml:"patchesJson6902"`
}

type patch struct {
	Path string `yaml:"path"`
}

// kustRoot is an overlay to render: its directory and the target files it
// is built from, the overlay's own first.
type kustRoot struct {
	dir   string
	file  string
	files []string
}

// kustomizeRoots finds the kustomizations no other kustomization in the
// target uses, and the files each is built from. refused lists those that
// load something remote or outside the target, which are not rendered.
func kustomizeRoots(fileSet map[string]walk.File) (roots []kustRoot, refused []string) {
	byDir := map[string]string{}
	for rel := range fileSet {
		for _, n := range kustomizationNames {
			if path.Base(rel) == n {
				byDir[path.Dir(rel)] = rel
			}
		}
	}
	if len(byDir) == 0 {
		return nil, nil
	}
	type walked struct {
		files  []string
		dirs   []string
		remote bool
	}
	cache := map[string]*walked{}
	var visit func(dir string, seen map[string]bool) *walked
	visit = func(dir string, seen map[string]bool) *walked {
		if w, ok := cache[dir]; ok {
			return w
		}
		w := &walked{}
		if seen[dir] {
			return w
		}
		seen[dir] = true
		file := byDir[dir]
		w.files = append(w.files, dirFiles(fileSet, dir)...)
		var k kustomization
		f := fileSet[file]
		data, err := os.ReadFile(f.Abs)
		if err == nil {
			err = yaml.Unmarshal(data, &k)
		}
		if err != nil {
			// kustomize reports the error when it renders.
			cache[dir] = w
			return w
		}
		if len(k.HelmCharts) > 0 || len(k.HelmGenerators) > 0 {
			w.remote = true
		}
		var refs []string
		refs = append(refs, k.Resources...)
		refs = append(refs, k.Bases...)
		refs = append(refs, k.Components...)
		refs = append(refs, k.Generators...)
		refs = append(refs, k.Transformers...)
		for _, p := range append(k.Patches, k.PatchesJSON6902...) {
			if p.Path != "" {
				refs = append(refs, p.Path)
			}
		}
		for _, p := range k.PatchesSM {
			if s, ok := p.(string); ok && !strings.Contains(s, "\n") {
				refs = append(refs, s)
			}
		}
		for _, ref := range refs {
			local, ok := localRef(dir, ref)
			if !ok {
				w.remote = true
				continue
			}
			if _, isKust := byDir[local]; isKust {
				w.dirs = append(w.dirs, local)
				sub := visit(local, seen)
				w.files = append(w.files, sub.files...)
				w.remote = w.remote || sub.remote
				continue
			}
			if _, isFile := fileSet[local]; isFile {
				w.files = append(w.files, local)
				continue
			}
			// A directory without a kustomization, or a file the
			// listing does not have (excluded, or not there):
			// kustomize says which when it renders.
		}
		cache[dir] = w
		return w
	}
	used := map[string]bool{}
	dirs := make([]string, 0, len(byDir))
	for d := range byDir {
		dirs = append(dirs, d)
	}
	sort.Strings(dirs)
	for _, d := range dirs {
		for _, sub := range visit(d, map[string]bool{}).dirs {
			if sub != d {
				used[sub] = true
			}
		}
	}
	for _, d := range dirs {
		if used[d] {
			continue
		}
		w := visit(d, map[string]bool{})
		if w.remote {
			refused = append(refused, d)
			continue
		}
		roots = append(roots, kustRoot{dir: d, file: byDir[d], files: uniqStrings(w.files)})
	}
	return roots, refused
}

// localRef resolves a kustomization entry against its directory. It
// reports false for anything that is not a path inside the target: a URL,
// a git reference, an absolute path or one that climbs out of the root.
func localRef(dir, ref string) (string, bool) {
	ref = strings.TrimSpace(ref)
	low := strings.ToLower(ref)
	if ref == "" || strings.Contains(low, "://") || strings.HasPrefix(low, "git@") || strings.HasPrefix(low, "git::") ||
		strings.HasPrefix(low, "github.com/") || strings.HasPrefix(low, "gitlab.com/") || strings.HasPrefix(low, "bitbucket.org/") ||
		strings.Contains(ref, "?ref=") || strings.Contains(ref, "//") {
		return "", false
	}
	ref = strings.ReplaceAll(ref, `\`, "/")
	// A drive letter is refused on every system: filepath only knows it
	// on Windows, and a kustomization may be rendered anywhere.
	if path.IsAbs(ref) || filepath.IsAbs(ref) || filepath.VolumeName(ref) != "" || hasDriveLetter(ref) {
		return "", false
	}
	p := path.Clean(path.Join(dir, ref))
	if p == ".." || strings.HasPrefix(p, "../") {
		return "", false
	}
	return p, true
}

// hasDriveLetter reports whether p starts with a Windows drive, such as C:.
func hasDriveLetter(p string) bool {
	return len(p) >= 2 && p[1] == ':' && (p[0] >= 'a' && p[0] <= 'z' || p[0] >= 'A' && p[0] <= 'Z')
}

// dirFiles lists the YAML files in dir and below it, sorted.
func dirFiles(fileSet map[string]walk.File, dir string) []string {
	var out []string
	for rel := range fileSet {
		if dir != "." && !strings.HasPrefix(rel, dir+"/") {
			continue
		}
		low := strings.ToLower(rel)
		if strings.HasSuffix(low, ".yaml") || strings.HasSuffix(low, ".yml") || path.Base(rel) == "Kustomization" {
			out = append(out, rel)
		}
	}
	sort.Strings(out)
	return out
}

func uniqStrings(in []string) []string {
	seen := map[string]bool{}
	out := in[:0:0]
	for _, s := range in {
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}

// kustomizeTool picks the program that builds an overlay: kustomize, or
// kubectl's copy of it.
func kustomizeTool() (bin string, args []string) {
	if p, err := exec.LookPath("kustomize"); err == nil {
		return p, []string{"build"}
	}
	if p, err := exec.LookPath("kubectl"); err == nil {
		return p, []string{"kustomize"}
	}
	return "", nil
}

// renderEnv is the environment of a render: the caller's, with every proxy
// pointed nowhere, git limited to local files, and Helm's and kubectl's
// configuration in the empty work directory, so no repository list,
// registry login or cluster configuration of the operator is read.
func renderEnv(base []string, work string) []string {
	drop := map[string]bool{
		"HTTP_PROXY": true, "HTTPS_PROXY": true, "ALL_PROXY": true, "NO_PROXY": true,
		"GIT_ALLOW_PROTOCOL": true, "GIT_TERMINAL_PROMPT": true, "KUBECONFIG": true,
	}
	var env []string
	for _, kv := range base {
		name, _, _ := strings.Cut(kv, "=")
		up := strings.ToUpper(name)
		if drop[up] || strings.HasPrefix(up, "HELM_") {
			continue
		}
		env = append(env, kv)
	}
	for _, name := range []string{"HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy"} {
		env = append(env, name+"="+unreachableProxy)
	}
	return append(env,
		"NO_PROXY=", "no_proxy=",
		"GIT_ALLOW_PROTOCOL=file", "GIT_TERMINAL_PROMPT=0",
		"KUBECONFIG="+filepath.Join(work, "kubeconfig"),
		"HELM_CACHE_HOME="+filepath.Join(work, "helm-cache"),
		"HELM_CONFIG_HOME="+filepath.Join(work, "helm-config"),
		"HELM_DATA_HOME="+filepath.Join(work, "helm-data"),
	)
}

// runRender runs one render and returns what it printed.
func runRender(ctx context.Context, bin string, argv []string, work string, env []string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, renderTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, bin, argv...) //nolint:gosec // helm, kustomize or kubectl from PATH with a fixed argument vector; only the chart or overlay path varies
	cmd.Dir = work
	cmd.Env = env
	stdout := &limitedBuffer{limit: maxScannerOutput}
	stderr := &limitedBuffer{limit: 1 << 20}
	cmd.Stdout, cmd.Stderr = stdout, stderr
	err := cmd.Run()
	switch {
	case ctx.Err() != nil:
		return "", fmt.Errorf("did not finish within %s: %w", renderTimeout, ctx.Err())
	case stdout.truncated:
		return "", fmt.Errorf("the output is larger than %d MiB", maxScannerOutput>>20)
	case err != nil:
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) && strings.TrimSpace(stderr.String()) != "" {
			return "", errors.New(strings.TrimSpace(stderr.String()))
		}
		return "", err
	}
	return stdout.String(), nil
}

// renderedDoc is one document of a render, with the file Helm says it
// came from.
type renderedDoc struct {
	source string
	text   string
}

// splitRendered splits a render's output into its documents.
func splitRendered(out string) []renderedDoc {
	var docs []renderedDoc
	var cur renderedDoc
	var b strings.Builder
	flush := func() {
		cur.text = b.String()
		if strings.TrimSpace(cur.text) != "" {
			docs = append(docs, cur)
		}
		cur = renderedDoc{}
		b.Reset()
	}
	for _, line := range strings.Split(strings.ReplaceAll(out, "\r\n", "\n"), "\n") {
		if strings.TrimRight(line, " \t") == "---" {
			flush()
			continue
		}
		if src, ok := strings.CutPrefix(line, "# Source: "); ok && cur.source == "" {
			cur.source = strings.TrimSpace(src)
		}
		b.WriteString(line)
		b.WriteByte('\n')
	}
	flush()
	return docs
}

// renderTexts reads target files for mapping, once each, and holds the
// leads the plain Kubernetes checks report in them.
type renderTexts struct {
	files map[string]walk.File
	text  map[string]string
	plain map[string]map[string]bool
}

func (t *renderTexts) get(rel string) string {
	if s, ok := t.text[rel]; ok {
		return s
	}
	s := ""
	if f, ok := t.files[rel]; ok {
		if b, err := os.ReadFile(f.Abs); err == nil {
			s = strings.ReplaceAll(string(b), "\r\n", "\n")
		}
	}
	t.text[rel] = s
	return s
}

// plainRule reports whether the plain checks already report rule in rel.
// The rendered lead is then the same problem, found again through the
// render, and is dropped.
func (t *renderTexts) plainRule(rel, rule string) bool {
	m, ok := t.plain[rel]
	if !ok {
		m = map[string]bool{}
		for _, l := range k8sLeads(rel, t.get(rel)) {
			m[l.RuleID] = true
		}
		t.plain[rel] = m
	}
	return m[rule]
}

// helmLeads runs the checks on a chart's render and points each lead at
// the template it came from.
func helmLeads(chartDir string, out string, texts *renderTexts) []Lead {
	chartFile := path.Join(chartDir, "Chart.yaml")
	var leads []Lead
	seen := map[string]bool{}
	for _, doc := range splitRendered(out) {
		src := chartFile
		if _, rest, ok := strings.Cut(doc.source, "/"); ok {
			if p := path.Clean(path.Join(chartDir, rest)); texts.files[p].Rel != "" {
				src = p
			}
		}
		docLines := strings.Split(doc.text, "\n")
		for _, l := range k8sLeads(src, doc.text) {
			rel, line := src, 1
			if src != chartFile {
				if n := closestLine(texts.get(src), lineAt(docLines, l.Line)); n > 0 {
					line = n
				}
			}
			l.File, l.Line = rel, line
			l.Detail += " Found in the output of helm template for the chart in " + chartDir + ", with its default values; the line is the closest match in the template."
			if keep(l, texts, seen) {
				leads = append(leads, l)
			}
		}
	}
	return leads
}

// kustomizeLeads runs the checks on an overlay's render and points each
// lead at the closest matching line among the files it is built from.
func kustomizeLeads(k kustRoot, out string, texts *renderTexts) []Lead {
	var leads []Lead
	seen := map[string]bool{}
	for _, doc := range splitRendered(out) {
		docLines := strings.Split(doc.text, "\n")
		for _, l := range k8sLeads(k.file, doc.text) {
			rel, line := k.file, 1
			for _, cand := range k.files {
				if n := closestLine(texts.get(cand), lineAt(docLines, l.Line)); n > 0 {
					rel, line = cand, n
					break
				}
			}
			l.File, l.Line = rel, line
			l.Detail += " Found in the output of kustomize for the overlay in " + k.dir + "; the line is the closest match in the files it is built from."
			if keep(l, texts, seen) {
				leads = append(leads, l)
			}
		}
	}
	return leads
}

// keep drops a rendered lead that the plain checks already report in its
// file, or that this render already produced at the same place.
func keep(l Lead, texts *renderTexts, seen map[string]bool) bool {
	if texts.plainRule(l.File, l.RuleID) {
		return false
	}
	k := fmt.Sprintf("%s|%s|%d", l.RuleID, l.File, l.Line)
	if seen[k] {
		return false
	}
	seen[k] = true
	return true
}

// closestLine finds the line of text that a rendered line most likely came
// from: the same text, then the same key, then a JSON patch path ending in
// the key. It returns 0 when nothing matches.
func closestLine(text, rendered string) int {
	want := strings.TrimPrefix(strings.TrimSpace(rendered), "- ")
	if want == "" || text == "" {
		return 0
	}
	lines := strings.Split(text, "\n")
	norm := make([]string, len(lines))
	for i, l := range lines {
		norm[i] = strings.TrimPrefix(strings.TrimSpace(l), "- ")
	}
	for i, l := range norm {
		if l == want {
			return i + 1
		}
	}
	key, _, ok := strings.Cut(want, ":")
	if !ok || key == "" {
		return 0
	}
	for i, l := range norm {
		if strings.HasPrefix(l, key+":") {
			return i + 1
		}
	}
	for i, l := range norm {
		if strings.HasSuffix(strings.Trim(l, `"' `), "/"+key) {
			return i + 1
		}
	}
	return 0
}
