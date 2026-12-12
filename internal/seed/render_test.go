package seed

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"

	"github.com/TMHSDigital/spackle/internal/walk"
)

// stubTool puts a copy of the test binary on PATH as name, alone: PATH
// holds only its directory, so no real helm, kustomize or kubectl is found.
// It prints stdout and records its arguments and environment in the
// returned file.
func stubTool(t *testing.T, stdout string, names ...string) (callFile string) {
	t.Helper()
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(self)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	for _, name := range names {
		if runtime.GOOS == "windows" {
			name += ".exe"
		}
		if err := os.WriteFile(filepath.Join(dir, name), b, 0o755); err != nil { //nolint:gosec // a test binary must be executable
			t.Fatal(err)
		}
	}
	callFile = filepath.Join(t.TempDir(), "call")
	t.Setenv("PATH", dir)
	t.Setenv("SPACKLE_STUB_SCANNER", "1")
	t.Setenv("STUB_STDOUT", stdout)
	t.Setenv("STUB_STDERR", "")
	t.Setenv("STUB_EXIT", "0")
	t.Setenv("STUB_CALL_FILE", callFile)
	return callFile
}

const chartTemplate = `apiVersion: apps/v1
kind: Deployment
metadata:
  name: {{ .Release.Name }}
spec:
  template:
    spec:
      securityContext:
        runAsNonRoot: true
      containers:
        - name: {{ .Chart.Name }}
          image: "nginx:{{ .Values.tag }}"
          securityContext:
            allowPrivilegeEscalation: false
            privileged: {{ .Values.privileged }}
          resources:
            limits: {cpu: 100m, memory: 64Mi}
`

const chartRendered = `---
# Source: demo/templates/deploy.yaml
apiVersion: apps/v1
kind: Deployment
metadata:
  name: spackle
spec:
  template:
    spec:
      securityContext:
        runAsNonRoot: true
      containers:
        - name: demo
          image: "nginx:1.27"
          securityContext:
            allowPrivilegeEscalation: false
            privileged: true
          resources:
            limits: {cpu: 100m, memory: 64Mi}
`

// A privileged container in a chart template is reported in that template,
// at the line that sets it, and the render cannot reach the network.
func TestHelmChartRenderedAndMapped(t *testing.T) {
	root, files := writeTree(t, map[string]string{
		"chart/Chart.yaml":             "apiVersion: v2\nname: demo\nversion: 0.1.0\n",
		"chart/values.yaml":            "tag: \"1.27\"\nprivileged: true\n",
		"chart/templates/deploy.yaml":  chartTemplate,
		"chart/charts/sub/Chart.yaml":  "apiVersion: v2\nname: sub\nversion: 0.1.0\n",
		"chart/charts/sub/values.yaml": "",
	})
	call := stubTool(t, chartRendered, "helm")
	t.Setenv("HELM_REPOSITORY_CONFIG", "operator-repositories.yaml")
	s := &renderSeeder{}
	leads, err := s.Run(context.Background(), root, files)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, l := range leads {
		got = append(got, l.RuleID+"@"+l.File+":"+strconv.Itoa(l.Line))
	}
	want := "k8s-privileged-container@chart/templates/deploy.yaml:15"
	if strings.Join(got, ",") != want {
		t.Fatalf("leads = %v, want %s", got, want)
	}
	if !strings.Contains(leads[0].Detail, "helm template") {
		t.Errorf("detail does not say the lead came from a render: %s", leads[0].Detail)
	}
	b, err := os.ReadFile(call)
	if err != nil {
		t.Fatal(err)
	}
	args, env, _ := strings.Cut(string(b), "\n--env--\n")
	if !strings.HasPrefix(args, "template\nspackle\n") || !strings.HasSuffix(args, "chart") {
		t.Errorf("helm was run as %q; want template of the parent chart only", args)
	}
	for _, kv := range []string{"HTTPS_PROXY=" + unreachableProxy, "HTTP_PROXY=" + unreachableProxy, "GIT_ALLOW_PROTOCOL=file"} {
		// Windows keeps one of HTTPS_PROXY and https_proxy, in either case.
		if !strings.Contains(strings.ToUpper("\n"+env+"\n"), "\n"+strings.ToUpper(kv)+"\n") {
			t.Errorf("render environment lacks %s", kv)
		}
	}
	if strings.Contains(env, "operator-repositories.yaml") {
		t.Error("the operator's Helm configuration reached the render")
	}
	if !strings.Contains(s.Note(), "Rendered 1 chart") {
		t.Errorf("note = %q", s.Note())
	}
}

// An overlay that loads a remote base is not rendered at all, so nothing
// is fetched; the note names it.
func TestKustomizeRemoteOverlayNotRendered(t *testing.T) {
	root, files := writeTree(t, map[string]string{
		"deploy/kustomization.yaml":   "resources:\n  - github.com/example/app//deploy?ref=v1\n",
		"local/kustomization.yaml":    "resources:\n  - ../../outside\n",
		"chartgen/kustomization.yaml": "helmCharts:\n  - name: x\n    repo: https://charts.example.test\n",
	})
	call := stubTool(t, "", "kustomize")
	s := &renderSeeder{}
	leads, err := s.Run(context.Background(), root, files)
	if err != nil || len(leads) != 0 {
		t.Fatalf("leads = %v, err = %v", leads, err)
	}
	if _, err := os.Stat(call); err == nil {
		t.Fatal("kustomize ran on an overlay that loads remote or outside resources")
	}
	if !strings.Contains(s.Note(), "3 Kustomize overlay(s) were not rendered") {
		t.Errorf("note = %q", s.Note())
	}
}

// Without the tools, the note says how many charts and overlays were not
// checked.
func TestRenderToolsMissing(t *testing.T) {
	root, files := writeTree(t, map[string]string{
		"chart/Chart.yaml":           "apiVersion: v2\nname: demo\nversion: 0.1.0\n",
		"overlay/kustomization.yaml": "resources:\n  - deploy.yaml\n",
		"overlay/deploy.yaml":        "apiVersion: v1\nkind: Pod\n",
	})
	t.Setenv("PATH", t.TempDir())
	s := &renderSeeder{}
	if _, err := s.Run(context.Background(), root, files); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"1 Helm chart(s) were not checked: helm is not installed", "1 Kustomize overlay(s) were not checked"} {
		if !strings.Contains(s.Note(), want) {
			t.Errorf("note %q lacks %q", s.Note(), want)
		}
	}
}

// Only the overlay is rendered, not the base it uses, and a lead the plain
// checks already report in the base is not reported again.
func TestKustomizeRootsAndDuplicates(t *testing.T) {
	root, files := writeTree(t, map[string]string{
		"base/kustomization.yaml": "resources:\n  - deploy.yaml\n",
		"base/deploy.yaml":        "apiVersion: v1\nkind: Pod\nmetadata:\n  name: web\nspec:\n  containers:\n    - name: web\n      image: nginx:1.27\n",
		"prod/kustomization.yaml": "resources:\n  - ../base\npatches:\n  - path: patch.yaml\n",
		"prod/patch.yaml":         "- op: add\n  path: /spec/hostNetwork\n  value: true\n",
	})
	set := map[string]walk.File{}
	for _, f := range files {
		set[f.Rel] = f
	}
	roots, refused := kustomizeRoots(set)
	if len(refused) != 0 || len(roots) != 1 || roots[0].dir != "prod" {
		t.Fatalf("roots = %+v, refused = %v; want prod only", roots, refused)
	}
	rendered := "apiVersion: v1\nkind: Pod\nmetadata:\n  name: web\nspec:\n  containers:\n  - image: nginx:1.27\n    name: web\n  hostNetwork: true\n"
	stubTool(t, rendered, "kustomize")
	s := &renderSeeder{}
	leads, err := s.Run(context.Background(), root, files)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, l := range leads {
		got = append(got, l.RuleID+"@"+l.File+":"+strconv.Itoa(l.Line))
	}
	// The container findings (root, privilege escalation, limits) are the
	// base's own and reported there by the plain checks.
	if want := "k8s-host-namespace@prod/patch.yaml:2"; strings.Join(got, ",") != want {
		t.Errorf("leads = %v, want %s", got, want)
	}
}

// With a real kustomize (or kubectl), an overlay that adds hostNetwork
// through an inline patch yields a finding in the overlay.
func TestKustomizeRealOverlay(t *testing.T) {
	bin, _ := kustomizeTool()
	if bin == "" {
		t.Skip("neither kustomize nor kubectl is installed")
	}
	if _, err := exec.LookPath(bin); err != nil {
		t.Skip(err)
	}
	root, files := writeTree(t, map[string]string{
		"base/kustomization.yaml": "resources:\n  - deploy.yaml\n",
		"base/deploy.yaml": `apiVersion: apps/v1
kind: Deployment
metadata:
  name: web
spec:
  selector:
    matchLabels: {app: web}
  template:
    metadata:
      labels: {app: web}
    spec:
      securityContext:
        runAsNonRoot: true
        runAsUser: 1000
      containers:
        - name: web
          image: nginx:1.27
          securityContext:
            allowPrivilegeEscalation: false
          resources:
            limits: {cpu: 100m, memory: 64Mi}
`,
		"overlay/kustomization.yaml": `resources:
  - ../base
patches:
  - target:
      kind: Deployment
      name: web
    patch: |-
      - op: add
        path: /spec/template/spec/hostNetwork
        value: true
`,
	})
	s := &renderSeeder{}
	leads, err := s.Run(context.Background(), root, files)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, l := range leads {
		got = append(got, l.RuleID+"@"+l.File+":"+strconv.Itoa(l.Line))
	}
	if want := "k8s-host-namespace@overlay/kustomization.yaml:9"; strings.Join(got, ",") != want {
		t.Errorf("leads = %v, want %s (note: %s)", got, want, s.Note())
	}
}

func TestLocalRef(t *testing.T) {
	cases := map[string]bool{
		"deploy.yaml": true, "../base": true, "../../x": false, "/etc/passwd": false, `C:\x`: false, "C:/x": false, "c:x": false,
		"https://example.test/x.yaml": false, "github.com/a/b?ref=v1": false, "git@github.com:a/b": false,
		"github.com/a/b//c": false,
	}
	for ref, want := range cases {
		if _, ok := localRef("overlay", ref); ok != want {
			t.Errorf("localRef(%q) ok = %v, want %v", ref, ok, want)
		}
	}
}
