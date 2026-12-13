package seed

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
)

const imageDockerfile = `# The test image
FROM alpine:3.18.0 AS base
RUN echo first stage

FROM alpine:3.18.0
RUN apk add \
    --no-cache curl
COPY cfg /root/.cfg
RUN rm /root/.cfg
CMD ["sh"]
`

func TestTrivyImageLeads(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("testdata", "trivy-image.json"))
	if err != nil {
		t.Fatal(err)
	}
	// Without the Dockerfile: no file, the layer is named.
	leads, err := trivyImageLeads(data, "spackle-imgtest:1", nil, &parseStats{})
	if err != nil {
		t.Fatal(err)
	}
	if len(leads) != 5 {
		t.Fatalf("%d leads", len(leads))
	}
	var secrets int
	for _, l := range leads {
		if l.File != "" || l.Line != 0 || !strings.Contains(l.Detail, "spackle-imgtest:1") {
			t.Errorf("lead %s: file %q line %d detail %q", l.RuleID, l.File, l.Line, l.Detail)
		}
		if l.Class == "hardcoded-secret" {
			secrets++
			if !strings.Contains(l.Detail, "COPY cfg /root/.cfg") || !strings.Contains(l.Title, "/root/.cfg") || strings.Contains(l.Detail, "****") {
				t.Errorf("secret lead %+v", l)
			}
		}
	}
	if secrets != 1 {
		t.Errorf("%d secret leads", secrets)
	}
	busybox := find230(t, leads, "busybox")
	if busybox.Severity != "critical" || !strings.Contains(busybox.Fix, "1.36.1-r1") || !strings.Contains(busybox.Detail, "ADD file:") {
		t.Errorf("busybox lead %+v", busybox)
	}

	// With it: the base image's packages point at the final FROM, the
	// RUN step's at its line, the secret at its COPY.
	df := linkDockerfile(imageDockerfile)
	df.display = "Dockerfile"
	leads, err = trivyImageLeads(data, "spackle-imgtest:1", df, &parseStats{})
	if err != nil {
		t.Fatal(err)
	}
	if l := find230(t, leads, "busybox"); l.File != "Dockerfile" || l.Line != 5 || !strings.Contains(l.Fix, "FROM line") {
		t.Errorf("base package: %s:%d fix %q", l.File, l.Line, l.Fix)
	}
	if l := find230(t, leads, "curl"); l.Line != 6 || strings.Contains(l.Fix, "FROM line") || !strings.Contains(l.Fix, "8.0.1-r0") {
		t.Errorf("RUN package: line %d fix %q", l.Line, l.Fix)
	}
	if l := find230(t, leads, "secret:"); l.Line != 8 {
		t.Errorf("secret: line %d", l.Line)
	}

	if _, err := trivyImageLeads([]byte("{"), "x", nil, &parseStats{}); err == nil {
		t.Error("a broken report was read")
	}
}

func find230(t *testing.T, leads []Lead, prefix string) Lead {
	t.Helper()
	for _, l := range leads {
		if strings.HasPrefix(l.RuleID, prefix) || strings.Contains(l.RuleID, ":"+prefix) {
			return l
		}
	}
	t.Fatalf("no lead %s", prefix)
	return Lead{}
}

func TestLinkDockerfile(t *testing.T) {
	df := linkDockerfile(imageDockerfile)
	if df.from != 5 {
		t.Errorf("from = %d", df.from)
	}
	var lines []int
	for _, s := range df.steps {
		lines = append(lines, s.line)
	}
	if !slices.Equal(lines, []int{6, 8, 9}) {
		t.Errorf("steps at %v", lines)
	}
	for createdBy, want := range map[string]int{
		"RUN /bin/sh -c apk add --no-cache curl # buildkit":   6,
		"RUN |1 VERSION=2 /bin/sh -c apk add --no-cache curl": 6,
		"COPY cfg /root/.cfg # buildkit":                      8,
		"/bin/sh -c #(nop) ADD file:abc in / ":                5,
		"":                                                    5,
	} {
		if got, _ := df.lineFor(createdBy); got != want {
			t.Errorf("%q: line %d, want %d", createdBy, got, want)
		}
	}
}

// The reference is passed after "--", and nothing is pulled from a
// registry unless the operator allows it.
func TestScanImageArguments(t *testing.T) {
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	exe := "trivy"
	if runtime.GOOS == "windows" {
		exe += ".exe"
	}
	b, err := os.ReadFile(self)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, exe), b, 0o755); err != nil { //nolint:gosec // a test binary must be executable
		t.Fatal(err)
	}
	report, err := os.ReadFile(filepath.Join("testdata", "trivy-image.json"))
	if err != nil {
		t.Fatal(err)
	}
	call := filepath.Join(t.TempDir(), "call")
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	t.Setenv("SPACKLE_STUB_SCANNER", "1")
	t.Setenv("STUB_STDOUT", string(report))
	t.Setenv("STUB_EXIT", "0")
	t.Setenv("STUB_CALL_FILE", call)

	args := func() []string {
		raw, err := os.ReadFile(call)
		if err != nil {
			t.Fatal(err)
		}
		a, _, _ := strings.Cut(string(raw), "\n--env--\n")
		return strings.Split(strings.TrimSpace(a), "\n")
	}
	leads, note, err := ScanImage(context.Background(), ImageOptions{Ref: "spackle-imgtest:1"})
	if err != nil {
		t.Fatal(err)
	}
	got := args()
	if i := slices.Index(got, "--image-src"); i < 0 || got[i+1] != "docker,podman" {
		t.Errorf("args %v", got)
	}
	if got[len(got)-2] != "--" || got[len(got)-1] != "spackle-imgtest:1" {
		t.Errorf("the reference is not after --: %v", got)
	}
	if len(leads) != 5 || leads[0].Source != ImageSource || !strings.Contains(note, "local Docker or Podman store only") {
		t.Errorf("%d leads, note %q", len(leads), note)
	}

	if _, note, err = ScanImage(context.Background(), ImageOptions{Ref: "spackle-imgtest:1", AllowPull: true}); err != nil {
		t.Fatal(err)
	}
	if got := args(); !slices.Contains(got, "docker,podman,remote") || !strings.Contains(note, "--allow-pull") {
		t.Errorf("with pulls allowed: %v, note %q", got, note)
	}

	if _, _, err := ScanImage(context.Background(), ImageOptions{Ref: "-x"}); err == nil {
		t.Error("a reference that looks like a flag was run")
	}
	if _, _, err := ScanImage(context.Background(), ImageOptions{Ref: "app", Dockerfile: filepath.Join(t.TempDir(), "none")}); err == nil {
		t.Error("a missing Dockerfile was accepted")
	}
	empty := filepath.Join(t.TempDir(), "Dockerfile")
	if err := os.WriteFile(empty, []byte("# nothing\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := ScanImage(context.Background(), ImageOptions{Ref: "app", Dockerfile: empty}); err == nil || !strings.Contains(err.Error(), "no FROM") {
		t.Errorf("a Dockerfile without FROM: %v", err)
	}
}

// With Trivy and Docker installed, a locally built image is scanned and its
// base image packages are reported with fixed versions; an image that is
// not in the local store is not pulled.
func TestScanImageInstalled(t *testing.T) {
	if testing.Short() {
		t.Skip("builds a container image")
	}
	for _, bin := range []string{"trivy", "docker"} {
		if _, err := exec.LookPath(bin); err != nil {
			t.Skipf("%s is not installed", bin)
		}
	}
	if err := exec.Command("docker", "info").Run(); err != nil {
		t.Skip("Docker is not running")
	}
	dir := t.TempDir()
	df := filepath.Join(dir, "Dockerfile")
	if err := os.WriteFile(df, []byte("FROM alpine:3.18.0\nRUN echo built > /built\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	tag := "spackle-image-test:1"
	if out, err := exec.Command("docker", "build", "-q", "-t", tag, dir).CombinedOutput(); err != nil {
		t.Skipf("the test image could not be built: %v: %s", err, out)
	}
	t.Cleanup(func() { _ = exec.Command("docker", "image", "rm", "-f", tag).Run() })

	leads, _, err := ScanImage(context.Background(), ImageOptions{Ref: tag, Dockerfile: df})
	if err != nil {
		t.Fatal(err)
	}
	var fixed int
	for _, l := range leads {
		if l.Class == "vulnerable-dependency" && l.Line == 1 && strings.Contains(l.Fix, "or later") {
			fixed++
		}
	}
	if fixed == 0 {
		t.Fatalf("no base image vulnerability with a fixed version on the FROM line among %d leads", len(leads))
	}

	if _, _, err := ScanImage(context.Background(), ImageOptions{Ref: "spackle-not-built-anywhere:none"}); err == nil {
		t.Fatal("an image that is not in the local store was scanned")
	}
}
