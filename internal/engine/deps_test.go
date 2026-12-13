package engine

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/TMHSDigital/spackle/internal/config"
	"github.com/TMHSDigital/spackle/internal/llm"
	"github.com/TMHSDigital/spackle/internal/sandbox"
)

// installs records the dependency installs the gate runtime was asked for.
var gateInstalls struct {
	sync.Mutex
	by map[*gateRuntime][]sandbox.DepsSpec
	// fail makes InstallDeps of that runtime return an error.
	fail map[*gateRuntime]bool
}

// InstallDeps makes gateRuntime a sandbox.Installer. It installs nothing.
func (g *gateRuntime) InstallDeps(_ context.Context, spec sandbox.DepsSpec) (sandbox.Deps, error) {
	gateInstalls.Lock()
	defer gateInstalls.Unlock()
	if gateInstalls.by == nil {
		gateInstalls.by = map[*gateRuntime][]sandbox.DepsSpec{}
	}
	gateInstalls.by[g] = append(gateInstalls.by[g], spec)
	d := sandbox.Deps{
		Ecosystem: spec.Ecosystem, Volume: "spackle-deps-0123456789abcdef", Manifests: []string{"requirements.txt"},
		Allow: sandbox.DefaultRegistries, Transcript: "Successfully installed flask-3.0.3 token=sk-ant-api03-" + strings.Repeat("A", 90),
		ProxyLog: "TCP_TUNNEL/200 CONNECT pypi.org:443",
	}
	if gateInstalls.fail[g] {
		d.Transcript = "ERROR: No matching distribution found for nope"
		return d, errors.New("sandbox: the pip dependency install failed")
	}
	return d, nil
}

func installsOf(g *gateRuntime) []sandbox.DepsSpec {
	gateInstalls.Lock()
	defer gateInstalls.Unlock()
	return gateInstalls.by[g]
}

// depsOpts is a scan of a Python target with a requirements.txt, with
// installs on, whose prover prompts are collected in prompts.
func depsOpts(t *testing.T, rt *gateRuntime) (Options, *[]string) {
	t.Helper()
	o := withSuite(t, gateOpts(t, rt))
	o.Config.Sandbox.InstallDependencies = true
	fake := labProvider()
	var mu sync.Mutex
	prompts := &[]string{}
	inner := fake.Handler
	fake.Handler = func(req llm.Request, n int) (llm.Response, error) {
		if strings.Contains(req.System, "demonstrate one finding") {
			mu.Lock()
			*prompts = append(*prompts, req.Messages[0].Text)
			mu.Unlock()
		}
		return inner(req, n)
	}
	o.ProviderFactory = func(config.Model) (llm.Provider, error) { return llm.NewRedacting(fake), nil }
	return o, prompts
}

func TestScanInstallsDependenciesOnceAndMountsThem(t *testing.T) {
	rt := &gateRuntime{}
	o, prompts := depsOpts(t, rt)
	res, err := Run(context.Background(), o)
	if err != nil {
		t.Fatal(err)
	}
	installs := installsOf(rt)
	if len(installs) != 1 {
		t.Fatalf("installs = %+v, want one for the Python image", installs)
	}
	if in := installs[0]; in.Ecosystem != "pip" || in.Dir != o.Target || in.Image != o.Config.Sandbox.Images["python"] {
		t.Fatalf("install = %+v", in)
	}
	for _, spec := range rt.runs {
		if spec.Deps == nil || spec.Deps.Volume != "spackle-deps-0123456789abcdef" {
			t.Fatalf("a %s run did not get the installed dependencies: %+v", gateKind(spec), spec.Deps)
		}
		if spec.Profile.Network != "none" {
			t.Fatalf("a run with dependencies has network %q", spec.Profile.Network)
		}
	}
	if len(*prompts) == 0 || !strings.Contains((*prompts)[0], "declared dependencies (requirements.txt) are installed") {
		t.Fatalf("the prover was not told about the installed dependencies: %q", *prompts)
	}

	runs, _, _ := gateEvents(t, res.RunDir)
	if len(runs) == 0 || runs[0].Purpose != "dependency-install" || runs[0].FindingID != "" || runs[0].ExitCode != 0 {
		t.Fatalf("first sandbox event = %+v, want the run-level install", runs)
	}
	body, err := os.ReadFile(filepath.Join(res.RunDir, filepath.FromSlash(runs[0].OutputRef)))
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"ecosystem: pip", "status: installed", "Successfully installed flask-3.0.3", "CONNECT pypi.org:443"} {
		if !strings.Contains(string(body), want) {
			t.Errorf("install evidence lacks %q:\n%s", want, body)
		}
	}
	if strings.Contains(string(body), "sk-ant-api03-") {
		t.Errorf("install evidence was not redacted:\n%s", body)
	}
	if res.Run.Usage.SandboxRuns != 6 {
		t.Errorf("sandbox runs = %d, want 6: the install counts against the cap", res.Run.Usage.SandboxRuns)
	}
}

func TestScanWithoutInstallFlagInstallsNothing(t *testing.T) {
	rt := &gateRuntime{}
	o, prompts := depsOpts(t, rt)
	o.Config.Sandbox.InstallDependencies = false
	if _, err := Run(context.Background(), o); err != nil {
		t.Fatal(err)
	}
	if got := installsOf(rt); len(got) != 0 {
		t.Fatalf("installs = %+v with installs off", got)
	}
	for _, spec := range rt.runs {
		if spec.Deps != nil {
			t.Fatalf("a run got dependencies with installs off: %+v", spec)
		}
	}
	if len(*prompts) == 0 || strings.Contains((*prompts)[0], "dependencies") {
		t.Fatalf("prompts = %q", *prompts)
	}
}

func TestScanGoesOnWhenTheInstallFails(t *testing.T) {
	rt := &gateRuntime{}
	gateInstalls.Lock()
	if gateInstalls.fail == nil {
		gateInstalls.fail = map[*gateRuntime]bool{}
	}
	gateInstalls.fail[rt] = true
	gateInstalls.Unlock()
	o, _ := depsOpts(t, rt)
	res, err := Run(context.Background(), o)
	if err != nil {
		t.Fatal(err)
	}
	if len(installsOf(rt)) != 1 {
		t.Fatalf("a failed install was retried: %+v", installsOf(rt))
	}
	for _, spec := range rt.runs {
		if spec.Deps != nil {
			t.Fatalf("a run got a failed install: %+v", spec)
		}
	}
	f := onlyFinding(t, res)
	if f.Proof.Status == "" {
		t.Fatalf("the finding was not proved after the failed install: %+v", f.Proof)
	}
	runs, _, _ := gateEvents(t, res.RunDir)
	body, err := os.ReadFile(filepath.Join(res.RunDir, filepath.FromSlash(runs[0].OutputRef)))
	if err != nil {
		t.Fatal(err)
	}
	if runs[0].ExitCode != 1 || !strings.Contains(string(body), "status: failed") || !strings.Contains(string(body), "No matching distribution") {
		t.Fatalf("event %+v, evidence:\n%s", runs[0], body)
	}
}

func TestScanWithoutAManifestInstallsNothing(t *testing.T) {
	rt := &gateRuntime{}
	o := gateOpts(t, rt)
	o.Config.Sandbox.InstallDependencies = true
	if _, err := Run(context.Background(), o); err != nil {
		t.Fatal(err)
	}
	if got := installsOf(rt); len(got) != 0 {
		t.Fatalf("installs = %+v for a target with no requirements.txt", got)
	}
}
