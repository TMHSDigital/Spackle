package sandbox

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const depsTestImage = "python:3.13-slim"

// depsRuntime is integrationRuntime for the dependency tests: a real CLI
// runtime with the Python image present and a longer deadline, because an
// install downloads packages.
func depsRuntime(t *testing.T) (*cliRuntime, context.Context) {
	t.Helper()
	rt, _ := integrationRuntime(t, serial)
	cli, ok := rt.(*cliRuntime)
	if !ok {
		t.Fatalf("runtime %T is not the CLI runtime", rt)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Minute)
	t.Cleanup(cancel)
	if !cli.ImagePresent(ctx, depsTestImage) {
		if err := cli.Pull(ctx, depsTestImage); err != nil {
			if os.Getenv("SPACKLE_REQUIRE_RUNTIME") == "1" {
				t.Fatalf("pull %s: %v", depsTestImage, err)
			}
			t.Skipf("could not pull %s: %v", depsTestImage, err)
		}
	}
	return cli, ctx
}

// egressProbe tries three connections from a container on the install
// network and prints one line per attempt: through the proxy to an allowed
// registry, through the proxy to a host that is not allowed, and straight
// to a public address without the proxy.
const egressProbe = `
import socket, urllib.request
def attempt(label, fn):
    try:
        fn()
        print(label, "ok")
    except Exception as e:
        print(label, "refused", type(e).__name__, e)
proxy = urllib.request.build_opener(urllib.request.ProxyHandler({"https": PROXY}))
def allowed():
    # The registry is slow through the proxy now and then on CI runners
    # (#415): one retry with a longer timeout. The refusals get none.
    for t in (20, 60):
        try:
            return proxy.open("https://pypi.org/simple/flask/", timeout=t).read(100)
        except Exception as e:
            last = e
            print("allowed retry after", type(e).__name__, e)
    raise last
attempt("allowed", allowed)
attempt("other-host", lambda: proxy.open("https://example.com/", timeout=20).read(100))
attempt("direct", lambda: socket.create_connection(("1.1.1.1", 443), timeout=5).close())
`

// installDepsRetry runs an install, and runs it once more, with a new
// proxy and network, when the first failed only because the registry timed
// out through the proxy (#415). Any other failure is returned as it is.
func installDepsRetry(ctx context.Context, t *testing.T, rt *cliRuntime, spec DepsSpec) (Deps, error) {
	t.Helper()
	d, err := rt.InstallDeps(ctx, spec)
	if err != nil && registryFlake(d.Transcript) {
		t.Logf("the install timed out reaching the registry; retrying once:\n%s\nproxy log:\n%s", d.Transcript, d.ProxyLog)
		d, err = rt.InstallDeps(ctx, spec)
	}
	return d, err
}

// TestIntegrationDepsEgressAllowsOnlyTheRegistries checks the network an
// install runs on: an allowed registry is reachable through the proxy, any
// other host is refused by the proxy, and nothing gets out without it.
func TestIntegrationDepsEgressAllowsOnlyTheRegistries(t *testing.T) {
	rt, ctx := depsRuntime(t)
	e, stop, err := rt.startEgress(ctx, DefaultRegistries)
	t.Cleanup(func() { stop() })
	if err != nil {
		t.Fatal(err)
	}
	name, err := containerName()
	if err != nil {
		t.Fatal(err)
	}
	args := []string{"run", "--rm", "--name", name, "--network", e.network}
	args = append(args, hardening(Profile{}.WithDefaults(), "65534:65534")...)
	args = append(args, "--label", "spackle.sandbox=1", depsTestImage, "python3", "-c",
		strings.Replace(egressProbe, "PROXY", `"`+e.proxyURL()+`"`, 1))
	out, err := runCLI(ctx, 2*time.Minute, rt.cli, args...)
	if err != nil {
		t.Fatalf("probe: %v\n%s", err, out)
	}
	t.Logf("probe output:\n%s", out)
	for _, want := range []string{"allowed ok", "other-host refused", "direct refused"} {
		if !strings.Contains(out, want) {
			t.Errorf("the probe did not report %q:\n%s", want, out)
		}
	}
	log := stop()
	if !strings.Contains(log, "CONNECT pypi.org:443") || !strings.Contains(log, "TCP_DENIED") {
		t.Errorf("the proxy log does not show the allowed and the denied request:\n%s", log)
	}
}

// TestIntegrationInstallDepsPip installs a real requirements.txt and checks
// that a run with no network imports the package from the read-only
// volume, and that the second install reuses the volume.
func TestIntegrationInstallDepsPip(t *testing.T) {
	rt, ctx := depsRuntime(t)
	dir := t.TempDir()
	// The comment makes the cache key unique to this test run, so the
	// install really happens.
	req := "flask==3.0.3\n# " + t.Name() + " " + time.Now().Format(time.RFC3339Nano) + "\n"
	if err := os.WriteFile(filepath.Join(dir, "requirements.txt"), []byte(req), 0o644); err != nil {
		t.Fatal(err)
	}
	spec := DepsSpec{Image: depsTestImage, Ecosystem: "pip", Dir: dir}
	d, err := installDepsRetry(ctx, t, rt, spec)
	t.Cleanup(func() {
		_, _ = runCLI(context.Background(), probeTimeout, rt.cli, "volume", "rm", "-f", d.Volume)
	})
	if err != nil {
		t.Fatalf("install: %v\n%s", err, d.Transcript)
	}
	if d.Cached || !strings.Contains(d.Transcript, "Successfully installed") || !strings.Contains(d.ProxyLog, "files.pythonhosted.org:443") {
		t.Fatalf("install = cached %v\ntranscript:\n%s\nproxy log:\n%s", d.Cached, d.Transcript, d.ProxyLog)
	}

	res, err := rt.Run(ctx, Spec{
		Image: depsTestImage, SourceDir: dir, Deps: &d,
		Cmd: []string{"python3", "-c", "import flask, os; print('flask', flask.Flask.__name__); open('/spackle-deps/x', 'w')"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(res.Stdout, "flask Flask") {
		t.Fatalf("flask was not importable: exit %d\n%s\n%s", res.ExitCode, res.Stdout, res.Stderr)
	}
	if res.ExitCode == 0 || !strings.Contains(res.Stderr, "Read-only file system") {
		t.Fatalf("a run could write to the dependency volume: exit %d\n%s", res.ExitCode, res.Stderr)
	}
	if !strings.Contains(res.Isolation, "network none") || !strings.Contains(res.Isolation, "mounted read-only") {
		t.Fatalf("isolation = %q", res.Isolation)
	}

	// A new process would find the complete volume; forget this one's memo
	// to check that path.
	depsMemo.Lock()
	delete(depsMemo.m, d.Volume)
	depsMemo.Unlock()
	again, err := rt.InstallDeps(ctx, spec)
	if err != nil || !again.Cached || again.Volume != d.Volume {
		t.Fatalf("second install = %+v, %v; want the complete volume reused", again, err)
	}
}

// TestIntegrationInstallDepsFailureLeavesNothing checks that an install
// that fails (a package that does not exist) removes its volume, the
// proxy and the network.
func TestIntegrationInstallDepsFailureLeavesNothing(t *testing.T) {
	rt, ctx := depsRuntime(t)
	dir := t.TempDir()
	req := "spackle-no-such-package-" + time.Now().Format("150405") + "==0.0.1\n"
	if err := os.WriteFile(filepath.Join(dir, "requirements.txt"), []byte(req), 0o644); err != nil {
		t.Fatal(err)
	}
	d, err := rt.InstallDeps(ctx, DepsSpec{Image: depsTestImage, Ecosystem: "pip", Dir: dir})
	if err == nil {
		t.Fatal("an install of a package that does not exist succeeded")
	}
	if !strings.Contains(d.Transcript, "No matching distribution") {
		t.Errorf("transcript:\n%s", d.Transcript)
	}
	if _, err := runCLI(ctx, probeTimeout, rt.cli, "volume", "inspect", d.Volume); err == nil {
		t.Errorf("the volume %s of the failed install was kept", d.Volume)
	}
	// The install's own command line names its network and its proxy.
	network := argAfter(d.Argv, "--network")
	proxy := ""
	for _, a := range d.Argv {
		if v, ok := strings.CutPrefix(a, "HTTPS_PROXY=http://"); ok {
			proxy, _, _ = strings.Cut(v, ":")
		}
	}
	if network == "" || proxy == "" {
		t.Fatalf("no network or proxy in the install command %q", d.Argv)
	}
	if _, err := runCLI(ctx, probeTimeout, rt.cli, "network", "inspect", network); err == nil {
		t.Errorf("the install network %s was left behind", network)
	}
	if _, err := runCLI(ctx, probeTimeout, rt.cli, "container", "inspect", proxy); err == nil {
		t.Errorf("the proxy container %s was left behind", proxy)
	}
}
