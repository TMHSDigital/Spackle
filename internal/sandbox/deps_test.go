package sandbox

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// writeManifests makes a directory holding the given files.
func writeManifests(t *testing.T, files map[string]string) string {
	t.Helper()
	dir := t.TempDir()
	for name, body := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

// argAfter returns the value after the first flag in argv, or "".
func argAfter(argv []string, flag string) string {
	if i := slices.Index(argv, flag); i >= 0 && i+1 < len(argv) {
		return argv[i+1]
	}
	return ""
}

func TestHasManifest(t *testing.T) {
	dir := writeManifests(t, map[string]string{"requirements.txt": "flask\n", "package.json": "{}"})
	if !HasManifest(dir, "pip") {
		t.Error("requirements.txt is a pip manifest")
	}
	if HasManifest(dir, "npm") {
		t.Error("npm needs package-lock.json too: npm ci installs only from a lock file")
	}
	if HasManifest(dir, "go") || HasManifest(dir, "cargo") || HasManifest("", "pip") {
		t.Error("a missing manifest, an unknown ecosystem or no directory is not a manifest")
	}
}

func TestValidateRegistries(t *testing.T) {
	if err := ValidateRegistries(DefaultRegistries); err != nil {
		t.Fatalf("the defaults must be valid: %v", err)
	}
	for _, bad := range []string{
		"", "PyPI.org", "https://pypi.org", "pypi.org:443", "pypi.org/simple", "*.pypi.org",
		".pypi.org", "localhost", "pypi.org all", "pypi.org\nhttp_access allow all", "-pypi.org",
	} {
		if ValidateRegistries([]string{bad}) == nil {
			t.Errorf("registry %q was accepted", bad)
		}
	}
}

func TestDepsVolumeName(t *testing.T) {
	files := map[string]string{"requirements.txt": "flask==3.0.3\n"}
	base := depsVolumeName("sha256:a", "pip", DefaultRegistries, files)
	if !strings.HasPrefix(base, depsVolumePrefix) || !containerNameRe.MatchString(base) {
		t.Fatalf("volume name %q is not a plain name with the %q prefix", base, depsVolumePrefix)
	}
	if base != depsVolumeName("sha256:a", "pip", DefaultRegistries, map[string]string{"requirements.txt": "flask==3.0.3\n"}) {
		t.Error("the same install does not get the same volume")
	}
	for what, other := range map[string]string{
		"image":     depsVolumeName("sha256:b", "pip", DefaultRegistries, files),
		"manifest":  depsVolumeName("sha256:a", "pip", DefaultRegistries, map[string]string{"requirements.txt": "flask==3.0.4\n"}),
		"allowlist": depsVolumeName("sha256:a", "pip", []string{"pypi.org"}, files),
		"ecosystem": depsVolumeName("sha256:a", "npm", DefaultRegistries, files),
	} {
		if other == base {
			t.Errorf("a different %s reuses the volume", what)
		}
	}
	// Fields are length-prefixed, so moving bytes between two fields changes the key.
	if depsVolumeName("sha256:a", "pip", []string{"ab", "c"}, files) == depsVolumeName("sha256:a", "pip", []string{"a", "bc"}, files) {
		t.Error("two allowlists that concatenate to the same text share a volume")
	}
}

func TestProxyConfig(t *testing.T) {
	conf := proxyConfig([]string{"pypi.org", "files.pythonhosted.org"})
	for _, want := range []string{
		"acl allowed dstdomain -n pypi.org files.pythonhosted.org\n",
		"http_access deny !CONNECT\n",
		"http_access deny !tls_port\n",
		"http_access allow CONNECT allowed\n",
		"http_access deny all\n",
		"access_log stdio:/dev/stdout\n",
	} {
		if !strings.Contains(conf, want) {
			t.Errorf("the proxy configuration lacks %q:\n%s", want, conf)
		}
	}
	// Squid applies the first matching rule, so every deny has to come before the allow.
	if strings.Index(conf, "allow CONNECT") < strings.Index(conf, "deny !tls_port") ||
		strings.Index(conf, "allow CONNECT") > strings.Index(conf, "deny all") {
		t.Errorf("the rules are out of order:\n%s", conf)
	}
}

func TestProxyArgsHardened(t *testing.T) {
	argv := proxyArgs("spackle-proxy", "/conf")
	if _, digest, ok := strings.Cut(ProxyImage, "@sha256:"); !ok || len(digest) != 64 {
		t.Fatalf("the proxy image %q is not pinned by digest", ProxyImage)
	}
	for flag, want := range map[string]string{"--user": "65534:65534", "--cap-drop": "ALL", "--network": "bridge", "--entrypoint": "squid"} {
		if got := argAfter(argv, flag); got != want {
			t.Errorf("%s = %q, want %q in %q", flag, got, want, argv)
		}
	}
	for _, want := range []string{"--read-only", "--rm", "-d", ProxyImage, "type=bind,source=/conf,target=/etc/spackle-proxy,readonly"} {
		if !slices.Contains(argv, want) {
			t.Errorf("the proxy run lacks %q: %q", want, argv)
		}
	}
}

func TestDepsInstallArgs(t *testing.T) {
	spec := DepsSpec{Image: "python:3.13-slim", Ecosystem: "pip"}
	p := Profile{}.WithDefaults()
	argv := depsInstallArgs(spec, p, "spackle-net", "spackle-proxy", "/stage", "spackle-deps-abc", "spackle-install")
	for flag, want := range map[string]string{"--user": "65534:65534", "--cap-drop": "ALL", "--network": "spackle-net"} {
		if got := argAfter(argv, flag); got != want {
			t.Errorf("%s = %q, want %q in %q", flag, got, want, argv)
		}
	}
	for _, want := range []string{
		"--read-only",
		"HTTPS_PROXY=http://spackle-proxy:3128",
		"npm_config_https_proxy=http://spackle-proxy:3128",
		"type=bind,source=/stage,target=/spackle-in,readonly",
		"type=volume,source=spackle-deps-abc,target=/spackle-deps",
	} {
		if !slices.Contains(argv, want) {
			t.Errorf("the install run lacks %q: %q", want, argv)
		}
	}
	// The ecosystem is the last positional parameter of a constant script.
	if argv[len(argv)-1] != "pip" || argv[len(argv)-3] != depsInstallScript {
		t.Errorf("the install does not end in the constant script and the ecosystem: %q", argv[len(argv)-4:])
	}
	for _, want := range []string{"--only-binary=:all:", "--ignore-scripts", "npm ci", "go mod download", "touch \"$d/" + depsSentinel} {
		if !strings.Contains(depsInstallScript, want) {
			t.Errorf("the install script lacks %q", want)
		}
	}
}

func TestDepsPrepArgs(t *testing.T) {
	argv := depsPrepArgs("python:3.13-slim", "spackle-deps-abc", "spackle-prep")
	if argAfter(argv, "--network") != "none" || argAfter(argv, "--cap-drop") != "ALL" || argAfter(argv, "--user") != "0:0" {
		t.Errorf("the prep run must be root with no capabilities and no network: %q", argv)
	}
	if argv[len(argv)-1] != depsPrepScript {
		t.Errorf("the prep run does not end in the constant script: %q", argv)
	}
}

func TestBuildArgsMountsDepsReadOnly(t *testing.T) {
	for eco, env := range map[string]string{
		"pip": "PYTHONPATH=/spackle-deps/python",
		"npm": "NODE_PATH=/spackle-deps/node/node_modules",
		"go":  "GOMODCACHE=/spackle-deps/gomod",
	} {
		spec := Spec{Image: testImage, Cmd: []string{"true"}, Deps: &Deps{Ecosystem: eco, Volume: "spackle-deps-abc"}}
		argv, err := BuildArgs(spec, "", "spackle-x")
		if err != nil {
			t.Fatal(err)
		}
		if !slices.Contains(argv, "type=volume,source=spackle-deps-abc,target=/spackle-deps,readonly") {
			t.Errorf("%s: the install is not mounted read-only: %q", eco, argv)
		}
		if !slices.Contains(argv, env) {
			t.Errorf("%s: the run lacks %s: %q", eco, env, argv)
		}
		if argAfter(argv, "--network") != "none" {
			t.Errorf("%s: a proof run with dependencies must still have no network: %q", eco, argv)
		}
		name, _, _ := strings.Cut(env, "=")
		spec.Env = map[string]string{name: "/elsewhere"}
		if _, err := BuildArgs(spec, "", "spackle-x"); err == nil {
			t.Errorf("%s: a caller could override %s", eco, name)
		}
	}
	for _, d := range []Deps{
		{Ecosystem: "pip", Volume: "other-volume"},
		{Ecosystem: "pip", Volume: "spackle-deps-a,target=/x"},
		{Ecosystem: "cargo", Volume: "spackle-deps-abc"},
	} {
		if _, err := BuildArgs(Spec{Image: testImage, Cmd: []string{"true"}, Deps: &d}, "", "spackle-x"); err == nil {
			t.Errorf("Deps %+v was accepted", d)
		}
	}
	if !strings.Contains(bootstrap, "ln -s /spackle-deps/node/node_modules node_modules") {
		t.Error("the bootstrap does not link installed node_modules into the run directory")
	}
}

// resetDepsMemo forgets the installs this process remembers, so a test that
// expects a fresh install gets one on every run, including repeats with -count.
func resetDepsMemo(t *testing.T) {
	t.Helper()
	depsMemo.Lock()
	depsMemo.m = map[string]*depsEntry{}
	depsMemo.Unlock()
}

func TestInstallDepsFake(t *testing.T) {
	resetDepsMemo(t)
	rt, log := fakeRuntime(t)
	dir := writeManifests(t, map[string]string{"requirements.txt": "flask==3.0.3 # " + t.Name() + "\n"})
	spec := DepsSpec{Image: testImage, Ecosystem: "pip", Dir: dir}
	d, err := rt.InstallDeps(context.Background(), spec)
	if err != nil {
		t.Fatal(err)
	}
	if d.Cached || !strings.Contains(d.Transcript, "Successfully installed") || !strings.Contains(d.ProxyLog, "TCP_TUNNEL") {
		t.Errorf("install = %+v; want a fresh install with its transcript and proxy log", d)
	}
	if !strings.HasPrefix(d.Volume, depsVolumePrefix) || !slices.Equal(d.Allow, DefaultRegistries) {
		t.Errorf("volume %q, allow %q", d.Volume, d.Allow)
	}
	calls := readLog(t, log)
	netCreate := callsWith(calls, "network create --internal")
	if len(netCreate) != 1 {
		t.Fatalf("network create calls = %q", callsWith(calls, "network"))
	}
	netName := netCreate[0][strings.LastIndex(netCreate[0], " ")+1:]
	if len(callsWith(calls, "network rm "+netName)) != 1 {
		t.Errorf("the install network was not removed: %q", callsWith(calls, "network"))
	}
	if len(callsWith(calls, "network connect "+netName+" ")) != 1 {
		t.Errorf("the proxy was not attached to the install network: %q", callsWith(calls, "network"))
	}
	proxyRun := callsWith(calls, "run -d")
	if len(proxyRun) != 1 {
		t.Fatalf("proxy runs = %q", proxyRun)
	}
	proxy := argAfter(strings.Fields(proxyRun[0]), "--name")
	if len(callsWith(calls, "rm -f "+proxy)) == 0 {
		t.Errorf("the proxy container %s was not removed", proxy)
	}
	if !slices.ContainsFunc(calls, func(c string) bool {
		return strings.HasPrefix(c, "run --rm") && strings.Contains(c, "--network "+netName) && strings.Contains(c, "HTTPS_PROXY=http://"+proxy+":3128")
	}) {
		t.Errorf("no install run on the internal network through the proxy: %q", callsWith(calls, "run"))
	}

	// The same install again in this process is reused without any container.
	before := len(readLog(t, log))
	again, err := rt.InstallDeps(context.Background(), spec)
	if err != nil || !again.Cached || again.Volume != d.Volume {
		t.Fatalf("second install = %+v, %v; want the cached volume", again, err)
	}
	if got := readLog(t, log)[before:]; len(callsWith(got, "run")) != 0 {
		t.Errorf("a cached install started containers: %q", got)
	}
}

func TestInstallDepsFakeReusesCompleteVolume(t *testing.T) {
	rt, log := fakeRuntime(t)
	t.Setenv("FAKE_DEPS_PREP", "0")
	dir := writeManifests(t, map[string]string{"requirements.txt": "flask # " + t.Name() + "\n"})
	d, err := rt.InstallDeps(context.Background(), DepsSpec{Image: testImage, Ecosystem: "pip", Dir: dir})
	if err != nil || !d.Cached {
		t.Fatalf("install = %+v, %v; want the complete volume reused", d, err)
	}
	calls := readLog(t, log)
	if len(callsWith(calls, "network")) != 0 || len(callsWith(calls, "run -d")) != 0 {
		t.Errorf("a complete volume still started a proxy or a network: %q", calls)
	}
}

func TestInstallDepsFakeFailureRemovesVolume(t *testing.T) {
	rt, log := fakeRuntime(t)
	t.Setenv("FAKE_INSTALL_EXIT", "1")
	dir := writeManifests(t, map[string]string{"requirements.txt": "nope # " + t.Name() + "\n"})
	d, err := rt.InstallDeps(context.Background(), DepsSpec{Image: testImage, Ecosystem: "pip", Dir: dir})
	if err == nil {
		t.Fatal("a failed install was reported as complete")
	}
	if !strings.Contains(d.Transcript, "Successfully installed") {
		t.Errorf("the failed install's transcript was dropped: %+v", d)
	}
	calls := readLog(t, log)
	if len(callsWith(calls, "volume rm -f "+d.Volume)) == 0 {
		t.Errorf("the half-written volume %s was kept: %q", d.Volume, callsWith(calls, "volume"))
	}
	if len(callsWith(calls, "network rm ")) != 1 {
		t.Errorf("the install network was not removed after the failure: %q", callsWith(calls, "network"))
	}
}

func TestInstallDepsRefusesBadSpecs(t *testing.T) {
	rt, _ := fakeRuntime(t)
	dir := writeManifests(t, map[string]string{"requirements.txt": "flask\n", "package.json": "{}"})
	for name, spec := range map[string]DepsSpec{
		"unknown ecosystem": {Image: testImage, Ecosystem: "cargo", Dir: dir},
		"missing lock file": {Image: testImage, Ecosystem: "npm", Dir: dir},
		"bad registry":      {Image: testImage, Ecosystem: "pip", Dir: dir, Allow: []string{"pypi.org\nhttp_access allow all"}},
		"bad image":         {Image: "-x", Ecosystem: "pip", Dir: dir},
	} {
		if _, err := rt.InstallDeps(context.Background(), spec); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}
