package sandbox

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Dependency installation (#220). A proof that imports a package the target depends on fails
// in a bare image, and the proof run has no network. Spackle installs the target's declared
// dependencies once, in a separate container that can reach only an allowlist of package
// registries through a proxy container, into a volume. Proof runs then mount that volume
// read-only and stay on --network none.
//
// Spackle starts no listener of its own: the proxy is Squid in a container on an internal
// network (no route out) that the install container shares. The proxy alone is also on the
// runtime's default network, so the only way out of the install container is a CONNECT to
// port 443 of an allowed host.

const (
	// depsMount is where the dependency volume is mounted: writable in the install run,
	// read-only in every proof run.
	depsMount = "/spackle-deps"
	// depsVolumePrefix starts the name of every dependency volume.
	depsVolumePrefix = "spackle-deps-"
	// depsLabel marks the volumes so an operator can list and remove them.
	depsLabel = "spackle.purpose=dependencies"
	// depsRecipe is part of the cache key. Change it whenever the install script, the
	// install environment or the layout of the volume changes.
	depsRecipe = "1"
	// depsSentinel is written last by a successful install. A volume without it is
	// incomplete and is never mounted into a proof run.
	depsSentinel = ".spackle-complete"
	// depsInstallTimeout bounds one install run, downloads included.
	depsInstallTimeout = 10 * time.Minute
	// proxyReadyTimeout bounds how long the proxy may take to start listening.
	proxyReadyTimeout = 30 * time.Second
	proxyPort         = "3128"
	proxyConfMount    = "/etc/spackle-proxy"
	// proxyReadyLine is what Squid logs once it accepts connections.
	proxyReadyLine = "Accepting HTTP Socket connections"

	// Exit codes of depsPrepScript.
	prepComplete = 0
	prepReady    = 3
	prepDirty    = 4
)

// ProxyImage is the egress proxy: Squid 6.13 from Canonical's ubuntu/squid, pinned by digest
// so a moved tag can never change what filters the install's network access.
const ProxyImage = "ubuntu/squid@sha256:6a097f68bae708cedbabd6188d68c7e2e7a38cedd05a176e1cc0ba29e3bbe029"

// DefaultRegistries are the hosts an install may reach when the configuration names none:
// the Python, npm and Go module registries.
var DefaultRegistries = []string{
	"pypi.org",
	"files.pythonhosted.org",
	"registry.npmjs.org",
	"proxy.golang.org",
	"sum.golang.org",
}

// Ecosystems a dependency install supports, and the manifest files each needs. Every file is
// required and is read from the directory the install is for. Nothing else of the target
// reaches the install container.
var ecosystemManifests = map[string][]string{
	"pip": {"requirements.txt"},
	"npm": {"package.json", "package-lock.json"},
	"go":  {"go.mod", "go.sum"},
}

// maxManifestBytes bounds one manifest file. A real lock file is far smaller.
const maxManifestBytes = 8 << 20

// depsInstallScript is the only shell text an install runs. It is a constant: the ecosystem
// arrives as a positional parameter and is matched against fixed names, and every path is
// fixed. pip installs wheels only, so no package's setup.py runs, and verifies hashes when
// the requirements carry them. npm runs no install scripts. go mod download runs no code.
const depsInstallScript = `exec 2>&1; set -e; d=` + depsMount + `; case "$1" in ` +
	`pip) py=python3; command -v python3 >/dev/null 2>&1 || py=python; ` +
	`"$py" -m pip install --no-cache-dir --no-input --disable-pip-version-check --only-binary=:all: ` +
	`--target "$d/python" -r /spackle-in/requirements.txt ;; ` +
	`npm) mkdir -p "$d/node" && cp /spackle-in/package.json /spackle-in/package-lock.json "$d/node/" && cd "$d/node" && ` +
	`npm ci --ignore-scripts --no-audit --no-fund ;; ` +
	`go) mkdir -p /tmp/mod && cp /spackle-in/go.mod /spackle-in/go.sum /tmp/mod/ && cd /tmp/mod && ` +
	`GOMODCACHE="$d/gomod" go mod download ;; ` +
	`*) echo "spackle-install: unknown ecosystem" >&2; exit 2 ;; ` +
	`esac; touch "$d/` + depsSentinel + `"`

// depsPrepScript runs as root with no capabilities and no network, before an install. It
// reports whether the volume already holds a complete install, and otherwise opens the empty
// volume to the unprivileged user the install runs as. Root needs no capability to change
// the mode of a directory it owns.
const depsPrepScript = `d=` + depsMount + `; if [ -f "$d/` + depsSentinel + `" ]; then exit 0; fi; ` +
	`if [ -n "$(ls -A "$d")" ]; then exit 4; fi; chmod 0777 "$d" && exit 3; exit 5`

var registryHostRe = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$`)

// Installer is a runtime that can install a target's dependencies for proof runs. The
// container CLI runtime implements it.
type Installer interface {
	InstallDeps(ctx context.Context, spec DepsSpec) (Deps, error)
}

// DepsSpec is one dependency install.
type DepsSpec struct {
	// Image is the image the proofs run in, so installed packages match its interpreter.
	Image string
	// Ecosystem is "pip", "npm" or "go".
	Ecosystem string
	// Dir is the host directory holding the manifest files.
	Dir string
	// Allow lists the registry hosts the install may reach. Empty means DefaultRegistries.
	Allow []string
	// Profile gives the memory, CPU and process limits. Its network and timeout are not
	// used: an install always has the proxy and depsInstallTimeout.
	Profile Profile
}

// Deps is a completed install that proof runs can mount.
type Deps struct {
	Ecosystem string
	// Volume holds the installed packages and the completion sentinel.
	Volume string
	// Manifests names the files the install read.
	Manifests []string
	// Cached reports that an earlier install was reused and nothing was downloaded.
	Cached bool
	// Transcript is the install's output, ProxyLog the proxy's access log. Both are empty
	// for a cached install.
	Transcript string
	ProxyLog   string
	// Allow is the registry allowlist the install ran with.
	Allow []string
	// Argv is the install run's command line, for the evidence record.
	Argv []string
}

// Ecosystems lists the supported ecosystems in a stable order.
func Ecosystems() []string {
	out := make([]string, 0, len(ecosystemManifests))
	for e := range ecosystemManifests {
		out = append(out, e)
	}
	slices.Sort(out)
	return out
}

// HasManifest reports whether dir holds every manifest file the ecosystem needs.
func HasManifest(dir, ecosystem string) bool {
	files, ok := ecosystemManifests[ecosystem]
	if !ok || dir == "" {
		return false
	}
	for _, f := range files {
		info, err := os.Stat(filepath.Join(dir, f))
		if err != nil || !info.Mode().IsRegular() {
			return false
		}
	}
	return true
}

// ValidateRegistries checks an allowlist before it is written into the proxy configuration:
// plain lower-case host names only, so no entry can widen the rule or inject a directive.
func ValidateRegistries(hosts []string) error {
	for _, h := range hosts {
		if !registryHostRe.MatchString(h) || len(h) > 253 {
			return fmt.Errorf("sandbox: registry host %q is not a plain lower-case host name. List registries as names such as \"pypi.org\", without a scheme, port, path or wildcard", h)
		}
	}
	return nil
}

func (s DepsSpec) allow() []string {
	if len(s.Allow) == 0 {
		return slices.Clone(DefaultRegistries)
	}
	out := slices.Clone(s.Allow)
	slices.Sort(out)
	return slices.Compact(out)
}

// readManifests validates the spec and reads its manifest files.
func readManifests(s DepsSpec) (map[string]string, error) {
	if err := validateImage(s.Image); err != nil {
		return nil, err
	}
	names, ok := ecosystemManifests[s.Ecosystem]
	if !ok {
		return nil, fmt.Errorf("sandbox: dependency ecosystem %q is not supported. Use one of %s", s.Ecosystem, strings.Join(Ecosystems(), ", "))
	}
	if err := ValidateRegistries(s.allow()); err != nil {
		return nil, err
	}
	files := make(map[string]string, len(names))
	for _, n := range names {
		p := filepath.Join(s.Dir, n)
		info, err := os.Lstat(p)
		if err != nil {
			return nil, fmt.Errorf("sandbox: cannot read %s for the %s dependency install: %w. The install needs %s", n, s.Ecosystem, err, strings.Join(names, " and "))
		}
		if !info.Mode().IsRegular() {
			return nil, fmt.Errorf("sandbox: %s is not a regular file, so it is not read for the dependency install", p)
		}
		if info.Size() > maxManifestBytes {
			return nil, fmt.Errorf("sandbox: %s is %d bytes, above the %d byte limit for a manifest", p, info.Size(), maxManifestBytes)
		}
		b, err := os.ReadFile(p) //nolint:gosec // G304: a manifest of the scanned target, read as data and staged read-only
		if err != nil {
			return nil, fmt.Errorf("sandbox: cannot read %s: %w", p, err)
		}
		files[n] = string(b)
	}
	return files, nil
}

// depsVolumeName derives the volume from everything that decides what an install writes: the
// image's content id, the ecosystem, the allowlist, the recipe and every manifest file. A
// changed lock file or a new image never reuses an old install.
func depsVolumeName(imageID, ecosystem string, allow []string, files map[string]string) string {
	h := sha256.New()
	field := func(s string) {
		h.Write([]byte(strconv.Itoa(len(s))))
		h.Write([]byte{':'})
		h.Write([]byte(s))
	}
	field(depsRecipe)
	field(imageID)
	field(ecosystem)
	for _, a := range allow {
		field(a)
	}
	names := make([]string, 0, len(files))
	for n := range files {
		names = append(names, n)
	}
	slices.Sort(names)
	for _, n := range names {
		field(n)
		field(files[n])
	}
	return depsVolumePrefix + hex.EncodeToString(h.Sum(nil)[:12])
}

// proxyConfig is the Squid configuration: CONNECT to port 443 of an allowed host and nothing
// else, no cache, the access log on stdout. -n makes dstdomain match the name the client
// asked for and never a reverse lookup of an address.
func proxyConfig(allow []string) string {
	var b strings.Builder
	b.WriteString("http_port " + proxyPort + "\n")
	b.WriteString("acl allowed dstdomain -n " + strings.Join(allow, " ") + "\n")
	b.WriteString("acl tls_port port 443\n")
	b.WriteString("acl CONNECT method CONNECT\n")
	b.WriteString("http_access deny !CONNECT\n")
	b.WriteString("http_access deny !tls_port\n")
	b.WriteString("http_access allow CONNECT allowed\n")
	b.WriteString("http_access deny all\n")
	b.WriteString("cache deny all\n")
	b.WriteString("pid_filename none\n")
	b.WriteString("pinger_enable off\n")
	b.WriteString("access_log stdio:/dev/stdout\n")
	b.WriteString("cache_log stdio:/dev/stderr\n")
	b.WriteString("coredump_dir /tmp\n")
	b.WriteString("shutdown_lifetime 1 seconds\n")
	return b.String()
}

// hardening is the isolation every install-side container shares with an ordinary run.
func hardening(p Profile, user string) []string {
	memory := strconv.Itoa(p.MemoryMB) + "m"
	return []string{
		"--cap-drop", "ALL",
		"--security-opt", "no-new-privileges",
		"--read-only",
		"--pids-limit", strconv.Itoa(p.PIDs),
		"--memory", memory,
		"--memory-swap", memory,
		"--cpus", formatCPUs(p.CPUs),
		"--user", user,
	}
}

// proxyArgs starts the proxy detached on the default network. It is connected to the
// install's internal network afterwards.
func proxyArgs(name, confDir string) []string {
	args := []string{"run", "-d", "--rm", "--name", name, "--network", "bridge"}
	args = append(args, hardening(Profile{MemoryMB: 256, CPUs: 1, PIDs: 64}, "65534:65534")...)
	for _, dir := range []string{"/tmp", "/var/run", "/var/spool/squid", "/var/log/squid"} {
		args = append(args, "--tmpfs", dir+":rw,nosuid,size=64m,mode=1777")
	}
	return append(args,
		"--mount", "type=bind,source="+confDir+",target="+proxyConfMount+",readonly",
		"--label", "spackle.sandbox=1",
		"--entrypoint", "squid",
		ProxyImage, "-N", "-f", proxyConfMount+"/squid.conf")
}

// depsPrepArgs checks and opens the volume. It runs in the proof image, as root, with no
// capabilities and no network.
func depsPrepArgs(image, volume, name string) []string {
	args := []string{"run", "--rm", "--name", name, "--network", networkNone}
	args = append(args, hardening(Profile{MemoryMB: 128, CPUs: 1, PIDs: 32}, "0:0")...)
	return append(args,
		"--mount", "type=volume,source="+volume+",target="+depsMount,
		"--label", "spackle.sandbox=1", "--stop-timeout", "2",
		image, "sh", "-c", depsPrepScript)
}

// depsInstallArgs is the install run: the proof image, the unprivileged user, the internal
// network only, the manifests read-only and the volume writable.
func depsInstallArgs(spec DepsSpec, p Profile, network, proxy, stage, volume, name string) []string {
	proxyURL := egress{proxy: proxy}.proxyURL()
	args := []string{"run", "--rm", "--name", name, "--network", network}
	args = append(args, hardening(p, "65534:65534")...)
	args = append(args,
		"--tmpfs", "/tmp:rw,exec,nosuid,size=1g,mode=1777",
		"--workdir", "/tmp")
	for _, kv := range [][2]string{
		{"HOME", "/tmp/home"},
		{"HTTPS_PROXY", proxyURL},
		{"HTTP_PROXY", proxyURL},
		{"https_proxy", proxyURL},
		{"http_proxy", proxyURL},
		{"npm_config_https_proxy", proxyURL},
		{"npm_config_proxy", proxyURL},
		{"npm_config_cache", "/tmp/npm-cache"},
		{"npm_config_update_notifier", "false"},
		{"PIP_DISABLE_PIP_VERSION_CHECK", "1"},
		{"GOPATH", "/tmp/gopath"},
		{"GOTOOLCHAIN", "local"},
		{"GOFLAGS", "-mod=mod"},
	} {
		args = append(args, "-e", kv[0]+"="+kv[1])
	}
	return append(args,
		"--mount", "type=bind,source="+stage+",target=/spackle-in,readonly",
		"--mount", "type=volume,source="+volume+",target="+depsMount,
		"--label", "spackle.sandbox=1", "--stop-timeout", "2",
		spec.Image, "sh", "-c", depsInstallScript, "sh", spec.Ecosystem)
}

// depsEntry is the outcome of one install in this process, by volume.
type depsEntry struct {
	mu   sync.Mutex
	done bool
}

var depsMemo = struct {
	sync.Mutex
	m map[string]*depsEntry
}{m: map[string]*depsEntry{}}

// InstallDeps installs the dependencies a manifest declares into a volume and returns it for
// proof runs to mount, or reuses a complete earlier install of the same manifest, image and
// allowlist. A failed install leaves no volume behind.
func (r *cliRuntime) InstallDeps(ctx context.Context, spec DepsSpec) (Deps, error) {
	files, err := readManifests(spec)
	if err != nil {
		return Deps{}, err
	}
	allow := spec.allow()
	p := spec.Profile.WithDefaults()
	p.Network = networkNone
	if err := p.Validate(); err != nil {
		return Deps{}, err
	}
	if !r.ImagePresent(ctx, spec.Image) {
		return Deps{}, fmt.Errorf("sandbox: image %q is not available to %s, so dependencies cannot be installed for it. Pull it with `%s pull %s`", spec.Image, r.name, r.name, spec.Image)
	}
	id, err := runCLI(ctx, probeTimeout, r.cli, "image", "inspect", "--format", "{{.Id}}", spec.Image)
	if err != nil {
		return Deps{}, fmt.Errorf("sandbox: %s could not inspect image %q: %w", r.name, spec.Image, err)
	}
	if strings.TrimSpace(id) == "" {
		return Deps{}, fmt.Errorf("sandbox: %s reported no id for image %q", r.name, spec.Image)
	}
	volume := depsVolumeName(strings.TrimSpace(id), spec.Ecosystem, allow, files)
	out := Deps{Ecosystem: spec.Ecosystem, Volume: volume, Allow: allow, Manifests: ecosystemManifests[spec.Ecosystem]}

	depsMemo.Lock()
	e := depsMemo.m[volume]
	if e == nil {
		e = &depsEntry{}
		depsMemo.m[volume] = e
	}
	depsMemo.Unlock()
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.done {
		out.Cached = true
		return out, nil
	}

	state, err := r.prepDeps(ctx, spec.Image, volume)
	if err != nil {
		return Deps{}, err
	}
	if state == prepComplete {
		e.done = true
		out.Cached = true
		return out, nil
	}
	if err := r.installDeps(ctx, spec, p, allow, files, volume, &out); err != nil {
		_, _ = runCLI(context.WithoutCancel(ctx), reapCallTimeout, r.cli, "volume", "rm", "-f", volume)
		return out, err
	}
	e.done = true
	return out, nil
}

// prepDeps creates the volume if needed and reports prepComplete or prepReady. A volume left
// half-written by an earlier install is removed and created again.
func (r *cliRuntime) prepDeps(ctx context.Context, image, volume string) (int, error) {
	for attempt := 0; attempt < 2; attempt++ {
		if _, err := runCLI(ctx, probeTimeout, r.cli, "volume", "create", "--label", depsLabel, volume); err != nil {
			if _, ierr := runCLI(ctx, probeTimeout, r.cli, "volume", "inspect", "--format", "{{.Name}}", volume); ierr != nil {
				return 0, fmt.Errorf("sandbox: cannot create the dependency volume %s: %w", volume, err)
			}
		}
		name, err := containerName()
		if err != nil {
			return 0, err
		}
		_, err = runCLI(ctx, probeTimeout*2, r.cli, depsPrepArgs(image, volume, name)...)
		code := exitCode(err)
		switch {
		case err == nil:
			return prepComplete, nil
		case code == prepReady:
			return prepReady, nil
		case code == prepDirty:
			_, _ = runCLI(ctx, probeTimeout, r.cli, "volume", "rm", "-f", volume)
			continue
		}
		r.reapNow(ctx, name)
		return 0, fmt.Errorf("sandbox: cannot prepare the dependency volume %s in image %q: %w. Check that the image has a POSIX sh", volume, image, err)
	}
	return 0, fmt.Errorf("sandbox: the dependency volume %s still held an incomplete install after it was removed. Remove it with `%s volume rm -f %s`", volume, r.name, volume)
}

// egress is an internal network with the allowlist proxy attached: the only
// way out for a container started on network.
type egress struct {
	network string
	proxy   string
}

// proxyURL is the proxy address as a container on the network reaches it.
func (e egress) proxyURL() string { return "http://" + e.proxy + ":" + proxyPort }

// startEgress creates the network and starts the proxy. stop removes both,
// and returns the proxy's access log; it is safe to call after an error.
func (r *cliRuntime) startEgress(ctx context.Context, allow []string) (e egress, stop func() string, err error) {
	stop = func() string { return "" }
	if !r.ImagePresent(ctx, ProxyImage) {
		if err := r.Pull(ctx, ProxyImage); err != nil {
			return e, stop, fmt.Errorf("sandbox: the egress proxy image could not be pulled: %w", err)
		}
	}
	tmp, err := os.MkdirTemp(stageParent(), "spackle-proxy-")
	if err != nil {
		return e, stop, fmt.Errorf("sandbox: cannot create a directory for the proxy configuration: %w", err)
	}
	confDir := filepath.Join(tmp, "conf")
	cleanTmp := func() { _ = os.RemoveAll(tmp) }
	if err := writeStage(confDir, map[string]string{"squid.conf": proxyConfig(allow)}); err != nil {
		cleanTmp()
		return e, stop, err
	}
	if confDir, err = mountSource("proxy configuration directory", confDir); err != nil {
		cleanTmp()
		return e, stop, err
	}
	if e.network, err = containerName(); err != nil {
		cleanTmp()
		return e, stop, err
	}
	if e.proxy, err = containerName(); err != nil {
		cleanTmp()
		return e, stop, err
	}
	bg := context.WithoutCancel(ctx)
	// --internal: containers on this network have no route out of it.
	if _, err := runCLI(ctx, probeTimeout, r.cli, "network", "create", "--internal", "--label", "spackle.sandbox=1", e.network); err != nil {
		cleanTmp()
		return e, stop, fmt.Errorf("sandbox: cannot create the internal network for the dependency install: %w", err)
	}
	started := false
	stop = func() string {
		log := ""
		if started {
			if out, err := runCLI(bg, reapCallTimeout, r.cli, "logs", e.proxy); err == nil {
				log = out
			}
			r.reapNow(bg, e.proxy)
		}
		_, _ = runCLI(bg, reapCallTimeout, r.cli, "network", "rm", e.network)
		cleanTmp()
		return log
	}
	started = true
	if _, err := runCLI(ctx, probeTimeout, r.cli, proxyArgs(e.proxy, confDir)...); err != nil {
		return e, stop, fmt.Errorf("sandbox: the egress proxy did not start: %w", err)
	}
	if _, err := runCLI(ctx, probeTimeout, r.cli, "network", "connect", e.network, e.proxy); err != nil {
		return e, stop, fmt.Errorf("sandbox: cannot attach the egress proxy to the install network: %w", err)
	}
	if err := r.waitProxy(ctx, e.proxy); err != nil {
		return e, stop, err
	}
	return e, stop, nil
}

// installDeps runs the proxy and the install, and always removes the proxy and the network.
func (r *cliRuntime) installDeps(ctx context.Context, spec DepsSpec, p Profile, allow []string, files map[string]string, volume string, out *Deps) error {
	tmp, err := os.MkdirTemp(stageParent(), "spackle-deps-")
	if err != nil {
		return fmt.Errorf("sandbox: cannot create a staging directory for the dependency install: %w", err)
	}
	defer func() { _ = os.RemoveAll(tmp) }()
	stageDir := filepath.Join(tmp, "in")
	if err := writeStage(stageDir, files); err != nil {
		return err
	}
	if stageDir, err = mountSource("manifest staging directory", stageDir); err != nil {
		return err
	}
	install, err := containerName()
	if err != nil {
		return err
	}
	e, stop, err := r.startEgress(ctx, allow)
	defer func() { out.ProxyLog = stop() }()
	if err != nil {
		return fmt.Errorf("%w, so no dependencies were installed", err)
	}

	args := depsInstallArgs(spec, p, e.network, e.proxy, stageDir, volume, install)
	out.Argv = append([]string{r.cli}, args...)
	weight, err := hostSlots.acquire(ctx, p.CPUs)
	if err != nil {
		return err
	}
	defer hostSlots.release(weight)
	transcript, err := runCLI(ctx, depsInstallTimeout, r.cli, args...)
	out.Transcript = transcript
	if err != nil {
		r.reapNow(ctx, install)
		return fmt.Errorf("sandbox: the %s dependency install failed, so proofs run without the target's dependencies: %w. The install transcript is in the run evidence", spec.Ecosystem, err)
	}
	return nil
}

// waitProxy waits until Squid logs that it accepts connections.
func (r *cliRuntime) waitProxy(ctx context.Context, proxy string) error {
	deadline := time.Now().Add(proxyReadyTimeout)
	for {
		// Squid writes its startup messages to the cache log, which is stderr.
		log, _ := runCLIBoth(ctx, probeTimeout, r.cli, "logs", proxy)
		if strings.Contains(log, proxyReadyLine) {
			return nil
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("sandbox: the egress proxy did not start listening within %s: %s", proxyReadyTimeout, tail(log))
		}
		time.Sleep(250 * time.Millisecond)
	}
}

// reapNow removes a container by name and waits until it is gone.
func (r *cliRuntime) reapNow(ctx context.Context, name string) {
	gone := make(chan struct{})
	close(gone)
	r.reap(ctx, name, gone)
}

// runCLIBoth is runCLI returning stdout and stderr together.
func runCLIBoth(ctx context.Context, timeout time.Duration, cli string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	var buf capWriter
	buf.limit = outputCap
	cmd := exec.CommandContext(ctx, cli, args...) //nolint:gosec // G204: cli is the docker or podman path from LookPath and args are fixed management verbs, never a shell
	cmd.Dir = cliDir()
	cmd.Stdout, cmd.Stderr = &buf, &buf
	cmd.WaitDelay = waitDelay
	err := cmd.Run()
	return buf.String(), err
}

// exitCode returns the exit status inside err, or -1.
func exitCode(err error) int {
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		return ee.ExitCode()
	}
	return -1
}

// Isolation describes a mounted install for the report.
func (d Deps) Isolation() string {
	return fmt.Sprintf("%s dependencies from %s mounted read-only (installed through a proxy that allows only %s)",
		d.Ecosystem, strings.Join(d.Manifests, " and "), strings.Join(d.Allow, ", "))
}

// depsEnv is the environment a proof run gets for a mounted install.
func depsEnv(d *Deps) [][2]string {
	switch d.Ecosystem {
	case "pip":
		return [][2]string{{"PYTHONPATH", depsMount + "/python"}}
	case "npm":
		return [][2]string{{"NODE_PATH", depsMount + "/node/node_modules"}}
	case "go":
		return [][2]string{{"GOMODCACHE", depsMount + "/gomod"}}
	}
	return nil
}

// validateDeps checks a Deps handed to a run.
func validateDeps(d *Deps) error {
	if _, ok := ecosystemManifests[d.Ecosystem]; !ok {
		return fmt.Errorf("sandbox: dependency ecosystem %q is not supported", d.Ecosystem)
	}
	if !strings.HasPrefix(d.Volume, depsVolumePrefix) || !containerNameRe.MatchString(d.Volume) {
		return fmt.Errorf("sandbox: dependency volume %q is not one Spackle created", d.Volume)
	}
	return nil
}
