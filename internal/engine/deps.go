package engine

import (
	"context"
	"fmt"
	"io"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/TMHSDigital/spackle/internal/budget"
	"github.com/TMHSDigital/spackle/internal/config"
	"github.com/TMHSDigital/spackle/internal/lang"
	"github.com/TMHSDigital/spackle/internal/ledger"
	"github.com/TMHSDigital/spackle/internal/redact"
	"github.com/TMHSDigital/spackle/internal/sandbox"
)

// depsInstaller installs the target's declared dependencies for proof runs
// when the operator turned that on ([sandbox] install_dependencies or
// --install-deps, #220). It installs once per sandbox image and run, and
// remembers a failure so it is not retried for every finding.
type depsInstaller struct {
	cfg      config.Config
	rt       sandbox.Runtime
	root     string
	runDir   string
	led      *ledger.Writer
	progress io.Writer
	// budget, when not nil, counts the install as one sandbox run and
	// bounds it by the wall time left.
	budget *budget.Budget

	mu   sync.Mutex
	done map[string]*sandbox.Deps // by image; nil when nothing is installed
}

// newDepsInstaller returns nil when installs are off or the runtime cannot
// install, so the caller can hand the nil hook straight to agent.Box.
func newDepsInstaller(cfg config.Config, rt sandbox.Runtime, root, runDir string, led *ledger.Writer, progress io.Writer, bud *budget.Budget) *depsInstaller {
	if !cfg.Sandbox.InstallDependencies || rt == nil || cfg.Offline || root == "" {
		return nil
	}
	if _, ok := rt.(sandbox.Installer); !ok {
		return nil
	}
	return &depsInstaller{cfg: cfg, rt: rt, root: root, runDir: runDir, led: led, progress: progress, budget: bud, done: map[string]*sandbox.Deps{}}
}

// hook is the agent.Box Deps function, or nil when installs are off.
func (d *depsInstaller) hook() func(context.Context, string) *sandbox.Deps {
	if d == nil {
		return nil
	}
	return d.forImage
}

// ecosystem picks the manifest to install for an image: the first language
// configured to run in the image whose ecosystem has a manifest at the
// target root.
func (d *depsInstaller) ecosystem(image string) string {
	for _, name := range lang.Names() {
		if d.cfg.Sandbox.Images[name] != image {
			continue
		}
		p, ok := lang.Lookup(name)
		if ok && p.Deps != "" && sandbox.HasManifest(d.root, p.Deps) {
			return p.Deps
		}
	}
	return ""
}

// forImage returns the install for image, running it on first use. It
// returns nil when the target declares no dependencies for the image or the
// install failed; the run then goes ahead without them, as it would with
// installs off, and the failure is in the evidence.
func (d *depsInstaller) forImage(ctx context.Context, image string) *sandbox.Deps {
	d.mu.Lock()
	defer d.mu.Unlock()
	if deps, ok := d.done[image]; ok {
		return deps
	}
	d.done[image] = nil
	eco := d.ecosystem(image)
	if eco == "" {
		return nil
	}
	if d.budget != nil {
		if err := d.budget.UseSandbox(); err != nil {
			progressf(d.progress, "Not installing the target's dependencies for %s: %s", image, firstLine(err.Error()))
			return nil
		}
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, max(d.budget.Remaining(), time.Second))
		defer cancel()
	}
	progressf(d.progress, "Installing the target's %s dependencies for %s through the registry proxy", eco, image)
	deps, err := d.rt.(sandbox.Installer).InstallDeps(ctx, sandbox.DepsSpec{
		Image: image, Ecosystem: eco, Dir: d.root,
		Allow: d.cfg.Sandbox.Registries, Profile: d.cfg.Sandbox.Profile(),
	})
	if rerr := d.record(image, deps, err); rerr != nil && err == nil {
		err = rerr
	}
	if err != nil {
		progressf(d.progress, "Dependency install for %s failed, so proofs run without the target's dependencies: %s", image, firstLine(err.Error()))
		return nil
	}
	d.done[image] = &deps
	return &deps
}

// record writes the install transcript and the proxy log as run evidence
// and appends a sandbox_run event for it.
func (d *depsInstaller) record(image string, deps sandbox.Deps, installErr error) error {
	if d.runDir == "" || d.led == nil {
		return nil
	}
	status := "installed"
	switch {
	case installErr != nil:
		status = "failed: " + installErr.Error()
	case deps.Cached:
		status = "reused an earlier complete install (nothing downloaded)"
	}
	argv := strings.Join(deps.Argv, " ")
	if argv == "" {
		argv = "(none: no install ran)"
	}
	body := fmt.Sprintf("purpose: dependency-install\nimage: %s\necosystem: %s\nmanifests: %s\nvolume: %s\nallowed registries: %s\nstatus: %s\ncommand: %s\n\n--- install output ---\n%s\n--- proxy access log ---\n%s\n",
		image, deps.Ecosystem, strings.Join(deps.Manifests, ", "), deps.Volume, strings.Join(deps.Allow, ", "), status, argv,
		redact.Mask(deps.Transcript), redact.Mask(deps.ProxyLog))
	name, err := writeEvidence(d.runDir, "", "dependency-install", body)
	if err != nil {
		return err
	}
	rel := filepath.ToSlash(filepath.Join("evidence", name))
	exit := 0
	if installErr != nil {
		exit = 1
	}
	_, err = d.led.Append(0, ledger.TypeSandboxRun, ledger.SandboxRun{
		Purpose: "dependency-install", Image: image, Command: "install " + deps.Ecosystem + " dependencies",
		ExitCode: exit, Isolation: deps.Isolation(), OutputRef: rel,
	})
	return err
}

func firstLine(s string) string {
	s, _, _ = strings.Cut(s, "\n")
	return s
}
