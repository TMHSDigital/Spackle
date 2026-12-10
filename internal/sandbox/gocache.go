package sandbox

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	// goCacheMount is where the warmed Go build cache is mounted, read-only, in a run. The
	// bootstrap links its entries into the run's own writable GOCACHE.
	goCacheMount = "/spackle-gocache"
	// goCacheVolumePrefix starts the name of every volume this package creates.
	goCacheVolumePrefix = "spackle-gocache-"
	// goCacheLabel marks the volumes so an operator can list and remove them.
	goCacheLabel = "spackle.purpose=go-build-cache"
	// goCacheRecipe is part of the volume name. Change it whenever the warm command or the
	// environment a Go run gets changes, so an old volume is never reused for a new recipe.
	goCacheRecipe = "1"
	// goCacheWarmTimeout bounds the one run that compiles the standard library.
	goCacheWarmTimeout = 10 * time.Minute
)

// goCacheWarmCmd is the only thing that ever runs with the cache volume writable: the image's
// own go tool compiling the image's own standard library. No file of the target and nothing a
// model wrote is present in that container.
var goCacheWarmCmd = []string{"go", "build", "std"}

// goCacheEntry is the outcome of warming the cache for one image in this process.
type goCacheEntry struct {
	mu     sync.Mutex
	done   bool
	volume string // "" when the cache could not be prepared
}

// usesGoCache reports whether a run should get the warmed Go build cache: the profile asks
// for it and the command is the go tool.
func usesGoCache(p Profile, cmd []string) bool {
	return p.GoCache && len(cmd) > 0 && cmd[0] == "go"
}

// goCacheVolume returns the name of a volume holding the compiled standard library of the
// image, warming it on the first call for that image in this process. It returns "" when the
// cache could not be prepared; the run then compiles from a cold cache as before, which is
// slower but gives the same result.
//
// Every later Go run mounts the volume read-only, so a proof of concept cannot change a
// build output that a later run (a fix check, say) reads. A run's own outputs go to its
// private GOCACHE on tmpfs and are gone with the container.
func (r *cliRuntime) goCacheVolume(ctx context.Context, image string, p Profile) string {
	r.goCacheMu.Lock()
	if r.goCaches == nil {
		r.goCaches = map[string]*goCacheEntry{}
	}
	e := r.goCaches[image]
	if e == nil {
		e = &goCacheEntry{}
		r.goCaches[image] = e
	}
	r.goCacheMu.Unlock()

	e.mu.Lock()
	defer e.mu.Unlock()
	if e.done {
		return e.volume
	}
	volume, err := r.warmGoCache(ctx, image, p)
	if err != nil && ctx.Err() != nil {
		// The caller gave up, which says nothing about the cache: let the next run try.
		return ""
	}
	e.done = true
	if err == nil {
		e.volume = volume
	}
	return e.volume
}

// goCacheVolumeName derives the volume name from the image's content id, so a new image (a
// new Go version, another platform) never reads a cache built by an old one.
func goCacheVolumeName(imageID string) string {
	sum := sha256.Sum256([]byte(imageID + "\n" + goCacheRecipe))
	return goCacheVolumePrefix + hex.EncodeToString(sum[:10])
}

// warmGoCache makes sure the volume exists and holds the compiled standard library. Running
// it against an already warm volume takes a few seconds, which is why it runs once per image
// and process rather than once per run.
func (r *cliRuntime) warmGoCache(ctx context.Context, image string, p Profile) (string, error) {
	id, err := runCLI(ctx, probeTimeout, r.cli, "image", "inspect", "--format", "{{.Id}}", image)
	if err != nil {
		return "", err
	}
	id = strings.TrimSpace(id)
	if id == "" {
		return "", fmt.Errorf("sandbox: %s reported no id for image %q", r.name, image)
	}
	volume := goCacheVolumeName(id)
	if _, err := runCLI(ctx, probeTimeout, r.cli, "volume", "create", "--label", goCacheLabel, volume); err != nil {
		// Podman refuses to create a volume that exists; another process may have made it.
		if _, ierr := runCLI(ctx, probeTimeout, r.cli, "volume", "inspect", "--format", "{{.Name}}", volume); ierr != nil {
			return "", err
		}
	}
	name, err := containerName()
	if err != nil {
		return "", err
	}
	p = p.WithDefaults()
	weight, err := hostSlots.acquire(ctx, p.CPUs)
	if err != nil {
		return "", err
	}
	defer hostSlots.release(weight)
	if _, err := runCLI(ctx, goCacheWarmTimeout, r.cli, goCacheWarmArgs(image, volume, name, p)...); err != nil {
		// runCLI stops the CLI, not the container: remove it by name.
		gone := make(chan struct{})
		close(gone)
		r.reap(ctx, name, gone)
		return "", err
	}
	return volume, nil
}

// goCacheWarmArgs is the command line of the warm run. It has the isolation of an ordinary
// run (no network, no capabilities, read-only root, limits) with two differences: the volume
// is mounted writable, and the user is root so it can write to a volume the engine created,
// which leaves the files readable but not writable for the user every other run has.
func goCacheWarmArgs(image, volume, name string, p Profile) []string {
	memoryMB := max(p.MemoryMB, defaultMemoryMB)
	memory := strconv.Itoa(memoryMB) + "m"
	args := []string{
		"run", "--rm", "--name", name, "--network", networkNone,
		"--cap-drop", "ALL",
		"--security-opt", "no-new-privileges",
		"--read-only",
		"--pids-limit", strconv.Itoa(p.PIDs),
		"--memory", memory,
		"--memory-swap", memory,
		"--cpus", formatCPUs(p.CPUs),
		"--user", "0:0",
		"--tmpfs", "/tmp:rw,exec,nosuid,size=512m,mode=1777",
		"--workdir", "/tmp",
	}
	for _, kv := range fixedEnv {
		value := kv[1]
		if kv[0] == "GOCACHE" {
			value = goCacheMount
		}
		args = append(args, "-e", kv[0]+"="+value)
	}
	args = append(args,
		"-e", "GOPROXY=off",
		"--mount", "type=volume,source="+volume+",target="+goCacheMount,
		"--stop-timeout", "2", image)
	return append(args, goCacheWarmCmd...)
}
