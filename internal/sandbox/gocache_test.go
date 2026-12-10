package sandbox

import (
	"context"
	"os"
	"slices"
	"strings"
	"testing"
	"time"
)

const goTestImage = "golang:1.27"

// callsWith returns the logged CLI calls that start with prefix.
func callsWith(calls []string, prefix string) []string {
	var out []string
	for _, c := range calls {
		if strings.HasPrefix(c, prefix) {
			out = append(out, c)
		}
	}
	return out
}

// warmCalls returns the logged runs that warm the cache: the ones started as root.
func warmCalls(calls []string) []string {
	var out []string
	for _, c := range callsWith(calls, "run ") {
		if strings.Contains(c, "--user 0:0") {
			out = append(out, c)
		}
	}
	return out
}

func TestGoCacheVolumeName(t *testing.T) {
	a, b := goCacheVolumeName("sha256:aaa"), goCacheVolumeName("sha256:bbb")
	if a == b {
		t.Errorf("two image ids share the volume %q", a)
	}
	if a != goCacheVolumeName("sha256:aaa") {
		t.Error("the volume name of one image id is not stable")
	}
	if !containerNameRe.MatchString(a) || !strings.HasPrefix(a, goCacheVolumePrefix) {
		t.Errorf("volume name %q is not a plain name with the %q prefix", a, goCacheVolumePrefix)
	}
}

func TestRunFakeGoCacheMountedReadOnly(t *testing.T) {
	rt, log := fakeRuntime(t)
	spec := Spec{
		Image:   testImage,
		Cmd:     []string{"go", "build", "./..."},
		Files:   map[string]string{"spackle_poc/main.go": "package main"},
		Profile: Profile{GoCache: true},
	}
	res, err := rt.Run(context.Background(), spec)
	if err != nil {
		t.Fatal(err)
	}
	volume := goCacheVolumeName("sha256:fake-image-id")
	roMount := "type=volume,source=" + volume + ",target=/spackle-gocache,readonly"
	if !slices.Contains(res.Argv, roMount) {
		t.Errorf("the run does not mount the cache read-only: %q", res.Argv)
	}
	if i := slices.Index(res.Argv, "--user"); i < 0 || res.Argv[i+1] != "65534:65534" {
		t.Errorf("the run is not started as the unprivileged user: %q", res.Argv)
	}
	if !slices.Contains(res.Argv, "GOCACHE=/tmp/gocache") {
		t.Errorf("the run's own GOCACHE must stay on its tmpfs: %q", res.Argv)
	}
	if !strings.HasSuffix(res.Isolation, ", Go standard library build cache mounted read-only") {
		t.Errorf("Isolation = %q does not name the cache mount", res.Isolation)
	}

	calls := readLog(t, log)
	if got := callsWith(calls, "volume create"); len(got) != 1 || !strings.HasSuffix(got[0], " "+volume) || !strings.Contains(got[0], goCacheLabel) {
		t.Errorf("volume create calls = %q", got)
	}
	warm := warmCalls(calls)
	if len(warm) != 1 {
		t.Fatalf("warm runs = %q, want one", warm)
	}
	w := warm[0]
	for _, want := range []string{
		"--network none", "--cap-drop ALL", "--security-opt no-new-privileges", "--read-only",
		"GOCACHE=/spackle-gocache", "GOPROXY=off",
		"type=volume,source=" + volume + ",target=/spackle-gocache ",
	} {
		if !strings.Contains(w, want) {
			t.Errorf("warm run lacks %q: %s", want, w)
		}
	}
	if !strings.HasSuffix(w, " "+testImage+" go build std") {
		t.Errorf("the warm run must run only the fixed command: %s", w)
	}
	// Nothing of the target and nothing staged (a proof, a patched file) may be present
	// where the cache is writable.
	for _, forbidden := range []string{"type=bind", "/src", "/spackle-in", "readonly"} {
		if strings.Contains(w, forbidden) {
			t.Errorf("warm run contains %q: %s", forbidden, w)
		}
	}

	// A second run reuses the volume without warming again.
	if _, err := rt.Run(context.Background(), spec); err != nil {
		t.Fatal(err)
	}
	if got := warmCalls(readLog(t, log)); len(got) != 1 {
		t.Errorf("warm runs after a second run = %d, want 1", len(got))
	}
}

func TestRunFakeGoCacheOnlyForGoWhenEnabled(t *testing.T) {
	for name, spec := range map[string]Spec{
		"not the go tool": {Image: testImage, Cmd: []string{"python", "poc.py"}, Profile: Profile{GoCache: true}},
		"turned off":      {Image: testImage, Cmd: []string{"go", "test", "./..."}},
	} {
		t.Run(name, func(t *testing.T) {
			rt, log := fakeRuntime(t)
			res, err := rt.Run(context.Background(), spec)
			if err != nil {
				t.Fatal(err)
			}
			if strings.Contains(strings.Join(res.Argv, " "), "type=volume") || strings.Contains(res.Isolation, "cache") {
				t.Errorf("unexpected cache mount: %q, %q", res.Argv, res.Isolation)
			}
			calls := readLog(t, log)
			if len(callsWith(calls, "volume")) != 0 || len(warmCalls(calls)) != 0 {
				t.Errorf("unexpected cache calls: %q", calls)
			}
		})
	}
}

func TestRunFakeGoCacheFailureFallsBackToColdCache(t *testing.T) {
	for name, env := range map[string]string{"volume": "FAKE_VOLUME_EXIT", "warm run": "FAKE_WARM_EXIT"} {
		t.Run(name, func(t *testing.T) {
			rt, log := fakeRuntime(t)
			t.Setenv(env, "1")
			spec := Spec{Image: testImage, Cmd: []string{"go", "build", "./..."}, Profile: Profile{GoCache: true}}
			for range 2 {
				res, err := rt.Run(context.Background(), spec)
				if err != nil {
					t.Fatalf("a cache that cannot be prepared must not fail the run: %v", err)
				}
				if strings.Contains(strings.Join(res.Argv, " "), "type=volume") || strings.Contains(res.Isolation, "cache") {
					t.Errorf("a cache that was not warmed is mounted or reported: %q, %q", res.Argv, res.Isolation)
				}
			}
			// The failure is remembered: the second run does not try again.
			if got := callsWith(readLog(t, log), "volume create"); len(got) != 1 {
				t.Errorf("volume create calls = %d, want 1", len(got))
			}
		})
	}
}

func TestBootstrapLinksTheGoCache(t *testing.T) {
	// The read-only mount is linked, never copied (it would count against the memory limit)
	// and never used as GOCACHE itself (go test has to write to its cache).
	if !strings.Contains(bootstrap, "cp -Rs /spackle-gocache/. /tmp/gocache/") {
		t.Errorf("bootstrap does not link the warmed cache: %s", bootstrap)
	}
	for _, kv := range fixedEnv {
		if kv[0] == "GOCACHE" && kv[1] != "/tmp/gocache" {
			t.Errorf("GOCACHE = %q, want the run's own /tmp/gocache", kv[1])
		}
	}
}

// goCacheProbe prints whether the standard library was compiled already, then tries to
// change the cache a later run would read.
const goCacheProbe = `package main

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
)

func main() {
	out, _ := exec.Command("go", "list", "-f", "{{.Stale}}", "net/http").CombinedOutput()
	fmt.Printf("stale=%s", out)
	if err := os.WriteFile("/spackle-gocache/planted", []byte("x"), 0o644); err != nil {
		fmt.Println("create refused")
	}
	links, _ := filepath.Glob("/tmp/gocache/*/*-d")
	linked, refused := 0, 0
	for _, l := range links {
		// Entries this run wrote itself are plain files; the warmed ones are links.
		if target, err := os.Readlink(l); err == nil {
			linked++
			if err := os.WriteFile(target, []byte("x"), 0o644); err != nil {
				refused++
			}
		}
	}
	fmt.Printf("linked=%t overwrite-refused=%t\n", linked > 0, refused == linked)
}
`

func TestIntegrationGoCacheIsWarmAndReadOnly(t *testing.T) {
	rt, _ := integrationRuntime(t, serial)
	// Compiling the standard library once can take minutes on a small engine.
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Minute)
	defer cancel()
	if !rt.ImagePresent(ctx, goTestImage) {
		if os.Getenv("SPACKLE_REQUIRE_RUNTIME") != "1" {
			t.Skipf("%s is not present; pull it to run this test", goTestImage)
		}
		if err := rt.Pull(ctx, goTestImage); err != nil {
			t.Fatal(err)
		}
	}
	spec := Spec{
		Image: goTestImage,
		Cmd:   []string{"go", "run", "./spackle_poc"},
		Files: map[string]string{
			"go.mod":              "module example.com/probe\n\ngo 1.24\n",
			"spackle_poc/main.go": goCacheProbe,
		},
		Profile: Profile{GoCache: true},
	}
	for i := range 2 {
		res := mustRun(t, rt, ctx, spec)
		if res.ExitCode != 0 {
			t.Fatalf("run %d: exit %d\nstdout: %s\nstderr: %s", i, res.ExitCode, res.Stdout, res.Stderr)
		}
		for _, want := range []string{"stale=false\n", "create refused\n", "linked=true overwrite-refused=true\n"} {
			if !strings.Contains(res.Stdout, want) {
				t.Errorf("run %d: output lacks %q:\n%s", i, want, res.Stdout)
			}
		}
		if !strings.Contains(res.Isolation, "build cache mounted read-only") {
			t.Errorf("run %d: Isolation = %q", i, res.Isolation)
		}
	}

	// The same run with the cache off compiles the standard library itself.
	spec.Profile.GoCache = false
	res := mustRun(t, rt, ctx, spec)
	if !strings.Contains(res.Stdout, "linked=false") {
		t.Errorf("a run without the cache saw linked entries:\n%s", res.Stdout)
	}
}
