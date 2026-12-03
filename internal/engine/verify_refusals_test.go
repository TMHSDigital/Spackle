package engine

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/TMHSDigital/spackle/internal/ledger"
)

// refusedWithoutARun asserts that Verify refused with want in its message
// and started nothing in the sandbox.
func refusedWithoutARun(t *testing.T, name string, rt *gateRuntime, before int, err error, want string) {
	t.Helper()
	if !errors.Is(err, ErrRefused) || !strings.Contains(err.Error(), want) {
		t.Errorf("%s: err = %v, want a refusal that says %q", name, err, want)
	}
	if n := rt.runCount(); n != before {
		t.Errorf("%s: %d sandbox runs were started for a refused verify", name, n-before)
	}
}

// A run folder is plain files on disk. Verify mounts the directory the run
// names into the sandbox, so that directory has to be the one verify is run
// from, or inside it.
func TestVerifyRefusesATargetOutsideTheDirectoryItIsRunFrom(t *testing.T) {
	rt := &gateRuntime{}
	o, res, f := provenRun(t, rt)
	target := res.Run.TargetPath
	if target == "" {
		t.Fatal("the run did not record the scanned directory")
	}
	verify := func(dir string) ([]VerifyOutcome, error) {
		return Verify(context.Background(), VerifyOptions{Config: o.Config, RunDir: res.RunDir, Dir: dir, DetectRuntime: rt.detect(), Clock: fixedClock()})
	}

	before := rt.runCount()
	_, err := verify(t.TempDir())
	refusedWithoutARun(t, "from an unrelated directory", rt, before, err, "which is not the current directory or inside it")
	_, err = verify(filepath.Join(target, "sub", "dir"))
	refusedWithoutARun(t, "from below the scanned directory", rt, before, err, "which is not the current directory or inside it")

	// The allowed places: the scanned directory itself and a directory
	// above it. The check is not "always refuse".
	for _, dir := range []string{target, filepath.Dir(target)} {
		out, err := verify(dir)
		if err != nil || len(out) != 1 || out[0].FindingID != f.ID || !out[0].Reproduces {
			t.Fatalf("verify from %s: outcomes = %+v, err = %v", dir, out, err)
		}
	}
}

// The stored proof is held to the rules a scan applies before it runs one.
func TestVerifyRefusesAStoredProofAScanWouldNotRun(t *testing.T) {
	rt := &gateRuntime{}
	o, res, f := provenRun(t, rt)
	manifest := filepath.Join(res.RunDir, "findings", f.ID, "poc", "poc.json")
	original, err := os.ReadFile(manifest)
	if err != nil {
		t.Fatal(err)
	}
	rewrite := func(change func(man map[string]any)) {
		t.Helper()
		var man map[string]any
		if err := json.Unmarshal(original, &man); err != nil {
			t.Fatal(err)
		}
		change(man)
		b, err := json.Marshal(man)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(manifest, b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for _, c := range []struct {
		name   string
		change func(man map[string]any)
		want   string
	}{
		{"a shell command", func(man map[string]any) { man["command"] = []string{"sh", "-c", "id"} }, "the command must start with one of"},
		{"a file outside the proof directory", func(man map[string]any) { man["files"] = []string{"../../outside.py"} }, "not a relative path inside the project"},
		{"a file of the target", func(man map[string]any) { man["files"] = []string{"app.py"} }, "must be inside spackle_poc/"},
		{"five files", func(man map[string]any) {
			man["files"] = []string{"spackle_poc/a.py", "spackle_poc/b.py", "spackle_poc/c.py", "spackle_poc/d.py", "spackle_poc/e.py"}
		}, "a proof has at most 4"},
		{"a language with no image", func(man map[string]any) { man["language"] = "cobol" }, `no sandbox image is configured for its language "cobol"`},
	} {
		rewrite(c.change)
		before := rt.runCount()
		_, err := gateVerify(context.Background(), o, res, rt)
		refusedWithoutARun(t, c.name, rt, before, err, c.want)
		if err != nil && !strings.Contains(err.Error(), "the stored proof for "+f.ID+" cannot be run") {
			t.Errorf("%s: the refusal does not name the finding: %v", c.name, err)
		}
	}

	// The image in the manifest is not trusted: the proof runs in the image
	// the operator's configuration names for the language.
	var man pocManifest
	if err := json.Unmarshal(original, &man); err != nil {
		t.Fatal(err)
	}
	configured := o.Config.Sandbox.Images[man.Language]
	if configured == "" {
		t.Fatalf("no image is configured for %q, the test proves nothing", man.Language)
	}
	rewrite(func(m map[string]any) { m["image"] = "someone/else:latest" })
	before := rt.runCount()
	out, err := gateVerify(context.Background(), o, res, rt)
	if err != nil || len(out) != 1 {
		t.Fatalf("verify with another image in the manifest: outcomes = %+v, err = %v", out, err)
	}
	rt.mu.Lock()
	ran := rt.runs[before:]
	rt.mu.Unlock()
	if len(ran) == 0 {
		t.Fatal("no proof was run")
	}
	for _, spec := range ran {
		if spec.Image != configured {
			t.Errorf("the proof ran in %q, want the configured image %q", spec.Image, configured)
		}
	}
}

// The remaining refusals come before the sandbox is looked for: a target
// that is gone, and a run that did not scan a directory.
func TestVerifyRefusesWithoutADirectoryToRunAgainst(t *testing.T) {
	rt := &gateRuntime{}
	o, res, f := provenRun(t, rt)
	before := rt.runCount()

	// The stored run is edited by hand below; a run folder is not
	// protected against that, which is why Verify checks what it reads.
	led := filepath.Join(res.RunDir, ledger.FileName)
	original, err := os.ReadFile(led)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		name, old, new, want string
	}{
		// A run of a running target has no directory to mount.
		{"a run of a url target", `"target_kind":"path"`, `"target_kind":"url"`, "scanned a url target"},
		// A finding id is used as a folder name under the run directory.
		{"a finding id that climbs out of the run", f.ID, "../outside", "cannot name a folder"},
	} {
		edited := strings.ReplaceAll(string(original), c.old, c.new)
		if edited == string(original) {
			t.Fatalf("%s: the ledger does not hold %q", c.name, c.old)
		}
		if err := os.WriteFile(led, []byte(edited), 0o600); err != nil {
			t.Fatal(err)
		}
		_, err = gateVerify(context.Background(), o, res, rt)
		refusedWithoutARun(t, c.name, rt, before, err, c.want)
	}
	if err := os.WriteFile(led, original, 0o600); err != nil {
		t.Fatal(err)
	}

	if err := os.RemoveAll(res.Run.TargetPath); err != nil {
		t.Fatal(err)
	}
	_, err = gateVerify(context.Background(), o, res, rt)
	refusedWithoutARun(t, "the scanned directory is gone", rt, before, err, "is no longer a directory here")
	if _, err := os.Stat(filepath.Join(filepath.Dir(res.RunDir), "outside")); err == nil {
		t.Error("a folder was created outside the run directory")
	}
}
