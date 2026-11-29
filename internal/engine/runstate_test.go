package engine

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/TMHSDigital/spackle/internal/config"
	"github.com/TMHSDigital/spackle/internal/gitx"
	"github.com/TMHSDigital/spackle/internal/sandbox"
	"github.com/TMHSDigital/spackle/internal/seed"
)

func noRuntime(context.Context, string) (sandbox.Runtime, error) {
	return nil, errors.New("no container runtime")
}

// Runs are never committed by Spackle, so a runs folder with files tracked
// by git came with the repository and is not read.
func TestTrackedRunsAreNotRead(t *testing.T) {
	if !gitx.Available() {
		t.Skip("git is not installed")
	}
	repo := t.TempDir()
	gitIn(t, repo, "init", "-q", "-b", "main")
	state := filepath.Join(repo, ".spackle")
	run := filepath.Join(RunsDir(state), "99991231-000000-ffffff")
	if err := os.MkdirAll(run, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(run, "ledger.jsonl"), []byte("{}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ResolveRun(state, "latest"); err != nil {
		t.Fatalf("an untracked run was refused: %v", err)
	}
	gitIn(t, repo, "add", "-f", ".spackle")
	gitIn(t, repo, "commit", "-q", "-m", "runs")
	if _, err := ResolveRun(state, "latest"); !errors.Is(err, ErrRefused) {
		t.Fatalf("a tracked run was read: err = %v", err)
	}
}

// Verify runs stored proofs only from a run this user made here: a run
// folder that arrived some other way (an archive, a CI artifact, a copy)
// has no valid origin mark, whether or not git tracks it.
func TestVerifyRefusesARunWithoutItsOriginMark(t *testing.T) {
	o := opts(t, fakeSeeder{name: "fake", leads: []seed.Lead{sqlLead()}})
	res, err := Run(context.Background(), o)
	if err != nil {
		t.Fatal(err)
	}
	runDir := filepath.Join(RunsDir(o.Config.StateDir), res.RunID)
	vo := VerifyOptions{Config: o.Config, RunDir: runDir, DetectRuntime: noRuntime}
	if _, err := Verify(context.Background(), vo); err == nil || strings.Contains(err.Error(), "origin mark") {
		t.Fatalf("a run made here was refused for its origin: %v", err)
	}

	// The same folder under another name, as a planted copy would be.
	planted := filepath.Join(RunsDir(o.Config.StateDir), "99991231-000000-ffffff")
	if err := os.Rename(runDir, planted); err != nil {
		t.Fatal(err)
	}
	vo.RunDir = planted
	if _, err := Verify(context.Background(), vo); !errors.Is(err, ErrRefused) || !strings.Contains(err.Error(), "origin mark") {
		t.Fatalf("a copied run was verified: %v", err)
	}
	if err := os.Remove(filepath.Join(planted, originFile)); err != nil {
		t.Fatal(err)
	}
	if _, err := Verify(context.Background(), vo); !errors.Is(err, ErrRefused) || !strings.Contains(err.Error(), "origin mark") {
		t.Fatalf("a run without an origin mark was verified: %v", err)
	}
}

// Sandbox output that prints a secret value of the files the run was given
// is hidden before it reaches the evidence, a report or a model.
func TestSandboxOutputHidesTheFilesSecrets(t *testing.T) {
	value := "Tr0ub4dor" + "&3xQz9!"
	files := map[string]string{"app.py": `DB_PASSWORD = "` + value + `"` + "\n"}
	if out := hideFileSecrets(files, "AssertionError: got "+value); strings.Contains(out, value) {
		t.Fatalf("output kept the value: %q", out)
	}
}

// A link inside the scanned directory is judged by where it leads.
func TestWithinFollowsLinks(t *testing.T) {
	cwd, outside := t.TempDir(), t.TempDir()
	link := filepath.Join(cwd, "link")
	if err := os.Symlink(outside, link); err != nil {
		t.Skipf("cannot create a symbolic link here: %v", err)
	}
	if within(cwd, link) {
		t.Fatal("a link to a directory outside counted as inside")
	}
}

// A repository git refuses to read cannot say whether its runs are tracked,
// so they are not read.
func TestStateDirInAnUnsafeRepositoryIsNotRead(t *testing.T) {
	if !gitx.Available() {
		t.Skip("git is not installed")
	}
	repo := t.TempDir()
	gitIn(t, repo, "init", "-q", "-b", "main")
	state := filepath.Join(repo, ".spackle")
	if err := os.MkdirAll(filepath.Join(RunsDir(state), "r1"), 0o700); err != nil {
		t.Fatal(err)
	}
	gitIn(t, repo, "config", "filter.x.clean", "true")
	if _, err := ResolveRun(state, "latest"); !errors.Is(err, ErrRefused) {
		t.Fatalf("err = %v", err)
	}

	// A configuration git cannot read at all is refused the same way.
	broken := t.TempDir()
	gitIn(t, broken, "init", "-q", "-b", "main")
	bstate := filepath.Join(broken, ".spackle")
	if err := os.MkdirAll(filepath.Join(RunsDir(bstate), "r1"), 0o700); err != nil {
		t.Fatal(err)
	}
	cfg := filepath.Join(broken, ".git", "config")
	b, err := os.ReadFile(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cfg, append(b, []byte("\n[broken\n")...), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ResolveRun(bstate, "latest"); !errors.Is(err, ErrRefused) {
		t.Fatalf("broken config: err = %v", err)
	}
}

// A stored proof is held to the rules a scan applies before it runs one,
// and runs in the configured image of its language.
func TestStoredProofIsCheckedBeforeVerifyRunsIt(t *testing.T) {
	images := config.Default().Sandbox.Images
	good := pocManifest{FindingID: "SPK-0000000A", Command: []string{"python", "spackle_poc/poc.py"}, Marker: "m", Language: "python", Image: "someone/else:latest", Files: []string{"spackle_poc/poc.py"}}
	man := good
	man.Files = append([]string{}, good.Files...)
	if err := checkManifest(&man, images); err != nil {
		t.Fatal(err)
	}
	if man.Image != images["python"] {
		t.Fatalf("image = %q, want the configured %q", man.Image, images["python"])
	}
	for name, mutate := range map[string]func(m *pocManifest){
		"program":  func(m *pocManifest) { m.Command = []string{"sh", "-c", "id"} },
		"file":     func(m *pocManifest) { m.Files = []string{"../../outside.py"} },
		"language": func(m *pocManifest) { m.Language = "cobol" },
	} {
		m := good
		m.Files = append([]string{}, good.Files...)
		mutate(&m)
		if err := checkManifest(&m, images); err == nil {
			t.Errorf("%s: a stored proof outside the rules was accepted", name)
		}
	}

	dir := t.TempDir()
	if err := os.Mkdir(filepath.Join(dir, "sub"), 0o700); err != nil {
		t.Fatal(err)
	}
	if !within(dir, filepath.Join(dir, "sub")) || !within(dir, dir) || within(filepath.Join(dir, "sub"), dir) || within(dir, filepath.Dir(dir)) {
		t.Fatal("within answers wrongly")
	}
}
