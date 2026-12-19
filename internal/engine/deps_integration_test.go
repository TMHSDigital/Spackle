package engine

import (
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/TMHSDigital/spackle/internal/config"
	"github.com/TMHSDigital/spackle/internal/finding"
	"github.com/TMHSDigital/spackle/internal/llm"
	"github.com/TMHSDigital/spackle/internal/sandbox"
	"github.com/TMHSDigital/spackle/internal/seed"
)

const flaskApp = `from flask import Flask, request, render_template_string

app = Flask(__name__)


@app.route("/greet")
def greet():
    return render_template_string("Hello " + request.args.get("name", ""))
`

// flaskPoC needs Flask: it drives the route through Flask's test client and
// checks that the template engine evaluated the input. MARKER is replaced
// with the run's marker.
const flaskPoC = `import sys

sys.path.insert(0, ".")
from app import app

body = app.test_client().get("/greet", query_string={"name": "{{ 7 * 191 }}"}).get_data(as_text=True)
assert "1337" in body, "the expression was not evaluated: " + body
print("MARKER")
`

// registryFlake reports whether an install's output shows the package
// registry timing out through the egress proxy, or the proxy answering 503
// after such a timeout (#415). The sandbox package tests the same list.
func registryFlake(out string) bool {
	for _, s := range []string{"ReadTimeoutError", "ConnectTimeoutError", "Read timed out", "timed out", "Tunnel connection failed: 503"} {
		if strings.Contains(out, s) {
			return true
		}
	}
	return false
}

// TestIntegrationInstalledDependenciesLetAProofRun scans a Flask target
// twice against a real container runtime, with a scripted model whose proof
// imports Flask. Without --install-deps the proof cannot import Flask and
// the finding is not demonstrated; with it the same proof runs, still with
// no network, and is.
func TestIntegrationInstalledDependenciesLetAProofRun(t *testing.T) {
	if testing.Short() && os.Getenv("SPACKLE_REQUIRE_RUNTIME") != "1" {
		t.Skip("skipped in short mode: this test starts containers and downloads packages")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Minute)
	defer cancel()
	rt, err := sandbox.Detect(ctx, "auto")
	if err != nil {
		if os.Getenv("SPACKLE_REQUIRE_RUNTIME") == "1" {
			t.Fatalf("a container runtime is required here: %v", err)
		}
		t.Skip("no container runtime found; install Docker or Podman to run sandbox tests")
	}
	image := config.Default().Sandbox.Images["python"]
	if !rt.ImagePresent(ctx, image) {
		if err := rt.Pull(ctx, image); err != nil {
			if os.Getenv("SPACKLE_REQUIRE_RUNTIME") == "1" {
				t.Fatalf("pull %s: %v", image, err)
			}
			t.Skipf("sandbox image %s could not be pulled: %v", image, err)
		}
	}

	root := filepath.Join(t.TempDir(), "flask app")
	if err := os.MkdirAll(root, 0o755); err != nil {
		t.Fatal(err)
	}
	// The comment makes the install unique to this run, so a volume left
	// by an earlier run is not what makes the proof pass.
	reqs := "flask==3.0.3\n# " + t.Name() + " " + time.Now().Format(time.RFC3339Nano) + "\n"
	for name, body := range map[string]string{"app.py": flaskApp, "requirements.txt": reqs} {
		if err := os.WriteFile(filepath.Join(root, name), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	lead := seed.Lead{
		RuleID: "py-ssti", Title: "Template built from request input", Class: "template-injection",
		Surface: finding.SurfaceCode, CWE: []string{"CWE-1336"}, Severity: "high",
		File: "app.py", Line: 8, Detail: "name is part of the template text.", Fix: "Pass name as a template variable.",
	}
	fake := llm.NewFake()
	fake.Handler = func(req llm.Request, _ int) (llm.Response, error) {
		resp := llm.Response{StopReason: llm.StopEnd, Usage: llm.Usage{InputTokens: 100, OutputTokens: 50, CostKnown: true}}
		switch {
		case strings.Contains(req.System, "this step is planning"):
			resp.Text = `{"intents":[{"title":"greet template","class":"template-injection","hypothesis":"Does name reach the template?","files":["app.py"],"lead_ids":["` + leadID(lead, "fake") + `"],"priority":1}]}`
		case strings.Contains(req.System, "adversarial review"):
			resp.Text = `{"verdict":"confirmed","reason":"name is concatenated into the template"}`
		case strings.Contains(req.System, "combine into a larger"):
			resp.Text = `{"chains":[]}`
		case strings.Contains(req.System, "demonstrate one finding"):
			marker := markerRe.FindString(req.Messages[0].Text)
			b, _ := json.Marshal(map[string]any{
				"can_prove": true, "files": map[string]string{"spackle_poc/poc.py": strings.ReplaceAll(flaskPoC, "MARKER", marker)},
				"command": []string{"python", "spackle_poc/poc.py"}, "explanation": "Renders an expression through the route.",
			})
			resp.Text = string(b)
		default:
			b, _ := json.Marshal(map[string]any{"verdict": "finding", "finding": map[string]any{
				"title": "Server-side template injection in greet", "class": "template-injection", "cwe": []string{"CWE-1336"},
				"file": "app.py", "start_line": 8, "end_line": 8, "symbol": "greet",
				"cvss_vector": sqlVector, "description": "name is concatenated into the template text.",
				"flow":        []map[string]any{{"role": "sink", "file": "app.py", "line": 8, "quote": `return render_template_string("Hello " + request.args.get("name", ""))`}},
				"fix_summary": "Pass name as a template variable.", "confidence": "high", "confidence_reason": "Read the sink.",
			}})
			resp.Text = string(b)
		}
		return resp, nil
	}

	scan := func(install bool) (finding.Finding, string) {
		t.Helper()
		cfg := config.Default()
		cfg.StateDir = filepath.Join(t.TempDir(), ".spackle")
		cfg.Model = config.Model{Provider: "ollama", Model: "scripted"}
		off := false
		cfg.Fix.Enabled = &off
		cfg.Sandbox.InstallDependencies = install
		res, err := Run(ctx, Options{
			Target: root, Config: cfg, Seeders: []seed.Seeder{fakeSeeder{name: "fake", leads: []seed.Lead{lead}}},
			ProviderFactory: func(config.Model) (llm.Provider, error) { return llm.NewRedacting(fake), nil },
			DetectRuntime:   func(context.Context, string) (sandbox.Runtime, error) { return rt, nil },
		})
		if err != nil {
			t.Fatal(err)
		}
		if len(res.Run.Findings) != 1 {
			t.Fatalf("findings = %d", len(res.Run.Findings))
		}
		return res.Run.Findings[0], res.RunDir
	}

	without, _ := scan(false)
	if without.Proof.Status == finding.ProofDemonstrated {
		t.Fatalf("the proof ran without Flask installed: %+v", without.Proof)
	}
	if lvl := without.Confidence.Level; lvl != finding.ConfidenceHigh && lvl != finding.ConfidencePlausible {
		t.Errorf("without the install the confidence is %q, want high or plausible", lvl)
	}
	if !strings.Contains(without.Proof.Result+without.Proof.Reason, "flask") {
		t.Errorf("the failed proof does not say Flask is missing: %+v", without.Proof)
	}

	with, runDir := scan(true)
	// The registry times out through the egress proxy now and then on CI
	// runners (#415): scan once more, with a new proxy, when the install
	// failed for that reason only.
	if runs, _, _ := gateEvents(t, runDir); len(runs) > 0 && runs[0].Purpose == "dependency-install" && runs[0].ExitCode != 0 {
		if ev, _ := os.ReadFile(filepath.Join(runDir, filepath.FromSlash(runs[0].OutputRef))); registryFlake(string(ev)) {
			t.Logf("the install timed out reaching the registry; scanning once more:\n%s", ev)
			with, runDir = scan(true)
		}
	}
	var volume string
	t.Cleanup(func() {
		if volume != "" {
			cli := "docker"
			if rt.Name() == "podman" {
				cli = "podman"
			}
			_ = exec.Command(cli, "volume", "rm", "-f", volume).Run() //nolint:gosec // G204: the runtime's own CLI and a volume name Spackle made
		}
	})
	runs, _, _ := gateEvents(t, runDir)
	if len(runs) == 0 || runs[0].Purpose != "dependency-install" || runs[0].ExitCode != 0 {
		t.Fatalf("sandbox events = %+v, want the dependency install first", runs)
	}
	evidence, err := os.ReadFile(filepath.Join(runDir, filepath.FromSlash(runs[0].OutputRef)))
	if err != nil {
		t.Fatal(err)
	}
	for _, line := range strings.Split(string(evidence), "\n") {
		if v, ok := strings.CutPrefix(line, "volume: "); ok {
			volume = v
		}
	}
	if with.Proof.Status != finding.ProofDemonstrated || with.Confidence.Level != finding.ConfidenceDemonstrated {
		t.Fatalf("the proof was not demonstrated with Flask installed: %+v\ninstall evidence:\n%s", with.Proof, evidence)
	}
	if !strings.Contains(with.Proof.Isolation, "network none") {
		t.Fatalf("isolation = %q", with.Proof.Isolation)
	}
	if entries, _ := os.ReadDir(root); len(entries) != 2 {
		t.Fatalf("the sandbox left files in the target: %v", entries)
	}
}
