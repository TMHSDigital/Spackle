package engine

import (
	"context"
	"encoding/json"
	"os"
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

// phpFixture is the bench fixture the test proves: a script that appends
// the file query parameter to a directory and passes it to readfile.
const phpFixture = "../../bench/corpus/php-path-traversal-01"

// phpFixed confines the name the way the fix should.
const phpFixed = `<?php
$base = realpath(__DIR__ . '/../reports');
$file = basename($_GET['file'] ?? '');
$path = realpath($base . '/' . $file);
if ($file === '' || $path === false || strpos($path, $base . DIRECTORY_SEPARATOR) !== 0 || !is_file($path)) {
    http_response_code(404);
    exit('not found');
}
header('Content-Type: text/plain');
readfile($path);
`

// phpPoC starts PHP's built-in server on the copy of the target, writes a
// file of its own under /tmp, and asks the script for it through ../. It
// prints the marker only when the response is that file's content.
const phpPoC = `<?php
$witness = sys_get_temp_dir() . '/spackle-poc-witness.txt';
file_put_contents($witness, 'read-through-traversal');
$server = proc_open(['php', '-S', '127.0.0.1:8099', '-t', 'public'], [1 => ['file', '/dev/null', 'w'], 2 => ['file', '/dev/null', 'w']], $pipes);
for ($i = 0; $i < 50; $i++) {
    $sock = @fsockopen('127.0.0.1', 8099);
    if ($sock) {
        fclose($sock);
        break;
    }
    usleep(100000);
}
$name = str_repeat('../', 12) . ltrim($witness, '/');
$body = @file_get_contents('http://127.0.0.1:8099/download.php?file=' . rawurlencode($name));
proc_terminate($server);
if ($body !== 'read-through-traversal') {
    fwrite(STDERR, "the script did not return the file outside its directory\n");
    exit(1);
}
echo "MARKER\n";
`

// TestIntegrationRealSandboxPHPProofAndFix proves a PHP bench fixture in
// the php:cli image, through PHP's built-in web server on the loopback
// address of a container with no network, and accepts a fix because the
// same proof then fails (#228). The model is scripted.
func TestIntegrationRealSandboxPHPProofAndFix(t *testing.T) {
	if testing.Short() && os.Getenv("SPACKLE_REQUIRE_RUNTIME") != "1" {
		t.Skip("skipped in short mode: this test starts a container")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Minute)
	defer cancel()
	rt, err := sandbox.Detect(ctx, "auto")
	if err != nil {
		if os.Getenv("SPACKLE_REQUIRE_RUNTIME") == "1" {
			t.Fatalf("a container runtime is required here: %v", err)
		}
		t.Skip("no container runtime found; install Docker or Podman to run sandbox tests")
	}
	image := config.Default().Sandbox.Images["php"]
	if !rt.ImagePresent(ctx, image) {
		if err := rt.Pull(ctx, image); err != nil {
			if os.Getenv("SPACKLE_REQUIRE_RUNTIME") == "1" {
				t.Fatalf("pull %s: %v", image, err)
			}
			t.Skipf("sandbox image %s could not be pulled: %v", image, err)
		}
	}

	root := filepath.Join(t.TempDir(), "site")
	script := filepath.Join("public", "download.php")
	var original []byte
	for _, rel := range []string{script, filepath.Join("reports", "2026-q4.txt")} {
		data, err := os.ReadFile(filepath.Join(phpFixture, rel))
		if err != nil {
			t.Fatal(err)
		}
		if rel == script {
			original = data
		}
		if err := os.MkdirAll(filepath.Join(root, filepath.Dir(rel)), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(root, rel), data, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	vector, _ := finding.DefaultVector("path-traversal")
	lead := seed.Lead{
		RuleID: "php-file-from-request", Title: "File path from a request value", Class: "path-traversal",
		Surface: finding.SurfaceCode, CWE: []string{"CWE-22"}, Severity: "high",
		File: "public/download.php", Line: 14, Detail: "The file parameter reaches readfile.", Fix: "Confine the name.",
	}

	fake := llm.NewFake()
	fake.Handler = func(req llm.Request, _ int) (llm.Response, error) {
		resp := llm.Response{StopReason: llm.StopEnd, Usage: llm.Usage{InputTokens: 100, OutputTokens: 50, CostKnown: true}}
		switch {
		case strings.Contains(req.System, "this step is planning"):
			resp.Text = planFor(leadID(lead, "fake"))
		case strings.Contains(req.System, "adversarial review"):
			resp.Text = `{"verdict":"confirmed","reason":"the file parameter is appended to the directory unchecked"}`
		case strings.Contains(req.System, "combine into a larger"):
			resp.Text = `{"chains":[]}`
		case strings.Contains(req.System, "demonstrate one finding"):
			marker := markerRe.FindString(req.Messages[0].Text)
			b, _ := json.Marshal(map[string]any{
				"can_prove": true, "files": map[string]string{"spackle_poc/poc.php": strings.ReplaceAll(phpPoC, "MARKER", marker)},
				"command": []string{"php", "spackle_poc/poc.php"}, "explanation": "Requests a file outside the reports directory through PHP's built-in server.",
			})
			resp.Text = string(b)
		case strings.Contains(req.System, "fix one finding"):
			b, _ := json.Marshal(map[string]any{"files": map[string]string{"public/download.php": phpFixed}, "why": "Only a base name inside the reports directory is served."})
			resp.Text = string(b)
		default:
			b, _ := json.Marshal(map[string]any{"verdict": "finding", "finding": map[string]any{
				"title": "Path traversal in download.php", "class": "path-traversal", "cwe": []string{"CWE-22"},
				"file": "public/download.php", "start_line": 14, "end_line": 14, "symbol": "download.php",
				"cvss_vector": vector, "description": "The file query parameter is appended to the reports directory and read.",
				"flow":        []map[string]any{{"role": "sink", "file": "public/download.php", "line": 14, "quote": "readfile($path);"}},
				"fix_summary": "Take the base name and check the resolved path.", "confidence": "high", "confidence_reason": "Read the sink.",
			}})
			resp.Text = string(b)
		}
		return resp, nil
	}

	cfg := config.Default()
	cfg.StateDir = filepath.Join(t.TempDir(), ".spackle")
	cfg.Model = config.Model{Provider: "ollama", Model: "scripted"}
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
	f := res.Run.Findings[0]
	if f.Proof.Status != finding.ProofDemonstrated {
		t.Fatalf("the PHP proof was not demonstrated in a real container: %+v", f.Proof)
	}
	// php runs only in the PHP image, so a demonstrated proof ran there.
	if f.Proof.Command != "php spackle_poc/poc.php" || !strings.Contains(f.Proof.Isolation, "network none") {
		t.Fatalf("proof command = %q, isolation = %q", f.Proof.Command, f.Proof.Isolation)
	}
	if f.Status != finding.StatusPatchAvailable || !strings.HasPrefix(f.Remediation.Verification, "verified: ") {
		t.Fatalf("the fix was not verified: status=%s verification=%q", f.Status, f.Remediation.Verification)
	}
	if got, _ := os.ReadFile(filepath.Join(root, script)); string(got) != string(original) {
		t.Fatal("the target was modified on the host")
	}
}
