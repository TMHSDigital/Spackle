package seed

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// fuzzParsers are the scanner report parsers, in the order a fuzz input's
// first byte picks them.
var fuzzParsers = []struct {
	name  string
	parse func([]byte, string, *parseStats) ([]Lead, error)
}{
	{"gitleaks", gitleaksLeads},
	{"hadolint", hadolintLeads},
	{"osv-scanner", osvLeads},
	{"semgrep", semgrepLeads},
	{"trivy", trivyLeads},
}

// FuzzScannerReports feeds arbitrary bytes to every scanner report parser
// (#203). A report comes from a program run on untrusted content, so a
// parser must not panic on it, and every lead it returns must point at a
// file inside the root, by a forward-slash relative path.
func FuzzScannerReports(f *testing.F) {
	root := f.TempDir()
	for rel, content := range plantedScannerTree() {
		p := filepath.Join(root, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			f.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
			f.Fatal(err)
		}
	}
	reports := map[string]string{
		"gitleaks": "gitleaks-8.30.1.json", "hadolint": "hadolint-2.15.1.json",
		"semgrep": "semgrep-1.187.0.json", "trivy": "trivy-0.76.2.json",
	}
	for i, p := range fuzzParsers {
		if file, ok := reports[p.name]; ok {
			raw, err := os.ReadFile(filepath.Join("testdata", "real", file))
			if err != nil {
				f.Fatal(err)
			}
			f.Add(uint8(i), []byte(strings.ReplaceAll(string(raw), realRootPlaceholder, filepath.ToSlash(root))))
		}
		f.Add(uint8(i), []byte(`{}`))
		f.Add(uint8(i), []byte(`[]`))
		f.Add(uint8(i), []byte(`null`))
	}
	f.Add(uint8(2), []byte(`{"results":[{"source":{"path":"../outside/package-lock.json","type":"lockfile"},"packages":[{"package":{"name":"lib","version":"1.0.0","ecosystem":"npm"},"vulnerabilities":[{"id":"GHSA-x","summary":"s"}]}]}]}`))
	f.Add(uint8(3), []byte(`{"results":[{"check_id":"a.b.c","path":"/etc/passwd","start":{"line":1},"end":{"line":1},"extra":{"message":"m","severity":"ERROR","metadata":{"cwe":["CWE-89: x"]}}}]}`))

	f.Fuzz(func(t *testing.T, which uint8, data []byte) {
		p := fuzzParsers[int(which)%len(fuzzParsers)]
		var st parseStats
		leads, err := p.parse(data, root, &st)
		if err != nil {
			return
		}
		for _, l := range leads {
			if l.File == "" {
				continue // a lead with no file is allowed (not tied to a path)
			}
			native := filepath.FromSlash(l.File)
			if strings.Contains(l.File, `\`) || !filepath.IsLocal(native) {
				t.Fatalf("%s lead %s has file %q, want a forward-slash path inside the root", p.name, l.RuleID, l.File)
			}
		}
	})
}

// FuzzInfraReaders feeds arbitrary text to the Dockerfile, Kubernetes,
// Terraform and workflow checks (#203). They must not panic, and every
// lead is on a line of the file it was given.
func FuzzInfraReaders(f *testing.F) {
	readers := []struct {
		rel  string
		read func(rel, text string) []Lead
	}{
		{"Dockerfile", dockerLeads},
		{"deploy.yaml", k8sLeads},
		{"main.tf", terraformLeads},
		{".github/workflows/ci.yml", workflowLeads},
	}
	for i, s := range []string{
		"FROM ubuntu:latest\nUSER root\nRUN curl http://x | sh\n",
		"apiVersion: v1\nkind: Pod\nspec:\n  hostNetwork: true\n  containers:\n    - name: a\n      securityContext:\n        privileged: true\n",
		"resource \"aws_s3_bucket\" \"b\" {\n  acl = \"public-read\"\n}\n",
		"on: pull_request_target\njobs:\n  a:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n        with:\n          ref: ${{ github.event.pull_request.head.sha }}\n      - run: echo \"${{ github.event.issue.title }}\"\n",
	} {
		f.Add(uint8(i), s)
		f.Add(uint8(i), strings.ReplaceAll(s, "\n", "\r\n"))
	}
	f.Fuzz(func(t *testing.T, which uint8, text string) {
		if len(text) > 1<<16 {
			return
		}
		r := readers[int(which)%len(readers)]
		lines := strings.Count(text, "\n") + 1
		for _, l := range r.read(r.rel, text) {
			if l.Line < 0 || l.Line > lines || l.EndLine > lines || (l.EndLine != 0 && l.EndLine < l.Line) {
				t.Fatalf("%s lead %s has lines %d-%d, the file has %d", r.rel, l.RuleID, l.Line, l.EndLine, lines)
			}
		}
	})
}
