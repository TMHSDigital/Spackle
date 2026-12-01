package engine

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/TMHSDigital/spackle/internal/finding"
)

func TestDebugGoNamedTestKeepsOtherTestsAsARegressionGate(t *testing.T) {
	for _, tc := range []struct {
		name            string
		breaksOtherTest bool
		otherTestFails  bool
		customSingle    bool
		attempts        int
	}{
		{"clean fix", false, false, false, 1},
		{"new regression", true, false, false, 2},
		{"another baseline failure", false, true, false, 1},
		{"custom single-test command", false, false, true, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			const buggyGo = "package calc\nfunc Add(a, b int) int {\n\treturn a - b\n}\n"
			const fixedGo = "package calc\nfunc Add(a, b int) int {\n\treturn a + b\n}\n"
			rt := &debugRuntime{
				calcFile: "calc.go", repro: "go test -count=1 -run ^TestAdd$ ./...",
				suite: "go test ./...", suiteWithoutTarget: "go test -skip ^TestAdd$ ./...",
				suiteBreaksOnPatch: tc.breaksOtherTest, otherTestFails: tc.otherTestFails,
			}
			o := debugOpts(t, debugModel{fix: fixedGo, file: "calc.go", line: 3}.provider(), rt)
			root := t.TempDir()
			t.Setenv("GIT_CEILING_DIRECTORIES", filepath.Dir(root))
			files := map[string]string{
				"go.mod":       "module example.com/calc\n\ngo 1.26\n",
				"calc.go":      buggyGo,
				"calc_test.go": "package calc\nimport \"testing\"\nfunc TestAdd(t *testing.T) {\n\tif Add(1, 2) != 3 { t.Fatal(\"wrong sum\") }\n}\n",
			}
			for file, content := range files {
				if err := os.WriteFile(filepath.Join(root, file), []byte(content), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			o.Target, o.Test, o.Config.Fix.MaxAttempts = root, "TestAdd", tc.attempts
			if tc.customSingle {
				o.Config.Test.Single = []string{"go", "test", "-count=1", "-run", "^{name}$", "./..."}
			}
			res, err := Debug(context.Background(), o)
			if err != nil {
				t.Fatal(err)
			}
			f := oneFinding(t, res)
			purposes := "repro,tests-baseline,fix-compile,fix-verify"
			switch {
			case tc.breaksOtherTest:
				if f.Status != finding.StatusOpen || f.Remediation.Patch != "" {
					t.Fatalf("regressing patch was accepted: status=%s patch=%q", f.Status, f.Remediation.Patch)
				}
				if !strings.Contains(f.Remediation.Verification, "passed before the patch and fail after it") {
					t.Fatalf("verification = %q", f.Remediation.Verification)
				}
				purposes += ",fix-tests,fix-compile,fix-verify,fix-tests"
			case tc.otherTestFails || tc.customSingle:
				want := "the test suite excluding TestAdd was not used because it does not pass on the unmodified code"
				if tc.customSingle {
					want = "the test suite was not used because it does not pass on the unmodified code"
				}
				if f.Status != finding.StatusPatchAvailable || !strings.Contains(f.Remediation.Verification, want) {
					t.Fatalf("status=%s verification=%q", f.Status, f.Remediation.Verification)
				}
			default:
				if f.Status != finding.StatusPatchAvailable || !strings.Contains(f.Remediation.Verification, "the test suite excluding TestAdd still passes") {
					t.Fatalf("status=%s verification=%q", f.Status, f.Remediation.Verification)
				}
				purposes += ",fix-tests"
			}
			if got := strings.Join(rt.purposes(t, res.RunDir), ","); got != purposes {
				t.Fatalf("sandbox purposes = %s", got)
			}
		})
	}
}
