package engine

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/TMHSDigital/spackle/internal/ledger"
	"github.com/TMHSDigital/spackle/internal/report"
	"github.com/TMHSDigital/spackle/internal/seed"
	"github.com/TMHSDigital/spackle/internal/sshsig/sshsigtest"
)

func keyPath(t *testing.T) string {
	t.Helper()
	p, _ := sshsigtest.WriteKey(t)
	return p
}

func sigFiles(t *testing.T, runDir string) []string {
	t.Helper()
	var out []string
	err := filepath.WalkDir(runDir, func(p string, _ os.DirEntry, err error) error {
		if err == nil && strings.HasSuffix(p, ".sig") {
			rel, _ := filepath.Rel(runDir, p)
			out = append(out, filepath.ToSlash(rel))
		}
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func TestRunLeavesAnIntactChain(t *testing.T) {
	o := opts(t, fakeSeeder{name: "fake", leads: []seed.Lead{sqlLead()}})
	res, err := Run(context.Background(), o)
	if err != nil {
		t.Fatal(err)
	}
	v, err := ledger.Verify(res.RunDir)
	if err != nil {
		t.Fatal(err)
	}
	// Every file the run wrote is either listed or rebuilt from the ledger.
	if !v.Intact() || len(v.Unlisted) != 0 || v.EvidenceFiles == 0 {
		t.Fatalf("Verify = %+v, want intact with every file listed", v)
	}
	events, err := ledger.Read(res.RunDir)
	if err != nil {
		t.Fatal(err)
	}
	if n := len(events); events[n-1].Type != ledger.TypeRunEnd || events[n-2].Type != ledger.TypeEvidence {
		t.Fatalf("the run ends with %s, %s; want evidence, then run.end", events[n-2].Type, events[n-1].Type)
	}
	if res.Run.ChainHead != v.Head {
		t.Fatalf("the report's chain head %s is not the ledger's %s", res.Run.ChainHead, v.Head)
	}
	md, err := os.ReadFile(report.OutputFile(res.RunDir, "md"))
	if err != nil || !strings.Contains(string(md), v.Head) {
		t.Fatalf("report.md does not show the chain head: %v", err)
	}
	if sigs := sigFiles(t, res.RunDir); len(sigs) != 0 {
		t.Fatalf("signatures written with no key configured: %v", sigs)
	}
}

func TestSignedRunSignsEveryReportAndTheLedger(t *testing.T) {
	t.Setenv("SPACKLE_TEST_SIGNING_KEY", keyPath(t))
	o := opts(t, fakeSeeder{name: "fake", leads: []seed.Lead{sqlLead()}})
	o.Config.Output.SigningKeyEnv = "SPACKLE_TEST_SIGNING_KEY"
	res, err := Run(context.Background(), o)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]bool{ledger.SigName: true}
	for _, format := range report.Formats() {
		ext, _ := report.Ext(format)
		want["reports/report."+ext+".sig"] = true
	}
	got := sigFiles(t, res.RunDir)
	for _, s := range got {
		delete(want, s)
	}
	if len(want) != 0 {
		t.Fatalf("missing signatures %v (got %v)", want, got)
	}
	sig, err := os.ReadFile(filepath.Join(res.RunDir, ledger.SigName))
	if err != nil || !strings.HasPrefix(string(sig), "-----BEGIN SSH SIGNATURE-----\n") {
		t.Fatalf("ledger.sig = %q, %v", sig, err)
	}
	if v, err := ledger.Verify(res.RunDir); err != nil || !v.Intact() || len(v.Unlisted) != 0 {
		t.Fatalf("Verify = %+v, %v: signatures must not count as evidence", v, err)
	}
}

func TestSigningKeyThatCannotBeReadRefusesTheRun(t *testing.T) {
	t.Setenv("SPACKLE_TEST_SIGNING_KEY", "")
	o := opts(t, fakeSeeder{name: "fake", leads: []seed.Lead{sqlLead()}})
	o.Config.Output.SigningKeyEnv = "SPACKLE_TEST_SIGNING_KEY"
	if _, err := Run(context.Background(), o); !errors.Is(err, ErrRefused) {
		t.Fatalf("err = %v, want a refusal", err)
	}
	if _, err := os.Stat(RunsDir(o.Config.StateDir)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("a refused run left a runs directory: %v", err)
	}
}
