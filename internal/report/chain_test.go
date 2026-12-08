package report

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/TMHSDigital/spackle/internal/ledger"
)

func TestEveryReportCarriesTheChainHead(t *testing.T) {
	run := fixtureRun()
	for _, format := range []string{"markdown", "html", "brief", "brief-markdown", "json", "sarif"} {
		out := string(render(t, format, run))
		if !strings.Contains(out, run.ChainHead) || !strings.Contains(out, run.ID) {
			t.Errorf("%s report does not show run %s and chain head %s", format, run.ID, run.ChainHead)
		}
	}
}

// A ledger as Spackle wrote it before the evidence chain still loads and
// renders, and its reports say it predates the chain.
func TestUnchainedRunRendersWithANote(t *testing.T) {
	dir := t.TempDir()
	old := `{"seq":1,"ts":"2026-11-22T12:00:01Z","type":"run.start","data":{"run_id":"old-run","version":"0.3.0","command":"scan","target":".","target_kind":"path","mode":"deterministic"}}` + "\n" +
		`{"seq":2,"ts":"2026-11-22T12:00:02Z","type":"run.end","data":{"outcome":"completed"}}` + "\n"
	if err := os.WriteFile(filepath.Join(dir, ledger.FileName), []byte(old), 0o600); err != nil {
		t.Fatal(err)
	}
	run, err := Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	if run.Chained || run.ID != "old-run" {
		t.Fatalf("Load = chained %v, id %q", run.Chained, run.ID)
	}
	for _, format := range []string{"markdown", "html", "brief", "brief-markdown"} {
		out := render(t, format, run)
		if !bytes.Contains(out, []byte("predates the evidence chain")) {
			t.Errorf("%s report of an unchained run does not say it predates the chain", format)
		}
	}
	if out := render(t, "json", run); !bytes.Contains(out, []byte(`"chain_head": ""`)) {
		t.Errorf("json report of an unchained run has a chain head:\n%s", out)
	}
}
