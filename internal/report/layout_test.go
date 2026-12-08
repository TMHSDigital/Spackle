package report

import (
	"path/filepath"
	"testing"
)

// The run directory layout is a stored format: the helpers must give the
// paths that runs already on disk use.
func TestRunLayoutIsTheStoredOne(t *testing.T) {
	run := filepath.Join("state", "runs", "20261207-120000-abcdef")
	const id = "SPK-0123ABCD"
	for _, c := range []struct{ got, want string }{
		{FindingDir(run, id), filepath.Join(run, "findings", id)},
		{FindingFile(run, id), filepath.Join(run, "findings", id, "finding.json")},
		{PoCDir(run, id), filepath.Join(run, "findings", id, "poc")},
		{PoCManifest(run, id), filepath.Join(run, "findings", id, "poc", "poc.json")},
		{PoCRef(id, "main.py"), "findings/SPK-0123ABCD/poc/main.py"},
		{EvidenceDir(run), filepath.Join(run, "evidence")},
		{FindingEvidenceDir(run, id), filepath.Join(run, "findings", id, "evidence")},
		{ExchangesDir(run), filepath.Join(run, "evidence", "exchanges")},
		{ExchangeRef("X-0003"), "evidence/exchanges/X-0003.json"},
		{OutputDir(run), filepath.Join(run, "reports")},
		{OutputFile(run, "sarif"), filepath.Join(run, "reports", "report.sarif")},
	} {
		if c.got != c.want {
			t.Errorf("got %q, want %q", c.got, c.want)
		}
	}
}
