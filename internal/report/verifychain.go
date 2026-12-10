package report

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"

	"github.com/TMHSDigital/spackle/internal/ledger"
)

// Chain statuses of a stored run.
const (
	ChainIntact     = "intact"
	ChainBroken     = "broken"
	ChainNotChained = "not-chained"
)

// ChainReport is the result of checking a stored run's evidence chain, as
// "spackle runs verify --json" prints it and the MCP verify_chain tool
// returns it.
type ChainReport struct {
	RunID string `json:"run_id"`
	// Status is intact, broken or not-chained.
	Status string `json:"status"`
	ledger.Result
	// RenderedAtSeq is the event the stored JSON report was rendered at,
	// when that is not the last one; 0 otherwise.
	RenderedAtSeq int `json:"rendered_at_seq,omitempty"`
}

// VerifyChain walks the hash chain of a stored run's ledger and the hash of
// every evidence file it lists, and compares the chain head the stored JSON
// report was rendered from. It does not re-run proofs.
func VerifyChain(runDir string) (ChainReport, error) {
	res, err := ledger.Verify(runDir)
	if err != nil {
		return ChainReport{}, err
	}
	out := ChainReport{RunID: filepath.Base(runDir), Result: res}
	if res.Intact() {
		out.RenderedAtSeq = checkRenderedHead(runDir, &out.Result)
	}
	switch {
	case !out.Chained:
		out.Status = ChainNotChained
	case out.Break != nil:
		out.Status = ChainBroken
	default:
		out.Status = ChainIntact
	}
	return out, nil
}

// checkRenderedHead compares the chain head the stored JSON report was
// rendered from with the ledger. The chain carries the hash of each line
// in the line after it, so an edit of the last line shows only against a
// head recorded elsewhere. A head that matches no line is a break; one
// that matches an earlier line means events were appended after the
// reports were written, and its event number is returned. A report that is
// missing, unreadable or from before the chain is not compared.
func checkRenderedHead(runDir string, res *ledger.Result) int {
	raw, err := os.ReadFile(OutputFile(runDir, "json")) //nolint:gosec // inside the run directory
	if err != nil {
		return 0
	}
	var rep struct {
		Run struct {
			ChainHead string `json:"chain_head"`
		} `json:"run"`
	}
	if json.Unmarshal(raw, &rep) != nil || rep.Run.ChainHead == "" || rep.Run.ChainHead == res.Head {
		return 0
	}
	for i, h := range res.Heads {
		if h == rep.Run.ChainHead {
			return i + 1
		}
	}
	res.Break = &ledger.Break{Kind: ledger.BreakHead, Seq: int64(res.Events),
		Message: fmt.Sprintf("the ledger's last line (event %d) does not match the chain head reports/report.json was rendered from, and no earlier line does: the last event was edited, or the report was", res.Events)}
	return 0
}
