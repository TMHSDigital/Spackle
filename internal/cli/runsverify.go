package cli

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/TMHSDigital/spackle/internal/engine"
	"github.com/TMHSDigital/spackle/internal/ledger"
	"github.com/TMHSDigital/spackle/internal/report"
)

// chainReport is what "spackle runs verify --format json" prints.
type chainReport struct {
	RunID string `json:"run_id"`
	// Status is intact, broken or not-chained.
	Status string `json:"status"`
	ledger.Result
	// RenderedAtSeq is the event the stored JSON report was rendered at,
	// when that is not the last one; 0 otherwise.
	RenderedAtSeq int `json:"rendered_at_seq,omitempty"`
}

func runRunsVerify(env Env, args []string) int {
	fs := newFlagSet(env, "runs verify", "<run-id|latest>", "Check that a stored run was not edited after Spackle wrote it: walk the hash chain of its ledger\nand the hash of every evidence file it lists, and print the first break.\nExits 0 when the chain is intact, 1 on a break. A run made before the chain is reported as\nnot chained, with exit 0. This does not re-run proofs: \"spackle verify\" does that.")
	var g globalFlags
	g.registerGroups(fs, flagsConfig)
	format := fs.String("format", "text", "output `format`: text or json")
	pos, err := parseInterleaved(fs, args)
	if err != nil {
		return flagExit(err)
	}
	if env.JSON {
		*format = "json"
	}
	if len(pos) > 1 {
		fmt.Fprintf(env.Stderr, "spackle runs verify: expected one run id, got %d.\n", len(pos))
		return ExitUsage
	}
	if *format != "text" && *format != "json" {
		fmt.Fprintf(env.Stderr, "spackle runs verify: unknown format %q: choose text or json\n", *format)
		return ExitUsage
	}
	cfg, err := g.load(env.Stderr)
	if err != nil {
		fmt.Fprintf(env.Stderr, "spackle runs verify: %v\n", err)
		return ExitUsage
	}
	id := "latest"
	if len(pos) == 1 {
		id = pos[0]
	}
	runDir, err := engine.ResolveRun(cfg.StateDir, id)
	if err != nil {
		fmt.Fprintf(env.Stderr, "spackle runs verify: %v\n", err)
		return ExitUsage
	}
	res, err := ledger.Verify(runDir)
	if err != nil {
		fmt.Fprintf(env.Stderr, "spackle runs verify: %v\n", err)
		return ExitError
	}
	out := chainReport{RunID: filepath.Base(runDir), Result: res}
	if res.Intact() {
		out.RenderedAtSeq = checkRenderedHead(runDir, &out.Result)
	}
	code := ExitOK
	switch {
	case !out.Chained:
		out.Status = "not-chained"
	case out.Break != nil:
		out.Status, code = "broken", ExitFindings
	default:
		out.Status = "intact"
	}
	if *format == "json" {
		enc := json.NewEncoder(env.Stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(out); err != nil {
			fmt.Fprintf(env.Stderr, "spackle runs verify: %v\n", err)
			return ExitError
		}
		return code
	}
	switch out.Status {
	case "not-chained":
		fmt.Fprintf(env.Stdout, "Run %s predates the evidence chain: its ledger (%d events) carries no hashes, so it cannot be checked. Runs made by this version of Spackle on are chained.\n", out.RunID, out.Events)
	case "broken":
		fmt.Fprintf(env.Stdout, "chain broken: %s\n", report.CleanText(out.Break.Message))
	default:
		fmt.Fprintf(env.Stdout, "chain intact: %d events, %d evidence files, head %s\n", out.Events, out.EvidenceFiles, out.Head)
		if out.RenderedAtSeq > 0 {
			fmt.Fprintf(env.Stdout, "The stored reports were rendered at event %d; the events after it were added later (by spackle verify, or a run that stopped before its reports were rewritten).\n", out.RenderedAtSeq)
		}
	}
	if len(out.Unlisted) > 0 {
		fmt.Fprintf(env.Stdout, "Not listed in the ledger, so not covered by the chain (this is not a break): %s\n", report.CleanText(strings.Join(out.Unlisted, ", ")))
	}
	return code
}

// checkRenderedHead compares the chain head the stored JSON report was
// rendered from with the ledger. The chain carries the hash of each line
// in the line after it, so an edit of the last line shows only against a
// head recorded elsewhere. A head that matches no line is a break; one
// that matches an earlier line means events were appended after the
// reports were written, and its event number is returned. A report that is
// missing, unreadable or from before the chain is not compared.
func checkRenderedHead(runDir string, res *ledger.Result) int {
	raw, err := os.ReadFile(report.OutputFile(runDir, "json")) //nolint:gosec // inside the run directory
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
