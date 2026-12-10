package cli

import (
	"encoding/json"
	"fmt"

	"strings"

	"github.com/TMHSDigital/spackle/internal/engine"

	"github.com/TMHSDigital/spackle/internal/report"
)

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
	out, err := report.VerifyChain(runDir)
	if err != nil {
		fmt.Fprintf(env.Stderr, "spackle runs verify: %v\n", err)
		return ExitError
	}
	code := ExitOK
	if out.Status == report.ChainBroken {
		code = ExitFindings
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
	case report.ChainNotChained:
		fmt.Fprintf(env.Stdout, "Run %s predates the evidence chain: its ledger (%d events) carries no hashes, so it cannot be checked. Runs made by this version of Spackle on are chained.\n", out.RunID, out.Events)
	case report.ChainBroken:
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
