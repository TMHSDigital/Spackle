package cli

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/TMHSDigital/spackle/internal/controls"
	"github.com/TMHSDigital/spackle/internal/engine"
	"github.com/TMHSDigital/spackle/internal/report"
)

// scorecardNow is the clock of the scorecard command; tests replace it.
var scorecardNow = time.Now

func runScorecard(env Env, args []string) int {
	fs := newFlagSet(env, "scorecard", "[run-id]", "Write a scorecard against CISA's Cybersecurity Performance Goals 2.0 from a stored run and a\nquestionnaire about the controls no scan can see. Each goal is met, partly met, not met or not\nassessed; a goal is met only when the questionnaire says so and the run found nothing against it.\nThe gaps are listed cheapest high-impact first, by CISA's own ratings. The run id may be a unique\nprefix, or \"latest\" (the default).")
	var g globalFlags
	g.registerGroups(fs, flagsConfig)
	answersFile := fs.String("answers", "", "questionnaire `file` with the answers (TOML); without it every goal the run found nothing against is not assessed")
	questionnaire := fs.Bool("questionnaire", false, "print an empty questionnaire file to fill in, and nothing else")
	format := fs.String("format", "markdown", "scorecard `format`: markdown, html or json")
	out := fs.String("out", "", "`file` to write the scorecard to instead of standard output")
	pos, err := parseInterleaved(fs, args)
	if err != nil {
		return flagExit(err)
	}
	if *questionnaire {
		if len(pos) > 0 || *answersFile != "" {
			fmt.Fprintln(env.Stderr, "spackle scorecard: --questionnaire prints the questionnaire only: it takes no run and no --answers.")
			return ExitUsage
		}
		env.setResult(struct {
			Questions []controls.Question `json:"questions"`
		}{controls.Questions})
		if !env.JSON {
			fmt.Fprint(env.Stdout, controls.QuestionnaireTemplate())
		}
		return ExitOK
	}
	if len(pos) > 1 {
		fmt.Fprintf(env.Stderr, "spackle scorecard: expected one run id, got %d.\n", len(pos))
		return ExitUsage
	}
	if *format != "markdown" && *format != "html" && *format != "json" {
		fmt.Fprintf(env.Stderr, "spackle scorecard: --format %q is not markdown, html or json\n", *format)
		return ExitUsage
	}
	cfg, err := g.load(env.Stderr)
	if err != nil {
		fmt.Fprintf(env.Stderr, "spackle scorecard: %v\n", err)
		return ExitUsage
	}
	answers := map[string]controls.Answer{}
	if *answersFile != "" {
		if answers, err = controls.LoadAnswers(*answersFile); err != nil {
			fmt.Fprintf(env.Stderr, "spackle scorecard: %v\n", err)
			return ExitUsage
		}
	}
	id := "latest"
	if len(pos) == 1 {
		id = pos[0]
	}
	runDir, err := engine.ResolveRun(cfg.StateDir, id)
	if err != nil {
		fmt.Fprintf(env.Stderr, "spackle scorecard: %v\n", err)
		return ExitUsage
	}
	run, err := report.Load(runDir)
	if err != nil {
		fmt.Fprintf(env.Stderr, "spackle scorecard: %v\n", err)
		return ExitError
	}
	if run.ID == "" {
		run.ID = filepath.Base(runDir)
	}
	sc := controls.Build(run, answers, scorecardNow())
	env.setResult(sc)

	var body []byte
	switch *format {
	case "json":
		if body, err = json.MarshalIndent(sc, "", "  "); err == nil {
			body = append(body, '\n')
		}
	case "html":
		body, err = controls.HTML(sc)
	default:
		body = []byte(controls.Markdown(sc))
	}
	if err != nil {
		fmt.Fprintf(env.Stderr, "spackle scorecard: %v\n", err)
		return ExitError
	}
	summary := fmt.Sprintf("%d goals: %d met, %d partly met, %d not met, %d not assessed", len(sc.Goals),
		sc.Counts[controls.StatusMet], sc.Counts[controls.StatusPartlyMet], sc.Counts[controls.StatusNotMet], sc.Counts[controls.StatusNotAssessed])
	if *out != "" {
		if err := os.WriteFile(*out, body, 0o600); err != nil {
			fmt.Fprintf(env.Stderr, "spackle scorecard: %v\n", err)
			return ExitError
		}
		fmt.Fprintf(env.human(), "Wrote the scorecard of run %s to %s: %s.\n", run.ID, filepath.ToSlash(*out), summary)
		return ExitOK
	}
	if !env.JSON {
		_, _ = env.Stdout.Write(body)
	}
	return ExitOK
}
