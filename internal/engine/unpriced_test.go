package engine

import (
	"context"
	"errors"
	"os"
	"strings"
	"testing"

	"github.com/TMHSDigital/spackle/internal/config"
	"github.com/TMHSDigital/spackle/internal/llm"
	"github.com/TMHSDigital/spackle/internal/seed"
)

// stageFakes returns a provider factory that gives the stage model named
// "mystery-model" a remote fake without a price, and every other model a
// remote fake of a priced model.
func stageFakes() (priced, mystery *llm.Fake, factory func(config.Model) (llm.Provider, error)) {
	priced = script{plan: `{"intents":[]}`}.provider()
	priced.Remote, priced.ModelName = true, "claude-opus-5-5"
	mystery = llm.NewFake()
	mystery.Remote, mystery.ModelName = true, "mystery-model"
	factory = func(m config.Model) (llm.Provider, error) {
		if m.Model == "mystery-model" {
			return llm.NewRedacting(mystery), nil
		}
		return llm.NewRedacting(priced), nil
	}
	return priced, mystery, factory
}

func remoteModel(name string) config.Model {
	return config.Model{Provider: config.ProviderOpenAICompatible, Model: name, BaseURL: "https://llm.example/v1", APIKeyEnv: "LLM_KEY"}
}

// A stage on an unpriced remote model escapes a dollar cap as surely as the
// investigator would, so a run nobody confirms is refused for it too, and
// the refusal names the stage.
func TestUnpricedStageRefusesAnUnconfirmedScan(t *testing.T) {
	priced, mystery, factory := stageFakes()
	o := agenticOpts(t, priced, fakeSeeder{name: "fake", leads: []seed.Lead{sqlLead()}})
	o.ProviderFactory = factory
	o.Config.Model = remoteModel("claude-opus-5-5")
	o.Config.Stages = map[string]config.Model{config.StageReviewer: remoteModel("mystery-model")}
	o.Config.Budget.USD, o.Config.Budget.USDSet = 2.5, true

	_, err := Run(context.Background(), o)
	if !errors.Is(err, ErrRefused) || !strings.Contains(err.Error(), "reviewer") || !strings.Contains(err.Error(), `[pricing."mystery-model"]`) {
		t.Fatalf("err = %v, want a refusal naming the reviewer stage and its model", err)
	}
	if len(priced.Requests)+len(mystery.Requests) != 0 {
		t.Fatal("a refused run called a model")
	}
	if entries, _ := os.ReadDir(RunsDir(o.Config.StateDir)); len(entries) != 0 {
		t.Fatal("a refused run left a run directory")
	}

	// A dry run says what the real run would do.
	o.DryRun = true
	res, err := Run(context.Background(), o)
	if err != nil {
		t.Fatal(err)
	}
	if notes := strings.Join(res.Plan.Notes, "\n"); !strings.Contains(notes, "would be refused") || !strings.Contains(notes, "reviewer") {
		t.Errorf("dry-run notes do not say the run would be refused for the reviewer:\n%s", notes)
	}
	o.DryRun = false

	// Opting in, or a price for the model, lets it run.
	o.Config.Budget.AllowUnpriced = true
	if _, err := Run(context.Background(), o); err != nil {
		t.Fatalf("with allow_unpriced: %v", err)
	}
	o.Config.Budget.AllowUnpriced = false
	o.RunID = "20261122-120000-abcde2"
	o.Config.Pricing = map[string]config.Price{"mystery-model": {InputPerMTok: 1, OutputPerMTok: 2}}
	if _, err := Run(context.Background(), o); err != nil {
		t.Fatalf("with a price for the stage's model: %v", err)
	}
}

// debug runs the prover stage as well as the fixer, so an unpriced prover
// refuses it as an unpriced fixer does.
func TestUnpricedProverRefusesAnUnconfirmedDebug(t *testing.T) {
	_, _, factory := stageFakes()
	o := debugOpts(t, llm.NewFake(), &debugRuntime{})
	o.ProviderFactory = factory
	o.Config.Model = remoteModel("claude-opus-5-5")
	o.Config.Stages = map[string]config.Model{config.StageProver: remoteModel("mystery-model")}
	o.Config.Budget.USD, o.Config.Budget.USDSet = 2.5, true
	if _, err := Debug(context.Background(), o); !errors.Is(err, ErrRefused) || !strings.Contains(err.Error(), "prover") {
		t.Fatalf("err = %v, want a refusal naming the prover stage", err)
	}
}
