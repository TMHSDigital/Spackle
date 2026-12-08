package ledger

import "testing"

// The outcome, verdict, reject stage, mode and command words are stored in
// ledgers and read by reports, exit codes, --resume and other tools. A
// renamed constant must not change the word.
func TestStoredWordsDoNotChange(t *testing.T) {
	for got, want := range map[string]string{
		OutcomeCompleted: "completed", OutcomeBudgetExhausted: "budget-exhausted",
		OutcomeInterrupted: "interrupted", OutcomeFailed: "failed", OutcomeIncomplete: "incomplete", OutcomeProviderFailed: "provider-failed",
		VerdictConfirmed: "confirmed", VerdictDismissed: "dismissed",
		VerdictDemonstrated: "demonstrated", VerdictNotReproduced: "not-reproduced",
		VerdictFixed: "fixed", VerdictFixUnverified: "fix-unverified", VerdictFixRejected: "fix-rejected",
		VerdictStillReproduces: "still-reproduces", VerdictNoLongerReproduces: "no-longer-reproduces",
		VerdictInconclusive: "inconclusive",
		RejectEngine:        "engine", RejectSeed: "seed", RejectDAST: "dast",
		ModeAgentic: "agentic", ModeDeterministic: "deterministic",
		CommandScan: "scan", CommandDebug: "debug",
	} {
		if got != want {
			t.Errorf("stored word %q, want %q", got, want)
		}
	}
	if len(Outcomes()) != 6 {
		t.Errorf("Outcomes() = %v, want the six outcomes", Outcomes())
	}
}
