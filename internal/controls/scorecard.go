package controls

import (
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/TMHSDigital/spackle/internal/finding"
	"github.com/TMHSDigital/spackle/internal/report"
)

// Statuses of a goal on the scorecard.
const (
	StatusMet         = "met"
	StatusPartlyMet   = "partly-met"
	StatusNotMet      = "not-met"
	StatusNotAssessed = "not-assessed"
)

// FindingRef is a finding of the run that counts against a goal.
type FindingRef struct {
	ID       string `json:"id"`
	Title    string `json:"title"`
	Class    string `json:"class"`
	Severity string `json:"severity"`
	Location string `json:"location"`
}

// AnswerRef is an answer that counts for a goal, with its question.
type AnswerRef struct {
	Question string `json:"question"`
	Answer
}

// GoalResult is one CPG goal on the scorecard.
type GoalResult struct {
	Goal
	Status string `json:"status"`
	// Findings are the open findings of the run whose class maps to the
	// goal; Answers the answers to the questions about it.
	Findings []FindingRef `json:"findings"`
	Answers  []AnswerRef  `json:"answers"`
	// Covered is true when the scan looks for flaws that map to the goal.
	Covered bool   `json:"scan_covers"`
	Note    string `json:"note"`
}

// Scorecard is a CPG scorecard of one run and one questionnaire.
type Scorecard struct {
	Generated  time.Time         `json:"generated"`
	Frameworks map[string]string `json:"frameworks"`
	Run        struct {
		ID      string    `json:"id"`
		Target  string    `json:"target"`
		Started time.Time `json:"started"`
	} `json:"run"`
	Answered int            `json:"answered"`
	Goals    []GoalResult   `json:"goals"`
	Gaps     []GoalResult   `json:"gaps"`
	Counts   map[string]int `json:"counts"`
}

// Build makes the scorecard. A goal is met only when the questionnaire
// says it is and the run found nothing against it; a goal with no answer
// and no open finding is not assessed, whatever the scan covers, because a
// scan sees only part of what a goal asks for.
func Build(run report.Run, answers map[string]Answer, now time.Time) Scorecard {
	sc := Scorecard{Generated: now.UTC().Truncate(time.Second), Answered: len(answers), Counts: map[string]int{},
		Frameworks: map[string]string{"cpg": CPGVersion, "cis": CISVersion, "csf": CSFVersion}, Goals: []GoalResult{}, Gaps: []GoalResult{}}
	sc.Run.ID, sc.Run.Target, sc.Run.Started = run.ID, run.Target, run.StartedAt.UTC()

	covered := map[string]bool{}
	for _, m := range ClassMappings {
		for _, g := range m.CPG {
			covered[g] = true
		}
	}
	for _, goal := range Goals {
		r := GoalResult{Goal: goal, Findings: []FindingRef{}, Answers: []AnswerRef{}, Covered: covered[goal.ID]}
		for _, f := range run.Findings {
			if f.Status != finding.StatusOpen && f.Status != finding.StatusPatchAvailable {
				continue
			}
			if m, ok := ClassMappings[f.Class]; ok && slices.Contains(m.CPG, goal.ID) {
				r.Findings = append(r.Findings, FindingRef{ID: f.ID, Title: f.Title, Class: f.Class, Severity: f.Severity.Label, Location: f.Location.String()})
			}
		}
		answer := ""
		for _, q := range Questions {
			if !slices.Contains(q.Mapping.CPG, goal.ID) {
				continue
			}
			a, ok := answers[q.ID]
			if !ok {
				continue
			}
			r.Answers = append(r.Answers, AnswerRef{Question: q.Text, Answer: a})
			answer = worse(answer, a.Answer)
		}
		open := len(r.Findings) > 0
		switch {
		case answer == AnswerNo:
			r.Status, r.Note = StatusNotMet, "The questionnaire says it is not in place."
		case answer == "" && open:
			r.Status, r.Note = StatusNotMet, "The scan found open findings against it."
		case answer == "":
			r.Status = StatusNotAssessed
			if r.Covered {
				r.Note = "The scan found nothing against it in what it covers, which is too little to call it met. Answer the questionnaire to assess it."
			} else {
				r.Note = "No scan can see it and the questionnaire does not answer it."
			}
		case answer == AnswerPartly:
			r.Status, r.Note = StatusPartlyMet, "The questionnaire says it is partly in place."
		case open:
			r.Status, r.Note = StatusPartlyMet, "The questionnaire says it is in place, but the scan found open findings against it."
		default:
			r.Status, r.Note = StatusMet, "The questionnaire says it is in place and the scan found nothing against it."
		}
		sc.Counts[r.Status]++
		sc.Goals = append(sc.Goals, r)
		if r.Status == StatusNotMet || r.Status == StatusPartlyMet {
			sc.Gaps = append(sc.Gaps, r)
		}
	}
	// The cheapest gaps with the highest impact first, by CISA's own
	// ratings: impact, then cost, then ease, then how far from met.
	sort.SliceStable(sc.Gaps, func(i, j int) bool {
		a, b := sc.Gaps[i], sc.Gaps[j]
		if x, y := rank(a.Impact, impactRank), rank(b.Impact, impactRank); x != y {
			return x < y
		}
		if x, y := rank(a.Cost, costRank), rank(b.Cost, costRank); x != y {
			return x < y
		}
		if x, y := rank(a.Ease, easeRank), rank(b.Ease, easeRank); x != y {
			return x < y
		}
		if a.Status != b.Status {
			return a.Status == StatusNotMet
		}
		return a.ID < b.ID
	})
	return sc
}

var (
	impactRank = []string{"High", "Moderate", "Low"}
	costRank   = []string{"Low", "Moderate", "High"}
	easeRank   = []string{"Simple", "Moderate", "Complex"}
)

func rank(v string, order []string) int {
	if i := slices.Index(order, v); i >= 0 {
		return i
	}
	return len(order)
}

// worse returns the weaker of two answers: no, then partly, then yes.
func worse(a, b string) string {
	order := []string{AnswerNo, AnswerPartly, AnswerYes}
	if a == "" {
		return b
	}
	if slices.Index(order, b) < slices.Index(order, a) {
		return b
	}
	return a
}

// StatusLabel is a status as a person reads it.
func StatusLabel(s string) string { return strings.ReplaceAll(s, "-", " ") }
