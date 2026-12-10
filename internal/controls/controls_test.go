package controls

import (
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/TMHSDigital/spackle/internal/finding"
	"github.com/TMHSDigital/spackle/internal/report"
)

var now = time.Date(2027, 2, 1, 12, 0, 0, 0, time.UTC)

// Every class Spackle reports maps to each framework, and every id a
// mapping or a question names is one of the cited ones.
func TestEveryClassHasAFrameworkMapping(t *testing.T) {
	classes := finding.Classes()
	if len(classes) == 0 {
		t.Fatal("no classes")
	}
	check := func(who string, m Mapping) {
		t.Helper()
		if len(m.CPG) == 0 || len(m.CIS) == 0 || len(m.CSF) == 0 {
			t.Errorf("%s: mapping %+v lacks a framework", who, m)
		}
		for _, id := range m.CPG {
			if _, ok := GoalByID(id); !ok {
				t.Errorf("%s: CPG %s is not a CPG 2.0 goal", who, id)
			}
		}
		for _, n := range m.CIS {
			if _, ok := CISControls[n]; !ok {
				t.Errorf("%s: CIS Control %d does not exist", who, n)
			}
		}
		for _, id := range m.CSF {
			if _, ok := CSFSubcategories[id]; !ok {
				t.Errorf("%s: CSF %s is not among the cited subcategories", who, id)
			}
		}
	}
	for _, c := range classes {
		m, ok := ForClass(c)
		if !ok {
			t.Errorf("class %q has no framework mapping: add it to ClassMappings", c)
			continue
		}
		check(c, m)
	}
	for c := range ClassMappings {
		if !slices.Contains(classes, c) {
			t.Errorf("ClassMappings maps %q, which is not a class", c)
		}
	}
	for _, q := range Questions {
		check("question "+q.ID, q.Mapping)
	}
}

func TestGoalsAreTheCPG2List(t *testing.T) {
	if len(Goals) != 34 {
		t.Errorf("%d goals, want the 34 of CPG 2.0", len(Goals))
	}
	seen := map[string]bool{}
	for _, g := range Goals {
		if seen[g.ID] {
			t.Errorf("goal %s twice", g.ID)
		}
		seen[g.ID] = true
		if !slices.Contains(costRank, g.Cost) || !slices.Contains(impactRank, g.Impact) || !slices.Contains(easeRank, g.Ease) || g.Title == "" {
			t.Errorf("goal %+v has a rating that is not CISA's", g)
		}
	}
	if len(CISControls) != 18 {
		t.Errorf("%d CIS Controls, want 18", len(CISControls))
	}
}

func open(id, class string) finding.Finding {
	return finding.Finding{ID: id, Class: class, Title: class, Status: finding.StatusOpen, Severity: finding.Severity{Label: "high"},
		Location: finding.Location{File: "a.go", StartLine: 1}}
}

func goal(t *testing.T, sc Scorecard, id string) GoalResult {
	t.Helper()
	i := slices.IndexFunc(sc.Goals, func(g GoalResult) bool { return g.ID == id })
	if i < 0 {
		t.Fatalf("no goal %s", id)
	}
	return sc.Goals[i]
}

// A goal is met only on a yes with nothing found against it. Without an
// answer and without findings it is not assessed, never met.
func TestScorecardStatuses(t *testing.T) {
	run := report.Run{ID: "r1", Target: "/app", Findings: []finding.Finding{
		open("SPK-00000001", "sql-injection"),                                           // 2.B
		open("SPK-00000002", "weak-hash"),                                               // 3.K
		{ID: "SPK-00000003", Class: "hardcoded-secret", Status: finding.StatusFixed},    // 3.A, 3.C: not open
		{ID: "SPK-00000004", Class: "ci-permissions", Status: finding.StatusDismissed},  // 3.H: not open
		{ID: "SPK-00000005", Class: "network-exposure", Status: finding.StatusAccepted}, // 3.S, 3.I: not open
	}}
	answers, err := ParseAnswers([]byte(`
[[answer]]
id = "patching"
answer = "yes"
evidence = "monthly patch report"

[[answer]]
id = "mfa"
answer = "yes"

[[answer]]
id = "backups"
answer = "partly"

[[answer]]
id = "training"
answer = "no"

[[answer]]
id = "least-privilege"
answer = "YES"
`))
	if err != nil {
		t.Fatal(err)
	}
	sc := Build(run, answers, now)
	for id, want := range map[string]string{
		"2.B": StatusPartlyMet,   // yes, but an open SQL injection
		"3.K": StatusNotMet,      // no answer, an open weak hash
		"3.F": StatusMet,         // yes, nothing found
		"3.O": StatusPartlyMet,   // partly
		"3.J": StatusNotMet,      // no
		"3.H": StatusMet,         // yes; the only finding was dismissed
		"3.G": StatusMet,         // the same question
		"3.A": StatusNotAssessed, // no answer, the finding is fixed
		"3.S": StatusNotAssessed, // no answer, the finding is accepted
		"4.A": StatusNotAssessed, // nothing at all
	} {
		if got := goal(t, sc, id); got.Status != want {
			t.Errorf("%s: %s (%s), want %s", id, got.Status, got.Note, want)
		}
	}
	if g := goal(t, sc, "3.A"); !g.Covered || !strings.Contains(g.Note, "too little to call it met") {
		t.Errorf("3.A note = %q", g.Note)
	}
	if g := goal(t, sc, "4.A"); g.Covered {
		t.Error("4.A is marked as covered by the scan")
	}
	for _, g := range sc.Goals {
		if g.Status == StatusMet && len(g.Answers) == 0 {
			t.Errorf("%s is met with no answer", g.ID)
		}
	}
	total := 0
	for _, n := range sc.Counts {
		total += n
	}
	if total != len(Goals) || sc.Answered != 5 {
		t.Errorf("counts %v answered %d", sc.Counts, sc.Answered)
	}

	// Gaps: impact first, then cost, then ease. All four are High impact.
	// 3.J costs Low, 3.K Moderate, 3.O and 2.B High; of those two 3.O is
	// Moderate to implement and 2.B Complex.
	var ids []string
	for _, g := range sc.Gaps {
		ids = append(ids, g.ID)
	}
	if want := []string{"3.J", "3.K", "3.O", "2.B"}; !slices.Equal(ids, want) {
		t.Errorf("gaps = %v, want %v", ids, want)
	}
}

func TestScorecardWithNothingAnsweredMeetsNothing(t *testing.T) {
	sc := Build(report.Run{ID: "r"}, nil, now)
	if sc.Counts[StatusMet] != 0 || sc.Counts[StatusNotAssessed] != len(Goals) || len(sc.Gaps) != 0 {
		t.Errorf("counts = %v, gaps %d", sc.Counts, len(sc.Gaps))
	}
}

func TestParseAnswersRefuses(t *testing.T) {
	for name, tc := range map[string]struct{ in, want string }{
		"unknown question": {"[[answer]]\nid = \"firewall\"\nanswer = \"yes\"\n", "not a question id"},
		"bad answer":       {"[[answer]]\nid = \"mfa\"\nanswer = \"mostly\"\n", "not yes, partly or no"},
		"twice":            {"[[answer]]\nid = \"mfa\"\nanswer = \"yes\"\n[[answer]]\nid = \"mfa\"\nanswer = \"no\"\n", "answered twice"},
		"unknown key":      {"[[answer]]\nid = \"mfa\"\nanswer = \"yes\"\nnote = \"x\"\n", "unknown keys"},
		"not toml":         {"answer = [", "not valid TOML"},
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := ParseAnswers([]byte(tc.in)); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("err = %v, want %q", err, tc.want)
			}
		})
	}
	// The template parses, with no answers in it.
	a, err := ParseAnswers([]byte(QuestionnaireTemplate()))
	if err != nil || len(a) != 0 {
		t.Errorf("template: %v %v", a, err)
	}
	for _, q := range Questions {
		if !strings.Contains(QuestionnaireTemplate(), q.ID) {
			t.Errorf("the template lacks %s", q.ID)
		}
	}
}

// Finding titles come from the target and answers from a file: both are
// escaped in Markdown and HTML.
func TestRenderEscapesTargetText(t *testing.T) {
	f := open("SPK-00000001", "xss")
	f.Title = `<script>alert(1)</script> [x](http://evil.test)`
	answers := map[string]Answer{"patching": {ID: "patching", Answer: AnswerYes, Evidence: "<img src=x onerror=1>"}}
	sc := Build(report.Run{ID: "r", Target: "/app", Findings: []finding.Finding{f}}, answers, now)

	md := Markdown(sc)
	if unescaped := regexp.MustCompile(`(^|[^\\])<(script|img)`); unescaped.MatchString(md) || strings.Contains(md, "[x](http") {
		t.Errorf("markdown is not escaped:\n%s", md)
	}
	for _, want := range []string{"# CPG scorecard", "2.B Mitigate Known Vulnerabilities", "partly met", "CISA Cross-Sector Cybersecurity Performance Goals 2.0"} {
		if !strings.Contains(md, want) {
			t.Errorf("markdown lacks %q", want)
		}
	}
	page, err := HTML(sc)
	if err != nil {
		t.Fatal(err)
	}
	if s := string(page); strings.Contains(s, "<script>alert") || strings.Contains(s, "<img src=x") || !strings.Contains(s, "&lt;script&gt;") {
		t.Errorf("html is not escaped")
	}
}

// docs/scorecard.md shows the tables the code holds.
func TestDocsShowTheMappings(t *testing.T) {
	b, err := os.ReadFile(filepath.Join("..", "..", "docs", "scorecard.md"))
	if err != nil {
		t.Fatal(err)
	}
	doc := strings.ReplaceAll(string(b), "\r\n", "\n")
	if !strings.Contains(doc, MappingTable()) {
		t.Errorf("docs/scorecard.md does not have the current class mapping table:\n%s", MappingTable())
	}
	if !strings.Contains(doc, QuestionTable()) {
		t.Errorf("docs/scorecard.md does not have the current questionnaire table:\n%s", QuestionTable())
	}
}
