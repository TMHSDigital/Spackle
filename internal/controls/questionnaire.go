package controls

import (
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"

	"github.com/BurntSushi/toml"
)

// Answers to a question.
const (
	AnswerYes    = "yes"
	AnswerPartly = "partly"
	AnswerNo     = "no"
)

// Question asks about a control that no scan can see.
type Question struct {
	ID      string  `json:"id"`
	Text    string  `json:"text"`
	Mapping Mapping `json:"mapping"`
}

// Questions are asked once per organization, in this order.
var Questions = []Question{
	{"asset-inventory", "Is there an up-to-date list of the organization's computers, servers, network devices and the software they run?",
		Mapping{CPG: []string{"2.A"}, CIS: []int{1, 2}, CSF: []string{"ID.AM-01", "ID.AM-02"}}},
	{"patching", "Are security updates applied to operating systems and software on a regular schedule, with a record of what is still missing?",
		Mapping{CPG: []string{"2.B"}, CIS: []int{7}, CSF: []string{"ID.RA-01", "PR.PS-02"}}},
	{"vulnerability-disclosure", "Is there a published way, such as a security.txt file or an email address, for people outside to report a security problem?",
		Mapping{CPG: []string{"2.D"}, CIS: []int{7}, CSF: []string{"ID.RA-08"}}},
	{"default-passwords", "Are default passwords changed on every device and program before it is used?",
		Mapping{CPG: []string{"3.A"}, CIS: []int{4, 5}, CSF: []string{"PR.AA-01"}}},
	{"departing-staff", "Are the accounts of staff who leave disabled on their last day?",
		Mapping{CPG: []string{"3.D"}, CIS: []int{5, 6}, CSF: []string{"PR.AA-01"}}},
	{"mfa", "Is multi-factor authentication required for email, remote access and administrator accounts?",
		Mapping{CPG: []string{"3.F"}, CIS: []int{6}, CSF: []string{"PR.AA-03"}}},
	{"least-privilege", "Do administrators use separate accounts for administration, and do accounts have only the access their work needs?",
		Mapping{CPG: []string{"3.G", "3.H"}, CIS: []int{5, 6}, CSF: []string{"PR.AA-05"}}},
	{"training", "Do all staff get cybersecurity awareness training at least once a year?",
		Mapping{CPG: []string{"3.J"}, CIS: []int{14}, CSF: []string{"PR.AT-01"}}},
	{"backups", "Are important systems and data backed up, with a copy kept apart from the network, and was a restore tested in the last year?",
		Mapping{CPG: []string{"3.O"}, CIS: []int{11}, CSF: []string{"PR.DS-11"}}},
	{"logs", "Are security logs from important systems collected in one place, where they are kept and cannot be changed?",
		Mapping{CPG: []string{"3.Q"}, CIS: []int{8}, CSF: []string{"PR.PS-04"}}},
	{"incident-response-plan", "Is there a written incident response plan, reviewed in the last year, that says who decides and whom to call?",
		Mapping{CPG: []string{"1.C"}, CIS: []int{17}, CSF: []string{"ID.IM-04"}}},
	{"service-providers", "Are the vendors and service providers with access to the organization's systems listed, with their access limited and reviewed?",
		Mapping{CPG: []string{"1.E"}, CIS: []int{15}, CSF: []string{"GV.SC-07"}}},
}

// Answer is one answer of a questionnaire file.
type Answer struct {
	ID       string `toml:"id" json:"id"`
	Answer   string `toml:"answer" json:"answer"`
	Evidence string `toml:"evidence" json:"evidence,omitempty"`
}

// maxAnswersSize bounds a questionnaire file.
const maxAnswersSize = 1 << 20

// LoadAnswers reads a questionnaire file: [[answer]] tables with id, answer
// (yes, partly or no) and an optional evidence note. A question that is
// not answered is not assessed.
func LoadAnswers(path string) (map[string]Answer, error) {
	fi, err := os.Stat(path)
	if err != nil {
		return nil, fmt.Errorf("the questionnaire file cannot be read: %w", err)
	}
	if fi.Size() > maxAnswersSize {
		return nil, fmt.Errorf("the questionnaire file %s is larger than 1 MiB", path)
	}
	raw, err := os.ReadFile(path) //nolint:gosec // the operator names their own answers file
	if err != nil {
		return nil, err
	}
	return ParseAnswers(raw)
}

// ParseAnswers parses a questionnaire file.
func ParseAnswers(raw []byte) (map[string]Answer, error) {
	var f struct {
		Answer []Answer `toml:"answer"`
	}
	md, err := toml.Decode(string(raw), &f)
	if err != nil {
		return nil, fmt.Errorf("the questionnaire file is not valid TOML: %w", err)
	}
	if un := md.Undecoded(); len(un) > 0 {
		return nil, fmt.Errorf("the questionnaire file has unknown keys %v: each [[answer]] has id, answer and evidence", un)
	}
	out := map[string]Answer{}
	var errs []error
	for i, a := range f.Answer {
		a.ID, a.Answer, a.Evidence = strings.TrimSpace(a.ID), strings.ToLower(strings.TrimSpace(a.Answer)), strings.TrimSpace(a.Evidence)
		switch {
		case !slices.ContainsFunc(Questions, func(q Question) bool { return q.ID == a.ID }):
			errs = append(errs, fmt.Errorf("answer %d: %q is not a question id; \"spackle scorecard --questionnaire\" prints them", i+1, a.ID))
		case a.Answer != AnswerYes && a.Answer != AnswerPartly && a.Answer != AnswerNo:
			errs = append(errs, fmt.Errorf("answer %d (%s): %q is not yes, partly or no; leave a question out to have it shown as not assessed", i+1, a.ID, a.Answer))
		case has(out, a.ID):
			errs = append(errs, fmt.Errorf("answer %d: %s is answered twice", i+1, a.ID))
		default:
			out[a.ID] = a
		}
	}
	return out, errors.Join(errs...)
}

func has[V any](m map[string]V, k string) bool {
	_, ok := m[k]
	return ok
}

// QuestionnaireTemplate is a questionnaire file with every question as a
// comment and no answers, to fill in.
func QuestionnaireTemplate() string {
	var b strings.Builder
	b.WriteString("# Spackle questionnaire: the controls no scan can see.\n# Uncomment the answer of each question you can answer: yes, partly or no,\n# and say in evidence what supports it. A question left out is shown as\n# not assessed, never as met.\n")
	for _, q := range Questions {
		fmt.Fprintf(&b, "\n# %s (CPG %s)\n# [[answer]]\n# id = %q\n# answer = \"yes\"\n# evidence = \"\"\n", q.Text, strings.Join(q.Mapping.CPG, ", "), q.ID)
	}
	return b.String()
}
