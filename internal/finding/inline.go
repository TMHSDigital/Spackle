package finding

import (
	"fmt"
	"path"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// InlineDirective is the word an inline suppression comment starts with.
const InlineDirective = "spackle:ignore"

// maxInline bounds the suppression comments one scan reads, so a target
// cannot fill the ledger with them.
const maxInline = 1000

// InlineSuppression is one "spackle:ignore <rule or class> -- <reason>"
// comment in a scanned file. It accepts a finding of that rule or class on
// its own line or the line below. It is target content: it can only change
// a finding's status, never what is scanned, sent or spent.
type InlineSuppression struct {
	File   string // forward-slash path relative to the target root
	Line   int
	Target string // the rule id or class it names
	Reason string
	// Problem says why the comment accepts nothing ("" when it is valid):
	// it names no rule or class, or gives no reason.
	Problem string
}

// Where is the comment's file and line.
func (s InlineSuppression) Where() string { return s.File + ":" + strconv.Itoa(s.Line) }

// Comment markers by file extension. A file of another kind is read with
// all of them.
var (
	slashExt = map[string]bool{".go": true, ".js": true, ".jsx": true, ".mjs": true, ".cjs": true, ".ts": true, ".tsx": true, ".java": true,
		".c": true, ".h": true, ".cc": true, ".cpp": true, ".hpp": true, ".cs": true, ".kt": true, ".kts": true, ".swift": true, ".rs": true,
		".php": true, ".scala": true, ".dart": true, ".groovy": true, ".gradle": true, ".css": true, ".scss": true, ".less": true, ".proto": true, ".sol": true,
		".vue": true, ".svelte": true}
	hashExt = map[string]bool{".py": true, ".rb": true, ".sh": true, ".bash": true, ".zsh": true, ".yaml": true, ".yml": true, ".toml": true,
		".tf": true, ".hcl": true, ".ps1": true, ".pl": true, ".r": true, ".conf": true, ".cfg": true, ".env": true, ".php": true, ".properties": true}
	dashExt   = map[string]bool{".sql": true, ".lua": true, ".hs": true}
	htmlExt   = map[string]bool{".html": true, ".htm": true, ".xml": true, ".vue": true, ".svelte": true, ".md": true}
	hashNames = map[string]bool{"dockerfile": true, "makefile": true, "containerfile": true}
)

// commentRE finds the directive right after a comment marker that starts
// the line or follows a space, so the words inside a string literal do not
// count.
func commentRE(markers []string) *regexp.Regexp {
	q := make([]string, len(markers))
	for i, m := range markers {
		q[i] = regexp.QuoteMeta(m)
	}
	return regexp.MustCompile(`(?:^|\s)(?:` + strings.Join(q, "|") + `)\s*` + regexp.QuoteMeta(InlineDirective) + `(?:\s+(.*))?$`)
}

var (
	slashRE = commentRE([]string{"//", "/*"})
	hashRE  = commentRE([]string{"#"})
	dashRE  = commentRE([]string{"--"})
	htmlRE  = commentRE([]string{"<!--"})
	anyRE   = commentRE([]string{"//", "/*", "#", "--", "<!--"})
	// targetRE is a rule id or a class: no spaces, no wildcard.
	targetRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.:/-]*$`)
)

func commentREs(rel string) []*regexp.Regexp {
	base := strings.ToLower(path.Base(rel))
	ext := path.Ext(base)
	var out []*regexp.Regexp
	if slashExt[ext] {
		out = append(out, slashRE)
	}
	if hashExt[ext] || hashNames[base] {
		out = append(out, hashRE)
	}
	if dashExt[ext] {
		out = append(out, dashRE)
	}
	if htmlExt[ext] {
		out = append(out, htmlRE)
	}
	if len(out) == 0 {
		out = []*regexp.Regexp{anyRE}
	}
	return out
}

// ParseInline returns the suppression comments of one file, valid or not.
func ParseInline(rel, text string) []InlineSuppression {
	if !strings.Contains(text, InlineDirective) {
		return nil
	}
	res := commentREs(rel)
	var out []InlineSuppression
	for i, line := range strings.Split(text, "\n") {
		if !strings.Contains(line, InlineDirective) {
			continue
		}
		line = strings.TrimRight(line, "\r")
		for _, re := range res {
			m := re.FindStringSubmatch(line)
			if m == nil {
				continue
			}
			out = append(out, parseDirective(rel, i+1, m[1]))
			break
		}
	}
	return out
}

func parseDirective(rel string, line int, rest string) InlineSuppression {
	s := InlineSuppression{File: rel, Line: line}
	rest = strings.TrimSpace(rest)
	for _, closer := range []string{"-->", "*/"} {
		rest = strings.TrimSpace(strings.TrimSuffix(rest, closer))
	}
	target, reason, hasReason := strings.Cut(rest, "--")
	s.Target = strings.TrimSpace(target)
	s.Reason = strings.TrimSpace(reason)
	if len(s.Reason) > 300 {
		s.Reason = s.Reason[:300] + "..."
	}
	switch {
	case s.Target == "" || strings.ContainsAny(s.Target, " \t") || !targetRE.MatchString(s.Target):
		s.Problem = "it names no single rule or class (a blanket ignore is not accepted)"
		if s.Target != "" && !strings.ContainsAny(s.Target, " \t") {
			s.Problem = fmt.Sprintf("%q is not a rule or class name (a wildcard is not accepted)", s.Target)
		}
	case !hasReason || s.Reason == "":
		s.Problem = "it gives no reason after --"
	}
	return s
}

// InlineMatcher applies the suppression comments of a scan to its
// findings, and keeps what each one matched for the report.
type InlineMatcher struct {
	all []InlineSuppression
	// at maps "file:line" to the valid suppressions that cover that line:
	// a comment covers its own line and the line below.
	at map[string][]int
	// rules maps "file:line|class" to the rule ids of the leads of that
	// class found there, so a comment can name a rule as well as a class.
	rules   map[string][]string
	matched map[int][]string // suppression index -> finding ids
	cut     int              // comments not read past maxInline
}

// NewInlineMatcher returns a matcher for the comments found in a scan.
func NewInlineMatcher(all []InlineSuppression) *InlineMatcher {
	m := &InlineMatcher{at: map[string][]int{}, rules: map[string][]string{}, matched: map[int][]string{}}
	sort.SliceStable(all, func(i, j int) bool {
		if all[i].File != all[j].File {
			return all[i].File < all[j].File
		}
		return all[i].Line < all[j].Line
	})
	if len(all) > maxInline {
		m.cut = len(all) - maxInline
		all = all[:maxInline]
	}
	m.all = all
	for i, s := range all {
		if s.Problem != "" {
			continue
		}
		for _, l := range []int{s.Line, s.Line + 1} {
			k := s.File + ":" + strconv.Itoa(l)
			m.at[k] = append(m.at[k], i)
		}
	}
	return m
}

// Len is the number of comments read.
func (m *InlineMatcher) Len() int {
	if m == nil {
		return 0
	}
	return len(m.all)
}

// NoteRule records that a lead of rule and class was found at file:line.
func (m *InlineMatcher) NoteRule(file string, line int, class, rule string) {
	if m == nil || rule == "" {
		return
	}
	k := file + ":" + strconv.Itoa(line) + "|" + strings.ToLower(class)
	m.rules[k] = append(m.rules[k], rule)
}

// Apply accepts f when a valid comment on its line or the line above names
// its class, or the rule of a lead of its class found on its line. Like a baseline entry, only
// an open finding or one with a patch available can be accepted. It
// reports whether f was accepted.
func (m *InlineMatcher) Apply(f *Finding) bool {
	if m == nil || (f.Status != StatusOpen && f.Status != StatusPatchAvailable) || f.Location.File == "" || f.Location.StartLine == 0 {
		return false
	}
	k := f.Location.File + ":" + strconv.Itoa(f.Location.StartLine)
	for _, i := range m.at[k] {
		s := m.all[i]
		if !strings.EqualFold(s.Target, f.Class) && !containsFold(m.rules[k+"|"+strings.ToLower(f.Class)], s.Target) {
			continue
		}
		f.Status, f.AcceptReason, f.AcceptedInSource = StatusAccepted, s.Reason, s.Where()
		if !containsFold(m.matched[i], f.ID) {
			m.matched[i] = append(m.matched[i], f.ID)
		}
		return true
	}
	return false
}

func containsFold(list []string, s string) bool {
	for _, x := range list {
		if strings.EqualFold(x, s) {
			return true
		}
	}
	return false
}

// Notes describes the comments for the run's report: every one that
// accepted a finding, every one that matched none, and every one that is
// not valid, so a reviewer sees what the code asked to hide.
func (m *InlineMatcher) Notes() []string {
	if m == nil || len(m.all) == 0 {
		return nil
	}
	var used, unused, bad []string
	for i, s := range m.all {
		switch {
		case s.Problem != "":
			bad = append(bad, fmt.Sprintf("%s (%s)", s.Where(), s.Problem))
		case len(m.matched[i]) > 0:
			used = append(used, fmt.Sprintf("%s %s accepts %s: %s", s.Where(), s.Target, strings.Join(m.matched[i], ", "), s.Reason))
		default:
			unused = append(unused, fmt.Sprintf("%s %s", s.Where(), s.Target))
		}
	}
	var out []string
	if len(used) > 0 {
		out = append(out, fmt.Sprintf("%d %s comment(s) in the scanned code accepted findings, which are still reported as accepted: %s.", len(used), InlineDirective, strings.Join(used, "; ")))
	}
	if len(unused) > 0 {
		out = append(out, fmt.Sprintf("%d %s comment(s) matched no finding of the rule or class they name on their line or the line below, so they can be removed: %s.", len(unused), InlineDirective, strings.Join(unused, "; ")))
	}
	if len(bad) > 0 {
		out = append(out, fmt.Sprintf("%d %s comment(s) accept nothing, because a comment must name one rule or class and give a reason (%s <rule or class> -- <reason>): %s.", len(bad), InlineDirective, InlineDirective, strings.Join(bad, "; ")))
	}
	if m.cut > 0 {
		out = append(out, fmt.Sprintf("%d more %s comment(s) were not read: a scan reads at most %d.", m.cut, InlineDirective, maxInline))
	}
	return out
}
