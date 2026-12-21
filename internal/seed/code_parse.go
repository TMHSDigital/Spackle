package seed

import (
	"context"
	"regexp"
	"strconv"

	"github.com/TMHSDigital/spackle/internal/syntax"
)

// The line rules read the parse of a file when its language is parsed
// (Go, Python, JavaScript, TypeScript) and the file parses. The regexes
// stay the first filter; the parse then:
//
//   - drops a hit on a line that is only a comment or a docstring, which
//     the line scanner of stripComments cannot see across lines;
//   - drops a hit whose line calls a known sink only with literal
//     arguments (db.query("SELECT 1")), the safe variant a regex Exclude
//     cannot always express;
//   - attaches a trace when a request value reaches the hit line, or when
//     a value the hit line builds (a SQL string) reaches a sink, within the
//     file. A hit with no trace is kept: the walk does not see everything.

// requestSources are the request reads a trace starts from, per language.
var requestSources = map[string]*regexp.Regexp{
	"go":         regexp.MustCompile(reqGo + `|\.(?:Header\.Get|PathValue|Cookie|Body)\b|\bc\.(?:Query|Param|PostForm|FormValue|Bind\w*|ShouldBind\w*)\(`),
	"python":     regexp.MustCompile(reqPy + `|\bparse_qs\(|\bself\.(?:path|headers|rfile)\b|\binput\(`),
	"javascript": regexp.MustCompile(reqJS + `|\bsearchParams\b|\bctx\.(?:query|params|request)\b|\breq\.url\b`),
}

// maxTraceSteps bounds the steps a lead carries.
const maxTraceSteps = 8

// maxTraceLine is the longest line, in bytes, that a trace starts from or
// is looked up for. Longer lines are generated or minified code: tracing
// them costs time in proportion to the line for each value on it, and
// their leads keep no trace.
const maxTraceLine = 4096

// parsedFile is the parse of one file for the rules, or nil.
type parsedFile struct {
	idx     *syntax.Index
	f       *syntax.File
	nonCode map[int]bool          // lines that are only comment or docstring
	reached map[int][]syntax.Step // line -> the first request trail through it
	// untraced is set when a line was left untraced for its length.
	untraced bool
}

// tooLong reports whether line is too long to trace, and notes it.
func (pf *parsedFile) tooLong(line int) bool {
	if len(pf.f.Text(line)) > maxTraceLine {
		pf.untraced = true
		return true
	}
	return false
}

func parseForRules(ctx context.Context, lang, rel, text string) *parsedFile {
	if !syntax.Supported(lang) {
		return nil
	}
	f, err := syntax.ParseFile(ctx, rel, lang, text)
	if err != nil {
		return nil
	}
	pf := &parsedFile{idx: syntax.NewIndex(f), f: f, nonCode: f.NonCodeLines(), reached: map[int][]syntax.Step{}}
	src := requestSources[familyOf(lang)]
	if src == nil {
		return pf
	}
	// Whether a line reads the request is matched once per line, and a
	// function's line is traced once, however many assignments share it
	// (every one of them in a minified file).
	reads := map[int]bool{}
	for _, fn := range f.Funcs {
		traced := map[int]bool{}
		for _, a := range fn.Assigns {
			if traced[a.Line] {
				continue
			}
			traced[a.Line] = true
			r, seen := reads[a.Line]
			if !seen {
				r = !pf.tooLong(a.Line) && src.MatchString(f.Text(a.Line))
				reads[a.Line] = r
			}
			if !r {
				continue
			}
			for _, tr := range pf.idx.TraceSteps(fn, syntax.Seeds(fn, a.Line)) {
				// The trail starts with the request read itself.
				start := syntax.Step{Rel: f.Rel, Line: a.Line, Text: "request value read here"}
				pf.keep(append([]syntax.Step{start}, tr...))
			}
		}
	}
	return pf
}

func familyOf(lang string) string {
	if lang == "typescript" {
		return "javascript"
	}
	return lang
}

// keep records a trail under every line of this file it passes through,
// so a hit on the line that builds a value (a SQL string) gets the whole
// path from the request to the sink. The first trail through a line wins.
func (pf *parsedFile) keep(tr []syntax.Step) {
	for _, st := range tr {
		if st.Rel == pf.f.Rel && pf.reached[st.Line] == nil {
			pf.reached[st.Line] = tr
		}
	}
}

// drop reports whether the parse rules out a hit on line.
func (pf *parsedFile) drop(line int) bool {
	if pf.nonCode[line] {
		return true
	}
	return pf.literalSinkLine(line)
}

// literalSinkLine reports whether every known sink called on line gets
// only literals in the argument that matters, and there is at least one.
func (pf *parsedFile) literalSinkLine(line int) bool {
	found := false
	for _, c := range pf.idx.CallsAt(pf.f, line) {
		lit, ok := syntax.LiteralSink(pf.f.Lang, c)
		if !ok {
			continue
		}
		if !lit {
			return false
		}
		found = true
	}
	return found
}

// trace returns the steps that reach line: from a request read, or from
// the values line itself defines. They are formatted for a lead and
// redacted like a snippet.
func (pf *parsedFile) trace(line int) []string {
	if pf.tooLong(line) {
		return nil
	}
	tr := pf.reached[line]
	if tr == nil {
		if fn := pf.f.Enclosing(line); fn != nil {
			if seeds := syntax.Seeds(fn, line); len(seeds) > 0 {
				if trails := pf.idx.TraceSteps(fn, seeds); len(trails) > 0 {
					tr = trails[0]
				}
			}
		}
	}
	if tr == nil {
		return nil
	}
	if len(tr) > maxTraceSteps {
		tr = append(append([]syntax.Step{}, tr[:maxTraceSteps-1]...), tr[len(tr)-1])
	}
	out := make([]string, 0, len(tr))
	for _, s := range tr {
		out = append(out, s.Rel+":"+strconv.Itoa(s.Line)+": "+s.Text+": "+snippet(pf.f.Text(s.Line)))
	}
	return out
}
