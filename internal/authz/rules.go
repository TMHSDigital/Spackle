package authz

import (
	"encoding/json"
	"mime"

	"net/url"
	"regexp"
	"strings"

	"github.com/TMHSDigital/spackle/internal/config"
)

// compiledRule is a scope rule ready to match. The patterns compiled when
// the scope was checked (config.RuleProblems), so they compile here too.
type compiledRule struct {
	config.ScopeRule
	path  *regexp.Regexp
	value *regexp.Regexp
}

func compileRules(rules []config.ScopeRule) []compiledRule {
	out := make([]compiledRule, 0, len(rules))
	for _, r := range rules {
		c := compiledRule{ScopeRule: r}
		switch {
		case r.PathRegex != "":
			c.path = regexp.MustCompile(`^(?:` + r.PathRegex + `)$`)
		case r.Path != "":
			c.path = regexp.MustCompile(globRegex(r.Path))
		}
		if r.Value != "" {
			c.value = regexp.MustCompile(r.Value)
		}
		out = append(out, c)
	}
	return out
}

// globRegex turns a path glob into an anchored regular expression: ** is
// any run of characters, * any run without /, ? one character but /.
func globRegex(glob string) string {
	var b strings.Builder
	b.WriteString("^")
	for i := 0; i < len(glob); i++ {
		switch c := glob[i]; {
		case c == '*' && i+1 < len(glob) && glob[i+1] == '*':
			b.WriteString(".*")
			i++
		case c == '*':
			b.WriteString("[^/]*")
		case c == '?':
			b.WriteString("[^/]")
		default:
			b.WriteString(regexp.QuoteMeta(string(c)))
		}
	}
	b.WriteString("$")
	return b.String()
}

// matchRules returns the rule a request matches: any deny rule wins over
// ask rules; nil when none matches.
func matchRules(rules []compiledRule, method string, u *url.URL, body []byte, contentType string) *config.ScopeRule {
	var ask *config.ScopeRule
	for i := range rules {
		r := &rules[i]
		if !r.matches(method, u, body, contentType) {
			continue
		}
		if r.Action == config.RuleDeny {
			return &r.ScopeRule
		}
		if ask == nil {
			ask = &r.ScopeRule
		}
	}
	return ask
}

func (r *compiledRule) matches(method string, u *url.URL, body []byte, contentType string) bool {
	if r.Method != "" && !strings.EqualFold(r.Method, method) {
		return false
	}
	if r.path != nil {
		p := u.Path
		if p == "" {
			p = "/"
		}
		if !r.path.MatchString(p) {
			return false
		}
	}
	if r.Param == "" {
		return true
	}
	for _, v := range paramValues(r.Param, u, body, contentType) {
		if r.value == nil || r.value.MatchString(v) {
			return true
		}
	}
	return false
}

// paramValues returns the values a request carries for a parameter: in
// its query, and in a form or JSON object body.
func paramValues(name string, u *url.URL, body []byte, contentType string) []string {
	vals := append([]string(nil), u.Query()[name]...)
	if len(body) == 0 {
		return vals
	}
	mt, _, _ := mime.ParseMediaType(contentType)
	if mt == "application/json" || (mt == "" && len(body) > 0 && body[0] == '{') {
		var obj map[string]any
		if json.Unmarshal(body, &obj) == nil {
			if v, ok := obj[name]; ok {
				switch t := v.(type) {
				case string:
					vals = append(vals, t)
				default:
					b, _ := json.Marshal(t)
					vals = append(vals, string(b))
				}
			}
		}
		return vals
	}
	if form, err := url.ParseQuery(string(body)); err == nil {
		vals = append(vals, form[name]...)
	}
	return vals
}

// Rule returns the scope rule a request matches, or nil. A deny rule wins
// over ask rules. The caller enforces it: deny means the request is not
// sent; ask means the operator decides first.
func (g *Grant) Rule(method string, u *url.URL, body []byte, contentType string) *config.ScopeRule {
	if g == nil {
		return nil
	}
	return matchRules(g.rules, strings.ToUpper(method), u, body, contentType)
}
