// Package redact finds secrets in text and replaces them with markers. It
// is used by seeders, which report where a secret is but never its value,
// and by the provider wrapper, which redacts everything sent to a model.
package redact

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"math"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"sync"
	"unicode"
)

// Match is one secret found in a text. It deliberately has no field for the
// value: the hash is enough to tell two secrets apart and to recognize the
// same secret in two places without ever storing it.
type Match struct {
	Rule  string // rule name, see Rules
	Start int    // byte offset of the secret in the scanned text
	End   int    // byte offset just past the secret
	Line  int    // 1-based line of Start
	Hash  string // 8 hex digits of a keyed hash of the value, see Hash
}

// rule is one detector. Group selects the capture group that holds the
// secret (0 is the whole match), so a rule can use surrounding context to
// be precise while redacting only the value. A rule with several
// alternative groups lists them all and the first one that took part wins.
type rule struct {
	name   string
	re     *regexp.Regexp
	groups []int
	// keep, when set, is a final check on the candidate value. It exists
	// because RE2 has no lookaround and some rules need to reject
	// placeholders and low-entropy strings.
	keep func(value string) bool
	// any lists literals of which at least one occurs in every text the
	// rule can match. The regular expression runs only when one is
	// present. Most files hold none of them, so most rules cost one
	// substring search instead of a full regexp pass. With fold set the
	// literals are lower case and are looked up in the lower-cased text.
	any  []string
	fold bool
	// keep is tuned for reporting: a finding on a placeholder would train
	// operators to ignore the rule. Redaction errs the other way, since
	// hiding a placeholder costs little and sending a secret cannot be
	// undone, so Apply and KeepLines use redactKeep instead (nil keeps
	// every candidate).
	redactKeep func(value string) bool
	// redactOnly rules widen what is redacted to the values the
	// infrastructure seeders report by name (an ENV or ARG value, a
	// Kubernetes env value, a short quoted value). They take no part in
	// Scan, so the secrets seeder does not report those a second time.
	redactOnly bool
	// keepIn, when set, replaces keep and redactKeep with a check that
	// also knows which group holds the value.
	keepIn func(group int, value string, redaction bool) bool
	// veto, when not zero, is a capture group whose taking part drops the
	// match: the text it marks belongs to another rule or seeder.
	veto int
}

// notReference keeps a value for redaction unless it is plainly a reference
// to a variable or a template, which the model needs to see to follow a flow.
func notReference(v string) bool {
	t := strings.TrimSpace(v)
	if envReference.MatchString(t) || strings.HasPrefix(t, "${") || strings.HasPrefix(t, "{{") || strings.HasPrefix(t, "$(") {
		return false
	}
	switch strings.ToLower(t) {
	case "true", "false", "null", "none", "nil", "":
		return false
	}
	return true
}

// lettersAndDigits keeps a value that holds both letters and digits: tokens
// English words do not.
func lettersAndDigits(v string) bool {
	return strings.ContainsAny(v, "0123456789") && strings.IndexFunc(v, unicode.IsLetter) >= 0
}

// configNames are the names the infrastructure seeders treat as holding a
// credential (seed.secretName).
const configNames = `password|passwd|pwd|secret|token|api[_-]?key|apikey|access[_-]?key|private[_-]?key|credential`

// assignNames are the endings of a name that holds a credential in an
// unquoted assignment. The name must end in one, so DB_PASSWORD_FILE,
// MAX_TOKENS and secret_name are not taken; PWD and PASS need a prefix
// (DB_PWD, SMTP_PASS), so the shell's PWD and words such as bypass are not.
const assignNames = `passw(?:or)?d|[_.-]pwd|[_.-]pass|secret|token|credentials?|` +
	`(?:api|access|private|secret|account|master|signing|encryption)[_.-]?key|secret[_.-]?key[_.-]?base`

// assignValueClass is a byte of an unquoted value: no space and no quote.
// assignSpecial is a byte a value written as "name = value" must hold, a
// digit or a symbol, because that form is also code (token = tok).
const (
	assignValueClass = `[^\s"'` + "`" + `]`
	assignSpecial    = `[0-9!@#$%^&*+/~]`
)

var (
	numberValue     = regexp.MustCompile(`^[+-]?[0-9][0-9._,]*$`)
	identifierValue = regexp.MustCompile(`^[A-Za-z_][A-Za-z_]*$`)
	secretWord      = regexp.MustCompile(`(?i)` + configNames + `|auth`)
)

// typeWords are values that name a type, as in a Python annotation
// (password: str) or a TypeScript field (token: string).
var typeWords = map[string]bool{
	"str": true, "string": true, "int": true, "bool": true, "boolean": true, "bytes": true,
	"number": true, "any": true, "object": true, "secretstr": true, "text": true, "char": true,
	"varchar": true, "uuid": true, "unknown": true,
}

// assignedValue keeps the value of an unquoted assignment unless it is
// plainly not a credential: too short, a reference or template, a boolean,
// null, a number, a placeholder, the start of a list or map, a block
// scalar, a type name, or code (a call, an index, an attribute, and unless
// words is set, a variable named after the secret it holds).
func assignedValue(v string, words bool) bool {
	if len(v) < 4 || !notReference(v) || isPlaceholder(v) || numberValue.MatchString(v) {
		return false
	}
	if strings.ContainsAny(v[:1], "[{(<>|=") {
		return false
	}
	first := v[0]
	ident := first == '_' || first == '$' || (first|0x20 >= 'a' && first|0x20 <= 'z')
	if ident && strings.ContainsAny(v, "()[]{}") {
		return false
	}
	if dottedIdentifier.MatchString(v) || typeWords[strings.ToLower(v)] {
		return false
	}
	return words || !identifierValue.MatchString(v) || !secretWord.MatchString(v)
}

// mixedCase keeps a value that holds both upper and lower case letters, as
// generated tokens do and identifiers written in snake case do not.
func mixedCase(v string) bool {
	return strings.IndexFunc(v, unicode.IsUpper) >= 0 && strings.IndexFunc(v, unicode.IsLower) >= 0
}

// possible reports whether the rule's literal gate lets text through.
// lower returns the lower-cased text, computed at most once per scan.
func (r rule) possible(text string, lower func() string) bool {
	if len(r.any) == 0 {
		return true
	}
	hay := text
	if r.fold {
		hay = lower()
	}
	for _, lit := range r.any {
		if strings.Contains(hay, lit) {
			return true
		}
	}
	return false
}

const genericNames = `password|passwd|pwd|secret|token|api[_-]?key|apikey|auth[_-]?token|access[_-]?key|client[_-]?secret`

// rules are ordered by priority: when two rules claim exactly the same
// bytes, the earlier rule names the match. Specific token formats therefore
// come before the generic assignment rule, and anthropic-key comes before
// openai-key because every Anthropic key also fits the OpenAI pattern.
var rules = []rule{
	{
		name: "private-key-block",
		any:  []string{"-----BEGIN"},
		// The optional " BLOCK" covers an armored OpenPGP secret key.
		re: regexp.MustCompile(`(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----.*?-----END [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----`),
	},
	{
		name: "aws-access-key-id",
		any:  []string{"AKIA", "ASIA"},
		re:   regexp.MustCompile(`\b(?:AKIA|ASIA)[0-9A-Z]{16}\b`),
	},
	{
		name: "aws-secret-access-key",
		any:  []string{"aws"}, fold: true,
		re:     regexp.MustCompile(`(?i)aws[a-z0-9_.-]*secret[a-z0-9_.-]*["']?\s*(?::=|=>|=|:)\s*["']?([a-z0-9/+]{40})(?:[^a-z0-9/+=]|$)`),
		groups: []int{1},
	},
	{
		name: "github-token",
		any:  []string{"ghp_", "gho_", "ghu_", "ghs_", "ghr_", "github_pat_"},
		re:   regexp.MustCompile(`\bgh[pousr]_[A-Za-z0-9]{36,}\b|\bgithub_pat_[A-Za-z0-9_]{22,}\b`),
	},
	{
		name: "gitlab-token",
		any:  []string{"glpat-"},
		re:   regexp.MustCompile(`\bglpat-[A-Za-z0-9_-]{20,}`),
	},
	{
		name: "slack-token",
		any:  []string{"xox"},
		re:   regexp.MustCompile(`\bxox[baprs]-[A-Za-z0-9-]{10,}`),
	},
	{
		name: "slack-webhook",
		any:  []string{"hooks.slack.com"},
		re:   regexp.MustCompile(`https://hooks\.slack\.com/services/[A-Za-z0-9_/+-]{20,}`),
	},
	{
		name: "stripe-key",
		any:  []string{"k_live_", "k_test_"},
		re:   regexp.MustCompile(`\b[sr]k_(?:live|test)_[A-Za-z0-9]{24,}`),
	},
	{
		name: "google-api-key",
		any:  []string{"AIza"},
		re:   regexp.MustCompile(`\bAIza[0-9A-Za-z_-]{35}`),
	},
	{
		name: "anthropic-key",
		any:  []string{"sk-ant-"},
		re:   regexp.MustCompile(`\bsk-ant-[A-Za-z0-9_-]{20,}`),
	},
	{
		name: "openai-key",
		any:  []string{"sk-"},
		re:   regexp.MustCompile(`\bsk-[A-Za-z0-9_-]{20,}`),
	},
	{
		name: "jwt",
		any:  []string{"eyJ"},
		re:   regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{5,}\.eyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}`),
	},
	{
		// An HTTP Authorization value: a header line, a git extraheader,
		// or the same written as an assignment. The scheme stays readable.
		// With a scheme, the value after it is the credential, whatever it
		// looks like. The separator may be followed by the opening of a
		// map, list, template or prefixed string, or an escaped quote.
		name: "authorization-header",
		any:  []string{"authorization"}, fold: true,
		// Any character but a letter or digit may precede the name, so
		// HTTP_AUTHORIZATION in an environment dump counts and
		// isPreauthorization does not. ">" separates in XML.
		re:     regexp.MustCompile(`(?i)(?:^|[^a-z0-9])authorization\\?["'\]]*\s*(?:=>|[:=,>])\s*(?:\[\][A-Za-z.]+)?[{\[]?\s*(?:[fb]?\\?["'` + "`" + `])?\s*(?:basic|bearer|token|digest|bot|apikey|api-key|ssws|negotiate|aws4-hmac-sha256|hmac-sha256|splunk|geniekey|sharedkey|oauth|mac)\s+([A-Za-z0-9._~+/=:-]{8,})`),
		groups: []int{1},
		// Reported only when it looks like a credential, so prose ("Basic
		// credentials over TLS") and placeholders are not findings. It is
		// redacted whatever it looks like.
		keep: func(v string) bool { return !isPlaceholder(v) && lettersAndDigits(v) },
	},
	{
		// Without a scheme, a value counts only if it holds letters and
		// digits, so "Authorization: required" in prose and
		// "authorization = self.get_header()" in code are left alone. A
		// comma separates only when a string follows it.
		name: "authorization-value",
		any:  []string{"authorization"}, fold: true,
		re:         regexp.MustCompile(`(?i)(?:^|[^a-z0-9])authorization\\?["'\]]*\s*(?:=>|[:=]|,\s*[fb]?\\?["'` + "`" + `])\s*(?:\[\][A-Za-z.]+)?[{\[]?\s*(?:[fb]?\\?["'` + "`" + `])?([A-Za-z0-9._~+/=-]{8,})`),
		groups:     []int{1},
		keep:       lettersAndDigits,
		redactKeep: lettersAndDigits,
	},
	{
		name:       "basic-auth-url",
		any:        []string{"://"},
		re:         regexp.MustCompile(`\b[A-Za-z][A-Za-z0-9+.-]*://[^\s:/@"'<>]+:([^\s@/"'<>]+)@[A-Za-z0-9\[]`),
		groups:     []int{1},
		keep:       func(v string) bool { return !isPlaceholder(v) },
		redactKeep: notReference,
	},
	{
		name: "generic-secret",
		any:  []string{"passw", "pwd", "secret", "token", "api", "access"}, fold: true,
		re:         regexp.MustCompile(`(?i)(?:` + genericNames + `)[a-z0-9_-]*["']?\s*(?::=|=>|=|:)\s*(?:"([^"\n]{8,})"|'([^'\n]{8,})')`),
		groups:     []int{1, 2},
		keep:       func(v string) bool { return !isPlaceholder(v) && entropy(v) >= 3.0 },
		redactKeep: notReference,
	},
	{
		name: "npm-token",
		any:  []string{"npm_"},
		re:   regexp.MustCompile(`\bnpm_[A-Za-z0-9]{36}\b`),
	},
	{
		name: "pypi-token",
		any:  []string{"pypi-AgEIcHlwaS5vcmc"},
		re:   regexp.MustCompile(`\bpypi-AgEIcHlwaS5vcmc[A-Za-z0-9_-]{50,}`),
	},
	{
		name: "huggingface-token",
		any:  []string{"hf_"},
		re:   regexp.MustCompile(`\bhf_[A-Za-z0-9]{34,}\b`),
		keep: mixedCase,
	},
	{
		name: "sendgrid-key",
		any:  []string{"SG."},
		re:   regexp.MustCompile(`\bSG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}\b`),
	},
	{
		name: "digitalocean-token",
		any:  []string{"_v1_"},
		re:   regexp.MustCompile(`\bdo[opr]_v1_[a-f0-9]{64}\b`),
	},
	{
		// An unquoted assignment: NAME=value in .env files and shell
		// exports, name: value in YAML, name=value or name = value in
		// .properties and INI files. The name must end in a credential
		// word, so DB_PASSWORD_FILE and MAX_TOKENS are not taken, and the
		// value must end the line (or come before a comment), so most code
		// is not taken either. A query string parameter is the other form.
		// An ENV or ARG line is left to config-env-secret and the Docker
		// seeder (group 1 vetoes the match).
		name: "assigned-secret",
		any:  []string{"passw", "pwd", "secret", "token", "key", "credential", "_auth"}, fold: true,
		re: regexp.MustCompile(`(?im)` +
			`(?:^[ \t]*(env|arg)[ \t]+(?:[^\n]*?[^a-z0-9_.-])?|^|[^a-z0-9_.-])` +
			`(?:[a-z0-9_.-]*(?:` + assignNames + `)|_auth)["']?` +
			`(?:` +
			`=(` + assignValueClass + `+?)` +
			`|[ \t]+=[ \t]+(` + assignValueClass + `*` + assignSpecial + assignValueClass + `*?)` +
			`|[ \t]*:[ \t]+(` + assignValueClass + `+?)` +
			`)[;,]?(?:[ \t]+#[^\n]*)?[ \t]*\r?$` +
			`|[?&](?:[a-z0-9_.-]*(?:` + assignNames + `))=([A-Za-z0-9._~%+/=-]+)`),
		groups: []int{2, 3, 4, 5},
		veto:   1,
		// Group 2 is NAME=value with nothing around the "=", the form of
		// .env files, where a value may be any word; in the other forms a
		// word named after a secret (token: authToken) is code.
		keepIn: func(group int, v string, redaction bool) bool {
			if !assignedValue(v, group == 2) {
				return false
			}
			return redaction || len(v) >= 8 && entropy(v) >= 3.0 && lettersAndDigits(v)
		},
	},
	{
		// A secret in a semicolon-separated connection string (ADO.NET,
		// Azure Storage, Service Bus), also inside a quoted value.
		name: "connection-string-secret",
		any:  []string{"password", "pwd", "accountkey", "sharedaccesskey"}, fold: true,
		re: regexp.MustCompile(`(?i);[ \t]*(?:password|pwd|accountkey|sharedaccesskey)[ \t]*=[ \t]*([^;"'\s]{4,})(?:;|["']|\s|$)` +
			`|(?:^|["'\s])(?:password|pwd|accountkey|sharedaccesskey)[ \t]*=[ \t]*([^;"'\s]{4,});`),
		groups: []int{1, 2},
		keep: func(v string) bool {
			return assignedValue(v, true) && len(v) >= 8 && entropy(v) >= 3.0 && lettersAndDigits(v)
		},
		redactKeep: func(v string) bool { return assignedValue(v, true) },
	},
	// The rules below only redact. Each covers a form an infrastructure
	// seeder reports as a hardcoded secret by its name.
	{
		// A Dockerfile ENV or ARG value, quoted or not: ENV DB_PASSWORD=x.
		name: "config-env-secret", redactOnly: true,
		any: []string{"env", "arg"}, fold: true,
		re:         regexp.MustCompile(`(?im)^[ \t]*(?:ENV|ARG)[ \t]+[^\n]*?\b[a-z0-9_]*(?:` + configNames + `)[a-z0-9_]*[ \t]*[= ][ \t]*["']?([^\s"']{4,})`),
		groups:     []int{1},
		redactKeep: notReference,
	},
	{
		// A Kubernetes env entry, whose name and value are on two lines.
		name: "config-k8s-secret", redactOnly: true,
		any: []string{"value:"}, fold: true,
		re:         regexp.MustCompile(`(?i)-[ \t]*name:[ \t]*["']?[a-z0-9_.-]*(?:` + configNames + `)[a-z0-9_.-]*["']?[ \t]*\r?\n[ \t]*value:[ \t]*["']?([^\s"']{4,})`),
		groups:     []int{1},
		redactKeep: notReference,
	},
	{
		// A quoted value too short or too plain for generic-secret to
		// report, as in Terraform: password = "hunter2".
		name: "config-short-secret", redactOnly: true,
		any: []string{"passw", "pwd", "secret", "token", "key", "credential"}, fold: true,
		re:         regexp.MustCompile(`(?i)\b[a-z0-9_.-]*(?:` + configNames + `)[a-z0-9_-]*["']?[ \t]*(?::=|=>|=|:)[ \t]*(?:"([^"\n]{4,})"|'([^'\n]{4,})')`),
		groups:     []int{1, 2},
		redactKeep: notReference,
	},
}

// marker matches the text Apply writes. Anything overlapping a marker is
// never reported, which is what makes Apply idempotent.
var marker = regexp.MustCompile(`\[REDACTED:[a-z0-9-]+:[0-9a-f]{8}\]`)

// Rules returns the rule names, sorted.
func Rules() []string {
	out := make([]string, 0, len(rules))
	for _, r := range rules {
		if !r.redactOnly {
			out = append(out, r.name)
		}
	}
	sort.Strings(out)
	return out
}

type candidate struct {
	Match
	prio int
}

// Scan returns the secrets in text, sorted by Start and non-overlapping.
// When candidates overlap, the one that starts earliest wins, then the
// longest, then the more specific rule.
func Scan(text string) []Match { return scan(text, false, "") }

// Matches is Scan for redaction: the matches Apply and KeepLines replace.
// It also holds the redaction-only rules and values that Scan leaves out
// as placeholders or low-entropy strings.
func Matches(text string) []Match { return scan(text, true, "") }

// MatchesIn is Matches for the content of file, and also finds the values
// remembered for that file (see Remember).
func MatchesIn(file, text string) []Match { return scan(text, true, file) }

func scan(text string, redaction bool, file string) []Match {
	if text == "" {
		return nil
	}
	var markers [][]int
	if strings.Contains(text, "[REDACTED:") {
		markers = marker.FindAllStringIndex(text, -1)
	}
	lowered := ""
	lower := func() string {
		if lowered == "" {
			lowered = strings.ToLower(text)
		}
		return lowered
	}
	var cands []candidate
	if redaction {
		// An operator's credential is taken whole before any rule looks at
		// the text, so no rule match can cut it and leave a piece readable.
		creds := credentialMatches(text, markers)
		for _, c := range creds {
			cands = append(cands, c)
			markers = append(markers, []int{c.Start, c.End})
		}
	}
	for prio, r := range rules {
		if r.redactOnly && !redaction {
			continue
		}
		if !r.possible(text, lower) {
			continue
		}
		keep := r.keep
		if redaction {
			keep = r.redactKeep
		}
		for _, loc := range r.re.FindAllStringSubmatchIndex(text, -1) {
			if r.veto > 0 && loc[2*r.veto] >= 0 {
				continue
			}
			start, end, group := -1, -1, 0
			if len(r.groups) == 0 {
				start, end = loc[0], loc[1]
			}
			for _, g := range r.groups {
				if loc[2*g] >= 0 {
					start, end, group = loc[2*g], loc[2*g+1], g
					break
				}
			}
			if start < 0 || start == end || overlapsAny(markers, start, end) {
				continue
			}
			value := text[start:end]
			if r.keepIn != nil {
				if !r.keepIn(group, value, redaction) {
					continue
				}
			} else if keep != nil && !keep(value) {
				continue
			}
			cands = append(cands, candidate{
				Match: Match{Rule: r.name, Start: start, End: end, Hash: Hash(value)},
				prio:  prio,
			})
		}
	}
	if redaction {
		cands = append(cands, rememberedMatches(file, text, markers, len(rules))...)
	}
	sort.SliceStable(cands, func(i, j int) bool {
		a, b := cands[i], cands[j]
		switch {
		case a.Start != b.Start:
			return a.Start < b.Start
		case a.End != b.End:
			return a.End > b.End
		default:
			return a.prio < b.prio
		}
	})
	var out []Match
	last, line, pos := 0, 1, 0
	for _, c := range cands {
		if c.Start < last {
			continue
		}
		line += strings.Count(text[pos:c.Start], "\n")
		pos = c.Start
		c.Line = line
		out = append(out, c.Match)
		last = c.End
	}
	return out
}

// The infrastructure seeders find credentials by structure (a Dockerfile
// ENV value, a Kubernetes env entry, a Terraform attribute) in more forms
// than patterns can follow: continuation lines, flow maps, block scalars,
// escaped quotes. Each value they report is remembered for the file it was
// found in, and the *In functions redact it wherever it appears in that
// file. A value shaped like a token (see tokenLike) is also redacted in
// all other text, so it stays hidden in a commit patch, a sandbox run or a
// prompt. Any other value is never matched outside its file: a value from
// one file hiding text elsewhere would let a scanned repository choose
// what the model cannot see (ENV API_TOKEN=exec.Command(cmd) hiding that
// call in every source file). Reporting (Scan) does not use the lists.

// maxRemembered bounds the values kept for the whole process. Past it the
// files registered first are forgotten, oldest first; a scan registers its
// files again each time it runs. It is a variable only so a test can lower
// it; nothing else changes it.
var maxRemembered = 1 << 20

var remembered struct {
	sync.RWMutex
	n      int
	order  []string                   // file keys, oldest first
	files  map[string]map[string]bool // file key -> values
	global map[string]int             // token-like value -> files holding it
	alias  map[string][]string        // file key -> other keys for the same file
	// index finds the token-like values in one pass over a text. It is
	// built once there are enough of them to be worth it, and holds the
	// values of the moment it was built: one that was forgotten since is
	// checked against global when it matches, and the ones added since are
	// in pending until the next build.
	index   *multi
	pending []string
}

// indexFrom is the number of token-like values from which they are looked
// for through an index. Below it a pass per value is as fast and costs no
// build.
const indexFrom = 64

// staleIndex reports whether the index should be built again: there is none
// and there are enough values for one, or the values added since it was
// built have grown to a share of it. The caller holds the lock.
func staleIndex() bool {
	if remembered.index == nil {
		return len(remembered.global) >= indexFrom
	}
	return len(remembered.pending) > max(indexFrom/2, len(remembered.index.values)/8)
}

// refreshIndex builds the index again when it is stale.
func refreshIndex() {
	remembered.RLock()
	stale := staleIndex()
	remembered.RUnlock()
	if !stale {
		return
	}
	remembered.Lock()
	defer remembered.Unlock()
	if !staleIndex() {
		return
	}
	values := make([]string, 0, len(remembered.global))
	for v := range remembered.global {
		values = append(values, v)
	}
	remembered.index, remembered.pending = newMulti(values), nil
}

// fileKey is the form a path is remembered under: forward slashes, cleaned,
// no leading "./", case folded (Windows and macOS file names are not case
// sensitive, and a key that matches too many spellings only hides more).
func fileKey(file string) string {
	k := path.Clean(strings.ReplaceAll(filepath.ToSlash(file), "\\", "/"))
	k = strings.TrimPrefix(k, "./")
	if k == "." || k == "" {
		return ""
	}
	return strings.ToLower(k)
}

// tokenLike reports whether v looks like a generated credential rather than
// anything code can be written with: at least 12 bytes of letters, digits
// and the punctuation of tokens and encodings (+ / _ - . ~ : @, "=" only as
// trailing padding), holding both a letter and a digit, and not a dotted
// identifier. No call, operator, comparison or assignment fits.
func tokenLike(v string) bool {
	body := strings.TrimRight(v, "=")
	if len(v) < 12 || len(body) == 0 || dottedIdentifier.MatchString(body) {
		return false
	}
	var letter, digit bool
	for _, r := range body {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z':
			letter = true
		case r >= '0' && r <= '9':
			digit = true
		case strings.ContainsRune("+/_-.~:@", r):
		default:
			return false
		}
	}
	return letter && digit
}

// dottedIdentifier is code such as exec.Command or os.Getenv.
var dottedIdentifier = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*(\.[A-Za-z_][A-Za-z0-9_]*)+$`)

// Remember registers a credential value found by structure in file (the
// path relative to the target root), so MatchesIn, ApplyIn and KeepLinesIn
// redact it in that file, and every function redacts it everywhere when it
// is token-like. The value as the check decoded it may not appear byte for
// byte (a multi-line YAML scalar, a Dockerfile continuation, an escaped
// quote), so its pieces are kept too. Pieces under 4 bytes are ignored.
func Remember(file, value string) {
	key := fileKey(file)
	if key == "" {
		return
	}
	pieces := strings.FieldsFunc(value, func(r rune) bool {
		return unicode.IsSpace(r) || r == '"' || r == '\'' || r == '\\' || r == '`'
	})
	remembered.Lock()
	defer remembered.Unlock()
	if remembered.files == nil {
		remembered.files = map[string]map[string]bool{}
		remembered.global = map[string]int{}
		remembered.alias = map[string][]string{}
	}
	set := remembered.files[key]
	if set == nil {
		set = map[string]bool{}
		remembered.files[key] = set
		remembered.order = append(remembered.order, key)
	}
	for _, v := range append([]string{value}, pieces...) {
		if len(v) < 4 || set[v] {
			continue
		}
		for remembered.n >= maxRemembered && len(remembered.order) > 1 {
			forgetOldest(key)
		}
		set[v] = true
		remembered.n++
		if tokenLike(v) {
			remembered.global[v]++
			if remembered.global[v] == 1 && remembered.index != nil && !remembered.index.contains(v) {
				remembered.pending = append(remembered.pending, v)
			}
		}
	}
}

// forgetOldest drops the values of the oldest file other than keep. The
// caller holds the lock.
func forgetOldest(keep string) {
	for i, k := range remembered.order {
		if k == keep {
			continue
		}
		for v := range remembered.files[k] {
			remembered.n--
			if c := remembered.global[v]; c > 1 {
				remembered.global[v] = c - 1
			} else {
				delete(remembered.global, v)
			}
		}
		delete(remembered.files, k)
		delete(remembered.alias, k)
		remembered.order = append(remembered.order[:i:i], remembered.order[i+1:]...)
		return
	}
}

// Alias makes the values remembered for file also apply under other, a
// second path to the same file (a symbolic link and its target).
func Alias(file, other string) {
	from, to := fileKey(file), fileKey(other)
	if from == "" || to == "" || from == to {
		return
	}
	remembered.Lock()
	defer remembered.Unlock()
	if remembered.alias == nil {
		remembered.files = map[string]map[string]bool{}
		remembered.global = map[string]int{}
		remembered.alias = map[string][]string{}
	}
	for _, k := range remembered.alias[to] {
		if k == from {
			return
		}
	}
	remembered.alias[to] = append(remembered.alias[to], from)
}

// rememberedMatches finds every occurrence in text of a token-like
// remembered value, and of every value remembered for file, that no marker
// covers. They rank after every rule, so a rule that names the same bytes
// names the match.
func rememberedMatches(file, text string, markers [][]int, prio int) []candidate {
	refreshIndex()
	remembered.RLock()
	defer remembered.RUnlock()
	var out []candidate
	// each takes the occurrences of one value from left to right, without
	// overlap between them: the next one starts at or after the end of the
	// one before.
	add := func(value string, start, end int) {
		if !overlapsAny(markers, start, end) {
			out = append(out, candidate{Match: Match{Rule: "config-secret", Start: start, End: end, Hash: Hash(value)}, prio: prio})
		}
	}
	each := func(value string) {
		for from := 0; ; {
			i := strings.Index(text[from:], value)
			if i < 0 {
				return
			}
			add(value, from+i, from+i+len(value))
			from += i + len(value)
		}
	}

	// The token-like values, which are hidden in every text. With an index
	// they are found in one pass over the text. It reports every
	// occurrence, in the order of their ends, so one that overlaps the
	// last one taken for the same value is passed over, as each does.
	if ix := remembered.index; ix != nil {
		var last map[int32]int
		ix.find(text, func(vi int32, end int) {
			value := ix.values[vi]
			if remembered.global[value] == 0 {
				return // forgotten since the index was built
			}
			start := end - len(value)
			if start < last[vi] {
				return
			}
			if last == nil {
				last = map[int32]int{}
			}
			last[vi] = end
			add(value, start, end)
		})
		for _, value := range remembered.pending {
			if remembered.global[value] > 0 {
				each(value)
			}
		}
	} else {
		for value := range remembered.global {
			each(value)
		}
	}

	// The values of this file, which are hidden in it and nowhere else.
	if key := fileKey(file); key != "" {
		seen := map[string]bool{}
		for _, k := range append([]string{key}, remembered.alias[key]...) {
			for value := range remembered.files[k] {
				if remembered.global[value] == 0 && !seen[value] {
					seen[value] = true
					each(value)
				}
			}
		}
	}
	return out
}

// MinCredential is the shortest credential Credential accepts. A shorter
// value is too likely to occur in ordinary text, where replacing it would
// hide what a page says, and too easy to miss in pieces.
const MinCredential = 8

// credentials holds the values the operator configured for Spackle to send
// (a header for a running target). Unlike remembered values they come from
// the operator, not from a scanned file, so every one is hidden everywhere.
var credentials struct {
	sync.RWMutex
	values []string // longest first, so a value that holds another wins
}

// Credential registers value, a credential the operator gave Spackle to
// send, so that Apply, ApplyIn, Mask, KeepLines and Matches replace it
// wherever it appears, whole, under the rule "operator-credential", for
// the rest of the process. Scan does not report it. A value shorter than
// MinCredential is refused.
func Credential(value string) error {
	if len(value) < MinCredential {
		return fmt.Errorf("a credential of %d characters is too short to be hidden reliably in stored evidence; use one of at least %d", len(value), MinCredential)
	}
	credentials.Lock()
	defer credentials.Unlock()
	if slices.Contains(credentials.values, value) {
		return nil
	}
	credentials.values = append(credentials.values, value)
	sort.SliceStable(credentials.values, func(i, j int) bool { return len(credentials.values[i]) > len(credentials.values[j]) })
	return nil
}

// credentialMatches finds every occurrence in text of a registered
// credential that no marker covers. They rank before every rule.
func credentialMatches(text string, markers [][]int) []candidate {
	credentials.RLock()
	defer credentials.RUnlock()
	var out []candidate
	var taken [][]int
	for _, value := range credentials.values {
		for from := 0; ; {
			i := strings.Index(text[from:], value)
			if i < 0 {
				break
			}
			start, end := from+i, from+i+len(value)
			if !overlapsAny(markers, start, end) && !overlapsAny(taken, start, end) {
				out = append(out, candidate{Match: Match{Rule: "operator-credential", Start: start, End: end, Hash: Hash(value)}, prio: -1})
				taken = append(taken, []int{start, end})
			}
			from = end
		}
	}
	return out
}

// Marker returns the replacement text for a secret found by rule whose
// value hashes to hash. Seeders that redact a value they located by
// structure (a YAML node, an ENV instruction) use it so every redaction in
// Spackle looks the same and is skipped by a later Apply.
func Marker(rule, hash string) string {
	return "[REDACTED:" + rule + ":" + hash + "]"
}

// Hash returns the 8 hex digit fingerprint used in markers and matches. It
// is keyed with a random value made when the process starts and kept only
// in memory, so the same secret gets the same marker within a run, which
// is all a reader needs to tell two secrets apart, but a marker cannot be
// checked against guesses offline, nor linked to the same secret in
// another run or repository.
func Hash(value string) string {
	mac := hmac.New(sha256.New, hashKey)
	mac.Write([]byte(value))
	return hex.EncodeToString(mac.Sum(nil))[:8]
}

var hashKey = func() []byte {
	k := make([]byte, 32)
	if _, err := rand.Read(k); err != nil {
		panic("redact: no randomness for the marker key: " + err.Error())
	}
	return k
}()

// Mask is Apply with markers that carry no hash, "[REDACTED:<rule>]". It
// is for text compared across runs, such as the lines a finding's
// fingerprint is made from, where the keyed hash would differ every run.
func Mask(text string) string {
	ms := Matches(text)
	if len(ms) == 0 {
		return text
	}
	var b strings.Builder
	b.Grow(len(text))
	pos := 0
	for _, m := range ms {
		b.WriteString(text[pos:m.Start])
		b.WriteString("[REDACTED:" + m.Rule + "]")
		pos = m.End
	}
	b.WriteString(text[pos:])
	return b.String()
}

// Apply replaces each secret in text with "[REDACTED:<rule>:<hash>]" and
// returns the new text with the matches, whose offsets refer to the input.
func Apply(text string) (string, []Match) { return ApplyIn("", text) }

// ApplyIn is Apply for the content of file: values remembered for that file
// are replaced too.
func ApplyIn(file, text string) (string, []Match) {
	ms := MatchesIn(file, text)
	if len(ms) == 0 {
		return text, nil
	}
	var b strings.Builder
	b.Grow(len(text))
	pos := 0
	for _, m := range ms {
		b.WriteString(text[pos:m.Start])
		b.WriteString(Marker(m.Rule, m.Hash))
		pos = m.End
	}
	b.WriteString(text[pos:])
	return b.String(), ms
}

func overlapsAny(spans [][]int, start, end int) bool {
	for _, s := range spans {
		if start < s[1] && s[0] < end {
			return true
		}
	}
	return false
}

var placeholderWords = []string{
	"changeme", "change_me", "change-me", "example", "placeholder", "xxxx", "****",
	"os.environ", "getenv", "process.env", "${", "{{", "redacted",
}

// isPlaceholder reports whether v is obviously not a real secret: a
// documentation stand-in, a template expression, or a reference to the
// environment. Reporting those would train operators to ignore the rule.
func isPlaceholder(v string) bool {
	low := strings.ToLower(strings.TrimSpace(v))
	if low == "" {
		return true
	}
	for _, w := range placeholderWords {
		if strings.Contains(low, w) {
			return true
		}
	}
	if strings.HasPrefix(low, "your-") || strings.HasPrefix(low, "your_") || strings.HasPrefix(low, "your ") {
		return true
	}
	if strings.HasPrefix(low, "<") && strings.HasSuffix(low, ">") {
		return true
	}
	// Only a whole value that is a variable reference: $NAME, ${...} (also
	// caught by placeholderWords) or %NAME%. A real secret may start with
	// "$", as generated passwords and crypt hashes often do.
	if envReference.MatchString(strings.TrimSpace(v)) {
		return true
	}
	return strings.Count(low, low[:1]) == len(low)
}

var envReference = regexp.MustCompile(`^(?:\$[A-Za-z_][A-Za-z0-9_]*|\$\{[^}]+\}|%[A-Za-z_][A-Za-z0-9_]*%)$`)

// IsPlaceholder is isPlaceholder for seeders that find secret-looking
// values by structure and need the same notion of "obviously not real".
func IsPlaceholder(v string) bool { return isPlaceholder(v) }

// entropy is the Shannon entropy of s in bits per byte.
func entropy(s string) float64 {
	if s == "" {
		return 0
	}
	var counts [256]int
	for i := 0; i < len(s); i++ {
		counts[s[i]]++
	}
	var h float64
	n := float64(len(s))
	for _, c := range counts {
		if c == 0 {
			continue
		}
		p := float64(c) / n
		h -= p * math.Log2(p)
	}
	return h
}

// HideValuesOf replaces each secret value of source, the content of file,
// with its marker wherever that value appears in text. It is for text no
// rule can be relied on to recognize the value in: the output of a program
// that printed it, or new content a model moved it into. With keepLines a
// value that spans lines is followed by the same number of newlines, as in
// KeepLines.
//
// A short word ("pass", "test", "app") is a piece of other words, not a
// secret by itself, and replacing it everywhere would garble the text. A
// value is hidden when it is at least 8 bytes long, or at least 4 and not
// letters only.
func HideValuesOf(file, source, text string, keepLines bool) string {
	for _, m := range MatchesIn(file, source) {
		v := source[m.Start:m.End]
		if len(v) < 8 && (len(v) < 4 || strings.IndexFunc(v, func(r rune) bool { return !unicode.IsLetter(r) }) < 0) {
			continue
		}
		mark := Marker(m.Rule, m.Hash)
		if keepLines {
			mark += strings.Repeat("\n", strings.Count(v, "\n"))
		}
		text = strings.ReplaceAll(text, v, mark)
	}
	return text
}

// KeepLines is Apply that keeps every line where it was: a
// secret that spans lines is replaced by its marker followed by the same
// number of newlines.
func KeepLines(text string) string { return KeepLinesIn("", text) }

// KeepLinesIn is KeepLines for the content of file: values remembered for
// that file are replaced too.
func KeepLinesIn(file, text string) string {
	ms := MatchesIn(file, text)
	if len(ms) == 0 {
		return text
	}
	var b strings.Builder
	b.Grow(len(text))
	pos := 0
	for _, m := range ms {
		b.WriteString(text[pos:m.Start])
		b.WriteString(Marker(m.Rule, m.Hash))
		b.WriteString(strings.Repeat("\n", strings.Count(text[m.Start:m.End], "\n")))
		pos = m.End
	}
	b.WriteString(text[pos:])
	return b.String()
}
