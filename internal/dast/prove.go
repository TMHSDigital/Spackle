package dast

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"

	"github.com/TMHSDigital/spackle/internal/agent/tools"
	"github.com/TMHSDigital/spackle/internal/authz"
	"github.com/TMHSDigital/spackle/internal/llm"
)

// Proof kinds. Each is a check with a verdict that Go code reaches from the
// response, using values the model cannot know when it writes the request.
const (
	ProofHTMLMarker    = "html_marker"
	ProofComputed      = "computed_value"
	ProofRedirectHost  = "redirect_host"
	ProofSystemFile    = "system_file"
	ProofCrossIdentity = "cross_identity"
	// Lab-only kinds prove a flaw by exploiting it, which the operator
	// authorizes only on a host the scope marks non-production.
	ProofSQLRead    = "sql_read"
	ProofCommandRun = "command_run"
)

// proofClasses says which finding classes a kind of proof demonstrates.
// SQL injection is in none of them: confirming it is not decided (#386).
var proofClasses = map[string][]string{
	ProofHTMLMarker:    {"xss"},
	ProofComputed:      {"template-injection", "code-injection", "command-injection"},
	ProofRedirectHost:  {"open-redirect"},
	ProofSystemFile:    {"path-traversal", "xxe"},
	ProofCrossIdentity: {"broken-access-control", "auth-bypass"},
	ProofSQLRead:       {"sql-injection"},
	ProofCommandRun:    {"command-injection", "code-injection"},
}

// labKind reports whether a proof kind exploits the target (reads data or
// runs a command), so it is allowed only on a lab host.
func labKind(kind string) bool { return kind == ProofSQLRead || kind == ProofCommandRun }

// minPrivateText is the shortest text a cross_identity proof accepts as
// identifying what belongs to its owner.
const minPrivateText = 8

// LiveProof is a proof that held.
type LiveProof struct {
	ID      string
	Kind    string
	Method  string
	Path    string
	Summary string
	// Exchanges are the ids of the recorded exchanges that show it.
	Exchanges []string
}

// Demonstrates reports whether the proof is one for a finding of class at
// method and endpoint.
func (p LiveProof) Demonstrates(class, method, endpoint string) bool {
	return slices.Contains(proofClasses[p.Kind], class) && p.Method == method && p.Path == endpoint
}

// Prover runs the proofs one investigation asks for and keeps the ones
// that held. It is the only maker of a LiveProof.
type Prover struct {
	c    *Client
	base *url.URL

	mu   sync.Mutex
	held []LiveProof
}

// NewProver returns a prover that sends through c.
func NewProver(c *Client, base *url.URL) *Prover { return &Prover{c: c, base: base} }

// Proof returns the held proof with the given id.
func (p *Prover) Proof(id string) (LiveProof, bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, h := range p.held {
		if h.ID == id {
			return h, true
		}
	}
	return LiveProof{}, false
}

// PentestTools returns the tools of a pentest investigator: http_request
// and prove, both on the scope-bound client and both behind the payload
// filter.
func PentestTools(c *Client, base *url.URL, p *Prover) []tools.Tool {
	return []tools.Tool{httpTool{c: c, base: base, filter: true}, proveTool{p}}
}

type proveTool struct{ p *Prover }

const proveSchema = `{"type":"object","properties":{` +
	`"kind":{"type":"string","enum":["html_marker","computed_value","redirect_host","system_file","cross_identity","sql_read","command_run"]},` +
	`"method":{"type":"string","description":"Defaults to GET."},` +
	`"url":{"type":"string","description":"The attack request's path and query, or an absolute in-scope URL, with the placeholders of the kind."},` +
	`"headers":{"type":"object","additionalProperties":{"type":"string"}},` +
	`"body":{"type":"string"},` +
	`"as":{"type":"string","description":"The identity that sends the request. For cross_identity, the owner of the data."},` +
	`"other":{"type":"string","description":"cross_identity only: the identity that should be refused, or anonymous."},` +
	`"private_text":{"type":"string","description":"cross_identity only: text of at least 8 characters from the owner's response that belongs to the owner alone."}` +
	`},"required":["kind","url"],"additionalProperties":false}`

func (t proveTool) Def() llm.ToolDef {
	return llm.ToolDef{
		Name: "prove",
		Description: "Have Spackle repeat an attack and decide by itself whether it worked. Placeholders are replaced with fresh random values. Kinds: " +
			"html_marker: put {{marker}} where the input goes; holds when a harmless tag comes back unescaped in an HTML page (xss). " +
			"computed_value: write an expression that multiplies {{a}} by {{b}} in the syntax the target evaluates; holds when the product comes back (template, code or command injection). " +
			"redirect_host: put https://{{host}}/ where the destination goes; holds when the target redirects there (open redirect). " +
			"system_file: ask for /etc/passwd or windows/win.ini through the flaw; holds when its content comes back (path traversal, xxe). " +
			"cross_identity: a GET request, the owner in \"as\", who should be refused in \"other\", and private_text; holds when the other one receives it too (broken access control, auth bypass). " +
			"sql_read: a host the scope marks non-production only; inject so the query returns the product {{a}}*{{b}} (for example a UNION SELECT); holds when the product comes back (sql injection). " +
			"command_run: a host the scope marks non-production only; inject a command that prints {{marker}} (for example ;echo {{marker}}); holds when the marker comes back (command or code injection). " +
			"A proof that holds has an id to put in the finding.",
		Schema: json.RawMessage(proveSchema),
	}
}

type proveArgs struct {
	Kind        string            `json:"kind"`
	Method      string            `json:"method"`
	URL         string            `json:"url"`
	Headers     map[string]string `json:"headers"`
	Body        string            `json:"body"`
	As          string            `json:"as"`
	Other       string            `json:"other"`
	PrivateText string            `json:"private_text"`
}

func (t proveTool) Run(ctx context.Context, raw json.RawMessage) (string, error) {
	var a proveArgs
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&a); err != nil {
		return "", fmt.Errorf("invalid arguments (%s); send one JSON object with the fields of the schema", show(err.Error(), 150))
	}
	proof, why, err := t.p.run(WithSender(ctx, "a model investigator"), a)
	switch {
	case errors.Is(err, authz.ErrNotAuthorized):
		return "", fmt.Errorf("refused by the authorized scope: %s. Work within the scope", show(redacted(err.Error()), 500))
	case errors.Is(err, ErrRequestCap):
		return "", errors.New("the request cap for this run has been reached, so nothing more can be proved; finish with what you have")
	case err != nil:
		return "", errors.New(show(redacted(err.Error()), 500))
	case why != "":
		return "The proof did not hold: " + why, nil
	}
	return fmt.Sprintf("The proof held. proof_id: %s\n%s\nexchanges: %s", proof.ID, proof.Summary, strings.Join(proof.Exchanges, ", ")), nil
}

// run performs one proof. why says what was missing when it did not hold.
func (p *Prover) run(ctx context.Context, a proveArgs) (proof LiveProof, why string, err error) {
	if proofClasses[a.Kind] == nil {
		return proof, "", fmt.Errorf("%s is not a kind of proof", show(a.Kind, 40))
	}
	if a.Method == "" {
		a.Method = http.MethodGet
	}
	lab := p.c.IsLab(p.base)
	if raw := strings.TrimSpace(a.URL); raw != "" {
		if u, perr := p.resolve(raw); perr == nil {
			lab = p.c.IsLab(u)
		}
	}
	if labKind(a.Kind) && !lab {
		return proof, "", fmt.Errorf("a %s proof exploits the target, which the operator authorized only on a host the scope marks non-production (lab_hosts); this host is not one. Prove it with a harmless kind, or report it without a proof", a.Kind)
	}
	if err := checkMetadata(a.URL, a.Headers, a.Body); err != nil {
		return proof, "", err
	}
	// On a lab host the operator authorized exploitation, so the payload
	// filter does not apply there; everywhere else it refuses a
	// destructive or bulk-read payload before anything is sent.
	if !lab {
		if err := checkPayload(a.URL, a.Headers, a.Body); err != nil {
			return proof, "", err
		}
	}
	proof = LiveProof{Kind: a.Kind, Method: a.Method}
	if a.Kind == ProofCrossIdentity {
		why, err = p.crossIdentity(ctx, a, &proof)
	} else {
		// A request that may change state is sent once. A safe one is
		// repeated with new values, so a coincidence does not pass.
		rounds := 2
		if a.Method != http.MethodGet && a.Method != http.MethodHead {
			rounds = 1
		}
		for range rounds {
			if why, err = p.attack(ctx, a, &proof); why != "" || err != nil {
				break
			}
		}
	}
	if err != nil || why != "" {
		return LiveProof{}, why, err
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	proof.ID = fmt.Sprintf("P-%02d", len(p.held)+1)
	p.held = append(p.held, proof)
	return proof, "", nil
}

func (p *Prover) resolve(raw string) (*url.URL, error) {
	ref, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return nil, fmt.Errorf("the url %s could not be parsed", show(raw, 80))
	}
	return p.base.ResolveReference(ref), nil
}

// send sends one request as the named identity, or as the active one.
func (p *Prover) send(ctx context.Context, as, method, target string, headers map[string]string, body string) ([]hop, error) {
	var b []byte
	if body != "" {
		b = []byte(body)
	}
	if as == "" {
		return p.c.roundTrips(ctx, method, target, headers, b)
	}
	who, err := p.c.who(as)
	if err != nil {
		return nil, err
	}
	return p.c.roundTripsAs(ctx, who, method, target, headers, b)
}

// attack sends the request once with fresh values and judges the answer.
func (p *Prover) attack(ctx context.Context, a proveArgs, proof *LiveProof) (string, error) {
	var holds func(hops []hop) bool
	var need []string
	values := map[string]string{}
	miss := ""
	switch a.Kind {
	case ProofHTMLMarker:
		n, err := randomBelow(1 << 48)
		if err != nil {
			return "", err
		}
		marker := fmt.Sprintf("<i>spk%012x</i>", n)
		need, values["marker"] = []string{"marker"}, marker
		holds = func(hops []hop) bool {
			h := hops[len(hops)-1]
			return isHTML(h) && bytes.Contains(h.body, []byte(marker))
		}
		proof.Summary = "Spackle sent a harmless tag with a random value, and an HTML page returned it unescaped."
		miss = "no HTML page came back with the tag unescaped."
	case ProofSQLRead:
		x, err := randomBelow(80000)
		if err != nil {
			return "", err
		}
		y, err := randomBelow(80000)
		if err != nil {
			return "", err
		}
		x, y = x+10007, y+10009
		product := fmt.Sprint(x * y)
		need = []string{"a", "b"}
		values["a"], values["b"] = fmt.Sprint(x), fmt.Sprint(y)
		holds = func(hops []hop) bool { return bytes.Contains(hops[len(hops)-1].body, []byte(product)) }
		proof.Summary = "On a host marked non-production, Spackle injected an expression with two random numbers into the query, and the response held their product: the database evaluated the injected SQL."
		miss = "the product of the two numbers was not in the response."
	case ProofCommandRun:
		n, err := randomBelow(1 << 48)
		if err != nil {
			return "", err
		}
		marker := fmt.Sprintf("spk%012x", n)
		need, values["marker"] = []string{"marker"}, marker
		holds = func(hops []hop) bool { return bytes.Contains(hops[len(hops)-1].body, []byte(marker)) }
		proof.Summary = "On a host marked non-production, Spackle injected a command that prints a random marker, and the marker came back in the response: the target ran the injected command."
		miss = "the random marker was not in the response."
	case ProofComputed:
		x, err := randomBelow(80000)
		if err != nil {
			return "", err
		}
		y, err := randomBelow(80000)
		if err != nil {
			return "", err
		}
		x, y = x+10007, y+10009
		product := fmt.Sprint(x * y)
		need = []string{"a", "b"}
		values["a"], values["b"] = fmt.Sprint(x), fmt.Sprint(y)
		holds = func(hops []hop) bool { return bytes.Contains(hops[len(hops)-1].body, []byte(product)) }
		proof.Summary = "Spackle sent an expression with two random numbers, and the response held their product, which was not in the request: the target evaluated the input."
		miss = "the product of the two numbers was not in the response."
	case ProofRedirectHost:
		n, err := randomBelow(1 << 48)
		if err != nil {
			return "", err
		}
		host := fmt.Sprintf("spk%012x.example.invalid", n)
		need, values["host"] = []string{"host"}, host
		holds = func(hops []hop) bool {
			for _, h := range hops {
				loc, perr := url.Parse(h.header.Get("Location"))
				if h.ex.Status >= 300 && h.ex.Status < 400 && perr == nil && strings.EqualFold(loc.Hostname(), host) {
					return true
				}
			}
			return false
		}
		proof.Summary = "Spackle named a random host that does not exist, and the target answered with a redirect to it. The redirect was not followed."
		miss = "no redirect to the random host came back."
	case ProofSystemFile:
		text, _ := url.QueryUnescape(a.URL + "\n" + a.Body)
		text = strings.ToLower(text)
		if !strings.Contains(text, "etc/passwd") && !strings.Contains(text, "win.ini") {
			return "", errors.New("a system_file proof must ask for /etc/passwd or windows/win.ini in the url or body")
		}
		holds = func(hops []hop) bool {
			body := hops[len(hops)-1].body
			return passwdFile.Match(body) || (bytes.Contains(body, []byte("[fonts]")) && bytes.Contains(body, []byte("[extensions]")))
		}
		proof.Summary = "Spackle asked for a standard system file through the flaw, and its content came back."
		miss = "the content of the system file was not in the response."
	}

	target, body := a.URL, a.Body
	for _, name := range need {
		if !hasPlaceholder(target+body+strings.Join(mapValues(a.Headers), ""), name) {
			return "", fmt.Errorf("a %s proof needs the placeholder {{%s}} in the request", a.Kind, name)
		}
	}
	headers := map[string]string{}
	contentType := ""
	for k, v := range a.Headers {
		if strings.EqualFold(k, "Content-Type") {
			contentType = strings.ToLower(v)
		}
		headers[k] = v
	}
	for name, value := range values {
		target = fillPlaceholder(target, name, url.QueryEscape(value))
		body = fillPlaceholder(body, name, encodeFor(contentType, value))
		for k, v := range headers {
			headers[k] = fillPlaceholder(v, name, value)
		}
	}
	u, err := p.resolve(target)
	if err != nil {
		return "", err
	}
	hops, err := p.send(ctx, a.As, a.Method, u.String(), headers, body)
	if err != nil {
		return "", err
	}
	if !holds(hops) {
		return fmt.Sprintf("%s See exchange %s.", miss, hops[len(hops)-1].ex.ID), nil
	}
	proof.Path = pathOf(u)
	proof.Exchanges = append(proof.Exchanges, exchangeIDs(hops)...)
	return "", nil
}

// crossIdentity asks for one resource as its owner and as somebody else.
// The private text must be in both answers, and must not be on the start
// page the other one sees: text shown to everybody proves nothing.
func (p *Prover) crossIdentity(ctx context.Context, a proveArgs, proof *LiveProof) (string, error) {
	private := []byte(a.PrivateText)
	switch {
	case a.Method != http.MethodGet:
		return "", errors.New("a cross_identity proof sends GET requests only")
	case a.As == "" || a.As == Anonymous:
		return "", errors.New("a cross_identity proof needs the owner's identity in \"as\"")
	case a.Other == "" || a.Other == a.As:
		return "", errors.New("a cross_identity proof needs a different identity, or anonymous, in \"other\"")
	case len(strings.TrimSpace(a.PrivateText)) < minPrivateText:
		return "", fmt.Errorf("private_text must hold at least %d characters", minPrivateText)
	}
	u, err := p.resolve(a.URL)
	if err != nil {
		return "", err
	}
	if decoded, _ := url.QueryUnescape(u.String()); strings.Contains(decoded, a.PrivateText) {
		return "", errors.New("private_text is part of the request, so finding it in the answer proves nothing")
	}
	var last [2]hop
	for i, who := range []string{a.As, a.Other} {
		hops, err := p.send(ctx, who, a.Method, u.String(), a.Headers, "")
		if err != nil {
			return "", err
		}
		last[i] = hops[len(hops)-1]
		if h := last[i]; h.ex.Status != http.StatusOK || h.url.Path != u.Path || !bytes.Contains(h.body, private) {
			return fmt.Sprintf("the answer to %s (exchange %s, status %d) does not hold the private text at that address.", show(who, 40), h.ex.ID, h.ex.Status), nil
		}
	}
	home, err := p.send(ctx, a.Other, http.MethodGet, p.base.String(), nil, "")
	if err != nil {
		return "", err
	}
	if bytes.Contains(home[len(home)-1].body, private) {
		return fmt.Sprintf("the text is also on the start page shown to %s, so it is not private to the owner.", show(a.Other, 40)), nil
	}
	proof.Path = pathOf(u)
	proof.Exchanges = []string{last[0].ex.ID, last[1].ex.ID}
	proof.Summary = fmt.Sprintf("Spackle requested the resource as %s and as %s, and both received the text named as private to %s.", show(a.As, 40), show(a.Other, 40), show(a.As, 40))
	return "", nil
}

func exchangeIDs(hops []hop) []string {
	out := make([]string, len(hops))
	for i, h := range hops {
		out[i] = h.ex.ID
	}
	return out
}

func mapValues(m map[string]string) []string {
	out := make([]string, 0, len(m))
	for _, v := range m {
		out = append(out, v)
	}
	return out
}

// placeholderForms are the spellings of {{name}}: a model may already have
// URL-encoded the braces.
func placeholderForms(name string) []string {
	return []string{"{{" + name + "}}", "%7B%7B" + name + "%7D%7D", "%7b%7b" + name + "%7d%7d"}
}

func hasPlaceholder(text, name string) bool {
	return slices.ContainsFunc(placeholderForms(name), func(f string) bool { return strings.Contains(text, f) })
}

func fillPlaceholder(text, name, value string) string {
	for _, f := range placeholderForms(name) {
		text = strings.ReplaceAll(text, f, value)
	}
	return text
}

// encodeFor writes value as a body of the given content type needs it.
func encodeFor(contentType, value string) string {
	switch {
	case strings.Contains(contentType, "x-www-form-urlencoded"):
		return url.QueryEscape(value)
	case strings.Contains(contentType, "json"):
		var b bytes.Buffer
		enc := json.NewEncoder(&b)
		enc.SetEscapeHTML(false)
		if enc.Encode(value) != nil {
			return value
		}
		return strings.Trim(strings.TrimSpace(b.String()), `"`)
	}
	return value
}

func randomBelow(limit int64) (int64, error) {
	n, err := rand.Int(rand.Reader, big.NewInt(limit))
	if err != nil {
		return 0, fmt.Errorf("no random value could be made for the proof: %w", err)
	}
	return n.Int64(), nil
}
