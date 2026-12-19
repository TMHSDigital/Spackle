package llm

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"strings"
	"sync"

	"github.com/TMHSDigital/spackle/internal/config"
	"github.com/TMHSDigital/spackle/internal/redact"
)

// Redacting wraps a provider so that no secret value can reach it. Every
// piece of outbound text (system prompt, user text, tool results, tool call
// arguments being replayed) passes through secret detection first.
//
// This is the last line of defense, not the only one: tools redact their
// own output too. It exists so that a new tool or prompt that forgets to
// redact still cannot leak.
//
// An agent conversation resends its whole, growing message list on every
// turn, and the earlier messages never change. The wrapper therefore keeps
// the cleaned form of each text it has seen, keyed by a hash of the text,
// so a turn only pays for the messages that are new.
type Redacting struct {
	inner Provider
	mu    sync.Mutex
	hits  int
	// seen maps the hash of a text to its cleaned form. The text itself is
	// never kept: it may hold the secret. seenBytes is the size of the
	// cleaned forms, and the map is dropped when it passes maxSeenBytes.
	seen      map[[sha256.Size]byte]cleaned
	seenBytes int
}

// cleaned is what the wrapper remembers about one text.
type cleaned struct {
	text   string // the text with every secret replaced
	secret bool   // whether the text held a secret
}

// maxSeenBytes bounds the memory the cleaned texts may take. Dropping the
// map costs one more scan of each text that is still in use, nothing else.
// It is a variable so a test can lower it.
var maxSeenBytes = 64 << 20

// NewRedacting wraps p.
func NewRedacting(p Provider) *Redacting { return &Redacting{inner: p} }

// Name implements Provider.
func (r *Redacting) Name() string { return r.inner.Name() }

// Model implements Provider.
func (r *Redacting) Model() string { return r.inner.Model() }

// Local implements Provider.
func (r *Redacting) Local() bool { return r.inner.Local() }

// Unwrap returns the wrapped provider.
func (r *Redacting) Unwrap() Provider { return r.inner }

// Redactions returns how many secrets have been removed so far.
func (r *Redacting) Redactions() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.hits
}

// clean returns s with every secret replaced. A secret is counted once,
// when its text is first seen, not again each time the text is resent.
func (r *Redacting) clean(s string) string {
	if s == "" {
		return s
	}
	return r.lookup('t', s, func() cleaned {
		out, matches := redact.Apply(s)
		if len(matches) > 0 {
			r.mu.Lock()
			r.hits += len(matches)
			r.mu.Unlock()
		}
		return cleaned{text: out, secret: len(matches) > 0}
	}).text
}

// holdsSecret reports whether raw, a provider's own earlier output, holds a
// secret. Only the answer is kept.
func (r *Redacting) holdsSecret(raw string) bool {
	return r.lookup('r', raw, func() cleaned {
		return cleaned{secret: len(redact.Matches(raw)) > 0}
	}).secret
}

// lookup returns what is remembered for s, computing and keeping it when s
// is new. kind keeps the two uses of the map apart.
func (r *Redacting) lookup(kind byte, s string, compute func() cleaned) cleaned {
	h := sha256.New()
	h.Write([]byte{kind})
	h.Write([]byte(s))
	var key [sha256.Size]byte
	h.Sum(key[:0])

	r.mu.Lock()
	c, ok := r.seen[key]
	r.mu.Unlock()
	if ok {
		return c
	}
	c = compute()
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.seen == nil || r.seenBytes+len(c.text) > maxSeenBytes {
		r.seen, r.seenBytes = map[[sha256.Size]byte]cleaned{}, 0
	}
	if _, dup := r.seen[key]; !dup {
		r.seen[key] = c
		r.seenBytes += len(c.text)
	}
	return c
}

// Complete implements Provider.
func (r *Redacting) Complete(ctx context.Context, req Request) (Response, error) {
	clean := Request{System: r.clean(req.System), MaxTokens: req.MaxTokens, Tools: req.Tools}
	clean.Messages = make([]Message, len(req.Messages))
	for i, m := range req.Messages {
		cm := Message{Role: m.Role, Text: r.clean(m.Text), Raw: m.Raw}
		for _, c := range m.ToolCalls {
			cm.ToolCalls = append(cm.ToolCalls, ToolCall{ID: c.ID, Name: c.Name, Args: []byte(r.clean(string(c.Args)))})
		}
		for _, tr := range m.ToolResults {
			cm.ToolResults = append(cm.ToolResults, ToolResult{CallID: tr.CallID, Name: tr.Name, Content: r.clean(tr.Content), IsError: tr.IsError})
		}
		// Raw is the provider's own earlier output. It was produced from
		// already-redacted input, but check it anyway: if a secret is found
		// drop Raw so the turn is rebuilt from the cleaned fields.
		if len(m.Raw) > 0 && r.holdsSecret(string(m.Raw)) {
			cm.Raw = nil
		}
		clean.Messages[i] = cm
	}
	return r.inner.Complete(ctx, clean)
}

// Probe forwards to the wrapped provider when it supports probing.
func (r *Redacting) Probe(ctx context.Context) (string, []string, error) {
	if p, ok := r.inner.(Prober); ok {
		return p.Probe(ctx)
	}
	return "", nil, nil
}

// Options control provider construction.
type Options struct {
	Offline bool
	// Getenv reads environment variables; nil means os.Getenv.
	Getenv func(string) string
}

// New builds the provider for a model config, wrapped with redaction. In
// offline mode it fails before any request is made if the endpoint is not on
// this machine, and the HTTP client it uses refuses non-loopback addresses.
func New(m config.Model, opts Options) (Provider, error) {
	getenv := opts.Getenv
	if getenv == nil {
		getenv = os.Getenv
	}
	if !m.Configured() {
		return nil, errors.New("no model provider is configured: set [model] in spackle.toml or pass --provider and --model")
	}
	keyEnv := m.APIKeyEnv
	if keyEnv == "" {
		keyEnv = config.DefaultKeyEnv(m.Provider)
	}
	key := ""
	if keyEnv != "" {
		key = strings.TrimSpace(getenv(keyEnv))
	}
	client := NewHTTPClient(opts.Offline)

	var p Provider
	switch m.Provider {
	case config.ProviderAnthropic:
		if key == "" {
			return nil, fmt.Errorf("environment variable %s is not set: the Anthropic provider needs an API key from the Anthropic console. To use a Claude subscription instead, log in to Claude Code and pass --provider claude-code", keyEnv)
		}
		p = NewAnthropic(m.Model, m.BaseURL, key, client)
	case config.ProviderOpenAI:
		if key == "" {
			return nil, fmt.Errorf("environment variable %s is not set: the OpenAI provider needs an API key", keyEnv)
		}
		p = NewOpenAI("openai", m.Model, m.BaseURL, key, client)
	case config.ProviderOpenAICompatible:
		if m.BaseURL == "" {
			return nil, errors.New("provider openai-compatible needs --base-url or base_url (for example https://openrouter.ai/api/v1)")
		}
		// A key is required for remote endpoints and optional for local
		// servers, which usually accept any or none.
		if key == "" && !IsLoopbackURL(m.BaseURL) {
			return nil, fmt.Errorf("environment variable %s is not set: %s needs an API key. Set the variable, or name another one with api_key_env", keyEnv, hostOf(m.BaseURL))
		}
		p = NewOpenAI("openai-compatible", m.Model, m.BaseURL, key, client)
	case config.ProviderOllama:
		p = NewOllama(m.Model, m.BaseURL, client)
	case config.ProviderClaudeCode:
		// The CLI always talks to Anthropic. Checked before the binary is
		// looked up, so --offline names the real reason even where Claude
		// Code is not installed.
		if opts.Offline {
			return nil, offlineRefusal(m.Provider)
		}
		bin, err := FindClaude(getenv)
		if err != nil {
			return nil, err
		}
		if p, err = NewClaudeCode(m.Model, bin); err != nil {
			return nil, err
		}
	default:
		return nil, fmt.Errorf("unknown provider %q: use anthropic, openai, openai-compatible, ollama or claude-code", m.Provider)
	}

	if opts.Offline && !p.Local() {
		return nil, offlineRefusal(m.Provider)
	}
	return NewRedacting(p), nil
}

// offlineRefusal is the error for a provider that would leave the machine
// in offline mode.
func offlineRefusal(provider string) error {
	return fmt.Errorf("%w: provider %s would send requests to another machine. Use ollama or an openai-compatible server on localhost, or turn offline mode off: drop --offline, or pass --offline=false when the config sets offline = true", ErrOffline, provider)
}

// PricesFromConfig converts config pricing into llm prices.
func PricesFromConfig(in map[string]config.Price) map[string]Price {
	out := make(map[string]Price, len(in))
	for model, p := range in {
		out[model] = Price{Input: p.InputPerMTok, Output: p.OutputPerMTok, CacheRead: p.CacheReadPerMTok, CacheWrite: p.CacheWritePerMTok}
	}
	return out
}
