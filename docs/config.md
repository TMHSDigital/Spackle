# Configuration

Spackle runs with no configuration at all. A scan with no model configured runs the deterministic stages and costs nothing. You add configuration to choose a model, change the budgets, authorize a running target, or tune the sandbox.

## Where configuration comes from

Three layers, strongest first:

1. Command line flags.
2. `spackle.toml` in the working directory, or the file you name with `--config`.
3. Built-in defaults.

Rules worth knowing:

- A missing `./spackle.toml` is fine: the defaults apply. A missing file named with `--config` is an error.
- A `spackle.toml` that is found in the working directory, not named with `--config`, is not trusted, because the working directory is usually the code being scanned. These settings in it are not applied: `base_url` and `api_key_env` (of `[model]` and of every stage), a model or stage with the `openai-compatible` or `claude-code` provider, `[pricing]`, `[scope]`, `[sandbox] images`, a `[sandbox] network` other than `none`, `[sandbox] install_dependencies` and `registries`, a `[crawl] browser` path, sandbox limits above the defaults, `pr` under `[fix]`, `state_dir`, `[output] dir`, `[output] signing_key_env`, `[output] notify_url_env`, `[exposure] breach_key_env`, `[mailtest]`, `allow_unpriced`, rule paths in `[scan.semgrep] config` (registry packs are kept), and any `[budget]` cap above its default (a lower cap is kept). Spackle names the settings it left out on standard error. Pass `--config spackle.toml` to apply the file in full.
- An unknown key in the file is an error, so a typo cannot silently do nothing.
- Every problem in the file is reported at once, with the table it is in.
- `spackle config` takes the same `--config` and flags as `scan` and prints the configuration a run would use, each value with its origin (`default`, the file, or `flag`), the keys of a found `spackle.toml` that were not applied, and the environment variables the configuration names, with whether each is set but never its value. With `--json` it is data, in the `config` schema.
- A flag overrides one value. A boolean flag overrides it either way: `--offline=false` turns off `offline = true` for one run, as do `--pr=false`, `--install-deps=false`, `--allow-unpriced=false`, `--fix=false`, `--secrets-history=false` and `--ignore-earlier-runs=false`. The exception is `--provider`: naming a provider that differs from the one in `[model]` replaces the whole `[model]` table, so a stale model name or base URL is never sent to the new provider. Pass `--model` (and `--base-url` where needed) along with it.
- API keys are never read from flags or from the file. The file names the environment variable that holds the key. A value in `api_key_env` that looks like a key is rejected.

`spackle doctor` loads the same configuration and checks it, including a free round trip to each configured provider. `spackle doctor --format json` prints the same checks for a program to read: `version`, `ready`, and `checks`, each with `area`, `name`, `status` (`ok`, `missing`, `warn`, `fail`, or `off` for an external scanner that `[scan] scanners` leaves out) and `note`. The exit code is 2 when a required check failed, in either format.

## Every key and its default

This file is valid as written and equals the built-in defaults. Commented lines show optional keys that have no default.

```toml
# Where runs, the map cache, the exploitation data cache, clones and fix worktrees are stored.
state_dir = ".spackle"

# true is the same as passing --offline on every command.
offline = false

# [model] is absent by default: no model, deterministic stages only.
# [model]
# provider = "anthropic"          # anthropic, openai, openai-compatible, ollama or claude-code
# model = "claude-opus-5-5"       # required once a provider is set
# base_url = ""                   # required for openai-compatible; optional elsewhere
# api_key_env = ""                # NAME of the environment variable that holds the key
# max_output_tokens = 0           # cap on one completion; 0 lets the provider layer choose

# Per-stage overrides. Stages: planner, investigator, prover, reviewer, fixer, mechanical.
# [stages.planner]
# provider = "ollama"
# model = "<a local model>"

[budget]
tokens = 2000000        # input plus output tokens for the run
usd = 5.0               # model spend for the run
wall_time = "30m"       # a duration such as 90s, 30m or 2h
sandbox_runs = 40       # container runs for the run
max_findings = 50       # findings reported, highest ranked first
max_turns = 24          # tool-use turns in one agent conversation (code scans and debug)
parallel = 4            # investigations of a code scan that run at once, 1 to 16
# allow_unpriced = false  # true lets an unattended run use a model with no known price although usd is set

[scope]
# hosts = ["localhost:8081"]   # absent by default: no running target is authorized
path_prefixes = ["/"]
allow_unsafe_methods = false   # true permits POST, PUT, PATCH and DELETE
max_requests = 400
requests_per_second = 5.0
statement = ""                 # your note on why you are authorized; recorded in the ledger
# api_spec = "openapi.yaml"    # an OpenAPI, Swagger or Postman file whose operations are added to the crawl
# domains = ["example.gov"]    # root domains for posture, recon and exposure
# allow_active_recon = false   # true lets recon --active query and probe the names it finds
# allow_secret_verification = false # true lets scan --verify-secrets ask issuers whether found keys work
# allow_pentest = false        # true lets scan --pentest send a model's own attack requests to the target
# lab_hosts = []               # a subset of hosts marked non-production, where --pentest may prove a flaw by exploiting it
# networks = ["192.0.2.0/28"]  # addresses and CIDR ranges a network scan may connect to
# ports = "top"                # "top" or "all"
# max_connections = 2000       # TCP connections of one network scan
# connections_per_second = 20  # at most 200
# mail_test_recipient = ""     # the one address mailtest send may send to
# mail_test_lookalike = ""     # an operator-owned lookalike domain for the lookalike test
# [[scope.identity]]           # a user Spackle logs in as; see "Identities and login flows"
# name = "alice"
# host = "localhost:8081"
# login = "form"               # form or token
# path = "/login"
# username_env = "ALICE_USER"
# password_env = "ALICE_PASS"
# [[scope.auth]]               # a header for one host, its value read from the environment
# host = "localhost:8081"
# header = "Authorization"
# env = "SPACKLE_APP_TOKEN"

[sandbox]
runtime = "auto"        # auto, docker, podman or none
network = "none"        # none or scope
memory_mb = 1024
cpus = 2.0
pids = 256
timeout = "2m"          # one container run; values above 15m are refused
go_cache = true         # keep the compiled Go standard library in a volume between runs
install_dependencies = false  # install the target's declared dependencies for proofs (--install-deps)
# registries = ["pypi.org", "files.pythonhosted.org", "registry.npmjs.org", "proxy.golang.org", "sum.golang.org"]

[crawl]
browser = "auto"        # auto, off, or the path of a Chrome, Chromium or Edge executable

[sandbox.images]
go = "golang:1.27"
python = "python:3.13-slim"
javascript = "node:24-slim"
typescript = "node:24-slim"
php = "php:8.4-cli"

[fix]
enabled = true
max_attempts = 3
pr = false              # true is the same as --pr

[scan]
exclude = []            # globs of paths not to read, for example ["bench/corpus/**"]
include = []            # default-skipped directories to read anyway, for example ["build"]
disable_rules = []      # rule ids whose leads are dropped
# scanners = ["gitleaks", "hadolint"]  # external scanners that may run; absent: every installed one
baseline = ""           # baseline file of accepted findings (spackle baseline writes one); same as --baseline
secrets_history = false # also scan the lines each commit added for secrets (the --since range, or the whole history on a full scan); same as --secrets-history
ignore_earlier_runs = false # plan every lead afresh instead of carrying earlier dismissals; same as --ignore-earlier-runs
inline_suppressions = true  # let spackle:ignore comments in the scanned code accept findings

[scan.semgrep]
config = ["p/default"]  # registry packs (p/..., r/...) or rule paths inside the target

[scan.checkov]
frameworks = []         # Checkov frameworks; empty runs cloudformation, bicep, arm, ansible, serverless and azure_pipelines

[scan.nuclei]
templates = []          # nuclei template files or directories for running targets; empty uses nuclei's installed templates

# [test] is absent by default: the test commands come from the project (see Project test commands).
# [test]
# command = ["npx", "vitest", "run"]                  # runs the whole suite
# single = ["npx", "vitest", "run", "-t", "{name}"]   # runs one test for spackle debug --test

[output]
formats = ["terminal"]  # terminal, markdown, html, json, sarif, gitlab-sast, github, brief, brief-markdown
dir = ""                # same as --out
fail_on = "high"        # critical, high, medium, low or never; or kev (see Exit codes)
fail_on_confidence = "plausible"  # plausible, high or demonstrated: the confidence a finding needs to count toward fail_on
signing_key_env = ""    # name of the variable that holds the PATH of an OpenSSH ed25519 key; "" signs nothing (see Output)
notify_url_env = ""     # name of the variable that holds the https address a change report is posted to; "" posts nothing

[exposure]
breach_key_env = "HIBP_API_KEY"  # name of the variable that holds the Have I Been Pwned key for exposure breaches (see exposure.md)

[mailtest]
relay = ""                              # host:port of the SMTP relay spackle mailtest send uses (see mailtest.md)
from = ""                               # your own sender address on that relay
username_env = "SPACKLE_SMTP_USERNAME"  # names of the variables that hold the relay login
password_env = "SPACKLE_SMTP_PASSWORD"

# Prices in USD per million tokens, for models Spackle has no price for.
# [pricing."<model name>"]
# input_per_mtok = 0.0
# output_per_mtok = 0.0
```

Flags that map onto these keys: `--provider`, `--model`, `--base-url`, `--budget-tokens`, `--budget-usd`, `--allow-unpriced`, `--max-findings`, `--parallel` (scan only, same as `[budget] parallel`), `--offline`, `--fix`, `--no-fix`, `--pr`, `--install-deps` (same as `[sandbox] install_dependencies`), `--format`, `--out`, `--fail-on`, `--fail-on-confidence`, `--exclude` (repeatable, adds to `[scan] exclude`), `--baseline` (same as `[scan] baseline`; see [ci.md](ci.md#accept-known-findings-with-a-baseline)), `--secrets-history` (same as `[scan] secrets_history`; see [ci.md](ci.md#secrets-in-git-history)), `--ignore-earlier-runs` (same as `[scan] ignore_earlier_runs`). `--authorize` names a scope file and `--yes` turns off every prompt. `spackle scan <git URL> --ref <branch or tag>` scans that branch or tag instead of the remote's default branch; the ref is recorded in the run next to the commit it resolved to. A commit hash is not accepted as a ref. `spackle scan <directory> --since <revision>` reports only on files changed since that revision (a branch, a tag or a commit of the directory's git repository): leads in other files are left out, the report says how many, and with a model only the changed files are planned for investigation. It is refused for a git URL and for a running target. `--changed` does the same for the files that differ from the last commit (staged or not) and new files git does not ignore, for a scan before you commit, and `--staged` for the files whose staged version differs from the last commit, for a pre-commit hook; the three cannot be combined. With any of them, `--diff-scope lines` keeps only the leads on changed lines instead of every lead in a changed file (`file`, the default). [ci.md](ci.md#scan-only-what-a-pull-request-changed) has the details. `spackle scan <directory> --resume <run id>` continues a run that stopped on its budget (see [Budgets](#budgets)); `spackle scan net:<range> --resume <run id>` continues an interrupted or capped network scan where it stopped (see [network.md](network.md#interrupted-and-capped-scans)). `spackle scan <target> --dry-run` maps the target and runs the seeders, then prints what would be read, each seeder's status and lead count, the leads by class, how many investigations would be planned and the cost estimate. With `--yes` it also says when the real run would be refused because its dollar cap cannot be enforced for a model without a known price (see [Pricing](#pricing)). It calls no model, stores no run and exits 0; with `--format json` it prints the same as one JSON object. It works for a directory or a git URL, not for a running target.

Stored runs accumulate under `state_dir`. `spackle runs` lists them, newest first, with target, outcome, finding count and model spend (`--format json` for a program, where `cost_usd` is null when the spend is not known: a model without a price, or a run stored before spend was recorded). `spackle runs prune --keep <n>` deletes all but the newest `n`, and `--older-than <age>` (for example `30d` or `72h`) deletes runs started longer ago; with both, a run is deleted when either rule selects it. The runs are listed first, and nothing is deleted without `--yes` or a typed confirmation on a terminal. Pruning a run also removes its clone and its fix worktree from the state directory; a fix branch stays in your repository.

`spackle runs compare <older-run-id> <newer-run-id>` joins two stored runs on content fingerprint, then on finding id for what is left (so code inserted above an old finding of the same rule is new, and the old finding is still present, moved), and lists the findings that are new in the newer run, gone from it, and present in both (with any change of status or severity), as text or with `--format json`. Dismissed findings are left out. With `--fail-on <severity>` (and optionally `--fail-on-confidence`) it exits 1 when a new finding is at or above that severity and still unresolved (with `--fail-on kev`, when a new finding is known exploited); without it, it exits 0 whatever it found. A finding id includes the line, so findings left over after matching ids are matched by their fingerprint, which is made from the text of the flagged lines: a finding whose code only moved to another line is still present, marked "moved from" its old location. Runs stored before fingerprints existed are matched by id alone.

`spackle runs verify <run-id>` checks that a stored run was not edited after Spackle wrote it: it walks the hash chain of the run's ledger and the hash of every evidence file the ledger lists, and prints "chain intact" with the number of events and files and the chain head, or the first break. It exits 0 when the chain is intact, 1 on a break, and 0 with a note for a run stored before the chain. `--format json` prints the same as one object. It does not re-run proofs: `spackle verify` does that. See [findings.md](findings.md#checking-that-a-run-was-not-edited).

There is no flag for `state_dir`, the sandbox settings, `wall_time`, `sandbox_runs` or `max_turns`: set those in the file.

Every command takes `--json` and `--no-input`, and `scan`, `debug` and `verify` take `--events ndjson`: see [ci.md](ci.md#scripts-and-agents). Each command otherwise accepts only the flags it reads, and any other flag is a usage error (exit code 2). `scan` takes all of them. `--authorize` is taken by `scan`, `verify`, `recon` and `mailtest send`. The scan-only flags are `--parallel`, `--pr`, `--fail-on`, `--fail-on-confidence`, `--baseline`, `--ref`, `--since`, `--changed`, `--staged`, `--diff-scope`, `--secrets-history`, `--ignore-earlier-runs`, `--resume` (with `--force` to continue although the commit changed), `--routes-from`, `--api-spec`, `--archive`, `--documents`, `--vuln-feed`, `--allow-pull`, `--dockerfile`, `--engagement`, `--compare-to` (with `--notify`), `--verify-secrets`, `--pentest` and `--dry-run`. `bench` and `debug` take the shared ones: `--config`, the three model flags, `--budget-tokens`, `--budget-usd`, `--allow-unpriced`, `--max-findings`, `--offline`, `--fix`, `--no-fix`, `--exclude`, `--out` and `--yes`. `bench` adds its own `--corpus`, `--jobs`, `--table` and `--force`, and its `--out` is the directory for the results file; `debug` adds `--install-deps`, `--format`, `--test`, `--issue` and `--good`. `baseline` takes `--config`, `--out` (a file, or `-` for standard output), `--reason`, `--expires` and `--finding` (repeatable: accept only that finding and keep the rest of the file). `report` takes `--config`, `--format`, `--out` and `--finding`. `m365 scuba` takes `--config`, `--format`, `--out`, `--fail-on`, `--fail-on-confidence` and `--baseline`. `verify` takes `--config`, `--offline`, `--install-deps`, `--authorize` and `--yes` (a retest of a running target is gated like a scan of it), `--format` (`text` or `json`) and `--finding` (repeatable: retest only that finding, by its proof or by a rescan; an id not in the run exits 2). `doctor` takes `--config`, `--offline`, `--format` and the three model flags. `runs` and `rules` take `--format` (`runs` also `--config`); `runs prune` takes `--config`, `--keep`, `--older-than` and `--yes`; `runs compare` takes `--config`, `--format`, `--fail-on` and `--fail-on-confidence`; `runs verify` takes `--config` and `--format`. `intel` takes `--config`; `intel update` takes `--config` and `--offline`. `spackle help <command>` (or `spackle <command> --help`) lists them on standard output; `spackle version` takes no flags.

## Providers

Spackle talks to each provider over plain HTTPS with no vendor SDK, except `claude-code`, which runs the local `claude` program. Pick one provider for the run, and optionally a different one per stage.

Only Ollama, running locally, and `claude-code`, through the real `claude` CLI, were exercised against a live endpoint during development. The wire format of every other provider on this page is covered by tests against recorded request and response shapes, not by live calls. Run `spackle doctor` after you configure one: it validates the key and the model name with a request that costs nothing.

### Anthropic

```toml
[model]
provider = "anthropic"
model = "claude-opus-5-5"
```

The key is read from `ANTHROPIC_API_KEY` unless `api_key_env` names another variable.

```shell
export ANTHROPIC_API_KEY=...        # PowerShell: $env:ANTHROPIC_API_KEY = "..."
spackle scan . --provider anthropic --model claude-opus-5-5
```

This needs API credits from the Anthropic console. To use a Claude Pro or Max subscription instead, see [Claude Code](#claude-code).

Requests go to `https://api.anthropic.com/v1/messages`. Set `base_url` only if you route through a gateway that speaks the same API.

### Claude Code

`provider = "claude-code"` does the model work through the `claude` command of Claude Code, with your Claude Code login: a Claude subscription or whatever account Claude Code is logged in to. No API key is read or needed.

```shell
claude                              # once, to log in; or: claude auth login
spackle doctor --provider claude-code --model opus
spackle scan . --provider claude-code --model opus
```

```toml
[model]
provider = "claude-code"
model = "opus"                      # an alias (opus, sonnet, haiku, fable) or a full model name
```

`model` is required, as for every provider. `base_url` and `api_key_env` are not accepted. Spackle looks for `claude` on `PATH` (`claude.exe` or `claude.cmd` on Windows); set `SPACKLE_CLAUDE_BIN` to the path of the executable to use another one.

Spackle keeps its own agent loop, tools, scope checks, redaction and budgets, and uses the CLI only to complete one turn at a time. Each model call runs `claude -p` once, in a new empty temporary directory that is removed afterwards, with the system prompt in a file and the conversation so far as a plain transcript on standard input. The tool definitions are written into the system prompt, and the reply is one JSON object (text and tool calls) that the CLI checks against a JSON Schema. What is sent is the same redacted, enveloped content a hosted provider receives, and it goes to Anthropic through the CLI.

The CLI runs with these flags, so the content it is given (which comes from the target and is untrusted) cannot make Claude Code run a command, read or write a file, or load anything of yours:

- `--tools ""`: no built-in tools at all (no shell, no file access, no web fetch). Spackle's own tools are the only ones, and Spackle runs them under its own checks.
- `--safe-mode`: CLAUDE.md, skills, plugins, hooks, custom commands and agents are off.
- `--strict-mcp-config`, with no `--mcp-config`: no MCP server.
- `--setting-sources ""`: no settings file is read.
- `--disable-slash-commands` and `--no-session-persistence`: no commands, and no session is saved.

Cost: the CLI reports the tokens and the cost of every call, and Spackle charges that figure against the dollar cap, so the cap holds for any model name. With a subscription login that figure is the list price of the tokens (what an API key would have paid), used for the budget; it is not a bill. The estimate before a run prices the aliases `opus`, `sonnet`, `haiku` and `fable` as the current models they select (see [Pricing](#pricing)); a full model name not in the price table shows no estimate, but the cap still applies to each call.

`spackle doctor` runs `claude --version` and `claude auth status`, which cost nothing, and warns when there is no login. It cannot check the model name without spending tokens, so a wrong name fails on the first call.

Limits: `--offline` refuses this provider, because every call goes to Anthropic. A `spackle.toml` found in the working directory cannot choose it, because it runs a program on your machine; name the file with `--config` or pass `--provider claude-code`. `max_output_tokens` is not passed to the CLI, which has no flag for it. Every call starts a new `claude` process, which adds a few seconds per turn. Usage counts against your Claude Code plan limits like any other Claude Code use.

### OpenAI

```toml
[model]
provider = "openai"
model = "<an OpenAI model name>"
```

The key is read from `OPENAI_API_KEY` unless `api_key_env` names another variable.

```shell
export OPENAI_API_KEY=...
spackle scan . --provider openai --model "<an OpenAI model name>"
```

Requests go to `https://api.openai.com/v1/chat/completions`. Spackle has no built-in price for OpenAI models, so add a `[pricing]` entry (see [Pricing](#pricing)) if you want the dollar cap to apply. A run with `--yes` and a dollar cap you set is refused until you do, or until you pass `--allow-unpriced`.

### OpenAI-compatible: the flexible path

`provider = "openai-compatible"` works with any endpoint that implements Chat Completions with tool calling. `base_url` is required and is the API root: Spackle appends `/chat/completions` to it. The key is read from `SPACKLE_API_KEY` unless `api_key_env` names another variable, which is what the blocks below do. On the command line the key variable cannot be named, so export `SPACKLE_API_KEY` there.

**OpenRouter**

```toml
[model]
provider = "openai-compatible"
base_url = "https://openrouter.ai/api/v1"
model = "anthropic/claude-opus-5-5"
api_key_env = "OPENROUTER_API_KEY"
```

```shell
export SPACKLE_API_KEY=...
spackle scan . --provider openai-compatible --base-url https://openrouter.ai/api/v1 --model anthropic/claude-opus-5-5
```

Model names carry the vendor prefix. Spackle asks OpenRouter to report the real cost of each request and uses that figure, so the dollar cap works without a `[pricing]` entry.

**DeepSeek**

```toml
[model]
provider = "openai-compatible"
base_url = "https://api.deepseek.com"
model = "deepseek-v4-pro"
api_key_env = "DEEPSEEK_API_KEY"

[pricing."deepseek-v4-pro"]   # peak rates as of 2026-12-25; off-peak is half
input_per_mtok = 1.32
output_per_mtok = 3.96
cache_read_per_mtok = 0.044
cache_write_per_mtok = 1.32
```

In thinking mode, which is on by default, DeepSeek wants its `reasoning_content` back on every later turn of a tool conversation. Spackle sends it back to an endpoint that returned it, and does the same with OpenRouter's `reasoning_details`.

**Azure OpenAI**

```toml
[model]
provider = "openai-compatible"
base_url = "https://<resource>.openai.azure.com/openai/deployments/<deployment>?api-version=<api version>"
model = "<deployment name>"
api_key_env = "AZURE_OPENAI_API_KEY"
```

The base URL includes the deployment path and the `api-version` query. Spackle keeps the query when it appends `/chat/completions`. For hosts ending in `.openai.azure.com` or `.cognitiveservices.azure.com` the key is sent in the `api-key` header automatically. `model` is still required; use the deployment name.

**Together, Groq, Fireworks**

```toml
[model]
provider = "openai-compatible"
base_url = "https://api.together.xyz/v1"
model = "<a model name from the provider>"
api_key_env = "TOGETHER_API_KEY"
```

```toml
[model]
provider = "openai-compatible"
base_url = "https://api.groq.com/openai/v1"
model = "<a model name from the provider>"
api_key_env = "GROQ_API_KEY"
```

```toml
[model]
provider = "openai-compatible"
base_url = "https://api.fireworks.ai/inference/v1"
model = "<a model name from the provider>"
api_key_env = "FIREWORKS_API_KEY"
```

The variable names in `api_key_env` are yours to choose. These endpoints do not report cost in a form Spackle reads, so add a `[pricing]` entry for the model.

### Local and offline

**Ollama**

```toml
[model]
provider = "ollama"
model = "<a tool-calling model you have pulled>"
```

```shell
spackle scan . --provider ollama --model "<a tool-calling model you have pulled>"
```

No key. The default endpoint is `http://127.0.0.1:11434`; set `base_url` if yours differs. Spackle uses Ollama's native chat API.

**llama.cpp, LM Studio, vLLM**

Any local server that serves Chat Completions works through `openai-compatible` with a localhost `base_url`. No key is needed for a loopback address.

```toml
[model]
provider = "openai-compatible"
base_url = "http://127.0.0.1:8080/v1"   # use the port your server listens on
model = "<the model name your server reports>"
```

A model served from a loopback address is treated as local: it costs nothing against the dollar cap and Spackle does not ask you to confirm an estimate.

**What `--offline` does**

`--offline` (or `offline = true`) is enforced in two places:

- Before anything runs, every configured provider is checked. If a provider's endpoint is not a loopback address, the run is refused.
- The HTTP client that providers use gets a dialer that resolves the name and refuses any address that is not loopback. Proxy settings from the environment are ignored in this mode.

Loopback means `localhost`, a name ending in `.localhost`, `127.0.0.0/8` or `::1`. A private LAN address such as `192.168.1.20` is refused: it is another machine. A running target must also be on loopback when `--offline` is set.

`--offline` refuses any connection Spackle itself would make to another machine: a remote model provider is rejected before the run starts, and a running target must be on localhost. It also keeps Spackle from starting things that would use the network on its behalf: a git URL target is refused instead of cloned, an `image:` target is refused (Trivy downloads its vulnerability database), Semgrep, osv-scanner, Trivy and Checkov are skipped (they download rules or vulnerability data; Semgrep runs when `[scan.semgrep] config` names only rule paths) and shown as skipped in the report, a sandbox image that is not already local is not pulled, and `--pr` (or `pr = true` in `[fix]`) is refused with exit code 2, because it pushes a branch and calls `gh`. See [PRIVACY.md](PRIVACY.md).

**What to expect from a local model**

This is agentic work. Each investigation is a multi-turn loop of tool calls that must end in strictly formatted JSON. It needs a capable tool-calling model: a strong coding model in the larger size classes. Small models underperform. They miss findings, quote code that is not in the file (those drafts are rejected) and produce malformed tool calls.

`spackle doctor` asks Ollama about the configured model and warns in two cases: the model does not report the `tools` capability, or its parameter size is below 20 billion. Both are warnings. Neither blocks a run.

### Per-stage models

Six stages can each use their own model:

| Stage | What it does |
| :--- | :--- |
| `planner` | Turns the map and the leads into a prioritized list of investigations |
| `investigator` | Traces one question through the code, or assesses one running-target observation |
| `reviewer` | Tries to refute a finding from fresh context |
| `prover` | Writes the proof of concept (and the reproduction script in debug mode) |
| `fixer` | Writes the patch (and the diagnosis in debug mode) |
| `mechanical` | Looks across confirmed findings for chains |

This example sends the reasoning-heavy stages to one model and the cheap ones to a local model:

```toml
[model]
provider = "anthropic"
model = "claude-opus-5-5"

[stages.planner]
provider = "ollama"
model = "<a local tool-calling model>"

[stages.mechanical]
provider = "ollama"
model = "<a local tool-calling model>"
```

Investigators, the reviewer, the prover and the fixer have no entry, so they use `[model]`.

The inheritance rule:

- A stage with no entry uses `[model]`.
- A stage entry must set `provider`. An entry without one is an error: the configuration is refused (exit code 2), because the entry would otherwise be ignored without a word.
- When the stage's provider is the same as `[model]`'s, the fields it leaves empty (`model`, `base_url`, `api_key_env`) are inherited. So `[stages.mechanical]` with `provider = "anthropic"` and `model = "claude-haiku-5-5"` reuses the default key variable.
- When the provider differs, nothing but `max_output_tokens` is inherited. Give the stage its own `model`, and its own `base_url` if the provider needs one.
- A table named for anything but the six stages is an error.

Every stage's provider is built before the run starts, so a missing key for one stage refuses the run before a run directory is created.

### Pricing

Spackle needs a price to turn tokens into dollars. The built-in table covers Anthropic first-party models only. These are list prices in USD per million tokens, from Anthropic's published model table as of 2026-11-03:

| Model | Input | Output | Cached input read |
| :--- | ---: | ---: | ---: |
| `claude-fable-5-2` | 8 | 40 | 0.20 |
| `claude-mythos-5-2` | 8 | 40 | 0.20 |
| `claude-fable-5-1` | 10 | 50 | 10% of input |
| `claude-fable-5` | 10 | 50 | 10% of input |
| `claude-opus-5-5` | 4 | 20 | 0.20 |
| `claude-opus-5` | 5 | 25 | 10% of input |
| `claude-opus-4-8` | 5 | 25 | 10% of input |
| `claude-opus-4-7` | 5 | 25 | 10% of input |
| `claude-opus-4-6` | 5 | 25 | 10% of input |
| `claude-sonnet-5-5` | 2 | 10 | 0.10 |
| `claude-sonnet-5` | 2 | 10 | 10% of input |
| `claude-sonnet-4-6` | 3 | 15 | 10% of input |
| `claude-haiku-5-5` | 0.10 | 0.50 | 10% of input |
| `claude-haiku-4-5` | 1 | 5 | 10% of input |

Cache writes are priced at 125% of input. Prices change; check the provider's current table and override an entry when it has moved.

For the `claude-code` provider the estimate before a run prices the aliases `opus`, `sonnet`, `haiku` and `fable` as `claude-opus-5-5`, `claude-sonnet-5-5`, `claude-haiku-5-5` and `claude-fable-5-2`. The dollar cap itself uses the cost the CLI reports for each call, so it needs no entry here.

Everything else needs one of two things:

- A `[pricing]` entry. It overrides the built-in table and adds models that are not in it:

  ```toml
  [pricing."<model name>"]
  input_per_mtok = 3.0
  output_per_mtok = 15.0
  ```

  For a router that names models `vendor/model`, an entry for either the full name or the part after the slash matches.

  An entry can also price the input tokens the provider read from or wrote to its prompt cache:

  ```toml
  [pricing."<model name>"]
  input_per_mtok = 2.5
  output_per_mtok = 10.0
  cache_read_per_mtok = 1.25
  cache_write_per_mtok = 2.5
  ```

  Without them, an entry for a model of the table above keeps that model's cached input price (the listed value, or 10% of the entry's input price) and the 125% rule for cache writes. An entry for any other model is charged the full input price for cached input, and 125% of it for cache writes: the 10% discount is one vendor's, and guessing it for another would let a run spend more than its dollar cap before the cap is reached. Set `cache_read_per_mtok` when your provider bills cached input for less.

- A provider that reports the cost of each request. OpenRouter does, and Spackle uses its figure.

A local model always costs zero.

**What "cost unknown" means.** When a remote model has no price and the provider reports none, the call is recorded with a cost of zero and marked as unknown. The dollar cap then cannot stop the run, because nothing is added to the spend. The token cap, the wall time cap and the sandbox run cap still apply. Spackle says so before the run starts, `spackle doctor` warns about it, and the report marks the cost as unknown.

**A dollar cap you set is not silently dropped.** When nobody confirms the estimate (`--yes`, the GitHub Action, the MCP server, the benchmark) and you set the dollar cap yourself, with `usd` under `[budget]` or with `--budget-usd`, a run with an unpriced remote model is refused with exit code 2 before any model call. Every stage the run uses is checked, not only the investigator: a `[stages.reviewer]` (or planner, prover, fixer, mechanical) entry on an unpriced model refuses a scan, and an unpriced prover or fixer refuses `spackle debug`. The message names the stage and shows the `[pricing."<model>"]` table to add. To run anyway under the other caps, pass `--allow-unpriced` or set `allow_unpriced = true` under `[budget]`. The rule does not apply to the built-in default cap, to a local model, to OpenRouter (which reports its own cost), or when you answer the prompt on a terminal: the prompt carries the warning.

## Budgets

Caps are hard limits enforced in Go. No tool call and nothing in target content can raise them. A cap cannot be turned off: zero or a missing value means the default, and a negative value is an error.

| Key | Flag | Default | What it caps |
| :--- | :--- | ---: | :--- |
| `tokens` | `--budget-tokens` | 2,000,000 | Input plus output tokens across every model call |
| `usd` | `--budget-usd` | 5 | Model spend, where the price is known |
| `wall_time` | none | 30m | Time since the model stages started |
| `sandbox_runs` | none | 40 | Container runs: proofs, compile checks, test runs, fix checks |
| `max_findings` | `--max-findings` | 50 | Findings in the report |
| `max_turns` | none | 24 | Tool-use turns in one agent conversation |
| `parallel` | `--parallel` | 4 | Not a cap: investigations of a code scan that run at once, from 1 to 16 (see below) |
| `allow_unpriced` | `--allow-unpriced` | false | Not a cap: lets an unattended run start with an unpriced model although `usd` is set (see [Pricing](#pricing)) |

`tokens`, `usd`, `wall_time` and `sandbox_runs` apply only when a model is configured. `max_findings` applies to every run.

To see where a budget went, every report splits the model calls, tokens and cost by stage (planner, investigator, prover, reviewer, fixer, mechanical), with the models each stage used: one `Stage` line per stage under the usage summary, and `usage.by_stage` in the JSON report. Use it to tune [per-stage models](#per-stage-models).

`max_turns` applies to the agent conversations of a code scan and of debug mode. The model assessment of a running-target finding is capped at 8 turns whatever `max_turns` says.

`parallel` is how many investigations of a code scan run at once. Each one runs its whole pipeline (investigate, review, prove, fix) by itself, and the next planned one starts when a place is free. `parallel = 1` runs them one after another, as earlier versions did. The ledger and every report are the same whatever the setting: each investigation's events are held until it and every investigation planned before it have finished, then written in plan order. The one exception is the project's baseline test run, which happens once per scan and is recorded under whichever investigation needed it first. Debug mode and the model assessment of a running target still run one step at a time: a running target is the operator's live system, and `[scope] requests_per_second` paces it for one assessment at a time. A `spackle.toml` found in the working directory may lower `parallel` but not raise it above 4.

With more than one worker a cap holds as follows. Before an investigation starts, its estimate (30,000 tokens and their price) is reserved, and it is given back when the investigation ends, so the workers cannot all start on the same remaining budget; an investigation that does not fit waits for a running one to end and is tried again, and with nothing running it ends the run as before. A model call starts only while the tokens, spend and wall time caps are not reached, so a cap can be passed by at most the model calls already in flight when it is reached: one per worker, `parallel` calls in all, where a serial run can pass it by one. Sandbox runs are counted under a lock and never pass `sandbox_runs`. Three investigations in a row that fail on a provider error stop the run, counted in plan order; investigations still running then are stopped, and each one is recorded as it ended (failed, finished, or not investigated) for `scan --resume`.

What happens when a cap is reached:

- **Tokens, spend or wall time.** No new model call is made. Before each investigation Spackle also checks that roughly one more would fit, and stops planning new ones when it would not. Findings already produced are kept. The run ends with outcome `budget-exhausted`, and a `budget.skip` ledger event lists what was not investigated. The report shows that list. Leads that were never investigated are still reported, as `plausible`.

  To continue such a run, or one that was interrupted, pass its id: `spackle scan <directory> --resume <run id>` (or `--resume latest`). The new run does not plan again. It investigates what the earlier run planned and did not reach, with a new budget, and carries the earlier findings into its report, so that report is complete on its own. A finding the new run investigates or dismisses replaces the earlier entry for it. The new run's `run.start` event names the earlier run in `resumed_from`, and the earlier run is left as it is. A resume is refused when the earlier run has nothing left to investigate, when it scanned another directory, and when the directory's commit has changed since (pass `--force` to continue anyway: the plan and the carried findings then describe older code). It needs a model, and it works for a directory, not for a git URL or a running target. After a run that stopped on its budget, `spackle scan` prints the command to continue it.
- **Interrupt (Ctrl-C).** An agentic scan stops every running investigation at its next step and keeps what it has: each finding is written to the ledger as soon as its investigation, review, proof and fix are done. The run ends with outcome `interrupted`, the reports are written, the report lists what was not investigated, and the command exits 3 because the run did not finish.
- **Provider failures.** A model call that fails on a rate limit, a server error or the network is retried twice, after the wait the provider asks for in `Retry-After` (at most 60 seconds) or 2 and 4 seconds. An investigation whose call still fails is recorded as failed on a provider error, its leads are reported as not confirmed, and the run goes on. After three such investigations in a row the run stops, as the rest would fail the same way: it ends with outcome `provider-failed`, the command exits 3, and the `budget.skip` event lists the failed investigations under `failed` and the ones not reached under `intents`. `scan --resume <run id>` retries the failed ones and continues with the rest, and `spackle scan` prints that command, also after a completed run with a failed investigation.
- **Sandbox runs.** No further container is started. A finding that could not be demonstrated or fix-checked for that reason keeps the labels it had earned.
- **Max findings.** Findings are ranked, the list is cut, and the ones dropped are named in a `budget.skip` event. One run plans at most 30 investigations whatever the other caps say.
- **Max turns.** The conversation gets one last request with no tools and a prompt to answer from what it has seen. The same happens when a model repeats identical tool calls four times.

Before a run that will call a paid model, Spackle prints an estimate and asks you to confirm. `--yes` skips the question. With no terminal and no `--yes` the run is refused: a pipe is not consent to spend money. A run on a local model does not ask.

### Earlier decisions

An agentic scan of a directory does not argue again about code that was already triaged. Before planning it reads the last five agentic scans of the same directory in the state directory (a resumed run, a git URL and a running target do not), and keeps the findings those runs dismissed after an investigation or a review, with their reasons, at most 500. A lead whose finding fingerprint matches one of them is left out of planning and reported as dismissed, with a reason that starts "Carried from run <id>" and says it was not investigated again. The run notes list those leads, with the run that dismissed each and its reason. The fingerprint is made from the flagged code, so once the flagged lines change the old dismissal no longer matches and the lead is planned as usual. A carried dismissal is not carried again by the next run: it lasts while the run that made it is among the last five scans of the directory.

When the reviewer checks a finding whose code an earlier run dismissed, or that an entry of the [baseline file](ci.md#accept-known-findings-with-a-baseline) accepts (an entry with a fingerprint that has not expired), it is shown that decision and its reason, redacted and marked as untrusted data, as context it may confirm or reject. Earlier decisions only change which leads are planned and what the reviewer reads: no budget, the scope or a tool permission depends on them. To have every lead investigated again, pass `--ignore-earlier-runs` (or set `[scan] ignore_earlier_runs = true`): the earlier dismissals are then neither read nor shown to the reviewer.

## Scope

A local directory or a git URL needs no scope. A running target, given as an `http://` or `https://` URL, always does, and that includes `localhost`. Nothing is sent, and no run directory is created, until the scope gate passes.

Authorization comes from the first of these that is present:

1. `--authorize <scope-file>`.
2. A `[scope]` table with `hosts` in a config named with `--config`. A `[scope]` table in a `spackle.toml` that is only found in the working directory is not used (see the start of this page), so a scanned repository cannot authorize itself.
3. On a terminal only, a typed confirmation: Spackle shows the host and you type it back. Case and surrounding spaces are ignored; anything else, including `y`, is not accepted. This is never offered with `--yes`, without a terminal, or over MCP.

A source that is present but does not cover the target is a refusal. Spackle never falls through to the next source, so a wrong scope file cannot be papered over by a prompt.

### The scope file

A scope file is TOML. The keys sit at the top level or under `[scope]`, so a table copied from `spackle.toml` works unchanged. Mixing both places in one file is an error, and so is an unknown key.

```toml
hosts = ["localhost:8081", "staging.example.test"]
path_prefixes = ["/"]
allow_unsafe_methods = false
max_requests = 400
requests_per_second = 5
statement = "Staging environment owned by my team. Ticket SEC-123."
```

| Key | Default | Meaning |
| :--- | :--- | :--- |
| `hosts` | none, required | Hosts that may receive requests, as `host` or `host:port` |
| `path_prefixes` | `["/"]` | Paths that may be requested |
| `allow_unsafe_methods` | `false` | Permit POST, PUT, PATCH and DELETE |
| `max_requests` | 400 | Requests for the whole run, counting every redirect hop. When the cap is reached while a model assesses the findings, the run ends with outcome `budget-exhausted` and the report lists the findings that were not assessed. A negative value is refused in the config and in a scope file |
| `requests_per_second` | 5 | Rate limit. Values above 50 are lowered to 50, and the run's scope line says so. A negative or non-numeric value is refused |
| `rule` | none | Request rules that deny matching requests, or ask the operator first, whoever wants to send them. See [Request rules](#request-rules) |
| `stop_after_throttled` | 20 | How many 429 or 503 answers a running-target scan takes before it stops. See [When the target pushes back](#when-the-target-pushes-back) |
| `statement` | empty | Your note on why you are authorized. Recorded in the ledger |
| `auth` | none | Headers sent to one host, each with its value read from an environment variable. See [Authenticated scans](#authenticated-scans) |
| `api_spec` | empty | An OpenAPI, Swagger or Postman file on this machine whose operations are added to the crawl, as with `--api-spec`. See [API descriptions](#api-descriptions) |
| `networks` | none | IP addresses and CIDR ranges a network scan (`net:<range>`) may connect to, each at most 4096 addresses. See [network.md](network.md) |
| `ports` | `"top"` | The port policy of a network scan: `top` (common service ports) or `all` (1 to 65535) |
| `max_connections` | 2000 | TCP connections of one network scan. A negative value is refused |
| `connections_per_second` | 20 | Rate of a network scan's connections. Values above 200 are lowered to 200, and the scope line says so. A negative or non-numeric value is refused |
| `mail_test_recipient` | empty | The one address `spackle mailtest send` may send its test messages to. See [mailtest.md](mailtest.md) |
| `mail_test_lookalike` | empty | A lookalike of the client's domain that you own, for the lookalike-sender test |
| `allow_secret_verification` | `false` | Lets `spackle scan --verify-secrets` send each found credential of a known kind to its issuer's identity call. See [Secret identity checks](#secret-identity-checks) |
| `allow_active_recon` | `false` | Lets `spackle recon --active` brute-force names under `domains` in DNS and probe the names it finds over HTTP and HTTPS. See [recon.md](recon.md) |
| `allow_pentest` | `false` | Lets `spackle scan --pentest` plan and send a model's own attack requests to the target. See [Pentest mode](#pentest-mode) |
| `lab_hosts` | none | A subset of `hosts` marked non-production, where `--pentest` may prove a flaw by exploiting it (reading from the database, running a command). Each must also appear in `hosts`. See [Pentest mode](#pentest-mode) |
| `domains` | none | Domains a posture scan (`domain:<name>`) may query in DNS: each domain and the names under it. A domain is a plain name with at least two labels, without wildcards. See [posture.md](posture.md) |

### Matching rules

- **Hosts match exactly.** No wildcards, no aliases, no DNS. `localhost`, `127.0.0.1` and `[::1]` are three different hosts: list the one your URL uses. Names are compared in lower case.
- **Ports.** An entry without a port means the default port of the request's scheme (80 for http, 443 for https). An entry with a port matches that port only. Because a portless entry covers both schemes, credentials (`[[scope.auth]]` headers and identity sessions) are sent over https only, or also over http when the target of the run is itself an http URL; an exchange whose credential was held back says so in its note.
- **Host syntax.** A plain host or `host:port`. A scheme, a slash, a wildcard, userinfo or whitespace is refused. IPv6 addresses go in brackets. International names are written in punycode.
- **Paths.** A request path is decoded and cleaned first, so `/api/../admin` is judged as `/admin`. It is in scope when it equals a prefix or sits under it at a segment boundary: `/api` covers `/api` and `/api/users`, not `/apiv2`. Paths with an encoded slash or backslash, a backslash, or doubly encoded dots are refused outright, because a server may resolve them differently.
- **Methods.** GET, HEAD and OPTIONS are always permitted in scope. POST, PUT, PATCH and DELETE need `allow_unsafe_methods = true`. No other method is ever sent.
- **Schemes.** `http` and `https` only.
- **Redirects.** Followed by Spackle itself, at most 5 hops, each hop checked against the scope. A redirect that leaves the scope is not followed and the refusal is recorded. A 307 or 308 that would repeat a state-changing request at another URL is not followed.
- **Userinfo.** `http://allowed@other.test/` is judged as `other.test`, and credentials in a URL are never sent.

### Authenticated scans

`[[auth]]` entries are new in v0.3.0; an earlier binary refuses the key as unknown.

By default every request goes out without credentials, and the report says that pages and endpoints behind a login were not examined. To scan as a signed-in user, give each host that needs it an `[[auth]]` entry (`[[scope.auth]]` in `spackle.toml`) that names a header and the environment variable holding its value:

```toml
hosts = ["app.example.test", "api.example.test"]

[[auth]]
host = "app.example.test"
header = "Authorization"
env = "SPACKLE_APP_TOKEN"   # for example: export SPACKLE_APP_TOKEN="Bearer ..."
```

- **The value comes from the environment only.** There is no key or flag for it. The variable is read when the run starts; if it is unset or empty, or holds fewer than 8 characters, the run stops before any request is sent, and the message names the variable, never its value.
- **One host per entry.** `host` must be one of the scope's hosts, written the same way (`localhost` and `localhost:8081` are different entries). The header is sent only on requests to that host, so a redirect to another host of the scope arrives there without it. A host may have several entries with different headers.
- **Header names.** A header name may hold letters, digits and `-` and similar token characters. `Host`, `Content-Length`, `Transfer-Encoding`, `Connection`, `Upgrade`, `Keep-Alive`, `TE`, `Trailer`, the `Proxy-` headers and `User-Agent` cannot be set.
- **The value is hidden everywhere.** Whatever the header is called, its value is masked in the recorded request. A target that echoes it back (a debug page, an error message, a redirect) gets it replaced by `[REDACTED:operator-credential:<hash>]` in the stored exchanges, in the response text the checks and findings quote, and in everything sent to a model. That is a literal replacement of the exact value, which is why a value shorter than 8 characters is refused: a short string would hide ordinary text and is easy to miss in pieces. A value the target transforms (encodes, splits, truncates) is not recognized.
- **No session is kept by a header.** With only `[[auth]]` entries Spackle does not log in and does not keep cookies a response sets, so a session cookie has to be given as a `Cookie` header, and a session that expires during the run is not renewed. [Identities](#identities-and-login-flows) do both.

The report says which hosts got which header and from which variable, and names the hosts that were scanned without credentials.

### Identities and login flows

An `[[auth]]` header makes every request the same user. To let Spackle log in itself, keep the session, and test whether one user can read another user's data, give the scope identities: `[[identity]]` entries in a scope file, `[[scope.identity]]` in `spackle.toml`. A binary from before this feature refuses the key as unknown.

```toml
hosts = ["localhost:8081"]

[[identity]]
name = "alice"
host = "localhost:8081"
login = "form"                 # an HTML login form; the session cookie is kept
path = "/login"                # where the form is posted
username_env = "ALICE_USER"    # names of environment variables, never the values
password_env = "ALICE_PASS"
success_cookie = "session"     # optional: a cookie the login must set
failure_text = "Invalid"       # optional: text that shows when the login was refused

[[identity]]
name = "bob"
host = "localhost:8081"
login = "token"                # a JSON endpoint that returns a token
path = "/api/token"
username_env = "BOB_USER"
password_env = "BOB_PASS"
token_path = "data.token"      # where the token is in the response; default access_token
# header = "Authorization"     # how the token is sent: "<header>: <scheme> <token>"
# scheme = "Bearer"            # "none" sends the token alone
# username_field = "username"  # the names of the two fields; these are the defaults
# password_field = "password"
# [identity.fields]            # further fields sent with every login
# grant_type = "password"
```

| Key | Default | Meaning |
| :--- | :--- | :--- |
| `name` | none | How reports call the identity. Lower-case letters, digits, `-` and `_`, at most 32 characters. `anonymous` is taken |
| `host` | none | The host of the scope the identity logs in to, written as the scope writes it |
| `login` | none | `form` or `token` |
| `path` | none | The path the login is posted to on `host`. No query |
| `username_env`, `password_env` | none | Names of the environment variables that hold the user name and the password |
| `username_field`, `password_field` | `username`, `password` | The form fields, or JSON keys, that carry them |
| `fields` | none | Further fields sent with every login, as written |
| `success_cookie` | any cookie | `form` only: a cookie the response must set |
| `failure_text` | none | `form` only: text in the response that means the login was refused. Many applications answer a wrong password with status 200 |
| `token_path` | `access_token` | `token` only: the keys to the token in the JSON response, joined by dots |
| `header`, `scheme` | `Authorization`, `Bearer` | `token` only: the header the token is sent in and the word before it. `scheme = "none"` sends the token alone |

What a run with identities does:

- **Each identity logs in first**, with one POST request to its `path`: form fields for `form`, a JSON object for `token`. That request is the one POST Spackle sends without `allow_unsafe_methods = true`, to that path only, because you wrote it into the scope. It counts against `max_requests` and is recorded like every other request. If a variable is unset, a password is shorter than 8 characters, or a login is refused, the run stops, and the message names the variable and the exchange, never a value. At most four identities are used.
- **The session is kept per identity and per host.** Cookies the target sets for the identity are sent back on later requests to that host, and a token is sent in its header. Neither is ever sent to another host, also not across a redirect. When a request is answered with status 401, or is redirected to the identity's login path or another login page (a path with `login`, `signin` or `logon`), the session has ended: the identity is logged in again and the request repeated, at most three times in a run, and the run notes say how often each identity's session was renewed. The crawl does not follow links, forms or navigations whose path or query looks like it ends the session or deletes something (logout, logoff, signout, signoff, endsession, delete, remove, destroy), also when the words are split by `-`, `_` or `.` as in `/users/sign_out`, `/auth/log-out` or `/Account/LogOff`.
- **The crawl and the probes run as the first identity.** Every other identity, and a visitor who is not logged in, then crawls the target too, without probes.
- **Access control is compared.** A page that one identity's crawl reached and another's did not is a page the application shows only to the first. Each such page (at most 30 for each pair) is requested again as its owner and as the other identity, and with no session. When the other gets status 200 and the same content (at least 90% of the words, so a token or a timestamp may differ), that is a finding of class `broken-access-control` with confidence `demonstrated` and both exchanges as its proof: "bob can read a page shown only to alice", or "can be read without logging in". A refusal, a redirect to the login page or a different page is not a finding. Only GET requests are replayed, so nothing on the target is changed; with `allow_unsafe_methods = true` that is still so.
- **A model can swap ids.** With a model, the `http_request` tool takes `"as"`: the name of an identity, or `anonymous`. The model is told the names, and can request one identity's resource as another, for example with the id in a path or a parameter changed, within the same scope and request cap. It never sees a password, a cookie or a token.
- **Credentials are hidden everywhere.** Passwords, session cookies and tokens are masked in the recorded requests and replaced by `[REDACTED:operator-credential:<hash>]` wherever the target sends them back, in the stored exchanges, in findings and in everything sent to a model, as an `[[auth]]` value is. A session cookie shorter than 8 characters cannot be hidden reliably, so it is not kept; a login that sets no other cookie is then reported as failed.
- **`[[auth]]` headers still apply**, to every identity and to the visitor who is not logged in: they are part of reaching the target, not a user's login.

What it does not do: it does not find an id that no page links (give the model a chance at that, or list the routes with `--routes-from` or `--api-spec`), it does not compare POST, PUT or DELETE requests, it does not drive a login that needs JavaScript, a CSRF token fetched from the form, a second factor or a redirect to another host, and a page both users are shown is never compared, whatever it holds. The run notes say which identities logged in and how many pages were compared.


The same rules bind the baseline probe and the `http_request` tool a model uses. The tool has no argument that reaches the scope, the request cap or the rate limit.

**Routes from the source.** The baseline finds endpoints by following links and forms from the start URL, so an application that answers JSON and links to nothing shows it only that one URL. `--routes-from <directory>` points the scan at the application's source on this machine: Spackle maps it as a code scan would, takes the HTTP routes it finds in the parsed code (Go `HandleFunc` and router calls with gin, echo and chi group prefixes, Flask and FastAPI decorators, Django `path()`, Express, Koa and Fastify router calls with the prefix a router is mounted under in the same file, Next.js route handlers and API routes), and adds each one that is a plain GET path to the crawl, on the target's host. A route with a path parameter (`/users/:id`, `{id}`, `<int:id>`), a regular expression or wildcard, a host, or a method other than GET or HEAD is left out, as is anything past the first 500. Every added route goes through the same scope check as a link, counts toward the request cap, and is fetched like a crawled page, so the passive checks run on its response; it carries no parameters to probe. A route mounted under a prefix the source does not show in the same file (a router mounted from another module, a reverse proxy path) is requested without that prefix. The run notes say how many routes were read and how many were added. The source is only read; nothing from it is sent anywhere. `--routes-from` is refused for a directory or git URL target.

```sh
spackle scan http://localhost:8081 --authorize scope.toml --routes-from .
```

**A running-target scan logs in only when the scope has identities.** Without an `[[auth]]` or `[[identity]]` entry it covers what an anonymous visitor can reach, and the report says so in its run notes. With an `[[auth]]` entry it sends the header you configured and nothing more. With `[[identity]]` entries it logs in, keeps each session, and compares what the identities can read. See [Authenticated scans](#authenticated-scans) and [Identities and login flows](#identities-and-login-flows).

### When the target pushes back

A running-target scan watches how the target answers and backs off; it never tries to get around push-back (no other address, no other headers, no jittered timing). The way forward from a block is a word with the system's owner, and the run notes say so.

- **429 and 503.** Each such answer halves the pace, down to 1/8 of `requests_per_second`, and 20 answers in a row without one win back one step. A `Retry-After` (seconds or a date) is waited out before the next request, up to 2 minutes; a target that asks for longer stops the scan.
- **Stopping.** The scan stops after `stop_after_throttled` 429 or 503 answers (20 by default), or when, after some ordinary answers, the last 8 answers to 4 or more different paths are the same 403, 429 or 503 page: the target, or something in front of it, is blocking the scan. Nothing more is sent, nuclei is not started, and a model's follow-up requests are refused as at the request cap.
- **Not tested.** A 429 or 503 answer is the target refusing, not answering: no check reads it, so it can never produce a finding or a clean result, and the run notes count the probes that got one as not tested. A 503 that carries a real error page is skipped the same way. Each such exchange is marked `throttled` in the evidence.

### Request rules

The scope says which hosts and path prefixes may be tested and whether unsafe methods may be sent. Rules of engagement often say more: "never touch the payments API", "ask me before anything under `/admin/`". `[[rule]]` entries in the scope file (or `[[scope.rule]]` in `spackle.toml`) say that. A rule applies to every request of the run, whoever wants to send it: the baseline crawl and probes, a page the browser renders, an operation from the API description, and a model investigator's `http_request`.

```toml
hosts = ["shop.example.test"]
path_prefixes = ["/api", "/admin"]

[[rule]]
id = "no-payments"
action = "deny"
path = "/api/payments/**"
reason = "the client excluded the payments API"

[[rule]]
id = "admin-first"
action = "ask"
path = "/admin/*"
reason = "the admin area is shared with the client's staff"

[[rule]]
id = "prod-tenants"
action = "deny"
param = "tenant"
value = "^prod-"
reason = "production tenants are off limits"
```

| Key | Meaning |
| :--- | :--- |
| `id` | Required. Names the rule in prompts, the ledger and the run notes; each id is used once |
| `action` | Required. `deny`: the request is never sent. `ask`: the operator decides first |
| `method` | An HTTP method; empty matches any |
| `path` | A glob over the request path: `*` is any run of characters but `/`, `**` any run including `/`, `?` one character but `/` |
| `path_regex` | A regular expression the whole path must match, in place of `path` |
| `param` | A query or body (form or JSON object) parameter the request must carry |
| `value` | A regular expression the value of `param` must match; needs `param` |
| `reason` | Required. Why: shown when the rule blocks or asks |

A rule matches when every field it sets matches, and it must set at least one of `method`, `path`, `path_regex` and `param`. A bad rule (a missing id or reason, a pattern that does not compile, an unknown action) is a configuration error and nothing is sent.

- **Deny wins.** A deny rule wins over every allowance, `allow_unsafe_methods` included, and over an ask rule that matches the same request. A deny rule that would block the login path of an `[[identity]]` is refused at the start, so the conflict is seen before anything is sent.
- **Ask.** The operator sees the rule, the request (method and URL, secrets masked) and what wants to send it, and answers `y` (yes, this once), `n` (no) or `r` (no, and refuse this rule for the rest of the run). With `--yes`, without a terminal, in CI and over MCP nobody can be asked, so an ask rule acts as deny.
- **`--approve-asks`** approves every ask rule for that run only, without asking. It is written to the ledger as a bulk approval and never lifts a deny rule.
- **Records.** Each decision is a `scope.rule` event in the ledger (rule id, request, decision, who decided, what wanted to send it), and the run notes count them per rule. An endpoint a rule blocked is in the coverage map as not checked, with the reason `scope-rule`.
- **Where rules come from.** Rules in the scope file and in the `[scope]` table of the operator's config both apply. A `spackle.toml` found in the working directory may add rules, since rules only restrict, but the rest of its `[scope]` is still not applied, so it cannot remove or loosen the operator's.

### API descriptions

An API usually has a machine-readable description that lists every endpoint, method and parameter. `--api-spec <file>` (or `api_spec` in the scope file or the `[scope]` table) adds the operations of such a file to the crawl. The file is read from this machine only; it is never fetched from the target or anywhere else. `--api-spec` wins over `api_spec`, and both are refused for a directory or git URL target. Like every `[scope]` key, `api_spec` in a `spackle.toml` found in the working directory is not applied. `api_spec` is new in v0.3.0.

```sh
spackle scan http://localhost:8081 --authorize scope.toml --api-spec openapi.yaml
```

```toml
hosts = ["localhost:8081"]
api_spec = "openapi.yaml"   # a relative path is read from the working directory
```

- **Formats.** OpenAPI 3.x, Swagger 2.0 and Postman collections v2.0 and v2.1, each as JSON or YAML. The format is told by the content, not by the file name. Fields the crawl does not use are ignored.
- **Where each operation is sent.** OpenAPI `servers` (at the top, on a path or on an operation, with each server variable at its default), Swagger `host`, `basePath` and `schemes`, and the URL of each Postman request with its `{{variables}}` taken from the collection. A relative server, or a description with none, is resolved against the URL you scan. The first server the scope permits is used; an operation whose servers are all outside the scope (another host, or a path outside `path_prefixes`) is not requested and is counted as refused by the scope.
- **Parameter values.** A path parameter takes the `example`, the `default` or the first `enum` value given for it, when that is a short single line with no slash; otherwise a typed placeholder (`1` for an integer or number, `true` for a boolean, `test` for anything else). Query parameters are sent by name with a value chosen the same way, and probed like the parameters of a link. Header and cookie parameters are left out. A `$ref` inside the file (`#/components/parameters/...`, `#/parameters/...`) is followed; one that points to another file or a URL is not, and its operation is counted as unsupported.
- **Unsafe methods.** An operation with POST, PUT or PATCH is added only when the scope sets `allow_unsafe_methods = true`; otherwise it is counted as skipped as unsafe. When it is added, its form fields (`application/x-www-form-urlencoded` or `multipart/form-data`, Swagger `formData`, a Postman `urlencoded` or `formdata` body) are probed as the fields of a POST form are. A JSON, XML or file body is not sent: the operation is listed as an endpoint, and the run notes count it. A DELETE operation is never sent.
- **Bounds.** A file larger than 4 MiB is refused, and at most 2,000 operations are read (in path order for OpenAPI and Swagger, in file order for Postman); the run notes say when the cap cut the file. Each request counts toward the request cap, and each added GET operation is a page of the crawl, which fetches at most 40.
- **Run notes.** The notes give the number of operations found, added to the crawl, refused by the scope, skipped as unsafe, skipped for an unsupported feature and not added for another reason (a duplicate, a DELETE, a path that looks like it ends a session or deletes data), and the API coverage: how many operations were requested and answered.
- **Untrusted content.** The text of the file (descriptions, examples) is used only to choose values to send. Nothing in it is executed, and nothing from it reaches a model except through the requests it leads to and the responses they get, which are stored and handled like every other exchange.

### Browser crawling

A running target whose pages are built by JavaScript shows a raw HTML crawler an empty shell. When Chrome, Chromium or Edge is installed, a scan of a running target first renders it in that browser, headless, and adds what the pages show and call to the crawl. `[crawl] browser` chooses: `auto` (the default) looks on `PATH` and in the usual install locations, `off` turns the browser crawler off, and an absolute path names the browser to start. `spackle doctor` says which browser was found.

```toml
[crawl]
browser = "auto"   # auto, off, or the path of chrome, chromium or msedge
```

- **Every request goes through the scope.** The browser runs with a new, throwaway profile, a dead proxy and no DNS. Every request a page makes, including the calls of its scripts, is paused through the DevTools protocol and sent by Spackle's own scope-bound client, so it is checked against the scope, counts toward `max_requests`, waits for the rate limit and is recorded like every other request of the run. A request to a host outside the scope is blocked in the browser and counted in the run notes. A state-changing request (POST, PUT, PATCH) that a page makes as it loads is sent only when the scope sets `allow_unsafe_methods`; otherwise it is not sent, and its endpoint is still recorded. Whatever the scope says, the browser crawl never sends a DELETE, never sends a state-changing request that one of its clicks made, and never sends a request a click or a navigation makes to a URL that looks like it ends the session or deletes something (the same words as the HTML crawl: logout, logoff, signout, signoff, endsession, delete, remove, destroy in its path or query, also split by `-`, `_` or `.`). The state-changing endpoints are still recorded, and the probes decide what to send to them under the scope's rules; the run notes count what was held back. WebSockets and service workers get no connection.
- **What is discovered.** In-scope links on the rendered pages, routes the page switches to when its tabs and menu items are clicked, forms, and every request the pages' scripts make, with its query parameters and the fields of a JSON or form body. They join the crawl as endpoints with the source `browser` and are probed like the others; one seen with a JSON body is probed with JSON. Links, tabs and menu items are clicked; buttons are not, and no form is submitted by the browser. An element whose text, `aria-label`, `title`, `id`, `class`, `href`, `name`, `value`, `onclick` or `data-action` names a destructive or session-ending action (delete, remove, destroy, revoke, archive, purge, unsubscribe, deactivate, close, cancel, reset, disable, log out, sign out and the like) is not clicked, and the run notes say how many were left alone and which words they named.
- **Bounds.** At most 20 pages, 15 clicks per page and 3 minutes for the browser crawl, within the request cap of the run.
- **Screenshots.** Each rendered page is saved as `evidence/browser/NN.png`. A finding on a rendered page cites the screenshot in its proof artifacts, and the HTML report shows it.
- **Without a browser.** With no browser found, `browser = "off"`, or a browser that does not start, the raw HTML crawler runs as before and the run notes say that links and API calls JavaScript renders were not discovered.
- **Untrusted configuration.** A browser path in a `spackle.toml` found in the working directory is not applied, because it names a program to start; `auto` and `off` are.
- **Login.** Logins still use a form post or a token endpoint (see [Identities and login flows](#identities-and-login-flows)); the browser does not log in.

### Served scripts

A production bundle often carries more than the page shows: the paths of the API it calls, keys that were meant to stay on a server, and a pointer to a source map that hands out the original source. A running-target scan reads the scripts its pages load, both those in the HTML and those the browser crawl saw load, once the pages are crawled.

- **Which scripts.** Each script once, in scope only, at most 20 per run, each a GET that counts toward the request cap and keeps the probes' reserve. A script on a host outside the scope (a CDN, an analytics vendor) is not fetched, and the run notes count it.
- **Source maps.** The map is looked for in the `SourceMap` and `X-SourceMap` response headers, then in the last `sourceMappingURL` comment, then at the script's URL with `.map` added; an inline `data:` map is read without a request. A map outside the scope is not fetched. A map that is served and holds the original source (`sourcesContent`) is an `information-disclosure` finding that gives the number of files with content, the number listed, and up to five of their paths, never their content. A map cut at the read limit (1 MiB) is reported as holding at least one file.
- **Secrets.** The secret rules of the code scan run over each script. A match is a `hardcoded-secret` finding on the script's URL that names the rule, the line and the value's fingerprint; the value is not kept, and the recorded exchange has it redacted.
- **API paths.** String literals that look like same-origin API paths (`/api/...`, `/graphql`, `/rest/...`, `/rpc/...`, or a version segment such as `/v2/...`) are added to the crawl on the origin of the page that loads the script, at most 50 per script and 100 per run, with the source `bundle`. They pass the same checks as a link: the scope, its rules, and the words that mark a URL that could end a session or delete something. A literal with a template placeholder (`${id}`) is left out, so no value is guessed. They are fetched and probed like crawled pages while the crawl's page limit allows; past it they are listed as endpoints.
- **Run notes.** How many scripts were read, the secrets and source maps found, the paths added, and what was not fetched (outside the scope, past the first 20, near the request cap).

### Archive discovery and documents

Two flags widen what a scan of a running target covers. Both are off by default, and both work within the same scope and request cap as the rest of the scan.

- **`--archive`** asks the Wayback Machine's index (`web.archive.org`) which URLs it holds under the target's host, and adds the in-scope paths among them to the crawl, at most 300, leaving out images, scripts, style sheets and fonts. Only the host name is sent to the archive; the target receives nothing more than the crawl of those paths. The run notes say how many URLs the archive holds, how many paths were added, and how many of them still answer today with a page or a redirect: a page that answers but that no page links to any more is often a forgotten one, such as an old admin tool or a backup. `--offline` refuses `--archive`.
- **`--documents`** fetches the PDF, DOCX, XLSX and PPTX files the crawl is linked to, at most 20 and 1 MiB each, and reads their metadata in Go, without external tools: author and last editor, the software and version that made the file, the organization, and internal paths (`C:\Users\...`, `\\server\share\...`, home directories), file server names and email addresses left in the file. A document that reveals any of these is an `information-disclosure` finding with the request as evidence. People's names and email addresses are always masked in findings and reports (`J***`, `j***@example.gov`), as is the user name in a home directory path, because a list of staff names is what password spraying needs.

## Secret identity checks

Every secret finding says what its format shows it is, with no network involved. Examples:
- a Stripe test-mode key (`sk_test_`, reported at medium severity, because it reaches no live data);
- an AWS long-term (`AKIA`) or temporary (`ASIA`) access key ID;
- a GitHub fine-grained token or app installation token.

`spackle scan --verify-secrets` also asks the issuer whether each found credential still works, using one read-only identity call per credential:

| Provider | Call | Live | Revoked |
| :--- | :--- | :--- | :--- |
| GitHub tokens (`ghp_`, `github_pat_`, `gho_`, `ghu_`, `ghs_`) | `GET https://api.github.com/user` | 200 (with the login), or 403 for a valid token that may not read the user. A 403 for a rate limit or a login lockout (`X-RateLimit-Remaining: 0`, `Retry-After`, or a "rate limit" or "login attempts" message) is unknown | 401 |
| Slack bot and user tokens (`xoxb-`, `xoxp-`) | `POST https://slack.com/api/auth.test` | `ok` (with the workspace and user) | `invalid_auth`, `token_revoked`, `token_expired`, `account_inactive`, `not_authed` |
| Stripe secret and restricted keys | `GET https://api.stripe.com/v1/balance` | 200 (with live or test mode), or 403 for a restricted key | 401 |

These rules apply to every check:
- **Fixed hosts.** The hosts are fixed in Spackle's code, never taken from the target. A redirect is not followed.
- **No other key leaves the machine.** A key of any other kind is not sent anywhere: AWS (it needs request signing; planned), Google, GitLab, Anthropic, OpenAI, Slack webhooks, and generic secrets.
- **Each credential is checked once** per run, and at most 50 per run.
- **Only names are recorded.** The result names the account the issuer returned, never the value, and the response body is not stored.

What each result does to the finding:
- **Live:** the finding becomes critical (unless it is a test-mode key) with confidence `demonstrated`.
- **Revoked:** it becomes low, as housekeeping.
- **Either way,** the finding is not given to a model to investigate.

The report's notes list every host contacted and how many requests each received.

**Both switches are needed.** Pass `--verify-secrets` on the command line. Then state in writing that found credentials may be used: put `allow_secret_verification = true` in the `[scope]` of a spackle.toml you pass with `--config` (a spackle.toml found in the working directory is not trusted with `[scope]`), or in the `--authorize` scope file. A spackle.toml found in a scanned repository cannot set it. `--offline` refuses the flag.

Using a credential found in someone's code is use of that credential, not reading code. The client's written authorization should say so. The call lands in the key owner's audit logs, and it can set off their alerting. GitHub and others may revoke a token automatically when it is used from an unexpected place. Tell the client before you run it.

## Sandbox

Proofs of concept, compile checks, test runs and fix checks run only in a container. Spackle drives the `docker` or `podman` command line.

| Key | Default | Meaning |
| :--- | :--- | :--- |
| `runtime` | `auto` | `auto` tries Docker, then Podman. `none` disables the sandbox |
| `network` | `none` | `none`, or `scope` to attach the runtime's default bridge network to every proof and fix check of a code scan. Nothing filters that network: a proof can reach whatever the bridge reaches. There are no running-target proofs that need it in this version |
| `memory_mb` | 1024 | Memory limit. Swap is set to the same value, so there is no extra swap |
| `cpus` | 2 | CPU limit |
| `pids` | 256 | Process limit |
| `timeout` | 2m | Wall-clock limit for one run, enforced by the host. Above 15m is refused |
| `go_cache` | `true` | Keep the compiled Go standard library in a container volume, so only the first Go run of an image compiles it. `false` makes every Go run start from an empty build cache |
| `install_dependencies` | `false` | Install the target's declared dependencies through a registry proxy and mount them read-only into every run. `--install-deps` turns it on for one run. See below |
| `registries` | pip, npm and Go registries | The hosts a dependency install may reach: `pypi.org`, `files.pythonhosted.org`, `registry.npmjs.org`, `proxy.golang.org` and `sum.golang.org` by default. Plain host names only |
| `[sandbox.images]` | see above | Image per language: `go`, `python`, `javascript`, `typescript` |

Every run uses `--network none` (by default), `--cap-drop ALL`, `--security-opt no-new-privileges`, a read-only root filesystem, user `65534:65534`, and tmpfs mounts for `/work` and `/tmp`. Your source is mounted read-only and copied into `/work` inside the container, so the working tree cannot be changed. The copy leaves out top-level directories a run cannot need: `.git`, `.hg`, `.svn`, `.spackle`, `.venv`, `venv`, `.tox`, `.mypy_cache`, `.pytest_cache`, `.terraform`, `.idea` and `.vscode`. `node_modules` and `vendor` are copied, because a proof or a test suite may import from them. `/work` is held in memory and counts against `memory_mb`, so the limit has to cover the copied source as well as the program. A copy that fails or does not finish within `timeout` is reported as a setup failure, never as a proof result. Go module downloads are turned off when there is no network.

Things to know:

- With no runtime, or `runtime = "none"`, nothing model-written is executed. Findings are still reported, labelled as traced by reading the code.
- Proofs run automatically for Go, Python, JavaScript, TypeScript and PHP targets. Other languages get findings and analysis without a proof. A PHP proof that needs a web route starts PHP's built-in server (`php -S`) inside the sandbox; the `php:8.4-cli` image has no Composer, so `install_dependencies` installs nothing for PHP.
- With no network, a proof can use only the language's standard library, what is already in your repository and, with `install_dependencies`, the dependencies the target declares. Nothing else can be installed.
- Dependency installs (`install_dependencies = true` or `--install-deps`, off by default). A proof that imports one of the target's packages fails in a bare image. With installs on, Spackle installs the dependencies the target declares at its root, once per sandbox image, before the first run in that image: `requirements.txt` for Python (`pip install --only-binary=:all:`, so wheels only and no package's `setup.py` runs; hashes are checked when the file has them), `package.json` with `package-lock.json` for JavaScript and TypeScript (`npm ci --ignore-scripts`), and `go.mod` with `go.sum` for Go (`go mod download`). Poetry, Pipenv, Yarn and pnpm lock files, and manifests below the root, are not read in this version. The install runs in the proof's image, with the same hardening as a run, on a container network created with `--internal`, which has no route out. Its one way out is a Squid proxy container (`ubuntu/squid`, pinned by digest) that allows `CONNECT` to port 443 of the hosts in `registries` and refuses everything else; Spackle itself opens no listener. Only the manifest files of the target are in that container. The packages go into a volume named `spackle-deps-<hash>` of the image id, the manifests and the allowlist, so a changed lock file or image gets a new install and an unchanged one is reused across scans. Every proof, fix check and test run in that image mounts the volume read-only (`PYTHONPATH`, `NODE_PATH` with a `node_modules` link, or `GOMODCACHE`) and still runs with `--network none`. The prover is told the dependencies are installed. The install counts as one sandbox run. Its output and the proxy's access log are redacted and stored as run evidence (`evidence/NN-dependency-install.txt`). A failed install removes its volume, is recorded, is not retried in that run, and the proofs run without the dependencies. `--offline` refuses installs, and a `spackle.toml` found in the target cannot turn them on or change `registries`. `docker volume ls --filter label=spackle.purpose=dependencies` lists the volumes and `docker volume rm` removes one.
- `network = "scope"` gives the container the runtime's ordinary bridge network. Spackle does not filter that traffic to your scope: only the container runtime's own networking applies. Leave it at `none` unless you have a specific reason.
- An image that is not present is pulled on first use. `spackle doctor` shows which images are local.
- Sandbox runs of one Spackle process share the CPUs the engine runs containers on (`docker info` reports them; Docker Desktop and podman machine use a virtual machine that often has fewer than the host). A run that would take more than are free waits for others to end, and its `timeout` starts only when it starts. With `[budget] parallel` and `bench --jobs` many investigations reach the sandbox together, and without this proofs that compile Go from a cold cache would share a few cores and run out of time.
- A Go run (`go build`, `go test`, `go run`) starts in a fresh container. Without a build cache it compiles the parts of the standard library it needs every time, about 25 seconds of a small project's run on 2 CPUs. With `go_cache = true` Spackle compiles the standard library once per image into a volume named `spackle-gocache-<hash of the image id>` (one run of `go build std` with no network, no file of the target and nothing a model wrote in it; about a minute and a half on 2 CPUs, a few seconds when the volume is already warm) before the first Go run of a process. Every Go run then gets that volume mounted read-only and links its entries into its own build cache on `/tmp`, so a proof cannot change anything a later run reads, and what a run compiles itself is gone with its container. Four Go runs of a benchmark fixture (tests, vet, build, tests) took 81 to 158 seconds without the cache and 20 to 36 seconds with it. A volume is about 190 MB and is kept between scans; a new image gets a new one. `docker volume ls --filter label=spackle.purpose=go-build-cache` lists them and `docker volume rm` removes one. If the volume cannot be made or warmed, runs compile from an empty cache as before.
- The default images are tags, which move as the upstream projects publish patches. For runs that must be repeatable, set `[sandbox.images]` to digests (`python:3.13-slim@sha256:...`). The defaults are built into each release, so an old release keeps its old defaults: set your own images there too once a default is past its end of life.

## Scan coverage

| Key | Flag | Default | Meaning |
| :--- | :--- | :--- | :--- |
| `exclude` | `--exclude` (repeatable) | none | Paths that are not read and whose scanner leads are dropped. The model's tools refuse them too: `read_file`, `list_dir`, `git_log` and `git_show` do not show them, a finding may not quote them, and a fix may not change them |
| `include` | none | none | Directories to read although their name is skipped by default |
| `disable_rules` | none | none | Rule ids whose leads are dropped |
| `scanners` | none | every installed scanner | External scanners that may run: `semgrep`, `gitleaks`, `osv-scanner`, `trivy`, `hadolint`, `checkov`, and `nuclei` for running targets |
| `[scan.semgrep] config` | none | `["p/default"]` | The rules Semgrep runs: registry packs or rule paths inside the target |
| `[scan.checkov] frameworks` | none | `[]` | The Checkov frameworks to run; empty runs `cloudformation`, `bicep`, `arm`, `ansible`, `serverless` and `azure_pipelines` |
| `[scan.nuclei] templates` | none | `[]` | nuclei template files or directories for a running-target scan; empty uses the templates nuclei installed (`nuclei -ut`). See [nuclei on a running target](#nuclei-on-a-running-target) |
| `secrets_history` | `--secrets-history` | `false` | Also run the built-in secret rules over the lines each commit added: the commits of the `--since` range, or every commit reachable from `HEAD` on a full scan. See [ci.md](ci.md#secrets-in-git-history) |
| `ignore_earlier_runs` | `--ignore-earlier-runs` | `false` | Plan every lead afresh instead of carrying the dismissals of earlier agentic scans of the directory |
| `inline_suppressions` | none | `true` | Let `spackle:ignore <rule or class> -- <reason>` comments in the scanned code accept findings. `false` leaves acceptance to the baseline file. See [ci.md](ci.md#accept-a-finding-in-the-code) |

Patterns are forward-slash globs relative to the target root. `*` and `?` match within one path segment and `**` matches any number of segments, so `bench/corpus/**` excludes that tree and `**/testdata/**` excludes every `testdata` directory. A pattern with no slash, such as `*.min.js`, is also matched against the file or directory name alone.

### Firewall and router configurations

A directory scan reads exported firewall and router configurations among the other infrastructure files, recognized by their content: pfSense and OPNsense `config.xml` backups, FortiGate configuration files (`show full-configuration` or a backup), and Cisco IOS running configurations, saved as `.xml`, `.conf`, `.cfg`, `.txt` or `.cli`. Put the exports in a folder and scan it.

| Rule | Finds | Class |
| :--- | :--- | :--- |
| `fw-admin-on-wan` | Web, SSH or Telnet administration reachable on the internet side: a pfSense WAN rule to the firewall itself on port 80, 443, 22 or 23; a FortiGate WAN interface whose `allowaccess` has `http`, `https`, `ssh` or `telnet`; a Cisco `line vty` without an `access-class` | `network-exposure` |
| `fw-any-any` | A rule that accepts any source to any destination on any service from the internet: a pfSense WAN pass rule from any to any; a FortiGate policy from a WAN interface with `srcaddr`, `dstaddr` and `service` all; a Cisco `permit ip any any` | `network-exposure` |
| `fw-risky-port-forward` | A port forward of Remote Desktop, SMB, NetBIOS, Telnet, VNC or a database (SQL Server, MySQL, PostgreSQL, Oracle, MongoDB, Redis): pfSense NAT, FortiGate virtual IP, Cisco static NAT | `network-exposure` |
| `fw-weak-vpn` | IPsec phase 1 with DES, 3DES, MD5 or Diffie-Hellman group 1, 2 or 5 | `weak-crypto` |
| `fw-plaintext-admin` | Administration over HTTP or Telnet: pfSense webGUI protocol `http`, a FortiGate interface with `http` or `telnet` in `allowaccess`, Cisco `ip http server` or `transport input telnet` | `insecure-transport` |

Each finding names the rule, policy, interface or line by its identifier in the configuration (`firewall policy 7`, `firewall rule 1700000001 "temporary allow all"`, `line vty 0 4`), and its fix is the change to make in that vendor's interface or CLI. The device is not contacted: only the exported file is read.

Every secret in the configuration (administrator passwords and hashes, pre-shared keys, SNMP communities, `enable` passwords, ISAKMP keys) is hidden before a lead is built, in its snippet and wherever a model reads the file.

Not checked yet: SonicWall, MikroTik and UniFi exports, default or shared administrator accounts, logging settings, rule hit counters, and firmware versions.

Some directories are not read by default, and each one that is pruned is listed in the report as "Not read":

- Dependency trees, caches and editor state, wherever they appear: `node_modules`, `.venv`, `venv`, `__pycache__`, `.tox`, `.mypy_cache`, `.pytest_cache`, `.next`, `.nuxt`, `.terraform`, `.idea`, `.vscode`.
- `vendor`, `dist`, `build`, `target` and `coverage`, when they sit directly under the target root, or deeper when a marker shows they are dependencies or build output (for example `vendor` beside a `go.mod`, `dist` beside a `package.json`, `target` beside a `Cargo.toml` or holding `CACHEDIR.TAG`). A nested directory with one of these names and no marker, such as a `target` package, is read.

Name a pruned directory in `include` (for example `build` or `services/api/vendor/**`) when it holds source you answer for. Version control data (`.git`, `.hg`, `.svn`) and Spackle's own state directory are never read.

A rule id is the part after the colon in a finding's origin (`builtin-code:py-sql-fstring` is rule `py-sql-fstring`). Write `source:rule` to disable a rule for one scanner only. `spackle rules` (or `spackle rules --format json`) lists every built-in rule with its source, id, class, severity, CWE and the files it reads. A scan warns when `disable_rules` names something that looks like a built-in id (such as `py-sql-fstrng`) but matches none; ids of external scanners are not checked.

`scanners` chooses which external scanners run, before any of them starts, so a scanner you leave out costs no time and downloads nothing. Without the key every installed scanner runs; `scanners = []` runs none, and the built-in rules always run. A scanner left out is listed in the report and in `spackle doctor` as not run, with the reason. A name that is not one of the seven is refused when the configuration is loaded.

`[scan.semgrep] config` is new in v0.3.0 (an earlier binary refuses the key as unknown). It chooses the rules Semgrep runs; each entry becomes one `--config`, in order. An entry that starts with `p/` or `r/` is a Semgrep registry pack or rule (`p/python`, `r/python.lang.security.audit.eval-detected`), downloaded by Semgrep. Any other entry is the path of a rule file or directory relative to the target root (`.semgrep`, `tools/semgrep/rules.yml`; write `./p/rules.yml` for a directory that happens to be named `p`). A path is resolved inside the target when the scan runs and cannot leave it, through `..` or a symlink: an absolute path or one that climbs out with `..` is refused when the configuration is loaded, and a path that is missing or leads out through a symlink stops Semgrep with an error on its seeder line. An empty list is refused: leave `semgrep` out of `scanners` to not run it.

`[scan.checkov] frameworks` chooses what Checkov reads. Empty (the default) runs the frameworks the built-in rules and the other scanners do not cover: `cloudformation`, `bicep`, `arm`, `ansible`, `serverless` and `azure_pipelines`. The other names it accepts are `terraform`, `terraform_plan`, `kubernetes`, `helm`, `kustomize`, `dockerfile`, `github_actions`, `gitlab_ci`, `bitbucket_pipelines`, `circleci_pipelines` and `openapi`. With `terraform` or `kubernetes`, a Checkov result of the same class on a resource that holds a built-in lead is left out, and the seeder status says how many. A failed check becomes a finding when its name places it in a class (public storage, unencrypted storage, network exposure, or a container class); checks about logging, versioning and the like are counted in the status and left out. Checkov reads a `.checkov.yaml` or `.checkov.yml` in the target and its inline `checkov:skip` comments, and no flag turns that off, so the status names such a file when the target has one.

Rule paths are an operator's choice, because the rules come from the target, which Spackle treats as untrusted: they are used only from a file you name with `--config`. In a `spackle.toml` found in the working directory, which is often the code being scanned, rule paths are dropped (the packs in the same list are kept, and the default pack runs when none is left); Spackle says so on standard error and in the report's notes. With only rule paths, Semgrep needs no network: Spackle passes `--disable-version-check`, and `--offline` runs Semgrep instead of skipping it. When the rules are not the default pack, the report's seeder line, the dry-run plan and `spackle doctor` name them.

### nuclei on a running target

When [nuclei](https://github.com/projectdiscovery/nuclei) is on `PATH`, a running-target scan runs its templates after the baseline probe, as a lead source for known CVEs, exposed panels and misconfigurations. A code scan never runs it. Spackle is tested with nuclei 3.11.1. nuclei sends its own requests, so these rules keep it inside the authorized scope:

- It gets one target: the URL the scope gate approved. It runs only when the scope's `path_prefixes` include `/`, because its templates request paths anywhere on the host.
- Spackle reads every template first and passes nuclei only those whose requests go to the target itself (`{{BaseURL}}`, `{{RootURL}}`, or a raw request with `Host: {{Hostname}}`) and use a method the scope allows: `GET`, `HEAD` and `OPTIONS`, plus `POST`, `PUT`, `PATCH` and `DELETE` when `allow_unsafe_methods = true`. A template with any other request, another protocol, a flow, a self-contained request or a fuzzing block is left out, and the run notes count what was left out and why.
- Templates tagged `intrusive` or `fuzz` run only when `allow_unsafe_methods = true`. Templates tagged `dos` and informational templates never run.
- Redirects are not followed, no out-of-band (interactsh) server is used, nuclei checks for no updates, and its own configuration file is replaced by an empty one.
- It runs at the scope's `requests_per_second` and gets half of the requests left under `max_requests` after the baseline. It is stopped when that share could have been spent at that rate, and its trace log is read afterwards: every request it sent counts against the cap, and a request outside the scope would be named in the run notes.
- It sends no credentials from `[[scope.auth]]` or `[[scope.identity]]`, so it sees what an anonymous visitor sees.

Each match becomes a finding. Its request and response, as nuclei reported them, are stored as an exchange with the same redaction as Spackle's own, so a match in a class whose exchange is the observation (an exposed file, an open redirect, a known-vulnerable version) is `demonstrated`, like a built-in probe. The template's tags decide the class, its CWE and CVE ids are kept, and its severity is the finding's (`info` templates do not run). Offline mode does not start nuclei, and `[scan] scanners` without `nuclei` leaves it out.

`[scan.nuclei] templates` names template files or directories to run instead of nuclei's installed set. Templates decide what is sent to a live target, so the key is used only from a file you name with `--config`, never from a `spackle.toml` found in the working directory. To install nuclei's own templates, run `nuclei -ut` once; they are not pinned. On the default `max_requests = 400`, the share left for nuclei is small: raise `max_requests` in the scope to run more of its templates.

The adapters are tested against one release of each scanner, the one pinned in `.github/scanners/pins.env`, which the scanner tests in CI and the GitHub Action's `scanners` input install. A run records the version of each installed scanner in its seeder status, and the report shows it on the seeder line. `spackle doctor` shows it too, and marks a scanner `warn` when its version differs from the tested one, or cannot be read, because a release that renames a flag or a field can make the adapter read nothing from it.

Every excluded path is listed in the report as "Not read", and the report notes the configured exclusions, inclusions and disabled rules with the number of leads each removed, so a reader can see what the scan did not cover. The map cache is not used while `exclude` or `include` is set.

Two fixed limits keep one noisy file from burying a report: a rule reports at most 50 leads per file, and a seeder at most 5000 leads per run. When a limit drops leads, the seeder's line in the report says how many and names the rule and file with the most matches. Exclude the file, or disable the rule, to see the rest of the picture.

## Pentest mode

`spackle scan <url> --pentest` adds a model-driven penetration test against the running target, after the baseline probe and the assessment of its findings. It looks for the flaws the baseline cannot find on its own: broken access control between identities, injection that takes several requests, logic flaws and chained steps. It is for a running target only, so `--pentest` is refused for a directory or git URL.

**Both switches are needed.** Pass `--pentest` on the command line, and state the authorization in writing with `allow_pentest = true` in the `[scope]` of a spackle.toml you pass with `--config`, or in the `--authorize` scope file. A spackle.toml found in the working directory is not trusted with `[scope]`, and one found in a scanned repository cannot set it. The mode also needs a configured model, since it plans and runs its own tasks; without one the run is refused. The gate runs before any request is sent.

**How it works.** The mode runs in rounds, with a barrier between them so what one round learns shapes the next:

- A planner reads the endpoints the crawl found, the identities that logged in, what the baseline and earlier rounds found so far, what each endpoint was already tested for and the open questions earlier rounds raised, and proposes a short list of focused tasks. Each task names one flaw to look for at one endpoint. A task that names an endpoint outside that list, or a focus outside the fixed list, is dropped.
- An investigator works one task: it sends read-only requests with the same scope-bound client the rest of the scan uses, then tries to demonstrate the flaw with the `prove` tool, which repeats the attack with values Spackle chooses and decides for itself whether it held.
- A response may name an endpoint that no page links, for example the route table in leaked source code. The investigator reports it, and it joins the next round's list when a response recorded in this run really holds that path, the scope permits it, and it does not look like it ends a session or deletes something. At most 20 are added in a run, and the run notes name them.
- A reviewer tries to refute each finding with its own requests, and the findings are merged and ranked with the rest of the run's. A finding is placed at the endpoint that has the flaw, which must be one the run sent a request to, even when the task was about another one. An injection, path traversal or access control flaw that the baseline or an earlier task already reported at the same endpoint and parameter stays one finding, with the stronger evidence, every origin, and what each report said the flaw leads to and exposes.

Fixed limits bound the work whatever the model plans: at most 3 rounds, 8 tasks a round, 16 tasks in all, and 12 tool-use turns an investigation. The scope's `max_requests` and `requests_per_second` still apply on top and serialize the traffic, so tasks run one at a time, not in parallel. The run ends with outcome `budget-exhausted` if the request cap or the token budget is reached first.

**A task the model did not do is not a clean result.** A provider may refuse security testing, or a call may fail. Such a task is listed in the report as not tested, with the reason. After three in a row the pentest stops. When it stopped that way, or no task was tested at all, the run ends with outcome `provider-failed` and exit code 3, whatever else it found.

To run a pentest from GitHub Actions, see [Pentest on demand](ci.md#pentest-on-demand).

**Proofs are decided in Go, not trusted from the model.** The `prove` tool runs one of a fixed set of checks and judges the result itself. The harmless kinds, allowed on any authorized host, are:

- `html_marker`: a harmless tag with a random value is sent and the page returns it unescaped (reflected XSS).
- `computed_value`: an expression with two random numbers is sent and the response holds their product, which was not in the request (template or expression injection).
- `redirect_host`: a random host that does not exist is named and the target answers with a redirect to it (open redirect); the redirect is not followed.
- `system_file`: a standard system file is asked for through the flaw and its content comes back (path traversal).
- `cross_identity`: a resource is requested as its owner and as another identity, and both receive text named as private to the owner (broken access control).

A finding is `demonstrated` only when the prover held a proof whose kind, method and endpoint match it. The model supplies a `proof_id`, but Spackle verifies it against what the prover actually did: an id that is unknown or does not match is ignored, and the finding is `reasoned` instead, traced from the traffic but not proved.

**Full exploitation on lab hosts.** By default every proof is harmless. To prove a flaw by exploiting it, list the non-production hosts under `lab_hosts`. Each must also appear in `hosts`, or the scope is refused. On a request to a lab host, two heavier proof kinds are unlocked:

- `sql_read`: an expression with two random numbers is injected into the query and the response holds their product, read back from the database (SQL injection).
- `command_run`: a command that prints a random marker is injected and the marker comes back in the response (command injection).

These kinds are refused on any host not in `lab_hosts`. A payload filter is a backstop everywhere off lab: a request that carries a destructive statement, a bulk read, or a shell command is refused before it is sent. A request that names a cloud metadata address (such as `169.254.169.254`) is refused on every host, a lab host too, because it would make the target reach a host outside the scope. Nothing that deletes or destroys data is ever sent, on a lab host or anywhere else, and a run against a lab host records a note in the ledger saying the exploitation was authorized.

## Exploitation data

A finding about a known-vulnerable dependency or image names its advisories (the scanner's id and its aliases, such as `GHSA-35jh-r3h4-6jhm` and `CVE-2021-23337`). For the CVEs among them, Spackle looks up two public sources in a local cache:

- CISA's [Known Exploited Vulnerabilities catalog](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) (KEV): a CVE in it is one attackers are known to use. The finding gets `kev`, with the date CISA added the CVE and whether it is known to be used in ransomware campaigns.
- [EPSS](https://www.first.org/epss/) scores: the estimated probability that a CVE is exploited in the next 30 days, and its percentile among all scored CVEs. The finding gets `epss`, the highest score among its CVEs.

A known exploited finding is ranked before every other finding with the same status, whatever its severity, and among findings of equal severity a higher EPSS score comes first. Findings with neither keep their usual order. A vulnerable Go dependency whose vulnerable code govulncheck found not called ranks after every finding that may be reachable (see [findings.md](findings.md#reachability)). The planner is told which leads are known exploited and plans them first, and so does the fallback plan when the planner fails. `fail_on = "kev"` fails a run on any known exploited finding (see [Exit codes](#exit-codes)).

`spackle intel update` downloads both sources into `<state_dir>/cache/intel/`: the full KEV catalog from `https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json` and the full EPSS file from `https://epss.empiricalsecurity.com/epss_scores-current.csv.gz`, through the proxy named in `HTTPS_PROXY` when it is set. Whole files are downloaded, never a lookup by CVE, so no CVE id of a target leaves the machine. The download is checked before it replaces the cache: a failed download or a file that does not parse leaves the old cache in place. With `--offline` (or `offline = true`) it is refused.

A scan never downloads the data. It reads the cache, also under `--offline`, and the report's notes say when the cache was fetched and how old it was at the time of the run, or that there is none and how to get it. That note appears only when a finding names a CVE. Without a cache, findings are ranked by severity alone. `spackle intel` (or `spackle intel status`) prints the fetch date and what the cache holds, and `spackle doctor` shows the same line, marked `warn` once the data is more than 7 days old. A cache whose files are tracked by git came with the repository, not from this machine, and is not read. To use the data on a machine with no network, run `spackle intel update` elsewhere and copy the `cache/intel` directory into its state directory.

## Fixes

| Key | Flag | Default | Meaning |
| :--- | :--- | :--- | :--- |
| `enabled` | `--fix`, `--no-fix` | `true` | Write and check fixes |
| `max_attempts` | none | 3 | Patch attempts per finding |
| `pr` | `--pr` | `false` | Push the fix branch and open a draft pull request |

Fixing needs a model and a container runtime. The fixer returns exact-match edits (or, for a file it rewrites, the whole file), at most three files per finding, and only files that already exist. Spackle applies the edits and computes the unified diff. A patch is rejected when the changed files no longer compile or parse, when the project's tests passed before and fail after, when it changes more than 400 lines, when it touches a test or proof file, or when the proof of concept still succeeds against the patched code.

A finding is marked `patch-available` only when a proof of concept that demonstrated it stops working against the patched code. The patch is not applied to your code, so the finding still counts toward `fail_on` until you merge it; `spackle verify` marks it `fixed` once the proof no longer succeeds against the code itself. When there was no proof to re-run, a patch that passes the other checks is still offered, labelled `unverified`, and the finding stays `open`.

Your working tree, index and current branch are never changed. Each patch is written to `findings/<id>/fix.patch` in the run directory. When the fixed files are tracked by git, the patches are also committed to a new branch `spackle/<run-id>` in a separate worktree under `<state_dir>/worktrees/`. `--pr` pushes that branch and opens a draft pull request through the GitHub CLI (`gh`), which must be installed and signed in.

## Project test commands

Spackle runs the project's own tests in the sandbox in three places: once on the unmodified code before a scan or debug fix is checked, after a patch to see that the suite still passes (only when it passed on the unmodified code), and in `spackle debug`, where `--test <name>` reproduces one failing test. By default it picks the commands itself from the project's main language:

| Language | Whole suite | One test (`--test`) |
| :--- | :--- | :--- |
| Go | `go test ./...` | `go test -count=1 -run ^<name>$ ./...` |
| Python | `python -m pytest -q` when pytest is named in the project's requirements, otherwise `python -m unittest discover` | `python -m pytest -q -k <name>`, or `python -m unittest -k <name>` |
| JavaScript, TypeScript | `npm test` when `package.json` has a test script | `node --test --test-name-pattern <name>` |

When those do not fit, for example a project on Jest, Vitest or Mocha, tests run through `make` or `tox`, or one package of a large Go module, set them under `[test]`:

| Key | Default | Meaning |
| :--- | :--- | :--- |
| `command` | absent | The program and arguments that run the whole suite |
| `single` | absent | The program and arguments that run one test. Every `{name}` in an argument is replaced by the `--test` value |

```toml
[test]
command = ["npx", "vitest", "run"]
single = ["npx", "vitest", "run", "-t", "{name}"]
```

With `--test`, the named test fails on the unmodified code, so the suite that a debug fix is held to is run without it when the suite command is `go test` (`-skip ^<name>$`), pytest (`--deselect <name>` for a node id, `-k "not <name>"` for a plain name) or `node --test` (`--test-skip-pattern <name>`), and has no filter of its own, whether it is the default or `[test] command`. Any other suite command, `npm test` or `npx vitest run` for example, runs whole; it then fails on the unmodified code and is not used, which the fix's verification sentence says.

Each is an argument vector, not a shell line: the program comes first, every argument is its own string, and the test name stays inside the one argument it is placed in. Both run only in the sandbox, in the image of the project's language (`[sandbox.images]`), so the program must exist in that image. They apply to the project's main language. A run that uses them says so in its notes. `single` must contain `{name}`, and an empty argument or a first element that starts with `-` is an error when the configuration is loaded.

`spackle.toml` is read from the working directory. When you run Spackle from inside the project you scan, a `[test]` table committed in that project chooses commands Spackle runs in the sandbox; read it as you would a test script before running a scan with a model and a container runtime.

## Output

Every run writes all nine formats to `<state_dir>/runs/<run-id>/reports/`, whatever you ask for. `formats` and `--format` choose what the command also prints or copies.

| Format | File | Notes |
| :--- | :--- | :--- |
| `terminal` | `report.txt` | The default. Printed to standard output. Color only on a terminal, never with `NO_COLOR` set |
| `markdown` | `report.md` | |
| `html` | `report.html` | One self-contained file |
| `json` | `report.json` | |
| `sarif` | `report.sarif` | SARIF 2.1.0, shaped for GitHub code scanning |
| `gitlab-sast` | `report.gl-sast.json` | GitLab SAST report, schema 15.2.5, for the merge request security widget. Holds the open and patch-available findings only |
| `github` | `report.github.txt` | GitHub Actions workflow commands: one annotation per open, patch-available (`error` for critical and high, `warning` below) or accepted (`notice`) finding, at most ten of each level, as GitHub shows no more for one step. Printed by a workflow step, they mark the findings on the changed lines of a pull request without code scanning |
| `brief` | `report.brief.html` | The plain-language one-page summary, as a self-contained page that prints to one page from a browser. Asking for `brief` also writes `brief-markdown`. See [the brief](findings.md#the-one-page-brief) |
| `brief-markdown` | `report.brief.md` | The same summary as Markdown |

Where non-terminal formats go:

- With `--out <dir>` (or `dir`), each one is written to `<dir>/report.<ext>`.
- With no `--out` and exactly one format requested, it is printed to standard output.
- With no `--out` and several formats, they stay in the run directory and the path is printed.

Progress and status lines go to standard error, so standard output is safe to redirect.

`spackle report <run-id>` re-renders a stored run from its ledger alone. The run id may be a unique prefix, or `latest`. `--finding <id>` (repeatable) renders only those findings, as terminal text unless you pass `--format`; an id that is not in the run exits 2.

Every report ends with the run id and the head of the run's evidence chain, the SHA-256 of the last ledger line when it was rendered (`run.chain_head` in JSON, the `chain_head` run property in SARIF). `spackle runs verify` prints the same head. [findings.md](findings.md#checking-that-a-run-was-not-edited) explains the chain.

### Change reports

`spackle scan --compare-to <run-id or latest>` writes a change report after the scan: what is new, fixed, changed and still open against an earlier run, as `changes.md`, `changes.html` and `changes.json` beside the run's reports and in `--out`. `--notify <file>` writes the Markdown form to one more file. `notify_url_env` names an environment variable that holds an `https` address; a scan with `--compare-to` that finds a change posts the report there as JSON. The address itself never goes in a configuration file, the variable's name is not taken from a `spackle.toml` found in the working directory, and empty, the default, posts nothing. [ci.md](ci.md#scheduled-rescans) has the details and examples for scheduled jobs.

### Signed reports

`signing_key_env` names an environment variable that holds the path of the key that signs reports. The key itself never goes in a configuration file, and the variable's name is not taken from a `spackle.toml` found in the working directory. Empty, the default, signs nothing. When it names a variable:

- The key must be an OpenSSH ed25519 private key without a passphrase (`ssh-keygen -t ed25519 -N "" -f spackle_signing`). Use a key kept for signing reports and protect the file; an encrypted key or another key type is refused with a message.
- If the variable is unset or empty, or the key cannot be read, `scan`, `debug`, `report` and `verify` stop with exit code 2 before they start, so a pipeline that expects signatures never silently gets none.
- Each report file written to the run's `reports/` folder or to `--out` gets an SSH signature next to it (`report.md.sig`), and the run gets `ledger.sig` over the ledger as it stands at the end of the run. `spackle verify` signs again the reports and the ledger it rewrites; a report printed to standard output is not signed.

The signatures use the SSHSIG format with the namespace `spackle-report`, so `ssh-keygen -Y verify` checks them without Spackle: see [findings.md](findings.md#checking-a-signed-report).

### Exit codes

`fail_on` (or `--fail-on`) is the lowest severity that makes `scan` exit 1. Findings with status `open` or `patch-available` count: a checked patch that is not applied leaves the flaw in the scanned code. `never` always exits 0 when the run itself succeeds. `kev` is not a severity: the run exits 1 when any such finding is known exploited (in CISA's KEV catalog, see [Exploitation data](#exploitation-data)), whatever its severity, and no other finding counts. Without an exploitation data cache, no finding is known exploited, so `kev` exits 0; run `spackle intel update` before the scan. `fail_on_confidence` (or `--fail-on-confidence`) is the lowest confidence a finding needs to count: `plausible` (the default, every finding), `high` or `demonstrated`. It applies to `kev` too, so with `high`, a known exploited dependency reported by a scanner and not investigated does not count.

| Code | Meaning |
| :--- | :--- |
| 0 | The command ran. No open finding at or above the threshold |
| 1 | The command ran. At least one open finding at or above the threshold |
| 2 | Refused before running: bad flags, bad configuration, a target that does not exist, a missing scope, a run that was not confirmed |
| 3 | The run itself failed |

Other commands use the same codes with their own meaning of 1:

- `spackle verify` exits 1 when at least one finding is still open or could not be retested (a proof timed out, was killed, or the sandbox failed; or nothing here can retest it).
- `spackle debug` exits 1 when the failure is still open or the run ended early. `fail_on` does not apply to it.
- `spackle doctor` exits 2 when a required check fails.
- `spackle report` exits 0 when the report was rendered, whatever it contains.
