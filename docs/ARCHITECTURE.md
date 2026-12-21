# Architecture

## Overview

Spackle is a command line tool that examines systems you own or are authorized to test. It covers three surfaces: source code, running web applications, and infrastructure files on disk. It also has a debug mode that starts from a failing test or an issue.

A run is a staged pipeline. Deterministic stages (mapper, seeders, the running-target probe) produce typed leads without a model. Model stages (planner, investigator, reviewer, prover, fixer) each get a narrow allowlisted tool set and must return typed JSON that the engine validates against the target. Every event is appended to a ledger, and reports are rendered from the ledger alone.

With no model configured, the run ends after the deterministic stages and reports each lead as a finding labelled `plausible` and `not-run`. A model adds investigation, review, proof and repair. A container runtime adds execution. Each is optional, and the labels on a finding say which were present.

Spackle is one static Go binary built with `CGO_ENABLED=0`. `cmd/spackle/main.go` only calls `cli.Main`. Everything else lives under `internal/`.

Two other designs were considered and rejected. A thin orchestrator over existing scanners cannot reason about reachability, prove a finding, or fix one. A general agent with a shell makes scope and budgets hard to enforce, makes runs hard to reproduce, and turns prompt injection from target content into command execution.

## Pipeline

This is the path for source on disk.

```mermaid
flowchart LR
    T[Target] --> M[Mapper]
    M --> S[Seeders]
    S --> P[Planner]
    P --> I[Investigator]
    I --> R[Reviewer]
    R --> V[Prover]
    V --> F[Fixer]
    F --> C[Chain analysis]
    L[(Ledger: append-only JSONL)]
    T -.-> L
    M -.-> L
    S -.-> L
    P -.-> L
    I -.-> L
    R -.-> L
    V -.-> L
    F -.-> L
    C -.-> L
    L --> O[Reports]
```

Solid arrows show the order of stages. Dotted arrows show writes to the ledger. Reports read the ledger and nothing else.

Investigations run in a bounded pool of workers (`[budget] parallel`, 4 by default, 1 to 16). Each worker takes one planned investigation through investigation, review, proof and fix. Its ledger events go to a buffer of its own (`ledger.Writer.Buffer`), and the engine commits each buffer to the ledger, with the finding and the accepted fix, only when that investigation and every one planned before it have finished. The ledger, its hash chain and the reports are therefore in plan order and the same as a serial run's, whatever order the workers finish in. Each investigation reserves its estimate in the budget before it starts (`budget.Reserve`) and gives it back when it ends. Accepted fixes are committed to the fix branch after all investigations end, one after another in plan order, in a single worktree. Model calls run as parallel as the workers, but sandbox runs of the whole process share the engine's CPUs (`sandbox.hostSlots`, sized from `docker info`): a run waits for its share before its timeout starts.

## Stages

Each stage lists what it reads, what it writes, and whether it uses a model.

### Target

- Reads: the path or URL on the command line.
- Writes: a classification (`path`, `git` or `url`) and, once the run starts, the `run.start` event.
- Model: no.

An existing path is always a directory target. A git remote is cloned (depth 1) into the state directory and then treated as a path. Any other `http` or `https` URL is a running target and takes the live path described below. A bare host name that is not an existing path is refused: Spackle will not guess that you meant a live host.

Everything that can refuse a run (a bad target, a missing key, an offline violation, an unconfirmed estimate) is checked before the run directory exists, so a refused run creates no run directory and no ledger. Mapping happens before the cost estimate is shown, so a git URL target has been cloned by then: a run that is refused, not confirmed or only a dry run removes that clone again. The map cache under `<state_dir>/cache/` can stay. `spackle runs` lists the stored runs, and `spackle runs prune` deletes old ones with their clones and fix worktrees.

### Mapper

- Reads: the target tree, through a file walk that never follows a symbolic link out of the root, skips dependency and version control directories, and skips binary files (a NUL byte in the first 8,000 bytes; a file with a UTF-16 byte order mark is decoded and read as text) and files larger than 1 MiB. Skipped files are recorded, except binary ones, which are left out of the listing.
- Writes: a map (languages, frameworks, entry points, trust boundaries, infrastructure files, the test command) and a `map` event.
- Model: no.

The map is cached under the state directory, keyed by commit, and only when the target is the root of a git repository with no local changes.

Entry points and trust boundaries come from line patterns, PHP's included: Laravel, Slim and Symfony route definitions, WordPress AJAX, admin-post and REST routes, and, for a PHP file that reads the request and declares no route, the script's own path. HTTP routes in Go, Python, JavaScript and TypeScript files come from the parse instead (package `syntax`), for the files that look like they register one: a route path held in a constant of the file, a router made under any name (`const web = express()`), a gin or echo group (`api := r.Group("/api")`), a chi sub-router written in place, an Express router mounted in the same file (`app.use("/api", users)`), Flask and FastAPI decorators with their `methods`, Django `path()` and `re_path()`, Go 1.22 method patterns (`"GET /items/{id}"`), Fastify's `route({method, url})`, and Next.js route handlers and API routes by file path. Each such entry point carries the HTTP method (empty for any) and the handler. A file that does not parse keeps the routes its line patterns find.

### Seeders

- Reads: the file listing from the mapper.
- Writes: typed leads as `lead` events and one `seeder` event per seeder.
- Model: no.

Four seeders are built in: `builtin-code` (line rules for Go, Python, JavaScript, TypeScript and PHP), `builtin-secrets`, `builtin-infra` (Dockerfiles, Kubernetes manifests, Terraform, GitHub workflows, GitLab CI pipelines; a YAML document that does not parse is skipped alone, and its status names the file and the line the document starts at), and `builtin-k8s-render`, which renders Helm charts and Kustomize overlays with `helm template` and `kustomize build` (or `kubectl kustomize`) when those are installed, runs the Kubernetes checks on the output, and points each lead at the template or patch line it most likely came from. Rendering is offline: an overlay that loads remote or out-of-target resources is not rendered, and the tools run with proxies that go nowhere, git limited to local files, and empty Helm and kubectl configuration. Without the tools, its status says how many charts and overlays were not checked. Six more are adapters that run only when the scanner is on `PATH`: Semgrep, gitleaks, osv-scanner, Trivy, hadolint and Checkov. Checkov runs the frameworks the built-in rules do not cover (`[scan.checkov] frameworks`); when it is also given Terraform or Kubernetes, a Checkov lead of the same class whose resource holds a built-in lead's line is dropped. One failing seeder does not stop the others.

The built-in code rules are line patterns, and the patterns stay the first filter. When a hit is in a Go, Python, JavaScript or TypeScript file that parses, the rules read the parse of that file (package `syntax`; the file is parsed only when a rule hits it): a hit on a line that is only a comment or a Python docstring is dropped, which the line scanner cannot see across lines; a hit on a line whose only known sink calls pass literals in the argument that matters (`cursor.execute(f"SELECT 1")`) is dropped as the safe form; and a lead gets a `trace` when the parse shows a request value reaching its line, or a value its line defines reaching a sink, within the file. The trace runs from the request read to the sink, so a rule that flags the line building a SQL string carries the path through to the call that runs it. A hit with no trace is kept, because the walk does not see everything, and a file that does not parse keeps every hit. The investigator sees the trace in its brief.

A secret lead carries the file, the line, the rule and a short hash of the value. It never carries the value.

### Planner

- Reads: the map and the leads, enveloped as data.
- Writes: `intent` events, each a single question with files and lead ids, ordered by priority.
- Model: yes (`planner` stage).

The plan is validated against the real map and leads: references to files or leads that do not exist are removed, and an intent left with nothing to look at is dropped. A run plans at most 30 investigations. If the planner fails or returns nothing usable, intents are built directly from the leads and a note says so.

### Investigator

- Reads: one intent, plus the target through read-only tools: `read_file`, `list_dir`, `grep`, `find_symbol`, `find_references`, `git_log`, `git_show`, and for Go, Python, JavaScript and TypeScript `callers_of`, `callees_of`, `symbol_at` and `trace_to_sink`.
- Writes: a typed draft, which becomes a finding only if it passes validation.
- Model: yes (`investigator` stage).

#### Code navigation

The `syntax` package parses the target once per run, from the text the tools show (secrets already redacted), and lowers each file to one model: definitions, identifier references, and per function the assignments and calls a def-use walk needs. Go files are parsed with the standard library (`go/parser`, `go/ast`). Python, JavaScript (with JSX) and TypeScript (with TSX) files are parsed with the tree-sitter grammars, run as WebAssembly (see [Parser module](#parser-module)). The index holds every function, method, type or class and top-level variable and constant, and every call in a function body by the called name. The top-level statements of a Python, JavaScript or TypeScript file form a pseudo-function named `<module>`, so code that runs on import can be traced too. In JavaScript and TypeScript every function is indexed, named or not: an anonymous callback is labeled after the call it is passed to (`app.get callback`), a function assigned to a variable or a property takes that name, and a closure's statements also count for the functions around it, as in Go. A Python nested `def` is a function of its own.

- `find_symbol` returns the parsed definitions of a name in Go, Python, JavaScript and TypeScript files (including TypeScript interfaces, type aliases and enums), and uses the regex definition patterns for any file that does not parse.
- `find_references` returns the identifiers with that name in parsed files, so a word in a comment or a string is not a reference, and whole-word matches outside definitions in every other file.
- `callers_of(name)` lists every call of a function or method by its name, with the function it is in. `callees_of(name)` lists the calls made in the body of the functions with that name. Both match by name, without types: a method and a function of the same name are found together, and an interface call is not resolved to its implementations.
- `symbol_at(file, line)` names the function that encloses a line, with its signature and line range.
- `trace_to_sink(file, line)` starts from the variables a line defines (an assignment, a declaration, a `range` or `for` target, a `with ... as` name, or the parameters when the line is the function's first), follows them forward through the function body to a fixed point, by variable name, and follows a traced argument into a function of the target up to two calls deep (a Python method's `self` and a TypeScript `this` parameter are not counted as arguments). A value used only inside a call of a sanitizer is not followed: an escaping or encoding function (any name starting with `escape` or `sanitize`, `encodeURIComponent`, `quote`, `QueryEscape`), a conversion to a number (`int`, `Number`, `parseInt`, `strconv.Atoi`) or to a bare file name (`filepath.Base`, `basename`). This is a name test, so it trusts a function of the target with one of those names. It reports each path that reaches a known sink of the language. For a SQL call only the statement argument counts, so a value passed as a bound parameter is not reported. Go sinks: SQL queries and statements (`Query`, `Exec`, `Prepare` and their context forms on any receiver), `exec.Command`, `syscall.Exec`, file paths (`os.Open`, `os.ReadFile`, `os.WriteFile`, `os.Create`, `os.Remove`, `http.ServeFile`), outbound HTTP (`http.Get`, `http.Post`, `http.NewRequest`), `http.Redirect`, and `template.HTML`, `JS` and `URL`. Python sinks: `execute` and its variants on any receiver, `raw`, `sqlalchemy.text`, `os.system` and `os.popen`, the `subprocess` calls, `eval` and `exec`, `pickle`, `marshal` and `yaml` loads, `open`, `send_file`, `os.remove`, `shutil.rmtree`, `requests` and `httpx` calls, `urlopen`, `redirect`, `render_template_string`, `jinja2.Template`, `Markup` and `mark_safe`. JavaScript and TypeScript sinks: `query`, `execute`, `raw` and `prepare` on any receiver and Prisma's unsafe raw calls, `child_process` `exec`, `spawn` and `execFile` (also called bare), `eval`, `new Function`, `vm` runs, `unserialize`, `yaml.load`, `fs` reads, writes and deletes, `sendFile` and `download`, `fetch`, `axios`, `got` and `http`/`https` requests, `redirect` on any receiver, `document.write`, assignments to `innerHTML` and `outerHTML`, `insertAdjacentHTML`, and the `write`, `end` and `send` of a response named `res` or `response` (a reflected XSS sink when the body is HTML). It does not see through fields or attributes, channels or interfaces, a value returned from a callee is followed only by the name it is assigned to, and it recognizes no sanitizer beyond the names above: a path it reports still needs reading, and a path it misses may exist.

The four tools say so when asked about a language they do not parse.

#### Parser module

The tree-sitter runtime and its grammars are C. They are compiled by `tools/tsbuild` into one WebAssembly module, embedded compressed in the binary (`internal/syntax/parsers.wasm.gz`, about 430 KB) and run by `wazero`, a WebAssembly runtime written in Go, so the binary stays static and needs no cgo. The module gets no file system, no environment and no network: it reads the bytes of one file and returns the tree as a flat table of nodes, which the Go side checks (every offset inside the file, every parent before its child) before using. Up to four instances of it (fewer on a machine with fewer cores) parse files side by side, each with its own memory; an instance serves one parse at a time. Each instance's memory is capped at 512 MiB, a file over 8 MiB is not parsed, and a parse stops when the run is cancelled; after any failure the instance is discarded and a fresh one serves a later file. The module is checked against its recorded SHA-256 before it runs. wazero compiles it to machine code on first use and keeps the result in the user cache directory (`spackle/wazero`), so later runs start faster; when that directory cannot be used, the code is compiled per run. A file whose syntax errors cover more than a fifth of it is treated as not parsed and takes the regex path. A file is parsed once per scan: the mapper parses a file that may register routes, keeps the parse in the scan's `syntax.Parses` (as `walk.Texts` keeps its text), and the code rules take that parse when a rule matches in the same file, instead of parsing it again. [tools/tsbuild/PROVENANCE.md](../tools/tsbuild/PROVENANCE.md) lists the pinned sources and toolchain; CI rebuilds the module and fails if it differs.

A draft is checked against the target: the class is known, the file exists, the lines are in range, every quoted line really appears in the file, and the CVSS vector is valid. A draft that fails is sent back once with the specific problems, then rejected and recorded as a `draft.reject` event. [findings.md](findings.md) lists the checks.

"No finding" is a valid result. The lead is then reported as dismissed, with the investigator's reason.

### Reviewer

- Reads: the finding's claim (title, class, location, description, flow, attack steps, vector) and the target through its own fresh tool registry. It does not see the investigator's reasoning or confidence.
- Writes: a `verdict` event.
- Model: yes (`reviewer` stage).

The reviewer tries to refute the finding. "Refuted" with a reason dismisses it. "Uncertain" keeps it open and lowers `high` confidence to `plausible`. "Confirmed" keeps it. A valid corrected CVSS vector replaces the investigator's.

### Prover

- Reads: a finding that is still open.
- Writes: the proof under `findings/<id>/poc/`, `sandbox.run` events, evidence files, and the proof status on the finding.
- Model: yes (`prover` stage).

The prover writes a small proof of concept. Spackle validates it (it may only add files under `spackle_poc/`, and its command must start with the language's own program) and runs it in the sandbox with a random marker. The finding is `demonstrated` when the run exits 0 and prints the marker. A proof that fails is sent back once with its output.

This stage is skipped, and the finding stays `reasoned`, when there is no container runtime or when the finding's file is not Go, Python, JavaScript or TypeScript.

### Fixer

- Reads: the finding, the target through read-only tools, and the proof if there is one.
- Writes: `fix.patch`, a `verdict` event, and the verification sentence on the finding.
- Model: yes (`fixer` stage).

The contract is edits or whole files, never diffs. The fixer is asked for edits: a list of `{"path", "old", "new"}` objects, where `old` must occur exactly once in the file as the model read it (LF line endings, secrets as their markers). Spackle applies the edits in order to its own copy of that text and gets the complete new content of the file. The fixer may instead send the complete new content of a file under `files`, but not both for one file. Either way, at most three existing files, and Spackle computes the unified diff itself. Patches written by a model are frequently malformed (wrong hunk counts, invented context), while a computed diff always applies. It also means Spackle knows exactly what the patched tree looks like when it checks it. Edits keep the reply to the lines that change and their context. Output tokens are most of the fixer's latency and cost, and a whole-file reply repeats every unchanged line.

The new content of an edited file goes through exactly the checks and handling of a whole file: the file's line endings and byte order mark are put back, each kept marker is replaced by the real value, and a marker that stands for no secret of the file is refused. A reply that fails a check that needs no sandbox (an `old` that is not found or is found more than once, an edit that changes nothing, a path outside the target or to a test file, a bad marker, more than three files, a patch over 400 lines, a reply that is not JSON) is sent back in the same conversation, inside an envelope, so the model can correct it with what it has already read. Up to two such corrections are made in one attempt, each counted as a turn, and they do not use up a fix attempt.

Each candidate is checked in the sandbox, against a copy of the target with the new files:

1. The changed files compile or parse.
2. The proof of concept, when there is one, no longer succeeds.
3. The project's own tests still pass, when they passed on the unmodified code.

A candidate that fails is sent back with the reason, up to `max_attempts` times. A finding becomes `patch-available` only when the proof stopped working against the patched code. It becomes `fixed` when `spackle verify` shows the proof no longer succeeds against the code itself. With no proof to re-run, a patch that passes the other checks is offered as `unverified` and the finding stays open.

After all investigations, accepted patches are committed to a branch `spackle/<run-id>` in a new git worktree under the state directory, and only when the fixed files are tracked by git. The working tree, the index and the current branch are never touched. `--pr` pushes the branch and opens a draft pull request through the GitHub CLI.

### Chain analysis

- Reads: the open findings (id, title, class, location, gains, preconditions).
- Writes: `kill_chain` and `related` on the findings that combine.
- Model: yes (`mechanical` stage).

Optional. It is skipped when the budget is gone, and it never fails the run. Chains that name unknown finding ids are ignored.

### Reports

- Reads: the ledger only.
- Writes: terminal, Markdown, HTML, JSON, SARIF 2.1.0, a GitLab SAST report, GitHub Actions annotations, and the one-page brief as HTML and Markdown.
- Model: no.

Rendering uses no clock, no environment and no map iteration order, so the same ledger always produces the same bytes. `spackle report` re-renders a stored run. `spackle verify` retests the findings against the target as it is now (stored proofs in the sandbox, everything else a rule or check found by a deterministic rescan stored as a run of its own), appends the outcomes to the same ledger, writes a dated retest report to the run's `retests/` folder, and rewrites the reports.

### Budget caps across stages

Caps on tokens, spend, wall time and sandbox runs are checked before every model call and every container run. When one is reached, no new work starts, what was found is kept, and a `budget.skip` event lists what was not examined. The report shows that list. Caps cannot be turned off. [config.md](config.md#budgets) has the defaults.

## Running targets

A URL takes a different path. Its findings rest on recorded traffic, not on sandboxed code.

1. **Scope gate.** `authz.Gate` runs first. It takes a scope file (`--authorize`), the `[scope]` table, or on a terminal a typed confirmation of the exact host, and returns a grant. Nothing is sent and no run directory is created until it passes. This applies to loopback targets too.
2. **Scope-bound client.** The HTTP client is built from the grant and cannot be built without one. Every request, and every redirect hop, is checked against the grant's hosts, path prefixes and methods. The client also enforces the request cap and the rate limit.
3. **Baseline probe.** When a browser is found (`[crawl] browser`), the target is first rendered in it, headless (package `browser`): every request the pages make is paused through the DevTools Fetch domain and sent by the scope-bound client, which answers the browser with the response, so the browser never reaches the network itself (it has a dead proxy and resolves no names). The links, client-side routes, forms and script requests it sees join the crawl as `browser` endpoints, and each rendered page is screenshotted. Spackle talks to the browser over its own loopback DevTools port with a small WebSocket client; Spackle opens no listener. Then, with no model, the probe crawls within scope (up to 40 pages) and runs fixed checks: the certificate (trusted, matching the name, not expiring within 21 days), TLS versions below 1.2 (one request that offers only TLS 1.0 and 1.1), security headers, cookie flags, version headers, CORS, verbose errors and stack traces, directory listings, well-known exposed files, reflected input, SQL error signatures, open redirects and path traversal on file-like parameters. A start URL whose certificate fails verification, or that speaks only TLS 1.1 or older, is reported as a finding and nothing more is sent to it. It sends GET requests and harmless marker values. State-changing methods are sent only when the scope allows them.
4. **Exchange evidence.** Every request and response is written to `evidence/exchanges/<id>.json` the moment it happens, with credential headers masked and bodies redacted, and an `http.exchange` event points at it. An interrupted run still shows exactly what was sent.
5. **Findings from the probe.** Each probe lead becomes a finding whose proof is its recorded exchanges. Where the exchange shows the behavior itself, the finding is `demonstrated`. Where it shows only a symptom, such as a SQL error, the finding is `reasoned`, because exploiting it would not be non-destructive.
6. **Model assessment.** With a model, the investigator assesses each probe finding in turn. It is given the finding and its recorded exchanges, enveloped, and one tool: `http_request`, bound to the same client. The tool has no argument that reaches the scope, the request cap or the rate limit. The model confirms the finding (and rewrites its explanation, severity and remediation) or says it is not confirmed, which dismisses it with the reason. Evidence ids the model cites are kept only if those exchanges were really recorded.

The model assesses what the probe found. It does not explore endpoints the probe did not flag, and there is no prover or fixer on this path. Both are on the [roadmap](../ROADMAP.md).

## Debug mode

`spackle debug` starts from a failing test (`--test`) or an issue description (`--issue`), on a local directory. It needs a model and a container runtime, and refuses without them, saying what it could determine and which command it would have run.

1. **Reproduce.** A named test is run in the sandbox with a command Spackle builds from the validated test name. For an issue, the model writes a reproduction script, under the same rules as a proof of concept.
2. **Bisect.** With `--good <revision>`, Spackle searches the commits between that revision and HEAD, using the reproduction as the oracle. Each commit is exported to a temporary directory and run in the sandbox. The working tree is never checked out or changed. A bisect uses at most 12 sandbox runs.
3. **Diagnose and fix.** The model reads the failure and the code and returns a root cause and whole-file changes. Spackle computes the patch and checks it in the sandbox with the same check as the scan fixer: the changed files compile, the reproduction no longer fails (a script is judged by the same rule as a proof, so a run that still prints the marker, times out or is killed rejects the patch), and the test suite policy is the fixer's. The suite is run once on the unmodified code; a patch that breaks a suite that passed there is rejected, and a suite that already failed is not used, which the verification sentence says. With `--test`, the suite is run without the named test where the runner can leave one out (`go test -skip`, pytest `--deselect` or `-k "not <name>"`, `node --test --test-skip-pattern`), since the named test fails on the unmodified code by definition; a patch that breaks another test is then rejected. Other suite commands (`npm test`, a configured Vitest) run whole, which fails there and is not used.
4. **Report.** The result is one finding with surface `debug` and class `bug`. The fix is a patch file in the run folder, and a branch in a new worktree when the files are in git. `--pr` is not used in debug mode.

## Package layout

Every directory under `internal/`:

| Package | Responsibility |
| :--- | :--- |
| `ad` | Active Directory review from exported BloodHound CE JSON or ldifde LDIF: account and delegation checks, attack paths to Domain Admins, scores, and a -WhatIf remediation script; no network code |
| `agent` | The model-driven stages: planner, investigator, endpoint assessment, reviewer, chain analysis, prover, fixer, debugger. The shared tool loop, draft validation and the prompts. `agent/tools` is the allowlisted read-only tool registry |
| `authz` | The authorized-scope gate for running targets: scope file parsing, host, port, path and method matching, the typed confirmation |
| `bench` | The benchmark corpus loader, runner, scoring and results files |
| `browser` | Finds a local Chrome, Chromium or Edge and drives it headless over the DevTools protocol (a small WebSocket client, no dependency) for the running-target crawler |
| `budget` | Hard caps on tokens, spend, wall time and sandbox runs, and stagnation detection |
| `cli` | Subcommand dispatch, flags, help with the authorized-use notice, exit codes |
| `config` | `spackle.toml` loading over defaults, validation, per-stage model resolution |
| `dast` | The scope-bound HTTP client, crawl, baseline probe, exchange capture, and the `http_request` tool |
| `controls` | Maps every finding class to the CISA CPGs, the CIS Controls and NIST CSF 2.0, holds the questionnaire, and builds the CPG scorecard |
| `diffx` | Unified diffs computed from old and new file content |
| `docmeta` | Reads the metadata of PDF and Office Open XML documents in Go: authors, software, internal paths, hosts and email addresses, with masking for names |
| `engagement` | One client checkup: the authorization and scope of several runs, the check that a scan stays inside it, the merged report and the library of finding write-ups |
| `engine` | The pipeline for one run: scan, running-target scan, prove and fix, verify, debug. Writes the ledger, the evidence folders and the reports |
| `envelope` | Wraps untrusted content in nonce-delimited blocks and neutralizes forged delimiters |
| `exposure` | Domain exposure: DMARC aggregate report analysis, deterministic lookalike domains, and the breach lookup that is sent only with a flag and a key |
| `finding` | The finding schema, validation, CVSS 4.0 scoring, class defaults, deduplication and ranking |
| `intel` | The exploitation data cache: downloads the CISA KEV catalog and the EPSS scores for `spackle intel update`, and looks up a run's CVEs in it |
| `gitx` | Git through its command line, with hooks and other code-running features disabled: commit lookup, clone, worktree, commit, archive, draft pull request |
| `lang` | The table of languages with proof and fix support: the programs a proof may start, the default sandbox image, the compile check and the single-test command |
| `ledger` | The append-only, hash-chained `ledger.jsonl` writer and reader, the check of the chain and the evidence hashes, and the event payload types |
| `llm` | The provider interface and its implementations (Anthropic, OpenAI-compatible, Ollama, Claude Code through the local `claude` CLI, a scripted fake), pricing, the redacting wrapper and the offline guard |
| `m365` | Microsoft 365 takeover hunt from exported audit, sign-in, inbox rule and mailbox exports: deterministic checks, timeline, containment, and an optional summary from pseudonymized findings; no network or model code |
| `mailtest` | Mail filter test: the fixed set of harmless test messages (spoof, display-name mismatch, lookalike, EICAR plain and zipped, Safe Browsing test links), sent through the operator's relay with net/smtp to the one recipient in scope, and results judged from exported messages by marker |
| `mapper` | The target map, built with no model: languages, frameworks, entry points, trust boundaries, test command. Cached by commit |
| `mcp` | The MCP server over standard input and output |
| `netscan` | Network scans: TCP connect within an authz.NetGrant, banners and handshakes, service and version identification, exposures, and matching against an operator's vulnerability feed |
| `policy` | Tests only. Enforces repository-wide invariants, such as no listener anywhere in the module |
| `posture` | The outside of a domain: email authentication records, the website's transport security and its administration pages, each DNS query checked against the scope's domains |
| `pwaudit` | Password audit from an impacket or DSInternals hash export: empty, shared, breached (sorted HIBP file searched in place), weak and name-equal passwords and LM hashes, as counts and names; MD4 for NT hashes; consent record required |
| `recon` | The inventory of a domain's internet-facing names from Certificate Transparency and DNS, with brute force and web probes only when the scope allows them; adding chosen hosts to a scope file |
| `redact` | Secret detection and redaction, used by seeders, tools, evidence writers and the provider wrapper |
| `report` | Loads a run from its ledger and renders terminal, Markdown, HTML, JSON, SARIF 2.1.0, a GitLab SAST report, GitHub Actions annotations, and the brief as HTML and Markdown |
| `sandbox` | Runs untrusted code in a locked-down container by driving the `docker` or `podman` command line |
| `schematest` | Checks JSON against the schemas in `docs/schema`; used only by tests, so the CLI's `--json` output and the MCP tools' results are checked against the same files |
| `secretcheck` | What a found secret is, from its format, and the opt-in read-only identity calls to GitHub, Slack and Stripe at fixed hosts (live, revoked or unknown) |
| `seed` | Lead producers: built-in rules for code, secrets and infrastructure files, and adapters for external scanners |
| `sshsig` | Signs reports and the ledger in the SSH signature format with an OpenSSH ed25519 key, so `ssh-keygen -Y verify` checks them |
| `syntax` | The parsed view of the target's code: definitions, references, functions with a def-use IR, a call graph by name and the walk to known sinks, for the navigation tools, the mapper and the seed rules |
| `target` | Classifies a target as a path, a git remote or a running URL |
| `textx` | The one rune-safe helper that clips a string before it goes into a ledger event, a prompt or an error message |
| `version` | Build metadata set by the linker |
| `walk` | The safe file listing and path resolution every stage uses to read the target |

## Enforcement lives in code, not prompts

The system prompt tells the model that target content is data. Spackle does not rely on the model obeying that. The properties below are enforced in Go.

- **One constructor for live requests.** `authz.Gate` is the only way to obtain a grant, and the HTTP client and the `http_request` tool cannot be built without one. A zero grant permits nothing.
- **Scope is checked on every request.** Hosts match exactly, with no wildcards and no DNS. Redirects are followed by Spackle itself, hop by hop, and one that leaves the scope is refused and recorded.
- **No tool changes the rules.** The tool registry is read-only. No tool exists whose effect is to change scope, budgets or permissions, so nothing a model or a target says can change them.
- **Tool arguments are confined.** Paths are resolved against the target root, and a path that leaves it, including through a symbolic link, is refused. Unknown arguments are refused. Output sizes are capped by constants no argument can raise.
- **Model output is typed and checked.** Every model stage returns JSON that is validated against the target before it is used.
- **Severity is computed.** The model proposes a CVSS 4.0 vector. Spackle validates it and computes the score.
- **A model cannot claim a demonstration.** Only a sandbox run that exits 0 and prints the run's random marker sets `demonstrated`.
- **Untrusted content is enveloped.** Target content reaches a model only between delimiters that carry a per-run random nonce. An occurrence of the nonce inside the content is removed before wrapping.
- **Redaction wraps every provider.** `llm.Redacting` wraps every provider, so the system prompt, user text, tool results and replayed tool arguments all pass through secret detection first. Tools redact their own output as well.
- **No listener.** A test walks the Go syntax tree of every Go file in the repository, the desktop app's included, and fails on any `net.Listen`, `http.ListenAndServe` or `http.Server` use outside test files. The desktop app also has a runtime test (`cmd/spackle-desktop/listener_windows_test.go`): it builds the app as released, starts it with its window hidden, waits until the page has called the Go core, and checks that neither the app nor any WebView2 process under it has a listening socket.
- **No self-authorization over MCP.** The MCP server scans local directories inside the operator's roots only. A running target is refused there, and a model client cannot spend money unless the operator started the server with `--allow-model`. See [mcp.md](mcp.md).

## Ledger and reproducibility

Each run writes `<state_dir>/runs/<run-id>/ledger.jsonl`. Run ids have the form `YYYYMMDD-HHMMSS-<6 hex>`, in UTC. The file holds one JSON object per line with the keys `seq`, `prev`, `ts`, `parent`, `type` and `data`. `seq` is dense and starts at 1. `prev` is the SHA-256 of the line before it as written (of nothing, for the first line), which chains the lines so `spackle runs verify` can find an edit; runs stored before the chain have no `prev`. `parent` is the sequence number of the event that caused this one.

| Event type | Data |
| :--- | :--- |
| `run.start` | Run id, version, command, target, commit, mode, provider, model, scope, isolation |
| `map` | Map summary |
| `seeder` | One seeder's status: available, leads, error |
| `lead` | One lead |
| `intent` | One planned investigation |
| `model.call` | Stage, provider, model, token counts, cost. No prompt and no completion |
| `tool.call` | Stage, tool, redacted and clipped arguments, result size. No result content |
| `sandbox.run` | Purpose, image, command, exit code, isolation, a pointer to the output file |
| `http.exchange` | Method, URL, status, a pointer to the stored exchange |
| `coverage` | A running-target run's coverage map: each endpoint, what was checked on it, and why the rest was not |
| `scope.rule` | What a `[[rule]]` of the scope did to one request (denied, refused, approved), who decided, and what wanted to send it; with no rule id, the bulk approval of `--approve-asks` |
| `draft.reject` | A model result that was rejected, and why |
| `verdict` | A change to a finding's standing: reviewer, prover, fixer or verify |
| `finding.upsert` | One finding in full |
| `budget.skip` | Which cap was reached and what was not examined, with the ids of the planned investigations not reached, which `scan --resume` continues |
| `note` | A plain sentence for the report |
| `evidence` | Files of the run folder with their SHA-256: every evidence file before `run.end`, and the files `spackle verify` adds or changes |
| `run.end` | Outcome: `completed`, `budget-exhausted`, `interrupted`, `provider-failed` (the model provider failed on three investigations in a row) or `failed`. A later run can continue a `budget-exhausted`, `interrupted` or `provider-failed` scan (`scan --resume`), and retries the investigations its `budget.skip` lists under `failed`; its `run.start` names this run in `resumed_from`, and lists in `handled_leads` the leads the runs before it already investigated, so a run can be resumed more than once. A network scan's `map` event records where its scan order stopped (`net_next`, `net_next_at`, `net_total`, `net_order`), from which `scan net:<range> --resume` continues |

The ledger file is created exclusively and opened for append only, with mode 0600 in a 0700 directory. The reader rejects a file with a missing, reordered or truncated event. The hash chain described above lets `spackle runs verify` find an edit, but it carries no secret: someone who can rewrite the whole folder can rebuild a consistent chain. A signature with `[output] signing_key_env` closes that gap. See [THREAT_MODEL.md](THREAT_MODEL.md) for what that means.

## Sandbox profile

`sandbox` shells out to the `docker` or `podman` command line. Every run gets these arguments:

| Setting | Value |
| :--- | :--- |
| Network | `--network none` |
| Capabilities | `--cap-drop ALL` |
| Privilege escalation | `--security-opt no-new-privileges` |
| Root filesystem | `--read-only` |
| Writable areas | tmpfs at `/work` (1 GiB) and `/tmp` (512 MiB) |
| Process count | `--pids-limit 256` |
| Memory | `--memory 1024m`, with `--memory-swap` set to the same value |
| CPU | `--cpus 2` |
| User | `65534:65534` |
| Wall-clock timeout | 2 minutes, enforced by the host. The container is removed afterwards |

The limits are configurable under `[sandbox]`. The flags are not.

The target is mounted read-only at `/src` and copied into `/work` inside the container, so the working tree cannot be modified. Proof files and patched files are staged in a private folder, mounted read-only, and copied over the source; the folder is removed when the run ends. It is under `spackle/sandbox-stage/` in the user cache directory, because runtimes that run in a virtual machine share the home directory but not always the system temp directory, which is the fallback. This form of copy-on-write works on Docker Desktop for Windows.

A run of the `go` tool also gets the image's compiled standard library: a volume that one run of `go build std` warms per image (root in that container, no network, the same dropped capabilities and limits, nothing of the target or of a model present), mounted read-only at `/spackle-gocache`. The bootstrap links its entries into the run's own `GOCACHE` on `/tmp`, which stays writable because `go test` writes there. A proof can therefore not change a build output that a later run reads. `[sandbox] go_cache = false` turns it off.

With `[sandbox] install_dependencies` or `--install-deps`, the target's declared dependencies are installed once per image into a volume (`internal/sandbox/deps.go`, wired in by `internal/engine/deps.go`). The install container is the proof image with the same flags, except that it is on a network created with `--internal` and the volume is writable. The network's only other member is a Squid container, pinned by digest, that is also on the default network and allows `CONNECT` to port 443 of the registry allowlist. Spackle starts no listener: the proxy is a container like the others. pip installs wheels only, `npm ci` runs with `--ignore-scripts` and `go mod download` runs no code; the install script is a fixed string with the ecosystem as a positional parameter. A sentinel file written last marks a complete install, and the volume name hashes the image id, the manifests and the allowlist. Proof, fix and test runs mount the volume read-only at `/spackle-deps` and stay on `--network none`.

The only shell text Spackle ever runs in a container is a fixed bootstrap script. The command arrives as positional parameters, so nothing supplied by a model or a target is parsed as shell. A failed copy is reported as a sandbox error, never as "the proof no longer reproduces".

`network = "scope"` attaches the runtime's default bridge network instead. Spackle does not filter that traffic. The profile actually used is recorded on each proof.

With no runtime, nothing model-written is executed.

## Providers and cost accounting

`llm.Provider` is a small interface: a name, a model, whether the endpoint is local, and

```go
Complete(ctx context.Context, req Request) (Response, error)
```

Tool calling, stop reasons and usage are normalized across three wire shapes: Anthropic Messages, OpenAI Chat Completions and Ollama chat. The `claude-code` provider runs the local `claude` CLI once per call, with all of its tools off, and gets tool calls back as a JSON object the CLI checks against a schema; the CLI's usage and cost are mapped to the same fields. A scripted `fake` provider lets every model stage be tested with no key and no network.

- **Per-stage selection.** `planner`, `investigator`, `prover`, `reviewer`, `fixer` and `mechanical` each resolve to a model, defaulting to `[model]`.
- **Keys.** API keys are read only from environment variables. Config names the variable.
- **Cost.** A built-in table prices Anthropic first-party models. `[pricing]` overrides and extends it. A cost the provider reports itself (OpenRouter, the Claude Code CLI) is used as is. A local model costs nothing. An unpriced remote model is recorded as cost unknown, and the dollar cap cannot be enforced for it. An unattended run with a dollar cap the operator set is refused for such a model unless `allow_unpriced` is on.
- **Estimated usage.** When a provider reports no usage, tokens are estimated at four bytes per token and marked as estimated.
- **Retries.** A request is tried up to three times on a transient failure, 2 and then 4 seconds apart. When the provider names a longer wait in `Retry-After` (seconds or an HTTP date), that wait is used, up to 60 seconds; a wait that would outlast the run's deadline is not taken, and the provider's error is reported at once. Redirects from a provider are never followed, so a key is never replayed to another host.
- **Offline.** `--offline` refuses a provider whose endpoint is not loopback before any request, and installs a dialer that refuses every non-loopback address. A private LAN address is not local.

[config.md](config.md#providers) has the provider settings and the price table.

## Dependencies

The direct dependencies in `go.mod`:

| Module | Why |
| :--- | :--- |
| `github.com/BurntSushi/toml` | Parses `spackle.toml` and scope files, and reports unknown keys so a typo cannot silently change a scope or a budget |
| `go.yaml.in/yaml/v4` | Parses Kubernetes manifests and CI workflows for the infrastructure rules |
| `github.com/pandatix/go-cvss` | CVSS 4.0 validation and scoring. The scoring tables are easy to get subtly wrong, and a wrong score misranks every finding |
| `github.com/tetratelabs/wazero` | Runs the tree-sitter parser module (Python, JavaScript and TypeScript parsing) as WebAssembly. Linking tree-sitter as C would need cgo and break the static binary; wazero is pure Go, with no dependency of its own other than `golang.org/x/sys`, and it confines the C code to a sandbox with no file system, network or environment and a memory cap |
| `golang.org/x/net` | Two packages. `publicsuffix` finds a domain's organizational domain (the name just left of `co.uk`, `com.au` or `github.io`, not of the last dot), which the posture check's DMARC fallback and the lookalike generator need; the public suffix list is long and changes, and a copy kept by hand would be wrong for some clients. `idna` converts internationalized domain names between Unicode and punycode for the lookalike generator, by the IDNA rules (UTS #46), which are error-prone to write by hand. Both are maintained by the Go team. The suffix list is as fresh as the module version, so bumping the module also refreshes the list. Both `govulncheck` jobs check at the symbol level, so they fail only on an advisory in code Spackle calls, not on one elsewhere in the module |
| `golang.org/x/text` | The Unicode tables `idna` needs (normalization and bidirectional text), and `unicode/norm`, which the lookalike generator uses to strip accents (`bücher` to `bucher`). Maintained by the Go team, with no dependency outside the standard library |
| `github.com/yuin/goldmark` | Renders `docs/*.md` as pages of the project site (`tools/sitedocs`, run by the pages workflow). It is not linked into the `spackle` binary: `go list -deps ./cmd/spackle` does not list it. A Markdown renderer that follows CommonMark and GitHub's extensions is a large job to write by hand, and goldmark has no dependencies of its own and leaves raw HTML out unless told otherwise |

Everything else is the standard library: the command line (`flag`), SARIF, the MCP server and HTML rendering (`html/template`).

**Providers use `net/http` directly, with no vendor SDK.** Spackle needs one endpoint per provider. Every dependency of a security tool is attack surface that has to be audited and kept patched, and three request shapes written by hand are a smaller audited surface than three SDKs and what they pull in.

**The container runtime is driven through its command line.** No runtime SDK is linked into the binary. The same code drives Docker and Podman, and the exact argument vector is unit-tested without a runtime.

**Git and the GitHub CLI are also driven as programs,** with argument vectors and never through a shell. When Spackle calls git, repository hooks are disabled, and so are text conversion filters and external diff programs where a commit is shown, so a target repository cannot run code through git.

**The desktop app is a module of its own.** `cmd/spackle-desktop` (a preview, #254) has its own `go.mod`, which points at this repository with a `replace` line, so the `spackle` CLI's `go.mod` and binary do not change: the CLI stays one static binary without cgo, and `go build ./...` at the root does not build the desktop app. Its one direct dependency is `github.com/wailsapp/wails/v3`, the window toolkit. Wails was chosen over Fyne, Gio, Tauri and Electron because it calls the Go core in process and draws the screens with the system webview (WebView2 on Windows), so the screens are HTML and CSS like the HTML report, with no local server: the embedded frontend is handed to the webview by an in-process handler. It needs no cgo on Windows. The app is built with the `production` tag and without Wails's `server` and `mcp` tags, the only code in Wails's application package that opens a listener. The frontend runs under a content security policy that allows only its own scripts and styles, and it sets every value from a run as text, never as markup. WebView2 is Microsoft's browser engine and has network activity of its own, which the app does not need: it is started with Chromium's switches against background networking, component updates, domain reliability reports, phishing checks, sync and pings. Some traffic remains outside the app's control: the WebView2 browser process connects to Microsoft's services through Windows, its network process may open a connection to the app's own origin on loopback (`http://wails.localhost` resolves to 127.0.0.1) while the request itself is answered in process, and it opens UDP client sockets for name lookups. None of these accepts connections; the runtime test fails on any listening TCP socket in the app's process tree and any UDP endpoint of the app's own process, and logs the rest.

A new dependency needs a reason recorded in this section.

## What Spackle deliberately does not have

- **No daemon.** Spackle runs as a command and exits. Nothing stays resident.
- **No database.** State is the ledger and the files next to it under the state directory.
- **No web UI.** A local web UI is a roadmap item.
- **No listener.** No package opens a port. The MCP server speaks over standard input and output only.
- **No shell tool for the model.** Model stages get read-only tools. Model-written code runs only in the sandbox, and without a runtime it does not run at all.
- **No default credentials.** There is no account system, so there is nothing to default.
- **No telemetry and no update check.** See [PRIVACY.md](PRIVACY.md).
