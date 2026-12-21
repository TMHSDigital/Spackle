# Privacy

This document says what leaves your machine during a Spackle run, what is redacted first, and what is stored locally.

## What leaves the machine

| Mode | Sent to a model provider | Network destinations | Notes |
| :--- | :--- | :--- | :--- |
| No model configured | Nothing | None from Spackle for a local directory. A git URL target is cloned from its remote. A running target receives scope-bound requests. A posture scan (`domain:<name>`) also sends DNS queries for the names under the scope's domains to this machine's resolver | The run ends after the mapper and the seeders, or after the baseline probe for a running target. Leads are reported with confidence `plausible` and proof status `not-run` |
| Hosted provider (Anthropic, OpenAI, OpenRouter and other OpenAI-compatible endpoints) | The prompts described in the next section, with detected secrets redacted | The provider's endpoint, plus the destinations in the row above | The provider's own retention and training terms apply. Spackle does not control them. The API key is read from an environment variable and sent only to that provider as a credential. Provider redirects are never followed |
| Claude Code (`--provider claude-code`) | The same redacted prompts as a hosted provider, handed to the local `claude` program, which sends them to Anthropic | Anthropic, through Claude Code, plus the destinations in the first row | Claude Code's login is used, not an API key; your Claude Code account's terms apply. Claude Code runs with every built-in tool, MCP server, setting file and customization turned off, in an empty temporary directory, so it cannot read or write your files or run commands. Refused by `--offline` |
| Local model (Ollama, or an OpenAI-compatible server on a loopback address) | The same redacted prompts, sent to the local server | The loopback address of the model server, plus the destinations in the first row | Spackle sends nothing to a third party. A model server on another machine on your network is a remote destination, not a local one |
| `scan --archive` | Nothing more | The target's host name to the Wayback Machine's index (`web.archive.org`) | |
| `scan net:<range>` | Nothing | TCP connections to the scope's addresses and ports, one `HEAD /` on web ports and a TLS handshake on TLS ports; nothing to anyone else | Banners are stored in `evidence/net/` |
| `scan --verify-secrets` | Nothing more | Each found credential of a checkable kind, as a bearer token, to its own issuer only: `api.github.com`, `slack.com` or `api.stripe.com`. Never another host, and never without `allow_secret_verification` in the config or scope file | One read-only identity call per credential. The account name the issuer returns is recorded; the value and the response body are not. The report lists every host contacted |
| `spackle ad review` | Nothing | Nothing: it reads exported files only and has no network code | Account names appear in the report and script you ask for; nothing else is written |
| `spackle ad passwords` | Nothing | Nothing: it reads a hash export and an optional breached-password file, and has no network code | Hashes are compared in memory and never written. The report has counts and account names; the consent record in the state directory has the authorization and counts only |
| `spackle mailtest send` | Nothing | Up to seven fixed test messages to the scope's `mail_test_recipient` only, through the relay in `[mailtest]` (STARTTLS required unless it is on loopback); the relay login from the environment goes to the relay only | Refused under `--offline` and without the recipient typed again. The manifest in the state directory records markers and relay answers. `mailtest results` reads exported files only |
| `spackle m365 hunt` | With `--summarize` only: pseudonymized findings (check, severity, time, a title with accounts, addresses and IPs replaced by tokens) | The configured model provider | Nothing else: it reads exported files only, and writes only the report you ask for |
| `spackle recon` | Nothing | The domain to crt.sh, and DNS queries for names under it to this machine's resolver. With `--active`, DNS queries for common names and one HTTP and one HTTPS request to each name found, within the scope | The inventory is written only where you ask (`--out`) |
| `spackle exposure` | Nothing | `dmarc` reads local files only. `lookalikes --resolve` sends DNS queries for the lookalike names to this machine's resolver. `breaches --breaches` sends the domain and your API key to Have I Been Pwned | Breached account addresses are masked in the output unless you pass `--show-emails` |
| `--offline` | Only to a provider whose endpoint is loopback, or nothing if no model is configured | Loopback only, for connections Spackle itself makes | A provider that is not on loopback is refused before the run starts. The dialer refuses every non-loopback address, checked on the resolved IP, and proxies are ignored. A running target must be on loopback too. Private LAN addresses are refused |

Two points apply to every row:

- Redaction runs before every provider call, including calls to a local model.
- `--offline` governs connections made by the Spackle process. See "External tools" below for programs Spackle starts.

`spackle intel update` is the one command that downloads data for Spackle itself, and only when you run it: the full CISA Known Exploited Vulnerabilities catalog from `www.cisa.gov` and the full EPSS file from `epss.empiricalsecurity.com`. Whole files are fetched, so nothing about a target, not even a CVE id, is sent. A scan reads the downloaded copy and never makes these requests. With `--offline` the command is refused.

`spackle scan --compare-to` posts a change report to one address, and only when you configured it: `[output] notify_url_env`, in a configuration file you pass with `--config`, names an environment variable that holds the address. The request is made when the scan differs from the earlier run it is compared with. It holds the target as it was named on the command line (credentials in a URL removed), the two run ids and their start times, and for each finding that is new, fixed, changed or still open its id, title, severity, location (file and line, or URL) and status. It holds no source code, no evidence and no proof. Titles and locations are the ones the run's reports show, and a title can quote a name from the target. The address must be `https` unless it is on this machine, a redirect is not followed, and with `--offline` the request is not made. Without the setting there is no such request.

## What is sent to a model

When a model is configured, a provider receives these and nothing else:

- **System prompts.** Spackle's own instructions for each stage. They contain no target content.
- **The map summary and the leads**, to the planner: languages, frameworks, entry points and trust boundaries with their file names and line numbers, and each lead's title, location and redacted snippet.
- **Excerpts of files the model asked to read.** Investigators, the reviewer, the prover and the fixer have read-only tools: `read_file`, `list_dir`, `grep`, `find_symbol`, `find_references`, `git_log`, `git_show`, and for Go, Python, JavaScript and TypeScript `callers_of`, `callees_of`, `symbol_at` and `trace_to_sink`. They do not read inside `.git`, `.hg`, `.svn` or `.spackle`, which can hold a remote's credentials or stored runs. What a tool returns is sent back to the model. That is source code, file names, and commit messages and patches from the target's history. A model sees only the files it asks for, and only inside the target.
- **Finding text.** The reviewer, the prover, the fixer and the chain analysis are given the finding under work: its title, location, description, quoted flow and attack steps.
- **Sandbox output.** When a proof or a candidate fix fails, its output is sent back so the model can correct it.
- **For a running target: request and response excerpts.** The model is given the recorded exchanges for a finding, and the result of any follow-up request it makes through the scope-bound `http_request` tool: status, response headers and the first part of the body. Credential headers and cookie values are masked in what is stored and shown. A header value you configure for an authenticated scan (`[[scope.auth]]`) is never sent to a model: it is replaced by a marker wherever the target echoes it. The same holds for the password of an identity (`[[scope.identity]]`) and for the session cookie or token its login returns. The identity's name and its user name are not secrets: the name is given to the model so it can send a request as that identity, and a user name the target prints in a page is left as it is.
- **In debug mode: the failure.** The test output or the issue text you passed with `--issue`, and the output of the reproduction.

All target content is wrapped in a delimited envelope that marks it as data, and all of it passes through secret redaction first.

With per-stage models, each stage's prompts go to that stage's provider.

## What is always redacted

Every outbound message passes through redaction before a provider call: the system prompt, user text, tool results, and tool arguments being replayed. Tools also redact their own output before returning it. A detected secret is replaced by `[REDACTED:<rule>:<hash>]`, the name of the rule that matched and a short hash of the value. The hash is keyed with a random value that each Spackle process makes when it starts and never writes down: the same secret has the same hash within a run, so two secrets can be told apart, but a hash cannot be checked against guessed passwords, and it differs between runs.

The rules cover private key blocks, AWS access key ids and secret keys, GitHub and GitLab tokens, Slack tokens and webhooks, Stripe keys, Google API keys, Anthropic and OpenAI keys, JSON Web Tokens, passwords in URLs, `Authorization` header values, and a generic rule for high-entropy values assigned to secret-looking names. Redaction goes further than reporting: it also hides values the reporting rules skip as placeholders or plain strings, and the values the infrastructure checks report by their name (a Dockerfile `ENV` or `ARG` value, a Kubernetes `env` value, a short quoted value such as a Terraform `password`). Such a value is hidden wherever it appears in the file it was found in, and in a commit patch that touches that file; a value shaped like a generated token is hidden everywhere. Only a whole variable or template reference (`$NAME`, `${...}`, `{{ ... }}`) is left readable.

The same applies to what is stored. A secret finding records the file, the line, the rule and the short hash, never the value. Sandbox output and recorded exchanges are redacted before they are written. The values of the headers you configure for an authenticated running-target scan are replaced as exact text, wherever they appear, in both what is stored and what is sent; they are read from the environment and never written down.

Redaction works by pattern and is best-effort. A secret in a format no rule matches, or one a program prints in a changed form (encoded, split, reversed), is not detected and is not redacted.

## What is not redacted

When a model is configured, these are sent to it as they are:

- Source code excerpts from the target.
- File paths and commit messages.
- HTTP traffic from a running target, minus detected secrets and masked credential headers.

If the source itself is confidential, use a local model, run with no model, or use `--offline`.

## No telemetry and no update check

Spackle has no telemetry. It does not report usage, errors or findings to the project or to anyone else. It does not check for updates. It makes no network connection that the run does not require.

## What is stored locally

Each run writes to the state directory, `.spackle/` in the working directory unless `state_dir` says otherwise. Its directories and files, the clone of a git URL target included, are created with owner-only permissions. A few things are kept elsewhere: see [Outside the state directory](#outside-the-state-directory).

| Item | Location | Content |
| :--- | :--- | :--- |
| Ledger | `runs/<run-id>/ledger.jsonl` | The record of the run: see below |
| Findings | `runs/<run-id>/findings/<id>/` | `finding.json`, the proof under `poc/`, sandbox output under `evidence/`, `fix.patch`, `review.md` |
| Exchanges | `runs/<run-id>/evidence/exchanges/` | Every request and response sent to a running target, redacted, with stored bodies capped in size |
| Page screenshots | `runs/<run-id>/evidence/browser/` | A PNG of each page the browser crawl rendered. They show what the page showed, which can include personal data held by the target application |
| DNS answers | `runs/<run-id>/evidence/dns/` | Each query of a posture scan and the public records it returned |
| Reports | `runs/<run-id>/reports/` | Every run writes all nine formats as `report.<ext>`: terminal, Markdown, HTML, JSON, SARIF, GitLab SAST, GitHub annotations, and the brief as HTML and Markdown. A run compared with an earlier one also gets `changes.md`, `changes.html` and `changes.json` |
| Signatures | `runs/<run-id>/ledger.sig`, `runs/<run-id>/reports/*.sig` | Written only when `[output] signing_key_env` is set |
| Retests | `runs/<run-id>/retests/` | The report of each `spackle verify` of the run, as Markdown and HTML named by its time |
| Origin mark | `runs/<run-id>/origin` | An HMAC of the run id under the run key (below), so Spackle runs stored proofs only from runs this user made on this machine |
| Run summary | `runs/<run-id>/summary.json` | The target, start time, outcome and finding counts of the run, for listings |
| Password audits | `password-audits/<time>/consent.json` | Written by `spackle ad passwords`: who authorized the audit, the authorization date, the domain, when it was recorded, the export's file name, the number of accounts, and the count of each check. No account name or hash |
| Mail tests | `mailtests/<test-id>/manifest.json` | Written by `spackle mailtest send`: the recipient address, the relay, when it was sent, and and for each test message its name, marker, and whether the relay accepted it. Not the relay's credentials |
| Map cache | `cache/` | The target map, keyed by commit |
| Exploitation data | `cache/intel/` | The CISA KEV catalog (reduced to CVE id, date added and ransomware use), the EPSS scores, and when they were fetched. Written only by `spackle intel update` |
| Engagements | `engagements/<name>/` | What `spackle engagement new` was given: the client name, the contacts (often names and email addresses), dates, the authorization document's path and SHA-256 (not the document), the scope, the ids of the runs added, and the closeout. Never sent to a model or anywhere else. Delete the folder to remove it. See [engagements.md](engagements.md) |
| Write-up library | `library/`, `engagements/<name>/library/` | The finding write-ups you wrote |
| Clones | `clones/<run-id>/` | The shallow clone of a git URL target |
| Fix worktrees | `worktrees/<run-id>/` | The checkout that holds the fix branch |
| Staged exports | `staged/<run-id>/` | The staged files a `--staged` scan reads, removed when the scan ends |

### Outside the state directory

Deleting the state directory does not remove these. The user configuration directory is `%AppData%` on Windows, `~/Library/Application Support` on macOS, and `$XDG_CONFIG_HOME` or `~/.config` on Linux. The user cache directory is `%LocalAppData%` on Windows, `~/Library/Caches` on macOS, and `$XDG_CACHE_HOME` or `~/.cache` on Linux.

| Item | Location | Content | Removing it |
| :--- | :--- | :--- | :--- |
| Run key | `spackle/run-key` in the user configuration directory | A random key, created on the first run, that signs each run's origin mark | Delete the file. Spackle makes a new one, and `spackle verify` then refuses the runs made with the old key |
| Sandbox staging | `spackle/sandbox-stage/` in the user cache directory, or the system temp directory when that cannot be used | While a sandbox run lasts: copies of the target's source, the proof and patched files, the manifests of a dependency install, and the egress proxy's configuration | Each run's folder is removed when the run ends. A run that is killed can leave one behind; delete the folder |
| Parser cache | `spackle/wazero/` in the user cache directory | Machine code compiled from Spackle's own tree-sitter parsers. Nothing of the target | Delete the folder. The next run compiles it again |
| Dependency volumes | Container volumes named `spackle-deps-<hash>`, with `--install-deps` only | The target's declared third-party packages, kept between scans | `docker volume ls --filter label=spackle.purpose=dependencies`, then `docker volume rm` (or `podman`) |
| Go build cache volumes | Container volumes named `spackle-gocache-<hash>`, made before the first Go run in a sandbox image unless `[sandbox] go_cache = false` | The image's compiled Go standard library. Nothing of the target | `docker volume ls --filter label=spackle.purpose=go-build-cache`, then `docker volume rm` |
| Temporary folders | `spackle-*` folders in the system temp directory | The browser profile of a crawl, which holds the target's cookies while it runs, the working folders of external scanners and chart rendering, a commit exported by `spackle debug`, the body of a pull request | Removed when the step ends. A process that is killed can leave one behind |

### What the ledger stores

- The run's start and end: target, commit, mode, provider and model names, the authorized scope and how it was given, the sandbox profile.
- The map summary, each seeder's status, and every lead with its redacted snippet.
- Every planned investigation.
- For each model call: the stage, the provider, the model, token counts, cost, and an error message if the call failed.
- For each tool call: the stage, the tool, its arguments (redacted and cut to 500 characters), whether it failed, and the size of the result.
- For each sandbox run: the purpose, image, command, exit code, isolation profile, and a pointer to the output file.
- For each HTTP exchange: the method, URL, status, and a pointer to the stored exchange.
- Every finding in full, every verdict, every rejected draft with its reason, and what was skipped under a budget cap.

### What the ledger does not store

- **Prompts and completions.** A model call is recorded as accounting only. The text sent to and received from a model is not written anywhere.
- **Tool results.** Only their size is recorded.
- **API keys.** They are read from the environment at the moment a provider is built and are never written.
- **Secret values.** Only the rule, the location and a short hash.

Findings do quote source lines, and evidence files hold sandbox output and captured traffic. Treat the state directory as sensitive. It describes weaknesses in your system and contains working proofs of concept. Spackle writes a `.gitignore` holding `*` into the state directory when it is named `.spackle` or holds nothing but Spackle's files, so git does not pick it up; for a `state_dir` that is a folder of your own, add it to `.gitignore` yourself. Do not commit or share it without review. Remove real hostnames and unredacted reports before attaching anything to a public issue.

Spackle does not upload this folder anywhere. With `--pr`, it pushes the fix branch to the repository's `origin` remote and opens a draft pull request whose body lists the fixed findings: their ids, titles, locations and severities.

## External tools

Spackle can use programs that are separate from it. They run locally with your privileges and have their own network behavior. Spackle cannot control what another program does once it runs, so in `--offline` mode it does not start the ones that need the network: Semgrep, osv-scanner, Trivy, Checkov and nuclei are skipped and listed as skipped in the report (Semgrep still runs when `[scan.semgrep] config` names only rule paths on disk), a git URL target is refused instead of cloned, a sandbox image that is not already on the machine is not pulled (the proof is reported as not run), and a scan that would open a pull request (`--pr`) is refused, since that pushes a branch and calls the GitHub CLI. gitleaks and hadolint work on local files and still run, and so does the rendering of Helm charts and Kustomize overlays, which never fetches anything (see [ARCHITECTURE.md](ARCHITECTURE.md)).

- **The desktop app's WebView2.** The desktop app (`spackle-desktop`, a preview) draws its window with Microsoft's WebView2, which has network activity of its own. The app starts it with Chromium's switches against background networking, component updates and pings, and loads nothing from the network. The WebView2 browser process still connects to Microsoft's services through Windows, as the Edge browser does; the app sends nothing of a run through it. See [ARCHITECTURE.md](ARCHITECTURE.md#dependencies).
- **External scanners.** Semgrep, gitleaks, osv-scanner, Trivy, hadolint and Checkov run when they are on your `PATH`, and nuclei on a running-target scan. Some of them fetch rules or vulnerability databases themselves: Spackle runs Semgrep with `--config p/default` (or the packs and rule paths in `[scan.semgrep] config`) and `--metrics off`, so Semgrep downloads the `p/default` rule set from the Semgrep registry and sends no metrics about the scanned project (Semgrep's `--config auto` is not used: it needs metrics turned on). osv-scanner and Trivy look up vulnerability data. Checkov runs with `--skip-download`, so it fetches no policies from Prisma Cloud, and sends nothing there without an API key; offline mode skips it anyway. nuclei runs only on a running-target scan, against the approved target URL; Spackle passes it no update check and no out-of-band server, so it contacts only the target, and offline mode does not start it. When govulncheck is on `PATH` and the scan found known-vulnerable Go dependencies, Spackle runs it to check whether the vulnerable code is called; it downloads the Go vulnerability database from vuln.go.dev and may download modules through your Go proxy, and offline mode does not run it. Check each scanner's own documentation for what it downloads and what it reports.
- **A browser.** A scan of a running target starts the Chrome, Chromium or Edge installed on this machine when `[crawl] browser` finds one, headless and with a new profile that is deleted afterwards. The browser makes no request of its own: every request its pages make is sent by Spackle to the authorized scope, or blocked, and its background services (updates, sync, safe browsing, metrics) are off. Screenshots of the rendered pages are stored in the run folder.
- **Container images.** The sandbox uses the `golang`, `python` and `node` images named in config. An image that is not present locally is pulled on first use, which contacts the container registry. `spackle doctor` reports which images are present.
- **Dependency installs.** With `--install-deps` or `[sandbox] install_dependencies`, the target's package manager downloads the packages its manifests name from the package registries (`pypi.org` and `files.pythonhosted.org`, `registry.npmjs.org`, `proxy.golang.org` and `sum.golang.org` by default), through a proxy container that reaches only those hosts. The registries see which packages and versions the target uses. Off by default and refused by `--offline`.
- **Git.** A git URL target is cloned from its remote. `--pr` pushes a branch.
- **The GitHub CLI.** `--pr` calls `gh` to open the pull request.
- **Claude Code.** With `--provider claude-code`, every model call runs the `claude` program once. It sends the prompt to Anthropic with your Claude Code login. Spackle starts it with no tools (`--tools ""`), no MCP servers, no settings files, no CLAUDE.md, skills, plugins or hooks, and no saved session, in an empty temporary directory that is removed afterwards. The prompts hold target content, which is untrusted; with its tools off, Claude Code can only answer, and Spackle runs the tools the answer asks for under its own checks. See [config.md](config.md#claude-code).

For a run with no outside traffic: use `--offline`, scan a local directory, and pull the sandbox images in advance so proofs can still run.
