# Contributing to Spackle

Thanks for helping. Bug reports, detection accuracy reports, new rules, and documentation fixes are all welcome.

By taking part you agree to follow the [Code of Conduct](CODE_OF_CONDUCT.md). Security problems go through a private report, described in [SECURITY.md](SECURITY.md), and not through a public issue.

[ROADMAP.md](ROADMAP.md) lists the milestones and what is planned after v0.1.0. [CHANGELOG.md](CHANGELOG.md) records what has landed.

## The one rule

Every change is reviewed against one rule:

> Spackle is for systems the operator owns or has written permission to test.

In practice, a contribution will not be merged if it does any of the following, however useful it is otherwise:

- Weakens the scope gate, or adds a path to a live request that does not pass through it.
- Adds a listener.
- Sends unredacted content to a model provider.
- Copies code or prompts from ARTEX. ARTEX is licensed AGPL-3.0 and Spackle is a clean room project under Apache-2.0. If you have read ARTEX source closely, say so in the pull request.

## Set up

You need Go 1.26 or newer and git. `go.mod` names a current 1.26 patch release, so an older 1.26 toolchain downloads that release by itself the first time you build. Docker or Podman is optional and is needed only for the sandbox tests, which skip with a clear message when no runtime is present.

On Windows, in PowerShell:

```powershell
git clone https://github.com/TMHSDigital/Spackle
cd Spackle
.\make.ps1 build
```

On Linux and macOS:

```shell
git clone https://github.com/TMHSDigital/Spackle
cd Spackle
make build
```

Both entry points take the same targets. Use `.\make.ps1 <target>` on Windows and `make <target>` elsewhere.

| Target | What it does |
|---|---|
| `build` | Builds the `spackle` binary (`spackle.exe` on Windows) with `CGO_ENABLED=0` |
| `test` | Runs the unit tests in shuffled order |
| `test-short` | Runs the tests without the ones that start containers, the full benchmark corpus run and the installed-scanner checks |
| `test-race` | Runs the unit tests with the race detector. Needs cgo and a C compiler |
| `lint` | Runs `go vet` and `golangci-lint` |
| `fmt` | Runs `gofmt -s` over `cmd`, `internal` and `tools` |
| `tidy` | Runs `go mod tidy` |
| `bench` | Builds, then runs the benchmark corpus and writes a results file |
| `demo-check` | Checks that the demo picture and the worked example in `docs/findings.md` match what the code prints (CI runs it) |
| `demo-assets` | Regenerates them from a scan of `examples/demo-app` (needs Python). Read the diff afterwards |
| `clean` | Removes build output |
| `all` | `lint`, `test`, then `build` |
| `ci` | What CI checks that needs no other machine: `go mod verify` and `tidy -diff`, `gofmt -s`, `lint`, `test-race` and `demo-check` |
| `help` | Lists the targets |

`lint` needs [golangci-lint](https://golangci-lint.run) v2 on your `PATH`. The linter must be built with a Go version at least as new as the one you are using: a binary built with an older Go refuses to load code that targets a newer one. If you see that error, rebuild it with your current toolchain (`go install github.com/golangci/golangci-lint/v2/cmd/golangci-lint@<version>`). The linter version is declared once, in `.github/tool-versions.env`: CI and the dev container in `.devcontainer/` both read it, so they install the same one.

## Check your change

Run these three commands before you open a pull request:

```shell
make lint
make test
make build
```

On Windows:

```powershell
.\make.ps1 lint
.\make.ps1 test
.\make.ps1 build
```

CI runs on Linux, macOS, and Windows with no API key. The macOS and Windows runners have no container runtime and the Linux runners have Docker, so tests must pass both with and without one. Use the fake provider in `internal/llm` for anything that would otherwise call a model.

While you work, two faster forms help. `make test-short` (`.\make.ps1 test-short`) leaves out the tests that start containers, the full benchmark corpus run and the installed-scanner checks. To run one test: `go test -run TestName ./internal/<package>`.

`make ci` (`.\make.ps1 ci` on Windows) runs the checks below that need no other machine, all but the coverage floors: run it before you push. CI checks more than the three commands above, so a change that passes them can still fail there:

- The tests run with the race detector on all three systems. `make test` does not use it. Run `make test-race` (it needs cgo and a C compiler) before you push a change that touches goroutines or shared state.
- The fuzz targets (`func Fuzz...` in `internal/authz`, `redact`, `diffx`, `agent`, `seed`, `syntax`, and the readers of untrusted files in `docmeta`, `exposure`, `dast`, `m365` and `ad`) run on their seed inputs as ordinary tests. The weekly `fuzz` workflow fuzzes each for five minutes. To fuzz one yourself: `go test -run='^$' -fuzz='^FuzzApply$' -fuzztime=1m ./internal/redact`. A failing input is written under the package's `testdata/fuzz/`; commit it with the fix and it stays a regression test.
- `go mod verify` and `go mod tidy -diff` must be clean. Run `make tidy` after you change imports.
- `gofmt -s` must have nothing to change (`make fmt`), and the linters run on Linux only.
- `go run ./tools/demoassets -check` (`make demo-check`) must pass: a change to what a scan or a report prints needs `make demo-assets`.
- One Linux job also measures statement coverage, writes the figure to the job summary, and fails when the total falls below the floor set by `COVERAGE_FLOOR` in `.github/workflows/ci.yml`. The floor sits 2 points under the total measured when it was last set; raise it when coverage rises.
- A separate Linux job runs the sandbox integration tests with Docker and the browser integration tests with the runner's Chrome, with `SPACKLE_REQUIRE_RUNTIME=1` so that it cannot pass by skipping. Without that variable these tests skip when no runtime or no browser is present, and in `-short` mode; with it they run even under `-short`, and a missing runtime or browser fails them. The job's log names the browser and its version. To run them the way CI does:

```shell
SPACKLE_REQUIRE_RUNTIME=1 go test -shuffle=on -run Integration ./...
```

```powershell
$env:SPACKLE_REQUIRE_RUNTIME = '1'; go test -shuffle=on -run Integration ./...
```

The adapters for the external scanners (semgrep, gitleaks, osv-scanner, trivy, hadolint, checkov) are tested against samples of each tool's output on every push. A separate workflow, `scanners`, runs once a week and on a pull request that touches the adapters: it installs pinned releases of the six scanners (Checkov from its pinned PyPI wheel) and runs the adapters against them with `SPACKLE_REQUIRE_SCANNERS=1`, so that a missing scanner or a failed run fails the test instead of skipping it. With the scanners on your `PATH`, the same check is `SPACKLE_REQUIRE_SCANNERS=1 go test -run TestExternalScannersInstalled ./internal/seed`. With `SPACKLE_SCANNER_OUTPUT_DIR` set to a directory, that test also saves each scanner's raw report there (`<name>.json`, with its version, target root and arguments in `<name>.txt`); the workflow uploads them as the `scanner-output` artifact. Reports saved this way are kept under `internal/seed/testdata/real/` and fed to the parsers on every push; its `README.md` says how to refresh them.

The report renderers are tested against golden files. When you change report output on purpose, update them and read the diff:

```shell
go test ./internal/report -update
```

## How the code is laid out

`cmd/spackle/main.go` only calls `cli.Main`. Everything else lives under `internal/`.

| Package | Responsibility |
|---|---|
| `ad` | Active Directory review from exported BloodHound CE JSON or ldifde LDIF: account and delegation checks, attack paths to Domain Admins, scores, and a -WhatIf remediation script; no network code |
| `agent` | The model-driven stages (planner, investigator, endpoint assessment, reviewer, chain analysis, prover, fixer, debugger), the shared tool loop, draft validation and the prompts. `agent/tools` is the allowlisted read-only tool registry |
| `authz` | The authorized-scope gate for running targets: scope file parsing, host, port, path and method matching, the typed confirmation |
| `bench` | The benchmark corpus loader, runner, scoring and results files |
| `browser` | Finds a local Chrome, Chromium or Edge and drives it headless over the DevTools protocol (a small WebSocket client, no dependency) for the running-target crawler |
| `budget` | Hard caps on tokens, cost, wall time and sandbox runs, plus stagnation detection |
| `cli` | Subcommand dispatch, flags, exit codes, help with the authorized-use notice |
| `config` | `spackle.toml` loading over defaults, validation, per-stage model resolution |
| `dast` | The scope-bound HTTP client, crawl, baseline probe, exchange capture, and the `http_request` tool |
| `controls` | Maps every finding class to the CISA CPGs, the CIS Controls and NIST CSF 2.0, holds the questionnaire, and builds the CPG scorecard |
| `diffx` | Unified diffs computed from old and new file content |
| `docmeta` | Reads the metadata of PDF and Office Open XML documents in Go: authors, software, internal paths, hosts and email addresses, with masking for names |
| `engagement` | One client checkup: the authorization and scope of several runs, the check that a scan stays inside it, the merged report and the library of finding write-ups |
| `engine` | The pipeline for one run: scan, running-target scan, prove and fix, verify, debug. Writes the ledger, the evidence folders and the reports |
| `envelope` | Wraps untrusted content in nonce-delimited data blocks and neutralizes delimiter forgery |
| `exposure` | Domain exposure: DMARC aggregate report analysis, deterministic lookalike domains, and the breach lookup that is sent only with a flag and a key |
| `finding` | The finding schema, validation, CVSS 4.0 scoring, class defaults, dedup, and ranking |
| `intel` | The exploitation data cache: downloads the CISA KEV catalog and the EPSS scores for `spackle intel update`, and looks up a run's CVEs in it |
| `gitx` | Git through its command line with hooks disabled: commit lookup, clone, worktree, commit, archive, draft pull request |
| `lang` | The table of languages with proof and fix support: the programs a proof may start, the default sandbox image, the compile check and the single-test command |
| `ledger` | The append-only, hash-chained `ledger.jsonl` writer and reader, the check of the chain and the evidence hashes, and the event payload types |
| `llm` | The provider interface and its implementations (Anthropic, OpenAI-compatible, Ollama, Claude Code through the local `claude` CLI, a scripted fake), pricing, the redacting wrapper, the offline guard |
| `m365` | Microsoft 365 takeover hunt from exported audit, sign-in, inbox rule and mailbox exports: deterministic checks, timeline, containment, and an optional summary from pseudonymized findings; no network or model code |
| `mailtest` | Mail filter test: the fixed set of harmless test messages (spoof, display-name mismatch, lookalike, EICAR plain and zipped, Safe Browsing test links), sent through the operator's relay with net/smtp to the one recipient in scope, and results judged from exported messages by marker |
| `mapper` | The target map, built with no model: languages, frameworks, entry points, trust boundaries, test command |
| `mcp` | The stdio MCP server |
| `netscan` | Network scans: TCP connect within an authz.NetGrant, banners and handshakes, service and version identification, exposures, and matching against an operator's vulnerability feed |
| `policy` | Tests only: repository-wide invariants such as no listener anywhere in the module |
| `posture` | The outside of a domain: email authentication records, the website's transport security and its administration pages, each DNS query checked against the scope's domains |
| `pwaudit` | Password audit from an impacket or DSInternals hash export: empty, shared, breached (sorted HIBP file searched in place), weak and name-equal passwords and LM hashes, as counts and names; MD4 for NT hashes; consent record required |
| `recon` | The inventory of a domain's internet-facing names from Certificate Transparency and DNS, with brute force and web probes only when the scope allows them; adding chosen hosts to a scope file |
| `redact` | Secret detection and redaction, used by seeders, tools, evidence writers and the provider wrapper |
| `report` | Loads a run from its ledger and renders terminal, Markdown, HTML, JSON, SARIF 2.1.0, a GitLab SAST report, GitHub Actions annotations, and the brief as HTML and Markdown |
| `sandbox` | Runs untrusted code in a locked-down container through the `docker` or `podman` command line |
| `schematest` | Checks JSON against the schemas in `docs/schema`; used only by tests, so the CLI's `--json` output and the MCP tools' results are checked against the same files |
| `secretcheck` | What a found secret is, from its format, and the opt-in read-only identity calls to GitHub, Slack and Stripe at fixed hosts (live, revoked or unknown) |
| `seed` | Lead producers: built-in rules for code, secrets, Dockerfile, Kubernetes, Terraform, and CI workflows, and external scanner adapters |
| `sshsig` | Signs reports and the ledger in the SSH signature format with an OpenSSH ed25519 key, so `ssh-keygen -Y verify` checks them |
| `syntax` | The parsed view of the target's code: definitions, references, functions with a def-use IR, a call graph by name and the walk to known sinks, for the navigation tools, the mapper and the seed rules |
| `target` | Classifies a target as a local path, git URL, or running URL |
| `textx` | The one rune-safe helper that clips a string before it goes into a ledger event, a prompt or an error message |
| `version` | Build metadata set by the linker |
| `walk` | The safe file listing and path resolution every stage uses to read the target |

[docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) describes how the packages fit together. The design document is in `docs/superpowers/specs/`.

## Output shown in the docs

Four places show real output of a scan of the demo application in `examples/demo-app`, and none of them is typed by hand:

| Place | What it shows |
| :--- | :--- |
| `docs/assets/demo.svg` | The terminal picture of a deterministic scan |
| `docs/findings.md`, the `finding-json` region | One finding of that scan, as `finding.json` |
| `README.md`, the `finding` region | One finding of a running-target scan |
| `docs/index.html`, the `finding` region | The same finding, laid out as the site's first screen |

One command regenerates all four. It needs Python, because it starts the demo application's api service (`examples/demo-app/api`) on `127.0.0.1:8081` for the length of one scan and stops it again. The deterministic scan covers all three services of the demo and their deployment files. The application is vulnerable on purpose, so run this on a machine you work on, not on a shared one:

```shell
make demo-assets
```

```powershell
.\make.ps1 demo-assets
```

Read the diff before you commit it. A change you cannot explain is a bug. The text around the regions (the sentence that introduces the finding, the four-row table in the README) is written by hand; the command tells you when it still names an old finding id.

CI runs `make demo-check`, which covers the first two rows: a change that alters the ids or the counts of the deterministic scan fails the lint job until the files are regenerated. That scan runs with an empty `PATH`, so installed scanners add nothing and the result is the same on every machine. The running-target finding is not checked in CI, because its proof reads a system file and that file depends on the operating system. It is checked before a release instead (see the list below), on the kind of machine it was last generated on.

### The recording and the report screenshot

`docs/assets/demo-scan.svg`, the animated terminal at the top of the README and on the site, is rendered by `tools/demorec` from `docs/assets/demo-scan.cast`, which holds every line two commands printed with the time each one appeared. The cast comes from a real agentic run, so it is not regenerated in CI. To reshoot it, scan a copy of `examples/demo-app` in a git repository of its own (the fixer commits accepted fixes to a branch of the scanned repository), with a model and Docker:

```shell
go run ./tools/demorec record -cast demo-scan.cast -show "spackle scan ./examples/demo-app --config demo.toml --yes" -- spackle scan ./examples/demo-app --config demo.toml --yes
go run ./tools/demorec record -cast demo-scan.cast -append -show "spackle report latest --finding <id>" -- spackle report latest --finding <id>
go run ./tools/demorec render -cast demo-scan.cast -out docs/assets/demo-scan.svg -max-idle 0.7 -title "..." -keep "Run summary|Counts:|Findings summary|Usage|Patches available|Summary:;[CRITICAL|Exploitation scenario|Proof of concept|Remediation|Summary:"
```

`-keep` names, per command, the report blocks the picture shows; every other stretch of the report becomes one line that says how many lines were left out. Waits longer than `-max-idle` seconds are shortened, so an hour's run plays in about a minute. Search the cast for local paths and personal details before you commit it. `docs/assets/report-finding.webp` is a screenshot of the same run's HTML report (`spackle report latest --format html`) at the finding the recording shows. Update the captions in `README.md` and `docs/index.html` with the run's real numbers and the version the recording prints.

## The desktop app

`cmd/spackle-desktop` is the desktop app (a preview; see #254). It is a Go module of its own, so commands run at the repository root do not build or test it. Windows is the tested platform; it needs the WebView2 runtime, which Windows 11 includes. Work in its directory:

```sh
cd cmd/spackle-desktop
go vet ./...
CGO_ENABLED=0 go build -tags production -trimpath -ldflags "-H windowsgui" -o spackle-desktop.exe .
go test -count=1 ./...
```

The tests build the app, start it with its window hidden (`SPACKLE_DESKTOP_HIDDEN=1`, which also makes it print a line when the page reads the runs), and fail if the app or a WebView2 process under it has a listening socket; the service tests run real offline scans in a temporary folder. The app works in a folder, as the CLI does in its working directory: it starts in the directory it was launched from, and "Change folder" picks another.

The services in the Go files reach the core through `cli.MainContext`, the CLI's own entry point, with `--json`, so every screen has the command line's validation, scope gate, budget and consent checks. A service names its command and passes the screen's values only as values of fixed flags; a run is named by an id the runs directory lists, never by a path. The screens are plain HTML, CSS and JavaScript modules in `frontend/`, with no build step; they call the services through `/wails/runtime.js` and set every value from a run as text. To look at a screen without opening the app's window, serve a copy of `frontend/` with a stub for `/wails/runtime.js` and capture it with headless Chrome.

## Preview the site

The project site is `docs/index.html`, `docs/404.html`, `docs/assets/` and the documents in `docs/*.md` (not `docs/superpowers/`), which `tools/sitedocs` renders as pages that share the home page's header, footer and `docs/assets/site.css`. The pages workflow assembles it in `_site/` when one of those files changes on `main`. To see it before you push, assemble it the same way and open `_site/index.html` in a browser:

```shell
mkdir -p _site && cp -r docs/index.html docs/404.html docs/assets _site/
go run ./tools/sitedocs -out _site
```

```powershell
New-Item -ItemType Directory -Force _site
Copy-Item -Recurse -Force docs/index.html, docs/404.html, docs/assets _site/
go run ./tools/sitedocs -out _site
```

The site loads no fonts and no pictures for its look: `docs/assets/site.css` holds the colors for light and dark, and terminal output keeps the palette Spackle prints with. The transcript the home page opens with is not typed by hand: `go run ./tools/demoassets` pastes it into the `transcript` region of `docs/index.html` from the same scan as `docs/assets/demo.svg`, and CI fails when it is stale. The numbered notes beside it are hand-written; if the first lines of the scan change, read them again.

The README's header, steps and divider pictures in `docs/assets/readme/` and the favicon and social card sources in `docs/assets/brand/` are hand-kept SVGs in the site's greyscale palette; edit them as text. The PNGs next to them are rendered from those SVGs with headless Chrome, for example `chrome --headless=new --window-size=1280,640 --screenshot=docs/assets/brand/social-preview.png docs/assets/brand/social-preview.svg`; the favicon PNGs are the SVG at 180 and 32 pixels. `social-preview.png` is also the repository's social preview, which only an owner can upload, in the repository's Settings. The pictures in `docs/assets/wall/` (the plaster look the site had before) are no longer used by the site or the README; `tools/sitewall/render.py` still renders them.

`go test ./tools/sitedocs` renders the real documents and fails on a link inside the site that leads nowhere, an anchor no page has, or a link to a repository file that does not exist. Run it when you change a document's headings or links. A link from one document to another (`config.md#scope`) becomes a link to its page; a link to any other file in the repository goes to that file on GitHub.

## Cutting a release

A release is a `v*` tag on `main`. The release workflow first runs the whole `ci` workflow on the tagged commit (every OS and Go version, lint and the sandbox integration), and builds nothing unless it passes; then it builds and signs the archives and the container image, and creates the GitHub release. Before you tag:

- [ ] `make lint`, `make test` and `make build` pass on `main`, and CI is green.
- [ ] In `CHANGELOG.md`, the "Unreleased" entries are moved under a heading for the new version with today's date, and "Unreleased" is left empty.
- [ ] `ROADMAP.md` "Status" names the new version and its date.
- [ ] `CITATION.cff` has the new `version` and its `date-released`. `go test ./tools/readme` fails until they match the newest release heading in `CHANGELOG.md`.
- [ ] `SECURITY.md` "Supported versions" is still true for the new release.
- [ ] The version examples in `README.md`, `docs/ci.md` and `docs/index.html` (`TMHSDigital/Spackle@vX.Y.Z`, `version: vX.Y.Z`, `rev: vX.Y.Z`) name the new version. `go test ./tools/readme` fails until they match the newest release heading in `CHANGELOG.md`, so update them in the same commit that adds that heading.
- [ ] The `go` directive in `go.mod` names a current patch release of the oldest supported Go line.
- [ ] If the scan output changed since the recording was made, reshoot `docs/assets/demo-scan.cast` and `docs/assets/report-finding.webp` as described in [The recording and the report screenshot](#the-recording-and-the-report-screenshot), with the release build. Either way, the captions in `README.md` and `docs/index.html` name the version the recording prints.
- [ ] `go run ./tools/demoassets -live -check` passes, so the finding in `README.md` and on the site is what this version prints. If it does not, run `make demo-assets` and commit the result.

After the release workflow has finished, run the `action` workflow by hand (`gh workflow run action.yml`). Its "install the latest release" job installs the new release through the GitHub Action on Linux, macOS and Windows, as a consumer's workflow does: it fails when the archive name, the checksum file or the build provenance of the release is not what `action.yml` expects. The job also runs once a week. `go test ./tools/readme` keeps the archive name in `.goreleaser.yaml` and in `action.yml` the same.

## Benchmark

`make bench` (or `.\make.ps1 bench`) runs the corpus under `bench/corpus/` and writes a results file under `bench/results/`.

- A number appears in the README or the docs only if it comes from a committed results file.
- Never edit a results file by hand. If a number is wrong, fix the cause and run the benchmark again.
- The fixtures under `bench/corpus/` and `examples/demo-app/` are vulnerable on purpose. Do not fix them.

## Sign your commits (DCO)

Every commit needs a sign-off line. Add it with `-s`:

```shell
git commit -s -m "fix(redact): catch keys split across lines"
```

That appends `Signed-off-by: Your Name <you@example.com>` to the message. By signing off you certify the [Developer Certificate of Origin 1.1](https://developercertificate.org). In short, you state that:

- You wrote the contribution, or you have the right to submit it under the project's open source license.
- If it builds on someone else's work, that work came under a compatible open source license and you may submit it with your changes.
- If someone else gave it to you, they certified one of the points above and you have not changed it.
- You understand the contribution and your sign-off are public and kept with the project indefinitely.

The full text at the link above is what you are agreeing to. The summary here does not replace it.

## Pull requests

- Branch from `main` and keep each pull request to one change.
- Use [Conventional Commits](https://www.conventionalcommits.org) for commit messages and the pull request title: `feat(seed): ...`, `fix(authz): ...`, `docs: ...`.
- Add a line to `CHANGELOG.md` under "Unreleased" when users will notice the change.
- Add or update tests. Write the test first where you can.
- A new dependency needs a reason, recorded in `docs/ARCHITECTURE.md`. The standard library is the default.
- Match the prose style of the docs: plain sentences, no emojis, no em dashes.

## Reporting bugs and false positives

- For a crash, a wrong exit code, or broken output, use the [bug report form](https://github.com/TMHSDigital/Spackle/issues/new?template=bug_report.yml).
- For a false positive, a false negative, a wrong severity, or a wrong fix, use the [detection accuracy form](https://github.com/TMHSDigital/Spackle/issues/new?template=detection_accuracy.yml). A minimal snippet that reproduces the result is the most useful thing to attach.

Do not paste secrets, real target hostnames, or unredacted reports into an issue.
