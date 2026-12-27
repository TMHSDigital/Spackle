<div align="center">

<p><img src="docs/assets/readme/header.svg" alt="spackle: Finds the cracks. Proves they are real. Patches them. A finding line with its severity and the three confidence labels: demonstrated, high and plausible." width="100%"/></p>

<p><strong>Agentic security and debugging that finds real flaws, proves them, explains how they would be exploited, and fixes them.</strong></p>

[![CI](https://img.shields.io/github/actions/workflow/status/TMHSDigital/Spackle/ci.yml?style=flat&labelColor=2C2E31&branch=main&label=ci)](https://github.com/TMHSDigital/Spackle/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/TMHSDigital/Spackle?style=flat&labelColor=2C2E31&label=release&color=6B6E73)](https://github.com/TMHSDigital/Spackle/releases)
[![Go Reference](https://img.shields.io/github/go-mod/go-version/TMHSDigital/Spackle?style=flat&labelColor=2C2E31&label=go&color=6B6E73&logo=go&logoColor=EDEDEC)](https://pkg.go.dev/github.com/TMHSDigital/spackle)
[![OpenSSF Scorecard](https://img.shields.io/ossf-scorecard/github.com/TMHSDigital/Spackle?style=flat&labelColor=2C2E31&label=scorecard)](https://scorecard.dev/viewer/?uri=github.com/TMHSDigital/Spackle)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-6B6E73?style=flat&labelColor=2C2E31)](LICENSE)

**[Website](https://tmhsdigital.github.io/Spackle/)** · [Quick start](#quick-start) · [How it works](#how-it-works) · [Findings](#anatomy-of-a-finding) · [Running targets](#running-target-mode) · [CI and pre-commit](#ci-and-pre-commit) · [MCP](#mcp) · [Configuration](#configuration) · [Changelog](CHANGELOG.md)

<br>

<img src="docs/assets/demo-scan.svg" alt="A terminal recording: spackle scans the bundled three-service demo app with the model run through Claude Code. It investigates 30 leads, runs proofs of concept in a Docker sandbox and writes fixes, then prints 25 findings, 20 of them demonstrated. spackle report then shows one finding in full: an OS command injection in the api's admin area, reachable through an SSRF in the files service, with its proof of concept and its patch." width="856"/>

<sub>Real output of a development build of <code>main</code> made after v0.3.0 (it prints <code>v0.3.0-3-ge603b0d</code>), shortened in time and with long stretches of the report left out where marked: <code>spackle scan ./examples/demo-app</code> with the model run through Claude Code (opus) and Docker as the sandbox, then <code>spackle report latest --finding SPK-77235A3F</code>. Four investigations at a time, 278 model calls in 16 minutes, found 25 findings; 20 were demonstrated by a proof of concept in the sandbox, 14 have a patch Spackle wrote and checked, and the reviewer dismissed 3.</sub>

<img src="docs/assets/report-finding.webp" alt="The HTML report of the same run, open at finding SPK-77235A3F: critical 9.5, confidence demonstrated, status patch-available, CWE-78, with the reasoning behind its CVSS 4.0 score naming the unauthenticated preview fetcher in the files service as the way in." width="720"/>

<sub>The same finding in the HTML report of that run (<code>spackle report latest --format html</code>).</sub>

</div>

Point it at your own code, your own running application, or your own infrastructure files. It reports what is wrong, shows the evidence, says how sure it is, and hands you a checked patch. Built for developers, AppSec engineers and small security teams testing systems they own or are authorized to test.

> [!IMPORTANT]
> **Authorized use only.** Point Spackle at systems you own or have explicit written permission to test. Testing someone else's system without consent is not security work and may be a crime. You are responsible for complying with the laws that apply to you.

<img src="docs/assets/readme/divider.svg" alt="" width="100%"/>

## One finding, start to finish

<p align="center"><img src="docs/assets/readme/steps.svg" alt="Find it. Prove it. Explain it. Fix it." width="600"/></p>

This is `SPK-8253B6AF`, real output from a running-target scan of the bundled demo app on localhost with no model configured. [The same finding in full](#anatomy-of-a-finding) is further down.

| Step | What Spackle reported |
| :--- | :--- |
| **Find it** | `[HIGH 8.7]` Path traversal in parameter name of /file. `GET /file (parameter name)`, CWE-22. |
| **Prove it** | Confidence `demonstrated`. GET /file with name set to `..\..\..\..\..\..\windows\win.ini` returned status 200 with the content of a system file. The exchange is stored in `evidence/exchanges/X-0021.json`. |
| **Explain it** | The parameter is used as a file path without being confined to the intended directory, so any file the server process can read can be downloaded. Chains into credential theft from configuration files and key material. |
| **Fix it** | Resolve the requested name against a fixed base directory and refuse any result outside it. Verification: unverified, because this run had no model and wrote no patch. With a model and a container runtime, this row is a patch that was checked in the sandbox. |

## Quick start

Spackle is one static binary. The first run below needs no model, no key and no container runtime. Scans of a git repository need git 2.26 or later, and git 2.45 or later for a partial clone (`git clone --filter=...`); `spackle doctor` checks the installed git.

<details open>
<summary><strong>Windows (PowerShell)</strong></summary>

<br>

```powershell
go install github.com/TMHSDigital/spackle/cmd/spackle@latest
git clone https://github.com/TMHSDigital/Spackle.git
cd Spackle
spackle scan .\examples\demo-app
```

</details>

<details>
<summary><strong>Linux and macOS</strong></summary>

<br>

```sh
go install github.com/TMHSDigital/spackle/cmd/spackle@latest
git clone https://github.com/TMHSDigital/Spackle.git
cd Spackle
spackle scan ./examples/demo-app
```

</details>

<details>
<summary><strong>Release archive</strong></summary>

<br>

Download an archive for your platform from [Releases](https://github.com/TMHSDigital/Spackle/releases). Each release has signed checksums, an SBOM and build provenance. A container image is published at `ghcr.io/tmhsdigital/spackle`, signed and with provenance; it holds only the binary, so use the archive for scans that run proofs in a sandbox. A `-ci` tag adds a shell and git for use as a CI job image ([docs/ci.md](docs/ci.md#the-ci-job-image)). [SECURITY.md](SECURITY.md#verify-a-release) shows how to verify an archive on Linux, macOS or Windows, and the image.

</details>

<details>
<summary><strong>Shell completion</strong></summary>

<br>

`spackle completion <shell>` prints a completion script for commands, subcommands, flags, the fixed values of flags such as `--fail-on` and `--format`, and run ids. Load it in the current session, or put the line in the shell's startup file:

```sh
source <(spackle completion bash)        # bash
source <(spackle completion zsh)         # zsh
spackle completion fish | source         # fish
```

```powershell
spackle completion powershell | Out-String | Invoke-Expression
```

</details>

<img src="docs/assets/demo.svg" alt="spackle in a terminal: a scan of the bundled demo app lists findings with their severity and confidence, then prints a one-line summary." width="860"/>

That scan is deterministic: built-in rules plus any scanners you have installed. Every finding it prints is labelled `plausible`, because nothing has confirmed it yet. To have Spackle investigate, prove and fix, give it a model and a container runtime:

```sh
spackle doctor                     # what is installed, what is missing
export ANTHROPIC_API_KEY=...       # your own key; Spackle ships none
spackle scan ./examples/demo-app --provider anthropic --model claude-opus-5-5
```

In Windows PowerShell, set the key with `$env:ANTHROPIC_API_KEY = "..."` instead of `export`.

Before a paid run Spackle prints an estimate and the hard caps, and waits for a yes. [Configuration](#configuration) covers OpenRouter, other OpenAI-compatible endpoints and fully local models.

## Why Spackle

| Property | In practice |
| :--- | :--- |
| **Proof, not a hunch** | A finding is `demonstrated` only by a proof of concept run in a sandbox, or by the recorded request and response for a running target. Otherwise it is `high` or `plausible`, with the reason, and a separate reviewer tries to refute it first. |
| **The attacker's view** | Each finding gives preconditions, the attack step by step, what it chains into and the blast radius, written for the person who has to decide what to fix first. |
| **Fix and verify** | The fixer writes the smallest patch. It is accepted only if the changed files still compile, the proof stops working, and a passing test suite still passes. |
| **Runs offline** | Ollama and any local OpenAI-compatible server are first-class. `--offline` refuses every connection that would leave the machine. |
| **No listening ports of its own** | Spackle is a command, not a server. Its code binds no port, there are no default credentials, and a test fails the build if a listener appears in it. During a running-target crawl, the headless browser it starts listens for DevTools on a random port on 127.0.0.1 until the crawl ends; set `[crawl] browser = "off"` to avoid that (see the [threat model](docs/THREAT_MODEL.md#residual-risks)). |
| **Evidence ledger** | Every run writes an append-only ledger. Reports are rebuilt from it alone, so a report is the same bytes every time. |
| **Your secrets stay put** | Secret detection runs before anything reaches a model. Reports name the rule, the location and a short hash, never the value. |

## How it works

```mermaid
flowchart LR
    T[Target] --> G{Scope gate}
    G --> M[Mapper]
    M --> S[Seeders]
    S --> P[Planner]
    P --> I[Investigators]
    I --> R[Reviewer]
    R --> X[Prover]
    X --> F[Fixer]
    F --> O[Reports]
    M & S & P & I & R & X & F -.-> L[(Evidence ledger)]
    L --> O
```

- **Scope gate.** A live URL needs an authorized scope before a single request is sent. Local source does not.
- **Mapper and seeders** use no model. The mapper finds languages, frameworks, entry points and trust boundaries. Seeders produce leads from built-in rules (Go, Python, JavaScript and TypeScript, PHP including WordPress, secrets, Dockerfiles, Kubernetes including Helm charts and Kustomize overlays when helm or kustomize is installed, Terraform, GitHub workflows, GitLab CI pipelines, exported firewall and router configurations) and from Semgrep, gitleaks, osv-scanner, Trivy, hadolint and Checkov (CloudFormation, Bicep, ARM, Ansible, Serverless and Azure Pipelines) when they are installed. Leads are hints, not verdicts.
- **Planner** turns the map and the leads into a short list of questions worth answering.
- **Investigators** answer one question each with read-only tools confined to the target. Every draft is checked before it counts: quoted lines must exist in the file they cite, and the CVSS 4.0 score is computed by Spackle from the vector.
- **Reviewer** sees only the claim, not the reasoning, and tries to refute it.
- **Prover** writes a small proof of concept and runs it in a container with no network, no capabilities, a read-only root and a read-only copy of your source.
- **Fixer** returns exact-match edits; Spackle applies them, computes the patch, checks it in the sandbox, and commits accepted fixes to `spackle/<run-id>` in a separate worktree. Your working tree is never touched.

Scope, budgets and tool permissions are enforced in code. Nothing in a target can change them, because no tool exists whose effect is to change them. [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) has the detail.

## Anatomy of a finding

Every finding has the same parts: identity, severity with its CVSS 4.0 vector, the flaw, the exploitation scenario, the proof, the blast radius, the remediation, and a confidence label with its reason. The one below is the finding from the top of this page, complete. With a model, the exploitation scenario and remediation are written for the specific application instead of the class.

<details>
<summary><strong>A finding in full</strong></summary>

<br>

<!-- finding:start -->
#### SPK-8253B6AF: Path traversal in parameter name of /file

**Severity:** HIGH 8.7. **Confidence:** demonstrated. **Status:** open.

##### Identity

- **Id:** `SPK-8253B6AF`
- **Title:** Path traversal in parameter name of /file
- **Location:** `GET /file (parameter name)`
- **Class:** path-traversal
- **Surface:** running-target
- **CWE:** CWE-22
- **OWASP:** A01:2021 Broken Access Control
- **Status:** open

##### Severity

- **Label:** high
- **Score:** 8.7 (CVSS 4.0)
- **Vector:** `CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N`

**Reasoning**

Default CVSS 4.0 vector for this class, assuming the flaw is reachable as it typically is. Not refined by investigation.

##### The flaw

GET /file with name set to ..\\..\\..\\..\\..\\..\\windows\\win.ini returned status 200 with the content of a system file. The parameter is used as a file path without being confined to the intended directory, so any file the server process can read can be downloaded.

##### Exploitation scenario

**Preconditions**

- A file path is built from attacker-controlled input without being confined to a base directory
- The attacker can reach the feature that reads or writes the file

**Steps**

1. Submit a file name containing parent-directory sequences or an absolute path (these steps are typical for this class of flaw; they were not confirmed for this code)
1. Read files outside the intended directory, such as configuration files or keys
1. Overwrite files where the same flaw exists on a write path

**Chains into**

- Credential theft from configuration files and key material
- Remote code execution when an executable or configuration file can be overwritten

##### Proof of concept

- **Status:** demonstrated (the flaw's effect was observed: a proof of concept ran in the sandbox, or a recorded exchange shows it)
- **Kind:** http-sequence

**Summary**

The behavior was observed in the recorded exchange(s) X-0021.

**Captured result**

```text
; for 16-bit app support [fonts] [extensions] [mci extensions] [files] [Mail] MAPI=1
```

**Artifacts**

- `evidence/exchanges/X-0021.json`

##### Blast radius

**What the attacker gains**

- Read access to any file the application process can read
- Source code, configuration, and secrets stored on the server

##### Remediation

Resolve the requested name against a fixed base directory and refuse any result outside it, or map the parameter to an allowlist of files instead of using it as a path.

- **Verification:** unverified

##### Confidence

- **Level:** demonstrated (the flaw's effect was observed, by a sandboxed proof or a recorded exchange)
- **Reason:** Observed directly: the recorded request and response show it. Impact beyond what the exchange shows was not exercised.

##### Origin

- **Found by:** dast-baseline:path-traversal
<!-- finding:end -->

</details>

Reports render as terminal text, Markdown, HTML, JSON, SARIF and a GitLab SAST report, and as a plain-language one-page brief for readers who are not engineers. `spackle report <run-id> --format html` rebuilds any of them from the ledger. [docs/findings.md](docs/findings.md) documents every field.

## Verify a fix

A scan that writes a fix leaves the patch in `findings/<id>/fix.patch` and, in a git repository, on a `spackle/<run-id>` branch. Your code is not changed, so the finding has status `patch-available`. After you apply the patch or merge the branch, retest the findings against the code as it is now:

```shell
spackle verify latest
```

A finding the scan demonstrated has its stored proof run in the sandbox again. A finding a rule or check found, in code, infrastructure files or a running application, is retested by a rescan with the same rules and checks and no model. A finding that no longer shows is marked `fixed`; one that still shows stays open; one nothing can retest keeps its status, with the reason. Verify writes a dated retest report, in Markdown and HTML, to the run's `retests` folder. The command exits 1 when any finding is still open or could not be retested, and 0 when none is. Run it from the scanned directory; a running target needs its scope again (`--authorize`). See [docs/findings.md](docs/findings.md#verifying-a-fix).

## Running-target mode

Point Spackle at an application you run. It crawls within scope, probes without changing state, and ties each finding to the stored request and response that show it.

```toml
# scope.toml
hosts = ["localhost:8081"]
statement = "My own dev server."
```

```sh
spackle scan http://localhost:8081 --authorize scope.toml
```

- Without a scope file or a `[scope]` table, Spackle asks you to type the host to confirm, once per run. With `--yes` or in CI it refuses instead of asking.
- Hosts match exactly. Redirects and links that leave scope are not followed. `localhost` and `127.0.0.1` are different hosts.
- Only GET, HEAD and OPTIONS are sent unless the scope file sets `allow_unsafe_methods = true`.
- An API that links to nothing can be crawled from its source: `--routes-from <directory>` adds the plain GET routes found in the application's code, within the same scope. See [docs/config.md](docs/config.md#scope).
- Forgotten pages and public documents: `--archive` adds the paths the Wayback Machine holds for the host to the crawl, and `--documents` reads the metadata of the PDF and Office files the crawl finds, reporting the staff names (masked), internal paths and software they reveal. See [docs/config.md](docs/config.md#archive-discovery-and-documents).
- An API with an OpenAPI, Swagger or Postman file can be crawled from it: `--api-spec <file>` adds every operation the scope allows, with its query parameters probed. See [docs/config.md](docs/config.md#api-descriptions).
- With [nuclei](https://github.com/projectdiscovery/nuclei) installed, its templates run too, for known CVEs, exposed panels and misconfigurations. Spackle reads each template first and passes only those that address the target with a method the scope allows, at the scope's rate and within its request cap. See [docs/config.md](docs/config.md#nuclei-on-a-running-target).
- With a model configured, an investigator assesses each observation and may send follow-up requests through the same scope and the same request cap.

### Pentest mode

`--pentest` adds a model-driven penetration test after the baseline. It looks for what single probes miss: one user reading another's data, injection that takes several requests, and unlinked pages that a leaked file gives away.

> [!NOTE]
> Pentest mode is newer than v0.5.1. Until the next release, build it from `main`: `go install github.com/TMHSDigital/spackle/cmd/spackle@main`.

It needs a model, and a scope file that allows it in writing:

```toml
# scope.toml
hosts = ["localhost:8081"]
allow_pentest = true
statement = "My own dev server."
# lab_hosts = ["localhost:8081"]   # a throwaway copy, where a proof may read the database or run a command
```

```sh
spackle scan http://localhost:8081 --pentest --authorize scope.toml --provider claude-code --model opus
```

- The model plans up to 16 tasks in up to 3 rounds, each round using what the one before learned. A separate reviewer tries to refute every finding.
- Spackle, not the model, decides whether a proof held: it repeats the attack with random values and looks for the result. Without that, a finding stays `high` or `plausible`.
- Proofs are harmless unless the host is listed under `lab_hosts`.
- Give the scope two test logins and it tries one user on the other's data.
- A task the model declined, or a cap cut off, is reported as not tested, never as clean.

[docs/config.md](docs/config.md#pentest-mode) has the limits and every kind of proof. To start one from GitHub, see [CI and pre-commit](#ci-and-pre-commit).

## Debug mode

Start from a failing test or an issue. Spackle reproduces it in the sandbox, finds the root cause, writes a fix and verifies it.

```sh
spackle debug . --test TestCheckoutTotal
spackle debug . --issue bug-report.md --good v1.4.0   # bisect from a known good revision
```

Debug mode needs a model and a container runtime. Without them it tells you what is missing and prints the reproduction command it would have run.

## CI and pre-commit

```yaml
name: spackle
on: [pull_request]
permissions:
  contents: read
  security-events: write
jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v7
      - uses: TMHSDigital/Spackle@v0.5.1
        with:
          fail-on: high
```

The action installs a release, verifies its checksum and build provenance, runs the scan, and uploads SARIF so findings appear in GitHub code scanning. By default it runs the deterministic stages, which need no key and cost nothing; a `spackle.toml` committed with a `[model]` table changes that. [docs/ci.md](docs/ci.md) shows how to add a model and lists every input.

Three ways to put the gate on an existing codebase without failing on everything already in it:

- **Only the change.** `diff-base: ${{ github.event.pull_request.base.sha }}` in the Action (with `fetch-depth: 0` on the checkout), or `--since <revision>` on the command line, reports only on files the pull request added or changed. `--changed` does the same for work you have not committed yet.
- **Known findings.** `spackle baseline latest --out .spackle-baseline.json --reason "existing before adoption"` writes a baseline from a full scan. A scan with `--baseline .spackle-baseline.json` still reports those findings, as `accepted`, but does not fail on them; a finding whose code only moved stays accepted.
- **Before each commit.** `spackle scan . --staged` reports only on files whose staged version differs from the last commit. The repository ships a hook for the [pre-commit](https://pre-commit.com) framework:

```yaml
repos:
  - repo: https://github.com/TMHSDigital/Spackle
    rev: v0.5.1
    hooks:
      - id: spackle
```

[docs/ci.md](docs/ci.md#scan-only-what-a-pull-request-changed) has the details of each.

The Action can also [pentest](#pentest-mode) a running application, on demand only: it refuses any run that was not started by hand, so a push, a pull request or a schedule never starts one. The model runs on your own Claude subscription or on an API key (Anthropic, OpenAI, OpenRouter, DeepSeek and other compatible services). This is newer than v0.5.1, so use `@main` until the next release. [docs/ci.md](docs/ci.md#pentest-on-demand) has a workflow to copy.

## Active Directory

`spackle ad review <export>` reviews a domain from BloodHound CE collector JSON or an `ldifde` LDIF export, never connecting to a domain controller: password, Kerberos and delegation settings, stale accounts, privileged membership, and attack paths to Domain Admins with every hop named. `--script` writes a PowerShell remediation script in which every command has `-WhatIf`. `spackle ad passwords` audits password quality from an impacket or DSInternals hash export, with a consent record every run, and reports empty, shared, breached and weak passwords as counts and names, never hashes. See [docs/active-directory.md](docs/active-directory.md).

## Mail filter test

`spackle mailtest send` sends a fixed set of harmless test messages (a spoof of the client's own domain, a lookalike sender, the EICAR test file plain and zipped, Safe Browsing test links) through your relay to the one recipient the scope names, typed again to confirm. `spackle mailtest results` reports from the exported messages which were delivered, sent to junk or stopped. Tell the client's IT in writing first. See [docs/mailtest.md](docs/mailtest.md).

## Microsoft 365

`spackle m365 hunt <export>` looks for signs of an account takeover in logs exported from Microsoft 365 and Entra ID, never connecting to the tenant: forwarding and hiding inbox rules, mailbox forwarding, risky consents, admin role and MFA changes, mass downloads, sign-ins from unexpected countries, impossible travel, legacy authentication and password spraying. A clean result says which logs and dates it covered. See [docs/m365.md](docs/m365.md).

`spackle m365 scuba ScubaResults_<id>.json` imports the results of a [ScubaGear](https://github.com/cisagov/ScubaGear) assessment of a Microsoft 365 tenant as a stored run: one finding per SCuBA baseline control the tenant does not meet, with the baseline text as the fix. It reads only the file. See [docs/m365.md](docs/m365.md#importing-scubagear-results).

## Network scans

`spackle scan net:192.0.2.0/28 --authorize scope.toml --vuln-feed vulns.json` finds the services on the addresses a scope file lists in `networks`, within its port policy and connection caps: their banners and versions, exposed remote access, file sharing and databases, and versions your own vulnerability feed lists with CVE ids. Spackle bundles no CVE data. See [docs/network.md](docs/network.md).

## Recon

`spackle recon example.gov --authorize scope.toml --out inventory.json` builds an inventory of the names under a domain from Certificate Transparency and DNS, sending nothing to them; with `--active` and `allow_active_recon = true` in the scope it also tries common names and probes what it finds over HTTP and HTTPS. Nothing it finds is in scope until you add it with `spackle scope add`. See [docs/recon.md](docs/recon.md).

## Posture mode

`spackle scan image:myapp:1.4 --dockerfile Dockerfile` scans a container image you built with Trivy: the operating system and language packages that exist only in the image, and secrets left in any of its layers, even ones a later step deleted. The image is read from the local Docker or Podman store; nothing is pulled from a registry unless you pass `--allow-pull`. With `--dockerfile`, each finding points at the instruction that added the package, or at the `FROM` line when the base image did. See [docs/images.md](docs/images.md).

For an organization that owns a domain and a website rather than code, `spackle scan domain:example.gov --authorize scope.toml` checks SPF, DMARC, MTA-STS and DKIM records, the website's certificate, TLS version and HTTP redirect, exposed administrator logins, and the running-target baseline, within a scope file that names the domain in `domains` and `hosts`. Every DNS answer and HTTP exchange is kept as evidence. See [docs/posture.md](docs/posture.md).

`spackle exposure` reviews an email domain without scanning anything: `exposure dmarc <reports>` reads DMARC aggregate reports and lists the senders a reject policy would block, `exposure lookalikes <domain>` lists lookalike domains (and with `--resolve` the ones that exist), and `exposure breaches <domain> --breaches` asks Have I Been Pwned about the domain's accounts with your key, masking the addresses. See [docs/exposure.md](docs/exposure.md).

## Engagements

For a client checkup of several targets under one authorization, create an engagement and scan for it. Each scan must stay inside the engagement's scope, and one report merges the findings of every run, with your own write-up of each finding class.

```sh
spackle engagement new acme-q1 --client "Acme Ltd" --authorization sow.pdf --dir ./orders-api --scope-file acme-scope.toml
spackle scan ./orders-api --engagement acme-q1
spackle scan https://staging.acme.example --engagement acme-q1 --yes
spackle engagement report acme-q1 --out acme-report.md
```

[docs/engagements.md](docs/engagements.md) has the walkthrough and the write-up library.

`spackle scorecard latest --answers answers.toml` scores a run, and your answers to a short questionnaire about what no scan can see, against CISA's Cybersecurity Performance Goals 2.0. Every finding class is also mapped to the CIS Controls v8.1 and NIST CSF 2.0. A goal is never scored as met on the scan alone. See [docs/scorecard.md](docs/scorecard.md).

## MCP

`spackle mcp` serves Spackle's tools to an MCP client over stdin and stdout. You set the limits on the command line and the model chooses only within them: it can scan directories under `--root`, list, compare and check stored runs, read reports, findings and fixes, re-run stored proofs, list the built-in rules, show the cached exploitation data, and run `doctor`. Started with `--allow-write`, it can also add findings to the baseline file of a scanned directory. It cannot pick a provider, raise a budget or reach a live target.

```sh
claude mcp add spackle -- spackle mcp --root /absolute/path/to/project
```

[docs/mcp.md](docs/mcp.md) has the tool list and client configuration.

## Configuration

Spackle ships no model and no key. Configuration lives in `spackle.toml`; flags override it; API keys come only from environment variables. A `spackle.toml` that Spackle finds in the working directory, usually the project being scanned, is not trusted with endpoints, key variables, prices, scope, sandbox images or budget raises; keep a file like the one below outside the project and pass it with `--config`. `spackle config` (with the same `--config` and flags as a scan) shows the configuration a run would use, where each value came from, and which keys of a found file were not applied.

```toml
[model]
provider = "openai-compatible"
base_url = "https://openrouter.ai/api/v1"
api_key_env = "OPENROUTER_API_KEY"
model = "anthropic/claude-opus-5-5"

[stages.mechanical]        # cheap stages can use a cheaper or local model
provider = "ollama"
model = "your-local-model"

[budget]
usd = 5
tokens = 2000000
wall_time = "30m"
```

| Setting | How |
| :--- | :--- |
| **Anthropic** | `--provider anthropic`, key in `ANTHROPIC_API_KEY` from the Anthropic console. |
| **Claude Code** | `--provider claude-code --model opus`: no key, uses your Claude Code login (a Claude subscription works). Claude Code runs with every built-in tool turned off. |
| **OpenAI** | `--provider openai`, key in `OPENAI_API_KEY`. |
| **OpenAI-compatible** | `--provider openai-compatible --base-url <url>`, key in `SPACKLE_API_KEY`: OpenRouter, Azure OpenAI, Together, Groq, Fireworks. |
| **Local** | `--provider ollama`, or a localhost `--base-url` for llama.cpp, LM Studio and vLLM. Add `--offline` to guarantee nothing leaves the machine. |
| **Budgets** | Hard caps on tokens, spend, wall time, sandbox runs and findings. They cannot be turned off. When one is reached, the report lists what was skipped. |

`spackle doctor` validates the configured provider with a free round-trip before you spend anything. [docs/config.md](docs/config.md) has a copy-paste block for every provider.

## Privacy

| Mode | What leaves the machine |
| :--- | :--- |
| No model configured | Nothing from Spackle beyond the target you name: a git URL is cloned, and a running target receives the scope-bound requests of the scan. Installed scanners may fetch their own vulnerability databases. |
| Hosted provider | Prompts, plus redacted excerpts of the files the model asks to read, go to the provider you chose. Secret values are replaced before sending. |
| Local model | Requests go to localhost only. |
| `--offline` | Any non-loopback connection by Spackle is refused, and a remote provider is rejected before the run starts. |

There is no telemetry and no update check. `spackle intel update`, which you run yourself, downloads the full CISA KEV catalog and EPSS scores that rank CVE findings; it sends nothing about a target. [docs/PRIVACY.md](docs/PRIVACY.md) has the full account.

## Benchmark

`bench/corpus` holds small fixture projects in Go, Python and TypeScript/JavaScript with planted, documented flaws, plus clean decoys that only look risky. `make bench` scores a run against the ground truth. This table is generated from the results files committed under [bench/results](bench/results) and is never edited by hand.

<!-- bench:start -->
| Date | Version | Model | Mode | Precision | Recall | Verified-fix rate | Cost per finding |
|---|---|---|---|---|---|---|---|
| 2026-12-20 | v0.5.1-68-g11a25b0 | none | deterministic | 76.2% | 64.0% | n/a | n/a |
| 2026-12-11 | v0.3.0-36-ga793b32 | opus | agentic | 63.8% | 79.0% | 70.0% | $1.6475 |
| 2026-12-09 | v0.2.2-97-g35d177f | none | deterministic | 74.3% | 68.4% | n/a | n/a |
| 2026-12-09 | v0.2.2-97-g35d177f | opus | agentic | 68.1% | 84.2% | 71.9% | $1.4724 |
| 2026-11-22 | 0.1.0 | none | deterministic | 83.9% | 68.4% | n/a | n/a |
<!-- bench:end -->

The agentic rows ran the same corpus with the model run through Claude Code (opus) and Docker as the sandbox. The 2026-12-11 run, four fixtures at a time, finds 30 of the 38 planted flaws where the deterministic stages alone find 26, flags one of the six decoys, and 70.0% of the flaws it found have a fix that was verified in the sandbox. In two of its fixtures the flaw was found and demonstrated but reported in the file where the input arrives, not the file of the sink the ground truth names, so each scores as false positives and a miss. Runs of the same model vary: the 2026-12-09 run found 32 and flagged no decoy. The 2026-12-20 row ran on the corpus after eleven hard fixtures and five PHP fixtures were added (48 fixtures, 50 planted flaws); the rows before it ran on 32 fixtures or fewer, so it is not comparable with them. Every row since 2026-12-09 was scored with the matching rule that also counts a flaw inside the range a finding reports; the 0.1.0 row predates it.

Small synthetic fixtures are not your codebase, and these numbers will not transfer to it unchanged. [docs/benchmark.md](docs/benchmark.md) explains the scoring and how to run it with your own model.

## Comparison

Spackle is new. Semgrep, CodeQL, Snyk, nuclei and the others are established, and each does something better than Spackle does; Spackle uses several of them as lead sources. [docs/comparison.md](docs/comparison.md) says what each does better, tool by tool.

## Limits

- Proofs and fixes are run automatically for Go, Python, TypeScript/JavaScript and PHP. Other languages get findings and analysis only.
- The sandbox has no network, so a proof can use the standard library and what is already in the repository. `--install-deps` installs the dependencies the target declares (`requirements.txt`, `package-lock.json`, `go.sum`) through a proxy that reaches only the package registries; the proofs themselves still have no network.
- Without Docker or Podman nothing is executed: findings are reasoned, not demonstrated, and no fix is verified.
- This is agentic work. It needs a capable tool-calling model. Small local models produce malformed answers; Spackle rejects those and falls back to reporting leads, which is safe but not useful.
- Running-target mode renders pages in a local Chrome, Chromium or Edge when one is installed, with every request it makes sent through the scope; without one it reads raw HTML. It does not log in through the browser: logins are a form post or a token endpoint.
- A model writes the proofs. `demonstrated` means the proof ran and printed an unguessable marker. Read the stored proof before you rely on it.

<img src="docs/assets/readme/divider.svg" alt="" width="100%"/>

## Security

Report vulnerabilities in Spackle through [private vulnerability reporting](https://github.com/TMHSDigital/Spackle/security/advisories/new), not a public issue. [SECURITY.md](SECURITY.md) lists what counts, and [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md) is the threat model of Spackle itself, residual risks included.

## Contributing

[CONTRIBUTING.md](CONTRIBUTING.md) covers setup on Windows and Unix, the checks CI runs, the benchmark, and DCO sign-off. Wrong or missed findings have their own issue form.

## Acknowledgements

ARTEX (by Autumn-27, AGPL-3.0) showed that a planner, workers and evidence-bound findings make a capable security agent. Spackle is the defender's take on that idea, written from scratch: no ARTEX code, prompts or assets are used.

Spackle runs these scanners when you have them, and is better for it: [Semgrep](https://semgrep.dev), [gitleaks](https://github.com/gitleaks/gitleaks), [osv-scanner](https://github.com/google/osv-scanner), [Trivy](https://trivy.dev) and [hadolint](https://github.com/hadolint/hadolint). CVSS 4.0 scoring uses [go-cvss](https://github.com/pandatix/go-cvss). Python, JavaScript and TypeScript are parsed with [tree-sitter](https://tree-sitter.github.io) grammars run as WebAssembly by [wazero](https://wazero.io).

## License

[Apache-2.0](LICENSE).
