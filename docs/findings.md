# Findings

A finding is one reported flaw. Every stage produces the same structure and every report format renders it. This page describes each field, the labels Spackle puts on a finding and exactly when it assigns them, and ends with a real finding from a scan of the bundled demo application.

The labels are the point. A finding says how sure Spackle is and why: leads, not verdicts, until something stronger than a pattern match backs them.

## Where findings live

Each run directory, `<state_dir>/runs/<run-id>/`, holds:

| Path | Content |
| :--- | :--- |
| `ledger.jsonl` | The record of the run. Reports are rendered from this file alone |
| `findings/<id>/finding.json` | One finding, in the schema below |
| `findings/<id>/poc/` | The proof of concept and `poc.json`, when one was run |
| `findings/<id>/evidence/` | Output of every sandbox run for the finding |
| `findings/<id>/fix.patch` | The patch, when one was accepted. A detected secret appears in it as its `[REDACTED:...]` marker; the files on the fix branch keep the real value |
| `findings/<id>/review.md` | The reason, when the finding was dismissed |
| `evidence/` | Output of sandbox runs that belong to no single finding |
| `evidence/exchanges/` | Recorded requests and responses, for a running target |
| `reports/report.<ext>` | The report in all nine formats, the one-page brief included |
| `coverage.json` | For a running target: the coverage map, endpoint by endpoint. See [Running-target coverage](#running-target-coverage) |
| `summary.json` | The few fields a listing of runs shows (target, start, outcome, counts). It is derived from the ledger and ignored when the ledger has changed since it was written |

## The schema

Field names are the JSON names. Fields marked optional are left out when empty.

### Top level

| Field | Type | Meaning |
| :--- | :--- | :--- |
| `id` | string | `SPK-` and eight hex digits. Derived from the class, file, start line, method, endpoint and parameter, and for a finding made straight from a rule hit also the rule id, so the same flaw gets the same id on every run of the same target |
| `fingerprint` | string | Sixteen hex digits. Derived from the class, file, method, endpoint and parameter, the text of the flagged lines (redacted, every masked secret written the same way whichever rule masked it, with runs of white space collapsed) and how often that text occurs earlier in the file, but not the line number, so a finding moved by an edit elsewhere in the file keeps it, and adding or renaming a redaction rule does not change it. `spackle runs compare` matches on it after the id. Absent in runs stored before it existed |
| `prior_fingerprints` | list of strings | Earlier forms of `fingerprint`, present only when they differ from it: the form before 0.4.1, which included the name of the rule that masked a secret in the flagged lines. Baselines, `runs compare`, engagements, retests and earlier dismissals accept these too, and SARIF carries the first of them as `spackle/content/v1` so code scanning keeps following the alert. Absent when the flagged lines hold no masked secret |
| `title` | string | Short and specific |
| `surface` | string | `code`, `running-target`, `infrastructure` or `debug` |
| `class` | string | One of the classes listed below |
| `cwe` | string list, optional | Entries of the form `CWE-89` |
| `owasp` | string list, optional | OWASP Top 10 category, taken from the class |
| `advisories` | string list, optional | For a known-vulnerable dependency or image: the scanner's advisory id and its aliases, such as `GHSA-35jh-r3h4-6jhm` and `CVE-2021-23337` |
| `location` | object | Where the flaw is |
| `severity` | object | The CVSS 4.0 assessment |
| `kev` | object, optional | Set when one of the finding's CVEs is in CISA's Known Exploited Vulnerabilities catalog. See [`kev` and `epss`](#kev-and-epss) |
| `epss` | object, optional | The EPSS score of the finding's CVE, the highest when it has several |
| `reachability` | object, optional | For a known-vulnerable dependency: whether the project's code calls the vulnerable code (Go, and npm or PyPI when the advisory names the vulnerable functions), or imports the package (npm and PyPI). See [`reachability`](#reachability) |
| `flaw` | object | What is wrong and how data reaches the sink |
| `exploitation` | object | The attacker's scenario |
| `proof` | object | The demonstration, or why there is none |
| `blast_radius` | object | What an attacker gains |
| `remediation` | object | The fix |
| `confidence` | object | The label and its reason |
| `origin` | string list, optional | What contributed: `builtin-code:py-sql-fstring-var`, `investigator:<intent id>` and so on |
| `reported_by` | object, optional | The run that reported the finding (`run_id`) and the `provider` and `model` it ran with, absent for a run of the rules alone. Comparing runs of different models reads it |
| `status` | string | `open`, `patch-available`, `fixed`, `accepted` or `dismissed` |
| `dismiss_reason` | string, optional | Required when `status` is `dismissed` |
| `accept_reason` | string, optional | The reason of the baseline entry or `spackle:ignore` comment that accepted it, when `status` is `accepted` |
| `accepted_in_source` | string, optional | The file and line (`app.py:12`) of the `spackle:ignore` comment that accepted it; absent when the baseline file did |

### `location`

A finding has a file, an endpoint, or both. At least one is required.

| Field | Meaning |
| :--- | :--- |
| `file` | Forward-slash path relative to the target root |
| `start_line`, `end_line` | 1-based line range |
| `symbol` | Function or handler name |
| `method` | HTTP method, for a running target |
| `endpoint` | Path on the running target |
| `parameter` | The parameter involved |

### `severity`

| Field | Meaning |
| :--- | :--- |
| `cvss_vector` | A CVSS 4.0 base vector. Optional only when `unscored` is true |
| `cvss_score` | Computed by Spackle from the vector |
| `label` | `critical`, `high`, `medium`, `low` or `none` |
| `reasoning` | Why the vector has the values it has |
| `unscored` | True when there is no valid vector and the label is an estimate |

### `kev` and `epss`

Both come from the exploitation data cache that `spackle intel update` fills (see [config.md](config.md#exploitation-data)). A scan only reads it, so without a cache neither is set.

| Field | Meaning |
| :--- | :--- |
| `kev.cve` | The CVE in the catalog |
| `kev.date_added` | The day CISA added it, `YYYY-MM-DD` |
| `kev.known_ransomware_use` | True when CISA knows it to be used in ransomware campaigns |
| `epss.cve` | The scored CVE |
| `epss.score` | The estimated probability, 0 to 1, of exploitation activity in the next 30 days |
| `epss.percentile` | The share of all scored CVEs with a lower or equal score, 0 to 1 |
| `epss.date` | The day the scores were computed |

### `reachability`

A dependency scanner reports that a vulnerable version is installed, not whether the vulnerable code runs. For Go modules, when govulncheck is on `PATH`, Spackle runs `govulncheck -json ./...` in each module with known-vulnerable dependencies and records what it traced. govulncheck downloads the Go vulnerability database, so offline mode does not run it. It runs with cgo off, the installed Go toolchain only, and any `go.work` ignored, so it loads only the module and never builds or runs it.

| `reachability.level` | Meaning | Effect |
| :--- | :--- | :--- |
| `called` | A call path runs from the project's code to a vulnerable function | Confidence `high`; `reachability.detail` names the function and the project code that calls it |
| `imported` | A vulnerable package is imported, but no vulnerable function in it is called | Confidence stays `plausible`, with the reason; ranked after every finding that may be reachable |
| `required` | The module is required, but none of its vulnerable packages is imported | As `imported` |
| `not-checked` | Reachability was not checked | `reachability.detail` and the confidence reason say why: govulncheck is not installed, offline mode, govulncheck failed, or it has no entry for the advisory |

The levels come from govulncheck's own analysis, which follows static calls and so can miss calls made through reflection.

For npm and PyPI dependencies, Spackle looks for an import of the package in the project's own JavaScript and TypeScript files (npm) or Python files (PyPI) under the directory of the lockfile or manifest the finding names. When the advisory also names the vulnerable functions, Spackle checks the importing files' calls against them. It works offline and needs no tool.

| `reachability.level` | Meaning | Effect |
| :--- | :--- | :--- |
| `called` | The advisory names the vulnerable functions, and the project's code calls one of them | Confidence `high`; `reachability.detail` names the function and the file and line of the call |
| `imported` | The advisory names the vulnerable functions, the project's code imports the package, and no importing file refers to any of them, not even by name | Confidence stays `plausible`, with the reason; ranked after every finding that may be reachable. The detail says that a package depending on this one could still call them |
| `direct-import` | The project's code imports the package, and the advisory names no function, or a name it lists appears in the code without a call that resolves to it (a function passed by reference, or a method called on an object) | The confidence reason names the first file and line. Confidence and rank are unchanged |
| `not-imported` | No file of the project imports it: the project's own code does not load it | As `direct-import`: a package that depends on it can still reach it, so the finding keeps its confidence and rank |

`reachability.method` says how the level was decided: `govulncheck` (Go), `advisory-symbols` (the functions the advisory names, against the project's calls) or `imports` (the import statements alone).

Advisories name vulnerable functions in their OSV record, which osv-scanner reports: the Python advisory database as a module and an attribute (`orjson`, `loads`), RustSec as a path (`smallvec::SmallVec::insert_many`), and a few others as `affected_functions` or `program_routines`. Few npm and PyPI advisories do: in December 2026, 6 of about 27,000 PyPI records and 1 of about 235,000 npm records. Trivy reports no function names, so its findings get the import levels only. Rust and other ecosystems have no call graph in Spackle, so their function names are kept with the finding but not checked.

A call counts when its name, after following the file's imports, is the vulnerable function: `orjson.loads(...)` after `import orjson`, `oj.loads(...)` after `import orjson as oj`, `parse(...)` after `from orjson import loads as parse`, `_.template(...)` after `const _ = require('lodash')`, or `tpl(...)` after `import { template as tpl } from 'lodash'`. A call through a variable, or a method called on an instance, is not resolved; when the function's name appears in such a file, the level stays `direct-import` rather than `imported`, so a finding is never ranked down on a guess.

An npm package is matched by its name (`@scope/name`, or the first segment of a path such as `lodash/fp`). A Python distribution is matched by its import name: its name with dashes and dots as underscores, or a known alias (`PyYAML` is `yaml`, `Pillow` is `PIL`, `beautifulsoup4` is `bs4`, and others). A distribution imported under a name Spackle does not know is reported as `not-imported`, and its detail says so. A finding whose directory has no source file of the language gets no level.

The text reports show them as "Known exploited (CISA KEV, added 2024-03-05)" and "EPSS 0.94 (99th percentile)", mark a known exploited finding `KEV` in the summary, and SARIF carries them as the result properties `advisories`, `kev`, `kev_date_added`, `known_ransomware_use`, `epss` and `epss_percentile`. The GitLab SAST report adds an identifier of type `cve` for each CVE.

### `flaw`

| Field | Meaning |
| :--- | :--- |
| `description` | What is wrong |
| `flow` | Optional list of steps from source to sink |
| `flow[].role` | `source`, `propagation`, `sanitizer` or `sink` |
| `flow[].file`, `flow[].line` | Where the step is |
| `flow[].quote` | The code on that line, quoted from the file |
| `flow[].note` | What happens there |

### `exploitation`

| Field | Meaning |
| :--- | :--- |
| `preconditions` | What the attacker needs before starting |
| `steps` | The attack, step by step |
| `chains_into` | What the flaw enables next |

### `proof`

| Field | Meaning |
| :--- | :--- |
| `status` | `demonstrated`, `reasoned`, `not-run` or `failed` |
| `kind` | `script`, `test` or `http-sequence` |
| `summary` | What the proof does |
| `artifacts` | Paths relative to the run directory |
| `command` | The command that ran |
| `result` | Captured output or a response excerpt, redacted |
| `isolation` | The sandbox profile that was in effect |
| `reason` | Why there is no demonstration, when there is none |

### `blast_radius`

| Field | Meaning |
| :--- | :--- |
| `gains` | What the attacker ends up with |
| `exposed` | The specific data or systems at risk |
| `kill_chain` | How this finding combines with others |
| `related` | Ids of the findings it combines with |

### `remediation`

| Field | Meaning |
| :--- | :--- |
| `summary` | The change to make. Always present |
| `patch` | A unified diff, when a patch was accepted |
| `why` | Why the change closes the flaw |
| `defense_in_depth` | Optional extra hardening |
| `verification` | A sentence that says what was and was not checked. It starts with `verified`, `unverified`, `no patch`, `not applied` or `not attempted` |
| `branch` | The fix branch, when one was created |

### `confidence`

| Field | Meaning |
| :--- | :--- |
| `level` | `demonstrated`, `high` or `plausible` |
| `reason` | What was verified and what was not. Always present |

## Running-target coverage

A running-target finding says what was found. The coverage map says what was looked at, so an endpoint with no finding can be told apart from one that was never checked. Every running-target run writes it as `coverage.json` in its run directory. It is built from the run's ledger (a `coverage` event), so rebuilding it from the same ledger gives the same bytes.

`coverage.json` holds `endpoints`, one entry per endpoint (method and URL without its query) that the crawl, the browser crawler, `--routes-from`, `--api-spec` or `--archive` found, sorted by URL and method:

| Field | Meaning |
| :--- | :--- |
| `method`, `url` | The endpoint |
| `source` | Where it was found: `start`, `link`, `form`, `route`, `spec`, `browser`, `bundle` (a path named in a served script) |
| `status` | `checked`: requested, answered, and every parameter probed. `partly`: answered, some parameters not probed. `not-checked`: not requested, or no usable answer |
| `ran` | The check families that ran: `response` (the passive checks on the answer: headers, cookies, disclosures, TLS), `probes` (the parameter probes), `access` (the comparison of what each identity is shown) |
| `skipped` | Each family that did not run, with `check` and `reason` |
| `params` | Each parameter, with `probed` and, when it was not, `reason` |
| `identities` | The identities whose crawl reached it, and `anonymous`, when the scope configures identities |

A `reason` is one of `unsafe-method` (the scope allows safe methods only), `request-cap` (`max_requests` was used up, or nearly: the probes keep a reserve), `pushed-back` (the target's push-back stopped the scan), `throttled` (the answer was a 429 or 503), `no-answer`, `cancelled`, `not-reached` (found, but the crawl's page limit came first), or `scope-rule` (a `[[rule]]` of the scope denied it, or the operator refused it).

Every report format sums it up: the terminal, Markdown and HTML reports have an "Endpoint coverage" line under Coverage ("12 endpoint(s): 8 checked, 2 partly, 2 not checked (request cap 3, unsafe method not allowed 1)"), the JSON report has `coverage.endpoints` with `found`, `checked`, `partly`, `not_checked` and `reasons`, SARIF carries the same as the run property `endpoint_coverage`, and the one-page brief says how many web addresses were not checked. `spackle runs compare` lists, under "Coverage dropped" (`coverage_dropped` in JSON), each endpoint the newer run checked less than the older one: a finding gone from such an endpoint may simply not have been looked for.

## Confidence levels

A model cannot award itself `demonstrated`. Whatever a draft says, only `high` and `plausible` are accepted from a model, and anything else becomes `plausible`.

| Level | Assigned when |
| :--- | :--- |
| `plausible` | A scanner lead that no model confirmed: no model is configured, the lead was not selected for investigation, or its investigation produced no usable result. Also an investigated finding whose investigator said a step was assumed, and a finding whose reviewer could neither confirm nor refute it (a `high` drops to `plausible`). In debug mode, an issue that was not reproduced |
| `high` | An investigator read every step from an attacker-reachable source to the sink, the draft passed validation, and the reviewer did not return "uncertain". For a running target: the recorded exchange shows the symptom of the flaw, and exploiting it was not attempted |
| `demonstrated` | A proof of concept ran in the sandbox, exited 0 and printed the marker Spackle gave it. For a running target: the behavior itself is in the recorded exchange. In debug mode: the failure was reproduced in the sandbox |

A finding with confidence `demonstrated` must have proof status `demonstrated`. Validation enforces that.

## Proof statuses

| Status | Assigned when |
| :--- | :--- |
| `not-run` | Nothing was investigated or run. Every finding of a run with no model has this status. So does a lead a model run did not confirm, and a debug issue that was not reproduced |
| `reasoned` | The exploit path was traced from code or traffic and nothing was run. This is the status of every investigated code finding until a proof succeeds. It stays `reasoned` when there is no container runtime, when the language has no auto-run proof, when the sandbox image is unavailable, when the prover said a proof is not possible in the sandbox, or when the proof was rejected before running. The `reason` field says which. For a running target it is used when the exchange shows a symptom only, such as a SQL error message |
| `demonstrated` | The proof ran and showed the flaw. Requires at least one artifact and a captured result |
| `failed` | A proof ran in the sandbox and did not show the flaw, after up to two attempts. The finding stays open on the code reading alone, and the output is kept so you can see what happened |

### What "demonstrated" means for code

The prover is given a random marker of the form `SPACKLE-PROOF-<16 hex>`. The proof counts when the container run did not time out, exited 0, and its output contains the marker. The proof is told to print the marker only after it has asserted the flaw's effect.

That is a precise claim and a limited one. The proof is model-written, and a careless proof could print the marker without truly exercising the flaw. Three things stand against that: the proof is stored in `findings/<id>/poc/` for you to read, the fixer must make the same proof stop working, and the review of the finding is done independently of the proof. Read the proof before you rely on it.

A proof may only add files, inside `spackle_poc/` or as `spackle_poc_test.go`. It may not replace a file of the target. Its command is a program and arguments, never a shell line.

### What "demonstrated" means for a running target

The baseline probe is read-only by default. For these classes the recorded exchange is itself the demonstration: `xss` (the marker came back unescaped), `open-redirect`, `path-traversal`, `exposed-file`, `directory-listing`, `missing-security-header`, `insecure-cookie`, `cors-misconfiguration` and `information-disclosure`. Their proof kind is `http-sequence` and the artifacts are the stored exchanges.

SQL injection is reported as `reasoned` with confidence `high`, not `demonstrated`. The probe sees the database error. Exploiting the injection would not be non-destructive, so Spackle does not do it.

## Status

| Status | Assigned when |
| :--- | :--- |
| `open` | The default |
| `dismissed` | The reviewer refuted the finding with a concrete reason, an investigator concluded a lead does not hold up, or a model assessed a running-target observation and did not confirm it. The reason is kept in `dismiss_reason`, in the ledger and in `review.md` |
| `patch-available` | A patch was accepted and the proof of concept that demonstrated the finding no longer succeeds against the patched code. The patch is on the fix branch or in `fix.patch`; the code that was scanned is unchanged, so the flaw is still there until the patch is merged. It counts toward `--fail-on` like an open finding |
| `fixed` | `spackle verify` retested it and it no longer shows: its stored proof no longer succeeds, or a rescan with the rule or check that found it no longer reports it. Verify sets the status back to `open` when it shows again |
| `accepted` | An open finding, or one with a patch available, matched an entry of the scan's baseline file (`--baseline`, `[scan] baseline`), or a `spackle:ignore` comment in the code (`accepted_in_source` names it). It is reported with the reason in `accept_reason` and does not count toward `--fail-on`. See [ci.md](ci.md#accept-known-findings-with-a-baseline) and [ci.md](ci.md#accept-a-finding-in-the-code) |

A dismissal needs a reason. A reviewer that says "refuted" without one does not dismiss anything: the finding is kept and the verdict is recorded as uncertain.

Dismissed findings stay in the report, ranked last. Only `open` and `patch-available` findings count toward `fail_on`, and `fail_on_confidence` can leave out those below a confidence level (see [config.md](config.md)).

## How severity is computed

Spackle computes the score. A model proposes a CVSS 4.0 vector and nothing else: the score and the label always come from the vector, through a CVSS library, and validation rejects a finding whose stored score does not match its vector.

- **Investigated finding.** The investigator supplies a vector with its reasoning. Spackle validates it and scores it.
- **Invalid vector from a model.** The class has a default vector. Spackle uses it, scores it, and writes in `reasoning` that the model's vector was invalid and the score is an estimate. Weaker models often produce a CVSS 3 shaped vector, and that alone should not discard a finding whose evidence checks out.
- **Reviewer correction.** A reviewer may supply a corrected vector. If it is valid it replaces the investigator's.
- **Lead with no investigation.** The class default vector is scored. When the result is within one level of the seeder's own severity hint, the vector stands. When they differ by two levels or more, the class default describes a different situation, so the finding is `unscored`: it carries the seeder's label, no vector and a score of 0.
- **Running-target assessment.** A valid vector from the model replaces the probe's severity. An invalid one leaves the probe's severity in place.
- **Debug mode.** A functional bug is `unscored` with label `none`. It is not scored as a vulnerability.

The label is the CVSS 4.0 qualitative rating of the score, in lower case.

Reports rank open findings first, then those with a patch available, then fixed, then accepted by a baseline, then dismissed. Within a group, known exploited findings (`kev`) come first, then the order is severity label, score, EPSS score, confidence, then id.

## How a draft becomes a finding

Nothing in a model's draft is trusted. Before a draft becomes a finding, Spackle checks every claim it can against the target:

- The class is one of the known classes.
- The file exists inside the target. Paths that leave the target, including through a symbolic link, are refused.
- The start line is inside the file.
- The flow is not empty, and every step has a quote.
- Every quote really appears in the file it cites. Whitespace differences are ignored. The file is compared as the model's tools show it, with secrets replaced by redaction markers, so a quote of a line that holds a secret carries the marker and never the value. A quote must have at least 12 non-space characters, or at least half of the line it matches when that line is shorter: a fragment such as `)` is refused. When the quote is found on another line of the same file, the line number is corrected to the real one and the step's note says so.
- The CVSS vector is valid, or the class default is used as described above.
- The title, the description, the fix summary and the confidence reason are all present.
- CWE entries that are not of the form `CWE-<number>` are dropped.

A draft that fails is sent back to the model once with the specific problems. If the second answer also fails, the draft is rejected, the reason is written to the ledger as a `draft.reject` event, and the run continues. The lead behind it is still reported, as an unconfirmed lead that says why. Every rejected draft, failed investigation and lead dropped at validation is also listed under "What was skipped" in the terminal, Markdown and HTML reports and in the `rejected` array of the JSON report, so a report never reads as full coverage when part of the plan produced nothing.

The same holds for the other model stages. A plan is checked against the real map and leads. A proof is checked before it runs. A patch is rebuilt as a diff from the edited or whole files and checked in the sandbox. A chain that names an unknown finding id is ignored.

Findings with the same id are merged. The stronger one is kept and the origins are combined.

## Classes

Each class has a default CVSS 4.0 vector. Standard text for the class (OWASP category, preconditions, attack steps, remediation) is used when no model has written something specific.

`auth-bypass`, `broken-access-control`, `ci-injection`, `ci-permissions`, `code-injection`, `command-injection`, `container-hardening`, `container-privilege`, `cors-misconfiguration`, `debug-enabled`, `denial-of-service`, `directory-listing`, `email-authentication`, `exposed-admin-interface`, `exposed-file`, `hardcoded-secret`, `information-disclosure`, `insecure-cookie`, `insecure-random`, `insecure-transport`, `jwt-verification`, `mass-assignment`, `missing-security-header`, `network-exposure`, `open-redirect`, `path-traversal`, `prototype-pollution`, `public-storage`, `race-condition`, `sql-injection`, `ssrf`, `supply-chain`, `template-injection`, `tenant-configuration`, `tls-verification`, `unencrypted-storage`, `unsafe-deserialization`, `vulnerable-dependency`, `weak-crypto`, `weak-hash`, `xss`, `xxe`.

Debug mode uses one more class, `bug`, for a functional failure.

Each class also has plain-language text for [the one-page brief](#the-one-page-brief): the action to take, why it matters, who usually does it (staff, an IT vendor, a web host or a developer) and the rough effort (minutes, hours or days).

## The one-page brief

`--format brief` writes a summary for a reader who is not an engineer, such as a manager, a clerk or a board: `report.brief.html`, a self-contained page that prints to one page from a browser, and `report.brief.md`, the same text in Markdown. Every run keeps both under `reports/`, and the MCP `get_report` tool offers the Markdown form as `brief`. Like every report it is built from the ledger alone and uses no model, so it is the same on every rebuild. It holds:

- An overall rating with one sentence on what it means. "Needs urgent attention" when an open or patch-available finding is critical, known exploited (`kev`), or high with confidence above `plausible`; "Needs attention" when one is high or medium; otherwise "No serious problems found". Fixed, accepted and dismissed findings do not count; the brief says how many there were.
- Up to five actions, one per class, in the order of each class's highest-ranked finding. Each names how many places it was found in, why it matters, who usually does it and the rough effort, and says when attackers are known to be using the weakness (it is in CISA's KEV catalog, and whether ransomware uses it), when EPSS puts it in the top 10% most likely to be attacked, when the problem was demonstrated, is not confirmed yet, or has a patch waiting. A finding of a class with no plain-language text is named by its title. Classes past the fifth are counted.
- What was checked and what was not, in words: the target, the date, whether a model was used, the scanning tools, files not read, work left out at a budget cap or not completed, scanners not installed, and how many of the problems are unconfirmed leads.
- A glossary of only the terms the page uses.

It leaves out CWE ids, CVSS scores, locations and patches, and points at the full report of the same run for them.

## Verifying a fix

`spackle verify <run-id>` retests every finding of a stored run that was not dismissed, against the target as it is now, with the strongest retest it has for each:

| Method | For | Fixed when |
| :--- | :--- | :--- |
| `proof` | A finding the scan demonstrated, with a stored proof of concept | The proof no longer succeeds in the sandbox |
| `rescan` | A finding a rule or check found: built-in rules for code, secrets and infrastructure files, external scanners, and the checks of a running-target scan | A rescan of the target with the rules and checks of the scan, and no model, no longer reports it (by finding id, or by content fingerprint when the code only moved) |
| `none` | A finding only the model's investigation found, with no stored proof | Never: it keeps its status, and the note says to scan again with a model |

A proof succeeds when it prints its marker and exits with code 0. One that times out, is killed, or prints its marker and then fails is inconclusive: the finding keeps its status. A proof that ran during the scan and did not show the flaw is not re-run; the finding is retested by rescan instead when a rule found it. The run id may be a unique prefix, or `latest`. Use it after you apply a patch or merge the fix branch, or after you fix a finding by hand. Before a stored proof runs, it is checked as a scan checks a new one (the program must be one the language allows, and its files must be inside `spackle_poc/`), and it runs in the image your configuration names for its language. A runs folder whose files are tracked by git is not read by `verify`, `report`, `runs` or the MCP tools: Spackle never commits runs, so such a folder came with the repository.

- **The rescan.** One deterministic scan of the same target, made once per verify and stored as a run of its own; its run id is the retest's evidence. It calls no model, writes no fix and does not carry dismissals from earlier runs. A finding is called fixed only where the rescan looked: the scanner that found it must have run again (a finding from Semgrep is not retested on a machine without Semgrep), and a running target's rescan must not have reached the scope's request cap. Otherwise the finding is not retested, and the note says why.
- **What it needs.** A container runtime for the proofs. Without one, a finding with a proof is reported as not retested and the rest are still retested by rescan; a run with nothing but proofs is refused, as before. A running target needs its scope again, exactly as a scan does: `--authorize <scope file>` or the `[scope]` of the config, and `--yes` without a terminal. Its request cap and rate apply to the rescan.
- **Which runs.** Runs of a local directory and of a running target. A run of a git URL scanned a clone and is refused: scan the clone's directory to verify it.
- **Where it runs.** A directory run is retested against the directory that was scanned, whose absolute path is stored in the run. That directory must be the one you run verify from, or inside it; from anywhere else the command is refused with exit code 2. A run stored by an older version only has the target as it was typed: run verify from the directory the scan was run from, and it says so.
- **What it changes.** The stored run. Each outcome is appended to the run's ledger with its date and evidence, and the run's reports are rewritten. A finding that no longer shows is set to `fixed`; one that shows again is set to `open` (an accepted finding stays accepted), and if it has a patch the report says the patch is not applied. A finding that could not be retested changes nothing.
- **The retest report.** `retests/<date-time>.md` and `.html` in the run folder: the run, when it was scanned and retested, and for each finding its status before, the outcome (fixed, still open, not retested), the method, the evidence and the note. It is written before the run's evidence is recorded, so the evidence chain covers it. `spackle verify` prints its paths.
- **Exit code.** 1 when at least one finding is still open or could not be retested, 0 when none is, 2 when the command is refused.

## Checking that a run was not edited

A run's ledger is hash-chained. Each line is one event, and each event's `prev` is the SHA-256 of the line before it exactly as written (the first event's is the SHA-256 of nothing), so editing, removing, inserting or reordering a line breaks the chain at the next event. Before `run.end`, the run appends an `evidence` event that lists every file of its folder with its SHA-256: the proofs of concept, the sandbox output, the recorded HTTP exchanges and the origin mark. `spackle verify` appends another for the files it writes, and the newest entry for a path counts. The ledger itself and the files rebuilt from it whenever the run is rendered (`reports/`, `summary.json`, and each finding's `finding.json`, `fix.patch` and `review.md`) are not listed; the ledger covers what they say, and signatures cover the reports.

```shell
spackle runs verify latest
# chain intact: 214 events, 9 evidence files, head 5f0c...e1
```

On a break it exits 1 and names the first one: the event whose `prev` does not match and the edited event before it, a line that is not valid JSON, or an evidence file that was changed or is missing. Files in the folder that no evidence event lists, such as the output of a run that was interrupted, are named as not covered; that is not a break. The last line has no event after it to carry its hash, so `runs verify` also compares the head with the one `reports/report.json` was rendered from, and every report prints the head in its footer: a printed or emailed report can be matched to its run by that hash.

This is not `spackle verify`, which re-runs the stored proofs against your code (see [Verifying a fix](#verifying-a-fix)). A run stored before the chain still renders, with a footer that says it predates the chain, and `runs verify` reports it as not chained with exit code 0.

The chain shows that the ledger and evidence are consistent; someone who can rewrite the whole folder can rebuild a consistent chain. A signature closes that gap.

## Checking a signed report

With `[output] signing_key_env` set (see [config.md](config.md#signed-reports)), every report file gets an SSH signature next to it, such as `reports/report.md.sig`, and the run gets `ledger.sig`. They are standard SSHSIG signatures in the namespace `spackle-report`, so the reader needs only OpenSSH 8.1 or later. Put the public half of the key in an allowed signers file, one line per identity you trust:

```text
reports@example.com ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI...
```

Then check a report, or the ledger:

```shell
ssh-keygen -Y verify -f allowed_signers -I reports@example.com -n spackle-report -s report.md.sig < report.md
ssh-keygen -Y verify -f allowed_signers -I reports@example.com -n spackle-report -s ledger.sig < ledger.jsonl
```

`Good "spackle-report" signature for reports@example.com` means the file is exactly what the key signed. Any other answer means the file, the signature or the key differs. A signed ledger together with `spackle runs verify` covers every event and every listed evidence file. `spackle verify` appends to the ledger and rewrites the reports: with the key set it signs them again, and without it the old signatures no longer match.

## A worked example

This finding comes from a deterministic scan of the demo application in this repository, with no model configured:

```shell
spackle scan examples/demo-app
```

It is `findings/SPK-AD1F944E/finding.json` from that run, verbatim. The block is pasted in by `tools/readme` from the scan's output, not typed by hand:

<!-- finding-json:start -->
```json
{
  "id": "SPK-AD1F944E",
  "fingerprint": "18a0347e1d5a89fd",
  "title": "SQL statement built with an f-string",
  "surface": "code",
  "class": "sql-injection",
  "cwe": [
    "CWE-89"
  ],
  "owasp": [
    "A03:2021 Injection"
  ],
  "location": {
    "file": "api/db.py",
    "start_line": 54
  },
  "severity": {
    "cvss_vector": "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:L/SC:N/SI:N/SA:N",
    "cvss_score": 9.3,
    "label": "critical",
    "reasoning": "Default CVSS 4.0 vector for this class, assuming the flaw is reachable as it typically is. Not refined by investigation."
  },
  "flaw": {
    "description": "A SQL statement is assembled from program values instead of being parameterized. If any of those values is influenced by a caller, the caller can change the meaning of the query.",
    "flow": [
      {
        "role": "sink",
        "file": "api/db.py",
        "line": 54,
        "quote": "sql = f\"SELECT id, title FROM notes WHERE shared = 1 AND title LIKE '%{q}%'\""
      }
    ]
  },
  "exploitation": {
    "preconditions": [
      "A request parameter, header, or stored value reaches a SQL query that is built by string concatenation",
      "The attacker can send requests to the affected endpoint"
    ],
    "steps": [
      "Send a request whose parameter closes the string literal and appends SQL (these steps are typical for this class of flaw; they were not confirmed for this code)",
      "Confirm the injection from error messages, changed results, or response timing",
      "Use UNION or boolean conditions to read other tables",
      "Modify or delete rows where the database account has write access"
    ],
    "chains_into": [
      "Authentication bypass or account takeover using extracted credentials and session data",
      "Remote code execution when the database account can write files or run operating system commands"
    ]
  },
  "proof": {
    "status": "not-run",
    "reason": "No model is configured, so this lead was not investigated or demonstrated."
  },
  "blast_radius": {
    "gains": [
      "Read access to every table the database account can reach",
      "The ability to change or delete application records"
    ]
  },
  "remediation": {
    "summary": "Pass values as bound parameters (placeholders) and keep the SQL text constant. Validate identifiers such as table or column names against a fixed allowlist.",
    "verification": "unverified"
  },
  "confidence": {
    "level": "plausible",
    "reason": "Reported by builtin-code rule py-sql-fstring-var. Not confirmed: reachability and impact were not investigated."
  },
  "origin": [
    "builtin-code:py-sql-fstring-var"
  ],
  "reported_by": {
    "run_id": "20261122-120000-0demo0"
  },
  "status": "open"
}
```
<!-- finding-json:end -->

The same finding in `reports/report.md`, verbatim, pasted in by the same tool from the same scan:

<!-- finding-md:start -->
````markdown
### SPK-AD1F944E: SQL statement built with an f-string

**Severity:** CRITICAL 9.3. **Confidence:** plausible. **Status:** open.

#### Identity

- **Id:** `SPK-AD1F944E`
- **Title:** SQL statement built with an f-string
- **Location:** `api/db.py:54`
- **Class:** sql-injection
- **Surface:** code
- **CWE:** CWE-89
- **OWASP:** A03:2021 Injection
- **Status:** open

#### Severity

- **Label:** critical
- **Score:** 9.3 (CVSS 4.0)
- **Vector:** `CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:L/SC:N/SI:N/SA:N`

**Reasoning**

Default CVSS 4.0 vector for this class, assuming the flaw is reachable as it typically is. Not refined by investigation.

#### The flaw

A SQL statement is assembled from program values instead of being parameterized. If any of those values is influenced by a caller, the caller can change the meaning of the query.

- **Flow step 1, sink:** `api/db.py:54`

```text
sql = f"SELECT id, title FROM notes WHERE shared = 1 AND title LIKE '%{q}%'"
```

#### Exploitation scenario

**Preconditions**

- A request parameter, header, or stored value reaches a SQL query that is built by string concatenation
- The attacker can send requests to the affected endpoint

**Steps**

1. Send a request whose parameter closes the string literal and appends SQL (these steps are typical for this class of flaw; they were not confirmed for this code)
1. Confirm the injection from error messages, changed results, or response timing
1. Use UNION or boolean conditions to read other tables
1. Modify or delete rows where the database account has write access

**Chains into**

- Authentication bypass or account takeover using extracted credentials and session data
- Remote code execution when the database account can write files or run operating system commands

#### Proof of concept

- **Status:** not-run (no proof of concept was run)
- **Reason:** No model is configured, so this lead was not investigated or demonstrated.

#### Blast radius

**What the attacker gains**

- Read access to every table the database account can reach
- The ability to change or delete application records

#### Remediation

Pass values as bound parameters (placeholders) and keep the SQL text constant. Validate identifiers such as table or column names against a fixed allowlist.

- **Verification:** unverified

#### Confidence

- **Level:** plausible (a lead that was not confirmed)
- **Reason:** Reported by builtin-code rule py-sql-fstring-var. Not confirmed: reachability and impact were not investigated.

#### Origin

- **Found by:** builtin-code:py-sql-fstring-var
- **Reported by:** run 20261122-120000-0demo0, the rules alone, no model
````
<!-- finding-md:end -->

### How to read it

This is a deterministic lead. A built-in rule matched one line, and everything else in the finding says so:

- The flow has one step, the sink. Nobody traced where `q` comes from.
- The severity is the default vector for the class, and the reasoning says it was not refined.
- The first exploitation step ends with "(these steps are typical for this class of flaw; they were not confirmed for this code)".
- The proof status is `not-run` and the confidence is `plausible`, each with its reason.
- The remediation is the standard advice for the class, marked `unverified`.

A run with a model configured would add what is missing here: the flow traced from the request to the query with each step quoted from the file, a severity vector argued for this code, an independent review, a proof of concept run in the sandbox when a container runtime is present, and a patch checked against that proof. This page does not show such a finding, because none was produced for it.
