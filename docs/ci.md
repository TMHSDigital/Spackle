# CI

Spackle runs in CI two ways: through the GitHub Action in this repository, or as a plain binary in any other system. Both run the same `spackle scan`.

The default costs nothing. With no model configured a scan runs the deterministic stages only: the built-in rules and whichever external scanners are on the runner. Hosted runners have none of them, so in the Action that means the built-in rules alone unless you name scanners in the `scanners` input (see [External scanners](#external-scanners)). It needs no key and calls no model. You add a model when you want leads investigated.

## The GitHub Action

A complete workflow for pull requests:

```yaml
name: spackle

on:
  pull_request:
  push:
    branches: [main]

permissions:
  contents: read
  security-events: write

jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
      - uses: TMHSDigital/Spackle@v0.5.1
        with:
          version: v0.5.1
          fail-on: high
```

`contents: read` lets the job check out the code. `security-events: write` lets it upload the SARIF report to code scanning. Nothing else is needed.

`uses: TMHSDigital/Spackle@v0.5.1` pins the action's own steps. The `version` input chooses which Spackle release those steps install, and its default is `latest`. Set both to the same tag when you want the run to be repeatable.

What the action does, in order:

1. Downloads the release archive for the runner's operating system and architecture, and verifies it (see below).
2. With `scanners` set, installs those scanners at their pinned versions, checking each download's SHA-256.
3. Runs `spackle scan <path> --yes --format sarif,markdown,json --out <temp dir> --fail-on <fail-on>`, with `--no-fix` unless you set `fix: true`.
4. Appends the Markdown report to the job summary.
5. Uploads the SARIF report to code scanning, under the category `spackle`, or `spackle-<path>` for a scan of a subdirectory (see `sarif-category`). With `upload-sarif: false` it prints the findings as workflow annotations instead (the `github` report format), so a repository without code scanning still sees them on the changed lines of a pull request. Annotations are new in v0.3.0.
6. With `upload-run: true`, uploads the run directory as a workflow artifact.
7. Fails the job with the scan's exit code. The uploads run first, so a failing scan still shows its alerts.

The run is stored in `.spackle` in the workspace, which ignores itself in git (it holds a `.gitignore` of `*`), so a later step that commits the workspace does not commit the reports.

Release archives exist for Linux, macOS and Windows runners on x64 and arm64.

On Windows runners, the action at v0.3.0 and earlier tags cannot install Spackle: it unpacks the release archive with `unzip`, which current `windows-latest` images do not have, so the job stops at the install step with `unzip: command not found`. From v0.3.1 on, the action uses `unzip` when the runner has it and PowerShell's `Expand-Archive` otherwise. Linux and macOS runners are not affected.

### Inputs

| Input | Default | Meaning |
| :--- | :--- | :--- |
| `path` | `.` | Directory to scan, relative to the workspace |
| `version` | `latest` | Spackle release to install, for example `v0.5.1`. `latest` resolves the newest release |
| `fail-on` | `high` | Lowest severity that fails the job: `critical`, `high`, `medium`, `low` or `never`, or `kev` (see [Fail on known exploited vulnerabilities](#fail-on-known-exploited-vulnerabilities)). It is always passed to the scan, so `fail_on` in a committed `spackle.toml` does not apply in the Action |
| `fail-on-confidence` | empty | Lowest confidence a finding needs to count toward `fail-on`: `plausible` (every finding), `high` or `demonstrated`. Empty uses `fail_on_confidence` from a committed `spackle.toml`, whose default is `plausible` |
| `upload-sarif` | `true` | Upload the SARIF report to code scanning. Needs `security-events: write`. With `false`, the findings are printed as annotations instead (up to ten of each level), which need no permission |
| `sarif-category` | empty | Category the SARIF report is uploaded under. Code scanning keeps one analysis per category for a commit, so two uses of the action for one commit (two values of `path`, a matrix over services) need different categories, or the second upload replaces the first and its alerts are closed. Empty uses `spackle` when `path` is `.`, and otherwise `spackle-` followed by the path, with every character other than a letter, a digit, `.`, `_` and `-` turned into `-`. New in v0.3.0. |
| `upload-run` | `false` | Upload the run directory (ledger, reports, proofs, patches) as the artifact `spackle-run-<run id>`, so you can download it and run `spackle report` or `spackle verify` on it later. It holds code excerpts and proof output, so treat it as sensitive |
| `provider` | empty | Model provider: `anthropic`, `openai`, `openai-compatible`, `ollama` or `claude-code` (your own Claude subscription, see [Use a Claude subscription](#use-a-claude-subscription)). Empty runs the deterministic stages only, unless a committed `spackle.toml` has a `[model]` table (see below) |
| `model` | empty | Model name for the provider |
| `base-url` | empty | Endpoint of the provider. Required for `openai-compatible`, optional for the others |
| `budget-usd` | `2` | Hard cap on model spend for the run, in USD. Used only when `provider` is set |
| `fix` | `false` | Write and verify fixes. Off by default in CI; findings are still reported |
| `diff-base` | empty | Report only on files changed since this revision. See [Scan only what a pull request changed](#scan-only-what-a-pull-request-changed) |
| `diff-scope` | empty | With `diff-base`: `file` (the default) reports every lead in a changed file, `lines` only the leads on the changed lines. See [Scan only what a pull request changed](#scan-only-what-a-pull-request-changed) |
| `args` | empty | Extra arguments passed to `spackle scan`, split on spaces and line breaks, so the value may span several lines. One argument cannot contain a space, and a value with a quote character is refused with exit code 2 |
| `scanners` | empty | External scanners to install before the scan: a comma-separated list of `gitleaks`, `hadolint`, `osv-scanner`, `trivy`, `semgrep` and `checkov`, or `all`. Linux x64 runners only. Empty installs none. See [External scanners](#external-scanners) |
| `pentest-url` | empty | URL of a running application to pentest instead of scanning `path`. Refused unless the run was started by hand. See [Pentest on demand](#pentest-on-demand) |
| `scope-file` | empty | With `pentest-url`: path of the scope file that authorizes the pentest |
| `claude-code-version` | `2.1.358` | With `provider: claude-code`: the Claude Code version to install from npm when the runner has no `claude` command |
| `github-token` | the workflow token | Used to download the release and the scanners, and to verify the release's provenance |
| `spackle-dir` | empty | Directory that already holds a `spackle` binary. When set, no release is downloaded or verified. Meant for testing a build from source |

### Outputs

| Output | Meaning |
| :--- | :--- |
| `sarif` | Path of the SARIF report |
| `sarif-category` | Category the SARIF report is uploaded under: the `sarif-category` input, or one derived from `path` when that is empty |
| `exit-code` | Exit code of the scan: 0, 1, 2 or 3 (see [Exit codes](#exit-codes)) |
| `has-sarif` | `true` when the scan wrote a SARIF report |
| `run-id` | Id of the stored run. Empty when the scan was refused before a run was stored |
| `run-dir` | Directory of the stored run, in the workspace. It is gone when the job ends unless `upload-run` is set |
| `critical`, `high`, `medium`, `low` | Number of findings of that severity in the report, not counting dismissed ones. Findings that are fixed or accepted by a baseline are counted, so these can be above zero on a job that passes |
| `pentest-incomplete` | `true` when the model declined or failed part of a pentest, or a budget or request cap stopped it, so part of the target was not tested. Empty otherwise |

Give the step an `id` to read them:

```yaml
      - id: spackle
        uses: TMHSDigital/Spackle@v0.5.1
        with:
          fail-on: never
      - run: echo "Spackle exited ${{ steps.spackle.outputs.exit-code }}"
```

### Adding a model

Set `provider` and `model`, and pass the key through `env` from a repository secret. The action never takes a key as an input: Spackle reads keys only from environment variables.

```yaml
      - uses: TMHSDigital/Spackle@v0.5.1
        with:
          version: v0.5.1
          provider: anthropic
          model: claude-opus-5-5
          budget-usd: '2'
        env:
          ANTHROPIC_API_KEY: ${{ secrets.ANTHROPIC_API_KEY }}
```

The variable depends on the provider:

| Provider | Variable |
| :--- | :--- |
| `anthropic` | `ANTHROPIC_API_KEY` |
| `openai` | `OPENAI_API_KEY` |
| `openai-compatible` | `SPACKLE_API_KEY`, or the variable named by `api_key_env` in a file passed with `args: --config` |
| `claude-code` | `CLAUDE_CODE_OAUTH_TOKEN`, see [Use a Claude subscription](#use-a-claude-subscription) |

OpenRouter, DeepSeek and most other vendors go through `openai-compatible` with their `base-url`:

| Vendor | `base-url` | `model`, for example | Price |
| :--- | :--- | :--- | :--- |
| OpenRouter | `https://openrouter.ai/api/v1` | `anthropic/claude-opus-5-5` | Reported by OpenRouter with each request |
| DeepSeek | `https://api.deepseek.com` | `deepseek-v4-pro` | Needs a `[pricing]` entry, see below |
| Any other | the vendor's API root | the vendor's model name | Needs a `[pricing]` entry |

```yaml
          provider: openai-compatible
          base-url: https://openrouter.ai/api/v1
          model: anthropic/claude-opus-5-5
        env:
          SPACKLE_API_KEY: ${{ secrets.OPENROUTER_API_KEY }}
```

For a model that needs a price, commit a file with the `[pricing]` table and add `args: --config <file>`. [`.github/pentest/pricing.toml`](https://github.com/TMHSDigital/Spackle/blob/main/.github/pentest/pricing.toml) in this repository has DeepSeek's.

With a model, the run spends money, up to `budget-usd`. The action passes `--yes`, so nobody is asked to confirm the estimate: setting `provider` is the consent. If Spackle has no price for the model (every `openai` model, and most `openai-compatible` endpoints other than OpenRouter), the dollar cap cannot be enforced, so the scan is refused with exit code 2 and the message shows the `[pricing]` table to add to the config you pass with `args: --config`. To run under the token cap alone, set `args: --allow-unpriced`. See [config.md](config.md#pricing).

A committed `spackle.toml` in the scanned repository's working directory is read, but as an untrusted file: anyone who can change the repository, a pull request included, can change it. Its endpoints and key variables, `openai-compatible` models, `[pricing]`, `[scope]`, sandbox images and network, `pr`, `state_dir`, `[output] dir` and budget raises are not applied (see [config.md](config.md)), and the job log names what was left out. To use them, keep a config the workflow trusts and point at it with `args: --config path/to/spackle.toml`; a file named with `--config` is applied in full, so it should not be one a pull request can change.

The settings a found `spackle.toml` keeps can still narrow what the gate sees: `[output] fail_on_confidence` (when the `fail-on-confidence` input is empty), and `[scan] exclude`, `disable_rules`, `scanners` and `baseline`. A pull request that edits the file can use them to keep a finding from failing the job, as it could by editing the workflow itself. Where the check must hold against such a pull request, set `fail-on-confidence: plausible` and keep the scan settings in a config the workflow trusts, passed with `--config`, and review changes to `spackle.toml` and `.spackle-baseline.json` like code.

That file is read even when `provider` is empty. If it has a `[model]` table, the action runs that model, with `--yes`, under the file's `[budget]` (`usd` defaults to 5, and the file cannot raise it) instead of `budget-usd`, which is passed only when `provider` is set. The key variable for that provider must then be in the job's `env`, or every run exits 2 because the variable is not set. To keep a job free of model calls in a repository that commits a model, point `args: --config` at a file without a `[model]` table.

### Use a Claude subscription

`provider: claude-code` runs the model through Claude Code with your own Claude plan (Pro, Max, Ultra, Team or Enterprise) instead of an API key. This input value is new in the release after v0.5.1.

1. On your machine, run `claude setup-token` and approve it in the browser. It prints a token that is valid for one year.
2. Save the token as a repository secret named `CLAUDE_CODE_OAUTH_TOKEN`.
3. Pass it to the step:

```yaml
          provider: claude-code
          model: opus
        env:
          CLAUDE_CODE_OAUTH_TOKEN: ${{ secrets.CLAUDE_CODE_OAUTH_TOKEN }}
```

- The action installs the published Claude Code from npm when the runner has no `claude` command. Spackle never reads or stores the token: the CLI reads it from the environment.
- Use a token of your own plan, for your own work. Anthropic does not let a product run on its users' plan logins ([Claude Code legal terms](https://code.claude.com/docs/en/legal-and-compliance)), so do not share one token between people or offer a service on it.
- Claude Code prefers an API key to the token when both are set. When the token is set, the action hides `ANTHROPIC_API_KEY` and `ANTHROPIC_AUTH_TOKEN` from the scan, so the plan is what gets used.
- Runs count against the plan's usage limits. `budget-usd` is measured at list price and is not a bill.
- On a self-hosted runner where `claude` is installed and logged in, no token is needed.

### Pentest on demand

`pentest-url` runs [pentest mode](config.md#pentest-mode) against a running application. It never starts by itself: the action refuses any run that was not started by hand, whatever the workflow's triggers say. It is new in the release after v0.5.1, which is the first that has pentest mode.

Commit a scope file, which is the written authorization. Test only systems you own or are authorized in writing to test.

```toml
# ci/pentest-scope.toml
hosts = ["127.0.0.1:8080"]
allow_pentest = true
statement = "Throwaway copy of our own app, started by this job."
# lab_hosts = ["127.0.0.1:8080"]   # lets a proof read from the database or run a command
```

Then add a workflow whose only trigger is `workflow_dispatch`:

```yaml
name: pentest

on:
  workflow_dispatch:

permissions:
  contents: read

jobs:
  pentest:
    runs-on: ubuntu-latest
    timeout-minutes: 50
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
      - name: Start a throwaway copy of the app
        run: docker compose up --detach --wait
      - uses: TMHSDigital/Spackle@main   # pin a release once one after v0.5.1 is out
        with:
          pentest-url: http://127.0.0.1:8080/
          scope-file: ci/pentest-scope.toml
          provider: claude-code
          model: opus
          budget-usd: '5'
        env:
          CLAUDE_CODE_OAUTH_TOKEN: ${{ secrets.CLAUDE_CODE_OAUTH_TOKEN }}
```

Start it with "Run workflow" in the Actions tab, or with `gh workflow run pentest.yml`. GitHub shows the button once the file is on the default branch, and only to people with write access. Any provider works: see [Adding a model](#adding-a-model) for the API keys.

- **Test logins.** Without a login, a pentest sees only what an anonymous visitor can. Give the scope two [identities](config.md#identities-and-login-flows) and pass their user names and passwords in the step's `env`, so it can also try one user on the other's data.
- **What fails the job.** `fail-on` applies as in a code scan. Add `fail-on-confidence: demonstrated` to fail only on flaws Spackle proved.
- **When the model declines.** Models may refuse security testing, and a subscription can be stricter than an API account. A declined or failed task is reported as not tested, with a warning on the job and `pentest-incomplete: true`. When no task was tested, or three in a row were declined or failed, the job fails with exit code 3.
- **Public repositories.** Anyone can read the log and the job summary of a public repository, so there they show counts only. `upload-run: true` saves the full report and evidence as an artifact, which anyone signed in to GitHub can download. Use a private repository when the findings must stay private. In a private repository the summary holds the full report.
- **Code scanning.** A pentest is not uploaded to it: code scanning takes only findings that point at a file.

This repository has such a workflow, [`pentest.yml`](https://github.com/TMHSDigital/Spackle/blob/main/.github/workflows/pentest.yml), which tests the bundled demo app with a Claude subscription or an Anthropic, OpenRouter or DeepSeek key.

### Scan only what a pull request changed

By default a scan reports on the whole path, so the first pull request on an existing codebase fails on findings that were there before it. `diff-base` makes the gate about the change under review: only leads in files the pull request added or changed are reported, and with a model only those files are planned for investigation.

```yaml
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
        with:
          fetch-depth: 0
      - uses: TMHSDigital/Spackle@v0.5.1
        with:
          version: v0.5.1
          fail-on: high
          diff-base: ${{ github.event.pull_request.base.sha }}
```

`fetch-depth: 0` matters: the default checkout holds one commit, and git cannot compare against a base it does not have. The scan is then refused with exit code 2 and a message that says so. On a `push` event the expression is empty and the whole path is scanned.

The `diff-base` input and the `--since` flag behind it are new in v0.2.0. The v0.1.0 binary does not know the flag and exits with a usage error.

What a diff scan does and does not do:

- The changed files are the ones `git diff --diff-filter=ACMR <base>...HEAD` lists: added, copied, modified or renamed since the branch left the base. Deleted files and uncommitted work are not part of it.
- The built-in rules read only the changed files. The whole tree is still mapped, and the installed external scanners still run over the whole tree; their leads in other files are dropped before a scanner's lead cap applies. With a model the scan is also cheaper, because investigations are planned for the changed files only.
- A lead in an unchanged file is left out, and the report says how many were. A dependency lead is tied to its lockfile, so it is reported when the lockfile changed.
- With a model, an investigation that starts in a changed file may end in a finding located in an unchanged file that the changed code reaches. That finding is reported, at the place where the flaw is.
- Only the current content of the changed files is read, not the commits in between, and a full scan reads only the current tree. A credential committed in one commit of a pull request and removed in a later one is in the pushed history but in neither, so by default no scan reports it, gitleaks included. Such a credential must still be rotated: removing the line does not remove it from history. To catch it, add `--secrets-history` (or `[scan] secrets_history = true`) to a `--since` scan: the built-in secret rules then also read the lines each commit of the range added, and a value the current version of its file no longer holds is reported as "Secret in git history", located at the path and line of the commit that added it, which the finding names. The value itself is redacted as in every other secret finding. Merge commits are left out, and at most the newest 500 commits and 32 MiB of their changes are read (the seeder line says when that bound left older ones out). Such a finding is reported as the rule found it: there is no current code for a model to investigate. On a full scan the same option reads the whole history instead: see [Secrets in git history](#secrets-in-git-history).
- Findings that predate the change are not recorded by a diff scan. Run a full scan on the default branch to see them, and accept the ones you will not fix now with a [baseline file](#accept-known-findings-with-a-baseline).

By default a lead anywhere in a changed file is reported, so touching one line of an old file reports every lead already in it. `--diff-scope lines` (the Action's `diff-scope: lines`) reports only the leads on lines the change added or modified, and the report says how many leads elsewhere in the changed files were left out. A deletion counts as touching the lines on either side of it. A lead with no line, such as a vulnerable dependency in a lockfile, is still reported when its file changed. With a model, the scope narrows the leads the investigations start from; a finding an investigation reaches is still reported where the flaw is. `--diff-scope lines` works with `--changed` too, where a new file counts as changed on every line. Like `diff-base`, it is new in v0.2.0.

To scan work you have not committed yet, use `spackle scan . --changed` instead of `--since`. It reports only on files that differ from the last commit, staged or not, and on new files git does not ignore.

A pre-commit hook should judge what is being committed, so use `--staged` there. It reports only on files whose staged version differs from the last commit: an untracked scratch file or an unstaged edit to a file you are not committing does not block the commit. The staged content is read from the index, so a risky line you staged and then fixed only in the working tree still fails the hook: Spackle exports the staged files into a temporary directory under the state directory, runs the built-in rules and the external scanners on that, and removes it when the scan ends. In the usual case, where no tracked file has unstaged edits and no staged file has a `filter`, `ident` or `working-tree-encoding` attribute, the working tree holds exactly the staged content: it is then read in place with the cached map of the last commit, so the hook's time follows the size of the commit rather than of the repository, and the report says so. The report holds the repository's paths and says how many staged files also have unstaged edits, which were not scanned. `--diff-scope lines` takes the staged lines, numbered as in the staged version. With a model, a `--staged` scan writes no fixes, because a fix is built on the working tree; use `--changed` for fixes. A `--staged` run cannot be resumed. `--since`, `--changed` and `--staged` cannot be combined. As a git pre-commit hook (`.git/hooks/pre-commit`, made executable):

```sh
#!/bin/sh
exec spackle scan . --staged --offline --fail-on high --format terminal
```

With the [pre-commit](https://pre-commit.com) framework, add the hook from this repository to `.pre-commit-config.yaml`. The `spackle` hook builds Spackle from source with Go; `spackle-system` uses the `spackle` already on your PATH instead.

```yaml
repos:
  - repo: https://github.com/TMHSDigital/Spackle
    rev: v0.5.1
    hooks:
      - id: spackle
```

`--staged` and the hooks file are new in v0.2.0. Since v0.3.0 the staged content is read from the index, and a hook started with `GIT_DIR` set acts on the right repository; earlier versions read the working-tree version of the staged files.

The hooks run with `--offline`. When the repository's own `spackle.toml` names a model that would send requests to another machine (`anthropic` or `openai`), an offline scan drops that model with a note and runs the deterministic stages, so the hook keeps working in a repository that commits a `[model]` table for the Action. A config named with `--config` is still refused offline.

Every hook run is stored in the state directory (`.spackle/runs/<run-id>`), with reports that quote the flagged lines. Spackle writes `.spackle/.gitignore` holding `*` the first time it stores something there, so `git add -A` after the hook does not commit the runs; a `.gitignore` already in that folder is kept. A `state_dir` of another name gets the file only while it holds nothing but what Spackle put there. Nothing deletes hook runs on its own: `spackle runs prune --keep 20 --yes` keeps the newest twenty.

Pull requests from forks do not receive repository secrets, so a model step has no key there. Keep the deterministic default for those runs.

Proofs and fix checks need a container runtime on the runner. Without one, a model run still investigates and reports, and labels its findings as traced by reading the code.

### Secrets in git history

By default every scan reads files as they are now, so a credential that was committed and later deleted is not reported, although it is still in every clone and may still work. `--secrets-history` (or `[scan] secrets_history = true`) on a full scan of a directory that is a git repository runs the built-in secret rules over the lines every commit reachable from `HEAD` added:

```shell
spackle scan . --secrets-history
```

In the Action, pass it with `args: --secrets-history` and check out the whole history with `fetch-depth: 0` in `actions/checkout`.

- A value that a commit added and the current tree no longer holds is reported as "Secret in git history". The finding names the commit (short hash), its author date and the path, and is located at the line that commit added. A value still present at `HEAD` is not reported by this check: the scan of the current tree already reports it.
- A value that several commits added (added, removed and added again, or copied into another file) is reported once, at the oldest commit that added it, and the finding says how many other commits added it. The value is never written to the ledger, a report or a note, and never sent to a model: the snippet is redacted as in every other secret finding, and the finding names the value by its fingerprint.
- The fix is to rotate the credential first. Rewriting history (with `git filter-repo`, for example) is optional, and it does not help once the value was pushed, because clones, forks and caches keep the old commits.
- Merge commits are left out, and at most the newest 5,000 commits and 128 MiB of their changes are read. The seeder line says when that bound left older commits out.
- A directory that is not a git repository has no history: the report says the history was not scanned. A git URL target is cloned with its newest commit only, so only that commit is read, and the seeder line says so. Clone the repository with its full history and scan the directory to read all of it. A shallow checkout of a directory is read as far as it goes, and the seeder line says so too.
- With `--since` the option reads the commits of the range instead (see [Scan only what a pull request changed](#scan-only-what-a-pull-request-changed)). `--changed` and `--staged` scans read no history, and the report says so.
- gitleaks, when it is installed, still reads only the current tree. The history check uses the built-in rules only.

### Accept known findings with a baseline

A baseline file lets a team adopt the gate on an existing codebase without `fail-on: never`. A finding that matches one of its entries is reported with the status `accepted` and the entry's reason, in every format, but it does not fail the run. In SARIF it carries a suppression of kind `external`, which code scanning shows as dismissed.

1. Scan the default branch and write the file from that run: `spackle baseline latest --out .spackle-baseline.json --reason "existing before adoption"`. It holds one entry per open finding (and per finding with a patch available), with its id, fingerprint, class, title and location.
2. Commit the file and point scans at it, with `baseline = ".spackle-baseline.json"` under `[scan]` in a committed `spackle.toml`, or `--baseline .spackle-baseline.json` (in the Action, `args: --baseline .spackle-baseline.json`). The path is relative to the working directory, like `state_dir`.
3. Edit the reasons as you like. An entry may have `"expires": "YYYY-MM-DD"`: from that day on it accepts nothing, so the finding fails the gate again. The date is a day in UTC on every machine, so the entry stops at 00:00 UTC of that day: in a time zone west of UTC that is the evening before, and east of UTC a few hours into the day. `--expires 2027-03-01` writes that date on the entries the command adds.

To accept one finding of a later scan, a false positive for example, name it: `spackle baseline latest --finding SPK-1A2B3C4D --reason "false positive: the value is a constant" --expires 2027-03-01`. That adds an entry for the finding, or updates the one it already has (a reason or date you give replaces the old one), and leaves every other entry of the file as it is. `--finding` may be repeated. Without it the command rewrites the whole file from the run, which also accepts every other open finding of that run. `--finding` and `--expires` are new in v0.3.0.

Entries match by the finding's fingerprint, which is made from the flagged code and not its line number, so a finding that only moved stays accepted. Editing the flagged code changes the fingerprint, and the finding fails the gate again. Entries without a fingerprint match by finding id. An entry written before 0.4.1 for a finding on a line that holds a secret has an older form of the fingerprint, which included the name of the redaction rule; it still matches (through the finding's `prior_fingerprints`), and the run notes it so that `spackle baseline latest --out <file>` can rewrite it with the current form. A run lists the entries that matched no finding (the finding is gone or its code changed) and those that have expired, so the file can be kept current. Running `spackle baseline` again with the same `--out` rewrites the file from the newer run and keeps the reason and expiry of each entry that still matches. Entries that match nothing in that run are dropped, so the rewrite is refused when the run was a diff scan (`--since`, `--changed` or `--staged`) and entries would be lost: such a run holds only the findings of the changed files. Use `--finding` there. A baseline that cannot be read refuses the scan with exit code 2.

With a model configured, an accepted entry also reaches the reviewer: when it checks a finding whose code matches the entry's fingerprint, the entry's reason is shown to it as context it may confirm or reject. Expired entries and entries without a fingerprint are not shown. See [Earlier decisions](config.md#earlier-decisions), which also covers how a scan uses the dismissals of earlier runs.

### Accept a finding in the code

A comment on the flagged line, or on the line above it, accepts a finding next to the code, where it is reviewed with the change and follows the code when it moves:

```go
rows, err := db.Query("SELECT * FROM t WHERE id = " + id) // spackle:ignore sql-injection -- id is an integer the router parsed
```

```python
# spackle:ignore py-sql-fstring -- q is a column name from a fixed list
cur.execute(f"SELECT {q} FROM t")
```

The form is `spackle:ignore <rule or class> -- <reason>`, in the comment syntax of the file's language (`//` or `/* */`, `#`, `--`, `<!-- -->`). It names one finding class (`sql-injection`, see [findings.md](findings.md)) or one rule id of the scanner that found it (`py-sql-fstring`); there is no blanket or wildcard ignore, and a comment without a rule or class or without a reason accepts nothing. A finding it matches is treated like one a baseline entry accepts: reported with the status `accepted` and the comment's reason, it does not fail the run, the report says which comment accepted it, and in SARIF its suppression has the kind `inSource` instead of `external`. When the baseline file also matches the finding, the baseline entry is the one applied.

The comments are content of the scanned code, so they only change the status of a finding they match, after it was investigated: they do not change what is planned or read, the budget, the scope or what a tool may do. A run lists every comment that accepted a finding, so a reviewer sees what the code asked to hide, every comment that matched no finding on its line or the line below, and every comment that accepts nothing and why. A scan reads at most 1,000 of them. To leave acceptance to a reviewed baseline file only, set `inline_suppressions = false` under `[scan]`.

### SARIF and code scanning

The report is SARIF 2.1.0. What it carries:

- One result per finding that is not dismissed. Dismissed findings are left out.
- One rule per finding class and severity, with CWE tags. Code scanning shows every result with its rule's severity, so the findings at a class's highest severity use the class as their rule id (`supply-chain`), a lower severity gets its own rule (`supply-chain/low`), and unscored findings of a scored class `supply-chain/unscored`.
- `level`: `error` for critical and high, `warning` for medium, `note` for low and none.
- `security-severity`: the CVSS 4.0 score, on each result and, as the highest score of its results, on each rule, which is where code scanning reads its severity labels from. Unscored findings carry none.
- Two fingerprints. `spackle/v1` is the finding id, derived from the class and the location (and the rule, for a finding made straight from a rule hit), so the same flaw keeps its alert across runs. `spackle/content/v1` is derived from the class, the file and the text of the flagged lines instead of the line number, so a finding moved by an edit elsewhere in the file keeps it too. For a finding on a line that holds a secret it is the form earlier versions sent (`prior_fingerprints` in the JSON report), so an existing alert is not closed and opened again.
- `confidence` and `proof_status` as result properties.
- A suppression on each accepted finding: kind `external` when the baseline file accepted it, `inSource` when a `spackle:ignore` comment did.

Set `upload-sarif: false` to skip the upload and handle the file yourself through the `sarif` output.

### External scanners

Spackle runs Semgrep, gitleaks, osv-scanner, Trivy, hadolint and Checkov when it finds them on `PATH`, and GitHub's hosted runners have none of them. The `scanners` input installs the ones you name, at the releases Spackle's adapters are tested against:

```yaml
      - uses: TMHSDigital/Spackle@v0.5.1
        with:
          version: v0.5.1
          scanners: gitleaks,hadolint,osv-scanner
```

The `scanners` input is new in v0.3.0. The action at an earlier tag does not have it, so with such a tag no scanner is installed and the scan runs the built-in rules alone.

The versions and SHA-256 hashes are pinned in [`.github/scanners/pins.env`](../.github/scanners/pins.env) of the action, the same file the repository's own scanner tests install from, so `uses: TMHSDigital/Spackle@<tag>` pins the scanners too. gitleaks, hadolint, osv-scanner and Trivy are release files: each is downloaded with the GitHub CLI and checked against its pinned hash before it is extracted, and a file that does not match fails the job before anything runs. Semgrep is installed from PyPI with `pipx` at its pinned version; pip checks no hash for it or for its dependencies. Checkov's wheel is downloaded from PyPI and checked against its pinned hash, then installed with `pipx`; its dependencies are not checked. The scanners go into the runner's temporary directory and are on `PATH` for the scan step only.

The pinned files are Linux x64 builds, so on any other runner a non-empty `scanners` fails the job with a message that says so. A name that is not one of the six, or `all`, fails it too.

gitleaks and hadolint work offline. osv-scanner and Trivy download vulnerability databases and Semgrep downloads its rules (unless `[scan.semgrep] config` names only local rule paths, see [config.md](config.md)), so those three need network access from the runner. Checkov is installed with its policies; it runs with `--skip-download`, and Spackle keeps it out of `--offline` runs all the same. Each scanner appears in the job summary's seeder table with its version, its lead count, and any error. `[scan] scanners` in the config still chooses which of the installed scanners run.

### How the action verifies what it downloads

The install step does three things before it runs anything:

1. Downloads the archive and `checksums.txt` from the release with the GitHub CLI.
2. Checks the archive's SHA-256 against its line in `checksums.txt`.
3. Runs `gh attestation verify <archive> --repo TMHSDigital/Spackle --signer-workflow TMHSDigital/Spackle/.github/workflows/release.yml`, which checks that the archive carries build provenance from this repository's release workflow and from no other workflow of the repository.

If either check fails, the step fails and Spackle is never run. Action inputs reach the scan through environment variables and as separate arguments. They are never interpolated into the script.

## Exit codes

| Code | Meaning | In the action |
| :--- | :--- | :--- |
| 0 | The scan ran. No unresolved finding at or above `fail-on` | The job passes |
| 1 | The scan ran. At least one unresolved finding at or above `fail-on` | The job fails, after the SARIF upload |
| 2 | Refused before running: bad arguments, bad configuration, or missing authorization | The job fails |
| 3 | The run itself failed | The job fails |

`fail-on: kev` (`--fail-on kev`) uses the same codes, with "at or above `fail-on`" read as "known exploited".

A finding is unresolved when its status is `open` or `patch-available`. A patch that Spackle wrote and checked is not applied to the code that was scanned, so such a finding still fails the job until the patch is merged and a later scan or `spackle verify` no longer reproduces it. Fixed and dismissed findings do not count toward the threshold. The SARIF report agrees with this rule: unresolved findings keep the level of their severity, and a fixed finding is listed at level `note`. `fail-on: never` makes a successful scan exit 0 whatever it found.

`fail-on-confidence` (`--fail-on-confidence`, `[output] fail_on_confidence`) narrows the gate further: with `high`, only findings a model traced end to end or proved count, and unconfirmed leads are reported without failing the job; with `demonstrated`, only findings whose proof of concept ran. Without a model every finding is `plausible`, so `high` or `demonstrated` never fails a deterministic scan. SARIF levels still follow severity.

## Scripts and agents

Every command can be driven by a program. Three flags are for that, and they work on every command and in any position. They are new in v0.4.0.

**`--json`** makes standard output one JSON document and nothing else. Text for people, progress and warnings go to standard error. No question is asked. The document is the same for every command:

```json
{
  "schema": "spackle.cli/v1",
  "command": "runs compare",
  "exit_code": 0,
  "result": { "older": "...", "newer": "...", "new": [], "gone": [], "still_present": [] },
  "error": null
}
```

- `command` is the command with its subcommand, where it has one.
- `exit_code` is the code the process exits with.
- `result` is what the command produced, in the form of that command (the table below), or `null` when it was refused or failed before it produced anything.
- `error` is `null`, or with exit code 2 or 3 an object whose `message` is the reason the command printed on standard error.
- `schema` changes only when a field is removed or changes meaning. A new field does not change it, so read the fields you know and ignore the rest.

The JSON Schemas are in [`docs/schema`](https://github.com/TMHSDigital/Spackle/tree/main/docs/schema): `envelope.schema.json` for the document, and one file per result. The tests validate the output of every command against them.

| Command | `result` | Schema | Exit codes |
| :--- | :--- | :--- | :--- |
| `scan` | The JSON report, as `report.json` | `scan` | 0, 1 findings at the threshold, 2, 3 |
| `scan --dry-run` | What would be read and what it would cost | `scan-dry-run` | 0, 2, 3 |
| `debug` | The JSON report of the debug run | `scan` | 0, 1 the failure is still open or the run ended early, 2, 3 |
| `report` | The JSON report of the stored run (with `--finding`, of those findings) | `scan` | 0, 2, 3 |
| `verify` | Each finding's retest outcome (by its stored proof, a rescan, or none) and the counts | `verify` | 0 (also for a run with no findings, with empty `outcomes`), 1 a finding still reproduces or could not be retested (findings accepted in a baseline do not count), 2, 3 |
| `runs` | The stored runs, newest first | `runs` | 0, 2, 3 |
| `runs compare` | New, gone and still present findings | `runs-compare` | 0, 1 with `--fail-on` and a new finding at it, 2, 3 |
| `runs verify` | The chain check of one run | `runs-verify` | 0, 1 the chain is broken, 2, 3 |
| `runs prune` | The runs deleted and those that could not be | `runs-prune` | 0, 2 (also when `--yes` is missing), 3 |
| `baseline` | The baseline and where it was written | `baseline` | 0, 2, 3 |
| `rules` | The built-in rules | `rules` | 0, 2 |
| `doctor` | Every check with its status | `doctor` | 0, 2 a required check failed (the result is still there) |
| `intel`, `intel update` | What the exploitation data cache holds | `intel` | 0, 2, 3 the download failed |
| `engagement new` | The engagement | `engagement` | 0, 2 |
| `scorecard` | The CPG scorecard of a run and a questionnaire | `scorecard` | 0, 2, 3 |
| `ad review` | The Active Directory review | `ad-review` | 0, 2, 3 |
| `ad passwords` | The password audit: counts and account names, never a hash | `ad-passwords` | 0, 2, 3 |
| `mailtest send` | The test id, the manifest path and each message sent, with whether the relay accepted it | `mailtest-send` | 0, 2, 3 (also when the relay accepted no message) |
| `mailtest results` | The mail filter test results | `mailtest-results` | 0, 2, 3 |
| `m365 hunt` | The takeover hunt | `m365-hunt` | 0, 2, 3 |
| `m365 scuba` | The JSON report of the run the ScubaGear results were imported into | `scan` | 0, 1 findings at the threshold, 2, 3 |
| `recon` | The inventory of the domain | `recon` | 0, 2, 3 |
| `scope add` | The scope file and the hosts added | `scope-add` | 0, 2 |
| `exposure dmarc` | The senders of the DMARC reports and those a reject policy would refuse | `exposure-dmarc` | 0, 2 |
| `exposure lookalikes` | The lookalike domains, and the registered ones with `--resolve` | `exposure-lookalikes` | 0, 2 |
| `exposure breaches` | The domain's accounts in known breaches | `exposure-breaches` | 0, 2, 3 |
| `scorecard --questionnaire` | The questions, with what each maps to | `scorecard-questionnaire` | 0, 2 |
| `engagement list` | The engagements | `engagement-list` | 0, 2, 3 |
| `engagement show`, `engagement report` | The merged report of the engagement's runs | `engagement-report` | 0, 2, 3 |
| `engagement close` | The final state that was recorded | `engagement-close` | 0, 2, 3 |
| `bench` | The results and their file, or with `--table` the table | `bench` | 0, 2, 3 |
| `version` | Version, commit and build date | `version` | 0 |
| `completion` | The shell and its completion script | `completion` | 0, 2 |
| `config` | Every effective setting with its origin, the keys of a found file that were not applied, and the variables it names (never their values) | `config` | 0, 2 |
| `help` | The commands and the exit codes | `help` | 0 |

Exit code 2 means the command did not run: bad flags, bad configuration, a refused target, or a question that could not be asked. The one exception is `doctor`, which exits 2 when a required check fails and still prints its result. Exit code 3 means it ran and failed. With `--json`, `error.code` tells these apart: `usage`, `not_ready` (doctor) or `failed`. `spackle mcp` is the exception to `--json`: the server already speaks JSON-RPC on standard output, and `mcp --json` is refused with exit code 2 (and a document that says so).

With `--json`, `scan`, `debug` and `report` still write the formats named with `--format` to `--out`, or leave them in the run directory; none is printed. The commands that had `--format json` before keep it, and it prints the `result` alone, without the document around it.

**`--events ndjson`**, on `scan`, `debug` and `verify`, writes the run's events to standard output as they happen, one JSON object per line:

```shell
spackle scan . --yes --events ndjson --out spackle-report --format sarif
```

Each line is a ledger event exactly as the run's `ledger.jsonl` holds it (`seq`, `prev`, `ts`, `type`, `data`, and `parent` where one event caused another), so secrets are redacted as in the ledger and the lines can be checked against the stored run. The types are the ledger's: `run.start`, `map`, `seeder`, `lead`, `intent`, `model.call`, `tool.call`, `sandbox.run`, `http.exchange`, `coverage`, `scope.rule`, `verdict`, `draft.reject`, `finding.upsert`, `budget.skip`, `note`, `evidence` and `run.end`. Events come in ledger order. Investigations that run in parallel are written to the ledger one investigation at a time, in plan order, so their events arrive when their investigation is committed, not interleaved.

The last line is always a summary with the type `run.summary`, which is not in the ledger: `data` has `command`, `exit_code` and, once a run exists, `run_id`, `run_dir`, `outcome`, `findings` and `counts`; with exit code 2 or 3 it has `error`. A command refused before a run exists writes that one line. Reports are not printed with `--events`: name `--out`, or read them from `run_dir`. `--events` cannot be combined with `--json`, `--format json` or `--dry-run`. `event.schema.json` and `summary-event.schema.json` describe the lines.

**`--no-input`** never asks a question, even on a terminal. Where one would be asked (the cost of a paid run, the typed confirmation of a running target, deleting runs) the command stops with exit code 2 and says which flag answers it: `--yes`, `--authorize`. `--json` implies it. `--yes` still means what it did: accept the cost estimate and delete without asking.

Nothing else needs turning off for a headless run: color is written only to a terminal (and never with `NO_COLOR` set or `TERM=dumb`), there is no spinner, and progress is plain lines on standard error.

## Other CI systems

Spackle is one static binary. Download a release archive, verify it, and run it, or run the job in the [CI job image](#the-ci-job-image).

```shell
# Verify, with cosign 3 and the GitHub CLI
cosign verify-blob checksums.txt \
  --bundle checksums.txt.sigstore.json \
  --certificate-identity-regexp 'https://github.com/TMHSDigital/Spackle/.github/workflows/release.yml@refs/tags/v.*' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
sha256sum --ignore-missing -c checksums.txt
gh attestation verify spackle_<version>_linux_amd64.tar.gz --repo TMHSDigital/Spackle \
  --signer-workflow TMHSDigital/Spackle/.github/workflows/release.yml

# Scan
spackle scan . --yes --format sarif,markdown --out spackle-report --fail-on high --no-fix
```

[SECURITY.md](../SECURITY.md#verify-a-release) explains each check and gives the Windows and container image forms. The reports land in `spackle-report/report.sarif` and `spackle-report/report.md`. Status lines go to standard error. Use the exit code to pass or fail the job. All nine formats are also kept under `.spackle/runs/<run-id>/reports/`.

To add a model, export the key variable from your CI system's secret store and pass `--provider`, `--model` and `--budget-usd`, or commit a `spackle.toml`. To report only on what a change touched, pass `--since <base revision>` after fetching that revision.

### Fail on known exploited vulnerabilities

`--fail-on kev` fails the job when a finding that is still open is in CISA's Known Exploited Vulnerabilities catalog, whatever its CVSS severity, and on nothing else. It needs the exploitation data cache, which a scan only reads: download it first with `spackle intel update`, in the same state directory.

```shell
spackle intel update
spackle scan . --yes --format sarif,markdown --out spackle-report --fail-on kev --no-fix
```

`spackle intel update` downloads the full KEV catalog (a few megabytes) and the full EPSS file (about 10 MB) and exits 3 when a download fails, leaving any earlier cache as it was. A scan with no cache still runs, but no finding is known exploited, so `--fail-on kev` passes; the report's notes say the data is missing. The findings it checks come from osv-scanner and Trivy, so install at least one of them (the Action's `scanners` input does).

To avoid downloading on every job, keep `.spackle/cache/intel` in your CI system's cache with a key that changes once a day, and run `spackle intel update` only when the restored cache is from an earlier day. If the update fails because the network is down, the scan uses the restored cache, and its notes say how old it is. On GitHub Actions:

```yaml
      - id: day
        run: echo "day=$(date -u +%Y-%m-%d)" >> "$GITHUB_OUTPUT"
      - uses: actions/cache@55cc8345863c7cc4c66a329aec7e433d2d1c52a9 # v6.1.0
        with:
          path: .spackle/cache/intel
          key: spackle-intel-${{ steps.day.outputs.day }}
          restore-keys: spackle-intel-
      - run: spackle intel update || echo "Using the cached exploitation data."
      - run: spackle scan . --yes --format sarif --out spackle-report --fail-on kev --no-fix
```

With `fail-on: kev` the Action runs `spackle intel update` before the scan, in the default state directory (`.spackle` in the working directory). If the download fails, the step stops with exit code 3 rather than pass a gate it cannot check. With other `fail-on` values it does not download the data, so findings are not marked known exploited unless an earlier step of the job put the cache in place, as above.

### The CI job image

`ghcr.io/tmhsdigital/spackle:<tag>-ci` is the same binary on Debian slim, with `/bin/sh`, `bash`, `git` and CA certificates, and no entrypoint, so a CI system can run a job's script inside it. `latest-ci` follows the newest release. It is signed and has build provenance like the main image (`ghcr.io/tmhsdigital/spackle:<tag>`, which has no shell and stays as it is); verify it with the `cosign verify` and `gh attestation verify` commands in [SECURITY.md](../SECURITY.md#verify-a-release), with the `-ci` tag. The first release to publish it is the one after v0.5.1.

The examples below name `latest-ci` so they do not go stale. In your pipeline, pin a release tag (`v<version>-ci`), or better the digest you verified, so the image you checked is the one that runs.

The image runs as root, because the CI systems below expect to: Azure Pipelines adds its own user, GitLab and Bitbucket run as the image's user, and Jenkins passes its own `-u`. Git is set to trust every directory (`safe.directory`), since the checkout is often owned by another user than the job; the setting is in the file `GIT_CONFIG_GLOBAL` names, so a `~/.gitconfig` of your own is not read in this image. `tools/ciimage/smoke.sh` runs a scan with `--since` in the image the way each of these systems starts a job, and CI runs it on every change. The hosted services themselves (their SARIF tabs and plugins) are not exercised by it.

### GitLab CI

`--format gitlab-sast` writes `report.gl-sast.json`, a GitLab SAST report (schema 15.2.5). Attach it as a `sast` report and GitLab shows the findings in the merge request security widget and the project's vulnerability report. It holds the findings that can fail the job under `--fail-on`: open ones and ones with a patch available. Fixed, accepted and dismissed findings are left out.

```yaml
spackle:
  stage: test
  image: ghcr.io/tmhsdigital/spackle:latest-ci
  script:
    - spackle scan . --yes --format gitlab-sast,markdown --out spackle-report --fail-on high --no-fix
  artifacts:
    when: always
    paths:
      - spackle-report/
    reports:
      sast: spackle-report/report.gl-sast.json
```

Without the image (a runner that cannot pull from ghcr.io, or before the first release that has it), download and verify a release archive in the job instead, as in [Other CI systems](#other-ci-systems).

`--format gitlab-sast` is new in v0.3.0. An earlier binary refuses it as an unknown report format and exits with code 2.

`when: always` keeps the report when the scan fails the job. The merge request widget compares the report with the one from the target branch, so run the job on the default branch too.

### Azure Pipelines

A container job runs every step in the image. Microsoft's [SARIF SAST Scans Tab](https://marketplace.visualstudio.com/items?itemName=sariftools.scans) extension shows SARIF files published as the `CodeAnalysisLogs` artifact on the build's Scans tab.

```yaml
jobs:
  - job: spackle
    pool:
      vmImage: ubuntu-latest
    container: ghcr.io/tmhsdigital/spackle:latest-ci
    steps:
      - script: spackle scan . --yes --format sarif,markdown --out spackle-report --fail-on high --no-fix
        displayName: Spackle
      - task: PublishBuildArtifacts@1
        condition: always()
        inputs:
          PathtoPublish: spackle-report/report.sarif
          ArtifactName: CodeAnalysisLogs
```

### Jenkins

With the Docker Pipeline plugin, `agent { docker }` runs the stages in the image as the Jenkins user. That user has no home directory in the image, so `HOME` is set to `/tmp`, where Spackle keeps its user configuration. The [Warnings Next Generation](https://plugins.jenkins.io/warnings-ng/) plugin reads the SARIF file.

```groovy
pipeline {
  agent {
    docker {
      image 'ghcr.io/tmhsdigital/spackle:latest-ci'
      args '-e HOME=/tmp'
    }
  }
  stages {
    stage('Spackle') {
      steps {
        sh 'spackle scan . --yes --format sarif,markdown --out spackle-report --fail-on high --no-fix'
      }
    }
  }
  post {
    always {
      recordIssues(tools: [sarif(pattern: 'spackle-report/report.sarif')])
      archiveArtifacts artifacts: 'spackle-report/**', allowEmptyArchive: true
    }
  }
}
```

### Bitbucket Pipelines

```yaml
image: ghcr.io/tmhsdigital/spackle:latest-ci

pipelines:
  default:
    - step:
        name: Spackle
        script:
          - spackle scan . --yes --format sarif,markdown --out spackle-report --fail-on high --no-fix
        artifacts:
          - spackle-report/**
```

Bitbucket clones 50 commits by default. To report only on what a pull request changed, run the step under `pull-requests`, fetch the target branch with `git fetch origin "$BITBUCKET_PR_DESTINATION_BRANCH"`, and pass `--since "origin/$BITBUCKET_PR_DESTINATION_BRANCH"`.

### Other SARIF consumers

`report.sarif` is SARIF 2.1.0, and any tool that reads SARIF can take it. Its file locations are relative to the scanned directory, with `uriBaseId` `%SRCROOT%`, so scan the repository root (`spackle scan .`) for paths a consumer can match to its own checkout.

- SonarQube: `sonar.sarifReportPaths=spackle-report/report.sarif` imports the results as external issues.
- DefectDojo: import the file with the scan type "SARIF".
- Azure DevOps and Jenkins: as above.

## Scheduled rescans

A checkup that repeats every week or month should tell you what changed, not hand you the whole report again. `spackle scan --compare-to latest` compares the scan it just finished with the newest earlier run of the same target in the state directory, and writes a change report: findings that are new, fixed (the earlier scan found them and this one does not, or dismissed them), changed (another severity, status or line) and still open.

```shell
spackle scan . --yes --no-fix --fail-on never --compare-to latest --notify changes.md
```

- The change report is written as `changes.md`, `changes.html` and `changes.json` beside the run's reports (`.spackle/runs/<run-id>/reports/`), and into `--out` when that is set. Standard error gets a short text form. `changes.json` has `new`, `fixed`, `changed` and `still_open`, each a list of findings with `id`, `title`, `severity`, `location` and `status`.
- `changes.json` has `schema` `spackle.changes/v2` and is described by [changes.schema.json](schema/changes.schema.json). Its groups relate to `spackle runs compare` (`spackle.compare/v2`) as follows: `new` is `new`, `fixed` is `gone` (a finding the newer scan dismissed is in it too), `not_found_again` is `not_found_again`, and `changed` with `still_open` together are `still_present`.
- A finding of the earlier run that this run did not report is `fixed` only when its flagged lines are changed or gone in this run's code (read from the scanned directory as it is now), or, for a running target, when this run checked its endpoint. It is `not_found_again` when its code is unchanged, its endpoint was not checked, or a budget cap stopped this run; `reason` says which. Version 1 put both in `fixed`, which claimed a fix whenever a model missed a finding. When the two runs used different models, the report says so and its groups read as found only by the newer model, found only by the older model, and found by both. `--fail-on` still acts on new findings only.
- `--notify <file>` also writes the Markdown form to a file of your choice, for a mail command or a job summary.
- `--compare-to <run-id>` compares with that run instead. The first scan of a target has nothing to compare with: it says so and exits as a scan without the flag would.
- The runs must share a state directory, so keep `.spackle` between scheduled jobs.
- It works for a directory and for a running target. It is refused with `--since`, `--changed` and `--staged`: a scan of changed files would list every finding elsewhere as fixed.
- The exit code is the scan's. Add `--fail-on never` when the job should fail only if the scan itself fails, and read `changes.json` to decide what to do. `spackle runs compare <older> <newer> --fail-on high` exits 1 only when a new finding is at that severity.

To be told without opening a file, name an environment variable in a configuration file you pass with `--config`, and put the address of your receiver in it:

```toml
[output]
notify_url_env = "SPACKLE_NOTIFY_URL"
```

When a scan with `--compare-to` finds that something is new, fixed or changed, Spackle sends one POST request to that address with a JSON body ([notify.schema.json](schema/notify.schema.json), `schema` `spackle.notify/v1`): `text`, the change report as plain lines (at most 20 findings per group), and `changes`, the content of `changes.json`. Nothing is posted when nothing changed, when no earlier run exists, without `--compare-to`, or with `--offline`. The address must be `https` (plain `http` only to this machine), a redirect is not followed, and the address is never printed, because such addresses usually hold a token. A variable that is unset or holds no usable address stops the scan before it starts with exit code 2; a receiver that does not answer with a 2xx status makes the command exit 3 when it would otherwise exit 0. The setting is not taken from a `spackle.toml` found in the working directory. There is no default destination. [PRIVACY.md](PRIVACY.md) says what the request holds.

A scheduled GitHub Actions workflow, which keeps the state directory in the cache and puts the change report in the job summary (`--compare-to` is new in v0.4.0):

```yaml
name: spackle weekly

on:
  schedule:
    - cron: "0 6 * * 1"
  workflow_dispatch:

permissions:
  contents: read

jobs:
  rescan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
      - uses: actions/cache@55cc8345863c7cc4c66a329aec7e433d2d1c52a9 # v6.1.0
        with:
          path: .spackle
          key: spackle-state-${{ github.run_id }}
          restore-keys: spackle-state-
      - uses: TMHSDigital/Spackle@<release tag>
        with:
          version: <release tag>
          fail-on: never
          upload-sarif: false
          args: --compare-to latest --notify changes.md
      - name: Change report
        if: always()
        run: if [ -f changes.md ]; then cat changes.md >> "$GITHUB_STEP_SUMMARY"; fi
```

With cron on Linux or macOS, on the first day of each month at 06:00, mailing the change report when one was written:

```shell
0 6 1 * * cd /srv/app && rm -f /tmp/spackle-changes.md && spackle scan . --yes --no-fix --fail-on never --compare-to latest --notify /tmp/spackle-changes.md 2>>/var/log/spackle.log; [ -f /tmp/spackle-changes.md ] && mail -s "Spackle changes" you@example.org < /tmp/spackle-changes.md
```

With Windows Task Scheduler, weekly on Monday at 06:00 (one line, in PowerShell):

```powershell
schtasks /Create /TN "Spackle weekly rescan" /SC WEEKLY /D MON /ST 06:00 /TR "powershell -NoProfile -Command Set-Location C:\src\app; spackle scan . --yes --no-fix --fail-on never --compare-to latest --notify C:\reports\spackle-changes.md"
```

A scheduled scan with a model spends money without anybody watching: set `--budget-usd`, and remember that `--yes` is what lets it run with no terminal.

## Two rules for CI

**`--yes` is required.** CI has no terminal. Without `--yes`, a run that would call a paid model is refused, because a pipe is not consent to spend money. With `--yes`, Spackle never prompts: the budgets and any authorization must come from flags or from the config file. A deterministic scan of a directory does not prompt either way, but pass `--yes` so the job never waits on a question.

**A running target in CI needs a committed scope file.** A URL target always goes through the authorized-scope gate. With `--yes`, or with no terminal, the typed confirmation is not offered, so the scope must come from `--authorize <scope-file>`, or from a `[scope]` table in a config named with `--config` (in the Action, `args: --config spackle.toml`). A `[scope]` table in a `spackle.toml` that Spackle only finds in the working directory is dropped, because a pull request could widen it; keep the scope file or config in a place, and the workflow in a form, the pull request cannot change. Without a scope the run is refused with exit code 2 and nothing is sent.

```shell
spackle scan http://localhost:8081 --yes --authorize ci/scope.toml --format sarif --out spackle-report
```

```toml
# ci/scope.toml
hosts = ["localhost:8081"]
statement = "Ephemeral instance started by this CI job."
```

Commit the scope file so the authorization is reviewed like any other change. The file format and the matching rules are in [config.md](config.md#scope).
