# Engagements

A client checkup is rarely one scan. You might scan two repositories and the running application, under one signed authorization, and deliver one report. An engagement holds that together: the client, the authorization document, the scope, and every run made for it. `spackle engagement report` merges the findings of those runs into one report, written with your own library of finding write-ups.

Everything stays in the state directory, in `engagements/<name>/`. There is no server and nothing is uploaded.

## Walkthrough

### 1. Create the engagement

```shell
spackle engagement new acme-2027-q1 \
  --client "Acme Ltd" \
  --contact "Dana Reyes, security@acme.example" \
  --start 2027-01-04 --end 2027-01-29 \
  --authorization ./acme-sow-signed.pdf \
  --dir ~/clients/acme/orders-api \
  --dir ~/clients/acme/web \
  --scope-file ./acme-scope.toml
```

- The name is 1 to 63 lowercase letters, digits, dots, dashes and underscores.
- `--client` and `--authorization` are required. Spackle records the authorization document's path and its SHA-256. Every report says whether the document still has that hash. If the document was changed or cannot be read, the report says so in bold and the command warns on standard error.
- `--dir` names a directory whose code may be scanned for the engagement. Repeat it for each repository. A scan of the directory or of anything inside it is in scope.
- `--start` and `--end` are the dates of the authorized test window, `YYYY-MM-DD`, both included. Running targets are probed only within them (see below). Either may be left out.
- `--scope-file` is a scope file for running targets, the same file `spackle scan --authorize` takes (see [config.md](config.md)). Spackle copies it into the engagement folder, so editing the original later cannot widen the engagement's scope.
- An engagement needs at least one `--dir` or a `--scope-file`.

### 2. Scan for it

```shell
spackle scan ~/clients/acme/orders-api --engagement acme-2027-q1
spackle scan https://staging.acme.example --engagement acme-2027-q1 --yes
```

A scan with `--engagement` must stay inside the engagement's scope. Spackle refuses it with exit code 2, before anything is read or sent, when:

- the directory is not one of the engagement's directories or inside one, judged after symbolic links are resolved;
- the URL's host is not in the engagement's scope file;
- the engagement has no scope file and the target is a running application;
- `--authorize` is also given: the engagement's scope replaces it, and the `[scope]` of a config file is not used either;
- the target is a git URL: clone it into one of the engagement's directories and scan that;
- the engagement is closed.
- the target is a running application and today, in your local time, is before the engagement's `--start` date or after its `--end` date. A directory scan outside the dates goes ahead with a warning, since it sends nothing to the client.

Once the run is stored, the scan adds it to the engagement and says so: `Added run <id> to engagement acme-2027-q1.` Every other flag of `scan` works as usual, including a model, `--resume` and `--fix`.

### 3. Write the report

```shell
spackle engagement report acme-2027-q1 --out acme-report.md
spackle engagement report acme-2027-q1 --format json --out acme-report.json
spackle engagement show acme-2027-q1     # a short summary on the terminal
```

The Markdown report has:

- A cover: the client, contacts, dates, and the authorization file name with its SHA-256 and whether it still matches.
- **Scope:** the directories and hosts.
- **Method:** each run with its kind, target, mode, start date, outcome and finding count. Each run's full report is still `spackle report <run id>`.
- **Findings:** one table of every finding merged across the runs, with its status across the engagement.
- **Finding classes:** the write-up of each class that has a finding, from your library.
- **Finding details:** each finding in short, with the runs that found it (its evidence), what the flaw is, and the fix.

Findings are merged like this:

- A finding a later run reports again (same finding id, or same content fingerprint) is one finding with the evidence of both runs. Two findings of one run always stay two.
- The finding carries the text and status of the latest run that found it, and the highest severity any run gave it.
- Dismissed findings are left out.

Each finding has one status across the engagement:

| Status | Meaning |
| :--- | :--- |
| `open` | The latest run that found it reports it open |
| `retest-pending` | A fix exists (status `patch-available`) and no later scan has confirmed it |
| `fixed` | The latest run marked it fixed, or a later complete full scan of the same target no longer found it (the report names that run) |
| `accepted` | A baseline accepts it |

A scan of changed files only (`--since`, `--changed`, `--staged`) never marks a finding fixed, because it did not look at the other files.

### 4. Close it

```shell
spackle engagement close acme-2027-q1
```

Closing records the final status of every finding, the counts and the runs in `closeout.json` in the engagement folder. A closed engagement accepts no more scans. Its report can still be written, and shows when it was closed.

## The library of write-ups

Write a class's text once and every engagement uses it. The library is a folder of TOML files, one per finding class, named after the class: `sql-injection.toml`, `xss.toml`. The class names are those in reports and in `spackle rules`.

```toml
# <state_dir>/library/sql-injection.toml
title = "SQL injection"
description = """
User input reaches a database query as part of its text, so an attacker can
change what the query does: read other customers' data, change it, or log in
as anyone."""
remediation = "Pass user input as query parameters, never by building the SQL text. Our guide: https://wiki.example/sqli"
references = ["https://owasp.org/Top10/A03_2021-Injection/", "https://cwe.mitre.org/data/definitions/89.html"]
```

There are three layers, and a later one replaces each field it sets:

1. Spackle's built-in text for the class: its name and the standard fix.
2. The shared library, `<state_dir>/library/`, used by every engagement of that state directory.
3. The engagement's own library, `<state_dir>/engagements/<name>/library/`, used by that engagement only.

So an edit to the shared library shows up in the next report of every engagement with a finding of that class, and an engagement's own file wins in its own report. A field left out, or empty, falls through to the layer below. A file with a key other than `title`, `description`, `remediation` and `references` is refused, so a typo does not silently drop text. The JSON report names the layers each write-up came from (`source`).

To share the library and engagements across projects, set an absolute `state_dir` in a config file you pass with `--config`.

## Files

| File | What it holds |
| :--- | :--- |
| `engagements/<name>/engagement.toml` | Client, contacts, dates, authorization path and hash, directories, hosts, closed state |
| `engagements/<name>/scope.toml` | The copy of the scope file for running targets |
| `engagements/<name>/runs.jsonl` | One line per run added, with when it was added |
| `engagements/<name>/library/` | The engagement's own write-ups |
| `engagements/<name>/closeout.json` | The final state, once closed |
| `library/` | The shared write-ups |

`spackle runs prune` does not know about engagements: a pruned run is listed in the report as one that cannot be read. Prune before an engagement starts or after it is closed and delivered.

## With --json

`engagement new` returns the engagement, `list` the engagements, `show` and `report` the whole merged report, and `close` the closeout. The schemas are `engagement`, `engagement-list`, `engagement-report` and `engagement-close` in [docs/schema](https://github.com/TMHSDigital/Spackle/tree/main/docs/schema). See [ci.md](ci.md#scripts-and-agents).
