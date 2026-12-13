# Roadmap

## Status

Version 0.4.0 was released on 2026-12-11 and is the latest release. Version 0.1.0, of 2026-11-22, was the first, and every milestone below is in it. What each release since added is in [CHANGELOG.md](CHANGELOG.md), and work since 0.4.0 is on `main` and listed there under "Unreleased".

## v0.1.0 milestones (done)

- [x] M0: public foundation
- [x] M1: mapper, seeders, reporting
- [x] M2: agents and rich findings
- [x] M3: sandbox, prover, fixer
- [x] M4: running-target analysis and debug mode
- [x] M5: GitHub Action, pull request output, MCP server
- [x] M6: benchmark, docs site, release

## After v0.1.0

These are intentions, in no fixed order. None of them is scheduled, and none of them is in the code today.

Running targets:

- Login flows that need a browser, a CSRF token read from the form, or a second factor. Today (on `main`, see [docs/config.md](docs/config.md)) a scan logs in with a form post or a token endpoint, keeps the session per identity, and compares what two identities can read.
- Comparing state-changing requests between identities. Today only GET requests are replayed as another identity.
- Model-driven investigation of endpoints beyond the baseline probe's findings. Today a model assesses what the probe flagged and does not explore further.
- Running-target proofs inside the sandbox. Today a running-target finding rests on recorded requests and responses.
- Logging in through the browser for login pages that need JavaScript. Today (on `main`) the browser crawler renders pages and records what they call, and logins are a form post or a token endpoint.

Proofs and fixes:

- Auto-run proofs for more languages: Java, C#, Rust, Ruby, PHP. Today proofs run for Go, Python, JavaScript and TypeScript.
- Dependency installs from more manifests: Poetry, Pipenv, Yarn and pnpm lock files, and manifests below the target root. Today (on `main`) `--install-deps` reads `requirements.txt`, `package-lock.json` and `go.sum` at the root.

Code analysis:

- Parsed navigation for PHP and Java, from the same tree-sitter module. Today `find_symbol`, `find_references`, `callers_of`, `callees_of`, `symbol_at` and `trace_to_sink`, and the mapper's routes, read the parse of Go, Python, JavaScript and TypeScript, and other languages use line patterns.
- Data flow through fields, returned values and across files in the seed rules. Today `trace_to_sink` follows values by name through a function and up to two calls into the target's own functions, and the rules attach a trace found within one file.

Surfaces and interfaces:

- An HTTP MCP transport on loopback with a per-session token. Today MCP is standard input and output only.
- An MCP tool that fixes one finding of a stored run. Today MCP clients can re-verify a run and read its stored fixes, which come from a scan with fixing on.
- A local web UI bound to 127.0.0.1 with a per-session token, off by default.
- Cloud account configuration review through read-only provider APIs. Today infrastructure coverage is files on disk.

Distribution:

- A Homebrew tap and a Scoop bucket.

## Not planned

- A hosted service.
- Listening by default.
- Packaging proofs as standalone tools.
