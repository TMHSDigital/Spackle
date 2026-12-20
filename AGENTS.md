# Guidance for coding agents

This file is for AI coding agents working in this repository. Human contributors should read [CONTRIBUTING.md](CONTRIBUTING.md).

## What this project is

Spackle is an agentic security and debugging CLI for systems the operator owns or is authorized to test. It finds flaws, proves them in a container sandbox, explains exploitation and blast radius, and writes the fix. It is one static Go binary (`spackle`, module `github.com/TMHSDigital/spackle`), licensed Apache-2.0.

Do not describe a feature as shipped unless the code and tests for it are on `main`. [ROADMAP.md](ROADMAP.md) and [CHANGELOG.md](CHANGELOG.md) hold the status.

## Commands

| Task | Unix | Windows PowerShell |
|---|---|---|
| Build the binary | `make build` | `.\make.ps1 build` |
| Run the tests | `make test` | `.\make.ps1 test` |
| Run the tests without the ones that start containers, the full benchmark corpus and the installed-scanner checks | `make test-short` | `.\make.ps1 test-short` |
| Run the linters | `make lint` | `.\make.ps1 lint` |
| Format the code | `make fmt` | `.\make.ps1 fmt` |
| Tidy `go.mod` | `make tidy` | `.\make.ps1 tidy` |
| Run the tests with the race detector (needs cgo) | `make test-race` | `.\make.ps1 test-race` |
| Run the benchmark corpus | `make bench` | `.\make.ps1 bench` |
| Check that the demo picture and the `docs/findings.md` example match what the code prints | `make demo-check` | `.\make.ps1 demo-check` |
| Regenerate them (starts the demo app, needs Python) | `make demo-assets` | `.\make.ps1 demo-assets` |
| Remove build output | `make clean` | `.\make.ps1 clean` |
| Lint, test, then build | `make all` | `.\make.ps1 all` |
| Run what CI checks that needs no other machine | `make ci` | `.\make.ps1 ci` |

Run `lint`, `test`, and `build` before you call a change done. CI builds and tests on Linux, macOS, and Windows with no API key. The macOS and Windows runners have no container runtime; the Linux runners have Docker, so the sandbox integration tests run there in the test matrix as well. CI checks more than these three: the tests run with the race detector (`make test-race`), `go mod verify` and `go mod tidy -diff` must be clean, `gofmt -s` must have nothing to change, `go run ./tools/demoassets -check` (`make demo-check`) must pass when report or scan output changes, the linters run on Linux only, and a separate Linux job runs the sandbox and browser integration tests with `SPACKLE_REQUIRE_RUNTIME=1` so they cannot pass by skipping. [CONTRIBUTING.md](CONTRIBUTING.md) has the commands.

`lint` runs `go vet` and `golangci-lint` v2. The linter must be built with a Go version at least as new as the one in use. A linter binary built with an older Go fails to load the code: rebuild it with the current toolchain instead of skipping the lint step.

Update report golden files with:

```shell
go test ./internal/report -update
```

Read the diff of every golden file you update. A golden change you cannot explain is a bug.

## Layout

- `cmd/spackle/main.go` only calls `cli.Main`.
- `internal/` holds every package: `ad`, `agent` (with `agent/tools`), `authz`, `bench`, `browser`, `budget`, `cli`, `config`, `controls`, `dast`, `diffx`, `docmeta`, `engagement`, `engine`, `envelope`, `exposure`, `finding`, `gitx`, `intel`, `lang`, `ledger`, `llm`, `m365`, `mailtest`, `mapper`, `mcp`, `netscan`, `policy`, `posture`, `pwaudit`, `recon`, `redact`, `report`, `sandbox`, `schematest`, `secretcheck`, `seed`, `sshsig`, `syntax`, `target`, `textx`, `version`, `walk`. The table with one line per package is in [CONTRIBUTING.md](CONTRIBUTING.md) and in [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).
- `bench/corpus/` and `examples/demo-app/` hold fixtures that are vulnerable on purpose. Do not fix them and do not lint them. The demo's Go service, `examples/demo-app/files`, is a module of its own, so `go build ./...` and `go vet ./...` from the root skip it; `gofmt -s -l .` still reads it.
- `bench/results/` holds committed benchmark results. Never edit one by hand.
- `docs/superpowers/` holds the design specification (`specs/`) and the implementation plan (`plans/`). Read the spec before you change behavior.

## Hard rules

1. **No listeners in non-test code.** No `net.Listen`, `http.ListenAndServe`, or `http.Server` outside `_test.go` files. A test walks the module's AST and enforces this. Do not weaken or skip that test.
2. **Keys come from the environment only.** API keys are read from the environment variables named in config. Never accept a key in a flag, a config value, or a file, and never log one.
3. **All target content is untrusted.** Source files, HTTP responses, tool output, and issue text go through `internal/envelope` and `internal/redact` before they reach a provider. Scope, budgets, and tool permissions are enforced in Go. Do not add a tool that can change them.
4. **Never copy from ARTEX.** No code, prompts, or assets, and no paraphrase of them. ARTEX is AGPL-3.0 and this is a clean room project. Do not fetch or read ARTEX source while working here.
5. **Live targets go through the scope gates.** `authz.Gate` is the only constructor for a live-target handle (hosts and URLs), and `authz.GateNetwork` the only constructor for a network-scan handle (CIDR ranges and a port policy). Every request or connection to a live target is checked by the handle one of them returns. Do not add another path to a live request or connection.
6. **Model-written code runs only in the sandbox.** With no container runtime, nothing model-written is executed: the finding keeps the proof status the investigation gave it (`reasoned`), and its proof reason says that no proof of concept was run and no fix was verified.
7. **No invented numbers.** Benchmark figures come only from a committed results file.

## Working conventions

- **Prose.** No em dashes and no emojis, in docs, comments, commit messages, and user-facing strings. Use commas, colons, or parentheses. Headings are sentence case.
- **Commits.** Conventional Commits (`feat(scope): ...`, `fix(scope): ...`, `docs: ...`), signed off with `git commit -s`.
- **Tests first.** Write the failing test, then the code. Use the fake provider in `internal/llm` for model stages so tests need no key and no network.
- **Windows is first-class.** Build paths with `path/filepath`, never by joining strings with `/`. Expect CRLF in input files and handle it. Do not assume a POSIX shell is present. Golden files are stored with LF.
- **Dependencies.** The standard library is the default. A new module needs a reason recorded in `docs/ARCHITECTURE.md`.
- **Changelog.** Add a line under "Unreleased" in `CHANGELOG.md` for any change a user will notice.
