# Parsed navigation for Python, JavaScript and TypeScript (#219)

Approved by the owner on 2026-12-12. The Go part of #219 shipped in 0753d86 with the standard library parser. This plan covers the rest.

Status: done. Phases 1 to 5 shipped in 25a00ab, 8d1d1a8, 6d5bea3, 038d644 and 05819a3. The agentic benchmark criterion of #219 moved to a follow-up of #218.

## Parsers

| Language | Parser | cgo | tree-sitter |
|---|---|---|---|
| Go | `go/parser` and `go/ast` (standard library) | no | no |
| Python, JavaScript (with JSX), TypeScript, TSX | Upstream tree-sitter runtime and grammars compiled to one WASI module, run by `github.com/tetratelabs/wazero` | no | yes |

- `golang.org/x/tools/go/callgraph` is not used: it needs `go/types` and a full package load, which fails on fragmentary targets. The call graph is by callee name.
- A small C shim exports `parse(lang, buf, len)` and returns the whole tree as a flat node table (kind, field, start and end byte, row, parent), so there is one wasm call per file.
- `tools/tsbuild` builds the module in a wasi-sdk container pinned by digest, with pinned grammar tags. The `.wasm` is committed with its SHA-256 and a provenance file, and a Linux CI job rebuilds it and compares the bytes.
- The compiled module is cached in the user cache directory. Each parse has a memory cap and stops when its context is cancelled.
- Rejected: `smacker/go-tree-sitter` (cgo), esbuild (its AST is internal), hand-written tokenizers (JS regex and division, TS generics), `gotreesitter` (a young reimplementation that can differ from upstream).

## Data model

Package `internal/syntax`, shared by the tools, the mapper and the seed rules: `Index`, `File` (definitions, identifier references, functions, routes), `Func` (label, signature, line range, parameters, and a def-use IR of `Assign` and `Call`), `Call` and `Route`. Every backend lowers to this model, and one tracer and one table of sinks per language serve every language.

## Tools

No new tools. `callers_of`, `callees_of`, `symbol_at` and `trace_to_sink` lose the Go-only restriction. `find_symbol` and `find_references` are exact for Go, Python, JavaScript and TypeScript, with the regex path for other languages and for files that do not parse.

## Mapper

Routes from the parse: Flask and FastAPI decorators, Django `path()` and `re_path()`, Express, Koa and Fastify router calls on any variable assigned from the framework, Next.js route handlers, and Go `HandleFunc` and `Handle` with chi, gin and echo group prefixes. Each route names its handler. The regexes stay for files that do not parse.

## Seed rules

The 58 regexes stay as the prefilter. On a parsed file: a hit must be in code (not a comment or a string); the 38 sink rules read the real argument and drop a literal one, and a lead whose sink a request source reaches gets that path as evidence (an unreached hit is kept); the three `-var` rules use def-use instead of a line window; the 20 configuration and cryptography rules keep their regex with the comment and string check, and the two window rules read the enclosing call.

## Tests

Golden lowering tests per language, Go parity (the earlier tests pass unchanged), tool tests on the bench fixtures (vulnerable ones reach a sink, clean ones do not), fuzzing and limits for the parser, a benchmark of the index, `bench --provider none` before and after the rule changes (no fixture may lose recall), and the static (`CGO_ENABLED=0`) build with its size noted. No paid benchmark: the agentic recall criterion moves to a follow-up of #218 and #260.

## Phases

1. `internal/syntax` with the Go backend and the tracer on the IR; no behavior change.
2. wazero, `tools/tsbuild`, the committed module and its CI check, and the Python backend.
3. JavaScript, TypeScript and TSX backends.
4. Mapper routes from the parse.
5. Seed rules on the parse.
6. Documentation, the follow-up issue, and closing #219.
