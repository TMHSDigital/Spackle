# Parser module provenance

`internal/syntax/parsers.wasm.gz` is the tree-sitter runtime and the grammars of Python, JavaScript, TypeScript and TSX, compiled with `csrc/shim.c` into one WASI reactor module by `go run ./tools/tsbuild`. The `parsers` job in `.github/workflows/ci.yml` rebuilds it on every push and fails if the result differs from the committed module by one byte.

| Input | Version | SHA-256 of the source archive |
| :--- | :--- | :--- |
| `tree-sitter/tree-sitter` | v0.27.2 | `356528363bf7fbad12a2cfeb5a2678c0118ef886a4d69ad9a379db5fdef0735f` |
| `tree-sitter/tree-sitter-python` | v0.25.0 | `4609a3665a620e117acf795ff01b9e965880f81745f287a16336f4ca86cf270c` |
| `tree-sitter/tree-sitter-javascript` | v0.25.0 | `9712fc283d3dc01d996d20b6392143445d05867a7aad76fdd723824468428b86` |
| `tree-sitter/tree-sitter-typescript` | v0.23.2 | `2c4ce711ae8d1218a3b2f899189298159d672870b5b34dff5d937bed2f3e8983` |
| Toolchain image | `ghcr.io/webassembly/wasi-sdk:wasi-sdk-25` | `sha256:fdebde86990902087ecc470bf993ffec4d646e8fbd2e68c290a44120437622d0` (image digest) |

The archives are the GitHub tag tarballs (`codeload.github.com/<repo>/tar.gz/refs/tags/<tag>`). The toolchain runs with no network.

Output: `parsers.wasm`, 3,866,347 bytes, SHA-256 `efb3c8a83d614a353873d9d7865fb9fe37c5194cc431ffe7fb67e766a734371f`. `internal/syntax/treesitter.go` holds the same digest and refuses to run a module that does not match it. The licenses of the runtime, the grammars and wasi-libc are in `THIRD_PARTY_NOTICES`.

To change a version: edit `sources` in `main.go`, run `go run ./tools/tsbuild`, then record the new output digest here and in `internal/syntax/treesitter.go`, and update `THIRD_PARTY_NOTICES`.
