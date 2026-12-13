// Command tsbuild builds the parser module that internal/syntax embeds:
// the tree-sitter runtime, the grammars of Python, JavaScript, TypeScript
// and TSX, and shim.c, compiled to one WASI reactor module with wasi-sdk
// in a container pinned by digest. Every source archive is pinned by its
// SHA-256, so the build is reproducible: the same inputs give the same
// module, byte for byte.
//
//	go run ./tools/tsbuild          rebuild internal/syntax/parsers.wasm.gz
//	go run ./tools/tsbuild -check   rebuild and fail if the result differs
//
// It needs a container runtime (docker or podman) and network access to
// github.com. A new grammar or version is one entry in sources, then a
// rebuild, then the new digest in internal/syntax and PROVENANCE.md.
package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"strings"
	"time"
)

// image is the wasi-sdk toolchain, pinned by digest.
const image = "ghcr.io/webassembly/wasi-sdk:wasi-sdk-25@sha256:fdebde86990902087ecc470bf993ffec4d646e8fbd2e68c290a44120437622d0"

// source is one pinned source archive and the directories of it the build
// reads, extracted under dir.
type source struct {
	repo, tag, sha256, dir string
	keep                   []string // path prefixes inside the archive
}

var sources = []source{
	{"tree-sitter/tree-sitter", "v0.27.2", "356528363bf7fbad12a2cfeb5a2678c0118ef886a4d69ad9a379db5fdef0735f", "tree-sitter", []string{"lib/", "LICENSE"}},
	{"tree-sitter/tree-sitter-python", "v0.25.0", "4609a3665a620e117acf795ff01b9e965880f81745f287a16336f4ca86cf270c", "tree-sitter-python", []string{"src/", "LICENSE"}},
	{"tree-sitter/tree-sitter-javascript", "v0.25.0", "9712fc283d3dc01d996d20b6392143445d05867a7aad76fdd723824468428b86", "tree-sitter-javascript", []string{"src/", "LICENSE"}},
	{"tree-sitter/tree-sitter-typescript", "v0.23.2", "2c4ce711ae8d1218a3b2f899189298159d672870b5b34dff5d937bed2f3e8983", "tree-sitter-typescript", []string{"typescript/src/", "tsx/src/", "common/", "LICENSE"}},
}

//go:embed csrc/shim.c
var shim []byte

//go:embed csrc/build.sh
var buildScript []byte

const out = "internal/syntax/parsers.wasm.gz"

func main() {
	check := flag.Bool("check", false, "rebuild and fail if the module differs from the committed one")
	runtime := flag.String("runtime", "docker", "container runtime to run the toolchain with")
	flag.Parse()
	if err := run(*check, *runtime); err != nil {
		fmt.Fprintln(os.Stderr, "tsbuild:", err)
		os.Exit(1)
	}
}

func run(check bool, runtime string) error {
	work, err := os.MkdirTemp("", "tsbuild-")
	if err != nil {
		return err
	}
	defer func() { _ = os.RemoveAll(work) }()
	client := &http.Client{Timeout: 5 * time.Minute}
	for _, s := range sources {
		if err := fetch(client, s, filepath.Join(work, s.dir)); err != nil {
			return fmt.Errorf("%s %s: %w", s.repo, s.tag, err)
		}
	}
	if err := os.WriteFile(filepath.Join(work, "shim.c"), shim, 0o600); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(work, "build.sh"), buildScript, 0o600); err != nil {
		return err
	}
	// The container runs as the invoking user where that matters (Linux),
	// so the output is not owned by root.
	args := []string{"run", "--rm", "--network=none", "-v", work + ":/src", "-w", "/src"}
	if u := hostUser(); u != "" {
		args = append(args, "--user", u)
	}
	args = append(args, image, "sh", "build.sh")
	cmd := exec.CommandContext(context.Background(), runtime, args...) //nolint:gosec // the operator names the container runtime
	cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("the toolchain failed: %w", err)
	}
	wasm, err := os.ReadFile(filepath.Join(work, "parsers.wasm")) //nolint:gosec // the build's own temporary directory
	if err != nil {
		return err
	}
	sum := sha256.Sum256(wasm)
	digest := hex.EncodeToString(sum[:])
	fmt.Printf("parsers.wasm: %d bytes, sha256 %s\n", len(wasm), digest)
	if check {
		committed, err := committedModule()
		if err != nil {
			return err
		}
		if !bytes.Equal(committed, wasm) {
			c := sha256.Sum256(committed)
			return fmt.Errorf("the rebuilt module (%s) differs from the committed one (%s)", digest, hex.EncodeToString(c[:]))
		}
		fmt.Println("the committed module matches the rebuild")
		return nil
	}
	var gz bytes.Buffer
	zw, err := gzip.NewWriterLevel(&gz, gzip.BestCompression)
	if err != nil {
		return err
	}
	if _, err := zw.Write(wasm); err != nil {
		return err
	}
	if err := zw.Close(); err != nil {
		return err
	}
	if err := os.WriteFile(out, gz.Bytes(), 0o644); err != nil { //nolint:gosec // a committed source file
		return err
	}
	fmt.Printf("wrote %s (%d bytes); record sha256 %s in internal/syntax/treesitter.go and tools/tsbuild/PROVENANCE.md\n", out, gz.Len(), digest)
	return nil
}

func committedModule() ([]byte, error) {
	f, err := os.Open(out)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	zr, err := gzip.NewReader(f)
	if err != nil {
		return nil, err
	}
	return io.ReadAll(zr)
}

// fetch downloads a source archive, checks its digest and extracts the
// kept paths into dir.
func fetch(client *http.Client, s source, dir string) error {
	url := "https://codeload.github.com/" + s.repo + "/tar.gz/refs/tags/" + s.tag
	resp, err := client.Get(url) //nolint:noctx // a build tool with a client timeout
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("GET %s: %s", url, resp.Status)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 256<<20))
	if err != nil {
		return err
	}
	sum := sha256.Sum256(body)
	if got := hex.EncodeToString(sum[:]); got != s.sha256 {
		return fmt.Errorf("archive digest %s, want %s", got, s.sha256)
	}
	zr, err := gzip.NewReader(bytes.NewReader(body))
	if err != nil {
		return err
	}
	tr := tar.NewReader(zr)
	n := 0
	for {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return err
		}
		if h.Typeflag != tar.TypeReg {
			continue
		}
		// Drop the archive's top directory (repo-tag/).
		name := h.Name
		if i := strings.IndexByte(name, '/'); i >= 0 {
			name = name[i+1:]
		}
		if !kept(name, s.keep) || strings.Contains(name, "..") {
			continue
		}
		dst := filepath.Join(dir, filepath.FromSlash(path.Clean(name)))
		if err := os.MkdirAll(filepath.Dir(dst), 0o750); err != nil {
			return err
		}
		b, err := io.ReadAll(io.LimitReader(tr, 128<<20))
		if err != nil {
			return err
		}
		if err := os.WriteFile(dst, b, 0o600); err != nil {
			return err
		}
		n++
	}
	if n == 0 {
		return errors.New("the archive holds none of the paths the build reads")
	}
	return nil
}

func kept(name string, prefixes []string) bool {
	for _, p := range prefixes {
		if name == p || strings.HasPrefix(name, p) {
			return true
		}
	}
	return false
}
