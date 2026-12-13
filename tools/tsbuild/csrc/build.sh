#!/bin/sh
# Runs inside the wasi-sdk container (see main.go), in a directory that
# holds the extracted sources and shim.c. Each translation unit is compiled
# on its own, since every grammar has its own tree_sitter/parser.h.
set -eu
CF="-O2 -g0 -D_POSIX_C_SOURCE=200112L -D_DEFAULT_SOURCE"
mkdir -p obj
"$CC" $CF -Itree-sitter/lib/include -Itree-sitter/lib/src -c tree-sitter/lib/src/lib.c -o obj/lib.o
"$CC" $CF -Itree-sitter/lib/include -c shim.c -o obj/shim.o
for g in tree-sitter-python/src tree-sitter-javascript/src tree-sitter-typescript/typescript/src tree-sitter-typescript/tsx/src; do
  n=$(echo "$g" | tr '/-' '__')
  "$CC" $CF -I"$g" -c "$g/parser.c" -o "obj/$n-parser.o"
  "$CC" $CF -I"$g" -c "$g/scanner.c" -o "obj/$n-scanner.o"
done
"$CC" -O2 -mexec-model=reactor -Wl,--strip-all obj/*.o -o parsers.wasm
