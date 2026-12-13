// shim.c is the interface between Spackle and the tree-sitter runtime,
// compiled with the runtime and the grammars into one WASI reactor module.
// A parse returns the whole tree as a flat table of nodes in preorder, so
// the host makes one call per file and never walks the tree across the
// module boundary.
//
// Each node is six 32-bit words: symbol, field, start byte, end byte,
// parent index (0xFFFFFFFF for the root) and flags (1 named, 2 error,
// 4 missing). The table starts with one word holding the node count.

#include <stdint.h>
#include <stdlib.h>

#include "tree_sitter/api.h"

const TSLanguage *tree_sitter_python(void);
const TSLanguage *tree_sitter_javascript(void);
const TSLanguage *tree_sitter_typescript(void);
const TSLanguage *tree_sitter_tsx(void);

#define EXPORT(name) __attribute__((export_name(#name)))
#define LANGS 4
#define WORDS 6
#define NONE 0xFFFFFFFFu

static const TSLanguage *language(uint32_t id) {
  switch (id) {
  case 0:
    return tree_sitter_python();
  case 1:
    return tree_sitter_javascript();
  case 2:
    return tree_sitter_typescript();
  case 3:
    return tree_sitter_tsx();
  }
  return NULL;
}

EXPORT(spk_malloc) void *spk_malloc(uint32_t n) { return malloc(n); }

EXPORT(spk_free) void spk_free(void *p) { free(p); }

EXPORT(spk_symbol_count) uint32_t spk_symbol_count(uint32_t lang) {
  const TSLanguage *l = language(lang);
  return l ? ts_language_symbol_count(l) : 0;
}

EXPORT(spk_symbol_name) const char *spk_symbol_name(uint32_t lang, uint32_t sym) {
  const TSLanguage *l = language(lang);
  return l ? ts_language_symbol_name(l, (TSSymbol)sym) : NULL;
}

EXPORT(spk_field_count) uint32_t spk_field_count(uint32_t lang) {
  const TSLanguage *l = language(lang);
  return l ? ts_language_field_count(l) : 0;
}

EXPORT(spk_field_name) const char *spk_field_name(uint32_t lang, uint32_t field) {
  const TSLanguage *l = language(lang);
  return l ? ts_language_field_name_for_id(l, (TSFieldId)field) : NULL;
}

static TSParser *parsers[LANGS];

// out is the node table of the last parse; stack holds the indices of the
// nodes on the path from the root to the cursor.
static uint32_t *out;
static uint32_t out_cap, out_len;
static uint32_t *stack;
static uint32_t stack_cap, stack_len;

static int grow(uint32_t **buf, uint32_t *cap, uint32_t need) {
  if (need <= *cap) {
    return 1;
  }
  uint32_t n = *cap ? *cap : 4096;
  while (n < need) {
    if (n > 0x40000000u) {
      return 0;
    }
    n *= 2;
  }
  uint32_t *b = realloc(*buf, (size_t)n * sizeof(uint32_t));
  if (!b) {
    return 0;
  }
  *buf = b;
  *cap = n;
  return 1;
}

static int emit(TSTreeCursor *c, uint32_t parent, uint32_t *index) {
  if (!grow(&out, &out_cap, out_len + WORDS)) {
    return 0;
  }
  TSNode n = ts_tree_cursor_current_node(c);
  uint32_t flags = 0;
  if (ts_node_is_named(n)) {
    flags |= 1;
  }
  if (ts_node_is_error(n)) {
    flags |= 2;
  }
  if (ts_node_is_missing(n)) {
    flags |= 4;
  }
  uint32_t *w = out + out_len;
  w[0] = ts_node_symbol(n);
  w[1] = ts_tree_cursor_current_field_id(c);
  w[2] = ts_node_start_byte(n);
  w[3] = ts_node_end_byte(n);
  w[4] = parent;
  w[5] = flags;
  *index = (out_len - 1) / WORDS;
  out_len += WORDS;
  return 1;
}

static int push(uint32_t v) {
  if (!grow(&stack, &stack_cap, stack_len + 1)) {
    return 0;
  }
  stack[stack_len++] = v;
  return 1;
}

// spk_parse parses len bytes at src in language lang and returns the node
// table, or NULL when the language is unknown or memory runs out. The
// table stays valid until the next call.
EXPORT(spk_parse) uint32_t *spk_parse(uint32_t lang, const char *src, uint32_t len) {
  if (lang >= LANGS) {
    return NULL;
  }
  if (!parsers[lang]) {
    TSParser *p = ts_parser_new();
    if (!p || !ts_parser_set_language(p, language(lang))) {
      return NULL;
    }
    parsers[lang] = p;
  }
  TSParser *p = parsers[lang];
  ts_parser_reset(p);
  TSTree *tree = ts_parser_parse_string(p, NULL, src, len);
  if (!tree) {
    return NULL;
  }
  out_len = 1;
  stack_len = 0;
  if (!grow(&out, &out_cap, 1)) {
    ts_tree_delete(tree);
    return NULL;
  }
  TSTreeCursor c = ts_tree_cursor_new(ts_tree_root_node(tree));
  uint32_t idx;
  int ok = emit(&c, NONE, &idx) && push(idx);
  while (ok) {
    if (ts_tree_cursor_goto_first_child(&c)) {
      ok = emit(&c, stack[stack_len - 1], &idx) && push(idx);
      continue;
    }
    int done = 0;
    for (;;) {
      stack_len--;
      if (ts_tree_cursor_goto_next_sibling(&c)) {
        ok = emit(&c, stack[stack_len - 1], &idx) && push(idx);
        break;
      }
      if (!ts_tree_cursor_goto_parent(&c)) {
        done = 1;
        break;
      }
    }
    if (done) {
      break;
    }
  }
  ts_tree_cursor_delete(&c);
  ts_tree_delete(tree);
  if (!ok) {
    return NULL;
  }
  out[0] = (out_len - 1) / WORDS;
  return out;
}
