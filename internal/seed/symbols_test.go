package seed

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/TMHSDigital/spackle/internal/finding"
	"github.com/TMHSDigital/spackle/internal/walk"
)

func TestOSVSymbolFormats(t *testing.T) {
	raw := func(s string) json.RawMessage { return json.RawMessage(s) }
	got := osvSymbols(
		raw(`{"imports":[{"attribute":"loads","modules":["orjson","orjson.api"]},{"path":"golang.org/x/text/language","symbols":["Parse","MatchStrings"]}]}`),
		raw(`{"affects":{"functions":["smallvec::SmallVec::insert_many"]},"affected_functions":["jinja2.sandbox.SandboxedEnvironment.call"],"program_routines":["Presence.syncState"]}`),
		raw(`{"imports":[{"attribute":"loads","modules":["orjson"]}]}`), // a repeat
		raw(`{"affected_functions":["x; rm -rf /","", "a b"]}`),         // not names
		raw(`{"imports":"not a list"}`),
		nil,
	)
	want := []VulnSymbol{
		{"orjson", "loads"}, {"orjson.api", "loads"},
		{"golang.org/x/text/language", "Parse"}, {"golang.org/x/text/language", "MatchStrings"},
		{"", "smallvec::SmallVec::insert_many"}, {"", "jinja2.sandbox.SandboxedEnvironment.call"}, {"", "Presence.syncState"},
	}
	if !slices.Equal(got, want) {
		t.Fatalf("symbols:\n got %v\nwant %v", got, want)
	}
	var many []string
	for range maxSymbols + 10 {
		many = append(many, `"f`+strings.Repeat("x", len(many))+`"`)
	}
	if n := len(osvSymbols(raw(`{"affected_functions":[` + strings.Join(many, ",") + `]}`))); n != maxSymbols {
		t.Fatalf("kept %d symbols, want the cap of %d", n, maxSymbols)
	}
}

func TestBindingsAndResolve(t *testing.T) {
	py := `import orjson
import json as j, yaml  # comment
from orjson import loads as parse_json, dumps
from local_operator import agents
# from orjson import loads as commented
from x import *
`
	b := bindingsOf("python", py)
	for local, want := range map[string]string{"orjson": "orjson", "j": "json", "yaml": "yaml", "parse_json": "orjson.loads", "dumps": "orjson.dumps", "agents": "local_operator.agents"} {
		if b[local] != want {
			t.Errorf("python %s -> %q, want %q", local, b[local], want)
		}
	}
	if _, ok := b["commented"]; ok {
		t.Error("an import in a comment was bound")
	}
	for full, want := range map[string]string{"orjson.loads": "orjson.loads", "parse_json": "orjson.loads", "agents.import_agent": "local_operator.agents.import_agent", "other.loads": "other.loads"} {
		if got := resolveCall(full, b); got != want {
			t.Errorf("resolveCall(%s) = %s, want %s", full, got, want)
		}
	}

	js := `import _ from 'lodash';
import * as L from "lodash";
import def, { template as tpl, merge } from 'lodash';
const lo = require('lodash');
const { escape, unescape: un } = require("lodash");
import { Presence } from 'phoenix';
import { x } from './local';
`
	b = bindingsOf("javascript", js)
	for local, want := range map[string]string{"_": "lodash", "L": "lodash", "def": "lodash", "tpl": "lodash.template", "merge": "lodash.merge", "lo": "lodash", "escape": "lodash.escape", "un": "lodash.unescape", "Presence": "phoenix.presence"} {
		if b[local] != want {
			t.Errorf("javascript %s -> %q, want %q", local, b[local], want)
		}
	}
	if _, ok := b["x"]; ok {
		t.Error("a relative import was bound")
	}
}

func TestSymbolTargets(t *testing.T) {
	for _, tc := range []struct {
		eco, pkg string
		sym      VulnSymbol
		want     []string
	}{
		{"pypi", "orjson", VulnSymbol{"orjson", "loads"}, []string{"orjson.loads"}},
		{"pypi", "local_operator", VulnSymbol{"local_operator.agents", "import_agent"}, []string{"local_operator.agents.import_agent"}},
		{"pypi", "jinja2", VulnSymbol{"", "jinja2.sandbox.call"}, []string{"jinja2.sandbox.call", "jinja2.jinja2.sandbox.call"}},
		{"pypi", "yaml", VulnSymbol{"", "load"}, []string{"yaml.load"}},
		{"npm", "phoenix", VulnSymbol{"", "Presence.syncState"}, []string{"phoenix.presence.syncstate"}},
		{"npm", "phoenix", VulnSymbol{"Presence", "syncState"}, []string{"phoenix.syncstate", "phoenix.presence.syncstate"}},
	} {
		if got := symbolTargets(tc.eco, tc.pkg, tc.sym); !slices.Equal(got, tc.want) {
			t.Errorf("%s %s %v: %v, want %v", tc.eco, tc.pkg, tc.sym, got, tc.want)
		}
	}
}

// realOrjsonLeads parses the real osv-scanner report of a project that
// pins orjson 3.10.10, which two advisories name functions for: loads
// (PYSEC-2026-4405) and dumps (PYSEC-2026-4406).
func realOrjsonLeads(t *testing.T) []Lead {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("testdata", "real", "osv-scanner-2.7.1-orjson.json"))
	if err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	// The report's path must name a file in the root.
	if err := os.WriteFile(filepath.Join(root, "requirements.txt"), []byte("orjson==3.10.10\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	data = []byte(strings.ReplaceAll(string(data), "@ROOT@", filepath.ToSlash(root)))
	leads, err := parseOSV(data, root)
	if err != nil {
		t.Fatal(err)
	}
	return leads
}

func leadByAdvisory(t *testing.T, leads []Lead, id string) *Lead {
	t.Helper()
	for i := range leads {
		if strings.HasPrefix(leads[i].RuleID, id+":") {
			return &leads[i]
		}
	}
	t.Fatalf("no lead for %s", id)
	return nil
}

func TestRealOSVReportCarriesSymbols(t *testing.T) {
	leads := realOrjsonLeads(t)
	if got := leadByAdvisory(t, leads, "PYSEC-2026-4405").Symbols; !slices.Equal(got, []VulnSymbol{{"orjson", "loads"}}) {
		t.Errorf("PYSEC-2026-4405 symbols %v", got)
	}
	if got := leadByAdvisory(t, leads, "PYSEC-2026-4406").Symbols; !slices.Equal(got, []VulnSymbol{{"orjson", "dumps"}}) {
		t.Errorf("PYSEC-2026-4406 symbols %v", got)
	}
	if got := leadByAdvisory(t, leads, "GHSA-hx9q-6w63-j58v").Symbols; len(got) != 0 {
		t.Errorf("GHSA-hx9q-6w63-j58v names no function, got %v", got)
	}
}

func reachOf(files map[string]string, leads []Lead) string {
	var list []walk.File
	for rel := range files {
		lang := "python"
		switch filepath.Ext(rel) {
		case ".js":
			lang = "javascript"
		case ".ts":
			lang = "typescript"
		case ".txt", ".json":
			lang = ""
		}
		list = append(list, walk.File{Rel: rel, Lang: lang})
	}
	slices.SortFunc(list, func(a, b walk.File) int { return strings.Compare(a.Rel, b.Rel) })
	return ImportReachability(context.Background(), list, func(f walk.File) (string, bool) {
		s, ok := files[f.Rel]
		return s, ok
	}, leads)
}

// One called and one never-mentioned vulnerable function of the same
// package get different levels, from the real osv-scanner report.
func TestAdvisorySymbolsCalledAndNotCalled(t *testing.T) {
	leads := realOrjsonLeads(t)
	note := reachOf(map[string]string{
		"requirements.txt": "orjson==3.10.10\n",
		"app.py":           "import orjson\n\n\ndef parse(raw):\n    return orjson.loads(raw)\n",
	}, leads)
	loads := leadByAdvisory(t, leads, "PYSEC-2026-4405").Reachability
	if loads == nil || loads.Level != finding.ReachCalled || loads.Method != finding.ReachByAdvisorySymbols || !strings.Contains(loads.Detail, "orjson.loads (app.py:5)") {
		t.Fatalf("loads: %+v", loads)
	}
	dumps := leadByAdvisory(t, leads, "PYSEC-2026-4406").Reachability
	if dumps == nil || dumps.Level != finding.ReachImported || dumps.Method != finding.ReachByAdvisorySymbols || !strings.Contains(dumps.Detail, "never refers to orjson.dumps") || !dumps.Unreached() {
		t.Fatalf("dumps: %+v", dumps)
	}
	// An advisory that names no function keeps the import level.
	if r := leadByAdvisory(t, leads, "GHSA-hx9q-6w63-j58v").Reachability; r == nil || r.Level != finding.ReachDirectImport || r.Method != finding.ReachByImports {
		t.Fatalf("GHSA: %+v", r)
	}
	if !strings.Contains(note, "the project's calls were checked") {
		t.Errorf("note = %q", note)
	}
}

func TestAdvisorySymbolsThroughAliases(t *testing.T) {
	sym := func(pkg, manifest string, s ...VulnSymbol) []Lead {
		return []Lead{{RuleID: "ADV-1:" + pkg, Class: "vulnerable-dependency", File: manifest, Symbols: s}}
	}
	for _, tc := range []struct {
		name  string
		files map[string]string
		leads []Lead
		level string
	}{
		{"python from-import alias", map[string]string{"r/requirements.txt": "", "r/a.py": "from orjson import loads as parse\nparse(b'{}')\n"},
			sym("orjson", "r/requirements.txt", VulnSymbol{"orjson", "loads"}), finding.ReachCalled},
		{"python module alias in a function", map[string]string{"requirements.txt": "", "a.py": "import orjson as oj\n\ndef f(x):\n    return oj.loads(x)\n"},
			sym("orjson", "requirements.txt", VulnSymbol{"orjson", "loads"}), finding.ReachCalled},
		{"python passed by reference", map[string]string{"requirements.txt": "", "a.py": "import orjson\nparse = orjson.loads\nparse(b'{}')\n"},
			sym("orjson", "requirements.txt", VulnSymbol{"orjson", "loads"}), finding.ReachDirectImport},
		{"python name only in a comment", map[string]string{"requirements.txt": "", "a.py": "import orjson\n# orjson.loads is slow\norjson.dumps({})\n"},
			sym("orjson", "requirements.txt", VulnSymbol{"orjson", "loads"}), finding.ReachImported},
		{"js named import alias", map[string]string{"package-lock.json": "", "a.js": "import { template as tpl } from 'lodash';\ntpl('x');\n"},
			sym("lodash", "package-lock.json", VulnSymbol{"", "template"}), finding.ReachCalled},
		{"js require and member", map[string]string{"package-lock.json": "", "a.js": "const _ = require('lodash');\nfunction f() { return _.template('x'); }\n"},
			sym("lodash", "package-lock.json", VulnSymbol{"", "template"}), finding.ReachCalled},
		{"js class method", map[string]string{"package.json": "", "a.ts": "import { Presence } from 'phoenix';\nPresence.syncState(a, b);\n"},
			sym("phoenix", "package.json", VulnSymbol{"", "Presence.syncState"}), finding.ReachCalled},
		{"js method on an instance", map[string]string{"package.json": "", "a.js": "import { Socket } from 'phoenix';\nconst s = new Socket('/x');\ns.syncState();\n"},
			sym("phoenix", "package.json", VulnSymbol{"", "Presence.syncState"}), finding.ReachDirectImport},
		{"js other function", map[string]string{"package-lock.json": "", "a.js": "const _ = require('lodash');\n_.merge({}, {});\n"},
			sym("lodash", "package-lock.json", VulnSymbol{"", "template"}), finding.ReachImported},
		{"not imported stays not-imported", map[string]string{"package-lock.json": "", "a.js": "console.log(1)\n"},
			sym("lodash", "package-lock.json", VulnSymbol{"", "template"}), finding.ReachNotImported},
	} {
		reachOf(tc.files, tc.leads)
		if r := tc.leads[0].Reachability; r == nil || r.Level != tc.level {
			t.Errorf("%s: reachability %+v, want %s", tc.name, r, tc.level)
		}
	}
}
