package engine

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/TMHSDigital/spackle/internal/mapper"
	"github.com/TMHSDigital/spackle/internal/seed"
	"github.com/TMHSDigital/spackle/internal/syntax"
	"github.com/TMHSDigital/spackle/internal/walk"
)

// A file that registers routes and has a code-rule hit is parsed once: the
// mapper's parse is handed to the code rules (#365).
func TestRouteFileIsParsedOnce(t *testing.T) {
	dir := t.TempDir()
	src := `const express = require('express');
const router = express.Router();
router.get('/item/:id', async (req, res) => {
  const v = eval(req.query.expr);
  res.json({ v });
});
module.exports = router;
`
	if err := os.WriteFile(filepath.Join(dir, "routes.js"), []byte(src), 0o600); err != nil {
		t.Fatal(err)
	}
	parses := syntax.NewParses()
	ctx := syntax.WithParses(context.Background(), parses)
	texts := walk.NewTexts()
	m, err := mapper.Build(ctx, dir, mapper.Options{Texts: texts})
	if err != nil {
		t.Fatal(err)
	}
	if p, r := parses.Stats(); p != 1 || r != 0 {
		t.Fatalf("after mapping: parsed %d, reused %d; want 1 and 0", p, r)
	}
	leads, _ := seed.RunAll(ctx, []seed.Seeder{seed.Builtin()[0]}, dir, m.Files, texts)
	if len(leads) == 0 {
		t.Fatal("the code rules found nothing; the test needs a hit to make them parse")
	}
	if p, r := parses.Stats(); p != 1 || r != 1 {
		t.Fatalf("after seeding: parsed %d, reused %d; want the mapper's parse reused", p, r)
	}
}

// BenchmarkMapAndSeedRoutes maps and runs the code rules over route files
// that each have rule hits, with each file parsed twice (no shared parses,
// as before #365) and once (the mapper's parse handed to the rules).
func BenchmarkMapAndSeedRoutes(b *testing.B) {
	dir := b.TempDir()
	for i := 0; i < 40; i++ {
		var js, py strings.Builder
		js.WriteString("const express = require('express');\nconst router = express.Router();\n")
		py.WriteString("from flask import Flask, request\nimport sqlite3\napp = Flask(__name__)\n\n")
		for j := 0; j < 25; j++ {
			fmt.Fprintf(&js, "router.get('/i%d/:id', async (req, res) => {\n  const v = eval(req.query.expr);\n  const out = [1, 2, 3].map(x => x * %d + v);\n  res.json({ out });\n});\n", j, j)
			fmt.Fprintf(&py, "@app.route(\"/p%d\")\ndef view_%d():\n    name = request.args.get(\"name\", \"\")\n    rows = sqlite3.connect(\"x.db\").execute(f\"SELECT * FROM t WHERE n = '{name}'\").fetchall()\n    return {\"rows\": rows}\n\n", j, j)
		}
		for name, body := range map[string]string{fmt.Sprintf("routes%d.js", i): js.String(), fmt.Sprintf("views%d.py", i): py.String()} {
			if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o600); err != nil {
				b.Fatal(err)
			}
		}
	}
	code := []seed.Seeder{seed.Builtin()[0]}
	for _, shared := range []bool{false, true} {
		name := "parse-twice"
		if shared {
			name = "parse-once"
		}
		b.Run(name, func(b *testing.B) {
			var parsed, reused int64
			for b.Loop() {
				ctx := context.Background()
				parses := syntax.NewParses()
				if shared {
					ctx = syntax.WithParses(ctx, parses)
				}
				texts := walk.NewTexts()
				m, err := mapper.Build(ctx, dir, mapper.Options{Texts: texts})
				if err != nil {
					b.Fatal(err)
				}
				if leads, _ := seed.RunAll(ctx, code, dir, m.Files, texts); len(leads) == 0 {
					b.Fatal("no leads")
				}
				parsed, reused = parses.Stats()
			}
			b.ReportMetric(float64(parsed), "parses")
			b.ReportMetric(float64(reused), "reused")
		})
	}
}
