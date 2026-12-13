package syntax

import (
	"reflect"
	"strings"
	"testing"
)

const jsSrc = `"use strict";
const { exec } = require("child_process");
// lookupUser is mentioned in a comment
const LIMIT = 10;

function lookupUser(db, id) {
  const sql = "SELECT * FROM users WHERE id = " + id;
  return db.query(sql);
}

const run = async (cmd) => {
  exec("sh -c " + cmd);
};

class Service {
  find(name) {
    return lookupUser(this.db, name);
  }
}

app.get("/users", (req, res) => {
  const { id } = req.query;
  [1].forEach(() => lookupUser(db, id));
  res.send("lookupUser in a string");
});

exports.handler = function (event) {
  document.body.innerHTML = event.body;
};
`

func TestJavaScriptLowering(t *testing.T) {
	idx := build(t, map[string]string{"app.js": jsSrc})
	if !idx.Parsed("app.js") {
		t.Fatalf("not parsed: %v", idx.Unparsed)
	}
	for name, want := range map[string][]string{
		"lookupUser": {"app.js:6"}, "run": {"app.js:11"}, "Service": {"app.js:15"}, "find": {"app.js:16"},
		"LIMIT": {"app.js:4"}, "handler": {"app.js:27"}, "sql": nil,
	} {
		if got := hitLines(idx.Definitions(name)); !reflect.DeepEqual(got, want) {
			t.Errorf("definitions of %s: %v, want %v", name, got, want)
		}
	}
	// The comment and the string are not references; the calls are.
	if got := hitLines(idx.References("lookupUser")); !reflect.DeepEqual(got, []string{"app.js:17", "app.js:23"}) {
		t.Errorf("references of lookupUser: %v", got)
	}
	if fn := idx.Funcs["find"][0]; fn.Label != "Service.find" || !reflect.DeepEqual(fn.Params, []string{"name"}) {
		t.Errorf("find: %+v", fn)
	}
	if fn := idx.Funcs["run"][0]; fn.Signature != "const run = async (cmd) =>" {
		t.Errorf("run signature %q", fn.Signature)
	}
	f := idx.File("app.js")
	cb := f.Enclosing(22)
	if cb == nil || cb.Name != "" || cb.Label != "app.get callback" || !reflect.DeepEqual(cb.Params, []string{"req", "res"}) {
		t.Fatalf("callback: %+v", cb)
	}
	// The call in the forEach closure is listed once, under the closure.
	n := 0
	for _, c := range idx.Calls {
		if c.Callee == "lookupUser" && c.Line == 23 {
			n++
			if c.Caller.Label != "[1].forEach callback" {
				t.Errorf("caller %q", c.Caller.Label)
			}
		}
	}
	if n != 1 {
		t.Errorf("the closure's call is listed %d times", n)
	}
}

func TestTraceJavaScript(t *testing.T) {
	idx := build(t, map[string]string{"app.js": jsSrc})
	trace := func(fn *Func, line int) string {
		var all []string
		for _, tr := range idx.Trace(fn, Seeds(fn, line)) {
			all = append(all, strings.Join(tr, "\n"))
		}
		return strings.Join(all, "\n--\n")
	}
	f := idx.File("app.js")
	cb := f.Enclosing(22)
	got := trace(cb, 22)
	for _, want := range []string{"id is passed to lookupUser as id", "id flows into sql", "SINK (SQL query): db.query receives sql"} {
		if !strings.Contains(got, want) {
			t.Errorf("callback trace lacks %q:\n%s", want, got)
		}
	}
	run := idx.Funcs["run"][0]
	if got := trace(run, run.Start); !strings.Contains(got, "SINK (command execution): exec receives cmd") {
		t.Errorf("run:\n%s", got)
	}
	h := idx.Funcs["handler"][0]
	if got := trace(h, h.Start); !strings.Contains(got, "SINK (unescaped HTML): document.body.innerHTML receives event") {
		t.Errorf("handler:\n%s", got)
	}
}

const tsxSrc = `import React from "react";

interface Props { html: string }
type Id = string;
enum Color { Red }

export function View(this: Window, { html }: Props): JSX.Element {
  return <div title={html}>{html as string}</div>;
}

export const load = async <T,>(url: string): Promise<T> => {
  const r = await fetch(url);
  return r.json() as T;
};
`

func TestTypeScriptLowering(t *testing.T) {
	idx := build(t, map[string]string{"view.tsx": tsxSrc, "plain.ts": "export function id<T>(x: T): T { return <T>x; }\n"})
	if !idx.Parsed("view.tsx") || !idx.Parsed("plain.ts") {
		t.Fatalf("not parsed: %v", idx.Unparsed)
	}
	for _, name := range []string{"Props", "Id", "Color", "View", "load", "id"} {
		if len(idx.Definitions(name)) != 1 {
			t.Errorf("no definition of %s", name)
		}
	}
	if fn := idx.Funcs["View"][0]; !reflect.DeepEqual(fn.Params, []string{"html"}) {
		t.Errorf("View params (this dropped, pattern named): %v", fn.Params)
	}
	load := idx.Funcs["load"][0]
	got := idx.Trace(load, Seeds(load, load.Start))
	if len(got) != 1 || !strings.Contains(strings.Join(got[0], "\n"), "SINK (outbound HTTP request): fetch receives url") {
		t.Errorf("load: %v", got)
	}
}
