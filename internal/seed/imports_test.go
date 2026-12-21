package seed

import (
	"context"
	"maps"
	"slices"
	"strings"
	"testing"

	"github.com/TMHSDigital/spackle/internal/finding"
	"github.com/TMHSDigital/spackle/internal/walk"
)

func TestImportsOf(t *testing.T) {
	js := `import express from "express";
import { a,
  b } from '@scope/pkg/sub';
import 'side-effect';
const _ = require("lodash/fp");
const lazy = await import('chalk');
import local from "./local";
import fs from "node:fs";
// import ignored from "commented";
`
	want := map[string]int{"express": 1, "@scope/pkg": 3, "side-effect": 4, "lodash": 5, "chalk": 6}
	if got := importsOf("javascript", js); !maps.Equal(got, want) {
		t.Errorf("js imports %v, want %v", got, want)
	}
	py := `import os, yaml as y
from PIL import Image
from .local import x
from jinja2.sandbox import SandboxedEnvironment
# import commented
`
	want = map[string]int{"os": 1, "yaml": 1, "pil": 2, "jinja2": 4}
	if got := importsOf("python", py); !maps.Equal(got, want) {
		t.Errorf("python imports %v, want %v", got, want)
	}
}

func TestImportReachability(t *testing.T) {
	texts := map[string]string{
		"web/package-lock.json": "{}",
		"web/src/app.ts":        "import express from 'express';\n",
		"web/src/util.js":       "const qs = require('qs');\n",
		"other/index.js":        "import minimist from 'minimist';\n",
		"api/requirements.txt":  "PyYAML==5.3\n",
		"api/main.py":           "import yaml\n",
		"api/lib.py":            "from jinja2 import Template\n",
		"go.mod":                "module x\n",
	}
	var files []walk.File
	for rel := range texts {
		files = append(files, walk.File{Rel: rel, Abs: "/abs/" + rel, Lang: walk.LangOf(rel)})
	}
	read := func(f walk.File) (string, bool) { t, ok := texts[f.Rel]; return t, ok }
	vuln := func(rule, file string) Lead {
		return Lead{RuleID: rule, File: file, Class: "vulnerable-dependency", Detail: "x."}
	}
	goReach := &finding.Reachability{Level: finding.ReachCalled, Detail: "kept"}
	leads := []Lead{
		vuln("GHSA-1:express", "web/package-lock.json"),   // imported in web/
		vuln("GHSA-2:minimist", "web/package-lock.json"),  // imported only outside web/
		vuln("GHSA-3:PyYAML", "api/requirements.txt"),     // imported as yaml
		vuln("GHSA-4:urllib3", "api/requirements.txt"),    // not imported
		vuln("GHSA-5:left-pad", "docs/package-lock.json"), // no code under docs/
		{RuleID: "GO-1:x", File: "go.mod", Class: "vulnerable-dependency", Reachability: goReach},
		{RuleID: "py-sql", File: "api/main.py", Class: "sql-injection"},
	}
	note := ImportReachability(context.Background(), files, read, leads)
	levels := map[string]string{}
	for _, l := range leads {
		if l.Reachability != nil {
			levels[l.RuleID] = l.Reachability.Level
		}
	}
	want := map[string]string{
		"GHSA-1:express": finding.ReachDirectImport, "GHSA-2:minimist": finding.ReachNotImported,
		"GHSA-3:PyYAML": finding.ReachDirectImport, "GHSA-4:urllib3": finding.ReachNotImported,
		"GO-1:x": finding.ReachCalled,
	}
	if !maps.Equal(levels, want) {
		t.Errorf("levels %v, want %v", levels, want)
	}
	if leads[5].Reachability != goReach {
		t.Error("the Go reachability was replaced")
	}
	if d := leads[0].Reachability.Detail; !strings.Contains(d, "web/src/app.ts:1") || !strings.Contains(d, "was not checked") {
		t.Errorf("express detail %q", d)
	}
	if d := leads[3].Reachability.Detail; !strings.Contains(d, "urllib3") || !strings.Contains(d, "a name Spackle does not know") {
		t.Errorf("urllib3 detail %q", d)
	}
	if !strings.Contains(leads[1].Detail, "Imports: ") {
		t.Errorf("the lead detail does not say it: %q", leads[1].Detail)
	}
	if !strings.Contains(note, "4 npm or PyPI dependency vulnerabilities: 2 imported by the project's code, 2 not imported") {
		t.Errorf("note %q", note)
	}
	if ImportReachability(context.Background(), files, read, nil) != "" {
		t.Error("a note with nothing checked")
	}
}

func TestPypiImportNames(t *testing.T) {
	for dist, want := range map[string][]string{
		"PyYAML": {"yaml"}, "Flask-Login": {"flask_login"}, "zope.interface": {"zope_interface"},
		"google-cloud-storage": {"google"}, "requests": {"requests"},
	} {
		if got := pypiImportNames(dist); !slices.Equal(got, want) {
			t.Errorf("%s: %v, want %v", dist, got, want)
		}
	}
	for spec, want := range map[string]string{"./x": "", "/abs": "", "node:fs": "", "@s": "", "@s/p/q": "@s/p", "React/jsx": "react"} {
		if got := npmPackage(spec); got != want {
			t.Errorf("npmPackage(%q) = %q, want %q", spec, got, want)
		}
	}
}
