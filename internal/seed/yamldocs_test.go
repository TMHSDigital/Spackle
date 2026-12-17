package seed

import (
	"context"
	"strings"
	"testing"
)

const privilegedPod = `apiVersion: v1
kind: Pod
metadata:
  name: web
spec:
  containers:
    - name: web
      image: nginx
      securityContext:
        privileged: true
`

// A document that does not parse (a Helm template, a half-written one)
// costs only itself: the documents before and after it are checked, at
// their own lines, and the run notes the file and where the document
// starts.
func TestBrokenYAMLDocumentHidesOnlyItself(t *testing.T) {
	alone := infraRun(t, "deploy.yaml", privilegedPod)
	if len(alone) == 0 {
		t.Fatal("the pod alone raises no lead")
	}
	broken := "---\napiVersion: v1\nkind: ConfigMap\ndata:\n  x: {{ .Values.x }\n"
	text := privilegedPod + broken + "---\n" + strings.Replace(privilegedPod, "name: web", "name: api", 1)
	s := infraSeeder{unparsed: &unparsedDocs{}}
	root, files := writeTree(t, map[string]string{"deploy.yaml": text})
	leads, err := s.Run(context.Background(), root, files)
	if err != nil {
		t.Fatal(err)
	}
	if len(leads) != 2*len(alone) {
		t.Fatalf("leads = %d, want %d (the pods before and after the broken document)", len(leads), 2*len(alone))
	}
	second := strings.Count(privilegedPod+broken, "\n") + 2 // the line after the second "---"
	var lines []int
	for _, l := range leads {
		lines = append(lines, l.Line)
	}
	if lines[0] != alone[0].Line || lines[len(lines)-1] < second {
		t.Errorf("lead lines %v: the second pod's leads are not at its own lines (it starts at %d)", lines, second)
	}
	want := "deploy.yaml (the document at line 11)"
	if n := s.Note(); !strings.Contains(n, want) {
		t.Errorf("note = %q, want it to name %q", n, want)
	}
	// The note is for the last run only.
	if _, err := s.Run(context.Background(), root, nil); err != nil || s.Note() != "" {
		t.Errorf("note after a run without the file = %q (%v)", s.Note(), err)
	}
}
