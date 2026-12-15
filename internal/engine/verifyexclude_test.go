package engine

import (
	"context"
	"slices"
	"testing"
)

// A verify run's sandbox copies the source with the configured [scan]
// exclude patterns, as a scan does.
func TestVerifyRunUsesTheConfiguredExcludePatterns(t *testing.T) {
	rt := &gateRuntime{}
	o, res, _ := provenRun(t, rt)
	o.Config.Scan.Exclude = []string{"private/**"}
	before := rt.runCount()
	if _, err := gateVerify(context.Background(), o, res, rt); err != nil {
		t.Fatal(err)
	}
	rt.mu.Lock()
	defer rt.mu.Unlock()
	runs := rt.runs[before:]
	if len(runs) == 0 {
		t.Fatal("verify started no sandbox run")
	}
	for _, spec := range runs {
		if !slices.Contains(spec.Exclude, "private/**") {
			t.Errorf("%s run copied the source with exclude = %v, want the configured pattern", gateKind(spec), spec.Exclude)
		}
	}
}
