package main

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// workspace makes a temporary folder the working directory, with a small
// project and one stored offline run of it, and returns the run id.
func workspace(t *testing.T) (dir, runID string) {
	t.Helper()
	t.Setenv("ANTHROPIC_API_KEY", "")
	t.Setenv("OPENAI_API_KEY", "")
	dir = t.TempDir()
	t.Chdir(dir)
	app := filepath.Join(dir, "app")
	if err := os.MkdirAll(app, 0o700); err != nil {
		t.Fatal(err)
	}
	src := "import os, subprocess\n\ndef ping(host):\n    return subprocess.run(\"ping -c 1 \" + host, shell=True)\n"
	if err := os.WriteFile(filepath.Join(app, "admin.py"), []byte(src), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := runCLI(context.Background(), "scan", "app", "--offline", "--yes"); err != nil && !strings.Contains(err.Error(), "finding") {
		t.Fatalf("scan: %v", err)
	}
	list, err := newRunsService().List()
	if err != nil || len(list.Runs) != 1 {
		t.Fatalf("runs: %+v, %v", list, err)
	}
	return dir, list.Runs[0].RunID
}

func TestRunsAndFindings(t *testing.T) {
	_, runID := workspace(t)
	raw, err := FindingsService{}.Report(runID)
	if err != nil {
		t.Fatal(err)
	}
	var rep struct {
		Findings []struct {
			ID, Title string
		} `json:"findings"`
	}
	if err := json.Unmarshal(raw, &rep); err != nil || len(rep.Findings) == 0 {
		t.Fatalf("report: %v, %d findings", err, len(rep.Findings))
	}
	// Only listed runs and fixed-shape exchange paths are opened.
	for _, bad := range []string{"../../etc", "20990101-000000-abcdef", "", "20261221-014824-0053ed/../x"} {
		if _, err := runDir(bad); err == nil {
			t.Errorf("runDir accepted %q", bad)
		}
	}
	for _, ref := range []string{"../ledger.jsonl", "evidence/exchanges/../../ledger.jsonl", "ledger.jsonl", "evidence/exchanges/X-1.json"} {
		if _, err := (FindingsService{}).Exchange(runID, ref); err == nil {
			t.Errorf("Exchange opened %q", ref)
		}
	}
	if _, err := (&RunsService{}).Compare(runID, "nope"); err == nil {
		t.Error("Compare accepted a run that is not stored")
	}
	if r, err := (&RunsService{}).Compare(runID, runID); err != nil || len(r) == 0 {
		t.Errorf("Compare of a run with itself: %v", err)
	}
}

func TestScopeCheckIsTheGates(t *testing.T) {
	good := ScopeService{}.Check("hosts = [\"localhost:8081\"]\nrequests_per_second = 5\n")
	if good.Error != "" || len(good.Scope) == 0 {
		t.Fatalf("a valid scope was refused: %+v", good)
	}
	for _, bad := range []string{"hosts = [\"*.example.test\"]\n", "hosts = []\n", "nonsense = 1\nhosts = [\"a.test\"]\n", "hosts = [\n"} {
		if r := (ScopeService{}).Check(bad); r.Error == "" {
			t.Errorf("the scope %q was accepted", bad)
		}
	}
	if _, err := (ScopeService{}).Save(filepath.Join(t.TempDir(), "s.toml"), "hosts = [\"*.x\"]\n"); err == nil {
		t.Error("a refused scope was saved")
	}
	p := filepath.Join(t.TempDir(), "s.toml")
	if r, err := (ScopeService{}).Save(p, "hosts = [\"localhost:8081\"]\n"); err != nil || r.Path != p {
		t.Fatalf("save: %+v, %v", r, err)
	}
}

func TestScanArguments(t *testing.T) {
	for _, bad := range []ScanOptions{{}, {Target: "   "}, {Target: "--config=x"}} {
		if _, err := bad.args(); err == nil {
			t.Errorf("%+v was accepted", bad)
		}
	}
	args, err := ScanOptions{Target: "app", Authorize: "scope.toml", Since: "main", Offline: true, BudgetUSD: 2.5, Exclude: "a/**, b"}.args()
	if err != nil {
		t.Fatal(err)
	}
	got := strings.Join(args, " ")
	for _, want := range []string{"app ", "--authorize scope.toml", "--since main", "--offline", "--budget-usd 2.5", "--exclude a/**", "--exclude b"} {
		if !strings.Contains(got, want) {
			t.Errorf("%q lacks %q", got, want)
		}
	}
	if args[0] != "app" {
		t.Errorf("the target is not first: %q", got)
	}
}

func TestScanEstimateRunAndCancel(t *testing.T) {
	workspace(t)
	plan, err := (&ScanService{}).Estimate(ScanOptions{Target: "app", Offline: true})
	if err != nil {
		t.Fatal(err)
	}
	var p struct {
		Leads    int    `json:"leads"`
		Estimate string `json:"estimate"`
	}
	if json.Unmarshal(plan, &p) != nil || p.Leads == 0 || p.Estimate == "" {
		t.Fatalf("estimate: %s", plan)
	}

	var mu sync.Mutex
	var types []string
	done := make(chan ScanDone, 1)
	s := &ScanService{emit: func(name string, data any) {
		mu.Lock()
		defer mu.Unlock()
		switch name {
		case "scan:event":
			var ev struct{ Type string }
			_ = json.Unmarshal(data.(json.RawMessage), &ev)
			types = append(types, ev.Type)
		case "scan:done":
			done <- data.(ScanDone)
		}
	}}
	if err := s.Start(ScanOptions{Target: "app", Offline: true}); err != nil {
		t.Fatal(err)
	}
	if err := s.Start(ScanOptions{Target: "app", Offline: true}); err == nil && s.Running() {
		t.Error("a second scan started while one ran")
	}
	select {
	case d := <-done:
		if d.Error != "" {
			t.Fatalf("the scan failed: %s", d.Error)
		}
	case <-time.After(3 * time.Minute):
		t.Fatal("the scan did not finish")
	}
	mu.Lock()
	got := strings.Join(types, ",")
	mu.Unlock()
	for _, want := range []string{"run.start", "map", "finding.upsert", "run.end", "run.summary"} {
		if !strings.Contains(got, want) {
			t.Errorf("events %s lack %s", got, want)
		}
	}
	if s.Running() {
		t.Error("the scan still counts as running")
	}

	// A scan cancelled at once stops and says so.
	done2 := make(chan ScanDone, 1)
	s2 := &ScanService{emit: func(name string, data any) {
		if name == "scan:done" {
			done2 <- data.(ScanDone)
		}
	}}
	if err := s2.Start(ScanOptions{Target: "app", Offline: true}); err != nil {
		t.Fatal(err)
	}
	s2.Cancel()
	select {
	case d := <-done2:
		if d.Error == "" {
			t.Log("the scan finished before the cancel reached it")
		}
	case <-time.After(3 * time.Minute):
		t.Fatal("the cancelled scan did not stop")
	}
}

func TestMachineServices(t *testing.T) {
	workspace(t)
	raw, err := SettingsService{}.Settings()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), `"ANTHROPIC_API_KEY"`) || !strings.Contains(string(raw), `"settings"`) {
		t.Fatalf("settings: %s", raw)
	}
	if strings.Contains(string(raw), "sk-") {
		t.Fatal("a key value reached the settings")
	}
	if raw, err := (EngagementsService{}).List(); err != nil || !strings.Contains(string(raw), "engagements") {
		t.Fatalf("engagements: %s, %v", raw, err)
	}
	for _, bad := range []string{"", "-x", "../x", "a b", strings.Repeat("a", 70)} {
		if checkName(bad) == nil {
			t.Errorf("checkName accepted %q", bad)
		}
	}
	if b, err := (BaselinesService{}).Read(); err != nil || b != nil {
		t.Fatalf("baseline with no file: %s, %v", b, err)
	}
	if (ReportsService{}).Formats()[0] != "terminal" {
		t.Error("formats")
	}
}
