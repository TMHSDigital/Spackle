package config

import (
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"testing"

	"github.com/BurntSushi/toml"
)

// everyKey sets every key of the configuration to a value that is valid and
// is not the default. TestEveryKeyIsMergedAndClassified fails when a field
// is added to Config and not to this file.
const everyKey = `
offline = true
state_dir = "state"

[model]
provider = "openai"
model = "gpt-x"
base_url = "https://api.example.test/v1"
api_key_env = "MY_KEY"
max_output_tokens = 1234

[stages.planner]
provider = "anthropic"
model = "claude-opus-5-5"

[budget]
tokens = 3000000
usd = 9.5
wall_time = "45m"
sandbox_runs = 41
max_findings = 51
max_turns = 25
parallel = 5
allow_unpriced = true

[scope]
hosts = ["app.example.test"]
path_prefixes = ["/api"]
allow_unsafe_methods = true
max_requests = 401
stop_after_throttled = 7
requests_per_second = 6.0
statement = "my own application"
api_spec = "openapi.yaml"
domains = ["example.test"]
allow_active_recon = true
allow_secret_verification = true
allow_pentest = true
lab_hosts = ["app.example.test"]
mail_test_recipient = "filter-test@client.example"
mail_test_lookalike = "c1ient.example"
networks = ["192.0.2.0/28"]
ports = "all"
max_connections = 99
connections_per_second = 7.0

[[scope.auth]]
host = "app.example.test"
header = "Authorization"
env = "APP_TOKEN"

[[scope.identity]]
name = "alice"
host = "app.example.test"
login = "form"
path = "/login"
username_env = "ALICE_USER"
password_env = "ALICE_PASS"

[[scope.rule]]
id = "no-payments"
action = "deny"
path = "/api/payments/**"
reason = "the client excluded the payments API"

[sandbox]
runtime = "docker"
network = "scope"
memory_mb = 2048
cpus = 3.0
pids = 300
timeout = "3m"
go_cache = false
install_dependencies = true
registries = ["pypi.org"]

[sandbox.images]
python = "python:3.12-slim"

[crawl]
browser = "/opt/chromium/chrome"

[fix]
enabled = false
max_attempts = 2
pr = true

[scan]
exclude = ["vendor/**"]
include = ["build"]
disable_rules = ["py-sql-fstring"]
scanners = ["gitleaks"]
baseline = "baseline.json"
secrets_history = true
ignore_earlier_runs = true
inline_suppressions = false

[scan.semgrep]
config = ["p/python"]

[scan.nuclei]
templates = ["/opt/nuclei-templates/http"]

[scan.checkov]
frameworks = ["terraform"]

[test]
command = ["pytest", "-q"]
single = ["pytest", "{name}"]

[output]
formats = ["json"]
dir = "out"
fail_on = "critical"
fail_on_confidence = "high"
signing_key_env = "SPACKLE_SIGNING_KEY"
notify_url_env = "SPACKLE_NOTIFY_URL"

[exposure]
breach_key_env = "MY_HIBP_KEY"

[mailtest]
relay = "smtp.operator.example:587"
from = "tester@operator.example"
username_env = "MY_SMTP_USER"
password_env = "MY_SMTP_PASS"

[pricing."gpt-x"]
input_per_mtok = 1.0
output_per_mtok = 2.0
cache_read_per_mtok = 0.5
cache_write_per_mtok = 1.5
`

// What a spackle.toml found in the working directory may do with each key.
// That file is usually part of the code being scanned, so every key needs
// a decision, and a key that is missing here fails the test.
const (
	kept    = "kept"    // applied as written
	dropped = "dropped" // not applied: the default stands
	capped  = "capped"  // applied only up to the default; everyKey sets it higher
)

var foundFileTreatment = map[string]string{
	"model.provider":                  kept, // except openai-compatible and claude-code, which drop the whole table
	"model.model":                     kept,
	"model.base_url":                  dropped,
	"model.api_key_env":               dropped,
	"model.max_output_tokens":         kept,
	"stages":                          kept, // per stage as [model]; a stage behind its own endpoint is dropped whole
	"budget.tokens":                   capped,
	"budget.usd":                      capped,
	"budget.wall_time":                capped,
	"budget.sandbox_runs":             capped,
	"budget.max_findings":             capped,
	"budget.max_turns":                capped,
	"budget.parallel":                 capped, // more workers can pass a cap by more (one model call each)
	"budget.allow_unpriced":           dropped,
	"scope.hosts":                     dropped,
	"scope.path_prefixes":             dropped,
	"scope.allow_unsafe_methods":      dropped,
	"scope.max_requests":              dropped,
	"scope.stop_after_throttled":      dropped,
	"scope.requests_per_second":       dropped,
	"scope.statement":                 dropped,
	"scope.api_spec":                  dropped,
	"scope.auth":                      dropped,
	"scope.identity":                  dropped,
	"scope.rule":                      kept, // rules only restrict
	"scope.domains":                   dropped,
	"scope.allow_active_recon":        dropped,
	"scope.allow_secret_verification": dropped,
	"scope.allow_pentest":             dropped,
	"scope.lab_hosts":                 dropped,
	"scope.networks":                  dropped,
	"scope.ports":                     dropped,
	"scope.max_connections":           dropped,
	"scope.connections_per_second":    dropped,
	"sandbox.runtime":                 kept,
	"sandbox.network":                 dropped,
	"sandbox.memory_mb":               capped,
	"sandbox.cpus":                    capped,
	"sandbox.pids":                    capped,
	"sandbox.timeout":                 capped,
	"sandbox.images":                  dropped,
	"sandbox.go_cache":                kept,
	"sandbox.install_dependencies":    dropped,
	"sandbox.registries":              dropped,
	"crawl.browser":                   dropped, // a path names a program to run; auto and off are kept
	"fix.enabled":                     kept,
	"fix.max_attempts":                kept,
	"fix.pr":                          dropped,
	"scan.exclude":                    kept,
	"scan.include":                    kept,
	"scan.disable_rules":              kept,
	"scan.scanners":                   kept,
	"scan.semgrep.config":             kept,    // registry packs; a rule path inside the target is dropped
	"scan.checkov.frameworks":         kept,    // names from a fixed list; Checkov reads only the target
	"scan.nuclei.templates":           dropped, // templates decide what is sent to a live target
	"scan.baseline":                   kept,
	"scan.secrets_history":            kept, // reads more, never less
	"scan.ignore_earlier_runs":        kept, // investigates more, within the same budget
	"scan.inline_suppressions":        kept, // on by default; the file can only turn it off, which accepts less
	"test.command":                    kept,
	"test.single":                     kept,
	"output.formats":                  kept,
	"output.dir":                      dropped,
	"output.fail_on":                  kept,
	"output.fail_on_confidence":       kept,
	"output.signing_key_env":          dropped,
	"output.notify_url_env":           dropped,
	"exposure.breach_key_env":         dropped,
	"mailtest.relay":                  dropped,
	"mailtest.from":                   dropped,
	"mailtest.username_env":           dropped,
	"mailtest.password_env":           dropped,
	"scope.mail_test_recipient":       dropped,
	"scope.mail_test_lookalike":       dropped,
	"pricing":                         dropped,
	"offline":                         kept,
	"state_dir":                       dropped,
}

// configLeaves returns the dotted TOML path of every setting of Config,
// with the index path of its field. A table is walked into; a map, a list
// and a Duration are one setting each.
func configLeaves(t reflect.Type, prefix string, index []int, out map[string][]int) {
	for i := range t.NumField() {
		f := t.Field(i)
		tag := f.Tag.Get("toml")
		if tag == "" || tag == "-" {
			continue
		}
		at := append(append([]int{}, index...), i)
		if f.Type.Kind() == reflect.Struct && f.Type != reflect.TypeOf(Duration{}) {
			configLeaves(f.Type, prefix+tag+".", at, out)
			continue
		}
		out[prefix+tag] = at
	}
}

func leafValue(cfg Config, index []int) any {
	return reflect.ValueOf(cfg).FieldByIndex(index).Interface()
}

func TestEveryKeyIsMergedAndClassified(t *testing.T) {
	leaves := map[string][]int{}
	configLeaves(reflect.TypeOf(Config{}), "", nil, leaves)
	var names []string
	for name := range leaves {
		names = append(names, name)
	}
	sort.Strings(names)

	// Every setting is in everyKey.
	var decoded Config
	md, err := toml.Decode(everyKey, &decoded)
	if err != nil {
		t.Fatal(err)
	}
	defined := md.Keys()
	for _, name := range names {
		set := false
		for _, k := range defined {
			if s := k.String(); s == name || strings.HasPrefix(s, name+".") {
				set = true
				break
			}
		}
		if !set {
			t.Errorf("%s is a setting of Config that everyKey does not set: add it there, to merge, and to foundFileTreatment", name)
		}
	}

	// Every setting has a decision for a file found in the working
	// directory, and no decision is left over for a setting that is gone.
	for _, name := range names {
		if _, ok := foundFileTreatment[name]; !ok {
			t.Errorf("%s has no entry in foundFileTreatment: decide what a spackle.toml found in the working directory may do with it, and make untrust do that", name)
		}
	}
	for name := range foundFileTreatment {
		if _, ok := leaves[name]; !ok {
			t.Errorf("foundFileTreatment has an entry for %s, which is not a setting of Config", name)
		}
	}
	if t.Failed() {
		return
	}

	// A file named with --config is applied in full: merge copies every
	// setting, so each differs from its default afterwards.
	def := Default()
	named, _, err := Load(writeConfig(t, everyKey))
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range names {
		if reflect.DeepEqual(leafValue(named, leaves[name]), leafValue(def, leaves[name])) {
			t.Errorf("%s is set in the file and still has its default value %v: merge does not copy it", name, leafValue(def, leaves[name]))
		}
	}
	if len(named.Ignored) != 0 {
		t.Errorf("settings of a file named with --config were not applied: %v", named.Ignored)
	}

	// The same file found in the working directory is treated as the
	// table says.
	t.Chdir(filepath.Dir(writeConfig(t, everyKey)))
	found, used, err := Load("")
	if err != nil || used == "" {
		t.Fatalf("the file in the working directory was not read: used = %q, err = %v", used, err)
	}
	for _, name := range names {
		got := leafValue(found, leaves[name])
		switch foundFileTreatment[name] {
		case kept:
			if want := leafValue(named, leaves[name]); !reflect.DeepEqual(got, want) {
				t.Errorf("%s = %v from a found file, want it applied as written (%v)", name, got, want)
			}
		case dropped, capped:
			if want := leafValue(def, leaves[name]); !reflect.DeepEqual(got, want) {
				t.Errorf("%s = %v from a found file, want the default %v (%s)", name, got, want, foundFileTreatment[name])
			}
		default:
			t.Errorf("%s has the unknown treatment %q", name, foundFileTreatment[name])
		}
	}
}
