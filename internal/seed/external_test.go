package seed

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/TMHSDigital/spackle/internal/finding"
	"github.com/TMHSDigital/spackle/internal/redact"
)

// jsonString quotes s as a JSON string, which matters for Windows paths.
func jsonString(s string) string {
	b, _ := json.Marshal(s)
	return string(b)
}

func extRoot(t *testing.T) string {
	t.Helper()
	root, _ := writeTree(t, map[string]string{
		"src/app.py":         "print('hi')\n",
		"src/my dir/db.py":   "x = 1\n",
		"Dockerfile":         "FROM alpine\n",
		"package-lock.json":  "{}\n",
		"deploy/main.tf":     "# tf\n",
		"deploy/pod.yaml":    "a: 1\n",
		"services/go.mod":    "module x\n",
		"config/settings.py": "x = 1\n",
	})
	return root
}

func checkExternalLeads(t *testing.T, leads []Lead) {
	t.Helper()
	for _, l := range leads {
		if _, ok := finding.DefaultVector(l.Class); !ok {
			t.Errorf("lead %s has unknown class %q", l.RuleID, l.Class)
		}
		if l.File == "" || strings.Contains(l.File, `\`) || strings.HasPrefix(l.File, "/") || strings.Contains(l.File, "..") {
			t.Errorf("lead %s has file %q, want a forward-slash path relative to the root", l.RuleID, l.File)
		}
		if l.RuleID == "" || l.Title == "" || l.Detail == "" || l.Fix == "" || len(l.CWE) == 0 || strings.HasSuffix(l.Title, ".") {
			t.Errorf("incomplete lead: %+v", l)
		}
		switch l.Severity {
		case "critical", "high", "medium", "low":
		default:
			t.Errorf("lead %s severity %q", l.RuleID, l.Severity)
		}
		if l.Surface != finding.SurfaceCode && l.Surface != finding.SurfaceInfra {
			t.Errorf("lead %s surface %q", l.RuleID, l.Surface)
		}
		if l.ID != "" || l.Source != "" {
			t.Errorf("seeders must leave ID and Source to RunAll")
		}
	}
}

func TestParseSemgrep(t *testing.T) {
	root := extRoot(t)
	abs := filepath.Join(root, "src", "my dir", "db.py")
	data := `{"version":"1.90.0","errors":[],"results":[
	 {"check_id":"python.lang.security.audit.formatted-sql-query","path":"src/app.py",
	  "start":{"line":12,"col":5},"end":{"line":14,"col":2},
	  "extra":{"message":"Detected possible formatted SQL query with key ` + testGitHub + `. Use parameterized queries instead.",
	   "severity":"ERROR","lines":"` + testGitHub + `",
	   "metadata":{"cwe":["CWE-89: Improper Neutralization of Special Elements used in an SQL Command ('SQL Injection')"],"owasp":["A03:2021 - Injection"]}}},
	 {"check_id":"python.flask.debug-enabled","path":` + jsonString(abs) + `,
	  "start":{"line":3},"end":{"line":3},
	  "extra":{"message":"Debug mode is on.","severity":"WARNING","metadata":{"cwe":"CWE-489: Active Debug Code","owasp":"A05:2021"}}},
	 {"check_id":"generic.style.todo","path":"src/app.py","start":{"line":1},"end":{"line":1},
	  "extra":{"message":"todo","severity":"INFO","metadata":{}}},
	 {"check_id":"x.unknown-cwe","path":"src/app.py","start":{"line":1},"end":{"line":1},
	  "extra":{"message":"m","severity":"INFO","metadata":{"cwe":["CWE-99999: Made up"]}}},
	 {"check_id":"x.traversal","path":"../outside.py","start":{"line":1},"end":{"line":1},
	  "extra":{"message":"m","severity":"ERROR","metadata":{"cwe":["CWE-78"]}}},
	 {"check_id":"x.absolute","path":"/etc/passwd","start":{"line":1},"end":{"line":1},
	  "extra":{"message":"m","severity":"ERROR","metadata":{"cwe":["CWE-78"]}}},
	 {"check_id":"x.missing","path":"src/nope.py","start":{"line":1},"end":{"line":1},
	  "extra":{"message":"m","severity":"ERROR","metadata":{"cwe":["CWE-78"]}}}
	]}`
	var st parseStats
	leads, err := semgrepLeads([]byte(data), root, &st)
	if err != nil {
		t.Fatal(err)
	}
	if len(leads) != 2 || st.unclassified != 2 || st.outside != 3 {
		t.Fatalf("got %d leads, %d unclassified, %d outside; want 2, 2, 3: %+v", len(leads), st.unclassified, st.outside, leads)
	}
	checkExternalLeads(t, leads)
	assertNoSecret(t, leads)
	a, b := leads[0], leads[1]
	if a.RuleID != "python.lang.security.audit.formatted-sql-query" || a.Title != "formatted sql query" || a.Class != "sql-injection" ||
		a.File != "src/app.py" || a.Line != 12 || a.EndLine != 14 || a.Severity != "high" || a.CWE[0] != "CWE-89" || a.OWASP[0] != "A03:2021 - Injection" {
		t.Errorf("first lead: %+v", a)
	}
	if b.Class != "debug-enabled" || b.File != "src/my dir/db.py" || b.Line != 3 || b.EndLine != 0 || b.Severity != "medium" || b.CWE[0] != "CWE-489" {
		t.Errorf("second lead: %+v", b)
	}
	if !strings.Contains(st.note(), "2 result(s) skipped because no Spackle class") || !strings.Contains(st.note(), "3 result(s) skipped because their path") {
		t.Errorf("note = %q", st.note())
	}
	if got, err := parseSemgrep([]byte(data), root); err != nil || len(got) != 2 {
		t.Errorf("parseSemgrep = %d leads, %v", len(got), err)
	}
	if _, err := parseSemgrep([]byte("Traceback: boom"), root); err == nil || !strings.Contains(err.Error(), "semgrep") {
		t.Errorf("want a descriptive error for non-JSON output, got %v", err)
	}
}

func TestParseGitleaks(t *testing.T) {
	root := extRoot(t)
	abs := filepath.Join(root, "config", "settings.py")
	data := `[
	 {"Description":"Identified a GitHub Personal Access Token, value ` + testGitHub + `.","StartLine":7,"EndLine":7,"StartColumn":9,"EndColumn":48,
	  "Match":"token = ` + testGitHub + `","Secret":"` + testGitHub + `","File":` + jsonString(abs) + `,
	  "SymlinkFile":"","Commit":"","Entropy":4.1,"Author":"","Email":"","Date":"","Message":"","Tags":[],
	  "RuleID":"github-pat","Fingerprint":"config/settings.py:github-pat:7"},
	 {"Description":"AWS","StartLine":2,"EndLine":4,"Match":"REDACTED","Secret":"REDACTED","File":"src\\app.py","RuleID":"aws-access-token"},
	 {"Description":"x","StartLine":1,"EndLine":1,"Match":"m","Secret":"s","File":"..\\..\\Windows\\win.ini","RuleID":"generic-api-key"}
	]`
	var st parseStats
	leads, err := gitleaksLeads([]byte(data), root, &st)
	if err != nil {
		t.Fatal(err)
	}
	if len(leads) != 2 || st.outside != 1 || st.unclassified != 0 {
		t.Fatalf("got %d leads, stats %+v: %+v", len(leads), st, leads)
	}
	checkExternalLeads(t, leads)
	assertNoSecret(t, leads)
	a, b := leads[0], leads[1]
	if a.RuleID != "github-pat" || a.Class != "hardcoded-secret" || a.File != "config/settings.py" || a.Line != 7 || a.EndLine != 0 || a.Severity != "high" || a.CWE[0] != "CWE-798" {
		t.Errorf("first lead: %+v", a)
	}
	if !strings.Contains(a.Detail, "[REDACTED:github-token:") || a.Snippet != "" {
		t.Errorf("text from the scanner must be redacted and no snippet taken: %+v", a)
	}
	if b.File != "src/app.py" || b.Line != 2 || b.EndLine != 4 {
		t.Errorf("second lead: %+v", b)
	}
	if got, err := parseGitleaks([]byte("[]"), root); err != nil || len(got) != 0 {
		t.Errorf("empty report: %v %v", got, err)
	}
	if _, err := parseGitleaks([]byte(`{"oops":1}`), root); err == nil {
		t.Error("want an error for a report of the wrong shape")
	}
}

func TestParseOSV(t *testing.T) {
	root := extRoot(t)
	lock := filepath.Join(root, "package-lock.json")
	data := `{"results":[
	 {"source":{"path":` + jsonString(lock) + `,"type":"lockfile"},
	  "packages":[
	   {"package":{"name":"lodash","version":"4.17.15","ecosystem":"npm"},
	    "vulnerabilities":[
	     {"id":"GHSA-35jh-r3h4-6jhm","summary":"Command Injection in lodash","aliases":["CVE-2021-23337"],
	      "affected":[{"package":{"name":"lodash","ecosystem":"npm"},"ranges":[{"type":"SEMVER","events":[{"introduced":"0"},{"fixed":"4.17.21"}]}]}]},
	     {"id":"GHSA-p6mc-m468-83gw","summary":"","affected":[]}],
	    "groups":[{"ids":["GHSA-35jh-r3h4-6jhm"],"max_severity":"7.2"},{"ids":["GHSA-p6mc-m468-83gw"],"max_severity":""}]},
	   {"package":{"name":"minimist","version":"0.0.8","ecosystem":"npm"},
	    "vulnerabilities":[{"id":"GHSA-xvch-5gv4-984h","summary":"Prototype Pollution in minimist."}],
	    "groups":[{"ids":["GHSA-xvch-5gv4-984h"],"max_severity":"9.8"}]}]},
	 {"source":{"path":"/somewhere/else/go.mod","type":"lockfile"},
	  "packages":[{"package":{"name":"x","version":"1"},"vulnerabilities":[{"id":"GO-1"},{"id":"GO-2"}]}]}
	],"experimental_config":{}}`
	var st parseStats
	leads, err := osvLeads([]byte(data), root, &st)
	if err != nil {
		t.Fatal(err)
	}
	if len(leads) != 3 || st.outside != 2 {
		t.Fatalf("got %d leads, stats %+v: %+v", len(leads), st, leads)
	}
	checkExternalLeads(t, leads)
	a := leads[0]
	if a.RuleID != "GHSA-35jh-r3h4-6jhm:lodash" || a.Class != "vulnerable-dependency" || a.CWE[0] != "CWE-1395" || a.File != "package-lock.json" ||
		a.Severity != "high" || a.Title != "lodash 4.17.15 is affected by GHSA-35jh-r3h4-6jhm" ||
		a.Detail != "lodash 4.17.15: Command Injection in lodash." || !strings.Contains(a.Fix, "4.17.21") {
		t.Errorf("first lead: %+v", a)
	}
	// The aliases are kept, so a GHSA advisory can be matched by its CVE.
	if fmt.Sprint(a.Advisories) != "[GHSA-35jh-r3h4-6jhm CVE-2021-23337]" || fmt.Sprint(leads[2].Advisories) != "[GHSA-xvch-5gv4-984h]" {
		t.Errorf("advisories = %v and %v", a.Advisories, leads[2].Advisories)
	}
	if leads[1].Severity != "medium" || !strings.Contains(leads[1].Detail, "No summary was published") {
		t.Errorf("second lead: %+v", leads[1])
	}
	if leads[2].Severity != "critical" || leads[2].Detail != "minimist 0.0.8: Prototype Pollution in minimist." {
		t.Errorf("third lead: %+v", leads[2])
	}
	if got, err := parseOSV([]byte(`{"results":[]}`), root); err != nil || len(got) != 0 {
		t.Errorf("empty report: %v %v", got, err)
	}
	if _, err := parseOSV([]byte("no package sources found"), root); err == nil {
		t.Error("want an error for non-JSON output")
	}
}

func TestAdvisoryIDsKeepsOnlyPlainIDs(t *testing.T) {
	got := advisoryIDs([]string{" CVE-2021-1 ", "GHSA-x", "CVE-2021-1", "bad id", "x\x1b[31m", "", strings.Repeat("A", 61), "PYSEC-2021:1.2_3"})
	if fmt.Sprint(got) != "[CVE-2021-1 GHSA-x PYSEC-2021:1.2_3]" {
		t.Fatalf("advisoryIDs = %v", got)
	}
}

func TestParseTrivy(t *testing.T) {
	root := extRoot(t)
	data := `{"SchemaVersion":2,"ArtifactName":".","ArtifactType":"filesystem","Results":[
	 {"Target":"package-lock.json","Class":"lang-pkgs","Type":"npm","Vulnerabilities":[
	   {"VulnerabilityID":"CVE-2021-23337","PkgName":"lodash","InstalledVersion":"4.17.15","FixedVersion":"4.17.21",
	    "Title":"nodejs-lodash: command injection via template","Severity":"HIGH","CweIDs":["CWE-94"]},
	   {"VulnerabilityID":"CVE-2020-0001","PkgName":"left-pad","InstalledVersion":"1.0.0","Severity":"UNKNOWN"}]},
	 {"Target":"Dockerfile","Class":"config","Type":"dockerfile","Misconfigurations":[
	   {"Type":"Dockerfile Security Check","ID":"DS002","AVDID":"AVD-DS-0002","Title":"Image user should not be 'root'",
	    "Description":"Running containers with 'root' user can lead to a container escape situation.",
	    "Message":"Specify at least 1 USER command in Dockerfile with non-root user as argument",
	    "Resolution":"Add 'USER <non root user name>' line to the Dockerfile","Severity":"HIGH","Status":"FAIL",
	    "CauseMetadata":{"Provider":"Dockerfile","Service":"general","StartLine":0,"EndLine":0}},
	   {"ID":"DS001","Title":"':latest' tag used","Description":"Use a specific tag.","Message":"Specify a tag in the 'FROM' statement for image 'alpine'",
	    "Resolution":"Add a tag to the image in the 'FROM' statement","Severity":"MEDIUM","CauseMetadata":{"StartLine":1,"EndLine":1}}]},
	 {"Target":"deploy/pod.yaml","Class":"config","Type":"kubernetes","Misconfigurations":[
	   {"ID":"KSV017","Title":"Privileged container","Description":"Privileged containers share namespaces with the host.","Message":"Container 'a' should set 'privileged' to false",
	    "Resolution":"Change 'privileged' to false.","Severity":"HIGH","CauseMetadata":{"StartLine":8,"EndLine":12}}]},
	 {"Target":"deploy\\main.tf","Class":"config","Type":"terraform","Misconfigurations":[
	   {"ID":"AVD-AWS-0086","Title":"S3 Access block should block public ACL","Description":"S3 buckets should block public ACLs.","Message":"No public access block so not blocking public acls",
	    "Resolution":"Enable blocking any PUT calls with a public ACL specified","Severity":"HIGH","CauseMetadata":{"StartLine":3,"EndLine":5}},
	   {"ID":"AVD-AWS-0088","Title":"Unencrypted S3 bucket","Description":"S3 Buckets should be encrypted.","Message":"Bucket does not have encryption enabled",
	    "Resolution":"Configure bucket encryption","Severity":"HIGH","CauseMetadata":{"StartLine":3,"EndLine":5}},
	   {"ID":"AVD-AWS-0107","Title":"An ingress security group rule allows traffic from /0","Description":"Opening up ports to the public internet is generally to be avoided.","Message":"Security group rule allows ingress from public internet.",
	    "Resolution":"Set a more restrictive cidr range","Severity":"CRITICAL","CauseMetadata":{"StartLine":9,"EndLine":9}},
	   {"ID":"AVD-AWS-0089","Title":"S3 Bucket Logging","Description":"Ensures S3 bucket logging is enabled.","Message":"Bucket has logging disabled",
	    "Resolution":"Add a logging block","Severity":"LOW","CauseMetadata":{"StartLine":3,"EndLine":5}}]},
	 {"Target":"../../etc/shadow","Class":"config","Type":"terraform","Misconfigurations":[
	   {"ID":"AVD-AWS-0088","Title":"Unencrypted S3 bucket","Severity":"HIGH"}]}
	]}`
	var st parseStats
	leads, err := trivyLeads([]byte(data), root, &st)
	if err != nil {
		t.Fatal(err)
	}
	if len(leads) != 8 || st.unclassified != 1 || st.outside != 1 {
		for _, l := range leads {
			t.Logf("%s %s %s", l.File, l.RuleID, l.Class)
		}
		t.Fatalf("got %d leads, stats %+v", len(leads), st)
	}
	checkExternalLeads(t, leads)
	type want struct{ rule, class, file, sev string }
	wants := []want{
		{"CVE-2021-23337:lodash", "vulnerable-dependency", "package-lock.json", "high"},
		{"CVE-2020-0001:left-pad", "vulnerable-dependency", "package-lock.json", "low"},
		{"DS002", "container-hardening", "Dockerfile", "high"},
		{"DS001", "supply-chain", "Dockerfile", "medium"},
		{"KSV017", "container-privilege", "deploy/pod.yaml", "high"},
		{"AVD-AWS-0086", "public-storage", "deploy/main.tf", "high"},
		{"AVD-AWS-0088", "unencrypted-storage", "deploy/main.tf", "high"},
		{"AVD-AWS-0107", "network-exposure", "deploy/main.tf", "critical"},
	}
	for i, w := range wants {
		l := leads[i]
		if l.RuleID != w.rule || l.Class != w.class || l.File != w.file || l.Severity != w.sev {
			t.Errorf("lead %d = %s %s %s %s, want %+v", i, l.RuleID, l.Class, l.File, l.Severity, w)
		}
	}
	if fmt.Sprint(leads[0].Advisories) != "[CVE-2021-23337]" || leads[2].Advisories != nil {
		t.Errorf("advisories = %v and %v", leads[0].Advisories, leads[2].Advisories)
	}
	if !strings.Contains(leads[0].Fix, "4.17.21") || leads[0].Surface != finding.SurfaceCode {
		t.Errorf("vulnerability lead: %+v", leads[0])
	}
	if k := leads[4]; k.Line != 8 || k.EndLine != 12 || k.Surface != finding.SurfaceInfra || k.Fix != "Change 'privileged' to false." {
		t.Errorf("misconfiguration lead: %+v", k)
	}
	if got, err := parseTrivy([]byte(`{"SchemaVersion":2}`), root); err != nil || len(got) != 0 {
		t.Errorf("empty report: %v %v", got, err)
	}
	if _, err := parseTrivy([]byte("FATAL error"), root); err == nil {
		t.Error("want an error for non-JSON output")
	}
}

func TestParseHadolint(t *testing.T) {
	root := extRoot(t)
	data := `[
	 {"code":"DL3007","column":1,"file":"Dockerfile","level":"warning","line":1,"message":"Using latest is prone to errors if the image will ever update. Pin the version explicitly to a release tag"},
	 {"code":"DL3002","column":1,"file":".\\Dockerfile","level":"error","line":9,"message":"Last USER should not be root."},
	 {"code":"DL3059","column":1,"file":"Dockerfile","level":"info","line":4,"message":"Multiple consecutive RUN instructions. Consider consolidation."},
	 {"code":"SC2086","column":1,"file":"Dockerfile","level":"info","line":5,"message":"Double quote to prevent globbing and word splitting."},
	 {"code":"DL3007","column":1,"file":"../Dockerfile","level":"warning","line":1,"message":"Using latest"}
	]`
	var st parseStats
	leads, err := hadolintLeads([]byte(data), root, &st)
	if err != nil {
		t.Fatal(err)
	}
	if len(leads) != 2 || st.unclassified != 2 || st.outside != 1 {
		t.Fatalf("got %d leads, stats %+v: %+v", len(leads), st, leads)
	}
	checkExternalLeads(t, leads)
	if a := leads[0]; a.RuleID != "DL3007" || a.Class != "supply-chain" || a.File != "Dockerfile" || a.Line != 1 || a.Severity != "low" || a.Surface != finding.SurfaceInfra {
		t.Errorf("first lead: %+v", a)
	}
	if b := leads[1]; b.RuleID != "DL3002" || b.Class != "container-hardening" || b.File != "Dockerfile" || b.Line != 9 || b.Severity != "medium" || b.Title != "Last USER should not be root" {
		t.Errorf("second lead: %+v", b)
	}
	if _, err := parseHadolint([]byte("hadolint: openBinaryFile: does not exist"), root); err == nil {
		t.Error("want an error for non-JSON output")
	}
}

func TestClassForCWE(t *testing.T) {
	cases := map[string]string{
		"CWE-89": "sql-injection",
		"cwe-78": "command-injection",
		"CWE-79: Improper Neutralization of Input During Web Page Generation": "xss",
		"CWE-74":    "code-injection", // generic injection falls back to code-injection
		"CWE-917":   "code-injection",
		"CWE-502":   "unsafe-deserialization",
		"CWE-22":    "path-traversal",
		"CWE-918":   "ssrf",
		"CWE-798":   "hardcoded-secret",
		"CWE-327":   "weak-crypto",
		"CWE-328":   "weak-hash",
		"CWE-295":   "tls-verification",
		"CWE-611":   "xxe",
		"CWE-1321":  "prototype-pollution",
		"CWE-99999": "", // unknown is unclassified, never a catch-all
		"CWE-710":   "",
		"":          "",
		"garbage":   "",
	}
	for in, want := range cases {
		if got := classForCWE(in); got != want {
			t.Errorf("classForCWE(%q) = %q, want %q", in, got, want)
		}
	}
	for cwe, class := range cweClasses {
		if _, ok := finding.DefaultVector(class); !ok {
			t.Errorf("CWE-%s maps to unknown class %q", cwe, class)
		}
	}
	for code, cc := range hadolintClasses {
		if _, ok := finding.DefaultVector(cc[0]); !ok {
			t.Errorf("%s maps to unknown class %q", code, cc[0])
		}
	}
}

func TestScannerPath(t *testing.T) {
	root := extRoot(t)
	good := map[string]string{
		"src/app.py":                             "src/app.py",
		"./src/app.py":                           "src/app.py",
		`src\my dir\db.py`:                       "src/my dir/db.py",
		"src/../Dockerfile":                      "Dockerfile",
		filepath.Join(root, "deploy", "main.tf"): "deploy/main.tf",
		filepath.ToSlash(filepath.Join(root, "Dockerfile")): "Dockerfile",
	}
	for in, want := range good {
		if got, ok := scannerPath(root, in); !ok || got != want {
			t.Errorf("scannerPath(%q) = %q, %v; want %q", in, got, ok, want)
		}
	}
	for _, bad := range []string{"", " ", ".", "..", "../x", "src/../../x", "/etc/passwd", `C:\Windows\win.ini`, "src/missing.py", filepath.Join(filepath.Dir(root), "other.py")} {
		if got, ok := scannerPath(root, bad); ok {
			t.Errorf("scannerPath(%q) = %q, want it rejected", bad, got)
		}
	}
}

func TestExternalUnavailableNote(t *testing.T) {
	e := &external{name: "nosuch", bin: "spackle-no-such-scanner-binary", site: "example.org"}
	ok, note := e.Available()
	if ok || !strings.Contains(note, "spackle-no-such-scanner-binary") || !strings.Contains(note, "example.org") {
		t.Errorf("Available() = %v, %q", ok, note)
	}
	for _, s := range External() {
		x := s.(*external)
		if x.site == "" || x.bin == "" || x.leads == nil || x.args == nil {
			t.Errorf("adapter %s is incomplete", x.name)
		}
		if _, isNoter := s.(Noter); !isNoter {
			t.Errorf("adapter %s must implement Noter", x.name)
		}
	}
}

// An ignore file a scanner reads from the target, at the root or nested,
// is named in the seeder status, so a suppressed result is never silent.
func TestIgnoreFilesAreFoundAtAnyDepth(t *testing.T) {
	root, files := writeTree(t, map[string]string{
		"a.py": "x=1\n", ".semgrepignore": "a.py\n", "svc/app.py": "x=1\n", "svc/.semgrepignore": "*\n", "svc/.gitleaksignore": "fp\n",
	})
	if got := strings.Join(ignoreFiles(root, ".semgrepignore", files), ","); got != ".semgrepignore,svc/.semgrepignore" {
		t.Fatalf("semgrep ignores = %q", got)
	}
	if got := strings.Join(ignoreFiles(root, ".gitleaksignore", files), ","); got != "svc/.gitleaksignore" {
		t.Fatalf("gitleaks ignores = %q", got)
	}
	for _, s := range External() {
		if x := s.(*external); (x.name == "semgrep" || x.name == "gitleaks") && x.targetIgnore == "" {
			t.Errorf("%s does not name the ignore file it reads from the target", x.name)
		}
	}
}

func TestExternalArgs(t *testing.T) {
	root, files := writeTree(t, map[string]string{"a.py": "x=1\n", "svc/Dockerfile": "FROM a:1\n", "Dockerfile": "FROM a:1\n"})
	work := filepath.Join(t.TempDir(), "work")
	// Every configuration a scanner reads comes from the work directory
	// Spackle owns, never from the target.
	want := map[string]string{
		"semgrep":     "scan --json --quiet --config p/default --metrics off " + root,
		"gitleaks":    "dir --config " + filepath.Join(work, "gitleaks.toml") + " --report-format json --report-path - --redact --no-banner --exit-code 0 " + root,
		"osv-scanner": "scan source --config " + filepath.Join(work, "osv-scanner.toml") + " --format json -r " + root,
		"trivy":       "fs --format json --quiet --scanners vuln,misconfig " + root,
		"hadolint":    "--format json " + filepath.Join(root, "Dockerfile") + " " + filepath.Join(root, "svc", "Dockerfile"),
		"checkov":     "-d " + root + " -o json --quiet --compact --skip-download --framework cloudformation,bicep,arm,ansible,serverless,azure_pipelines",
	}
	for _, s := range External() {
		x := s.(*external)
		argv, ok, _ := x.args(root, files, work)
		if !ok || strings.Join(argv, " ") != want[x.name] {
			t.Errorf("%s args = %v (ok=%v), want %s", x.name, argv, ok, want[x.name])
		}
	}
	if !strings.Contains(neutralConfigs["gitleaks.toml"], "useDefault = true") {
		t.Error("the gitleaks config must keep the default rules")
	}
	// hadolint has nothing to do without Dockerfiles, and Run must not
	// try to execute it then.
	h := External()[4].(*external)
	if _, ok, _ := h.args(root, nil, work); ok {
		t.Error("hadolint must be skipped when the listing has no Dockerfile")
	}
	if leads, err := h.Run(context.Background(), root, nil); err != nil || leads != nil {
		t.Errorf("Run with no Dockerfiles = %v, %v", leads, err)
	}
}

// semgrepOf returns the semgrep adapter of seeders.
func semgrepOf(t *testing.T, seeders []Seeder) *external {
	t.Helper()
	for _, s := range seeders {
		if x, ok := s.(*external); ok && x.name == "semgrep" {
			return x
		}
	}
	t.Fatal("no semgrep adapter")
	return nil
}

// [scan.semgrep] config is passed to semgrep in order: a registry pack as
// written, a rule path resolved inside the target. With only rule paths,
// semgrep needs no network and may run offline.
func TestSemgrepConfiguredRules(t *testing.T) {
	root, files := writeTree(t, map[string]string{"a.py": "x=1\n", ".semgrep/rules.yml": "rules: []\n", "more.yml": "rules: []\n"})
	work := t.TempDir()
	resolved := func(rel string) string {
		p, err := filepath.EvalSymlinks(filepath.Join(root, filepath.FromSlash(rel)))
		if err != nil {
			t.Fatal(err)
		}
		return p
	}

	in := External()
	mixed := WithSemgrepConfig(in, []string{"p/python", ".semgrep", "r/x.y"})
	if len(mixed) != len(in) || semgrepOf(t, in) == semgrepOf(t, mixed) {
		t.Fatal("WithSemgrepConfig must return a new list with a new semgrep adapter")
	}
	for i := range in {
		if in[i].Name() != "semgrep" && in[i] != mixed[i] {
			t.Errorf("%s was replaced", in[i].Name())
		}
	}
	s := semgrepOf(t, mixed)
	argv, ok, err := s.args(root, files, work)
	want := "scan --json --quiet --config p/python --config " + resolved(".semgrep") + " --config r/x.y --metrics off " + root
	if err != nil || !ok || strings.Join(argv, " ") != want {
		t.Errorf("mixed args = %v (ok=%v, err=%v), want %s", argv, ok, err, want)
	}
	if !s.UsesNetwork() {
		t.Error("a registry pack is downloaded, so semgrep uses the network")
	}

	local := semgrepOf(t, WithSemgrepConfig(in, []string{".semgrep/rules.yml", `more.yml`}))
	argv, _, err = local.args(root, files, work)
	want = "scan --json --quiet --config " + resolved(".semgrep/rules.yml") + " --config " + resolved("more.yml") + " --metrics off --disable-version-check " + root
	if err != nil || strings.Join(argv, " ") != want {
		t.Errorf("local args = %v (err=%v), want %s", argv, err, want)
	}
	if local.UsesNetwork() {
		t.Error("with only rule paths semgrep works on local files")
	}

	// The default list behaves as before, with no rules note.
	def := semgrepOf(t, WithSemgrepConfig(in, nil))
	if argv, _, _ := def.args(root, files, work); strings.Join(argv, " ") != "scan --json --quiet --config p/default --metrics off "+root || def.rules != "" {
		t.Errorf("default args = %v, rules note %q", argv, def.rules)
	}
	if semgrepOf(t, mixed).rules != "Rules: p/python, .semgrep, r/x.y." {
		t.Errorf("rules note = %q", semgrepOf(t, mixed).rules)
	}

	// A rule path that is missing, or leaves the target, stops the run
	// with an error naming the setting, before semgrep is looked up.
	for _, entry := range []string{"missing.yml", "../outside.yml"} {
		bad := semgrepOf(t, WithSemgrepConfig(in, []string{entry}))
		_, err := bad.Run(context.Background(), root, files)
		if err == nil || !strings.Contains(err.Error(), "[scan.semgrep] config") {
			t.Errorf("%s: err = %v", entry, err)
		}
	}
}

// plantedScannerTree is the target TestExternalScannersInstalled scans.
// The reports under testdata/real were produced from it, so
// TestParseRealScannerOutput plants the same files.
func plantedScannerTree() map[string]string {
	return map[string]string{
		"app.py":     "import os\n\ndef run(cmd):\n    os.system(cmd)\n",
		"conf.env":   "GITHUB_TOKEN=" + testRandomToken + "\n",
		"Dockerfile": "FROM alpine:latest\nUSER root\n",
	}
}

// TestExternalScannersInstalled runs each adapter against a tiny target
// when its scanner is installed. It checks the contract (valid leads or a
// descriptive error), not what the scanner finds, because rule sets change
// and some scanners need the network.
//
// With SPACKLE_REQUIRE_SCANNERS=1 (the scheduled scanners job in CI, which
// installs all six) nothing is skipped: a scanner that is missing, or whose
// run fails, fails the test, so that job cannot pass by skipping. It also
// asks for the results that do not depend on a downloaded rule set.
//
// With SPACKLE_SCANNER_OUTPUT_DIR set to a directory, each scanner's raw
// report is saved there as <name>.json, with <name>.txt giving its version,
// the target root and the exact arguments the adapter passed. The scanners
// job uploads that directory, the source of the real reports the parser
// tests read.
func TestExternalScannersInstalled(t *testing.T) {
	require := os.Getenv("SPACKLE_REQUIRE_SCANNERS") == "1"
	outDir := os.Getenv("SPACKLE_SCANNER_OUTPUT_DIR")
	if outDir != "" {
		if err := os.MkdirAll(outDir, 0o750); err != nil {
			t.Fatal(err)
		}
	}
	for _, s := range External() {
		x := s.(*external)
		t.Run(x.name, func(t *testing.T) {
			if _, err := exec.LookPath(x.bin); err != nil {
				if require {
					t.Fatalf("SPACKLE_REQUIRE_SCANNERS=1 but %s is not on PATH", x.bin)
				}
				t.Skipf("%s is not installed (not on PATH); install it to run this integration test", x.bin)
			}
			if testing.Short() && !require {
				t.Skipf("skipping the %s integration run in -short mode", x.bin)
			}
			if ok, note := x.Available(); !ok {
				t.Fatalf("Available() = false (%s) although %s is on PATH", note, x.bin)
			}
			tree := plantedScannerTree()
			if x.name == "osv-scanner" {
				// osv-scanner reads only lockfiles and manifests; Jinja2
				// 2.10 is affected by GHSA-462w-v97r-4m45 (CVE-2019-10906).
				tree["requirements.txt"] = "jinja2==2.10\n"
			}
			if x.name == "checkov" {
				// Checkov's default frameworks do not read the other files.
				tree["infra/bucket.yaml"] = cfnPublicBucket
			}
			root, files := writeTree(t, tree)
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
			defer cancel()
			if outDir != "" {
				x.rawReport = func(argv []string, stdout []byte) {
					meta := fmt.Sprintf("version: %s\nroot: %s\nargs: %s\n", x.Version(ctx), root, strings.Join(argv, " "))
					if err := os.WriteFile(filepath.Join(outDir, x.name+".txt"), []byte(meta), 0o600); err != nil {
						t.Error(err)
					}
					if err := os.WriteFile(filepath.Join(outDir, x.name+".json"), stdout, 0o600); err != nil {
						t.Error(err)
					}
				}
			}
			leads, err := x.Run(ctx, root, files)
			if err != nil {
				if x.UsesNetwork() && !require {
					t.Skipf("%s is installed but its run failed, which is expected without network access: %v", x.bin, err)
				}
				t.Fatalf("%s run failed: %v", x.bin, err)
			}
			t.Logf("%s returned %d lead(s); note: %q", x.bin, len(leads), x.Note())
			checkExternalLeads(t, leads)
			assertNoSecret(t, leads)
			if x.name == "gitleaks" && len(leads) == 0 {
				t.Errorf("gitleaks found nothing in a file with a planted token")
			}
			// hadolint's rules are built in, so its result is the same
			// on every machine: the latest tag and the root user.
			if require && x.name == "hadolint" && len(leads) == 0 {
				t.Errorf("hadolint reported nothing for a Dockerfile with a latest tag and a root user")
			}
			if require && x.name == "checkov" && len(leads) == 0 {
				t.Errorf("checkov reported nothing for a CloudFormation bucket open to the public")
			}
			if require && x.name == "osv-scanner" && len(leads) == 0 {
				t.Errorf("osv-scanner reported nothing for requirements.txt pinning jinja2 2.10")
			}
		})
	}
}

// Every scanner adapter states whether the tool uses the network when it
// runs, because offline mode relies on it. One that does not state it
// counts as a network user, the safe side.
func TestEveryScannerStatesItsNetworkUse(t *testing.T) {
	want := map[string]bool{"semgrep": true, "gitleaks": false, "osv-scanner": true, "trivy": true, "hadolint": false, "checkov": true}
	for _, s := range External() {
		e, ok := s.(*external)
		if !ok {
			t.Fatalf("%s is not a scanner adapter", s.Name())
		}
		uses, listed := want[e.name]
		if !listed {
			t.Errorf("%s is a new scanner: add it to this test with whether it uses the network", e.name)
			continue
		}
		if e.network == netUnstated {
			t.Errorf("%s does not state whether it uses the network", e.name)
		}
		if got := s.(NetworkUser).UsesNetwork(); got != uses {
			t.Errorf("%s: UsesNetwork = %v, want %v", e.name, got, uses)
		}
	}
	if !(&external{name: "new-scanner"}).UsesNetwork() {
		t.Error("an adapter that states nothing must count as using the network")
	}
	for _, s := range Builtin() {
		if n, ok := s.(NetworkUser); ok && n.UsesNetwork() {
			t.Errorf("built-in seeder %s claims to use the network", s.Name())
		}
	}
}

// The CWE table maps scanner results to finding classes. Every class it
// names must exist, or the results it maps would be dropped as unclassified.
func TestCWETableNamesRealClasses(t *testing.T) {
	known := map[string]bool{}
	for _, c := range finding.Classes() {
		known[c] = true
	}
	for cwe, class := range cweClasses {
		if !known[class] {
			t.Errorf("CWE-%s maps to %q, which is not a finding class", cwe, class)
		}
	}
}

// realRootPlaceholder stands in testdata/real for the temporary root the
// scanners job scanned; the test puts a fresh root of the same tree there.
const realRootPlaceholder = "@ROOT@"

// TestParseRealScannerOutput feeds reports produced by the pinned scanners
// (see testdata/real/README.md) to the parsers, so a parser that stops
// reading a real report fails on every pull request, without the tools.
func TestParseRealScannerOutput(t *testing.T) {
	rootUser := map[string]string{} // report file -> class of the root-user lead
	type want struct {
		rule, file string
		line       int
		class      string
	}
	cases := []struct {
		file    string
		parse   func([]byte, string, *parseStats) ([]Lead, error)
		want    []want
		skipped int // results the parser drops as unclassified
	}{
		{"gitleaks-8.30.1.json", gitleaksLeads, []want{
			{"github-pat", "conf.env", 1, "hardcoded-secret"},
		}, 0},
		// DL3066 (non-numeric user id) has no security meaning.
		{"hadolint-2.15.1.json", hadolintLeads, []want{
			{"DL3007", "Dockerfile", 1, "supply-chain"},
			{"DL3002", "Dockerfile", 2, "container-hardening"},
		}, 1},
		{"semgrep-1.187.0.json", semgrepLeads, []want{
			{"dockerfile.security.last-user-is-root.last-user-is-root", "Dockerfile", 2, "container-hardening"},
			{"generic.secrets.security.detected-github-token.detected-github-token", "conf.env", 1, "hardcoded-secret"},
		}, 0},
		// DS-0026 (no HEALTHCHECK) is about the whole file, so it has no line.
		{"trivy-0.76.2.json", trivyLeads, []want{
			{"DS-0001", "Dockerfile", 1, "supply-chain"},
			{"DS-0002", "Dockerfile", 2, "container-hardening"},
			{"DS-0026", "Dockerfile", 0, "container-hardening"},
		}, 0},
	}
	for _, c := range cases {
		t.Run(c.file, func(t *testing.T) {
			raw, err := os.ReadFile(filepath.Join("testdata", "real", c.file))
			if err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(string(raw), realRootPlaceholder) {
				t.Fatalf("%s does not contain the root placeholder %s", c.file, realRootPlaceholder)
			}
			root, _ := writeTree(t, plantedScannerTree())
			data := strings.ReplaceAll(string(raw), realRootPlaceholder, filepath.ToSlash(root))
			var st parseStats
			leads, err := c.parse([]byte(data), root, &st)
			if err != nil {
				t.Fatal(err)
			}
			checkExternalLeads(t, leads)
			assertNoSecret(t, leads)
			got := make([]want, len(leads))
			for i, l := range leads {
				got[i] = want{l.RuleID, l.File, l.Line, l.Class}
			}
			if fmt.Sprint(got) != fmt.Sprint(c.want) {
				t.Errorf("leads:\n got %v\nwant %v", got, c.want)
			}
			if st.unclassified != c.skipped || st.outside != 0 {
				t.Errorf("skipped %d unclassified and %d outside the root, want %d and 0", st.unclassified, st.outside, c.skipped)
			}
			for _, l := range leads {
				if l.File == "Dockerfile" && l.Line == 2 {
					rootUser[c.file] = l.Class
				}
			}
		})
	}
	// Line 2 of the planted Dockerfile is its last USER, root. Every
	// scanner that reports it must give the one class the built-in check
	// gives, so their leads are one finding (#167).
	if len(rootUser) != 3 {
		t.Fatalf("the root user was reported by %v, want hadolint, semgrep and trivy", rootUser)
	}
	for file, class := range rootUser {
		if class != dockerUserRoot.class {
			t.Errorf("%s puts the root user in %s, the built-in check in %s", file, class, dockerUserRoot.class)
		}
	}
}

// gitleaks runs with --redact, so its report holds no value; the value it
// located is read back from the file by line and column and hidden in
// that file from then on. A location that does not fit the file is
// passed over.
func TestGitleaksValuesAreHiddenInTheirFiles(t *testing.T) {
	bare := "hunter!" + "Xk9vQ2mP"
	assigned := "q!7Zx" + "Lm29Vb"
	multi := "opal!" + "Riv3rLant"
	files := map[string]string{
		"conf/app.ini":   "[db]\r\nlogin " + bare + " via proxy\r\n",
		"conf/svc.cfg":   "client_ident => '" + assigned + "'\n",
		"conf/short.txt": "ab\n",
		"conf/multi.txt": "first " + multi + "\nsecond line\n",
	}
	root, _ := writeTree(t, files)
	match := "client_ident => '" + assigned + "'"
	report := `[
	 {"RuleID":"generic-api-key","Description":"d","StartLine":2,"EndLine":2,"StartColumn":7,"EndColumn":` + fmt.Sprint(6+len(bare)) + `,"Match":"REDACTED","Secret":"REDACTED","File":` + jsonString(filepath.Join(root, "conf", "app.ini")) + `},
	 {"RuleID":"generic-api-key","Description":"d","StartLine":1,"EndLine":1,"StartColumn":1,"EndColumn":` + fmt.Sprint(len(match)) + `,"Match":"REDACTED","Secret":"REDACTED","File":"conf/svc.cfg"},
	 {"RuleID":"generic-api-key","Description":"d","StartLine":1,"EndLine":1,"StartColumn":1,"EndColumn":40,"Match":"REDACTED","Secret":"REDACTED","File":"conf/short.txt"},
	 {"RuleID":"generic-api-key","Description":"d","StartLine":9,"EndLine":9,"StartColumn":1,"EndColumn":4,"Match":"REDACTED","Secret":"REDACTED","File":"conf/short.txt"},
	 {"RuleID":"generic-api-key","Description":"d","StartLine":1,"EndLine":2,"StartColumn":7,"EndColumn":6,"Match":"REDACTED","Secret":"REDACTED","File":"conf/multi.txt"}
	]`
	var st parseStats
	leads, err := gitleaksLeads([]byte(report), root, &st)
	if err != nil {
		t.Fatal(err)
	}
	if len(leads) != 5 {
		t.Fatalf("got %d leads, want 5", len(leads))
	}
	for rel, v := range map[string]string{"conf/app.ini": bare, "conf/svc.cfg": assigned} {
		out := redact.KeepLinesIn(rel, files[rel])
		if strings.Contains(out, v) {
			t.Errorf("the value gitleaks located in %s is not hidden there: %q", rel, out)
		}
		if again, _ := redact.ApplyIn(rel, "echo "+v); strings.Contains(again, v) {
			t.Errorf("the value gitleaks located in %s is not hidden elsewhere in that file: %q", rel, again)
		}
	}
	if out := redact.KeepLinesIn("conf/svc.cfg", files["conf/svc.cfg"]); !strings.Contains(out, "client_ident => '") {
		t.Errorf("more than the value was hidden: %q", out)
	}
	if out := redact.KeepLinesIn("conf/app.ini", files["conf/app.ini"]); !strings.Contains(out, "login ") || !strings.Contains(out, " via proxy\r\n") {
		t.Errorf("more than the value was hidden: %q", out)
	}
	if out := redact.KeepLinesIn("conf/short.txt", "ab\nother text\n"); out != "ab\nother text\n" {
		t.Errorf("a location outside the file hid text: %q", out)
	}
}
