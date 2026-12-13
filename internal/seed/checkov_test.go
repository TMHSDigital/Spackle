package seed

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/TMHSDigital/spackle/internal/walk"
)

// cfnPublicBucket is the CloudFormation template checkov-3.4.15.json was
// produced from, at infra/bucket.yaml next to plantedScannerTree.
const cfnPublicBucket = `AWSTemplateFormatVersion: "2010-09-09"
Resources:
  PublicBucket:
    Type: AWS::S3::Bucket
    Properties:
      AccessControl: PublicRead
      PublicAccessBlockConfiguration:
        BlockPublicAcls: false
        BlockPublicPolicy: false
        IgnorePublicAcls: false
        RestrictPublicBuckets: false
`

// tfPublicBucket is the Terraform checkov-3.4.15-terraform.json was
// produced from, as main.tf. The built-in rules report lines 3 and 8.
const tfPublicBucket = `resource "aws_s3_bucket" "logs" {
  bucket = "logs"
  acl    = "public-read"
}

resource "aws_s3_bucket_public_access_block" "logs" {
  bucket                  = aws_s3_bucket.logs.id
  block_public_acls       = false
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}
`

func realCheckov(t *testing.T, file string, tree map[string]string) ([]Lead, parseStats, string) {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("testdata", "real", file))
	if err != nil {
		t.Fatal(err)
	}
	root, _ := writeTree(t, tree)
	data := strings.ReplaceAll(string(raw), realRootPlaceholder, filepath.ToSlash(root))
	var st parseStats
	leads, err := checkovLeads([]byte(data), root, &st)
	if err != nil {
		t.Fatal(err)
	}
	checkExternalLeads(t, leads)
	return leads, st, root
}

// A CloudFormation template with a public S3 bucket yields findings, from
// a report the pinned Checkov printed.
func TestCheckovCloudFormation(t *testing.T) {
	tree := plantedScannerTree()
	tree["infra/bucket.yaml"] = cfnPublicBucket
	leads, st, _ := realCheckov(t, "checkov-3.4.15.json", tree)
	var rules []string
	for _, l := range leads {
		rules = append(rules, l.RuleID)
		if l.File != "infra/bucket.yaml" || l.Line != 3 || l.EndLine != 11 || l.Class != "public-storage" || l.Severity != "high" {
			t.Errorf("lead %s: %s:%d-%d %s %s", l.RuleID, l.File, l.Line, l.EndLine, l.Class, l.Severity)
		}
		if !strings.HasPrefix(l.Title, "Not met: ") || !strings.Contains(l.Detail, "AWS::S3::Bucket.PublicBucket") {
			t.Errorf("lead %s: title %q detail %q fix %q", l.RuleID, l.Title, l.Detail, l.Fix)
		}
	}
	// Access logging and versioning have no security class.
	if want := []string{"CKV_AWS_53", "CKV_AWS_54", "CKV_AWS_55", "CKV_AWS_20", "CKV_AWS_56"}; !slices.Equal(rules, want) {
		t.Errorf("rules %v, want %v", rules, want)
	}
	if st.unclassified != 2 || st.outside != 0 {
		t.Errorf("unclassified %d, outside %d", st.unclassified, st.outside)
	}
}

// A Terraform bucket that both the built-in rules and Checkov report is
// reported once: the built-in lead on its line is kept, and the Checkov
// leads of the same class on the resource around it are dropped.
func TestCheckovDoesNotDuplicateBuiltinTerraform(t *testing.T) {
	leads, _, _ := realCheckov(t, "checkov-3.4.15-terraform.json", map[string]string{"main.tf": tfPublicBucket})
	for i := range leads {
		leads[i].Source = "checkov"
	}
	builtin := terraformLeads("main.tf", tfPublicBucket)
	for i := range builtin {
		builtin[i].Source = "builtin-infra"
	}
	if len(builtin) != 2 {
		t.Fatalf("built-in leads %+v", builtin)
	}
	all, dropped := dropCovered(append(builtin, leads...))
	var public []string
	for _, l := range all {
		if l.Class == "public-storage" {
			public = append(public, fmt.Sprintf("%s:%s:%d", l.Source, l.RuleID, l.Line))
		}
	}
	want := []string{"builtin-infra:tf-public-bucket-acl:3", "builtin-infra:tf-public-access-block-disabled:8"}
	if !slices.Equal(public, want) {
		t.Errorf("public-storage leads %v, want %v", public, want)
	}
	if dropped != 3 {
		t.Errorf("dropped %d, want CKV_AWS_20, CKV2_AWS_6 and CKV_AWS_53", dropped)
	}
	// A Checkov lead of another class on the same resource is kept.
	if !slices.ContainsFunc(all, func(l Lead) bool { return l.RuleID == "CKV_AWS_145" && l.Class == "unencrypted-storage" }) {
		t.Errorf("the KMS encryption lead was dropped")
	}
}

func TestCheckovArguments(t *testing.T) {
	root := t.TempDir()
	def := newCheckov(nil)
	argv, ok, err := def.args(root, nil, "")
	if err != nil || !ok {
		t.Fatal(err)
	}
	if got := strings.Join(argv, " "); got != "-d "+root+" -o json --quiet --compact --skip-download --framework cloudformation,bicep,arm,ansible,serverless,azure_pipelines" {
		t.Errorf("args %q", got)
	}
	if def.rules != "" || !def.UsesNetwork() || def.targetIgnore == "" {
		t.Errorf("rules %q, network %v, ignore %q", def.rules, def.UsesNetwork(), def.targetIgnore)
	}

	var ck *external
	for _, s := range WithCheckovFrameworks(External(), []string{"terraform", "kubernetes"}) {
		if x, ok := s.(*external); ok && x.name == "checkov" {
			ck = x
		}
	}
	if ck == nil {
		t.Fatal("no checkov adapter")
	}
	argv, _, _ = ck.args(root, nil, "")
	if argv[len(argv)-1] != "terraform,kubernetes" || ck.rules != "Frameworks: terraform, kubernetes." {
		t.Errorf("args %v, rules %q", argv, ck.rules)
	}
	bad := newCheckov([]string{"terraform", "--evil"})
	if _, _, err := bad.args(root, nil, ""); err == nil {
		t.Error("an unknown framework was passed")
	}
}

// A target's .checkov.yaml is honored by Checkov, so the status names it.
func TestCheckovNamesTheTargetsConfig(t *testing.T) {
	stub := stubScanner(t, `{"check_type":"cloudformation","results":{"failed_checks":[]}}`, "", 0)
	stub.targetIgnore = ".checkov.yaml,.checkov.yml"
	stub.leads = checkovLeads
	root, files := writeTree(t, map[string]string{".checkov.yml": "skip-check: [CKV_AWS_20]\n", "infra/a.yaml": "x: 1\n"})
	if _, err := stub.Run(context.Background(), root, files); err != nil {
		t.Fatal(err)
	}
	if n := stub.Note(); !strings.Contains(n, ".checkov.yml") || !strings.Contains(n, "honored") {
		t.Errorf("note %q", n)
	}
}

func TestCheckovReportShapes(t *testing.T) {
	root, _ := writeTree(t, map[string]string{"a.yaml": "x: 1\n"})
	one := `{"check_type":"cloudformation","results":{"failed_checks":[{"check_id":"CKV_X","check_name":"Ensure the bucket does not allow READ permissions to everyone","file_abs_path":"` + filepath.ToSlash(filepath.Join(root, "a.yaml")) + `","file_line_range":[1,1],"resource":"r","severity":"LOW"}]}}`
	leads, err := checkovLeads([]byte(one), root, &parseStats{})
	if err != nil || len(leads) != 1 || leads[0].Severity != "low" || leads[0].EndLine != 0 || leads[0].Class != "public-storage" {
		t.Fatalf("one: %v %+v", err, leads)
	}
	leads, err = checkovLeads([]byte("["+one+","+one+"]"), root, &parseStats{})
	if err != nil || len(leads) != 2 {
		t.Fatalf("list: %v %d", err, len(leads))
	}
	var st parseStats
	outside := strings.Replace(one, filepath.ToSlash(root), "/elsewhere", 1)
	if leads, _ := checkovLeads([]byte(outside), root, &st); len(leads) != 0 || st.outside != 1 {
		t.Errorf("a file outside the target: %d leads, outside %d", len(leads), st.outside)
	}
	for _, bad := range []string{"{", "[", "nope"} {
		if _, err := checkovLeads([]byte(bad), root, &parseStats{}); err == nil {
			t.Errorf("%q was read", bad)
		}
	}
}

// fixedLeads is a seeder that returns the same leads every run.
type fixedLeads struct {
	name  string
	leads []Lead
}

func (s fixedLeads) Name() string            { return s.name }
func (fixedLeads) Available() (bool, string) { return true, "" }
func (s fixedLeads) Run(context.Context, string, []walk.File) ([]Lead, error) {
	return slices.Clone(s.leads), nil
}

// Through RunAll, the covered Checkov lead is dropped and the checkov
// status says so.
func TestRunAllDropsCoveredCheckovLeads(t *testing.T) {
	builtin := fixedLeads{"builtin-infra", []Lead{{RuleID: "tf-public-bucket-acl", Class: "public-storage", File: "main.tf", Line: 3}}}
	ck := fixedLeads{"checkov", []Lead{
		{RuleID: "CKV_AWS_20", Class: "public-storage", File: "main.tf", Line: 1, EndLine: 4},
		{RuleID: "CKV_AWS_145", Class: "unencrypted-storage", File: "main.tf", Line: 1, EndLine: 4},
		{RuleID: "CKV_AWS_99", Class: "public-storage", File: "other.tf", Line: 1, EndLine: 4},
	}}
	leads, statuses := RunAll(context.Background(), []Seeder{builtin, ck}, t.TempDir(), nil, nil)
	var rules []string
	for _, l := range leads {
		rules = append(rules, l.RuleID)
	}
	slices.Sort(rules)
	if want := []string{"CKV_AWS_145", "CKV_AWS_99", "tf-public-bucket-acl"}; !slices.Equal(rules, want) {
		t.Errorf("rules %v, want %v", rules, want)
	}
	for _, st := range statuses {
		if st.Name == "checkov" && (st.Leads != 2 || !strings.Contains(st.Note, "1 result(s) a built-in rule already reported")) {
			t.Errorf("checkov status %+v", st)
		}
	}
}
