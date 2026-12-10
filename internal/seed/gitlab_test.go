package seed

import (
	"strings"
	"testing"
)

// lineOf returns the 1-based line of the first line of text that contains
// marker, so a fixture can change without its expected lines being recounted.
func lineOf(t *testing.T, text, marker string) int {
	t.Helper()
	for i, l := range strings.Split(text, "\n") {
		if strings.Contains(l, marker) {
			return i + 1
		}
	}
	t.Fatalf("fixture has no line with %q", marker)
	return 0
}

const glBad = `include:
  - local: ci/build.yml
  - template: Security/SAST.gitlab-ci.yml
  - remote: https://example.com/ci/shared.yml
  - project: group/pipelines
    file: deploy.yml
    ref: main
  - project: group/pinned
    file: deploy.yml
    ref: 0123456789abcdef0123456789abcdef01234567
  - component: gitlab.example.com/group/comp/build@1.2.0

image: python:3.13

default:
  services:
    - postgres:16
    - name: redis:7
      alias: cache

stages: [test, deploy]

lint:
  stage: test
  image:
    name: golang:1.27@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef
  script:
    - echo "$CI_COMMIT_REF_NAME"
    - eval "deploy-tool --branch $CI_COMMIT_REF_NAME"
    - sh -c 'echo $CI_COMMIT_MESSAGE'
    - |
      set -e
      bash -c "git log --grep=$CI_MERGE_REQUEST_TITLE"
    - echo "$CI_COMMIT_MESSAGE" | sh

review:
  stage: deploy
  image: $CI_REGISTRY_IMAGE/deployer:latest
  rules:
    - if: $CI_PIPELINE_SOURCE == "merge_request_event"
  script:
    - echo "deploying"
    - curl --oauth2-bearer "$DEPLOY_TOKEN" https://deploy.example.com
    - docker login -u ci -p "$CI_REGISTRY_PASSWORD" "$CI_REGISTRY"
    - ./publish --key "${SIGNING_PRIVATE_KEY}"
`

func TestGitLabCIChecks(t *testing.T) {
	at := func(marker string) int { return lineOf(t, glBad, marker) }
	leads := infraRun(t, ".gitlab-ci.yml", glBad)
	checkInfra(t, leads, []infraWant{
		{"gitlab-ci-unpinned-include", "supply-chain", "low", at("remote: https://example.com")},
		{"gitlab-ci-unpinned-include", "supply-chain", "low", at("project: group/pipelines")},
		{"gitlab-ci-unpinned-include", "supply-chain", "low", at("component: gitlab.example.com")},
		{"gitlab-ci-unpinned-image", "supply-chain", "low", at("image: python:3.13")},
		{"gitlab-ci-unpinned-image", "supply-chain", "low", at("- postgres:16")},
		{"gitlab-ci-unpinned-image", "supply-chain", "low", at("name: redis:7")},
		{"gitlab-ci-script-injection", "ci-injection", "high", at(`eval "deploy-tool`)},
		{"gitlab-ci-script-injection", "ci-injection", "high", at(`bash -c "git log`)},
		{"gitlab-ci-script-injection", "ci-injection", "high", at(`| sh`)},
		{"gitlab-ci-merge-request-credential", "ci-injection", "medium", at("$DEPLOY_TOKEN")},
	})
}

func TestGitLabCICleanPipelineHasNoLeads(t *testing.T) {
	const digest = "@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	good := `include:
  - local: ci/build.yml
  - remote: https://example.com/ci/shared.yml
    integrity: sha256-L3/GAoKaw0Arw6hDCKeKQlV1QPEgHYxGBHsH4zG1IY8=
  - component: gitlab.example.com/group/comp/build@0123456789abcdef0123456789abcdef01234567

image: python:3.13` + digest + `

test:
  script:
    - echo "$CI_COMMIT_REF_NAME"
    - git checkout "$CI_COMMIT_BRANCH"
    - sh -c 'echo "$CI_MERGE_REQUEST_TITLE"'
  rules:
    - if: $CI_PIPELINE_SOURCE == "merge_request_event"

deploy:
  rules:
    - if: $CI_COMMIT_REF_PROTECTED == "true"
  script:
    - curl --oauth2-bearer "$DEPLOY_TOKEN" https://deploy.example.com

not-on-merge-requests:
  rules:
    - if: $CI_PIPELINE_SOURCE == "merge_request_event"
      when: never
    - if: $CI_PIPELINE_SOURCE != "merge_request_event"
  script:
    - ./publish --token "$PUBLISH_TOKEN"
`
	checkInfra(t, infraRun(t, ".gitlab-ci.yml", good), nil)
}

// A job with neither rules nor only runs when the pipeline does, so the
// workflow rules decide whether it sees merge requests; only: names them too.
func TestGitLabCIMergeRequestJobs(t *testing.T) {
	workflow := `workflow:
  rules:
    - if: $CI_PIPELINE_SOURCE == "merge_request_event"

publish:
  script:
    - ./publish --token "$PUBLISH_TOKEN"
`
	checkInfra(t, infraRun(t, ".gitlab-ci.yml", workflow),
		[]infraWant{{"gitlab-ci-merge-request-credential", "ci-injection", "medium", lineOf(t, workflow, "$PUBLISH_TOKEN")}})

	only := `publish:
  only:
    - merge_requests
  script:
    - ./publish --token "$PUBLISH_TOKEN"
    - ./notify --secret "$NOTIFY_SECRET"
`
	// One lead per job, at the first line that reads a credential.
	checkInfra(t, infraRun(t, ".gitlab-ci.yml", only),
		[]infraWant{{"gitlab-ci-merge-request-credential", "ci-injection", "medium", lineOf(t, only, "$PUBLISH_TOKEN")}})

	branches := `publish:
  only:
    - main
  script:
    - ./publish --token "$PUBLISH_TOKEN"
`
	checkInfra(t, infraRun(t, ".gitlab-ci.yml", branches), nil)
}

func TestGitLabCIPaths(t *testing.T) {
	for rel, want := range map[string]bool{
		".gitlab-ci.yml":              true,
		".gitlab-ci.yaml":             true,
		"services/api/.gitlab-ci.yml": true,
		"ci/deploy.gitlab-ci.yml":     true,
		".gitlab/ci/build.yml":        true,
		"sub/.gitlab/ci/build.yaml":   true,
		".GitLab-CI.yml":              true,
		".gitlab-ci.yml.bak":          false,
		"gitlab.yml":                  false,
		".github/workflows/ci.yml":    false,
		"k8s/deployment.yaml":         false,
	} {
		if got := isGitLabCIPath(rel); got != want {
			t.Errorf("isGitLabCIPath(%q) = %v, want %v", rel, got, want)
		}
	}
	// The same script in a file that is not a pipeline file is not checked.
	injection := "job:\n  script:\n    - eval \"x $CI_COMMIT_MESSAGE\"\n"
	if hasRule(infraRun(t, "docs/example.yml", injection), "gitlab-ci-script-injection") {
		t.Error("a file that is not a GitLab pipeline file was checked as one")
	}
	if !hasRule(infraRun(t, "ci/deploy.gitlab-ci.yml", injection), "gitlab-ci-script-injection") {
		t.Error("an included pipeline file was not checked")
	}
}

func TestGitLabCIInjectionLines(t *testing.T) {
	for line, want := range map[string]bool{
		`eval "$CI_COMMIT_MESSAGE"`:                        true,
		`eval $CI_COMMIT_TAG_MESSAGE`:                      true,
		`sh -c "echo ${CI_MERGE_REQUEST_DESCRIPTION}"`:     true,
		`python3 -c "print('$CI_COMMIT_TITLE')"`:           true,
		`echo $CI_MERGE_REQUEST_SOURCE_BRANCH_NAME | bash`: true,
		`pwsh -Command "Write-Host $CI_COMMIT_REF_NAME"`:   true,
		`echo "$CI_COMMIT_MESSAGE"`:                        false,
		`git checkout $CI_COMMIT_REF_NAME`:                 false,
		`sh -c 'echo $CI_COMMIT_MESSAGE'`:                  false,
		`eval "$(ssh-agent -s)"`:                           false,
		`sh -c "echo $CI_PROJECT_NAME"`:                    false,
		`retrieval --ref $CI_COMMIT_REF_NAME`:              false,
		`bash -c "echo it's $CI_COMMIT_BRANCH"`:            true,
		`sh -c "echo \"$CI_COMMIT_BRANCH\""`:               true,
		`sh -c 'echo fixed' && echo "$CI_COMMIT_MESSAGE"`:  true,
	} {
		if got := glInjects(line); got != want {
			t.Errorf("glInjects(%q) = %v, want %v", line, got, want)
		}
	}
}
