#!/bin/sh
# Runs the CI job image (docker build --target ci) the way the CI systems in
# docs/ci.md run a job image, and checks that the recipes there work in it:
#
#   gitlab     docker run as root, checkout mounted, script run by sh
#   bitbucket  the same, with the clone in /opt/atlassian/pipelines/agent/build
#   jenkins    docker run -d -u 1000:1000 -e HOME=/tmp <image> cat, then
#              docker exec sh
#   azure      docker run -d <image> sleep, then groupadd and useradd as root
#              and the step run as that user with bash
#
# Each scans a git repository of two commits with --since HEAD~1, so git and
# the checkout's ownership are exercised, and checks the reports it wrote.
# CI runs it in the sandbox job; run it locally with Docker:
#
#   sh tools/ciimage/smoke.sh
set -eu

image="${SPACKLE_CI_IMAGE:-spackle:ci-smoke}"
root="$(cd "$(dirname "$0")/../.." && pwd)"

if [ -z "${SPACKLE_CI_IMAGE:-}" ]; then
  docker build -q --target ci -t "$image" "$root" >/dev/null
fi

work="$(mktemp -d)"
trap 'docker rm -f spackle-smoke-jenkins spackle-smoke-azure >/dev/null 2>&1 || true; rm -rf "$work"' EXIT

# A repository the host user owns, as a CI checkout is, with two commits.
repo="$work/repo"
cp -r "$root/examples/demo-app" "$repo"
git -C "$repo" init -q
git -C "$repo" -c user.name=ci -c user.email=ci@example.test add -A
git -C "$repo" -c user.name=ci -c user.email=ci@example.test commit -q -m one
echo "# changed" >> "$repo/api/db.py"
git -C "$repo" -c user.name=ci -c user.email=ci@example.test commit -q -am two
chmod -R a+rwX "$repo"

scan='spackle scan . --yes --since HEAD~1 --format sarif,gitlab-sast,markdown --out spackle-report --fail-on never --no-fix'

# The reports may belong to root, so they are checked, and removed, from a
# container.
check() {
  docker run --rm -v "$repo:/r" -w /r "$image" sh -c '
    for f in report.sarif report.gl-sast.json report.md; do
      test -s "spackle-report/$f" || { echo "no spackle-report/$f" >&2; exit 1; }
    done
    grep -q "\"uriBaseId\": *\"%SRCROOT%\"" spackle-report/report.sarif || { echo "report.sarif has no %SRCROOT%-relative location" >&2; exit 1; }
    rm -rf spackle-report .spackle' || { echo "smoke: $1 failed" >&2; exit 1; }
  echo "smoke: $1 ok"
}

docker run --rm -v "$repo:/builds/group/project" -w /builds/group/project "$image" sh -c "$scan"
check gitlab

docker run --rm -v "$repo:/opt/atlassian/pipelines/agent/build" -w /opt/atlassian/pipelines/agent/build "$image" sh -c "$scan"
check bitbucket

docker run -d -t --name spackle-smoke-jenkins -u 1000:1000 -e HOME=/tmp -v "$repo:/ws" -w /ws "$image" cat >/dev/null
docker exec spackle-smoke-jenkins sh -c "$scan"
docker rm -f spackle-smoke-jenkins >/dev/null
check jenkins

docker run -d --name spackle-smoke-azure -v "$repo:/__w/1/s" "$image" sleep infinity >/dev/null
docker exec spackle-smoke-azure sh -c 'groupadd -g 1001 azure_pipelines_docker && useradd -m -u 1001 -g 1001 vsts_azpcontainer'
docker exec -u 1001:1001 -w /__w/1/s spackle-smoke-azure bash -c "$scan"
docker rm -f spackle-smoke-azure >/dev/null
check azure
