#!/usr/bin/env bash
# install.sh <bin dir> <names>
#
# Installs external scanners at the versions pinned in pins.env next to
# this script, into <bin dir>. <names> is a list of gitleaks, hadolint,
# osv-scanner, trivy, semgrep, checkov and nuclei, separated by commas or
# spaces, or "all" (every one but nuclei, which is for running targets).
# The caller puts <bin dir> on PATH.
#
# gitleaks, hadolint, osv-scanner, Trivy and nuclei are release files
# downloaded with gh (set GH_TOKEN) and checked against the pinned SHA-256
# before they are extracted or installed; a file that does not match stops
# the install. nuclei then downloads its templates (nuclei -ut), which are
# not pinned; Spackle reads each one before it runs it.
# Semgrep is installed from PyPI by its pinned version with pipx, which
# checks no hash. Checkov's wheel is downloaded from PyPI and checked
# against its pinned SHA-256 before pipx installs it; its dependencies are
# not checked. The release files are the Linux x64 builds, so any other
# runner is refused.
#
# Used by the GitHub Action (action.yml, the scanners input) and by
# .github/workflows/scanners.yml, so both install the same files.
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=pins.env
. "${here}/pins.env"

if [ "$#" -ne 2 ]; then
  echo "usage: install.sh <bin dir> <names>" >&2
  exit 2
fi
bin="$1"
# "all" is the code scanners; nuclei runs against running targets only and
# is installed when it is named.
known="gitleaks hadolint osv-scanner trivy semgrep checkov"

# The list is split on commas and white space. Splitting with read keeps
# a name such as * from being expanded as a file pattern.
IFS=$', \t\n' read -r -d '' -a names <<< "$2" || true
want=()
add() {
  local w
  for w in ${want[@]+"${want[@]}"}; do
    if [ "${w}" = "$1" ]; then return; fi
  done
  want+=("$1")
}
for name in ${names[@]+"${names[@]}"}; do
  case "${name}" in
    '') ;;
    all) for k in ${known}; do add "${k}"; done ;;
    gitleaks | hadolint | osv-scanner | trivy | semgrep | checkov | nuclei) add "${name}" ;;
    *)
      echo "::error::Unknown scanner '${name}'. The scanners are gitleaks, hadolint, osv-scanner, trivy, semgrep, checkov and nuclei, or all (all but nuclei)."
      exit 2
      ;;
  esac
done
if [ "${#want[@]}" -eq 0 ]; then
  echo "::error::No scanner named in '$2'. The scanners are gitleaks, hadolint, osv-scanner, trivy, semgrep, checkov and nuclei, or all (all but nuclei)."
  exit 2
fi

os="$(uname -s)"
arch="$(uname -m)"
if [ "${os}" != Linux ] || [ "${arch}" != x86_64 ]; then
  echo "::error::The pinned scanners are Linux x64 builds and this runner is ${os} ${arch}. Run them on a Linux x64 runner, or install them yourself and leave the scanners input empty."
  exit 2
fi

mkdir -p "${bin}"
dl="$(mktemp -d "${RUNNER_TEMP:-${TMPDIR:-/tmp}}/spackle-scanner-downloads.XXXXXX")"
trap 'rm -rf "${dl}"' EXIT

# fetch <repository> <tag> <file> <sha256>: download one release file and
# stop unless it is the file the hash was recorded for.
fetch() {
  gh release download "$2" --repo "$1" --pattern "$3" --dir "${dl}" --clobber
  if ! echo "$4  ${dl}/$3" | sha256sum -c --status -; then
    echo "::error::$3 of $1 $2 does not match the SHA-256 pinned in .github/scanners/pins.env. Nothing from it was installed."
    exit 1
  fi
}

for name in "${want[@]}"; do
  case "${name}" in
    gitleaks)
      f="gitleaks_${GITLEAKS_VERSION}_linux_x64.tar.gz"
      fetch gitleaks/gitleaks "v${GITLEAKS_VERSION}" "${f}" "${GITLEAKS_SHA256}"
      tar -xzf "${dl}/${f}" -C "${bin}" gitleaks
      ;;
    hadolint)
      fetch hadolint/hadolint "v${HADOLINT_VERSION}" hadolint-linux-x86_64 "${HADOLINT_SHA256}"
      install -m 0755 "${dl}/hadolint-linux-x86_64" "${bin}/hadolint"
      ;;
    osv-scanner)
      fetch google/osv-scanner "v${OSV_SCANNER_VERSION}" osv-scanner_linux_amd64 "${OSV_SCANNER_SHA256}"
      install -m 0755 "${dl}/osv-scanner_linux_amd64" "${bin}/osv-scanner"
      ;;
    trivy)
      f="trivy_${TRIVY_VERSION}_Linux-64bit.tar.gz"
      fetch aquasecurity/trivy "v${TRIVY_VERSION}" "${f}" "${TRIVY_SHA256}"
      tar -xzf "${dl}/${f}" -C "${bin}" trivy
      ;;
    semgrep)
      # The virtual environment and the semgrep link stay under <bin dir>,
      # so nothing is added to the runner's own PATH. Semgrep and its
      # dependencies come from PyPI by version, with no hash to check them
      # against, so this install runs without the token the release
      # downloads above use: code it brings along cannot read it.
      env -u GH_TOKEN -u GITHUB_TOKEN PIPX_HOME="${bin}/.pipx" PIPX_BIN_DIR="${bin}" \
        pipx install --force "semgrep==${SEMGREP_VERSION}"
      ;;
    checkov)
      # The wheel is fetched by itself and checked against the pin; pipx
      # then installs that file, so the checkov code that runs is the
      # pinned one. Like Semgrep's, its dependencies come from PyPI
      # unchecked, so the token is not in the environment.
      whl="checkov-${CHECKOV_VERSION}-py3-none-any.whl"
      env -u GH_TOKEN -u GITHUB_TOKEN python3 -m pip download --quiet --no-deps --only-binary=:all: \
        --dest "${dl}" "checkov==${CHECKOV_VERSION}"
      if ! echo "${CHECKOV_SHA256}  ${dl}/${whl}" | sha256sum -c --status -; then
        echo "::error::${whl} does not match the SHA-256 pinned in .github/scanners/pins.env. Nothing from it was installed."
        exit 1
      fi
      env -u GH_TOKEN -u GITHUB_TOKEN PIPX_HOME="${bin}/.pipx" PIPX_BIN_DIR="${bin}" \
        pipx install --force "${dl}/${whl}"
      ;;
    nuclei)
      f="nuclei_${NUCLEI_VERSION}_linux_amd64.zip"
      fetch projectdiscovery/nuclei "v${NUCLEI_VERSION}" "${f}" "${NUCLEI_SHA256}"
      unzip -o -q "${dl}/${f}" nuclei -d "${bin}"
      chmod 0755 "${bin}/nuclei"
      # The templates come from the latest nuclei-templates release, with
      # no hash to check: like Semgrep's rules, without the token.
      env -u GH_TOKEN -u GITHUB_TOKEN "${bin}/nuclei" -ut -silent < /dev/null
      ;;
  esac
  echo "Installed ${name}."
done
