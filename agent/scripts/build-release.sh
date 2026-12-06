#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DIST_DIR="${DIST_DIR:-${ROOT_DIR}/dist}"
VERSION_FILE="${VERSION_FILE:-${ROOT_DIR}/VERSION}"
VERSION_PATTERN='^v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$'

default_version() {
  if [ ! -f "${VERSION_FILE}" ]; then
    echo "Agent version file not found: ${VERSION_FILE}" >&2
    exit 1
  fi

  tr -d '[:space:]' < "${VERSION_FILE}"
}

VERSION="${VERSION:-$(default_version)}"
if [[ ! "${VERSION}" =~ ${VERSION_PATTERN} ]]; then
  echo "Invalid Agent version: ${VERSION}" >&2
  echo "Expected format: vMAJOR.MINOR.PATCH or vMAJOR.MINOR.PATCH-suffix" >&2
  exit 1
fi

mkdir -p "${DIST_DIR}"
for arch in amd64 arm64; do
  test -s "${ROOT_DIR}/internal/provisioning/compat/incusd-${arch}.gz" || { echo 'Incus compatibility payload must be prepared before Agent release'; exit 1; }
  test -s "${ROOT_DIR}/internal/provisioning/compat_payload_${arch}.go" || exit 1
done

build_one() {
  local goarch="$1"
  local output="${DIST_DIR}/incudal-agent-linux-${goarch}"

  echo "Building ${output} (version=${VERSION})"
  (
    cd "${ROOT_DIR}"
    CGO_ENABLED=0 GOOS=linux GOARCH="${goarch}" \
      go build \
        -trimpath \
        -buildvcs=false \
        -gcflags "all=-l" \
        -ldflags "-s -w -X main.version=${VERSION}" \
        -o "${output}" \
        ./cmd/incudal-agent
  )
  chmod +x "${output}"
  gzip -9 -c "${output}" > "${output}.gz"

  # A separate, purpose-signed executable owns activation/rollback. Never use
  # the downloaded Agent candidate as its own upgrade supervisor.
  local supervisor="${DIST_DIR}/incudal-agent-upgrade-supervisor-linux-${goarch}"
  (
    cd "${ROOT_DIR}"
    CGO_ENABLED=0 GOOS=linux GOARCH="${goarch}" \
      go build \
        -trimpath \
        -buildvcs=false \
        -ldflags "-s -w" \
        -o "${supervisor}" \
        ./cmd/incudal-agent-upgrade-supervisor
  )
  chmod +x "${supervisor}"
}

build_one amd64
build_one arm64

sha256_file() {
  sha256sum "$1" | awk '{print $1}'
}

size_file() {
  wc -c < "$1" | tr -d ' '
}

GENERATED_AT="$(date -u +"%Y-%m-%dT%H:%M:%SZ")"
AMD64_GZ="${DIST_DIR}/incudal-agent-linux-amd64.gz"
ARM64_GZ="${DIST_DIR}/incudal-agent-linux-arm64.gz"
AMD64_SUPERVISOR="${DIST_DIR}/incudal-agent-upgrade-supervisor-linux-amd64"
ARM64_SUPERVISOR="${DIST_DIR}/incudal-agent-upgrade-supervisor-linux-arm64"
cat > "${DIST_DIR}/manifest.json" <<EOF_MANIFEST
{
  "version": "${VERSION}",
  "generatedAt": "${GENERATED_AT}",
  "files": {
    "linux-amd64": {
      "name": "incudal-agent-linux-amd64.gz",
      "sha256": "$(sha256_file "${AMD64_GZ}")",
      "size": $(size_file "${AMD64_GZ}"),
      "gzip": true
    },
    "linux-arm64": {
      "name": "incudal-agent-linux-arm64.gz",
      "sha256": "$(sha256_file "${ARM64_GZ}")",
      "size": $(size_file "${ARM64_GZ}"),
      "gzip": true
    },
    "supervisor-linux-amd64": {
      "name": "incudal-agent-upgrade-supervisor-linux-amd64",
      "architecture": "amd64",
      "sha256": "$(sha256_file "${AMD64_SUPERVISOR}")",
      "binarySha256": "$(sha256_file "${AMD64_SUPERVISOR}")",
      "size": $(size_file "${AMD64_SUPERVISOR}"),
      "gzip": false
    },
    "supervisor-linux-arm64": {
      "name": "incudal-agent-upgrade-supervisor-linux-arm64",
      "architecture": "arm64",
      "sha256": "$(sha256_file "${ARM64_SUPERVISOR}")",
      "binarySha256": "$(sha256_file "${ARM64_SUPERVISOR}")",
      "size": $(size_file "${ARM64_SUPERVISOR}"),
      "gzip": false
    }
  }
}
EOF_MANIFEST

ls -lh "${DIST_DIR}"/incudal-agent-linux-* "${DIST_DIR}"/incudal-agent-upgrade-supervisor-linux-* "${DIST_DIR}/manifest.json"
