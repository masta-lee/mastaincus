#!/usr/bin/env bash
# Actual sockets and netfilter, restricted to a disposable hosted runner.
set -euo pipefail
umask 077
[[ ${GITHUB_ACTIONS:-} == true && ${RUNNER_ENVIRONMENT:-} == github-hosted &&
   ${GITHUB_REPOSITORY:-} == masta-lee/mastaincus && ${GITHUB_REF:-} == refs/heads/main &&
   ${GITHUB_SHA:-} =~ ^[0-9a-f]{40}$ && ${RUNNER_TEMP:-} == /home/runner/work/_temp &&
   -z ${GH_TOKEN:-} && -z ${GITHUB_TOKEN:-} ]]
[[ $(git rev-parse HEAD) == "$GITHUB_SHA" ]]
source_dir="$(cd -- "$(dirname -- "$0")" && pwd)/fixtures/backup-isolation"
native_sha=7c7a4bf937812d76a484ca0fc090d8b573e4edd9a87416cecc04f0214309fb17
posix_sha=8a5650181762670a0c95930f7ae756da999d2c760c865048012e31bd9fdf60d0
[[ $(sha256sum "$source_dir/native-ack-netns.py" | cut -d' ' -f1) == "$native_sha" ]]
[[ $(sha256sum "$source_dir/test-real-posix-lifecycle.py" | cut -d' ' -f1) == "$posix_sha" ]]
native_dir=$(mktemp -d "$RUNNER_TEMP/incudal-backup-isolation.XXXXXX")
[[ "$native_dir" == "$RUNNER_TEMP"/incudal-backup-isolation.* && ! -L "$native_dir" ]]
cleanup() {
  result=$?
  sudo rm -f -- "$native_dir/native-ack-netns.py" "$native_dir/test-real-posix-lifecycle.py" || result=1
  sudo rmdir -- "$native_dir" || result=1
  exit "$result"
}
trap cleanup EXIT
sudo chown root:root -- "$native_dir"
sudo chmod 700 -- "$native_dir"
sudo install -o root -g root -m600 -- "$source_dir/native-ack-netns.py" "$native_dir/native-ack-netns.py"
sudo install -o root -g root -m600 -- "$source_dir/test-real-posix-lifecycle.py" "$native_dir/test-real-posix-lifecycle.py"
scope=$(python3 -c 'import uuid; print(uuid.uuid4().hex)')
sudo python3 -I -B "$native_dir/test-real-posix-lifecycle.py"
sudo python3 -I -B "$native_dir/native-ack-netns.py" --run "$scope" "$native_sha"
