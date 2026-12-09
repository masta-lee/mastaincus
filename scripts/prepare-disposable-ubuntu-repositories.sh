#!/usr/bin/env bash
# Prepare only the fresh hosted VM used for genuine installer/worker drills.
set -euo pipefail
[[ ${GITHUB_ACTIONS:-} == true && ${RUNNER_ENVIRONMENT:-} == github-hosted && $EUID == 0 && ! -e /opt/incudal ]] || exit 1
export LC_ALL=C
if /usr/bin/grep -Eq '^ID=(ubuntu|"ubuntu")$' /etc/os-release; then
  [[ -x /usr/bin/add-apt-repository ]] || { printf '%s\n' 'Disposable Ubuntu repository tool missing.' >&2; exit 1; }
  /usr/bin/timeout 120 /usr/bin/add-apt-repository --yes universe
  /usr/bin/timeout 120 /usr/bin/apt-get update --error-on=any -qq
  if ! /usr/bin/apt-cache policy wireguard-tools | /usr/bin/grep -Eq '^  Candidate: [0-9]'; then
    printf '%s\n' 'Disposable Ubuntu wireguard-tools candidate missing after authenticated index refresh.' >&2
    exit 1
  fi
  printf '%s\n' 'Prepared official Ubuntu universe and verified a real wireguard-tools candidate.'
fi
