#!/usr/bin/env bash
# Prepare only the fresh hosted VM used for genuine installer/worker drills.
set -euo pipefail
[[ ${GITHUB_ACTIONS:-} == true && ${RUNNER_ENVIRONMENT:-} == github-hosted && $EUID == 0 && ! -e /opt/incudal ]] || exit 1
export LC_ALL=C
if /usr/bin/grep -Eq '^ID=(ubuntu|"ubuntu")$' /etc/os-release; then
  [[ -x /usr/bin/add-apt-repository ]] || { printf '%s\n' 'Disposable Ubuntu repository tool missing.' >&2; exit 1; }
  # The hosted image's optional Microsoft feed is unrelated to this project
  # and can reject its index with 403. Preserve it outside APT's source list
  # only in this clean disposable VM; keep all Ubuntu signature checks.
  /usr/bin/python3 -I -B - <<'RUNNER_MICROSOFT_FEED'
from pathlib import Path
import re
import stat
source = Path('/etc/apt/sources.list.d/microsoft-prod.list')
try:
    info = source.lstat()
except FileNotFoundError:
    pass
else:
    assert stat.S_ISREG(info.st_mode) and info.st_uid == 0 and info.st_gid == 0 and info.st_nlink == 1 and not info.st_mode & 0o022
    lines = [line.strip() for line in source.read_text().splitlines() if line.strip() and not line.lstrip().startswith('#')]
    assert len(lines) == 1 and re.fullmatch(r'deb\s+\[[^\]\r\n]+\]\s+https://packages\.microsoft\.com/ubuntu/[0-9]+\.[0-9]+/prod\s+[a-z]+\s+main', lines[0])
    target = source.with_name(source.name + '.incudal-drill-disabled')
    assert not target.exists() and not target.is_symlink()
    source.rename(target)
    print('Preserved the optional hosted-runner Microsoft feed outside APT discovery.')
RUNNER_MICROSOFT_FEED
  /usr/bin/timeout 120 /usr/bin/add-apt-repository --yes universe
  /usr/bin/timeout 120 /usr/bin/apt-get update --error-on=any -qq
  if ! /usr/bin/apt-cache policy wireguard-tools | /usr/bin/grep -Eq '^  Candidate: [0-9]'; then
    printf '%s\n' 'Disposable Ubuntu wireguard-tools candidate missing after authenticated index refresh.' >&2
    exit 1
  fi
  printf '%s\n' 'Prepared official Ubuntu universe and verified a real wireguard-tools candidate.'
fi
