#!/usr/bin/env bash
# Destructive only inside a fresh disposable GitHub VM; never production.
set -Eeuo pipefail
[[ ${GITHUB_ACTIONS:-} == true && ${RUNNER_ENVIRONMENT:-} == github-hosted && $EUID == 0 && ! -e /opt/incudal ]] || exit 1
repo=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
candidate=$(readlink -f -- "${1:?new release archive required}")
old=$(readlink -f -- "${2:?official baseline archive required}")
scenario=${3:-clean}
installer_source=${UPGRADE_DRILL_INSTALLER_SOURCE:-legacy}
[[ $scenario == clean || $scenario == migrated-atomic || $scenario == rollback ]] || exit 1
[[ $installer_source == legacy || $installer_source == current ]] || exit 1
export UPGRADE_DRILL_SCENARIO="$scenario"
export UPGRADE_DRILL_BASELINE_ARCHIVE="$old"
test -s "$candidate"; test -s "$old"; test -s "$old.sha256"
(cd "$(dirname "$old")"; sha256sum --check "$(basename "$old").sha256")
# Keep the unchanged original supported baselines and their independently
# retained digests, not only a checksum fetched from the same URL.
case "$(basename "$old"):$(sha256sum "$old" | awk '{print $1}')" in
  incudal-v1.8.14-linux-amd64.tar.gz:9cfd05408aa6ddd0ec0d7872099c2a0b550d96bce2beb2a063f220f55dd85ee4|incudal-v1.8.14-linux-arm64.tar.gz:03bfb27d636d628048761a44e3bdca8f5d55b1f33183e2466465dfdd98657eaf) ;;
  incudal-v1.8.15-linux-amd64.tar.gz:1696199293c2281840fd1739d78ddf3aef73a71e48613b4f515ac967aa84f4e4|incudal-v1.8.15-linux-arm64.tar.gz:6e78bc023e5d40e862d125d4e6107e12573a7ac8cdad1201fd6f835739f34f41) ;;
  incudal-v1.8.16-linux-amd64.tar.gz:e1a007ded99d78d89bc6d9fa080a7a9b1bcd94b33513ab59cf163644f6a2ad84|incudal-v1.8.16-linux-arm64.tar.gz:37d1680b0a01b3c1fb44d672d5daaa1200ddf73cc3c97fc4045a9e7336d2699f) ;;
  incudal-v1.8.17-linux-amd64.tar.gz:2e3107aa07827d824623b50ac70cf5242f64252cf5702ccea7721a32db93ef43|incudal-v1.8.17-linux-arm64.tar.gz:a0d3c4f271665d9b087189a3228de563052caa76f0f5721532e498ec76d9c959) ;;
  incudal-v1.8.18-linux-amd64.tar.gz:19275b5ea1df0bfe4dbaa0cfec4f6a517e5b28aa2e725141a88e20b1830f71f1|incudal-v1.8.18-linux-arm64.tar.gz:3731d9310eae9f242975f4df8d6cca1ceed9e8c08200ecaa6dc148902d583ae9) ;;
  incudal-v1.8.19-linux-amd64.tar.gz:bcd9f96649bb3f71bbe58925d243a86a9b3c0713a5af412bf9c699db5201acf4|incudal-v1.8.19-linux-arm64.tar.gz:9b0265d31718f6ce522c48f818e02e765b39d54ac0bf9eb107854bdef202ab4d) ;;
  incudal-v1.8.20-linux-amd64.tar.gz:1ee11bc284c36e722efa955e3293af939c0477daf2f9965dc60746071fe70702|incudal-v1.8.20-linux-arm64.tar.gz:33da3e1c09fa428470c66b33a1c175960d0e9cfe23980a0c61efc2a935cbb6ef) ;;
  incudal-v1.8.21-linux-amd64.tar.gz:7936e1f2bc7c486a922b9d24d174663220f7fd14e7d99787eea3a5b6d94388b0|incudal-v1.8.21-linux-arm64.tar.gz:9c6ec2a4fd6a5f62752af05e123a643cd5bd4a48458f1084ffb9112f8be5ded1) ;;
  incudal-v1.8.22-linux-amd64.tar.gz:bec5571d2b594b37038aae8ea932b5c504dd74c1938bba7f5897049cb3267b6b|incudal-v1.8.22-linux-arm64.tar.gz:a222059f7ab407c8f7541b64e559ded95d5f8306fbc9bbf37211d16f3817d952) ;;
  incudal-v1.8.23-linux-amd64.tar.gz:274d7cb51157e3da96e37153ef5e54023d9f26c383aa8c637561098e3fb15a42|incudal-v1.8.23-linux-arm64.tar.gz:3ad1c7fae3107baeabcd24ea9733e3cb9251d5a8028eeae2feb104ae0ae00074) ;;
  incudal-v1.8.24-linux-amd64.tar.gz:f52c47643dd5cf8abb6e451b878144506034df8a129f0b6671d5953b55ceb52b|incudal-v1.8.24-linux-arm64.tar.gz:a6164061b2673758cf5359f522c50229d18f2bca26530c7fcf86eab157d3ccaa) ;;
  incudal-v1.8.25-linux-amd64.tar.gz:5169386fd6cf3c97b38d284c9d991cdea21259c5a461247128555649ccb83577|incudal-v1.8.25-linux-arm64.tar.gz:ec9364038b90c7acb2235bf74f4bfa2c46d6131842d0a560baf95a002efeaff7) ;;
  incudal-v1.8.26-linux-amd64.tar.gz:5274df8da1b5aefb0b1f36ff0f4ea540e086a25093238b20335184d262efbf81|incudal-v1.8.26-linux-arm64.tar.gz:e39d022919c1a500feae800475b47ef567710d6eb03b98d2c8a03e3d806fbf2a) ;;
  incudal-v1.8.27-linux-amd64.tar.gz:09f39446bce62a5f94ef42091d934e63d60da37368b5dc4ca8a92262af87ca81|incudal-v1.8.27-linux-arm64.tar.gz:dcdfb77ca71b2ae466c1e6a70a17e1c8acfe499d3e5428e871ce8d79c539feaa) ;;
  *) printf '%s\n' 'Original upgrade baseline identity mismatch.' >&2; exit 1 ;;
esac
UPGRADE_DRILL_BASELINE_VERSION=$(tar -xOf "$old" ./version.json | python3 -c 'import json,sys,re; version=json.load(sys.stdin)["version"]; assert re.fullmatch(r"v\d+\.\d+\.\d+", version); print(version)')
export UPGRADE_DRILL_BASELINE_VERSION
work=$(mktemp -d /root/incudal-upgrade-drill-XXXXXX)
export UPGRADE_DRILL_WORK="$work"
stage=legacy-install
startup_observer_pid=''
startup_observer_output=''
startup_observer_sha=''
startup_observer_bytes=''
start_startup_observer() {
  [[ ${UPGRADE_DRILL_STARTUP_OBSERVE:-true} == true ]] || return 0
  [[ -z "$startup_observer_pid" ]]
  [[ $1 == startup-preflight-observation.jsonl || $1 == startup-observation.jsonl ||
     $1 == startup-legacy-upgrade-observation.jsonl || $1 == startup-legacy-retry-observation.jsonl ||
     $1 == startup-post-upgrade-observation.jsonl ]]
  local startup_observer_mode=${2:---observe}
  [[ $startup_observer_mode == --observe || $startup_observer_mode == --observe-installed ]]
  startup_observer_output="$work/$1"
  [[ ! -e "$startup_observer_output" && ! -L "$startup_observer_output" ]]
  if [[ -z "$startup_observer_sha" ]]; then
    local startup_observer_pin
    startup_observer_pin=$(tar -xOf "$candidate" ./scripts/install-panel.sh | python3 -c '
import hashlib,sys
raw=sys.stdin.buffer.read(1024*1024+1)
assert 0<len(raw)<=1024*1024
start=b"<<\x27INCUDAL_REPOSITORY_SOURCE_SCRIPT\x27\n";end=b"\nINCUDAL_REPOSITORY_SOURCE_SCRIPT"
assert raw.count(start)==raw.count(end)==1
body=raw.split(start,1)[1].split(end,1)[0]+b"\n"
print(hashlib.sha256(body).hexdigest(),len(body))')
    read -r startup_observer_sha startup_observer_bytes <<< "$startup_observer_pin"
    [[ $startup_observer_sha =~ ^[a-f0-9]{64}$ && $startup_observer_bytes =~ ^[1-9][0-9]{0,6}$ ]]
  fi
  (
    umask 077
    exec /usr/bin/python3 -I -B "$repo/scripts/test-repository-current-rollback-native-trace.py" "$startup_observer_mode" \
      --expected-sha256 "$startup_observer_sha" --expected-bytes "$startup_observer_bytes" > "$startup_observer_output"
  ) &
  startup_observer_pid=$!
  for ((observer_ready_attempt=0; observer_ready_attempt<80; observer_ready_attempt++)); do
    grep -Fq '"phase": "current-startup-observer-snapshot"' "$startup_observer_output" && break
    if [[ $startup_observer_mode == --observe-installed ]] &&
      grep -Fq '"phase": "current-startup-observer-await-install"' "$startup_observer_output"; then break; fi
    kill -0 "$startup_observer_pid" 2>/dev/null || break
    sleep 0.1
  done
  if [[ $startup_observer_mode == --observe-installed ]] &&
    grep -Fq '"phase": "current-startup-observer-await-install"' "$startup_observer_output"; then
    kill -0 "$startup_observer_pid"
    return 0
  fi
  grep -Fq '"phase": "current-startup-observer-ready"' "$startup_observer_output"
  grep -Fq '"phase": "current-startup-observer-snapshot"' "$startup_observer_output"
}
stop_startup_observer() {
  if [[ -n "$startup_observer_pid" ]]; then
    local observer_status
    kill -TERM "$startup_observer_pid" 2>/dev/null || true
    if wait "$startup_observer_pid"; then observer_status=0; else observer_status=$?; fi
    startup_observer_pid=''
    cat "$startup_observer_output"
    printf '{"phase":"current-startup-observer-exit","exitCode":%d}\n' "$observer_status"
    [[ $observer_status -eq 0 ]]
  fi
}
trap stop_startup_observer EXIT
report_failure() {
  stop_startup_observer
  echo "Legacy upgrade failed at $stage ($scenario). Sanitized diagnostics follow."
  journalctl -u incudal-backend --no-pager -n 60 > "$work/backend.log" 2>&1 || true
  # Raw logs stay on the disposable runner; redact generated credentials.
  python3 - <<'PY'
import pathlib,re,os,urllib.parse
secrets=[]
env=pathlib.Path('/opt/incudal/.env')
if env.exists():
    for line in env.read_text().splitlines():
        if '=' not in line or line.startswith('#'):continue
        key,value=line.split('=',1);value=value.strip().strip('\"\'')
        if value and re.search(r'PASSWORD|SECRET|TOKEN|ENCRYPTION_KEY|DATABASE_URL',key):
            secrets.append(value)
            try:
                password=urllib.parse.urlsplit(value).password
                if password:secrets.append(password)
            except ValueError:pass
work=pathlib.Path(os.environ['UPGRADE_DRILL_WORK'])
paths=[work/'old-install.log',work/'legacy-apt.log',work/'legacy-repositories.log',work/'prior-migration.log',work/'worker.log',work/'retry-worker.log',work/'backend.log',*pathlib.Path('/opt/incudal/update-logs').glob('system-update-*.log')]
for p in paths:
    if not p.exists():continue
    text=p.read_text(errors='replace')
    for secret in sorted(secrets,key=len,reverse=True):text=text.replace(secret,'[redacted]')
    for line in text.splitlines()[-60:]:
        if re.search(r'password|passwd|secret|token|cookie|authorization|密码|密钥|令牌',line,re.I):
            continue
        if p.name in ('old-install.log','legacy-apt.log','legacy-repositories.log') or re.search(r'ERROR|FATAL|Error|error|错误|失败|无效|未完成|拒绝|PROVISIONING_REJECTED|DATABASE_|AUTHENTICATION_|FINANCIAL_|INCUDAL_RETIRED_HELPER|INCUDAL_REPOSITORY_STARTUP|Database security|Auto rollback|System update completed|Production readiness verification passed|Backend health is ready',line):
            line=re.sub(r'(https?://[^?\s]+)\?[^\s]*',r'\1?[redacted]',line)
            line=re.sub(r'(https?://)[^/\s@]+@',r'\1[redacted]@',line)
            print(p.name+': '+line[:500])
PY
}
trap report_failure ERR
reset_healthy_fixture_start_budget() {
  # Warmup and separate root-unit scenarios issue normal, successful restarts.
  # Start counting each independent scenario from its verified healthy baseline;
  # retain the real production limits and every restart within the scenario.
  systemctl is-active --quiet incudal-backend
  local fixture_pid_before fixture_pid_after fixture_limits_before fixture_limits_after
  fixture_pid_before=$(systemctl show incudal-backend.service -p MainPID --value)
  [[ "$fixture_pid_before" =~ ^[1-9][0-9]*$ ]] || exit 1
  fixture_limits_before=$(systemctl show incudal-backend.service --property=StartLimitIntervalUSec,StartLimitBurst,RestartUSec)
  [[ $'\n'"$fixture_limits_before"$'\n' == *$'\nStartLimitBurst=5\n'* && $'\n'"$fixture_limits_before"$'\n' == *$'\nRestartUSec=10s\n'* ]] || exit 1
  [[ $'\n'"$fixture_limits_before"$'\n' == *$'\nStartLimitIntervalUSec=5min\n'* || $'\n'"$fixture_limits_before"$'\n' == *$'\nStartLimitIntervalUSec=300s\n'* ]] || exit 1
  systemctl reset-failed incudal-backend.service
  systemctl is-active --quiet incudal-backend
  fixture_pid_after=$(systemctl show incudal-backend.service -p MainPID --value)
  fixture_limits_after=$(systemctl show incudal-backend.service --property=StartLimitIntervalUSec,StartLimitBurst,RestartUSec)
  [[ "$fixture_pid_after" == "$fixture_pid_before" && "$fixture_limits_after" == "$fixture_limits_before" ]] || exit 1
  printf '%s\n' 'PASS isolated healthy fixture start budget: original PID and production start/restart limits unchanged'
}
[[ -d /opt && ! -L /opt && $(stat -c %u /opt) == 0 ]] || exit 1
chmod go-w /opt
install -d -m 755 /tmp/incudal
cp "$old" "$old.sha256" /tmp/incudal/
case "$(basename "$old")" in
  incudal-v1.8.15-linux-*.tar.gz|incudal-v1.8.16-linux-*.tar.gz|incudal-v1.8.17-linux-*.tar.gz|incudal-v1.8.18-linux-*.tar.gz|incudal-v1.8.19-linux-*.tar.gz|incudal-v1.8.20-linux-*.tar.gz|incudal-v1.8.21-linux-*.tar.gz|incudal-v1.8.22-linux-*.tar.gz|incudal-v1.8.23-linux-*.tar.gz|incudal-v1.8.24-linux-*.tar.gz|incudal-v1.8.25-linux-*.tar.gz|incudal-v1.8.26-linux-*.tar.gz|incudal-v1.8.27-linux-*.tar.gz) test -s "$old.sig"; cp "$old.sig" /tmp/incudal/ ;;
esac
if [[ "$installer_source" == current ]]; then
  # Bind the new installer to the actual signed candidate, while installing the
  # unchanged original published baseline package in this disposable runner.
  node --input-type=module - "$candidate" "$repo" <<'SIGNED_INSTALLER'
import assert from 'node:assert/strict'
import {readFileSync} from 'node:fs'
import {execFileSync} from 'node:child_process'
import {createHash} from 'node:crypto'
import {pathToFileURL} from 'node:url'
const [archive,repo]=process.argv.slice(2)
const {verifyPanelDigest}=await import(pathToFileURL(repo+'/scripts/panel-package-signature.mjs').href)
const metadata=JSON.parse(execFileSync('tar',['-xOf',archive,'./version.json'],{encoding:'utf8'}))
const arch=process.arch==='arm64'?'arm64':'amd64',hash=createHash('sha256').update(readFileSync(archive)).digest('hex')
assert.ok(verifyPanelDigest(metadata.version,arch,hash,readFileSync(archive+'.sig','utf8').trim()))
console.log('Signed current installer source verified against the actual candidate')
SIGNED_INSTALLER
  tar -xOf "$candidate" ./scripts/install-panel.sh > "$work/old-install.sh"
else
  tar -xOf "$old" ./scripts/install-panel.sh > "$work/old-install.sh"
fi
stage=legacy-repositories
bash "$repo/scripts/prepare-disposable-ubuntu-repositories.sh" > "$work/legacy-repositories.log" 2>&1
stage=legacy-install
# Use the normal supported defer option, not the old nginx-menu answer, for
# the v1.8.15 image-download choice. Older installers safely ignore this input.
# Retain stderr suppressed by the unchanged old installer. This disposable
# shell function executes the real apt binary with its original flags/status.
apt-get() {
  local legacy_apt_status
  if /usr/bin/apt-get "$@" > "$UPGRADE_DRILL_WORK/legacy-apt.log" 2>&1; then
    legacy_apt_status=0
  else
    legacy_apt_status=$?
  fi
  cat "$UPGRADE_DRILL_WORK/legacy-apt.log"
  return "$legacy_apt_status"
}
export -f apt-get
printf 'installer@example.invalid\n3\n' | ONBOARDING_PUBLIC_HOST=gateway.example.com INCUDAL_DOWNLOAD_SYSTEM_IMAGES=later \
  bash "$work/old-install.sh" > "$work/old-install.log" 2>&1
unset -f apt-get
stage=original-installed-backend
systemctl show incudal-backend --property=ActiveState,SubState,Result,MainPID,ExecMainStatus
systemctl is-active --quiet incudal-backend
# The genuine installer has now supplied the fixed system Node used by root
# tasks. Pre-install build fixtures instead select setup-node explicitly.
stage=original-archive-normalizer-controls
/usr/bin/env -i PATH=/usr/sbin:/usr/bin:/sbin:/bin LC_ALL=C /usr/bin/python3 -I -B "$repo/scripts/test-repository-startup-normalizer.py" "$old"
if [[ "$installer_source" == current ]]; then
  # The first real startup has already rerun the old backup hook. Repeat a
  # normal service restart so a one-time post-install correction cannot pass.
  stage=current-installer-restart
  systemctl restart incudal-backend
  systemctl is-active --quiet incudal-backend
fi
stage=original-database-ownership-controls
python3 "$repo/scripts/test-database-ownership-scope.py"
# Retained test/restore databases are legitimate old-install inputs. The new
# role migration must preserve them instead of requiring deletion or globally
# transferring their owner to the migration role.
runuser -u postgres -- createdb -O incudal incudal_retained_upgrade_test
runuser -u postgres -- psql -X -v ON_ERROR_STOP=1 -d incudal_retained_upgrade_test -c "CREATE TABLE preserved(id int primary key,value text);INSERT INTO preserved VALUES(1,'original');" >/dev/null
if [[ -n "${INCUDAL_PREVIEW_AGENT_DIR:-}" ]]; then
  # Same-source signed binaries are a disposable preview input, exactly as in
  # fresh-install. The installed backend still verifies both hashes/signatures.
  install -d -m 0755 /opt/incudal/agent-release
  cp "$INCUDAL_PREVIEW_AGENT_DIR"/* /opt/incudal/agent-release/
  chown -R root:root /opt/incudal/agent-release
  chmod 0644 /opt/incudal/agent-release/*
  printf '\nINCUDAL_AGENT_RELEASE_DIR=/opt/incudal/agent-release\n' >> /opt/incudal/.env
fi

# Model both an original flat installation and the deployed atomic layout
# after a failed attempt has already committed the additive DB migration.
# All setup is confined to this disposable VM and uses the actual archives.
frontend_root=/opt/incudal
stage=prior-migration-setup
if [[ $scenario == migrated-atomic || $scenario == rollback ]]; then
  baseline_dir="/opt/incudal/releases/$UPGRADE_DRILL_BASELINE_VERSION-baseline"
  install -d -m 755 "$baseline_dir" "$work/candidate"
  tar --no-same-owner -xzf "$old" -C "$baseline_dir"
  cp -a /opt/incudal/server/certs "$baseline_dir/server/"
  ln -s "$baseline_dir" /opt/incudal/current
  frontend_root=/opt/incudal/current
  cat > /etc/systemd/system/incudal-backend.service.d/upgrade-drill.conf <<'EOF'
[Service]
WorkingDirectory=/opt/incudal/current
ExecStart=
ExecStart=/usr/bin/node /opt/incudal/current/server/dist/app.js
EOF
  tar --no-same-owner -xzf "$candidate" -C "$work/candidate"
  node "$repo/scripts/smoke-legacy-online-upgrade.mjs" migrate "$work/candidate" > "$work/prior-migration.log" 2>&1
fi

# Real local HTTPS origins exercise all normal post-OTA checks. Trust is local
# to this disposable runner; no production DNS/certificate is used.
stage=test-origins
apt-get install -y -qq nginx >/dev/null 2>&1
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj /CN=upgrade.test \
  -addext 'subjectAltName=DNS:user.upgrade.test,DNS:admin.upgrade.test' \
  -keyout "$work/site.key" -out /usr/local/share/ca-certificates/incudal-upgrade.crt >/dev/null 2>&1
update-ca-certificates >/dev/null 2>&1
printf '127.0.0.1 user.upgrade.test admin.upgrade.test\n' >> /etc/hosts
cat > /etc/nginx/conf.d/incudal-upgrade-test.conf <<EOF
server {
 listen 127.0.0.1:443 ssl;
 server_name user.upgrade.test admin.upgrade.test;
 ssl_certificate /usr/local/share/ca-certificates/incudal-upgrade.crt;
 ssl_certificate_key $work/site.key;
 set \$frontend_root $frontend_root/client/dist/user;
 if (\$host = admin.upgrade.test) { set \$frontend_root $frontend_root/client/dist/admin; }
 root \$frontend_root;
 add_header Content-Security-Policy "default-src 'self'; frame-ancestors 'none'" always;
 add_header X-Content-Type-Options nosniff always;
 add_header X-Frame-Options DENY always;
 add_header Referrer-Policy strict-origin-when-cross-origin always;
 location /healthz { return 200 'ok'; }
 location / { try_files \$uri \$uri/ /index.html; }
 location /api/ { proxy_pass http://127.0.0.1:3001; proxy_http_version 1.1; proxy_set_header Upgrade \$http_upgrade; proxy_set_header Connection "upgrade"; }
}
EOF
nginx -t
systemctl restart nginx
python3 - <<'PY'
from pathlib import Path
import os
import re
p=Path('/opt/incudal/.env');s=p.read_text()
values={'FRONTEND_URL':'https://user.upgrade.test','ADMIN_FRONTEND_URL':'https://admin.upgrade.test',
        'SITE_URL':'https://user.upgrade.test','PAYMENT_CALLBACK_BASE_URL':'https://user.upgrade.test',
        'PAYMENT_CALLBACK_SKIP_IP_WHITELIST':'false','PAYMENT_CALLBACK_IP_WHITELIST_REQUIRED':'false',
        'BACKEND_URL':'http://127.0.0.1:3001'}
# Configure the existing repository-scoped runner credential before taking
# the original identity snapshot. Both CLI and the independent systemd worker
# must read the same supported setting; child-only environment is insufficient.
release_token = os.environ.get('INCUDAL_AGENT_RELEASE_TOKEN', '')
assert re.fullmatch(r'[A-Za-z0-9._~+/-]+=*', release_token), 'RUNNER_RELEASE_TOKEN_MISSING_OR_INVALID'
values['SYSTEM_UPDATE_RELEASE_TOKEN'] = release_token
for k,v in values.items():
    if re.search(r'^'+k+'=',s,re.M):s=re.sub(r'^'+k+'=.*$',k+'='+v,s,flags=re.M)
    else:s+='\n'+k+'='+v+'\n'
p.write_text(s)
if Path('/opt/incudal/current').is_symlink():
    import shutil
    shutil.copy2(p, '/opt/incudal/current/.env')
PY
systemctl daemon-reload
# The cloned old release must receive the real installer/OTA ownership before
# its service account reads .env or certs. copy2 preserves modes, not groups.
/usr/local/libexec/incudal/incudal-online-task seal
systemctl restart incudal-backend
curl -fsS --retry 20 --retry-delay 2 --retry-connrefused https://user.upgrade.test/api/health >/dev/null
node "$repo/scripts/smoke-legacy-online-upgrade.mjs" before "$candidate"
reset_healthy_fixture_start_budget
stage=old-worker-upgrade
if [[ $scenario == rollback ]]; then
  # The actual worker reaches its production verification only after installing
  # and registering new components. Fail that check once, leaving every other
  # command, migration, service operation and rollback on the original path.
  install -d -m 755 "$work/path"
  export UPGRADE_DRILL_ORIGINAL_PNPM
  UPGRADE_DRILL_ORIGINAL_PNPM=$(command -v pnpm)
  cat > "$work/path/pnpm" <<'EOF'
#!/usr/bin/env bash
if [[ $* == verify:production && ! -e "$UPGRADE_DRILL_WORK/failure-injected" ]]; then
  touch "$UPGRADE_DRILL_WORK/failure-injected"
  echo 'Injected post-install production-check failure for rollback verification' >&2
  exit 70
fi
exec "$UPGRADE_DRILL_ORIGINAL_PNPM" "$@"
EOF
  chmod 755 "$work/path/pnpm"
  export PATH="$work/path:$PATH"
fi
# Do not bypass the old worker's migration, production DB or health checks.
(
  cd /opt/incudal
  stage=old-worker-lock
  exec 9>/var/lib/incudal-platform-operation.lock
  # A normal automatic maintenance can still be finishing after warmup. Wait
  # on this same lock briefly; never stop it or bypass the original worker.
  flock -w 30 9
  # Refresh deliberately changed only the disposable test origin configuration.
  # Keep the same hardened filesystem and sealed source checks as real OTA.
  stage=old-worker-seal
  /usr/local/libexec/incudal/incudal-online-task seal
  stage=old-worker-observation
  start_startup_observer startup-legacy-upgrade-observation.jsonl --observe-installed
  stage=old-worker-execution
  if NODE_EXTRA_CA_CERTS=/usr/local/share/ca-certificates/incudal-upgrade.crt \
    node "$repo/scripts/smoke-legacy-online-upgrade.mjs" worker "$candidate" > "$work/worker.log" 2>&1; then
    stop_startup_observer
    [[ $scenario != rollback ]]
  else
    stop_startup_observer
    [[ $scenario == rollback && -f "$work/failure-injected" ]]
    node "$repo/scripts/smoke-legacy-online-upgrade.mjs" rolled-back "$candidate"
    UPGRADE_DRILL_RETRY=true node "$repo/scripts/smoke-legacy-online-upgrade.mjs" before "$candidate"
    start_startup_observer startup-legacy-retry-observation.jsonl
    NODE_EXTRA_CA_CERTS=/usr/local/share/ca-certificates/incudal-upgrade.crt \
      node "$repo/scripts/smoke-legacy-online-upgrade.mjs" worker "$candidate" > "$work/retry-worker.log" 2>&1
    stop_startup_observer
  fi
  /usr/local/libexec/incudal/incudal-online-task seal
)
if [[ ( $UPGRADE_DRILL_BASELINE_VERSION == v1.8.18 || $UPGRADE_DRILL_BASELINE_VERSION == v1.8.19 || $UPGRADE_DRILL_BASELINE_VERSION == v1.8.20 || $UPGRADE_DRILL_BASELINE_VERSION == v1.8.21 || $UPGRADE_DRILL_BASELINE_VERSION == v1.8.22 || $UPGRADE_DRILL_BASELINE_VERSION == v1.8.23 || $UPGRADE_DRILL_BASELINE_VERSION == v1.8.24 || $UPGRADE_DRILL_BASELINE_VERSION == v1.8.25 || $UPGRADE_DRILL_BASELINE_VERSION == v1.8.26 || $UPGRADE_DRILL_BASELINE_VERSION == v1.8.27 ) && ( $scenario == clean || $scenario == migrated-atomic ) && $installer_source == legacy ]]; then
  stage=actual-installed-cli-update
  # Deliberately use the ordinary root PATH. The CLI must select the fixed
  # systemd launcher itself; the previous direct-spawn/chown failure cannot be
  # hidden by a test-supplied ota-path. Both architectures execute this roundtrip.
  PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin \
    node "$repo/scripts/smoke-current-cli-online-update.mjs"
  stage=original-worker-return-after-cli
  (
    cd /opt/incudal
    exec 9>/var/lib/incudal-platform-operation.lock
    flock -w 30 9
    /usr/local/libexec/incudal/incudal-online-task seal
    NODE_EXTRA_CA_CERTS=/usr/local/share/ca-certificates/incudal-upgrade.crt \
      node "$repo/scripts/smoke-legacy-online-upgrade.mjs" worker "$candidate" > "$work/cli-return-worker.log" 2>&1
    /usr/local/libexec/incudal/incudal-online-task seal
  )
fi
stage=post-upgrade-verification
start_startup_observer startup-post-upgrade-observation.jsonl
systemctl restart incudal-backend
stop_startup_observer
systemctl is-active --quiet incudal-backend
node "$repo/scripts/smoke-legacy-online-upgrade.mjs" after "$candidate"
if tar -xOf "$candidate" ./version.json | python3 -c 'import json,sys,re; sys.exit(0 if re.fullmatch(r"v1\.8\.14-test\.[a-f0-9]{7}",json.load(sys.stdin)["version"]) else 1)'; then
  candidate_version=$(tar -xOf "$candidate" ./version.json | python3 -c 'import json,sys; print(json.load(sys.stdin)["version"])')
  # Checkout files belong to the GitHub runner. Protect only these reviewed
  # test tools in a separate root directory; never relax production ownership.
  install -d -o root -g root -m700 "$work/owner-candidate-tools"
  for tool in apply-verified-owner-candidate.mjs finalize-verified-owner-candidate.mjs panel-package-signature.mjs agent-package-signature.mjs sealed-runtime-links.mjs drain-legacy-owner-backend.mjs; do
    install -o root -g root -m600 "$repo/scripts/$tool" "$work/owner-candidate-tools/$tool"
  done
  INCUDAL_OWNER_CANDIDATE_DEPLOY=authorized-test node "$work/owner-candidate-tools/apply-verified-owner-candidate.mjs" "$candidate" "$candidate_version" --preflight
  candidate_task=$(python3 -c 'import json; print(json.load(open("/root/incudal-legacy-upgrade.json"))["taskId"])')
  INCUDAL_OWNER_CANDIDATE_DEPLOY=authorized-test node "$work/owner-candidate-tools/finalize-verified-owner-candidate.mjs" "$candidate" "$candidate_version" "$candidate_task"
fi
if [[ $scenario == rollback && $installer_source == current ]]; then
  stage=actual-root-postflight-rollback
  reset_healthy_fixture_start_budget
  # Keep completed preflight evidence if daemon-reload clears the same live
  # invocation's execution tuples. Finish this reader before consuming it;
  # the later real rollback has its own file and reader, not a reused proof.
  start_startup_observer startup-preflight-observation.jsonl
  stop_startup_observer
  node "$repo/scripts/smoke-legacy-online-upgrade.mjs" root-rollback-prepare "$candidate"
  root_rollback_task=$(python3 -c 'import json; print(json.load(open("/root/incudal-legacy-upgrade.json"))["taskId"])')
  start_startup_observer startup-observation.jsonl
  # Queue the genuine root unit behind a normal backend startup. Its worker
  # performs another real restart; no candidate HTTP adapter is involved.
  systemctl restart --no-block incudal-backend
  systemctl start "incudal-online-rollback@${root_rollback_task}.service"
  stop_startup_observer
  node "$repo/scripts/smoke-legacy-online-upgrade.mjs" root-rollback-wait "$candidate"
  # A completed task is intentionally replayed only to exercise the next real
  # launcher and the old worker's duplicate guard. Do not restart in between.
  systemctl start "incudal-online-update@${root_rollback_task}.service"
  node "$repo/scripts/smoke-legacy-online-upgrade.mjs" root-duplicate-after "$candidate"
  stop_startup_observer
fi
test "$(ss -ltnp 'sport = :3001' | tail -n +2 | wc -l)" = 1
test "$(runuser -u postgres -- psql -X -At -d postgres -c "SELECT datdba=(SELECT oid FROM pg_roles WHERE rolname='incudal') FROM pg_database WHERE datname='incudal_retained_upgrade_test'")" = t
test "$(runuser -u postgres -- psql -X -At -d incudal_retained_upgrade_test -c 'SELECT value FROM preserved WHERE id=1')" = original
runuser -u postgres -- dropdb incudal_retained_upgrade_test
echo 'Legacy-to-current online upgrade passed with real old worker, signed archives and preserved controller/network identity.'
