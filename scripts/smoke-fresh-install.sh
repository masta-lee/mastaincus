#!/usr/bin/env bash
# Runs only on disposable GitHub-hosted VMs, never on an existing control server.
set -euo pipefail
[[ "${GITHUB_ACTIONS:-}" == true && "${RUNNER_ENVIRONMENT:-}" == github-hosted ]] || { echo 'Disposable GitHub runner required' >&2; exit 1; }
[[ $EUID -eq 0 && ! -e /opt/incudal ]] || { echo 'A clean root installation is required' >&2; exit 1; }
# GitHub images expose /opt as 0777 for setup tools. This disposable root VM
# must provide the same protected parent required by the release verifier.
[[ -d /opt && ! -L /opt && $(stat -c %u /opt) == 0 ]] || { echo 'Root-owned /opt required' >&2; exit 1; }
chmod go-w /opt
umask 077
repo_dir=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
package=${1:?Pass the release archive path}
test -s "$package"
# Exercise the ownership behavior of already installed root OTA workers, before the installer normalizes it.
python3 - "$package" <<'PY'
import sys, tarfile
with tarfile.open(sys.argv[1], 'r:gz') as archive:
    for member in archive.getmembers():
        if member.uid != 0 or member.gid != 0:
            raise SystemExit('Release archive contains non-root ownership: ' + member.name)
print('Release archive ownership verified for legacy root OTA extraction.')
PY
install -d -m 755 /tmp/incudal
cp "$package" /tmp/incudal/
test -s "$package.sig"
cp "$package.sig" /tmp/incudal/
sha256sum "/tmp/incudal/$(basename "$package")" > "/tmp/incudal/$(basename "$package").sha256"

report_failure() {
  echo 'Fresh installation failed. Sanitized diagnostics follow.' >&2
  python3 - <<'PY'
import pathlib, re, urllib.parse
env = pathlib.Path('/opt/incudal/.env')
secrets = []
if env.exists():
    for line in env.read_text().splitlines():
        if '=' not in line or line.startswith('#'):
            continue
        key, value = line.split('=', 1)
        value = value.strip()
        if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
            value = value[1:-1]
        if value and re.search(r'PASSWORD|SECRET|TOKEN|ENCRYPTION_KEY|DATABASE_URL|REDIS_URL', key):
            secrets.append(value)
            try:
                password = urllib.parse.urlsplit(value).password
                if password:
                    secrets.append(password)
            except ValueError:
                pass
for name in ['/var/tmp/incudal-fresh-repositories.log', '/var/tmp/incudal-fresh-install.log', '/var/tmp/incudal-fresh-service.log']:
    path = pathlib.Path(name)
    if path.exists():
        text = '\n'.join(path.read_text(errors='replace').splitlines()[-45:])
        for secret in sorted(secrets, key=len, reverse=True):
            text = text.replace(secret, '[redacted]')
        print(text)
import stat
for name in ['/opt', '/opt/incudal', '/opt/incudal/current', '/opt/incudal/releases', '/opt/incudal/server', '/opt/incudal/server/certs', '/opt/incudal/server/node_modules/prisma/build/index.js', '/var/lib/incudal-database', '/var/lib/incudal-database/migration.url', '/opt/incudal/vendor', '/opt/incudal/vendor/gateway', '/opt/incudal/vendor/gateway/catalog.json', '/opt/incudal/version.json', '/opt/incudal/server/package.json']:
    path = pathlib.Path(name)
    try:
        info = path.lstat()
        print('release trust metadata', name, info.st_uid, info.st_gid, oct(stat.S_IMODE(info.st_mode)), info.st_nlink, info.st_size, 'symlink' if path.is_symlink() else 'regular')
    except OSError:
        print('release trust metadata', name, 'missing')
PY
}
trap 'journalctl -u incudal-backend --no-pager -n 35 > /var/tmp/incudal-fresh-service.log 2>&1 || true; report_failure' ERR

bash "$repo_dir/scripts/prepare-disposable-ubuntu-repositories.sh" > /var/tmp/incudal-fresh-repositories.log 2>&1
# The endpoint is a documentation DNS name; no customer host is contacted.
printf 'installer@example.invalid\n3\n' | ONBOARDING_PUBLIC_HOST=gateway.example.com INCUDAL_DOWNLOAD_SYSTEM_IMAGES=later \
  bash "$repo_dir/scripts/install-panel.sh" > /var/tmp/incudal-fresh-install.log 2>&1

if [[ -n "${INCUDAL_PREVIEW_AGENT_DIR:-}" ]]; then
  # Unpublished same-source artifact is only permitted for disposable previews.
  install -d -m 0755 /opt/incudal/agent-release
  cp "$INCUDAL_PREVIEW_AGENT_DIR"/* /opt/incudal/agent-release/
  chown -R root:root /opt/incudal/agent-release
  chmod 0644 /opt/incudal/agent-release/*
  printf '\nINCUDAL_AGENT_RELEASE_DIR=/opt/incudal/agent-release\n' >> /opt/incudal/.env
  systemctl restart incudal-backend
fi

for attempt in $(seq 1 30); do
  if curl -fsS http://127.0.0.1:3001/api/health >/dev/null; then break; fi
  sleep 2
done
curl -fsS http://127.0.0.1:3001/api/health >/dev/null
systemctl is-active --quiet incudal-backend
test "$(systemctl show incudal-backend -p NRestarts --value)" = 0
test "$(ss -ltnp 'sport = :3001' | tail -n +2 | wc -l)" = 1
systemctl is-active --quiet wg-quick@incudal-mgmt

# Verify the helper from the installed archive on the actual systemd host.
# The old OTA worker invokes this same backup installer on the next upgrade.
cmp /opt/incudal/scripts/ensure-time-sync.py /usr/local/libexec/incudal/ensure-time-sync.py
systemctl is-enabled --quiet incudal-time-sync.timer
systemctl is-active --quiet incudal-time-sync.timer
systemctl start incudal-time-sync.service
python3 - <<'PY'
import json, pathlib, subprocess, time
state=json.loads(pathlib.Path('/var/lib/incudal-time-sync/status.json').read_text())
assert state['state'] in ('synchronized','synchronizing'), state
assert isinstance(state['synchronized'],bool) and state['synchronized']==(state['state']=='synchronized'), state
assert -5 <= time.time()-state['checkedAt'] < 300, state
assert state['service'] in ('incudal-clock','chrony','chronyd','ntpsec','ntp','systemd-timesyncd'), state
subprocess.run(['systemctl','is-active','--quiet',state['service']],check=True)
print('PASS installed continuous time sync: exact packaged helper, enabled timer, live clock service and fresh truthful status; no clock step')
PY

for file in client/dist/user/index.html client/dist/admin/index.html server/dist/services/admin-instance-push.js \
  server/dist/workers/hostOnboardingWorker.js server/templates/install-alpine.sh scripts/ensure-host-swap.py \
  server/dist/services/host-public-ipv6-sync.js server/dist/lib/incus/dedicated-ipv6.js \
  server/dist/services/instance-patrol.js server/dist/lib/incus/lifecycle-operation-idle.js \
  server/dist/services/admin-instance-renewal-price.js server/dist/routes/admin-instance-renewal-price.js \
  server/prisma/migrations/20261111170000_instance_renewal_price/migration.sql \
  server/dist/lib/agent-version.js server/dist/lib/upaypro.js \
  server/prisma/migrations/202610160002_dedicated_ipv6/migration.sql \
  scripts/probe-management-gateway.py scripts/onboarding-gateway.py scripts/setup-onboarding-control.py \
  scripts/install-gateway-controller.sh scripts/install-local-gateway-worker.sh scripts/gateway-install-plan.py scripts/execute-gateway-install.py \
  scripts/verify-gateway-component-package.py deploy/incudal-gateway-task@.service.example LICENSE; do
  test -s "/opt/incudal/$file"
done
test -s /opt/incudal/vendor/gateway/catalog.json
test -s /var/lib/incudal-gateway-controller/identity.json
test -s /var/lib/incudal-gateway-controller/enrollment.json
python3 -I -B /opt/incudal/scripts/enroll-gateway-controller.py --verify
sudo -u incudal test ! -r /var/lib/incudal-gateway-controller/signing.pem
expected_migrations=$(find /opt/incudal/server/prisma/migrations -name migration.sql -type f | wc -l)
actual_migrations=$(sudo -u postgres psql -d incudal -tAc 'SELECT count(*) FROM _prisma_migrations WHERE finished_at IS NOT NULL AND rolled_back_at IS NULL')
test "$expected_migrations" = "$actual_migrations"
ipv6_columns=$(sudo -u postgres psql -d incudal -tAc "SELECT count(*) FROM information_schema.columns WHERE table_schema = 'public' AND data_type = 'jsonb' AND (table_name, column_name) IN (('hosts', 'public_ipv6_sync'), ('instances', 'dedicated_ipv6'))")
test "$ipv6_columns" = 2
sudo -u incudal test -r /opt/incudal/server/certs/onboarding-gateway.key
sudo -u incudal test ! -r /root/.ssh/incudal-host-management

before=$(sha256sum /etc/wireguard/incudal-mgmt.conf /root/.ssh/incudal-host-management /opt/incudal/.env)
python3 /opt/incudal/scripts/setup-onboarding-control.py --public-host gateway.example.com
after=$(sha256sum /etc/wireguard/incudal-mgmt.conf /root/.ssh/incudal-host-management /opt/incudal/.env)
test "$before" = "$after"

apt-get install -y -qq nginx >/dev/null 2>&1
cat > /etc/nginx/conf.d/incudal-install-smoke.conf <<'NGINX'
server {
  listen 127.0.0.1:8080;
  root /opt/incudal/client/dist/user;
  location / { try_files $uri $uri/ /index.html; }
  location /api/ { proxy_pass http://127.0.0.1:3001; }
}
server {
  listen 127.0.0.1:8081;
  root /opt/incudal/client/dist/admin;
  location / { try_files $uri $uri/ /index.html; }
  location /api/ { proxy_pass http://127.0.0.1:3001; }
}
NGINX
nginx -t
systemctl restart nginx
node "$repo_dir/scripts/smoke-fresh-install.mjs"
node "$repo_dir/scripts/smoke-prisma-transaction-start.mjs"
GITHUB_ACTIONS=true RUNNER_ENVIRONMENT=github-hosted node "$repo_dir/scripts/test-startup-database-admission.mjs"
GITHUB_ACTIONS=true RUNNER_ENVIRONMENT=github-hosted python3 -I -B "$repo_dir/scripts/test-runtime-library-activation.py"
node "$repo_dir/scripts/smoke-platform-backup.mjs"
RUN_BACKUP_INTEGRITY_DRILL=1 node "$repo_dir/scripts/smoke-platform-backup-integrity.mjs"
RUN_BACKUP_COMPATIBILITY_DRILL=1 node "$repo_dir/scripts/smoke-platform-backup-compatibility.mjs"
echo "Fresh install passed: $(uname -m), $actual_migrations migrations, IPv6 schema, one backend, both frontends, admin login, management gateway, published Agent downloads."
