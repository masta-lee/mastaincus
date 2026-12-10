#!/bin/sh
# Only the disposable GitHub Docker host created by the compatibility workflow.
set -eux
# Native SSH/CI runners may keep stdin open. Non-terminal Incus commands read
# YAML from stdin, so explicitly provide EOF instead of blocking forever.
exec </dev/null
test "${INCUDAL_SYSINFO_COMPAT_TEST:-}" = disposable
test ! -e /var/lib/incus/database
ls -ld /proc /proc/self
cat /proc/self/status | head -n12
mount | head -n12
if test "${INCUDAL_COMPAT_RELOAD_SCENARIO:-}" = empty-pool; then
  apk info -v | awk '/^musl(-utils)?-[0-9]/' | sort > /tmp/incudal-old-musl-packages
  printf 'musl-1.2.6-r2\nmusl-utils-1.2.6-r2\n' > /tmp/incudal-required-old-musl-packages
  cmp /tmp/incudal-old-musl-packages /tmp/incudal-required-old-musl-packages
fi
apk add --no-cache incus incus-client incus-openrc openrc apparmor apparmor-utils apparmor-profiles-tunables apparmor-profiles-abstractions iproute2 python3
if test "${INCUDAL_COMPAT_RELOAD_SCENARIO:-}" = empty-pool; then
  apk info -v | awk '/^musl(-utils)?-[0-9]/' | sort > /tmp/incudal-bootstrap-musl-packages
  cat /tmp/incudal-old-musl-packages /tmp/incudal-bootstrap-musl-packages
  cmp /tmp/incudal-old-musl-packages /tmp/incudal-bootstrap-musl-packages
fi
/out/provisioning-test -test.run '^TestNativeSecurityPackageInventoryAndUpdate$' -test.v
/out/provisioning-test -test.run '^TestLegacyWorld' -test.v
INCUDAL_LEGACY_WORLD_NATIVE_TEST=disposable /out/provisioning-test -test.run '^TestNativeLegacyWorld' -test.v
test ! -e /etc/incudal-onboarding-id
test ! -e /var/lib/incudal-hardening/agent-maintenance-v2.json
if test "${INCUDAL_COMPAT_RELOAD_SCENARIO:-}" = empty-pool; then
  # One identity must cover the entire empty-host sequence and its completed
  # maintenance writers. Later service fixtures verify it without replacing it.
  printf '11111111-1111-4111-8111-111111111111\n' > /etc/incudal-onboarding-id
  chmod 600 /etc/incudal-onboarding-id
fi
if test -n "${INCUDAL_NATIVE_OLD_DAEMON:-}"; then
  test -n "${INCUDAL_NATIVE_OLD_SHA256:-}"
  printf '%s  %s\n' "$INCUDAL_NATIVE_OLD_SHA256" "$INCUDAL_NATIVE_OLD_DAEMON" | sha256sum -c -
  install -m 0755 "$INCUDAL_NATIVE_OLD_DAEMON" /usr/sbin/incusd
fi
# The minirootfs has no interface configuration. OpenRC must validate a real
# networking dependency, without reconfiguring the runner's external link.
mkdir -p /etc/network
printf 'auto lo\niface lo inet loopback\n' > /etc/network/interfaces
mkdir -p /run/openrc /run/dbus
touch /run/openrc/softlevel
dbus-daemon --system --fork
/usr/sbin/incusd --group incus >/tmp/incusd-original.log 2>&1 &
old=$!
sleep 2
kill -0 "$old" || { wait "$old" || true; cat /tmp/incusd-original.log; exit 1; }
ps -o pid,ppid,args
ls -l /proc/$old/exe /run/incus /var/lib/incus || true
cat /tmp/incusd-original.log
if ! incus admin waitready --timeout=60; then cat /tmp/incusd-original.log; exit 1; fi
if test "${INCUDAL_COMPAT_RELOAD_SCENARIO:-}" = btrfs-rebuild; then
  apk add --no-cache btrfs-progs util-linux util-linux-misc losetup
  # Let Incus create and format its own disposable loop-backed block device.
  # A source=regular-file is treated as an existing mounted Btrfs directory.
  incus storage create default btrfs size=1GiB
else
  incus storage create default dir
fi
if test "${INCUDAL_COMPAT_RELOAD_SCENARIO:-}" = empty-pool; then
  printf '%s\n' "$old" > /run/incus/incusd.pid
  /out/provisioning-test -test.run '^(TestCompatibilityStartingDaemonRequiresCurrentExecutable|TestCompatibilityObservationLocksRejectBusyOrUnsafeFiles|TestCompatibilityRejectsPublishedBinaryWithOldRunningInode|TestCompatibilityRetiresOnlyExitedPIDReceipt|TestNativeCompatibilityEmptyPoolReload)$' -test.v
  /out/provisioning-test -test.run '^TestNativeCompatibilityStatusAllocations$' -test.v
  test "$(/out/provisioning-test -test.list '^TestNativeMuslInterruptedOfflineReplay$')" = TestNativeMuslInterruptedOfflineReplay
  INCUDAL_SECURITY_MUSL_REPLAY_TEST=disposable /out/provisioning-test -test.run '^TestNativeMuslInterruptedOfflineReplay$' -test.v
  /out/provisioning-test -test.run '^TestNativeLxcfsEmptyHostSecurityActivation$' -test.v
  incus network create security-dns0 ipv4.address=10.249.231.1/24 ipv4.nat=true ipv6.address=none
  /out/provisioning-test -test.run '^TestNativeManagedDNSPatchActivation$' -test.v
  apk add --no-cache chrony
  mkdir -p /etc/chrony /var/lib/chrony/incudal-clock
  chown chrony:chrony /var/lib/chrony/incudal-clock
  printf '# payincus-time-sync-v1\npool pool.ntp.org iburst maxsources 4\ndriftfile /var/lib/chrony/incudal-clock/chrony.drift\nrtcsync\nmaxslewrate 10000\ncmdport 0\n' > /etc/chrony/incudal-clock.conf
  printf '#!/sbin/openrc-run\n# payincus-time-sync-v1\ncommand="/usr/sbin/chronyd"\ncommand_args="-d -f /etc/chrony/incudal-clock.conf"\nsupervisor="supervise-daemon"\nrespawn_delay=10\nrespawn_max=0\noutput_log="/dev/null"\nerror_log="/dev/null"\nstart_pre() { checkpath --directory --mode 0750 --owner chrony:chrony /run/chrony; }\ndepend() { after net; }\n' > /etc/init.d/incudal-clock
  chmod 755 /etc/init.d/incudal-clock
  rc-service incudal-clock start
    /out/provisioning-test -test.run '^(TestNativeManagedHostClockSecurityActivation|TestNativeManagedHostClockStoppedRecovery|TestManagedClockFileRejectsUntrustedInputs)$' -test.v
    # Each source must fully reap its original supervisor before the next
    # start in this same test process; keep the original outer/stop deadlines.
    timeout -s KILL 60 /out/provisioning-test -test.run '^TestNativeGatewayDNSPythonSecurityActivation$' -test.count=2 -test.v
    INCUDAL_GATEWAY_DNS_LEGACY_TEST=1 timeout -s KILL 60 /out/provisioning-test -test.run '^TestNativeGatewayDNSPythonSecurityActivation$' -test.count=2 -test.v
  /out/provisioning-test -test.run '^(TestCompatibilityStreamRejectsCorruption|TestCompatibilityFileHashAndRollbackCopy)$' -test.v
  INCUDAL_MEMORY_RUNTIME_TEST=1 /out/memory-budget-test -test.run '^TestNativeAgentBudgetRuntime$' -test.v
  for mode in legacy stream; do
    INCUDAL_MEMORY_WORKLOAD="$mode" /out/provisioning-test -test.run '^TestNativeCompatibilityMemoryWorkload$' -test.v > "/tmp/memory-$mode.log" 2>&1 &
    memory_pid=$!
    while kill -0 "$memory_pid" 2>/dev/null; do
      awk -v mode="$mode" '/^(VmRSS|RssAnon|VmSwap):/{printf "MEMORY_SAMPLE mode=%s %s %s kB\n",mode,$1,$2}' "/proc/$memory_pid/status" || true
      sleep 0.2
    done
    wait "$memory_pid"
    cat "/tmp/memory-$mode.log"
  done
  echo 'PASS actual empty-pool operations response and automatic daemon reload'
  exit 0
fi
incus init images:alpine/3.24/tinycloud native-sysinfo -s default -c limits.memory=128MiB -c security.syscalls.intercept.sysinfo=true
if ! incus start native-sysinfo; then incus info --show-log native-sysinfo; cat /tmp/incusd-original.log; exit 1; fi
sleep 4
incus exec native-sysinfo -- sh -c 'printf preserved >/root/owner-marker'
incus query /1.0/instances/native-sysinfo > /tmp/identity-before.json
incus query /1.0/instances/native-sysinfo/state > /tmp/state-before.json
incus exec native-sysinfo -- cat /proc/sys/kernel/random/boot_id > /tmp/boot-before
cat >/tmp/sysinfo.go <<'GO'
package main
import("fmt";"syscall")
func main(){var i syscall.Sysinfo_t;if e:=syscall.Sysinfo(&i);e!=nil{panic(e)};fmt.Printf("SYSINFO_BYTES=%d\n",uint64(i.Totalram)*uint64(i.Unit))}
GO
if test -x /out/sysinfo; then cp /out/sysinfo /tmp/sysinfo; else CGO_ENABLED=0 go build -o /tmp/sysinfo /tmp/sysinfo.go; fi
incus file push --mode=0700 /tmp/sysinfo native-sysinfo/root/sysinfo
timeout -s KILL 5 incus exec native-sysinfo -- timeout -s KILL 3 /root/sysinfo >/tmp/sysinfo-old || true
if test -x /out/provisioning-test; then
  # Preserve the actual daemon PID captured at launch. Alpine's original
  # process title can be empty, so pgrep would reproduce the sysinfo bug in
  # the fixture before the production reload even starts.
  printf '%s\n' "$old" > /run/incus/incusd.pid
  if ! /out/provisioning-test -test.run '^TestNativeCompatibilityAutomaticReload$' -test.v; then
    # These contain only this disposable test guest. Preserve the actual
    # OpenRC failure rather than inferring a dependency or rerunning blindly.
    rc-service incusd start || true
    rc-status -a || true
    cat /tmp/incusd-original.log || true
    test ! -f /var/log/incus/incusd.log || tail -n 60 /var/log/incus/incusd.log
    exit 1
  fi
else
kill -TERM "$old"
for n in $(seq 1 60);do kill -0 "$old" 2>/dev/null || break;sleep 1;done
if kill -0 "$old" 2>/dev/null;then cat /tmp/incusd-original.log;exit 1;fi
cp /usr/sbin/incusd /tmp/incusd-original
install -m 0755 /out/incusd /usr/sbin/incusd
/usr/sbin/incusd --group incus >/tmp/incusd-fixed.log 2>&1 &
if ! incus admin waitready --timeout=60; then cat /tmp/incusd-fixed.log; exit 1; fi
fi
incus query /1.0/instances/native-sysinfo > /tmp/identity-after.json
incus query /1.0/instances/native-sysinfo/state > /tmp/state-after.json
incus exec native-sysinfo -- cat /proc/sys/kernel/random/boot_id > /tmp/boot-after
cmp /tmp/boot-before /tmp/boot-after
incus exec native-sysinfo -- sh -c 'test "$(cat /root/owner-marker)" = preserved'
python3 - <<'PY'
import json
b=json.load(open('/tmp/identity-before.json'));a=json.load(open('/tmp/identity-after.json'))
assert a['config']['volatile.uuid']==b['config']['volatile.uuid']
b=json.load(open('/tmp/state-before.json'));a=json.load(open('/tmp/state-after.json'))
assert a['status']==b['status']=='Running' and a['pid']==b['pid']
PY
timeout -s KILL 5 incus exec native-sysinfo -- timeout -s KILL 3 /root/sysinfo | tee /tmp/sysinfo-fixed
grep -q '^SYSINFO_BYTES=134217728$' /tmp/sysinfo-fixed
if test "${INCUDAL_COMPAT_RELOAD_SCENARIO:-}" = btrfs-rebuild; then
  for round in 1 2 3; do
    incus stop native-sysinfo --force
    # Keep a real stopped-instance file helper active before destructive
    # replacement, matching the customer initialization file access path.
    incus file pull native-sysinfo/etc/os-release /tmp/compat-os-release
    incus rebuild images:alpine/3.24/tinycloud native-sysinfo --force
    incus start native-sysinfo
    timeout -s KILL 10 incus exec native-sysinfo -- cat /etc/os-release
  done
  incus stop native-sysinfo --force
  target=/var/lib/incus/storage-pools/default/containers/native-sysinfo
  # Inject only the exact empty-directory remnant observed after a failed
  # rebuild in this disposable storage pool. Keep the original instance DB.
  forkpid=/var/lib/incus/logs/native-sysinfo/forkfile.pid
  if test -f "$forkpid"; then
    child=$(cat "$forkpid")
    kill -INT "$child"
    for n in $(seq 1 20); do kill -0 "$child" 2>/dev/null || break; sleep 1; done
    if kill -0 "$child" 2>/dev/null; then exit 1; fi
  fi
  btrfs subvolume delete "$target"
  mkdir -m 0100 "$target"
  printf preserve > "$target/owner-data"
  if incus rebuild images:alpine/3.24/tinycloud native-sysinfo --force; then
    echo 'Nonempty ordinary directory must not be wiped automatically'; exit 1
  fi
  test "$(cat "$target/owner-data")" = preserve
  rm "$target/owner-data"
  incus rebuild images:alpine/3.24/tinycloud native-sysinfo --force
  incus start native-sysinfo
  timeout -s KILL 10 incus exec native-sysinfo -- cat /etc/os-release
  incus query /1.0/instances/native-sysinfo > /tmp/identity-rebuild-final.json
  python3 - <<'PY'
import json
b=json.load(open('/tmp/identity-before.json'));a=json.load(open('/tmp/identity-rebuild-final.json'))
assert a['config']['volatile.uuid']==b['config']['volatile.uuid']
assert a['config']['limits.memory']=='128MiB'
PY
  # A failed CreateInstanceFromImage also removes the volume DB row and
  # instance symlink. Exercise the panel's config PUT before rebuild, rather
  # than testing only the Incus rebuild command against an intact volume row.
  incus stop native-sysinfo --force
  btrfs subvolume delete "$target"
  incus admin sql global "DELETE FROM storage_volumes WHERE name='native-sysinfo' AND type=0 AND project_id=(SELECT id FROM projects WHERE name='default') AND storage_pool_id=(SELECT id FROM storage_pools WHERE name='default')"
  if incus config set native-sysinfo user.user-data '#cloud-config'; then
    echo 'Existing instance link with missing volume record must remain an error'; exit 1
  fi
  rm /var/lib/incus/containers/native-sysinfo
  mkdir -m 0100 "$target"
  incus config set native-sysinfo user.user-data '#cloud-config'
  test "$(incus config get native-sysinfo user.user-data)" = '#cloud-config'
  incus rebuild images:alpine/3.24/tinycloud native-sysinfo --force
  incus start native-sysinfo
  incus file push --mode=0700 /tmp/sysinfo native-sysinfo/root/sysinfo
  timeout -s KILL 5 incus exec native-sysinfo -- timeout -s KILL 3 /root/sysinfo | grep -q '^SYSINFO_BYTES=134217728$'
  incus query /1.0/instances/native-sysinfo > /tmp/identity-retry-final.json
  python3 - <<'PY'
import json
b=json.load(open('/tmp/identity-before.json'));a=json.load(open('/tmp/identity-retry-final.json'))
assert a['config']['volatile.uuid']==b['config']['volatile.uuid']
assert a['config']['limits.memory']=='128MiB'
assert a['config']['user.user-data']=='#cloud-config'
PY
  test -f "$target/backup.yaml"
  echo 'PASS missing volume record: pre-rebuild config, same UUID, restored backup and sysinfo'
  echo 'PASS native Btrfs repeated rebuild and original empty-directory recovery'
fi
incus delete --force native-sysinfo
echo 'PASS original Alpine daemon to security baseline: UUID/PID/boot/disk retained and actual sysinfo=128MiB'
