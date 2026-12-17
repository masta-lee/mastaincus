#!/usr/bin/env bash
set -Eeuo pipefail

# Run the complete shipped installer. Downloads, root ownership, the kernel flock
# and service managers are explicit boundaries; checksums, ELF metadata, files,
# staging, backups and rollback are real. This is not native service acceptance.
REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
TEST_ROOT="$(cd "$1" && pwd)"
export TEST_ROOT
TEST_WINDOWS=0
case "$(uname -s)" in MINGW*|MSYS*) TEST_WINDOWS=1 ;; esac
export TEST_WINDOWS
CASE_COUNT=0
TEST_GROUP="${2:-all}"
case "$TEST_GROUP" in all|initial|original|companion|companion-packages|companion-probe|locking|locking-owner|locking-state|rollback|dry|supervisor-only|supervisor-only-identity|supervisor-only-failures|shared-lock) ;; *) echo 'Unknown installer fixture group' >&2; exit 1 ;; esac
group_enabled() { [[ "$TEST_GROUP" == all || "$TEST_GROUP" == "$1" ]]; }
trap 'status=$?; printf "Installer fixture assertion failed: group=%s line=%s case=%s\n" "$TEST_GROUP" "$LINENO" "${TEST_CASE:-setup}" >&2; if [[ -r "${TEST_CASE:-}/output" ]]; then tail -n 25 "$TEST_CASE/output" >&2; fi; exit "$status"' ERR
cat > "$TEST_ROOT/boundaries.sh" <<'BOUNDARIES'
uname() {
  case "${1:-}" in -s) echo Linux ;; -m) echo "${TEST_ARCH:-x86_64}" ;; *) command uname "$@" ;; esac
}
id() { if [[ "${1:-}" == -u ]]; then echo 0; else command id "$@"; fi; }
[() {
  if [[ "$#" == 3 && "$1" == -d && "$3" == ']' && ( "$2" == /run/systemd/system || "$2" == /run/openrc ) ]]; then return 0; fi
  if [[ "$#" == 3 && "$1" == -e && "$2" == /proc/self/exe && "$3" == ']' ]]; then return 0; fi
  if [[ "${TEST_FAILURE:-}" == helper-process && "$#" == 3 && "$1" == -e && "$2" == /proc/*/exe && "$3" == ']' ]]; then return 0; fi
  if [[ "${TEST_FAILURE:-}" == helper-process && "$#" == 4 && "$2" == -ef && "$3" == "$INCUDAL_AGENT_SUPERVISOR_BIN" ]]; then return 0; fi
  if [[ "$#" == 3 && "$1" == -e && "$2" == /etc/runlevels/default/incudal-agent && "$3" == ']' ]]; then service_fixture is-enabled; return; fi
  builtin [ "$@"
}
stat() {
  local format="$2" path="${@: -1}" uid=0 gid=0 mode links size device inode actual
  if [[ "${INCUDAL_AGENT_SUPERVISOR_ONLY:-0}" == 1 && "$path" == "$INCUDAL_AGENT_UPGRADE_LOCK_FILE" ]]; then echo 'Supervisor-only inspected the original upgrade lock' >&2; return 95; fi
  if [[ "$TEST_WINDOWS" == 1 && "$format" == '%u:%g:%a' && -d "$path" ]]; then
    mode=755; [[ "$path" != "$INCUDAL_AGENT_UPGRADE_STATE_DIR" ]] || mode=700
    if [[ "${TEST_FAILURE:-}" == state-permissions && "$path" == "$INCUDAL_AGENT_UPGRADE_STATE_DIR" ]]; then mode=777; fi
    printf '0:0:%s\n' "$mode"; return
  fi
  actual=$(command stat -c '%d:%i:%a:%h:%s' -- "$path")
  IFS=: read -r device inode mode links size <<< "$actual"
  # Git Bash cannot certify POSIX owners/modes. Use requested product modes at
  # that boundary; native Linux keeps its real modes and hard-link count.
  if [[ "$TEST_WINDOWS" == 1 ]]; then
    if [[ -d "$path" ]]; then mode=755; [[ "$path" != "$INCUDAL_AGENT_UPGRADE_STATE_DIR" ]] || mode=700
    else
      case "$path" in
        "$INCUDAL_CONFIG_FILE"|"$INCUDAL_AGENT_SUPERVISOR_REGISTRATION"|"$INCUDAL_AGENT_UPGRADE_LOCK_FILE"|"$INCUDAL_AGENT_SUPERVISOR_INSTALL_LOCK_FILE") mode=600 ;;
        "$INCUDAL_AGENT_BIN"|"$INCUDAL_AGENT_SUPERVISOR_BIN") mode=755 ;;
        *) mode=644 ;;
      esac
    fi
  fi
  if [[ "${TEST_FAILURE:-}" == state-permissions && "$path" == "$INCUDAL_AGENT_UPGRADE_STATE_DIR" ]]; then mode=777; fi
  if [[ "${TEST_FAILURE:-}" == owner && "$path" == "$INCUDAL_CONFIG_FILE" ]]; then uid=65534; fi
  case "$format" in
    '%u:%g:%a') printf '%s:%s:%s\n' "$uid" "$gid" "$mode" ;;
    '%u:%g:%a:%h') printf '%s:%s:%s:%s\n' "$uid" "$gid" "$mode" "$links" ;;
    '%d:%i:%u:%g:%a:%h:%s') printf '%s:%s:%s:%s:%s:%s:%s\n' "$device" "$inode" "$uid" "$gid" "$mode" "$links" "$size" ;;
    *) command stat "$@" ;;
  esac
}
flock() {
  [[ "$2" == 9 || "$2" == 8 ]] || return 95
  case "$1" in
    -n)
      [[ "${TEST_FAILURE:-}" != lock-busy && "${TEST_FAILURE:-}" != install-lock-busy ]] || return 1
      printf '%s\n' "lock held fd=$2" >> "$TEST_CASE/events"
      : > "$TEST_CASE/lock-held-$2"; : > "$TEST_CASE/lock-held" ;;
    -u)
      printf '%s\n' "lock released fd=$2" >> "$TEST_CASE/events"; rm -f "$TEST_CASE/lock-held-$2"
      if [[ ! -f "$TEST_CASE/lock-held-8" && ! -f "$TEST_CASE/lock-held-9" ]]; then rm -f "$TEST_CASE/lock-held"; fi ;;
    *) return 95 ;;
  esac
}
service_fixture() {
  local action="$1"
  [[ "${INCUDAL_AGENT_SUPERVISOR_ONLY:-0}" != 1 ]] || { echo 'Supervisor-only called an Agent service action' >&2; return 95; }
  if { true >&9; } 2>/dev/null || { true >&8; } 2>/dev/null; then echo 'Agent service command inherited an installer lock FD' >&2; return 95; fi
  [[ -f "$TEST_CASE/lock-held" ]] || { echo 'Service action outside upgrade lock' >&2; return 95; }
  case "$action" in
    is-active|status)
      printf '%s\n' 'observe active' >> "$TEST_CASE/events"
      if [[ "${TEST_FAILURE:-}" == post-active ]] && cmp -s "$INCUDAL_AGENT_BIN" "$TEST_CASE/candidate"; then return 3; fi
      [[ -f "$TEST_CASE/runtime-active" ]] ;;
    is-enabled)
      printf '%s\n' 'observe enabled' >> "$TEST_CASE/events"
      if [[ "${TEST_FAILURE:-}" == post-enabled ]] && cmp -s "$INCUDAL_AGENT_BIN" "$TEST_CASE/candidate"; then return 1; fi
      [[ -f "$TEST_CASE/runtime-enabled" ]] ;;
    enable) printf '%s\n' 'service enable' >> "$TEST_CASE/events"; : > "$TEST_CASE/runtime-enabled" ;;
    disable) printf '%s\n' 'service disable' >> "$TEST_CASE/events"; rm -f "$TEST_CASE/runtime-enabled" ;;
    stop) printf '%s\n' 'service stop' >> "$TEST_CASE/events"; rm -f "$TEST_CASE/runtime-active" ;;
    restart|start)
      printf '%s\n' 'service restart' >> "$TEST_CASE/events"
      if [[ "${TEST_FAILURE:-}" == restart ]] && cmp -s "$INCUDAL_AGENT_BIN" "$TEST_CASE/candidate"; then return 1; fi
      : > "$TEST_CASE/runtime-active" ;;
    *) return 95 ;;
  esac
}
systemctl() {
  if [[ "$*" == 'is-active --quiet incudal-agent-upgrade-supervisor' ]]; then
    printf '%s\n' 'supervisor status' >> "$TEST_CASE/events"
    if [[ "${TEST_FAILURE:-}" == supervisor-busy ]]; then return 0; fi
    if [[ "${TEST_FAILURE:-}" == supervisor-unknown ]]; then return 1; fi
    return 3
  fi
  if [[ "$1" == daemon-reload ]]; then
    printf '%s\n' 'manager reload' >> "$TEST_CASE/events"
    [[ "${TEST_FAILURE:-}" != supervisor-unit ]] || [[ "${SUPERVISOR_COMMIT_STARTED:-0}" == 1 && -e "$TEST_CASE/probe-finished" ]]
    return
  fi
  service_fixture "$1"
}
rc-service() { service_fixture "$2"; }
rc-update() { if [[ "$1" == add ]]; then service_fixture enable; else service_fixture disable; fi; }
setsid() { return 0; }
sleep() { [[ "$1" == 2 ]]; }
timeout() {
  [[ "$#" == 3 && "$1" == 15 && "$2" == "$INCUDAL_AGENT_SUPERVISOR_BIN" && "$3" == --probe ]] || return 95
  [[ -f "$TEST_CASE/lock-held" ]] || return 95
  if { true >&9; } 2>/dev/null || { true >&8; } 2>/dev/null; then echo 'Helper probe inherited an installer lock FD' >&2; return 95; fi
  if [[ "${TEST_FAILURE:-}" == only-concurrent-config ]]; then printf 'newer independently changed config\n' > "$INCUDAL_CONFIG_FILE"; fi
  printf '%s\n' probe >> "$TEST_CASE/events"
  [[ "${TEST_FAILURE:-}" != supervisor-probe ]] || return 1
  : > "$TEST_CASE/probe-finished"
  local digest="$SUPERVISOR_EXPECTED_SHA256"
  [[ "${TEST_FAILURE:-}" != supervisor-probe-identity ]] || digest=$(printf '%064d' 0)
  printf '{"architecture":"%s","protocol":"%s","ready":true,"sha256":"%s","version":"%s"}\n' "$ARCH" "$SUPERVISOR_PROTOCOL" "$digest" "$BINARY_VERSION"
}
nft() { return 0; }
iptables-restore() { return 0; }
ip6tables-restore() { return 0; }
apt-get() { echo 'Unexpected package installation' >&2; return 90; }
apk() { echo 'Unexpected package installation' >&2; return 90; }
openssl() {
  if [[ "${1:-}" == pkeyutl ]]; then
    local message=''
    while (( $# )); do if [[ "$1" == -in ]]; then message="$2"; break; fi; shift; done
    if head -n1 "$message" | grep -Fxq 'payincus/agent-upgrade-supervisor/v1'; then
      printf '%s\n' 'signature supervisor' >> "$TEST_CASE/events"
      [[ "${TEST_FAILURE:-}" != supervisor-signature && "${TEST_FAILURE:-}" != registered-signature ]]
    else
      printf '%s\n' 'signature agent' >> "$TEST_CASE/events"
      [[ "${TEST_FAILURE:-}" != signature ]]
    fi
    return
  fi
  command openssl "$@"
}
install() {
  local -a args=()
  local mode='' directory=0
  while (( $# )); do
    case "$1" in -o|-g) shift 2 ;; -m) mode="$2"; if [[ "$TEST_WINDOWS" != 1 ]]; then args+=("$1" "$2"); fi; shift 2 ;; -d) directory=1; args+=("$1"); shift ;; *) args+=("$1"); shift ;; esac
  done
  local target="${args[${#args[@]}-1]}"
  [[ "$target" == "$TEST_CASE/"* ]] || { echo 'Unsafe install target' >&2; return 91; }
  if [[ "$target" == "$INCUDAL_AGENT_UPGRADE_STATE_DIR" ]]; then [[ "$mode" == 0700 ]] || return 95; fi
  if [[ "$target" == "$INCUDAL_AGENT_SUPERVISOR_REGISTRATION"*new* || "$target" == "$INCUDAL_CONFIG_FILE"*new* ]]; then [[ "$mode" == 0600 ]] || return 95; fi
  if [[ "$TEST_WINDOWS" == 1 ]]; then
    if [[ "$directory" == 1 ]]; then command mkdir -p "$target"
    else command cp "${args[${#args[@]}-2]}" "$target"; fi
  else command install "${args[@]}"; fi
}
chmod() {
  [[ "${@: -1}" == "$TEST_CASE/"* ]] || return 95
  if [[ "$TEST_WINDOWS" != 1 ]]; then command chmod "$@"; fi
}
curl() {
  local url='' target=''
  while (( $# )); do case "$1" in -o) target="$2"; shift 2 ;; -*) shift ;; *) url="$1"; shift ;; esac; done
  [[ "$target" == "$TEST_CASE/"* && -f "$TEST_CASE/lock-held" ]] || { echo 'Unsafe or unlocked download' >&2; return 92; }
  case "$url" in
    https://agent-installer.invalid/api/agent/manifest.json*)
      printf '%s\n' manifest >> "$TEST_CASE/events"
      command cp "$TEST_CASE/manifest.json" "$target" ;;
    https://agent-installer.invalid/api/agent/binary/incudal-agent-upgrade-supervisor-linux-*)
      printf '%s\n' helper >> "$TEST_CASE/events"
      [[ "${TEST_FAILURE:-}" != supervisor-download ]] || return 22
      command cp "$TEST_CASE/supervisor-$ARCH" "$target" ;;
    https://agent-installer.invalid/api/agent/binary/incudal-agent-linux-*)
      printf '%s\n' binary >> "$TEST_CASE/events"
      [[ "${INCUDAL_AGENT_SUPERVISOR_ONLY:-0}" != 1 ]] || { echo 'Supervisor-only downloaded an Agent candidate' >&2; return 95; }
      [[ "${TEST_FAILURE:-}" != download ]] || return 22
      command cp "$TEST_CASE/candidate" "$target" ;;
    https://agent-installer.invalid/api/agent/install-config/ait_fixture_only_*)
      printf '%s\n' token >> "$TEST_CASE/events"
      [[ "${INCUDAL_AGENT_SUPERVISOR_ONLY:-0}" != 1 ]] || { echo 'Supervisor-only consumed an install token' >&2; return 95; }
      [[ -e "$TEST_CASE/probe-finished" ]] || { echo 'Token consumed before helper readiness' >&2; return 95; }
      command cp "$TEST_CASE/install-config" "$target" ;;
    *) echo 'Unexpected network request rejected' >&2; return 94 ;;
  esac
}
BOUNDARIES

new_case() {
  CASE_COUNT=$((CASE_COUNT+1))
  export TEST_CASE="$TEST_ROOT/$1"
  mkdir -p "$TEST_CASE/tmp"
  : > "$TEST_CASE/events"
  export TMPDIR="$TEST_CASE/tmp"
  export INCUDAL_INSTALL_DIR="$TEST_CASE/custom/bin"
  export INCUDAL_AGENT_BIN="$INCUDAL_INSTALL_DIR/incudal-agent"
  export INCUDAL_CONFIG_DIR="$TEST_CASE/custom/config"
  export INCUDAL_CONFIG_FILE="$INCUDAL_CONFIG_DIR/config.yaml"
  export INCUDAL_SERVICE_FILE="$TEST_CASE/custom/service/agent.service"
  export INCUDAL_AGENT_SUPERVISOR_BIN="$TEST_CASE/custom/libexec/incudal-agent-upgrade-supervisor"
  export INCUDAL_AGENT_SUPERVISOR_REGISTRATION="$INCUDAL_CONFIG_DIR/upgrade-supervisor.json"
  export INCUDAL_AGENT_UPGRADE_STATE_DIR="$TEST_CASE/custom/state/upgrade"
  export INCUDAL_AGENT_SUPERVISOR_SERVICE_FILE="$TEST_CASE/custom/service/supervisor.service"
  export INCUDAL_AGENT_UPGRADE_LOCK_FILE="$TEST_CASE/custom/run/incudal-agent-upgrade.lock"
  export INCUDAL_AGENT_SUPERVISOR_INSTALL_LOCK_FILE="$INCUDAL_AGENT_UPGRADE_STATE_DIR/supervisor-install.lock"
  export INCUDAL_AGENT_SUPERVISOR_ONLY=0
  export INCUDAL_PANEL_URL='https://agent-installer.invalid'
  export INCUDAL_AGENT_INSTALL_TOKEN='ait_fixture_only_not_a_real_credential'
  export INCUDAL_INIT_SYSTEM=systemd
  export BASH_ENV="$TEST_ROOT/boundaries.sh"
  export TEST_ARCH=x86_64 TEST_FAILURE='' INCUDAL_AGENT_DRY_RUN=0
  unset INCUDAL_AGENT_ID INCUDAL_AGENT_SECRET INCUDAL_AGENT_BINARY_URL INCUDAL_AGENT_BINARY_SHA256
  cat > "$TEST_CASE/candidate" <<'CANDIDATE'
#!/usr/bin/env bash
set -euo pipefail
printf '%s\n' smoke >> "$TEST_CASE/events"
if { true >&9; } 2>/dev/null || { true >&8; } 2>/dev/null; then echo 'Candidate smoke inherited an installer lock FD' >&2; exit 95; fi
[[ "${INCUDAL_AGENT_SUPERVISOR_ONLY:-0}" != 1 ]] || { echo 'Supervisor-only executed the Agent candidate' >&2; exit 95; }
[[ -f "$TEST_CASE/lock-held" && -e "$TEST_CASE/probe-finished" ]]
[[ "$#" == 3 && "$1" == -config && "$3" == -once && -s "$2" ]]
if [[ "${TEST_FAILURE:-}" == concurrent-config ]]; then printf 'newer independent config\n' > "$INCUDAL_CONFIG_FILE"; fi
[[ "${TEST_FAILURE:-}" != smoke ]]
CANDIDATE
  cat > "$TEST_CASE/install-config" <<'CONFIG'
INCUDAL_AGENT_ID='agt_fixture_only'
INCUDAL_AGENT_SECRET='ias_fixture_only_not_a_real_credential'
CONFIG
  local arch
  for arch in amd64 arm64; do
    # Raw ELF metadata is checked by the actual product shell. The fixture probe
    # boundary does not execute this synthetic ELF as a real Linux program.
    printf '\x7fELF\x02\x01\x01\x00\x00\x00\x00\x00\x00\x00\x00\x00\x02\x00' > "$TEST_CASE/supervisor-$arch"
    if [[ "$arch" == amd64 ]]; then printf '\x3e\x00' >> "$TEST_CASE/supervisor-$arch"; else printf '\xb7\x00' >> "$TEST_CASE/supervisor-$arch"; fi
    printf '%044d' 0 >> "$TEST_CASE/supervisor-$arch"
  done
  local digest signature amd64_digest arm64_digest
  digest="$(sha256sum "$TEST_CASE/candidate" | awk '{print $1}')"
  amd64_digest="$(sha256sum "$TEST_CASE/supervisor-amd64" | awk '{print $1}')"
  arm64_digest="$(sha256sum "$TEST_CASE/supervisor-arm64" | awk '{print $1}')"
  signature=$(printf '%086d' 0 | tr '0' A)
  printf '{"version":"v1.0.18","sourceCommit":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","files":{"linux-amd64":{"name":"incudal-agent-linux-amd64","sha256":"%s","signature":"%s=="},"linux-arm64":{"name":"incudal-agent-linux-arm64","sha256":"%s","signature":"%s=="},"supervisor-linux-amd64":{"name":"incudal-agent-upgrade-supervisor-linux-amd64","architecture":"amd64","sha256":"%s","binarySha256":"%s","gzip":false,"signature":"%s=="},"supervisor-linux-arm64":{"name":"incudal-agent-upgrade-supervisor-linux-arm64","architecture":"arm64","sha256":"%s","binarySha256":"%s","gzip":false,"signature":"%s=="}}}\n' "$digest" "$signature" "$digest" "$signature" "$amd64_digest" "$amd64_digest" "$signature" "$arm64_digest" "$arm64_digest" "$signature" > "$TEST_CASE/manifest.json"
}

seed_old_installation() {
  mkdir -p "$(dirname "$INCUDAL_AGENT_BIN")" "$INCUDAL_CONFIG_DIR" "$(dirname "$INCUDAL_SERVICE_FILE")"
  printf 'old-binary\n' > "$INCUDAL_AGENT_BIN"
  printf 'old original credentials and config\n' > "$INCUDAL_CONFIG_FILE"
  printf 'old-service\n' > "$INCUDAL_SERVICE_FILE"
  if [[ "$TEST_WINDOWS" != 1 ]]; then chmod 0755 "$INCUDAL_AGENT_BIN"; chmod 0600 "$INCUDAL_CONFIG_FILE"; chmod 0644 "$INCUDAL_SERVICE_FILE"; fi
  cp "$INCUDAL_AGENT_BIN" "$TEST_CASE/old-bin"
  cp "$INCUDAL_CONFIG_FILE" "$TEST_CASE/old-config"
  cp "$INCUDAL_SERVICE_FILE" "$TEST_CASE/old-service"
  : > "$TEST_CASE/runtime-active"; : > "$TEST_CASE/runtime-enabled"
}
seed_old_supervisor() {
  mkdir -p "$(dirname "$INCUDAL_AGENT_SUPERVISOR_BIN")" "$INCUDAL_CONFIG_DIR" "$(dirname "$INCUDAL_AGENT_SUPERVISOR_SERVICE_FILE")"
  printf 'old-supervisor\n' > "$INCUDAL_AGENT_SUPERVISOR_BIN"
  printf '{"original":"private-registration"}\n' > "$INCUDAL_AGENT_SUPERVISOR_REGISTRATION"
  printf 'old-independent-unit\n' > "$INCUDAL_AGENT_SUPERVISOR_SERVICE_FILE"
  if [[ "$TEST_WINDOWS" != 1 ]]; then chmod 0755 "$INCUDAL_AGENT_SUPERVISOR_BIN"; chmod 0600 "$INCUDAL_AGENT_SUPERVISOR_REGISTRATION"; chmod 0644 "$INCUDAL_AGENT_SUPERVISOR_SERVICE_FILE"; fi
  cp "$INCUDAL_AGENT_SUPERVISOR_BIN" "$TEST_CASE/old-supervisor"
  cp "$INCUDAL_AGENT_SUPERVISOR_REGISTRATION" "$TEST_CASE/old-registration"
  cp "$INCUDAL_AGENT_SUPERVISOR_SERVICE_FILE" "$TEST_CASE/old-supervisor-service"
}
seed_trusted_supervisor() {
  mkdir -p "$(dirname "$INCUDAL_AGENT_SUPERVISOR_BIN")" "$INCUDAL_CONFIG_DIR" "$(dirname "$INCUDAL_AGENT_SUPERVISOR_SERVICE_FILE")"
  cp "$TEST_CASE/supervisor-amd64" "$INCUDAL_AGENT_SUPERVISOR_BIN"
  printf 'old signed helper fixture\n' >> "$INCUDAL_AGENT_SUPERVISOR_BIN"
  local digest signature
  digest="$(sha256sum "$INCUDAL_AGENT_SUPERVISOR_BIN" | awk '{print $1}')"
  signature="$(printf '%086d' 0 | tr '0' A)"
  printf '{"protocol":"payincus/agent-upgrade-supervisor/v1","version":"v1.0.17","architecture":"amd64","sha256":"%s","signature":"%s=="}\n' "$digest" "$signature" > "$INCUDAL_AGENT_SUPERVISOR_REGISTRATION"
  cat > "$INCUDAL_AGENT_SUPERVISOR_SERVICE_FILE" <<UNIT
[Unit]
Description=Incudal Agent independent upgrade supervisor

[Service]
Type=oneshot
User=root
ExecStart=$INCUDAL_AGENT_SUPERVISOR_BIN --run
Restart=no
TimeoutStartSec=360s
RuntimeMaxSec=360s
ProtectHome=true
StandardOutput=journal
StandardError=journal
UNIT
  if [[ "$TEST_WINDOWS" != 1 ]]; then chmod 0755 "$INCUDAL_AGENT_SUPERVISOR_BIN"; chmod 0600 "$INCUDAL_AGENT_SUPERVISOR_REGISTRATION"; chmod 0644 "$INCUDAL_AGENT_SUPERVISOR_SERVICE_FILE"; fi
  cp "$INCUDAL_AGENT_SUPERVISOR_BIN" "$TEST_CASE/old-supervisor"
  cp "$INCUDAL_AGENT_SUPERVISOR_REGISTRATION" "$TEST_CASE/old-registration"
  cp "$INCUDAL_AGENT_SUPERVISOR_SERVICE_FILE" "$TEST_CASE/old-supervisor-service"
}

assert_only_boundaries() {
  if grep -Eq '^(binary|token|smoke|service |observe )' "$TEST_CASE/events"; then echo 'Supervisor-only touched an Agent execution/credential boundary' >&2; exit 1; fi
  if [[ -e "$TEST_CASE/original-upgrade-lock" ]]; then
    cmp "$TEST_CASE/original-upgrade-lock" "$INCUDAL_AGENT_UPGRADE_LOCK_FILE"
    [[ "$(command stat -c '%d:%i:%s' "$INCUDAL_AGENT_UPGRADE_LOCK_FILE")" == "$ORIGINAL_TEST_LOCK_IDENTITY" ]]
  else [[ ! -e "$INCUDAL_AGENT_UPGRADE_LOCK_FILE" ]]; fi
  assert_no_staging
}

change_manifest() {
  node --input-type=module - "$TEST_CASE/manifest.json" "$1" "$TEST_CASE/supervisor-amd64" <<'NODE'
import { readFileSync, writeFileSync } from 'node:fs'
import { createHash } from 'node:crypto'
const [path, mode, binary] = process.argv.slice(2), manifest = JSON.parse(readFileSync(path))
const helper = manifest.files['supervisor-linux-amd64']
if (mode === 'missing-supervisor') delete manifest.files['supervisor-linux-amd64']
if (mode === 'supervisor-architecture') helper.architecture = 'arm64'
if (mode === 'supervisor-transport') helper.gzip = true
if (mode === 'supervisor-elf') helper.sha256 = helper.binarySha256 = createHash('sha256').update(readFileSync(binary)).digest('hex')
writeFileSync(path, JSON.stringify(manifest))
NODE
}
run_installer() {
  if [[ "${PAYINCUS_INSTALLER_FIXTURE_TRACE:-0}" == 1 ]]; then
    bash -x "$REPO_ROOT/server/templates/agent-install.sh" > "$TEST_CASE/output" 2>&1
  else bash "$REPO_ROOT/server/templates/agent-install.sh" > "$TEST_CASE/output" 2>&1; fi
}
assert_no_staging() {
  [[ -d "$TEST_CASE/custom" ]] || return 0
  if find "$TEST_CASE/custom" -type f \( -name '*.download*' -o -name '*.tmp' -o -name '*.new*' -o -name '*.manifest.*' \) | read -r _; then echo 'Installer left staging files' >&2; exit 1; fi
}
assert_old_preserved() {
  cmp "$TEST_CASE/old-bin" "$INCUDAL_AGENT_BIN"
  cmp "$TEST_CASE/old-config" "$INCUDAL_CONFIG_FILE"
  cmp "$TEST_CASE/old-service" "$TEST_CASE/custom/service/agent.service"
  [[ -f "$TEST_CASE/runtime-active" && -f "$TEST_CASE/runtime-enabled" ]]
}

if group_enabled initial; then
for arch in x86_64 aarch64; do
  new_case "new-parent-$arch"; export TEST_ARCH="$arch"
  if ! run_installer; then tail -n 40 "$TEST_CASE/output"; exit 1; fi
  cmp "$TEST_CASE/candidate" "$INCUDAL_AGENT_BIN"
  local_arch=amd64; [[ "$arch" != aarch64 ]] || local_arch=arm64
  cmp "$TEST_CASE/supervisor-$local_arch" "$INCUDAL_AGENT_SUPERVISOR_BIN"
  grep -Fq 'agent_id: "agt_fixture_only"' "$INCUDAL_CONFIG_FILE"
  grep -Fq 'payincus/agent-upgrade-supervisor/v1' "$INCUDAL_AGENT_SUPERVISOR_REGISTRATION"
  grep -Fq 'Type=oneshot' "$INCUDAL_AGENT_SUPERVISOR_SERVICE_FILE"
  grep -Fq 'TimeoutStartSec=360s' "$INCUDAL_AGENT_SUPERVISOR_SERVICE_FILE"
  [[ "$(grep -E '^(manifest|binary|helper|probe|token|smoke)$' "$TEST_CASE/events" | tr '\n' ' ')" == 'manifest binary helper probe token smoke ' ]]
  [[ "$(head -n1 "$INCUDAL_AGENT_UPGRADE_LOCK_FILE")" == incudal-agent-upgrade-flock-v1 ]]
  [[ ! -e "$TEST_CASE/lock-held" ]]
  assert_no_staging
  printf 'PASS R088 custom paths, complete companion/registration/unit and token/probe order (%s fixture)\n' "$arch"
done
new_case new-openrc; export INCUDAL_INIT_SYSTEM=openrc
if ! run_installer; then tail -n 40 "$TEST_CASE/output"; exit 1; fi
[[ -s "$INCUDAL_AGENT_SUPERVISOR_BIN" && -s "$INCUDAL_AGENT_SUPERVISOR_REGISTRATION" && ! -e "$INCUDAL_AGENT_SUPERVISOR_SERVICE_FILE" ]]
grep -Fq 'supervisor="supervise-daemon"' "$INCUDAL_SERVICE_FILE"
assert_no_staging
printf 'PASS OpenRC installs the fixed helper without a linked supervisor service\n'

for failure in injected-config duplicate-config plaintext-panel; do
  new_case "security-$failure"
  if [[ "$failure" == injected-config ]]; then printf 'touch "$TEST_CASE/injection-executed"\n' >> "$TEST_CASE/install-config"
  elif [[ "$failure" == duplicate-config ]]; then printf "INCUDAL_AGENT_ID='duplicate'\n" >> "$TEST_CASE/install-config"
  else export INCUDAL_PANEL_URL='http://agent-installer.invalid'; fi
  if run_installer; then echo 'Installer accepted insecure credential input' >&2; exit 1; fi
  [[ ! -e "$TEST_CASE/injection-executed" && ! -e "$INCUDAL_AGENT_BIN" && ! -e "$INCUDAL_AGENT_SUPERVISOR_BIN" ]]
  if grep -q '^service ' "$TEST_CASE/events"; then echo 'Rejected credentials changed the Agent service' >&2; exit 1; fi
  assert_no_staging
  printf 'PASS Agent installer rejects %s without execution or Agent service changes\n' "$failure"
done
fi

for failure in parent download checksum signature smoke missing-supervisor supervisor-download supervisor-checksum supervisor-signature supervisor-architecture supervisor-transport supervisor-elf supervisor-probe supervisor-probe-identity owner lock-busy empty-lock invalid-lock live-legacy-lock active-transaction state-permissions supervisor-busy; do
  case "$failure" in
    parent|download|checksum|signature|smoke) group=original ;;
    missing-supervisor|supervisor-download|supervisor-checksum|supervisor-signature|supervisor-architecture|supervisor-transport|supervisor-elf|supervisor-probe|supervisor-probe-identity) group=companion ;;
    *) group=locking ;;
  esac
  subgroup="$group"
  case "$group:$failure" in
    companion:missing-supervisor|companion:supervisor-download|companion:supervisor-checksum|companion:supervisor-signature) subgroup=companion-packages ;;
    companion:*) subgroup=companion-probe ;;
    locking:owner|locking:lock-busy|locking:empty-lock|locking:invalid-lock|locking:live-legacy-lock) subgroup=locking-owner ;;
    locking:*) subgroup=locking-state ;;
  esac
  group_enabled "$group" || group_enabled "$subgroup" || continue
  new_case "old-install-$failure"; seed_old_installation; seed_old_supervisor
  export TEST_FAILURE="$failure"
  case "$failure" in
    parent) printf 'blocked parent\n' > "$TEST_CASE/blocked"; export INCUDAL_SERVICE_FILE="$TEST_CASE/blocked/service" ;;
    checksum) printf 'corrupt-download\n' >> "$TEST_CASE/candidate" ;;
    supervisor-checksum) printf 'corrupt-download\n' >> "$TEST_CASE/supervisor-amd64" ;;
    missing-supervisor|supervisor-architecture|supervisor-transport) change_manifest "$failure" ;;
    supervisor-elf) printf 'not ELF\n' > "$TEST_CASE/supervisor-amd64"; change_manifest "$failure" ;;
    empty-lock|invalid-lock|live-legacy-lock)
      mkdir -p "$(dirname "$INCUDAL_AGENT_UPGRADE_LOCK_FILE")"
      : > "$INCUDAL_AGENT_UPGRADE_LOCK_FILE"
      if [[ "$failure" == invalid-lock ]]; then printf 'not-a-pid\n' > "$INCUDAL_AGENT_UPGRADE_LOCK_FILE"; fi
      if [[ "$failure" == live-legacy-lock ]]; then printf '%s\n' "$$" > "$INCUDAL_AGENT_UPGRADE_LOCK_FILE"; fi
      cp "$INCUDAL_AGENT_UPGRADE_LOCK_FILE" "$TEST_CASE/original-lock" ;;
    active-transaction|state-permissions)
      mkdir -p "$INCUDAL_AGENT_UPGRADE_STATE_DIR"
      if [[ "$TEST_WINDOWS" != 1 ]]; then chmod 0700 "$INCUDAL_AGENT_UPGRADE_STATE_DIR"; fi
      if [[ "$failure" == active-transaction ]]; then printf '{"original":"active-transaction"}\n' > "$INCUDAL_AGENT_UPGRADE_STATE_DIR/active.json"; fi ;;
  esac
  if run_installer; then echo "Expected $failure failure" >&2; exit 1; fi
  assert_old_preserved
  cmp "$TEST_CASE/old-supervisor" "$INCUDAL_AGENT_SUPERVISOR_BIN"
  cmp "$TEST_CASE/old-registration" "$INCUDAL_AGENT_SUPERVISOR_REGISTRATION"
  cmp "$TEST_CASE/old-supervisor-service" "$INCUDAL_AGENT_SUPERVISOR_SERVICE_FILE"
  if grep -q '^service ' "$TEST_CASE/events"; then echo 'Old Agent service changed before successful staged smoke' >&2; exit 1; fi
  if [[ "$failure" != smoke ]] && grep -q '^token$' "$TEST_CASE/events"; then echo 'Token consumed before helper validation/readiness succeeded' >&2; exit 1; fi
  if [[ -e "$TEST_CASE/original-lock" ]]; then cmp "$TEST_CASE/original-lock" "$INCUDAL_AGENT_UPGRADE_LOCK_FILE"; fi
  assert_no_staging
  printf 'PASS R089 %s preserves original binary/config/credentials/service/helper; unsafe preparation consumes no token\n' "$failure"
done

if group_enabled rollback; then
for manager in systemd openrc; do
  for failure in restart post-active post-enabled; do
    new_case "rollback-$manager-$failure"; seed_old_installation; seed_old_supervisor
    export INCUDAL_INIT_SYSTEM="$manager" TEST_FAILURE="$failure"
    if run_installer; then echo 'Expected failed new Agent activation' >&2; exit 1; fi
    assert_old_preserved
    cmp "$TEST_CASE/old-supervisor" "$INCUDAL_AGENT_SUPERVISOR_BIN"
    cmp "$TEST_CASE/old-registration" "$INCUDAL_AGENT_SUPERVISOR_REGISTRATION"
    cmp "$TEST_CASE/old-supervisor-service" "$INCUDAL_AGENT_SUPERVISOR_SERVICE_FILE"
    grep -Fq 'rolling back' "$TEST_CASE/output"
    assert_no_staging
    printf 'PASS %s/%s foreground rollback restores original Agent and companion files plus prior runtime state\n' "$manager" "$failure"
  done
done
new_case concurrent-config; seed_old_installation; export TEST_FAILURE=concurrent-config
if run_installer; then echo 'Concurrent config overwrite accepted' >&2; exit 1; fi
cmp "$TEST_CASE/old-bin" "$INCUDAL_AGENT_BIN"
grep -Fq 'newer independent config' "$INCUDAL_CONFIG_FILE"
if grep -q '^service ' "$TEST_CASE/events"; then echo 'Concurrent config change modified the Agent service' >&2; exit 1; fi
assert_no_staging
printf 'PASS concurrent config identity change is preserved without stale replacement\n'
fi

if group_enabled dry; then
for manager in systemd openrc; do
  for identity in token static; do
    new_case "dry-$manager-$identity"
    export INCUDAL_INIT_SYSTEM="$manager" INCUDAL_AGENT_DRY_RUN=1
    if [[ "$identity" == static ]]; then unset INCUDAL_AGENT_INSTALL_TOKEN; export INCUDAL_AGENT_ID='agt_fixture_only' INCUDAL_AGENT_SECRET='ias_fixture_only_not_a_real_credential'; fi
    if ! run_installer; then tail -n 40 "$TEST_CASE/output"; exit 1; fi
    if grep -Eq 'ait_fixture_only_not_a_real_credential|ias_fixture_only_not_a_real_credential|ias_from_install_token' "$TEST_CASE/output"; then echo 'Dry run disclosed fixture credentials' >&2; exit 1; fi
    grep -Fq '<redacted>' "$TEST_CASE/output"
    if [[ "$identity" == token ]]; then grep -Fq '<redacted-install-token>' "$TEST_CASE/output"; fi
    [[ ! -e "$TEST_CASE/custom" && ! -s "$TEST_CASE/events" ]]
    printf 'PASS R090 dry-run %s/%s redaction and zero installed/downloaded files or service calls\n' "$manager" "$identity"
  done
done
fi
if group_enabled supervisor-only; then
  for manager in systemd openrc; do
    for state in fresh existing-agent; do
      new_case "only-$manager-$state"
      if [[ "$state" == existing-agent ]]; then seed_old_installation; fi
      export INCUDAL_AGENT_SUPERVISOR_ONLY=1 INCUDAL_INIT_SYSTEM="$manager"
      mkdir -p "$(dirname "$INCUDAL_AGENT_UPGRADE_LOCK_FILE")"
      : > "$INCUDAL_AGENT_UPGRADE_LOCK_FILE"
      cp "$INCUDAL_AGENT_UPGRADE_LOCK_FILE" "$TEST_CASE/original-upgrade-lock"
      ORIGINAL_TEST_LOCK_IDENTITY="$(command stat -c '%d:%i:%s' "$INCUDAL_AGENT_UPGRADE_LOCK_FILE")"
      if ! run_installer; then tail -n 40 "$TEST_CASE/output"; exit 1; fi
      if [[ "$state" == existing-agent ]]; then assert_old_preserved
      else [[ ! -e "$INCUDAL_AGENT_BIN" && ! -e "$INCUDAL_CONFIG_FILE" && ! -e "$INCUDAL_SERVICE_FILE" ]]; fi
      [[ "$(head -n1 "$INCUDAL_AGENT_SUPERVISOR_INSTALL_LOCK_FILE")" == incudal-agent-supervisor-install-flock-v1 ]]
      assert_only_boundaries
      printf 'PASS supervisor-only %s/%s: fixed helper ready, zero token/Agent calls, original empty upgrade inode unchanged\n' "$manager" "$state"
    done
  done
  new_case only-trusted-refresh; seed_old_installation; seed_trusted_supervisor
  export INCUDAL_AGENT_SUPERVISOR_ONLY=1
  if ! run_installer; then tail -n 40 "$TEST_CASE/output"; exit 1; fi
  assert_old_preserved; assert_only_boundaries
  if ! run_installer; then tail -n 40 "$TEST_CASE/output"; exit 1; fi
  assert_old_preserved; assert_only_boundaries
  printf 'PASS supervisor-only authentic existing helper refresh and identical reinstall preserve Agent credentials/runtime\n'
fi

if group_enabled supervisor-only-identity; then
  for failure in active-transaction supervisor-busy supervisor-unknown helper-process install-lock-busy empty-install-lock invalid-install-lock partial-helper registered-hash registered-signature registered-extra registered-unit; do
    new_case "only-identity-$failure"; seed_old_installation; seed_trusted_supervisor
    export INCUDAL_AGENT_SUPERVISOR_ONLY=1 TEST_FAILURE="$failure"
    mkdir -p "$INCUDAL_AGENT_UPGRADE_STATE_DIR"
    if [[ "$TEST_WINDOWS" != 1 ]]; then chmod 0700 "$INCUDAL_AGENT_UPGRADE_STATE_DIR"; fi
    case "$failure" in
      active-transaction) printf '{"original":"active"}\n' > "$INCUDAL_AGENT_UPGRADE_STATE_DIR/active.json" ;;
      helper-process) export INCUDAL_INIT_SYSTEM=openrc ;;
      empty-install-lock|invalid-install-lock)
        : > "$INCUDAL_AGENT_SUPERVISOR_INSTALL_LOCK_FILE"
        if [[ "$failure" == invalid-install-lock ]]; then printf 'unknown owner\n' > "$INCUDAL_AGENT_SUPERVISOR_INSTALL_LOCK_FILE"; fi
        cp "$INCUDAL_AGENT_SUPERVISOR_INSTALL_LOCK_FILE" "$TEST_CASE/original-install-lock" ;;
      partial-helper) rm -f "$INCUDAL_AGENT_SUPERVISOR_REGISTRATION" "$TEST_CASE/old-registration" ;;
      registered-hash) printf 'changed old helper\n' >> "$INCUDAL_AGENT_SUPERVISOR_BIN"; cp "$INCUDAL_AGENT_SUPERVISOR_BIN" "$TEST_CASE/old-supervisor" ;;
      registered-extra) printf '{"protocol":"payincus/agent-upgrade-supervisor/v1","unknown":"do-not-adopt"}\n' > "$INCUDAL_AGENT_SUPERVISOR_REGISTRATION"; cp "$INCUDAL_AGENT_SUPERVISOR_REGISTRATION" "$TEST_CASE/old-registration" ;;
      registered-unit) printf 'ExecStartPost=/untrusted\n' >> "$INCUDAL_AGENT_SUPERVISOR_SERVICE_FILE"; cp "$INCUDAL_AGENT_SUPERVISOR_SERVICE_FILE" "$TEST_CASE/old-supervisor-service" ;;
    esac
    if run_installer; then echo "Supervisor-only accepted $failure" >&2; exit 1; fi
    assert_old_preserved
    cmp "$TEST_CASE/old-supervisor" "$INCUDAL_AGENT_SUPERVISOR_BIN"
    if [[ "$failure" == partial-helper ]]; then [[ ! -e "$INCUDAL_AGENT_SUPERVISOR_REGISTRATION" ]]; else cmp "$TEST_CASE/old-registration" "$INCUDAL_AGENT_SUPERVISOR_REGISTRATION"; fi
    cmp "$TEST_CASE/old-supervisor-service" "$INCUDAL_AGENT_SUPERVISOR_SERVICE_FILE"
    if [[ -e "$TEST_CASE/original-install-lock" ]]; then cmp "$TEST_CASE/original-install-lock" "$INCUDAL_AGENT_SUPERVISOR_INSTALL_LOCK_FILE"; fi
    assert_only_boundaries
    printf 'PASS supervisor-only %s refuses active/busy/unknown identity without token or Agent mutation\n' "$failure"
  done
fi

if group_enabled supervisor-only-failures; then
  for failure in missing-supervisor supervisor-download supervisor-checksum supervisor-signature supervisor-probe supervisor-probe-identity supervisor-unit only-concurrent-config; do
    new_case "only-failure-$failure"; seed_old_installation
    export INCUDAL_AGENT_SUPERVISOR_ONLY=1 TEST_FAILURE="$failure"
    case "$failure" in
      missing-supervisor) change_manifest missing-supervisor ;;
      supervisor-checksum) printf 'changed incoming bytes\n' >> "$TEST_CASE/supervisor-amd64" ;;
      supervisor-probe|supervisor-probe-identity|supervisor-unit|only-concurrent-config) seed_trusted_supervisor ;;
    esac
    if run_installer; then echo "Expected supervisor-only $failure failure" >&2; exit 1; fi
    if [[ "$failure" == only-concurrent-config ]]; then
      cmp "$TEST_CASE/old-bin" "$INCUDAL_AGENT_BIN"; cmp "$TEST_CASE/old-service" "$INCUDAL_SERVICE_FILE"
      grep -Fq 'newer independently changed config' "$INCUDAL_CONFIG_FILE"
    else assert_old_preserved; fi
    if [[ -e "$TEST_CASE/old-supervisor" ]]; then
      cmp "$TEST_CASE/old-supervisor" "$INCUDAL_AGENT_SUPERVISOR_BIN"
      cmp "$TEST_CASE/old-registration" "$INCUDAL_AGENT_SUPERVISOR_REGISTRATION"
      cmp "$TEST_CASE/old-supervisor-service" "$INCUDAL_AGENT_SUPERVISOR_SERVICE_FILE"
    else [[ ! -e "$INCUDAL_AGENT_SUPERVISOR_BIN" && ! -e "$INCUDAL_AGENT_SUPERVISOR_REGISTRATION" && ! -e "$INCUDAL_AGENT_SUPERVISOR_SERVICE_FILE" ]]; fi
    assert_only_boundaries
    printf 'PASS supervisor-only %s preserves original Agent and rolls back only its own companion files\n' "$failure"
  done
fi

if group_enabled shared-lock; then
  for manager in systemd openrc; do
    new_case "shared-lock-$manager"; export INCUDAL_INIT_SYSTEM="$manager"
    if ! run_installer; then tail -n 40 "$TEST_CASE/output"; exit 1; fi
    [[ "$(head -n1 "$INCUDAL_AGENT_UPGRADE_LOCK_FILE")" == incudal-agent-upgrade-flock-v1 ]]
    [[ "$(head -n1 "$INCUDAL_AGENT_SUPERVISOR_INSTALL_LOCK_FILE")" == incudal-agent-supervisor-install-flock-v1 ]]
    [[ "$(grep '^lock held fd=' "$TEST_CASE/events" | tr '\n' ' ')" == 'lock held fd=9 lock held fd=8 ' ]]
    [[ ! -e "$TEST_CASE/lock-held" ]]
    assert_no_staging
    printf 'PASS ordinary %s install keeps upgrade->install lock order and neither FD reaches service/probe/smoke children\n' "$manager"
  done
fi
printf 'PASS product installer group %s: %s isolated cases; root ownership, flock, publisher execution, helper probe and service/network are explicit fixtures\n' "$TEST_GROUP" "$CASE_COUNT"
