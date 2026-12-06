#!/usr/bin/env bash
set -euo pipefail
umask 077

SERVICE_NAME="incudal-agent"
SUPERVISOR_PROTOCOL="payincus/agent-upgrade-supervisor/v1"
SUPERVISOR_SERVICE_NAME="incudal-agent-upgrade-supervisor"
CONFIG_DIR="${INCUDAL_CONFIG_DIR:-/etc/incudal-agent}"
CONFIG_FILE="${INCUDAL_CONFIG_FILE:-${CONFIG_DIR}/config.yaml}"
INSTALL_DIR="${INCUDAL_INSTALL_DIR:-/usr/local/bin}"
BIN_PATH="${INCUDAL_AGENT_BIN:-${INSTALL_DIR}/incudal-agent}"
# Explicit path overrides are retained for isolated installer fixtures. The Go
# runtime trusts only its compiled fixed production paths, never these env vars.
SUPERVISOR_BIN="${INCUDAL_AGENT_SUPERVISOR_BIN:-/usr/local/libexec/incudal-agent-upgrade-supervisor}"
SUPERVISOR_REGISTRATION="${INCUDAL_AGENT_SUPERVISOR_REGISTRATION:-${CONFIG_DIR}/upgrade-supervisor.json}"
SUPERVISOR_STATE_DIR="${INCUDAL_AGENT_UPGRADE_STATE_DIR:-/var/lib/incudal-agent/upgrade}"
SUPERVISOR_ONLY="${INCUDAL_AGENT_SUPERVISOR_ONLY:-0}"
SUPERVISOR_INSTALL_LOCK_FILE="${INCUDAL_AGENT_SUPERVISOR_INSTALL_LOCK_FILE:-${SUPERVISOR_STATE_DIR}/supervisor-install.lock}"
SUPERVISOR_SERVICE_FILE="${INCUDAL_AGENT_SUPERVISOR_SERVICE_FILE:-/etc/systemd/system/${SUPERVISOR_SERVICE_NAME}.service}"
UPGRADE_LOCK_FILE="${INCUDAL_AGENT_UPGRADE_LOCK_FILE:-/run/incudal-agent-upgrade.lock}"
if [ -z "${INCUDAL_AGENT_UPGRADE_LOCK_FILE:-}" ] && [ ! -d /run ]; then UPGRADE_LOCK_FILE="/tmp/incudal-agent-upgrade.lock"; fi
INIT_SYSTEM="${INCUDAL_INIT_SYSTEM:-}"
if [ -z "$INIT_SYSTEM" ]; then
  INIT_SYSTEM=systemd
  if command -v rc-service >/dev/null 2>&1 && ! command -v systemctl >/dev/null 2>&1; then INIT_SYSTEM=openrc; fi
fi
case "$INIT_SYSTEM" in
  systemd) SERVICE_FILE="${INCUDAL_SERVICE_FILE:-/etc/systemd/system/${SERVICE_NAME}.service}" ;;
  openrc) SERVICE_FILE="${INCUDAL_SERVICE_FILE:-/etc/init.d/${SERVICE_NAME}}" ;;
  *) echo 'unsupported service manager' >&2; exit 1 ;;
esac
HEARTBEAT_INTERVAL="${INCUDAL_HEARTBEAT_INTERVAL_SECONDS:-60}"
REQUEST_TIMEOUT="${INCUDAL_REQUEST_TIMEOUT_SECONDS:-10}"
DRY_RUN="${INCUDAL_AGENT_DRY_RUN:-0}"
INSTALL_CONFIG_PATH=""

# Public production management and credentials must never cross plain HTTP.
# file:// is reserved for the explicitly supplied local binary below.
require_https_url() {
  [[ "$1" =~ ^https://[^/@[:space:]]+(/[^[:space:]]*)?$ ]] || fail 'Agent management/download URL must use HTTPS without credentials'
}

fail() {
  echo "error: $*" >&2
  exit 1
}

normalize_heartbeat_interval() {
  local value="${1:-60}"
  if [[ "${value}" =~ ^[0-9]+$ ]] && [ "${value}" -ge 30 ] && [ "${value}" -le 3600 ]; then
    echo "${value}"
  else
    echo "60"
  fi
}

need_env() {
  local name="$1"
  if [ -z "${!name:-}" ]; then
    fail "${name} is required"
  fi
}

detect_os() {
  case "$(uname -s)" in
    Linux) echo "linux" ;;
    *) fail "unsupported OS: $(uname -s)" ;;
  esac
}

detect_arch() {
  case "$(uname -m)" in
    x86_64|amd64) echo "amd64" ;;
    aarch64|arm64) echo "arm64" ;;
    *) fail "unsupported architecture: $(uname -m)" ;;
  esac
}

run() {
  if [ "${DRY_RUN}" = "1" ]; then
    printf '+'
    printf ' %q' "$@"
    printf '\n'
    return 0
  fi
  "$@"
}

write_file() {
  local path="$1"
  local mode="$2"
  local owner="$3"
  local tmp

  if [ "${DRY_RUN}" = "1" ]; then
    echo "+ write ${path} mode=${mode} owner=${owner}"
    if [ "${path}" = "${CONFIG_FILE}" ] || [ "${path}" = "${STAGED_CONFIG:-}" ]; then
      sed -E 's/^([[:space:]]*agent_secret:).*/\1 "<redacted>"/; s/^/| /'
    else
      sed 's/^/| /'
    fi
    return 0
  fi

  tmp="$(mktemp)"
  cat > "${tmp}"
  if [ ! -d "$(dirname "${path}")" ]; then install -d -m 0755 "$(dirname "${path}")"; fi
  install -m "${mode}" -o "${owner%%:*}" -g "${owner##*:}" "${tmp}" "${path}"
  rm -f "${tmp}"
}

download_binary_once() {
  local binary_url="$1"
  local target="$2"
  local expected_sha256="${3:-}"
  local binary_path="${binary_url%%\?*}"
  binary_path="${binary_path%%#*}"

  if [ "${DRY_RUN}" = "1" ]; then
    echo "+ download ${binary_url} -> ${target}"
    if [ -n "${expected_sha256}" ]; then
      echo "+ verify sha256 ${expected_sha256} ${target}.download"
    fi
    return 0
  fi

  install -d -m 0755 "$(dirname "${target}")"
  if [[ "${binary_url}" == file://* ]]; then
    install -m 0644 "${binary_url#file://}" "${target}.download" || return 1
  else
    require_https_url "$binary_url"
    command -v curl >/dev/null 2>&1 || fail "curl is required"
    curl --proto '=https' --proto-redir '=https' -fsSL --connect-timeout 15 --max-time 300 "${binary_url}" -o "${target}.download" || {
      rm -f "${target}.download"
      return 1
    }
  fi

  if [ -n "${expected_sha256}" ]; then
    verify_sha256 "${target}.download" "${expected_sha256}" || {
      rm -f "${target}.download"
      return 1
    }
  fi

  if [[ "${binary_path}" == *.gz ]]; then
    command -v gzip >/dev/null 2>&1 || {
      rm -f "${target}.download"
      return 1
    }
    gzip -dc "${target}.download" > "${target}.tmp" || {
      rm -f "${target}.download" "${target}.tmp"
      return 1
    }
    rm -f "${target}.download"
  else
    mv "${target}.download" "${target}.tmp"
  fi
  install -m 0755 "${target}.tmp" "${target}"
  rm -f "${target}.tmp"
}

download_binary() {
  local binary_url="$1"
  local target="$2"
  local fallback_url="${3:-}"
  local expected_sha256="${4:-}"

  if download_binary_once "${binary_url}" "${target}" "${expected_sha256}"; then
    return 0
  fi

  if [ -n "${fallback_url}" ]; then
    echo "warning: failed to download ${binary_url}, fallback to ${fallback_url}" >&2
    download_binary_once "${fallback_url}" "${target}" "${expected_sha256}"
    return $?
  fi

  return 1
}

append_query_param() {
  local url="$1"
  local key="$2"
  local value="$3"

  if [[ "${url}" == *\?* ]]; then
    echo "${url}&${key}=${value}"
  else
    echo "${url}?${key}=${value}"
  fi
}

sha256_file() {
  local path="$1"

  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "${path}" | awk '{print $1}'
    return 0
  fi

  if command -v shasum >/dev/null 2>&1; then
    shasum -a 256 "${path}" | awk '{print $1}'
    return 0
  fi

  fail "sha256sum or shasum is required"
}

verify_sha256() {
  local path="$1"
  local expected="$2"
  local actual

  actual="$(sha256_file "${path}")"
  if [ "${actual}" != "${expected}" ]; then
    echo "warning: sha256 mismatch for ${path}: expected=${expected} actual=${actual}" >&2
    return 1
  fi
}

verify_publisher_signature() {
  [[ "$DRY_RUN" == 1 ]] && return 0
  [[ "$BINARY_VERSION" =~ ^v?[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$ && "$BINARY_SIGNATURE" =~ ^[A-Za-z0-9+/]{86}==$ ]] || fail 'Agent publisher signature metadata is missing or invalid'
  command -v openssl >/dev/null 2>&1 || fail 'openssl is required to verify the Agent publisher'
  local work
  work=$(mktemp -d)
  # Fixed independent Ed25519 publisher. Never read the key from metadata.
  printf '\x30\x2a\x30\x05\x06\x03\x2b\x65\x70\x03\x21\x00' > "$work/public.der"
  printf '%s' 'y6C9aLon6OtgHPp5KPVDpxoNha95YptW03o4Dp2djQA=' | openssl base64 -d -A >> "$work/public.der"
  printf '%s' "$BINARY_SIGNATURE" | openssl base64 -d -A > "$work/signature"
  printf 'payincus/agent-package/v1\n%s\nlinux-%s\n%s' "${BINARY_VERSION#v}" "$ARCH" "$(sha256_file "$STAGED_BIN")" > "$work/message"
  if ! openssl pkeyutl -verify -pubin -keyform DER -rawin -inkey "$work/public.der" -sigfile "$work/signature" -in "$work/message" >/dev/null 2>&1; then
    rm -rf -- "$work"; fail 'Agent publisher signature verification failed'
  fi
  rm -rf -- "$work"
}

verify_supervisor_elf() {
  local header machine
  header="$(od -An -v -tx1 -N20 "$1" | tr -d '[:space:]')"
  machine=3e00; [ "$ARCH" != arm64 ] || machine=b700
  [[ "$header" == 7f454c46020101* && "${header:32:4}" =~ ^(0200|0300)$ && "${header:36:4}" == "$machine" ]] || fail 'Upgrade supervisor must be a raw Linux ELF for this architecture'
}

verify_supervisor_publisher_signature() {
  [[ "$DRY_RUN" == 1 ]] && return 0
  local binary="${1:-$STAGED_SUPERVISOR}" version="${2:-$BINARY_VERSION}" signature="${3:-$SUPERVISOR_SIGNATURE}" digest="${4:-$SUPERVISOR_EXPECTED_SHA256}"
  [[ "$version" =~ ^v?[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$ && "$signature" =~ ^[A-Za-z0-9+/]{86}==$ && "$digest" =~ ^[a-f0-9]{64}$ ]] || fail 'Upgrade supervisor publisher metadata is missing or invalid'
  verify_supervisor_elf "$binary"
  verify_sha256 "$binary" "$digest" || fail 'Upgrade supervisor raw ELF checksum mismatch'
  local work
  work=$(mktemp -d)
  # This independent publisher pin is not supplied by the candidate or manifest.
  printf '\x30\x2a\x30\x05\x06\x03\x2b\x65\x70\x03\x21\x00' > "$work/public.der"
  printf '%s' 'y6C9aLon6OtgHPp5KPVDpxoNha95YptW03o4Dp2djQA=' | openssl base64 -d -A >> "$work/public.der"
  printf '%s' "$signature" | openssl base64 -d -A > "$work/signature"
  printf 'payincus/agent-upgrade-supervisor/v1\n%s\nlinux-%s\n%s' "${version#v}" "$ARCH" "$digest" > "$work/message"
  if ! openssl pkeyutl -verify -pubin -keyform DER -rawin -inkey "$work/public.der" -sigfile "$work/signature" -in "$work/message" >/dev/null 2>&1; then
    rm -rf -- "$work"; fail 'Upgrade supervisor publisher signature verification failed'
  fi
  rm -rf -- "$work"
}

download_manifest() {
  local manifest_url="$1"
  local target="$2"

  if [ "${DRY_RUN}" = "1" ]; then
    echo "+ download ${manifest_url} -> ${target}"
    return 0
  fi

  command -v curl >/dev/null 2>&1 || fail "curl is required"
  require_https_url "$manifest_url"
  curl --proto '=https' --proto-redir '=https' -fsSL --connect-timeout 15 --max-time 60 --max-filesize 65536 "${manifest_url}" -o "${target}"
}

manifest_value() {
  local manifest_path="$1"
  local platform="$2"
  local key="$3"
  local compact

  compact="$(tr -d '\n\r' < "${manifest_path}")"
  printf '%s\n' "${compact}" | sed -nE \
    "s/.*\"${platform}\"[[:space:]]*:[[:space:]]*\\{[^}]*\"${key}\"[[:space:]]*:[[:space:]]*\"?([^\",}]+)\"?.*/\\1/p" | head -n1
}

validate_binary_name() {
  local name="$1"
  local os="$2"
  local arch="$3"

  case "${name}" in
    "incudal-agent-${os}-${arch}"|"incudal-agent-${os}-${arch}.gz")
      return 0
      ;;
    *)
      fail "manifest binary name is invalid for ${os}-${arch}: ${name}"
      ;;
  esac
}

install_binary_atomically() {
  local source="$1"
  local target="$2"
  local next="${target}.new"

  if [ "${DRY_RUN}" = "1" ]; then
    echo "+ install ${source} -> ${target} (atomic replace)"
    return 0
  fi

  [ ! -e "$next" ] && [ ! -L "$next" ] || fail 'Atomic installation stage already exists'
  ATOMIC_NEXT_FILES+=("$next")
  install -m 0755 -o root -g root "${source}" "${next}" || return 1
  mv -f "${next}" "${target}"
}

agent_service() {
  local action="$1"
  if [ "$INIT_SYSTEM" = openrc ]; then
    case "$action" in
      daemon-reload) return 0 ;;
      enable) rc-update add "$SERVICE_NAME" default ;;
      disable) rc-update del "$SERVICE_NAME" default ;;
      is-enabled) [ -e "/etc/runlevels/default/$SERVICE_NAME" ] ;;
      is-active|status) rc-service "$SERVICE_NAME" status ;;
      restart)
        if rc-service "$SERVICE_NAME" status >/dev/null 2>&1; then rc-service "$SERVICE_NAME" restart
        else rc-service "$SERVICE_NAME" start; fi ;;
      stop) rc-service "$SERVICE_NAME" stop ;;
      *) return 1 ;;
    esac
  else
    case "$action" in
      daemon-reload) systemctl daemon-reload ;;
      is-active|is-enabled) systemctl "$action" --quiet "$SERVICE_NAME" ;;
      status) systemctl status "$SERVICE_NAME" --no-pager --lines=20 ;;
      *) systemctl "$action" "$SERVICE_NAME" ;;
    esac
  fi
} 8>&- 9>&-
# Keep the installer's flock open in its caller, but never let an OpenRC
# supervise-daemon/Agent child inherit it and retain the lock after a crash.

preflight_target_parent() {
  local path="$1" readonly="${2:-0}"
  local parent
  parent="$(dirname "${path}")"

  if [ "${DRY_RUN}" = "1" ]; then
    echo "+ preflight writable directory ${parent}"
    return 0
  fi

  [[ "$path" == /* && "$path" != */ && "$path" != *$'\n'* && "$path" != *$'\r'* && "$path" != *//* && "${path##*/}" != . && "${path##*/}" != .. ]] || fail 'Installation paths must be clean absolute paths'
  local current=/ part uid gid mode
  local -a parts
  IFS='/' read -r -a parts <<< "${parent#/}"
  for part in "${parts[@]}"; do
    [ -z "$part" ] && continue
    [[ "$part" != . && "$part" != .. ]] || fail 'Installation paths must be clean absolute paths'
    current="${current%/}/$part"
    [ ! -L "$current" ] || fail 'Installation parent must not be a symlink'
    if [ ! -e "$current" ]; then
      [ "$readonly" != 1 ] || fail 'Existing Agent snapshot parent is unavailable'
      install -d -m 0755 -o root -g root "$current"
    fi
    [ -d "$current" ] || fail "target directory is not writable: ${parent}"
    IFS=: read -r uid gid mode <<< "$(stat -c '%u:%g:%a' -- "$current")"
    # A root-owned sticky /tmp ancestor is allowed; actual target parents must
    # remain protected. No symlink, foreign owner or ordinary writable parent.
    [[ "$uid" == 0 && "$gid" == 0 && "$mode" =~ ^[0-7]{3,4}$ ]] || fail 'Installation parent ownership is unsafe'
    (( (8#$mode & 0022) == 0 || (8#$mode & 01000) != 0 )) || fail 'Installation parent permissions are unsafe'
    if [ "$current" == "$parent" ]; then (( (8#$mode & 0022) == 0 )) || fail 'Installation target parent is writable by other users'; fi
  done
  [ -d "${parent}" ] && [ -w "${parent}" ] || fail "target directory is not writable: ${parent}"
}

verify_existing_file() {
  local path="$1" expected_mode="${2:-}" uid gid mode links
  if [ ! -e "$path" ] && [ ! -L "$path" ]; then return 0; fi
  [ -f "$path" ] && [ ! -L "$path" ] || fail 'Installation target must be a regular non-link file'
  IFS=: read -r uid gid mode links <<< "$(stat -c '%u:%g:%a:%h' -- "$path")"
  [[ "$uid" == 0 && "$gid" == 0 && "$links" == 1 && "$mode" =~ ^[0-7]{3,4}$ ]] || fail 'Installation target ownership or link count is unsafe'
  (( (8#$mode & 0022) == 0 && (8#$mode & 07000) == 0 )) || fail 'Installation target permissions are unsafe'
  [ -z "$expected_mode" ] || [ "$mode" == "$expected_mode" ] || fail 'Installation target must retain its exact private/executable mode'
}

file_identity() {
  if [ ! -e "$1" ] && [ ! -L "$1" ]; then printf 'absent'; return; fi
  printf '%s:%s' "$(stat -c '%d:%i:%u:%g:%a:%h:%s' -- "$1")" "$(sha256_file "$1")"
}

preflight_environment() {
  if [ "${DRY_RUN}" = "1" ]; then
    echo "+ preflight root, service manager, curl, and target directories"
  else
    [ "$(id -u)" -eq 0 ] || fail "must run as root"
    if [ "$INIT_SYSTEM" = openrc ]; then
      command -v rc-service >/dev/null 2>&1 || fail "rc-service is required"
      command -v rc-update >/dev/null 2>&1 || fail "rc-update is required"
      [ -d /run/openrc ] || fail "OpenRC is not running"
    else
      command -v systemctl >/dev/null 2>&1 || fail "systemctl is required"
      [ -d /run/systemd/system ] || fail "systemd is not running"
    fi
    command -v curl >/dev/null 2>&1 || fail "curl is required"
  fi

  preflight_target_parent "${BIN_PATH}"
  preflight_target_parent "${CONFIG_FILE}"
  preflight_target_parent "${SERVICE_FILE}"
  preflight_target_parent "$SUPERVISOR_BIN"
  preflight_target_parent "$SUPERVISOR_REGISTRATION"
  preflight_target_parent "$SUPERVISOR_STATE_DIR"
  preflight_target_parent "$UPGRADE_LOCK_FILE"
  if [ "$INIT_SYSTEM" == systemd ]; then preflight_target_parent "$SUPERVISOR_SERVICE_FILE"; fi
  local -a targets=("$BIN_PATH" "$CONFIG_FILE" "$SERVICE_FILE" "$SUPERVISOR_BIN" "$SUPERVISOR_REGISTRATION" "$UPGRADE_LOCK_FILE")
  [ "$INIT_SYSTEM" != systemd ] || targets+=("$SUPERVISOR_SERVICE_FILE")
  local i j target
  for ((i=0; i<${#targets[@]}; i++)); do
    for ((j=0; j<i; j++)); do
      [[ "${targets[i]}" != "${targets[j]}" && "${targets[i]}" != "${targets[j]}/"* && "${targets[j]}" != "${targets[i]}/"* ]] || fail 'Installation targets must be distinct'
    done
  done
  if [ "$DRY_RUN" != 1 ]; then
    verify_existing_file "$BIN_PATH"
    verify_existing_file "$CONFIG_FILE" 600
    verify_existing_file "$SERVICE_FILE"
    verify_existing_file "$SUPERVISOR_BIN" 755
    verify_existing_file "$SUPERVISOR_REGISTRATION" 600
    [ "$INIT_SYSTEM" != systemd ] || verify_existing_file "$SUPERVISOR_SERVICE_FILE" 644
    for target in "$STAGED_BIN" "$STAGED_CONFIG" "$STAGED_SERVICE" "$BACKUP_BIN" "$BACKUP_CONFIG" "$BACKUP_SERVICE" "$STAGED_SUPERVISOR" "$STAGED_SUPERVISOR_REGISTRATION" "$STAGED_SUPERVISOR_SERVICE" "$BACKUP_SUPERVISOR" "$BACKUP_SUPERVISOR_REGISTRATION" "$BACKUP_SUPERVISOR_SERVICE" "$BIN_PATH.new" "$SUPERVISOR_BIN.new"; do
      [ ! -e "$target" ] && [ ! -L "$target" ] || fail 'Installation stage or backup already exists'
    done
    ORIGINAL_BIN_IDENTITY="$(file_identity "$BIN_PATH")"
    ORIGINAL_CONFIG_IDENTITY="$(file_identity "$CONFIG_FILE")"
    ORIGINAL_SERVICE_IDENTITY="$(file_identity "$SERVICE_FILE")"
  fi
}

ensure_ingress_dependencies() {
  if command -v nft >/dev/null 2>&1 && command -v iptables-restore >/dev/null 2>&1 && command -v ip6tables-restore >/dev/null 2>&1 && command -v flock >/dev/null 2>&1 && command -v timeout >/dev/null 2>&1 && { [ "$INIT_SYSTEM" != openrc ] || command -v setsid >/dev/null 2>&1; }; then return 0; fi
  if [ "${DRY_RUN}" = "1" ]; then
    echo "+ install nftables, iptables, and bounded upgrade locking/session tools"
    return 0
  fi
  if command -v apk >/dev/null 2>&1; then
    apk add --no-cache nftables iptables ip6tables util-linux coreutils
  elif command -v apt-get >/dev/null 2>&1; then
    apt-get update -qq
    DEBIAN_FRONTEND=noninteractive apt-get install -y -qq nftables iptables util-linux coreutils
  else
    fail "nftables and iptables are required; install them with your system package manager"
  fi
  command -v nft >/dev/null 2>&1 || fail "nftables installation failed"
  command -v iptables-restore >/dev/null 2>&1 && command -v ip6tables-restore >/dev/null 2>&1 || fail "iptables installation failed"
  command -v flock >/dev/null 2>&1 && command -v timeout >/dev/null 2>&1 || fail 'flock and timeout are required for safe Agent installation'
  [ "$INIT_SYSTEM" != openrc ] || command -v setsid >/dev/null 2>&1 || fail 'setsid is required for the independent OpenRC upgrade supervisor'
}

preflight_supervisor_only() {
  if [ "$DRY_RUN" != 1 ]; then
    [ "$(id -u)" -eq 0 ] || fail 'must run as root'
    for tool in curl openssl flock timeout; do command -v "$tool" >/dev/null 2>&1 || fail 'Supervisor-only installation requires the existing trusted download/crypto/lock tools'; done
    if [ "$INIT_SYSTEM" == systemd ]; then
      command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ] || fail 'systemd is not running'
    else
      command -v setsid >/dev/null 2>&1 && [ -d /run/openrc ] || fail 'OpenRC independent session support is unavailable'
    fi
  fi
  local target original i j
  local -a files=("$SUPERVISOR_BIN" "$SUPERVISOR_REGISTRATION" "$SUPERVISOR_INSTALL_LOCK_FILE")
  [ "$INIT_SYSTEM" != systemd ] || files+=("$SUPERVISOR_SERVICE_FILE")
  for ((i=0; i<${#files[@]}; i++)); do
    for ((j=0; j<i; j++)); do
      [[ "${files[i]}" != "${files[j]}" && "${files[i]}" != "${files[j]}/"* && "${files[j]}" != "${files[i]}/"* ]] || fail 'Supervisor-only component targets must be distinct'
    done
  done
  local -a targets=("$SUPERVISOR_BIN" "$SUPERVISOR_REGISTRATION" "$SUPERVISOR_STATE_DIR" "$SUPERVISOR_INSTALL_LOCK_FILE")
  [ "$INIT_SYSTEM" != systemd ] || targets+=("$SUPERVISOR_SERVICE_FILE")
  for target in "${targets[@]}"; do
    for original in "$BIN_PATH" "$CONFIG_FILE" "$SERVICE_FILE" "$UPGRADE_LOCK_FILE"; do
      [[ "$target" != "$original" && "$target" != "$original/"* && "$original" != "$target/"* ]] || fail 'Supervisor-only targets must not alias any Agent file or the original upgrade lock'
    done
    preflight_target_parent "$target"
    if [ "$target" == "$SUPERVISOR_STATE_DIR" ]; then ensure_supervisor_state; fi
  done
  if [ "$DRY_RUN" != 1 ]; then
    for original in "$BIN_PATH" "$CONFIG_FILE" "$SERVICE_FILE"; do
      if [ -e "$original" ] || [ -L "$original" ]; then preflight_target_parent "$original" 1; verify_existing_file "$original"; fi
    done
    # Hash/stat only: never parse, print, use or rewrite original credentials.
    ORIGINAL_BIN_IDENTITY="$(file_identity "$BIN_PATH")"
    ORIGINAL_CONFIG_IDENTITY="$(file_identity "$CONFIG_FILE")"
    ORIGINAL_SERVICE_IDENTITY="$(file_identity "$SERVICE_FILE")"
    verify_existing_file "$SUPERVISOR_BIN" 755
    verify_existing_file "$SUPERVISOR_REGISTRATION" 600
    [ "$INIT_SYSTEM" != systemd ] || verify_existing_file "$SUPERVISOR_SERVICE_FILE" 644
    for target in "$STAGED_SUPERVISOR" "$STAGED_SUPERVISOR_REGISTRATION" "$STAGED_SUPERVISOR_SERVICE" "$BACKUP_SUPERVISOR" "$BACKUP_SUPERVISOR_REGISTRATION" "$BACKUP_SUPERVISOR_SERVICE" "$SUPERVISOR_BIN.new"; do
      [ ! -e "$target" ] && [ ! -L "$target" ] || fail 'Supervisor installation stage or backup already exists'
    done
  fi
}

acquire_supervisor_install_lock() {
  local descriptor="${1:-9}" temporary text
  if [ "$DRY_RUN" == 1 ]; then echo '+ hold independent supervisor-install flock without acquiring the original upgrade lock'; return; fi
  local protected
  for protected in "$BIN_PATH" "$CONFIG_FILE" "$SERVICE_FILE" "$UPGRADE_LOCK_FILE" "$SUPERVISOR_BIN" "$SUPERVISOR_REGISTRATION" "$SUPERVISOR_SERVICE_FILE"; do
    [[ "$SUPERVISOR_INSTALL_LOCK_FILE" != "$protected" && "$SUPERVISOR_INSTALL_LOCK_FILE" != "$protected/"* && "$protected" != "$SUPERVISOR_INSTALL_LOCK_FILE/"* ]] || fail 'Independent install lock must not alias another component'
  done
  ensure_supervisor_state
  preflight_target_parent "$SUPERVISOR_INSTALL_LOCK_FILE"
  verify_existing_file "$SUPERVISOR_INSTALL_LOCK_FILE" 600
  if [ ! -e "$SUPERVISOR_INSTALL_LOCK_FILE" ]; then
    temporary="$(mktemp "$(dirname "$SUPERVISOR_INSTALL_LOCK_FILE")/.supervisor-install-lock-XXXXXXXX")"
    printf 'incudal-agent-supervisor-install-flock-v1\ncreator_pid=%s\n' "$$" > "$temporary"
    chmod 0600 "$temporary"
    if ! ln "$temporary" "$SUPERVISOR_INSTALL_LOCK_FILE"; then
      rm -f "$temporary"
      [ -e "$SUPERVISOR_INSTALL_LOCK_FILE" ] || fail 'Cannot publish the independent supervisor install lock'
    else rm -f "$temporary"; fi
  fi
  verify_existing_file "$SUPERVISOR_INSTALL_LOCK_FILE" 600
  [ "$(stat -c '%s' -- "$SUPERVISOR_INSTALL_LOCK_FILE")" -le 4096 ] || fail 'Supervisor install lock metadata is invalid'
  text="$(cat "$SUPERVISOR_INSTALL_LOCK_FILE")"
  [ "$(stat -c '%s' -- "$SUPERVISOR_INSTALL_LOCK_FILE")" == "$(printf '%s\n' "$text" | wc -c | tr -d '[:space:]')" ] || fail 'Supervisor install lock has extra or incomplete marker data'
  [[ "$text" =~ ^incudal-agent-supervisor-install-flock-v1$'\n'creator_pid=([1-9][0-9]*)$ && ${#BASH_REMATCH[1]} -le 10 ]] || fail 'Supervisor install lock must retain its complete independent marker'
  (( BASH_REMATCH[1] <= 2147483647 )) || fail 'Supervisor install lock creator is invalid'
  if [ "$descriptor" == 9 ]; then exec 9<>"$SUPERVISOR_INSTALL_LOCK_FILE"; LOCK_HELD=1
  else exec 8<>"$SUPERVISOR_INSTALL_LOCK_FILE"; INSTALL_LOCK_HELD=1; fi
  flock -n "$descriptor" || fail 'Independent supervisor installation or preparation is already in progress'
}

supervisor_is_idle() {
  [ "$DRY_RUN" != 1 ] || return 0
  [ ! -e "$SUPERVISOR_STATE_DIR/active.json" ] && [ ! -L "$SUPERVISOR_STATE_DIR/active.json" ] || return 1
  if [ "$INIT_SYSTEM" == systemd ]; then
    if systemctl is-active --quiet "$SUPERVISOR_SERVICE_NAME"; then return 1
    else case "$?" in 3|4) ;; *) return 1 ;; esac; fi
  fi
  [ -d /proc ] && [ -e /proc/self/exe ] || return 1
  local process path
  for process in /proc/[0-9]*/exe; do
    [ -e "$process" ] || [ -L "$process" ] || continue
    if [ -e "$SUPERVISOR_BIN" ] && [ "$process" -ef "$SUPERVISOR_BIN" ]; then return 1; fi
    path="$(readlink -- "$process" 2>/dev/null || true)"
    [[ "$path" != "$SUPERVISOR_BIN" && "$path" != "$SUPERVISOR_BIN (deleted)" ]] || return 1
  done
  return 0
}

assert_supervisor_idle() {
  supervisor_is_idle || fail 'Independent supervisor transaction/process is active or its idle state cannot be proven; original state retained'
}

supervisor_service_content() {
  cat <<EOF_SUPERVISOR_SERVICE
[Unit]
Description=Incudal Agent independent upgrade supervisor

[Service]
Type=oneshot
User=root
ExecStart=$SUPERVISOR_BIN --run
Restart=no
TimeoutStartSec=360s
RuntimeMaxSec=360s
ProtectHome=true
StandardOutput=journal
StandardError=journal
EOF_SUPERVISOR_SERVICE
}

verify_registered_supervisor() {
  [ "$DRY_RUN" != 1 ] || return
  local binary_present=0 registration_present=0 service_present=0 parser metadata
  [ ! -e "$SUPERVISOR_BIN" ] || binary_present=1
  [ ! -e "$SUPERVISOR_REGISTRATION" ] || registration_present=1
  if [ "$INIT_SYSTEM" == systemd ] && [ -e "$SUPERVISOR_SERVICE_FILE" ]; then service_present=1; fi
  if [ "$binary_present" == 0 ] && [ "$registration_present" == 0 ] && [ "$service_present" == 0 ]; then return; fi
  [[ "$binary_present" == 1 && "$registration_present" == 1 && ( "$INIT_SYSTEM" != systemd || "$service_present" == 1 ) ]] || fail 'Existing supervisor identity is incomplete; refusing to overwrite it'
  if command -v python3 >/dev/null 2>&1; then parser=python3
  elif command -v python >/dev/null 2>&1; then parser=python
  else fail 'Existing supervisor registration requires a trusted strict JSON parser'; fi
  metadata="$("$parser" -I -B - "$SUPERVISOR_REGISTRATION" "$ARCH" <<'VERIFY_SUPERVISOR_REGISTRATION'
import base64,json,re,sys
try:
    def unique(items):
        result={}
        for key,value in items:
            if key in result: raise ValueError()
            result[key]=value
        return result
    with open(sys.argv[1],'rb') as source: raw=source.read(4097)
    if len(raw)>4096: raise ValueError()
    registered=json.loads(raw.decode('utf-8'),object_pairs_hook=unique)
    if not isinstance(registered,dict) or set(registered)!={'protocol','version','architecture','sha256','signature'}: raise ValueError()
    if not all(isinstance(value,str) for value in registered.values()): raise ValueError()
    if registered['protocol']!='payincus/agent-upgrade-supervisor/v1' or registered['architecture']!=sys.argv[2]: raise ValueError()
    version=registered['version']
    matched=re.fullmatch(r'v?(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(?:-([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?',version)
    if len(version)>128 or not matched or matched[4] and any(re.fullmatch(r'0[0-9]+',part) for part in matched[4].split('.')): raise ValueError()
    if not re.fullmatch(r'[a-f0-9]{64}',registered['sha256']): raise ValueError()
    signature=base64.b64decode(registered['signature'],validate=True)
    if len(signature)!=64 or base64.b64encode(signature).decode()!=registered['signature']: raise ValueError()
    sys.stdout.buffer.write(('\n'.join(registered[key] for key in ('version','sha256','signature'))+'\n').encode('utf-8'))
except Exception:
    print('Existing supervisor registration is invalid',file=sys.stderr)
    sys.exit(1)
VERIFY_SUPERVISOR_REGISTRATION
)" || fail 'Existing supervisor registration cannot be independently verified'
  local -a fields
  readarray -t fields <<< "$metadata"
  [ "${#fields[@]}" == 3 ] || fail 'Existing supervisor registration cannot be independently verified'
  verify_supervisor_publisher_signature "$SUPERVISOR_BIN" "${fields[0]}" "${fields[2]}" "${fields[1]}"
  if [ "$INIT_SYSTEM" == systemd ]; then
    [ "$(cat "$SUPERVISOR_SERVICE_FILE")" == "$(supervisor_service_content)" ] || fail 'Existing supervisor unit differs from the known independent contract'
  fi
  ORIGINAL_SUPERVISOR_IDENTITY="$(file_identity "$SUPERVISOR_BIN")"
  ORIGINAL_SUPERVISOR_REGISTRATION_IDENTITY="$(file_identity "$SUPERVISOR_REGISTRATION")"
  if [ "$INIT_SYSTEM" == systemd ]; then ORIGINAL_SUPERVISOR_SERVICE_IDENTITY="$(file_identity "$SUPERVISOR_SERVICE_FILE")"; fi
}

acquire_install_lock() {
  if [ "$DRY_RUN" == 1 ]; then echo '+ hold fixed upgrade flock through helper/Agent installation'; return; fi
  verify_existing_file "$UPGRADE_LOCK_FILE"
  local lock_tmp first_line lock_pid kill_error
  if [ ! -e "$UPGRADE_LOCK_FILE" ]; then
    # Publish a complete marker before any open. Creating a bare empty flock
    # file would poison the original Go O_EXCL/modern lock compatibility.
    lock_tmp="$(mktemp "$(dirname "$UPGRADE_LOCK_FILE")/.incudal-agent-upgrade-lock-XXXXXXXX")"
    printf 'incudal-agent-upgrade-flock-v1\ncreator_pid=%s\n' "$$" > "$lock_tmp"
    chmod 0600 "$lock_tmp"
    if ! ln "$lock_tmp" "$UPGRADE_LOCK_FILE"; then
      rm -f "$lock_tmp"
      [ -e "$UPGRADE_LOCK_FILE" ] || fail 'Failed to publish the Agent upgrade lock'
    else rm -f "$lock_tmp"; fi
  fi
  verify_existing_file "$UPGRADE_LOCK_FILE"
  [ "$(stat -c '%s' -- "$UPGRADE_LOCK_FILE")" -le 4096 ] || fail 'Agent upgrade lock metadata is invalid'
  exec 9<>"$UPGRADE_LOCK_FILE"
  LOCK_HELD=1
  flock -n 9 || fail 'Agent upgrade is already in progress; existing installation was not changed'
  IFS= read -r first_line <&9 || first_line=''
  if [ "$first_line" != incudal-agent-upgrade-flock-v1 ]; then
    lock_pid="$(cat "$UPGRADE_LOCK_FILE")"
    [[ "$lock_pid" =~ ^[[:space:]]*([1-9][0-9]*)[[:space:]]*$ && ${#BASH_REMATCH[1]} -le 10 ]] || fail 'Legacy Agent upgrade lock owner is invalid; refusing recovery'
    lock_pid="${BASH_REMATCH[1]}"
    (( lock_pid <= 2147483647 )) || fail 'Legacy Agent upgrade lock owner is invalid; refusing recovery'
    if kill_error="$(LC_ALL=C builtin kill -0 "$lock_pid" 2>&1)"; then fail 'Legacy Agent upgrade owner is still running'; fi
    [[ "$kill_error" == *'No such process'* ]] || fail 'Legacy Agent upgrade owner cannot be proven stopped'
    # Keep the legacy inode/text unchanged. Only a proven ESRCH owner can
    # coexist with the modern kernel lock; alive/empty/unverifiable stays shut.
  fi
  [ ! -e "$SUPERVISOR_STATE_DIR/active.json" ] && [ ! -L "$SUPERVISOR_STATE_DIR/active.json" ] || fail 'Independent Agent upgrade transaction is still present; refusing installation'
  if [ "$INIT_SYSTEM" == systemd ] && systemctl is-active --quiet "$SUPERVISOR_SERVICE_NAME"; then fail 'Independent Agent upgrade supervisor is still running'; fi
}

ensure_supervisor_state() {
  if [ "$DRY_RUN" == 1 ]; then echo "+ private upgrade state $SUPERVISOR_STATE_DIR mode=0700 owner=root:root"; return; fi
  local uid gid mode
  [ ! -L "$SUPERVISOR_STATE_DIR" ] || fail 'Upgrade state must not be a symlink'
  if [ ! -e "$SUPERVISOR_STATE_DIR" ]; then install -d -m 0700 -o root -g root "$SUPERVISOR_STATE_DIR"; fi
  [ -d "$SUPERVISOR_STATE_DIR" ] || fail 'Upgrade state must be a private directory'
  IFS=: read -r uid gid mode <<< "$(stat -c '%u:%g:%a' -- "$SUPERVISOR_STATE_DIR")"
  [[ "$uid" == 0 && "$gid" == 0 && "$mode" == 700 ]] || fail 'Upgrade state must be root-owned mode 0700'
}

rollback_supervisor_install() {
  if [ "$SUPERVISOR_ONLY" == 1 ] && ! supervisor_is_idle; then
    echo 'error: Supervisor rollback refused while active/unknown; original backups retained' >&2
    return 1
  fi
  local restore_ok=1 target backup had_old
  for target in "$SUPERVISOR_BIN" "$SUPERVISOR_REGISTRATION" "$SUPERVISOR_SERVICE_FILE"; do
    case "$target" in
      "$SUPERVISOR_BIN") backup="$BACKUP_SUPERVISOR"; had_old="$HAD_OLD_SUPERVISOR" ;;
      "$SUPERVISOR_REGISTRATION") backup="$BACKUP_SUPERVISOR_REGISTRATION"; had_old="$HAD_OLD_SUPERVISOR_REGISTRATION" ;;
      *) [ "$INIT_SYSTEM" == systemd ] || continue; backup="$BACKUP_SUPERVISOR_SERVICE"; had_old="$HAD_OLD_SUPERVISOR_SERVICE" ;;
    esac
    if [ "$had_old" == 1 ] && [ -e "$backup" ]; then mv -f "$backup" "$target" || restore_ok=0
    else rm -f "$target" || restore_ok=0; fi
  done
  if [ "$INIT_SYSTEM" == systemd ]; then systemctl daemon-reload >/dev/null 2>&1 || restore_ok=0; fi
  [ "$restore_ok" == 1 ]
}

install_upgrade_supervisor() {
  ensure_supervisor_state
  if [ "$SUPERVISOR_ONLY" == 1 ] && [ "$DRY_RUN" != 1 ]; then
    assert_supervisor_idle
    [[ "$(file_identity "$BIN_PATH")" == "$ORIGINAL_BIN_IDENTITY" && "$(file_identity "$CONFIG_FILE")" == "$ORIGINAL_CONFIG_IDENTITY" && "$(file_identity "$SERVICE_FILE")" == "$ORIGINAL_SERVICE_IDENTITY" ]] || fail 'Original Agent changed during supervisor-only preparation'
    [[ "$(file_identity "$SUPERVISOR_BIN")" == "$ORIGINAL_SUPERVISOR_IDENTITY" && "$(file_identity "$SUPERVISOR_REGISTRATION")" == "$ORIGINAL_SUPERVISOR_REGISTRATION_IDENTITY" ]] || fail 'Existing supervisor identity changed during preparation'
    [ "$INIT_SYSTEM" != systemd ] || [ "$(file_identity "$SUPERVISOR_SERVICE_FILE")" == "$ORIGINAL_SUPERVISOR_SERVICE_IDENTITY" ] || fail 'Existing supervisor unit identity changed during preparation'
  fi
  write_file "$STAGED_SUPERVISOR_REGISTRATION" 0600 root:root <<EOF_SUPERVISOR_REGISTRATION
{"protocol":"$SUPERVISOR_PROTOCOL","version":"$BINARY_VERSION","architecture":"$ARCH","sha256":"$SUPERVISOR_EXPECTED_SHA256","signature":"$SUPERVISOR_SIGNATURE"}
EOF_SUPERVISOR_REGISTRATION
  if [ "$INIT_SYSTEM" == systemd ]; then
    # Intentionally no Install/PartOf/BindsTo: stopping the old Agent cannot
    # kill its supervisor, and interrupted transactions are not bare restarts.
    supervisor_service_content | write_file "$STAGED_SUPERVISOR_SERVICE" 0644 root:root
  fi
  if [ "$DRY_RUN" == 1 ]; then
    install_binary_atomically "$STAGED_SUPERVISOR" "$SUPERVISOR_BIN"
    echo "+ verify installed fixed supervisor --probe before fetching install credentials"
    return
  fi
  if [ -e "$SUPERVISOR_BIN" ]; then cp -a "$SUPERVISOR_BIN" "$BACKUP_SUPERVISOR" || fail 'Cannot back up upgrade supervisor'; HAD_OLD_SUPERVISOR=1; fi
  if [ -e "$SUPERVISOR_REGISTRATION" ]; then cp -a "$SUPERVISOR_REGISTRATION" "$BACKUP_SUPERVISOR_REGISTRATION" || fail 'Cannot back up supervisor registration'; HAD_OLD_SUPERVISOR_REGISTRATION=1; fi
  if [ "$INIT_SYSTEM" == systemd ] && [ -e "$SUPERVISOR_SERVICE_FILE" ]; then cp -a "$SUPERVISOR_SERVICE_FILE" "$BACKUP_SUPERVISOR_SERVICE" || fail 'Cannot back up supervisor unit'; HAD_OLD_SUPERVISOR_SERVICE=1; fi
  if [ "$SUPERVISOR_ONLY" == 1 ]; then assert_supervisor_idle; fi
  SUPERVISOR_COMMIT_STARTED=1
  install_binary_atomically "$STAGED_SUPERVISOR" "$SUPERVISOR_BIN" || fail 'Upgrade supervisor installation failed'
  if [ "$SUPERVISOR_ONLY" == 1 ]; then assert_supervisor_idle; fi
  mv -f "$STAGED_SUPERVISOR_REGISTRATION" "$SUPERVISOR_REGISTRATION" || fail 'Upgrade supervisor registration installation failed'
  if [ "$INIT_SYSTEM" == systemd ]; then
    if [ "$SUPERVISOR_ONLY" == 1 ]; then assert_supervisor_idle; fi
    mv -f "$STAGED_SUPERVISOR_SERVICE" "$SUPERVISOR_SERVICE_FILE" || fail 'Upgrade supervisor service installation failed'
    systemctl daemon-reload || fail 'Upgrade supervisor service load failed'
  fi
  verify_existing_file "$SUPERVISOR_BIN" 755
  verify_existing_file "$SUPERVISOR_REGISTRATION" 600
  verify_sha256 "$SUPERVISOR_BIN" "$SUPERVISOR_EXPECTED_SHA256" || fail 'Installed upgrade supervisor checksum changed'
  if [ "$SUPERVISOR_ONLY" == 1 ]; then assert_supervisor_idle; fi
  local probe expected_probe
  probe="$(timeout 15 "$SUPERVISOR_BIN" --probe 8>&- 9>&-)" || fail 'Installed upgrade supervisor readiness probe failed'
  expected_probe="$(printf '{"architecture":"%s","protocol":"%s","ready":true,"sha256":"%s","version":"%s"}' "$ARCH" "$SUPERVISOR_PROTOCOL" "$SUPERVISOR_EXPECTED_SHA256" "$BINARY_VERSION")"
  [ "$probe" == "$expected_probe" ] || fail 'Installed upgrade supervisor readiness identity does not match the signed release'
}

rollback_agent_install() {
  local restore_ok=1
  agent_service stop >/dev/null 2>&1 || true

  if [ "${HAD_OLD_BIN}" = "1" ] && [ -e "${BACKUP_BIN}" ]; then
    mv -f "${BACKUP_BIN}" "${BIN_PATH}" || restore_ok=0
  else
    rm -f "${BIN_PATH}"
  fi
  if [ "${HAD_OLD_CONFIG}" = "1" ] && [ -e "${BACKUP_CONFIG}" ]; then
    mv -f "${BACKUP_CONFIG}" "${CONFIG_FILE}" || restore_ok=0
  else
    rm -f "${CONFIG_FILE}"
  fi
  if [ "${HAD_OLD_SERVICE}" = "1" ] && [ -e "${BACKUP_SERVICE}" ]; then
    mv -f "${BACKUP_SERVICE}" "${SERVICE_FILE}" || restore_ok=0
  else
    rm -f "${SERVICE_FILE}"
  fi

  agent_service daemon-reload >/dev/null 2>&1 || restore_ok=0
  if [ "${OLD_SERVICE_ENABLED}" = "1" ]; then
    agent_service enable >/dev/null 2>&1 || restore_ok=0
  else
    agent_service disable >/dev/null 2>&1 || true
  fi
  if [ "${OLD_SERVICE_ACTIVE}" = "1" ]; then
    agent_service restart >/dev/null 2>&1 || restore_ok=0
    agent_service is-active 2>/dev/null || restore_ok=0
  else
    agent_service stop >/dev/null 2>&1 || true
  fi

  [ "${restore_ok}" = "1" ]
}

fetch_agent_install_config() {
  local install_token="${INCUDAL_AGENT_INSTALL_TOKEN:-}"
  if [ -z "${install_token}" ]; then
    return 0
  fi

  local config_url="${PANEL_BASE_URL}/api/agent/install-config/${install_token}"
  if [ "${DRY_RUN}" = "1" ]; then
    echo "+ fetch ${PANEL_BASE_URL}/api/agent/install-config/<redacted-install-token>"
    INCUDAL_AGENT_ID="${INCUDAL_AGENT_ID:-agt_from_install_token}"
    INCUDAL_AGENT_SECRET="${INCUDAL_AGENT_SECRET:-ias_from_install_token}"
    return 0
  fi

  command -v curl >/dev/null 2>&1 || fail "curl is required"
  INSTALL_CONFIG_PATH="$(mktemp)"
  require_https_url "$config_url"
  curl --proto '=https' --proto-redir '=https' -fsS --connect-timeout 15 --max-time 30 --max-filesize 4096 "${config_url}" -o "${INSTALL_CONFIG_PATH}"
  # The response is data, never shell code. Accept only these two exact
  # generated credential assignments; reject duplicates and other statements.
  local config_line config_id='' config_secret=''
  while IFS= read -r config_line; do
    if [[ "$config_line" =~ ^INCUDAL_AGENT_ID=\'([A-Za-z0-9_-]+)\'$ && -z "$config_id" ]]; then
      config_id="${BASH_REMATCH[1]}"
    elif [[ "$config_line" =~ ^INCUDAL_AGENT_SECRET=\'([A-Za-z0-9_-]+)\'$ && -z "$config_secret" ]]; then
      config_secret="${BASH_REMATCH[1]}"
    else fail 'Agent installation credential response is invalid'; fi
  done < "$INSTALL_CONFIG_PATH"
  [[ -n "$config_id" && -n "$config_secret" ]] || fail 'Agent installation credential response is incomplete'
  INCUDAL_AGENT_ID="$config_id"
  INCUDAL_AGENT_SECRET="$config_secret"
  rm -f "${INSTALL_CONFIG_PATH}"
  INSTALL_CONFIG_PATH=""
}

[[ "$SUPERVISOR_ONLY" == 0 || "$SUPERVISOR_ONLY" == 1 ]] || fail 'INCUDAL_AGENT_SUPERVISOR_ONLY must be 0 or 1'
need_env INCUDAL_PANEL_URL
require_https_url "$INCUDAL_PANEL_URL"
HEARTBEAT_INTERVAL="$(normalize_heartbeat_interval "${HEARTBEAT_INTERVAL}")"

PANEL_BASE_URL="${INCUDAL_PANEL_URL%/}"
OS="$(detect_os)"
ARCH="$(detect_arch)"
DEFAULT_BINARY_BASE_URL="${PANEL_BASE_URL}/api/agent/binary"
BINARY_BASE_URL="${INCUDAL_AGENT_BINARY_BASE_URL:-${DEFAULT_BINARY_BASE_URL}}"
BINARY_NAME="incudal-agent-${OS}-${ARCH}"
BINARY_URL="${INCUDAL_AGENT_BINARY_URL:-}"
BINARY_EXPECTED_SHA256="${INCUDAL_AGENT_BINARY_SHA256:-}"
BINARY_SIGNATURE=""
BINARY_VERSION=""
BINARY_FALLBACK_URL=""
SUPERVISOR_NAME="incudal-agent-upgrade-supervisor-${OS}-${ARCH}"
SUPERVISOR_SIGNATURE=""
SUPERVISOR_EXPECTED_SHA256=""
SUPERVISOR_URL=""
MANIFEST_PATH=""
MANIFEST_URL="${INCUDAL_AGENT_MANIFEST_URL:-${PANEL_BASE_URL}/api/agent/manifest.json}"
STAGED_BIN="${BIN_PATH}.download.$$"
STAGED_CONFIG="${CONFIG_FILE}.new.$$"
STAGED_SERVICE="${SERVICE_FILE}.new.$$"
BACKUP_BIN="${BIN_PATH}.before-incudal-agent.$$"
BACKUP_CONFIG="${CONFIG_FILE}.before-incudal-agent.$$"
BACKUP_SERVICE="${SERVICE_FILE}.before-incudal-agent.$$"
STAGED_SUPERVISOR="${SUPERVISOR_BIN}.download.$$"
STAGED_SUPERVISOR_REGISTRATION="${SUPERVISOR_REGISTRATION}.new.$$"
STAGED_SUPERVISOR_SERVICE="${SUPERVISOR_SERVICE_FILE}.new.$$"
BACKUP_SUPERVISOR="${SUPERVISOR_BIN}.before-incudal-agent.$$"
BACKUP_SUPERVISOR_REGISTRATION="${SUPERVISOR_REGISTRATION}.before-incudal-agent.$$"
BACKUP_SUPERVISOR_SERVICE="${SUPERVISOR_SERVICE_FILE}.before-incudal-agent.$$"
HAD_OLD_SUPERVISOR=0
HAD_OLD_SUPERVISOR_REGISTRATION=0
HAD_OLD_SUPERVISOR_SERVICE=0
SUPERVISOR_COMMIT_STARTED=0
AGENT_COMMIT_STARTED=0
INSTALL_SUCCEEDED=0
LOCK_HELD=0
INSTALL_LOCK_HELD=0
ORIGINAL_SUPERVISOR_IDENTITY=absent
ORIGINAL_SUPERVISOR_REGISTRATION_IDENTITY=absent
ORIGINAL_SUPERVISOR_SERVICE_IDENTITY=absent
STAGING_ALLOWED=0
ATOMIC_NEXT_FILES=()
HAD_OLD_BIN="0"
HAD_OLD_CONFIG="0"
HAD_OLD_SERVICE="0"
OLD_SERVICE_ACTIVE="0"
OLD_SERVICE_ENABLED="0"

cleanup() {
  local status=$?
  trap - EXIT
  if [ "$INSTALL_SUCCEEDED" != 1 ]; then
    if [ "$SUPERVISOR_ONLY" != 1 ] && [ "$AGENT_COMMIT_STARTED" == 1 ]; then
      if ! rollback_agent_install; then echo 'error: Agent rollback incomplete; original backups retained' >&2; status=1; fi
    fi
    if [ "$SUPERVISOR_COMMIT_STARTED" == 1 ]; then
      if ! rollback_supervisor_install; then echo 'error: Supervisor rollback incomplete; original backups retained' >&2; status=1; fi
    fi
  fi
  if [ "$STAGING_ALLOWED" == 1 ] && [ "$DRY_RUN" != 1 ]; then
    if [ "$SUPERVISOR_ONLY" != 1 ]; then
      rm -f "${STAGED_BIN}" "${STAGED_BIN}.download" "${STAGED_BIN}.tmp" "${STAGED_CONFIG}" "${STAGED_SERVICE}"
    fi
    rm -f "$STAGED_SUPERVISOR" "$STAGED_SUPERVISOR.download" "$STAGED_SUPERVISOR.tmp" "$STAGED_SUPERVISOR_REGISTRATION"
    if [ "$INIT_SYSTEM" == systemd ]; then rm -f "$STAGED_SUPERVISOR_SERVICE"; fi
    if [ "${#ATOMIC_NEXT_FILES[@]}" -gt 0 ]; then rm -f -- "${ATOMIC_NEXT_FILES[@]}"; fi
    if [ -n "${INSTALL_CONFIG_PATH:-}" ]; then rm -f "${INSTALL_CONFIG_PATH}"; fi
    if [ -n "${MANIFEST_PATH:-}" ]; then rm -f "${MANIFEST_PATH}"; fi
  fi
  if [ "$INSTALL_LOCK_HELD" == 1 ]; then flock -u 8 || status=1; exec 8>&-; fi
  if [ "$LOCK_HELD" == 1 ]; then flock -u 9 || status=1; exec 9>&-; fi
  return "$status"
}
trap cleanup EXIT

if [ "$SUPERVISOR_ONLY" == 1 ]; then
  preflight_supervisor_only
  STAGING_ALLOWED=1
  acquire_supervisor_install_lock 9
  assert_supervisor_idle
  verify_registered_supervisor
else
  preflight_environment
  STAGING_ALLOWED=1
  ensure_ingress_dependencies
  acquire_install_lock
  # Same order as Go prepare: upgrade lock -> independent install lock.
  acquire_supervisor_install_lock 8
fi

# 无一次性 token 时，静态凭据也必须在任何下载前完整存在。
if [ "$SUPERVISOR_ONLY" != 1 ] && [ -z "${INCUDAL_AGENT_INSTALL_TOKEN:-}" ]; then
  need_env INCUDAL_AGENT_ID
  need_env INCUDAL_AGENT_SECRET
fi

# A custom binary still has to match independently signed release metadata.
# Downloading arbitrary bytes from an administrator-supplied URL is not trust.
BINARY_CACHE_BUSTER="${INCUDAL_AGENT_BINARY_CACHE_BUSTER:-$(date +%s)}"
MANIFEST_URL="$(append_query_param "${MANIFEST_URL}" "v" "${BINARY_CACHE_BUSTER}")"
if [ "$SUPERVISOR_ONLY" == 1 ]; then MANIFEST_PATH="$SUPERVISOR_STATE_DIR/install-manifest.$$"
else MANIFEST_PATH="${BIN_PATH}.manifest.$$"; fi
[ "$DRY_RUN" == 1 ] || { [ ! -e "$MANIFEST_PATH" ] && [ ! -L "$MANIFEST_PATH" ]; } || fail 'Manifest stage already exists'
download_manifest "${MANIFEST_URL}" "${MANIFEST_PATH}"
if [ "$DRY_RUN" != 1 ]; then
  BINARY_SIGNATURE="$(manifest_value "$MANIFEST_PATH" "$OS-$ARCH" signature)"
  BINARY_VERSION="$(tr -d '\n\r' < "$MANIFEST_PATH" | sed -nE 's/^.*"version"[[:space:]]*:[[:space:]]*"([^"]+)".*$/\1/p')"
  SUPERVISOR_NAME="$(manifest_value "$MANIFEST_PATH" "supervisor-$OS-$ARCH" name)"
  SUPERVISOR_EXPECTED_SHA256="$(manifest_value "$MANIFEST_PATH" "supervisor-$OS-$ARCH" sha256)"
  SUPERVISOR_SIGNATURE="$(manifest_value "$MANIFEST_PATH" "supervisor-$OS-$ARCH" signature)"
  [[ "$SUPERVISOR_NAME" == "incudal-agent-upgrade-supervisor-$OS-$ARCH" && "$SUPERVISOR_EXPECTED_SHA256" =~ ^[a-f0-9]{64}$ && "$SUPERVISOR_SIGNATURE" =~ ^[A-Za-z0-9+/]{86}==$ ]] || fail 'Agent manifest is missing the independently signed upgrade supervisor'
  [[ "$(manifest_value "$MANIFEST_PATH" "supervisor-$OS-$ARCH" architecture)" == "$ARCH" && "$(manifest_value "$MANIFEST_PATH" "supervisor-$OS-$ARCH" gzip)" == false ]] || fail 'Upgrade supervisor manifest architecture/transport is invalid'
  SUPERVISOR_BINARY_SHA256="$(manifest_value "$MANIFEST_PATH" "supervisor-$OS-$ARCH" binarySha256)"
  [ -z "$SUPERVISOR_BINARY_SHA256" ] || [ "$SUPERVISOR_BINARY_SHA256" == "$SUPERVISOR_EXPECTED_SHA256" ] || fail 'Upgrade supervisor raw ELF metadata checksum mismatch'
else
  BINARY_VERSION=v0.0.0
  SUPERVISOR_EXPECTED_SHA256="$(printf '%064d' 0)"
fi

if [ "$SUPERVISOR_ONLY" != 1 ]; then
if [ -z "${INCUDAL_AGENT_BINARY_URL:-}" ]; then
  # Cloudflare 等边缘缓存可能缓存旧二进制；默认面板下载强制按安装批次换 URL。

  if [ "${DRY_RUN}" != "1" ]; then
    BINARY_NAME="$(manifest_value "${MANIFEST_PATH}" "${OS}-${ARCH}" "name")"
    BINARY_EXPECTED_SHA256="$(manifest_value "${MANIFEST_PATH}" "${OS}-${ARCH}" "sha256")"
    if [ -z "${BINARY_NAME}" ] || [ -z "${BINARY_EXPECTED_SHA256}" ]; then
      fail "agent manifest does not contain ${OS}-${ARCH} binary metadata"
    fi
    validate_binary_name "${BINARY_NAME}" "${OS}" "${ARCH}"
  else
    BINARY_NAME="${BINARY_NAME}.gz"
  fi

  BINARY_URL="${BINARY_BASE_URL}/${BINARY_NAME}"
  # The Agent binary proxy reserves "v" for exact release-version downloads.
  # Use a separate cache-busting key so installer downloads can fall back to
  # the manifest-selected binary without tripping version+sha256 validation.
  BINARY_URL="$(append_query_param "${BINARY_URL}" "cache_bust" "${BINARY_CACHE_BUSTER}")"
elif [ -z "${BINARY_EXPECTED_SHA256}" ]; then
  fail "INCUDAL_AGENT_BINARY_SHA256 is required when INCUDAL_AGENT_BINARY_URL is set"
fi

# 实际下载和校验在消费一次性 token 之前完成，下载失败时同一条命令仍可重试。
download_binary "${BINARY_URL}" "${STAGED_BIN}" "${BINARY_FALLBACK_URL}" "${BINARY_EXPECTED_SHA256}"
verify_publisher_signature
fi

# Fetch/check the companion independently. Agent-package/v1 signatures cannot
# authorize a supervisor, even when signed by the same retained publisher.
SUPERVISOR_URL="${BINARY_BASE_URL}/${SUPERVISOR_NAME}"
SUPERVISOR_URL="$(append_query_param "$SUPERVISOR_URL" cache_bust "$BINARY_CACHE_BUSTER")"
download_binary "$SUPERVISOR_URL" "$STAGED_SUPERVISOR" "" "$SUPERVISOR_EXPECTED_SHA256"
verify_supervisor_publisher_signature
install_upgrade_supervisor
if [ "$DRY_RUN" != 1 ]; then
  [[ "$(file_identity "$BIN_PATH")" == "$ORIGINAL_BIN_IDENTITY" && "$(file_identity "$CONFIG_FILE")" == "$ORIGINAL_CONFIG_IDENTITY" && "$(file_identity "$SERVICE_FILE")" == "$ORIGINAL_SERVICE_IDENTITY" ]] || fail 'Existing Agent installation changed during preparation; refusing replacement'
fi

if [ "$SUPERVISOR_ONLY" == 1 ]; then
  INSTALL_SUCCEEDED=1
  if [ "$DRY_RUN" != 1 ]; then
    rm -f "$BACKUP_SUPERVISOR" "$BACKUP_SUPERVISOR_REGISTRATION"
    if [ "$INIT_SYSTEM" == systemd ]; then rm -f "$BACKUP_SUPERVISOR_SERVICE"; fi
  fi
  echo 'Independent supervisor installation completed; original Agent files/credentials/runtime were not changed.'
  exit 0
fi

# Even a failed --probe leaves the one-time install token unconsumed and all
# active Agent files/credentials untouched. The foreground installer, not the
# candidate, still owns the original staged smoke/install/rollback workflow.
fetch_agent_install_config
need_env INCUDAL_AGENT_ID
need_env INCUDAL_AGENT_SECRET

echo "Installing Incudal Agent"
echo "  panel: ${INCUDAL_PANEL_URL}"
echo "  agent: ${INCUDAL_AGENT_ID}"
echo "  binary: ${BINARY_URL}"
if [ -n "${BINARY_EXPECTED_SHA256}" ]; then
  echo "  sha256: ${BINARY_EXPECTED_SHA256}"
fi

# 先生成 0600 临时配置并用暂存二进制冒烟，正式文件此时尚未被替换。
write_file "${STAGED_CONFIG}" 0600 root:root <<EOF_CONFIG
panel_url: "${INCUDAL_PANEL_URL}"
agent_id: "${INCUDAL_AGENT_ID}"
agent_secret: "${INCUDAL_AGENT_SECRET}"
heartbeat_interval_seconds: ${HEARTBEAT_INTERVAL}
request_timeout_seconds: ${REQUEST_TIMEOUT}
EOF_CONFIG

if [ "$INIT_SYSTEM" = openrc ]; then
write_file "${STAGED_SERVICE}" 0755 root:root <<EOF_OPENRC
#!/sbin/openrc-run
name="Incudal Host Agent"
supervisor="supervise-daemon"
command="${BIN_PATH}"
command_args="-config ${CONFIG_FILE}"
pidfile="/run/${SERVICE_NAME}.pid"
respawn_delay=5
respawn_max=0
output_log="/var/log/${SERVICE_NAME}.log"
error_log="/var/log/${SERVICE_NAME}.log"
depend() {
  need net
  after incusd
}
start_pre() {
  checkpath --file --mode 0600 --owner root:root "/var/log/${SERVICE_NAME}.log"
}
EOF_OPENRC
else
write_file "${STAGED_SERVICE}" 0644 root:root <<EOF_SERVICE
[Unit]
Description=Incudal Host Agent
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=${BIN_PATH} -config ${CONFIG_FILE}
Restart=always
RestartSec=5
User=root
NoNewPrivileges=true
PrivateTmp=true
ProtectHome=true
CPUAccounting=true
CPUQuota=20%
MemoryAccounting=true
MemoryMax=256M
TasksMax=128
StandardOutput=journal
StandardError=journal
LogRateLimitIntervalSec=30s
LogRateLimitBurst=120

[Install]
WantedBy=multi-user.target
EOF_SERVICE
fi

if [ "${DRY_RUN}" = "1" ]; then
  echo "Dry run completed."
  exit 0
fi

if ! "${STAGED_BIN}" -config "${STAGED_CONFIG}" -once 8>&- 9>&-; then
  fail "staged Agent smoke test failed; existing installation was not changed"
fi

# 冒烟通过后再备份旧文件。备份失败时仍未触碰正式安装。
[[ "$(file_identity "$BIN_PATH")" == "$ORIGINAL_BIN_IDENTITY" && "$(file_identity "$CONFIG_FILE")" == "$ORIGINAL_CONFIG_IDENTITY" && "$(file_identity "$SERVICE_FILE")" == "$ORIGINAL_SERVICE_IDENTITY" ]] || fail 'Existing Agent installation changed during smoke test; refusing replacement'
if [ -e "${BIN_PATH}" ]; then
  cp -a "${BIN_PATH}" "${BACKUP_BIN}" || fail "failed to back up existing Agent binary"
  HAD_OLD_BIN="1"
fi
if [ -e "${CONFIG_FILE}" ]; then
  cp -a "${CONFIG_FILE}" "${BACKUP_CONFIG}" || fail "failed to back up existing Agent config"
  HAD_OLD_CONFIG="1"
fi
if [ -e "${SERVICE_FILE}" ]; then
  cp -a "${SERVICE_FILE}" "${BACKUP_SERVICE}" || fail "failed to back up existing Agent service"
  HAD_OLD_SERVICE="1"
fi
if agent_service is-active 2>/dev/null; then
  OLD_SERVICE_ACTIVE="1"
fi
if agent_service is-enabled 2>/dev/null; then
  OLD_SERVICE_ENABLED="1"
fi

COMMIT_OK="1"
AGENT_COMMIT_STARTED=1
install_binary_atomically "${STAGED_BIN}" "${BIN_PATH}" || COMMIT_OK="0"
if [ "${COMMIT_OK}" = "1" ]; then
  mv -f "${STAGED_CONFIG}" "${CONFIG_FILE}" || COMMIT_OK="0"
fi
if [ "${COMMIT_OK}" = "1" ]; then
  mv -f "${STAGED_SERVICE}" "${SERVICE_FILE}" || COMMIT_OK="0"
fi
if [ "${COMMIT_OK}" = "1" ]; then
  agent_service daemon-reload || COMMIT_OK="0"
fi
if [ "${COMMIT_OK}" = "1" ]; then
  agent_service enable || COMMIT_OK="0"
fi
if [ "${COMMIT_OK}" = "1" ]; then
  # 已安装场景下 enable --now 不会重启旧进程；restart 确保升级后立即使用最新文件。
  agent_service restart || COMMIT_OK="0"
fi
if [ "${COMMIT_OK}" = "1" ]; then
  sleep 2
  agent_service is-enabled 2>/dev/null || COMMIT_OK="0"
  agent_service is-active 2>/dev/null || COMMIT_OK="0"
fi

if [ "${COMMIT_OK}" != "1" ]; then
  echo "error: new Agent failed post-install validation; rolling back" >&2
  if rollback_agent_install; then
    AGENT_COMMIT_STARTED=0
    fail "new Agent failed; previous binary, config, service, and runtime state were restored"
  fi
  AGENT_COMMIT_STARTED=0
  fail "new Agent failed and automatic rollback was incomplete; backup files were preserved"
fi

INSTALL_SUCCEEDED=1
rm -f "${BACKUP_BIN}" "${BACKUP_CONFIG}" "${BACKUP_SERVICE}" "$BACKUP_SUPERVISOR" "$BACKUP_SUPERVISOR_REGISTRATION" "$BACKUP_SUPERVISOR_SERVICE"
agent_service status || true

echo "Incudal Agent installed or upgraded and started."
