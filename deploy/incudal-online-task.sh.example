#!/usr/bin/env bash
set -Eeuo pipefail
umask 077

readonly INSTALL_DIR="/opt/incudal"
readonly RUN_USER="incudal"
readonly RUN_GROUP="incudal"
readonly MANIFEST_DIR="/var/lib/incudal-ota/manifests"
readonly ROOT_CACHE_DIR="/var/cache/incudal-ota"
readonly HELPER_DIR="/usr/local/libexec/incudal"
readonly SYSTEM_PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
readonly OTA_PATH="${HELPER_DIR}/ota-path:${SYSTEM_PATH}"

fail() {
  echo "incudal online task: $*" >&2
  exit 1
}

resolve_app_dir() {
  local app_dir="$INSTALL_DIR"
  if [[ -L "${INSTALL_DIR}/current" ]]; then
    app_dir="$(readlink -f -- "${INSTALL_DIR}/current")"
    [[ "$app_dir" == "${INSTALL_DIR}/releases/"* ]] || fail "current points outside releases"
  fi
  [[ -d "$app_dir" ]] || fail "application directory is missing"
  printf '%s\n' "$app_dir"
}

manifest_path() {
  local app_dir="$1"
  local key
  key="$(printf '%s' "$app_dir" | sha256sum | awk '{print $1}')"
  printf '%s/%s.sha256\n' "$MANIFEST_DIR" "$key"
}

static_files() {
  find . -xdev -type f \
    ! -path './.env' \
    ! -path './server/certs/*' \
    ! -path './.npm/*' \
    ! -path './.cache/*' \
    ! -path './.incudal-update-downloads/*' \
    ! -path './update-logs/*' \
    ! -path './agent-release/*' \
    ! -path './.trusted-release-manifests/*' \
    -print0 | sort -z
}

static_links() {
  find . -xdev -type l \
    ! -path './server/certs/*' \
    ! -path './.npm/*' \
    ! -path './.cache/*' \
    ! -path './.incudal-update-downloads/*' \
    ! -path './update-logs/*' \
    ! -path './agent-release/*' \
    -print0
}

link_entries() {
  while IFS= read -r -d '' link; do
    printf '%q -> %q\n' "$link" "$(readlink -- "$link")"
  done < <(static_links | sort -z)
}

apply_secure_ownership() {
  local app_dir
  app_dir="$(resolve_app_dir)"

  /usr/bin/chown root:root "$INSTALL_DIR"
  /usr/bin/chmod 0751 "$INSTALL_DIR"
  if [[ -e "${INSTALL_DIR}/current" || -L "${INSTALL_DIR}/current" ]]; then
    /usr/bin/chown -h root:root "${INSTALL_DIR}/current"
  fi
  if [[ -d "${INSTALL_DIR}/releases" ]]; then
    /usr/bin/chown -R root:root "${INSTALL_DIR}/releases"
    find "${INSTALL_DIR}/releases" -xdev -type d -exec /usr/bin/chmod u=rwx,go=rx {} +
    find "${INSTALL_DIR}/releases" -xdev -type f -exec /usr/bin/chmod u+rw,go+r,go-w {} +
  fi
  # A flat installation may already contain an empty releases directory. Its
  # presence does not mean the active app has moved to an atomic release.
  if [[ "$app_dir" == "$INSTALL_DIR" ]]; then
    /usr/bin/chown -R root:root "$app_dir"
    find "$app_dir" -xdev -type d -exec /usr/bin/chmod u=rwx,go=rx {} +
    find "$app_dir" -xdev -type f -exec /usr/bin/chmod u+rw,go+r,go-w {} +
  fi
  local controlled
  for controlled in .git .gitconfig; do
    if [[ -e "${INSTALL_DIR}/${controlled}" ]]; then
      /usr/bin/chown -R root:root "${INSTALL_DIR}/${controlled}"
      find "${INSTALL_DIR}/${controlled}" -xdev -type d -exec /usr/bin/chmod u=rwx,go=rx {} +
      find "${INSTALL_DIR}/${controlled}" -xdev -type f -exec /usr/bin/chmod u+rw,go+r,go-w {} +
    fi
  done

  local mutable
  for mutable in \
    .npm .cache .incudal-update-downloads update-logs \
    agent-release; do
    if [[ -e "${INSTALL_DIR}/${mutable}" ]]; then
      /usr/bin/chown -R "${RUN_USER}:${RUN_GROUP}" "${INSTALL_DIR}/${mutable}"
      find "${INSTALL_DIR}/${mutable}" -xdev -type d -exec /usr/bin/chmod u=rwx,go= {} +
      find "${INSTALL_DIR}/${mutable}" -xdev -type f -exec /usr/bin/chmod u+rw,go-rwx {} +
    fi
  done

  if [[ -f "${INSTALL_DIR}/.env" ]]; then
    /usr/bin/chown root:"${RUN_GROUP}" "${INSTALL_DIR}/.env"
    /usr/bin/chmod 0640 "${INSTALL_DIR}/.env"
  fi
  if [[ -d "${INSTALL_DIR}/releases" ]]; then
    while IFS= read -r -d '' release_env; do
      /usr/bin/chown root:"${RUN_GROUP}" "$release_env"
      /usr/bin/chmod 0640 "$release_env"
    done < <(find "${INSTALL_DIR}/releases" -xdev -type f -name .env -print0)
    while IFS= read -r -d '' release_cert_dir; do
      /usr/bin/chown -R root:"${RUN_GROUP}" "$release_cert_dir"
      find "$release_cert_dir" -xdev -type d -exec /usr/bin/chmod 0750 {} +
      find "$release_cert_dir" -xdev -type f -exec /usr/bin/chmod 0640 {} +
    done < <(find "${INSTALL_DIR}/releases" -xdev -type d -path '*/server/certs' -print0)
  fi
  if [[ -d "${app_dir}/server/certs" ]]; then
    /usr/bin/chown -R root:"${RUN_GROUP}" "${app_dir}/server/certs"
    find "${app_dir}/server/certs" -xdev -type d -exec /usr/bin/chmod 0750 {} +
    find "${app_dir}/server/certs" -xdev -type f -exec /usr/bin/chmod 0640 {} +
  fi

  /usr/bin/install -d -o root -g root -m 0755 "$MANIFEST_DIR" "$ROOT_CACHE_DIR"
  /usr/bin/chown -R root:root "$HELPER_DIR"
  /usr/bin/chmod 0755 \
    "${HELPER_DIR}/incudal-online-task" \
    "${HELPER_DIR}/systemctl" \
    "${HELPER_DIR}/ota-path/chown"

  # A legacy worker calls harden after switching current, including rollback.
  # Use the preserved new verifier to reconcile the signed current catalog
  # before an older startup hook tries to validate the newer enrollment.
  local controller_tools="${HELPER_DIR}/gateway-controller-tools"
  if [[ -f /var/lib/incudal-gateway-controller/enrollment.json && -f "$app_dir/vendor/gateway/catalog.json" && -d "$controller_tools" && ! -e /var/lib/incudal-backup/recovery-hold.json ]]; then
    [[ ! -L "$controller_tools" && $(stat -c '%u:%g:%a' "$controller_tools") == 0:0:755 ]] || fail "untrusted controller reconciliation tools"
    local tool
    for tool in verify-gateway-component-package.py enroll-gateway-controller.py provision-gateway-controller.py; do
      [[ -f "$controller_tools/$tool" && ! -L "$controller_tools/$tool" && $(stat -c '%u:%g:%a' "$controller_tools/$tool") == 0:0:644 ]] || fail "untrusted controller reconciliation tool"
    done
    /usr/bin/python3 -I -B "$controller_tools/provision-gateway-controller.py" --sync-runtime "$app_dir"
  fi
}

verify_git_control() {
  [[ -d "${INSTALL_DIR}/.git" ]] || fail "trusted Git metadata is missing"
  if find "${INSTALL_DIR}/.git" -xdev \( ! -user root -o -perm /022 \) -print -quit | grep -q .; then
    fail "Git metadata is not root-controlled"
  fi
  if [[ -d "${INSTALL_DIR}/.git/hooks" ]] && \
      find "${INSTALL_DIR}/.git/hooks" -xdev -type f -perm /111 -print -quit | grep -q .; then
    fail "executable Git hooks are forbidden for root OTA"
  fi
  local origin raw_origin
  local origin_values=()
  mapfile -t origin_values < <(/usr/bin/git -C "$INSTALL_DIR" config --local --get-all remote.origin.url 2>/dev/null)
  [[ "${#origin_values[@]}" -eq 1 ]] || fail "Git origin must have exactly one configured URL"
  raw_origin="${origin_values[0]}"
  [[ "$raw_origin" == "https://github.com/masta-lee/mastaincus.git" || "$raw_origin" == "https://github.com/mastalee928/payincus.git" ]] || fail "Git origin is not the trusted repository"
  origin="$(/usr/bin/git -C "$INSTALL_DIR" remote get-url origin 2>/dev/null)" || fail "Git origin is missing"
  [[ "$origin" == "$raw_origin" ]] || fail "Git origin URL rewriting is forbidden"
  [[ "$(/usr/bin/git -C "$INSTALL_DIR" ls-remote --get-url https://github.com/masta-lee/mastaincus.git)" == "https://github.com/masta-lee/mastaincus.git" ]] || fail "Git source URL rewriting is forbidden"
  if /usr/bin/git -C "$INSTALL_DIR" config --local --get-regexp \
      '^(core\.hookspath|core\.fsmonitor|filter\..*\.(clean|smudge|process)|diff\..*\.command|include\.path|includeif\..*\.path)$' \
      >/dev/null 2>&1; then
    fail "executable Git configuration is forbidden for root OTA"
  fi
  # The retired origin is an exact legacy identity, never a download fallback.
  # Read-only verification leaves it untouched; an authorized OTA migrates it
  # only after a successful worker, immediately before its normal postflight.
  if [[ "${1:-}" == migrate-retired-origin && "$raw_origin" == "https://github.com/mastalee928/payincus.git" ]]; then
    /usr/bin/git -C "$INSTALL_DIR" remote set-url origin "https://github.com/masta-lee/mastaincus.git"
    [[ "$(/usr/bin/git -C "$INSTALL_DIR" remote get-url origin)" == "https://github.com/masta-lee/mastaincus.git" ]] || fail "Git origin migration failed"
  fi
}

write_manifest() {
  local app_dir manifest link_manifest tmp tmp_links
  app_dir="$(resolve_app_dir)"
  manifest="$(manifest_path "$app_dir")"
  link_manifest="${manifest}.links"
  tmp="$(mktemp "${MANIFEST_DIR}/.manifest.XXXXXX")"
  tmp_links="$(mktemp "${MANIFEST_DIR}/.links.XXXXXX")"
  (cd "$app_dir" && static_files | xargs -0 -r sha256sum) > "$tmp"
  (cd "$app_dir" && link_entries) > "$tmp_links"
  /usr/bin/chown root:root "$tmp" "$tmp_links"
  /usr/bin/chmod 0644 "$tmp" "$tmp_links"
  /usr/bin/mv -f "$tmp" "$manifest"
  /usr/bin/mv -f "$tmp_links" "$link_manifest"
}

verify_shared_env_alias() {
  local link="$1" target="$2" app_dir="$3" group_id metadata size parent
  # Atomic releases keep the installer-managed environment outside immutable
  # code. Its exact link still belongs to the sealed link manifest.
  [[ "$INSTALL_DIR" == /* && "$app_dir" == /* &&
     "$app_dir" == "$INSTALL_DIR/releases/"* && "$link" == "$app_dir/.env" &&
     "$target" == "$INSTALL_DIR/.env" ]] || return 1
  [[ -L "$link" && -f "$target" && ! -L "$target" &&
     "$(/usr/bin/stat -c '%u:%g:%h' -- "$link")" == 0:0:1 ]] || return 1
  group_id="$(/usr/bin/id -g "$RUN_GROUP")" || return 1
  [[ "$group_id" =~ ^[1-9][0-9]*$ ]] || return 1
  metadata="$(/usr/bin/stat -c '%u:%g:%a:%h:%s' -- "$target")" || return 1
  [[ "$metadata" =~ ^0:${group_id}:(600|640):1:([1-9][0-9]*)$ ]] || return 1
  size="${BASH_REMATCH[2]}"
  [[ "${#size}" -le 7 && "$size" -le 1048576 ]] || return 1
  parent="$app_dir"
  while :; do
    [[ -d "$parent" && ! -L "$parent" &&
       "$(/usr/bin/stat -c '%u:%g' -- "$parent")" == 0:0 ]] || return 1
    metadata="$(/usr/bin/find "$parent" -maxdepth 0 -perm /022 -print)" || return 1
    [[ -z "$metadata" ]] || return 1
    [[ "$parent" != / ]] || break
    parent="${parent%/*}"
    [[ -n "$parent" ]] || parent=/
  done
}

verify_manifest() {
  local app_dir manifest link_manifest observed observed_links
  app_dir="$(resolve_app_dir)"
  manifest="$(manifest_path "$app_dir")"
  link_manifest="${manifest}.links"
  [[ -f "$manifest" && ! -L "$manifest" && -f "$link_manifest" && ! -L "$link_manifest" ]] || fail "trusted manifest is missing"
  [[ "$(stat -c '%u:%g' "$manifest")" == "0:0" && "$(stat -c '%u:%g' "$link_manifest")" == "0:0" ]] || fail "trusted manifest is not root-owned"
  if find "$manifest" "$link_manifest" -perm /022 -print -quit | grep -q .; then
    fail "trusted manifest is writable by group/other"
  fi
  observed="$(mktemp "${MANIFEST_DIR}/.observed.XXXXXX")"
  observed_links="$(mktemp "${MANIFEST_DIR}/.observed-links.XXXXXX")"
  (cd "$app_dir" && static_files | xargs -0 -r sha256sum) > "$observed"
  (cd "$app_dir" && link_entries) > "$observed_links"
  # Historical manifests inherit the installer's locale. Order is not an
  # identity field: compare every exact serialized hash/link line, including
  # duplicate counts, under one canonical byte sort. No record is omitted or
  # interpreted as shell code, and sha256sum still verifies all file bytes.
  if ! cmp -s <(LC_ALL=C sort -- "$manifest") <(LC_ALL=C sort -- "$observed") || \
      ! cmp -s <(LC_ALL=C sort -- "$link_manifest") <(LC_ALL=C sort -- "$observed_links"); then
    rm -f "$observed" "$observed_links"
    fail "release file set or digest differs from trusted manifest"
  fi
  rm -f "$observed" "$observed_links"
  while IFS= read -r -d '' link; do
    local target
    link="${app_dir}/${link#./}"
    target="$(readlink -f -- "$link")" || fail "release contains a broken symlink"
    [[ "$target" == "$app_dir/"* ]] || verify_shared_env_alias "$link" "$target" "$app_dir" ||
      fail "release symlink escapes the sealed tree"
  done < <(cd "$app_dir" && static_links)
  (cd "$app_dir" && sha256sum --check --strict --quiet "$manifest") || fail "release integrity verification failed"
}

seal_release() {
  apply_secure_ownership
  write_manifest
}

run_task() {
  local mode="$1"
  local task_id="$2"
  [[ "$task_id" =~ ^[1-9][0-9]*$ ]] || fail "task id must be a positive integer"

  # Shared with platform backup/restore so maintenance cannot race OTA.
  exec 9>/var/lib/incudal-platform-operation.lock
  flock -n 9 || fail "another platform maintenance task is running"
  [[ ! -e /var/lib/incudal-backup/recovery-hold.json ]] || fail "platform recovery is awaiting review"

  apply_secure_ownership
  verify_manifest
  verify_git_control

  local app_dir script
  app_dir="$(resolve_app_dir)"
  case "$mode" in
    update) script="server/dist/scripts/run-system-update-task.js" ;;
    rollback) script="server/dist/scripts/rollback-system-update-task.js" ;;
    *) fail "unsupported mode" ;;
  esac
  [[ -f "${app_dir}/${script}" && ! -L "${app_dir}/${script}" ]] || fail "worker entry is missing or is a symlink"

  set +e
  local security_import=()
  if [[ -f /var/lib/incudal-database/migration.url ]]; then
    [[ -f /usr/local/libexec/incudal/legacy-database-startup.mjs && ! -L /usr/local/libexec/incudal/legacy-database-startup.mjs ]] || fail "database compatibility startup is missing"
    security_import=(--import=/usr/local/libexec/incudal/legacy-database-startup.mjs)
  fi
  /usr/bin/env \
    -u NODE_OPTIONS \
    -u NODE_PATH \
    -u LD_PRELOAD \
    -u BASH_ENV \
    -u ENV \
    PATH="$OTA_PATH" \
    HOME="$ROOT_CACHE_DIR" \
    NPM_CONFIG_CACHE="${ROOT_CACHE_DIR}/npm" \
    XDG_CACHE_HOME="${ROOT_CACHE_DIR}/xdg" \
    INCUDAL_APP_DIR="$app_dir" \
    INSTALL_DIR="$INSTALL_DIR" \
    SERVICE_NAME="incudal-backend" \
    /usr/bin/node "${security_import[@]}" "${app_dir}/${script}" "$task_id"
  local status=$?
  set -e

  apply_secure_ownership
  if [[ "$status" -eq 0 ]]; then
    verify_git_control migrate-retired-origin
    write_manifest
    # A successful rollback can restore an old-only helper before this process
    # migrates origin. Reconcile it now, while the current seal is complete,
    # so the next root task does not depend on another backend restart.
    local repository_parent repository_startup="${HELPER_DIR}/incudal-repository-source-startup"
    for repository_parent in / /usr /usr/local /usr/local/libexec "$HELPER_DIR"; do
      [[ -d "$repository_parent" && ! -L "$repository_parent" && $(/usr/bin/stat -c '%u:%g' "$repository_parent") == 0:0 && -z $(/usr/bin/find "$repository_parent" -maxdepth 0 -perm /022 -print) ]] || fail "untrusted repository startup parent"
    done
    [[ -f "$repository_startup" && ! -L "$repository_startup" && $(/usr/bin/stat -c '%u:%g:%a:%h' "$repository_startup") == 0:0:755:1 ]] || fail "untrusted repository startup helper"
    /usr/bin/env -i PATH=/usr/sbin:/usr/bin:/sbin:/bin LC_ALL=C /usr/bin/bash "$repository_startup"
  fi
  return "$status"
}

case "${1:-}" in
  verify-runtime)
    [[ "$#" -eq 1 && "$EUID" -eq 0 ]] || fail "runtime verification requires root and no arguments"
    verify_manifest
    verify_git_control
    printf 'INCUDAL_SEALED_RUNTIME_VERIFIED\n'
    ;;
  recovery-supervisor)
    [[ "$#" -eq 1 && "$EUID" -eq 0 ]] || fail "recovery supervisor requires root and no arguments"
    [[ -e /var/lib/incudal-backup/recovery-hold.json || -e /var/lib/incudal-backup/recovery-activation.json || -e /var/lib/incudal-backup/recovery-mapping.json || -e /var/lib/incudal-backup/recovery-supervisor.json ]] || exit 0
    exec 9>/var/lib/incudal-platform-operation.lock
    flock -n 9 || exit 0
    verify_manifest
    app_dir="$(resolve_app_dir)"
    [[ -f "$app_dir/server/dist/scripts/run-platform-recovery-supervisor.js" && ! -L "$app_dir/server/dist/scripts/run-platform-recovery-supervisor.js" ]] || fail "recovery supervisor missing"
    exec /usr/bin/env -u NODE_OPTIONS -u NODE_PATH -u LD_PRELOAD -u BASH_ENV -u ENV \
      PATH="$SYSTEM_PATH" INCUDAL_APP_DIR="$app_dir" NODE_ENV=production \
      /usr/bin/node "$app_dir/server/dist/scripts/run-platform-recovery-supervisor.js"
    ;;
  recovery-startup|recovery-ready)
    [[ "$#" -eq 1 && "$EUID" -eq 0 ]] || fail "recovery startup requires root and no arguments"
    # Ordinary first install has no activation journal and may not yet be sealed.
    # Never execute privileged recovery code before verifying its entire release.
    [[ -e /var/lib/incudal-backup/recovery-hold.json || -e /var/lib/incudal-backup/recovery-activation.json || -e /var/lib/incudal-backup/recovery-mapping.json ]] || exit 0
    verify_manifest
    app_dir="$(resolve_app_dir)"
    [[ -f "$app_dir/server/dist/scripts/run-platform-recovery-startup.js" && ! -L "$app_dir/server/dist/scripts/run-platform-recovery-startup.js" ]] || fail "recovery startup worker missing"
    recovery_phase="startup"
    [[ "$1" != recovery-ready ]] || recovery_phase="ready"
    exec /usr/bin/env -u NODE_OPTIONS -u NODE_PATH -u LD_PRELOAD -u BASH_ENV -u ENV \
      PATH="$SYSTEM_PATH" INCUDAL_APP_DIR="$app_dir" NODE_ENV=production \
      /usr/bin/node "$app_dir/server/dist/scripts/run-platform-recovery-startup.js" "$recovery_phase"
    ;;
  local-gateway)
    [[ "$#" -eq 2 && "$2" =~ ^[0-9a-f]{8}-([0-9a-f]{4}-){3}[0-9a-f]{12}$ ]] || fail "invalid local gateway task id"
    exec 9>/var/lib/incudal-platform-operation.lock
    flock -n 9 || fail "another platform maintenance task is running"
    [[ ! -e /var/lib/incudal-backup/recovery-hold.json ]] || fail "platform recovery is awaiting review"
    verify_manifest
    app_dir="$(resolve_app_dir)"
    exec /usr/bin/env -u NODE_OPTIONS -u NODE_PATH -u LD_PRELOAD -u BASH_ENV -u ENV \
      PATH="$SYSTEM_PATH" INCUDAL_APP_DIR="$app_dir" NODE_ENV=production \
      /usr/bin/node "$app_dir/server/dist/scripts/run-simple-gateway-setup.js" "$2"
    ;;
  gateway-task)
    [[ "$#" -eq 2 && "$2" =~ ^[0-9a-f]{8}-([0-9a-f]{4}-){3}[0-9a-f]{12}$ ]] || fail "invalid gateway task id"
    exec 9>/var/lib/incudal-platform-operation.lock
    flock -n 9 || fail "another platform maintenance task is running"
    verify_manifest
    app_dir="$(resolve_app_dir)"
    [[ -f "$app_dir/server/dist/scripts/run-gateway-installation-task.js" && ! -L "$app_dir/server/dist/scripts/run-gateway-installation-task.js" ]] || fail "gateway worker missing"
    exec /usr/bin/env -u NODE_OPTIONS -u NODE_PATH -u LD_PRELOAD -u BASH_ENV -u ENV -u PYTHONPATH -u PYTHONHOME \
      PATH="$SYSTEM_PATH" INCUDAL_APP_DIR="$app_dir" NODE_ENV=production \
      /usr/bin/node "$app_dir/server/dist/scripts/run-gateway-installation-task.js" "$2"
    ;;
  platform-backup)
    [[ "$#" -eq 2 && "$2" =~ ^[0-9a-f]{8}-([0-9a-f]{4}-){3}[0-9a-f]{12}$ ]] || fail "invalid platform task id"
    exec 9>/var/lib/incudal-platform-operation.lock
    # A successful restore receipt can reach the backend just before its root
    # worker exits and releases this lock. Keep the queued continuation alive
    # for that handoff; never overlap maintenance or wait without a deadline.
    flock -w 30 -E 75 9 || fail "platform maintenance lock did not become available within 30 seconds"
    verify_manifest
    app_dir="$(resolve_app_dir)"
    [[ -f "$app_dir/server/dist/scripts/run-platform-backup-task.js" && ! -L "$app_dir/server/dist/scripts/run-platform-backup-task.js" ]] || fail "platform worker missing"
    exec /usr/bin/env -u NODE_OPTIONS -u NODE_PATH -u LD_PRELOAD -u BASH_ENV -u ENV \
      PATH="$SYSTEM_PATH" INCUDAL_APP_DIR="$app_dir" NODE_ENV=production \
      /usr/bin/node "$app_dir/server/dist/scripts/run-platform-backup-task.js" "$2"
    ;;
  harden)
    [[ "$#" -eq 1 ]] || fail "harden accepts no arguments"
    apply_secure_ownership
    ;;
  seal)
    [[ "$#" -eq 1 ]] || fail "seal accepts no arguments"
    seal_release
    ;;
  update|rollback)
    [[ "$#" -eq 2 ]] || fail "task mode requires exactly one task id"
    run_task "$1" "$2"
    ;;
  *)
    fail "usage: incudal-online-task {harden|seal|update TASK_ID|rollback TASK_ID}"
    ;;
esac
