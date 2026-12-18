#!/usr/bin/env bash
# Called only from the owner-invoked verified package installation/update.
set -Eeuo pipefail
[[ $EUID -eq 0 ]] || { echo 'Run as root.' >&2; exit 1; }
root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd -P)
[[ "$root" == /opt/incudal || "$root" == /opt/incudal/releases/* ]] || exit 1
source=/usr/local/libexec/incudal/database-compat-runtime
target=/usr/local/libexec/incudal/host-credentials-runtime
if [[ -e "$target" ]]; then
  [[ -d "$target" && ! -L "$target" && $(stat -c %u "$target") == 0 && -z $(find "$target" -maxdepth 0 -perm /022 -print -quit) ]] || exit 1
fi
[[ -d "$source" && ! -L "$source" && $(stat -c %u "$source") == 0 && -f "$source/manifest.json" ]] || exit 1
for name in host-credentials-startup.mjs host-credentials-loader.mjs; do
  path="$root/scripts/$name"
  [[ -f "$path" && ! -L "$path" && $(stat -c '%u:%h' "$path") == 0:1 && -z $(find "$path" -perm /022 -print -quit) ]] || exit 1
done
source_hash=$({ cat "$source/source.hash"; sha256sum "$root/scripts/host-credentials-startup.mjs" "$root/scripts/host-credentials-loader.mjs"; } | sha256sum | awk '{print $1}')
if [[ ! -f "$target/source.hash" || $(cat "$target/source.hash") != "$source_hash" ]]; then
  stage=$(mktemp -d /usr/local/libexec/incudal/.host-credentials-runtime-XXXXXX)
  trap 'if [[ -n "$stage" && "$stage" == /usr/local/libexec/incudal/.host-credentials-runtime-* && -d "$stage" && ! -L "$stage" ]]; then rm -rf -- "$stage"; fi' EXIT
  cp -a "$source/." "$stage/"
  for name in host-credentials-startup.mjs host-credentials-loader.mjs; do install -o root -g root -m 0644 "$root/scripts/$name" "$stage/$name"; done
  /usr/bin/chown -R root:root "$stage"; chmod -R go-w "$stage"; chmod 0755 "$stage"
  python3 -I -B - "$stage" <<'PY'
import hashlib,json,pathlib,sys
root=pathlib.Path(sys.argv[1]);files={};links={}
for path in sorted(root.rglob('*')):
    relative=str(path.relative_to(root))
    if relative in ('manifest.json','source.hash'):continue
    if path.is_symlink():
        if not path.resolve().is_relative_to(root):raise ValueError('Host credential runtime link escapes its root')
        links[relative]=str(path.readlink())
    elif path.is_file():files[relative]=hashlib.sha256(path.read_bytes()).hexdigest()
(root/'manifest.json').write_text(json.dumps({'version':1,'files':files,'links':links},separators=(',',':')))
PY
  printf '%s\n' "$source_hash" > "$stage/source.hash"
  if [[ -e "$target" ]]; then
    [[ -d "$target" && ! -L "$target" && $(stat -c %u "$target") == 0 && -z $(find "$target" -maxdepth 0 -perm /022 -print -quit) ]] || exit 1
    previous="$target.before"
    if [[ -e "$previous" ]]; then
      [[ -d "$previous" && ! -L "$previous" && $(stat -c %u "$previous") == 0 ]] || exit 1
      rm -rf -- "$previous"
    fi
    mv "$target" "$previous"
  fi
  mv "$stage" "$target";stage="";trap - EXIT
fi
install -d -o root -g root -m 0755 /etc/systemd/system/incudal-backend.service.d
# Old installers overwrite their own drop-in/runtime; keep a separate final override.
cat > /etc/systemd/system/incudal-backend.service.d/zzzz-host-credentials.conf <<'EOF'
[Service]
Environment="NODE_OPTIONS=--import=/usr/local/libexec/incudal/legacy-database-startup.mjs --import=/usr/local/libexec/incudal/host-credentials-runtime/host-credentials-startup.mjs"
EOF
chmod 0644 /etc/systemd/system/incudal-backend.service.d/zzzz-host-credentials.conf
