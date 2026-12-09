#!/usr/bin/env bash
# Refresh only an already-installed local gateway; preserve keys and peers.
set -euo pipefail
[[ $EUID -eq 0 ]] || { echo 'Run gateway refresh as root.' >&2; exit 1; }
script_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
if [[ -f /etc/wireguard/incudal-mgmt.conf && -f /usr/local/sbin/incudal-onboarding-gateway ]]; then
  test -s "$script_dir/onboarding-gateway.py"
  install -d -o root -g root -m 0755 /usr/local/libexec/incudal-onboarding-dns
  for tool in refresh-host-gateway-endpoint.py install-host-gateway-dns.sh; do
    [[ -f "$script_dir/$tool" && ! -L "$script_dir/$tool" ]] || exit 1
    install -o root -g root -m 0644 "$script_dir/$tool" "/usr/local/libexec/incudal-onboarding-dns/$tool"
  done
  [[ -f "$script_dir/../server/templates/alpine-ssh-security.sh" && ! -L "$script_dir/../server/templates/alpine-ssh-security.sh" ]] || exit 1
  install -o root -g root -m 0644 "$script_dir/../server/templates/alpine-ssh-security.sh" /usr/local/libexec/incudal-onboarding-dns/alpine-ssh-security.sh
  [[ -f "$script_dir/../server/templates/host-security-maintenance.py" && ! -L "$script_dir/../server/templates/host-security-maintenance.py" ]] || exit 1
  install -o root -g root -m 0644 "$script_dir/../server/templates/host-security-maintenance.py" /usr/local/libexec/incudal-onboarding-dns/host-security-maintenance.py
  [[ -f "$script_dir/../server/templates/host-kernel-maintenance.py" && ! -L "$script_dir/../server/templates/host-kernel-maintenance.py" ]] || exit 1
  install -o root -g root -m 0644 "$script_dir/../server/templates/host-kernel-maintenance.py" /usr/local/libexec/incudal-onboarding-dns/host-kernel-maintenance.py
  [[ -f "$script_dir/../server/templates/host-kernel-reconciliation.py" && ! -L "$script_dir/../server/templates/host-kernel-reconciliation.py" ]] || exit 1
  install -o root -g root -m 0644 "$script_dir/../server/templates/host-kernel-reconciliation.py" /usr/local/libexec/incudal-onboarding-dns/host-kernel-reconciliation.py
  install -o root -g root -m 0755 "$script_dir/onboarding-gateway.py" /usr/local/sbin/incudal-onboarding-gateway
  if ! /usr/bin/python3 -I -B /usr/local/sbin/incudal-onboarding-gateway --prepare-heartbeat-relay; then
    echo 'HEARTBEAT_RELAY_WAITING_CHANNEL: trusted standby heartbeat preparation did not complete.' >&2
  fi
  echo 'Local management gateway code refreshed; keys and peers preserved.'
fi
