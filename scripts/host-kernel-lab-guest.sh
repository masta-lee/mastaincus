#!/usr/bin/env bash
# Runs only inside a newly provisioned public Alpine test VM.
set -Eeuo pipefail
umask 077
root=/root/incudal-kernel-lab
state=/var/lib/incudal-kernel-native-evidence
kernel=/boot/vmlinuz-virt
initrd=/boot/initramfs-virt
requested_phase=${1:-unknown}
trap 'printf "E04_GUEST_FAILURE phase=%s line=%s\n" "$requested_phase" "$LINENO" >&2' ERR
cd "$root"
[[ $EUID == 0 && $# == 1 && $(cat /var/lib/cloud/data/instance-id) == "kernel-$(cat "$root/id")" ]]
[[ $(cat /sys/class/block/vda/serial) == "e04-$(cut -c1-12 "$root/id")" ]]
release=$(cat /etc/alpine-release)
[[ $(uname -m) == "$(cat "$root/arch")" && ( $release == 3.24.3 || $release == 3.25.0 ) ]]
[[ ! -e /opt/incudal && ! -e /var/lib/incudal-gateway-controller ]]
candidate_version=${PAYINCUS_KERNEL_LAB_CANDIDATE:-6.18.66-r0}
case "$release:$candidate_version" in 3.24.3:6.18.66-r0|3.24.3:6.18.67-r0|3.24.3:6.18.68-r0|3.25.0:7.3.9-r0) ;; *) printf '%s\n' HARDENING_KERNEL_NATIVE_EXPECTED_VERSION_REQUIRED >&2; exit 1 ;; esac
export PAYINCUS_HOST_KERNEL_NATIVE=1 PAYINCUS_HOST_KERNEL_DISPOSABLE_VM=1 PAYINCUS_KERNEL_EXPECTED_CANDIDATE="$candidate_version"
original=6.18.58-0-virt
if [[ $release == 3.25.0 ]]; then
    if [[ $1 == setup ]]; then
        original=$(uname -r)
        printf 'E04_GUEST_KERNEL release=%s original=%s target=%s\n' "$release" "$original" "$candidate_version" >&2
        [[ $original =~ ^7\.3\.(0|[1-9][0-9]*)-(0|[1-9][0-9]*)-virt$ && ${BASH_REMATCH[1]} -lt 9 ]]
        [[ ! -e $root/original.release ]]
        printf '%s\n' "$original" > "$root/original.release"
    else
        [[ -f $root/original.release && ! -L $root/original.release && $(stat -c %u:%a "$root/original.release") == 0:600 ]]
        original=$(cat "$root/original.release")
        [[ $original =~ ^7\.3\.(0|[1-9][0-9]*)-(0|[1-9][0-9]*)-virt$ && ${BASH_REMATCH[1]} -lt 9 ]]
    fi
fi
branch=${release%.*}
original_version=${original%-virt}
original_version=${original_version%-*}-r${original_version##*-}
candidate=${candidate_version%-r0}-0-virt
# Emit only the phase and failing line. The host prints these two safe fields.
installed_kernel() { apk info -v | grep -Fx "linux-virt-$1" >/dev/null; }
phase() { bash "$root/test-host-kernel-boot-native.sh" "$1" > "$root/phase-$1.out"; }
prepare_grub() {
    [[ $(uname -r) == "$original" && ! -e "$state" && ! -e "$root/original-kernel" ]]
    [[ $(findmnt -n -o FSTYPE /boot) == vfat && $(findmnt -n -o FSTYPE /) == ext4 ]]
    cp "$kernel" "$root/original-kernel"
    cp "$initrd" "$root/original-initrd"
    sha256sum "$root/original-kernel" "$root/original-initrd" > "$root/original.sha256"
    sed -n '/^[^#]/p' /etc/apk/repositories | grep -Fq "/v$branch/main"
    grep -Eq "^[^#]+/v$branch/community/?$" /etc/apk/repositories ||
        printf '%s\n' "https://dl-cdn.alpinelinux.org/alpine/v$branch/community" >> /etc/apk/repositories
    apk add --no-cache --no-progress bash python3 grub-efi incus incus-client incus-openrc \
        lxcfs lxcfs-openrc apparmor apparmor-openrc apparmor-utils apparmor-profiles-abstractions \
        apparmor-profiles-tunables dbus dbus-openrc chrony chrony-openrc util-linux openssl \
        kmod wireguard-tools ca-certificates iproute2 nftables iputils-ping
    installed_kernel "$original_version"
    sha256sum -c "$root/original.sha256"
    cmp "$root/original-kernel" "$kernel"; cmp "$root/original-initrd" "$initrd"
    [[ -x /etc/init.d/incusd && ! -e /etc/init.d/incus ]]
    rc-update add cgroups boot
    rc-update add apparmor boot
    for service in dbus chronyd lxcfs incusd; do rc-update add "$service" default; done
    # Use the distro OpenRC ordering. Incus and LXCFS must be available at
    # the next boot, before any product transaction or customer inventory.
    [[ ! -e /var/lib/incudal-kernel-native.disposable && ! -e /etc/incudal-onboarding-id ]]
    printf 'payincus-disposable-kernel-v1\n' > /var/lib/incudal-kernel-native.disposable
    cat "$root/id" > /etc/incudal-onboarding-id
    mkdir -m 700 "$root/original-boot"
    cp -p "$kernel" "$initrd" /boot/config-"$original" /boot/System.map-"$original" "$root/original-boot/"
    local old_esp modules console efi
    old_esp=$(findmnt -n -o SOURCE /boot)
    modules=$(tr ' ' '\n' < /proc/cmdline | grep -E '^modules=[a-z0-9_,.-]+$')
    [[ $modules == *ext4* && $modules != *$'\n'* ]]
    case $(uname -m) in x86_64) console=ttyS0; efi=x86_64-efi ;; aarch64) console=ttyAMA0; efi=arm64-efi ;; *) return 1 ;; esac
    python3 -I -B - <<'PY'
from pathlib import Path
p=Path('/etc/fstab')
lines=p.read_text().splitlines(); matches=[]
for i,line in enumerate(lines):
    fields=line.split()
    if len(fields)==6 and fields[1]=='/boot' and fields[2]=='vfat':
        fields[1]='/boot/efi'; matches.append(i); lines[i]='\t'.join(fields)
assert len(matches)==1 and sum(r.split()[1]=='/boot/efi' for r in lines if r.strip() and not r.lstrip().startswith('#'))==1
p.write_text('\n'.join(lines)+'\n')
PY
    umount /boot
    [[ -z $(ls -A /boot) ]]
    mkdir /boot/efi /boot/grub; mount /boot/efi
    [[ $(findmnt -n -o SOURCE /boot/efi) == "$old_esp" ]]
    cp -p "$root/original-boot/"* /boot/
    cat > /etc/default/grub <<EOF
GRUB_TIMEOUT=1
GRUB_DISABLE_RECOVERY=true
GRUB_DISABLE_SUBMENU=y
GRUB_DISABLE_OS_PROBER=true
GRUB_CMDLINE_LINUX_DEFAULT="$modules rootfstype=ext4 console=$console apparmor=1 security=apparmor lsm=landlock,yama,apparmor,bpf"
EOF
    chmod 644 /etc/default/grub
    grub-install --target="$efi" --efi-directory=/boot/efi --bootloader-id=incudal-e04 --removable --no-nvram
    grub-mkconfig -o /boot/grub/grub.cfg
    grub-script-check /boot/grub/grub.cfg
    python3 -I -B - <<'PY'
import importlib.util
from pathlib import Path
spec=importlib.util.spec_from_file_location('kernel',Path.cwd()/'host-kernel-maintenance.py')
kernel=importlib.util.module_from_spec(spec);spec.loader.exec_module(kernel)
args=kernel.linux_arguments(Path('/boot/grub/grub.cfg').read_bytes(),'grub','linux-virt')
assert len([a for a in args if a.startswith('modules=') and 'ext4' in a.split('=',1)[1].split(',')])==1
assert 'rootfstype=ext4' in args
(Path.cwd()/'expected-args').write_text(' '.join(args))
PY
    date -u +%s > "$root/setup-finished"
    if [[ $release == 3.25.0 ]]; then
        INCUDAL_HOST_NETWORK_LAB=1 python3 -I -B "$root/test-host-management-network-live.py" > "$root/ipv4-management-network.out"
        python3 -c 'import json,sys; result=json.load(open(sys.argv[1])); assert all(result.get(key) is True for key in ["passed","privateNetworkNamespaces","realWireGuard","realPinnedSsh","realUdpRoundTrip"])' "$root/ipv4-management-network.out"
    fi
    sync
}
clock_ready() {
    LC_ALL=C chronyc -n tracking | python3 -c '
import math,re,sys
text=sys.stdin.read(8193)
rows=re.findall(r"^System time\s*:\s*(.*?)\s*$",text,re.M)
leaps=re.findall(r"^Leap status\s*:\s*(.*?)\s*$",text,re.M)
offset=re.fullmatch(r"([0-9.]+) seconds (?:fast|slow) of NTP time",rows[0]) if len(rows)==1 else None
try: value=float(offset[1]) if offset else None
except ValueError: sys.exit(1)
sys.exit(0 if len(text)<=8192 and leaps==["Normal"] and value is not None and math.isfinite(value) and value<=5 else 1)
'
}
host_idle() {
    python3 -I -B - "$root/host-kernel-maintenance.py" <<'PY'
import importlib.util,sys
spec=importlib.util.spec_from_file_location('native_host_idle',sys.argv[1])
kernel=importlib.util.module_from_spec(spec);spec.loader.exec_module(kernel)
try:
    kernel.empty_remote()
except ValueError as error:
    sys.exit(1 if str(error)=='HARDENING_KERNEL_HOST_BUSY' else 2)
PY
}
host_ready() {
    [[ $(findmnt -n -o FSTYPE /boot/efi) == vfat && $(findmnt -n -o FSTYPE /) == ext4 ]]
    [[ $(cat /sys/module/apparmor/parameters/enabled) == Y ]]
    local args
    args=$(cat /proc/cmdline); [[ "${args#BOOT_IMAGE=/boot/vmlinuz-virt }" == "$(cat "$root/expected-args")" ]]
    rc-service incusd status
    rc-service lxcfs status
    [[ -e /var/lib/lxcfs/proc/meminfo && -f /usr/share/lxc/config/common.conf.d/00-lxcfs.conf ]]
    incus query 'local:/1.0/instances?recursion=1&all-projects=true' | python3 -c 'import sys,json; assert json.load(sys.stdin)==[]'
    local idle_code
    for round in $(seq 1 45); do
        idle_code=0; host_idle || idle_code=$?
        [[ $idle_code == 0 || $idle_code == 1 ]] || return "$idle_code"
        if [[ $idle_code == 0 ]]; then
            if clock_ready; then return; fi
        fi
        sleep 2
    done
    return 1
}
case "$1" in
    setup) prepare_grub ;;
    base)
        [[ $(uname -r) == "$original" ]]
        host_ready
        sha256sum -c "$root/original.sha256";cmp "$root/original-kernel" "$kernel";cmp "$root/original-initrd" "$initrd"
        cat /proc/sys/kernel/random/boot_id > "$root/baseline-boot"
        cat /proc/cmdline > "$root/baseline-cmdline"
        ;;
    pre-rollback)
        host_ready; phase prepare; phase rollback
        cmp "$root/original-kernel" "$kernel";cmp "$root/original-initrd" "$initrd"
        [[ $(cat /proc/sys/kernel/random/boot_id) == "$(cat "$root/baseline-boot")" ]] ;;
    prepare-activation|subsequent-prepare-activation)
        phase prepare
        installed_kernel "$candidate_version"; [[ $(uname -r) == "$original" ]]
        cmp -s "$root/original-kernel" "$kernel" && exit 1
        touch "$root/reboot-request";sync; phase reboot ;;
    activated|subsequent-activated)
        [[ $(uname -r) == "$candidate" && -f "$root/reboot-request" ]]
        [[ $(cat /proc/sys/kernel/random/boot_id) != "$(cat "$root/baseline-boot")" ]]
        host_ready; phase verify; phase complete
        cat /proc/sys/kernel/random/boot_id > "$root/candidate-boot"
        # Boot original bytes on separate read-only FAT media, on the same
        # root disk. GRUB still gives Linux the identical BOOT_IMAGE path.
        args=$(cat "$root/expected-args"); printf 'search --no-floppy --label E04RETURN --set=root\nlinux /boot/vmlinuz-virt %s\ninitrd /boot/initramfs-virt\nboot\n' "$args" > "$root/fallback.cfg"
        grub-script-check "$root/fallback.cfg"
        if [[ $(uname -m) == x86_64 ]]; then platform=x86_64-efi;else platform=arm64-efi;fi
        grub-mkstandalone -O "$platform" -o "$root/fallback.efi" "boot/grub/grub.cfg=$root/fallback.cfg"
        sha256sum "$root/fallback.efi" "$root/original-kernel" "$root/original-initrd" > "$root/fallback.sha256"
        ;;
    post-rollback)
        [[ $(uname -r) == "$original" && $(cat /proc/cmdline) == "$(cat "$root/baseline-cmdline")" ]]
        [[ $(cat /proc/sys/kernel/random/boot_id) != "$(cat "$root/candidate-boot")" ]]
        host_ready; phase rollback; host_ready;cmp "$root/original-kernel" "$kernel";cmp "$root/original-initrd" "$initrd"
        installed_kernel "$candidate_version"
        ;;
    qualification-summary)
        [[ $(uname -r) == "$candidate" ]]
        host_ready
        if [[ $release == 3.25.0 ]]; then
            INCUDAL_HOST_NETWORK_LAB=1 python3 -I -B "$root/test-host-management-network-live.py" > "$root/ipv4-management-network-after-subsequent-patch.out"
            python3 -c 'import json,sys; result=json.load(open(sys.argv[1])); assert all(result.get(key) is True for key in ["passed","privateNetworkNamespaces","realWireGuard","realPinnedSsh","realUdpRoundTrip"])' "$root/ipv4-management-network-after-subsequent-patch.out"
        fi
        phase summary
        ;;
    *) exit 2 ;;
esac
