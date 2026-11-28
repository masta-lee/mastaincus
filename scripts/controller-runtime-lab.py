#!/usr/bin/env python3
"""One disposable Debian controller. Only fixed, sanitized events reach CI."""

import base64
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import subprocess
import sys
import tarfile
import time
import uuid

IMAGE_URL = ('https://cloud.debian.org/images/cloud/trixie/20261103-2651/'
             'debian-13-genericcloud-amd64-20261103-2651.qcow2')
IMAGE_SHA = 'de9d63f5e5ec5927d7548bc05b6043b87457b8c1cb9bcb95365168e8d0293b4f'
GUEST = Path('/root/controller-runtime-lab')
JOURNAL = Path('/var/lib/incudal-system-security/runtime-maintenance.json')
BOOT_ID = Path('/proc/sys/kernel/random/boot_id')
PHASES = ('install', 'candidate', 'installed', 'reboot', 'database', 'client', 'recovery', 'complete')


def need(condition, code):
    if not condition:
        raise ValueError(code)


def digest(path):
    with path.open('rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()


def save(path, value):
    with path.open('x', encoding='utf8') as handle:
        json.dump(value, handle, sort_keys=True)
        handle.flush()
        os.fsync(handle.fileno())
    fd = os.open(path.parent, os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def run(args, timeout, **kwargs):
    return subprocess.run(args, check=True, timeout=timeout, **kwargs)


def guest_event(scope, phase, status, reason=''):
    # Never export logs, request parameters, SQL, SSH keys or stage artifacts.
    need(phase in PHASES and status in ('begin', 'pass', 'fail'), 'UNEXPECTED_EVENT')
    if not re.fullmatch(r'[A-Z][A-Z0-9_]{1,199}', reason):
        reason = ''
    env = {'challenge': scope['challenge'], 'phase': phase, 'status': status, 'reason': reason}
    msg = '\nINCUDAL_RUNTIME_LAB ' + json.dumps(env, separators=(',', ':')) + '\n'
    with open('/dev/ttyS0', 'wb', buffering=0) as serial:
        serial.write(msg.encode())


def capture_native_query_diagnostics(module, directory):
    original_command, original_popen = module.command, module.subprocess.Popen
    def checked_command(args, timeout=90, *, preserve_whitespace=False):
        last = None
        started = time.monotonic()
        def launch(*positional, **keywords):
            nonlocal last
            process = original_popen(*positional, **keywords)
            last = process
            original_poll, original_wait = process.poll, process.wait
            def capture():
                try:
                    output, errors = keywords['stdout'], keywords['stderr']
                    stdout_size, stderr_size = os.fstat(output.fileno()).st_size, os.fstat(errors.fileno()).st_size
                    out, err = os.pread(output.fileno(), min(stdout_size, 8192), 0), os.pread(errors.fileno(), min(stderr_size, 8192), 0)
                    process.native_query_diagnostic = {
                        'program': Path(args[0]).name, 'arguments': [str(value) for value in args[1:]],
                        'exit': process.returncode, 'windowSeconds': timeout,
                        'elapsedSeconds': time.monotonic() - started,
                        'stdoutBytes': stdout_size, 'stderrBytes': stderr_size,
                        'stdoutPrefixSha256': hashlib.sha256(out).hexdigest(),
                        'stderrPrefixSha256': hashlib.sha256(err).hexdigest(),
                        'stdoutPrefixBase64': base64.b64encode(out).decode(),
                        'stderrPrefixBase64': base64.b64encode(err).decode()}
                except (OSError, ValueError, KeyError):
                    process.native_query_diagnostic = {'program': Path(args[0]).name, 'exit': process.returncode,
                        'windowSeconds': timeout, 'elapsedSeconds': time.monotonic() - started, 'captureUnavailable': True}
            def poll(*values, **options):
                value = original_poll(*values, **options)
                if value is not None:
                    capture()
                return value
            def wait(*values, **options):
                value = original_wait(*values, **options)
                capture()
                return value
            process.poll, process.wait = poll, wait
            return process
        module.subprocess.Popen = launch
        try:
            return original_command(args, timeout=timeout, preserve_whitespace=preserve_whitespace)
        except BaseException as error:
            diagnostic = getattr(last, 'native_query_diagnostic', None)
            if diagnostic is not None:
                trace, command_frame = error.__traceback__, None
                while trace is not None:
                    if trace.tb_frame.f_code is original_command.__code__:
                        command_frame = trace.tb_frame.f_locals
                        break
                    trace = trace.tb_next
                output_size = diagnostic.get('stdoutBytes', 0) + diagnostic.get('stderrBytes', 0)
                if output_size > 2 * 1024 * 1024:
                    kind = 'output_limit'
                elif command_frame is not None and command_frame.get('failed') is True:
                    kind = 'timeout'
                elif str(error) == 'SYSTEM_SECURITY_PACKAGE_CHILD_PENDING':
                    kind = 'child_pending'
                elif type(diagnostic.get('exit')) is int and diagnostic['exit'] != 0:
                    kind = 'exit'
                else:
                    kind = 'unclassified'
                diagnostic['failureKind'] = kind
                # Full command arguments and bounded native prefixes are kept
                # only in this disposable guest's root-private result file.
                save(directory / 'native-query-failure.json', diagnostic)
                (directory / 'native-query-failure.json').chmod(0o600)
            raise
        finally:
            module.subprocess.Popen = original_popen
    module.command = checked_command


def failure_reason(error):
    reason = str(error)
    if not re.fullmatch(r'[A-Z][A-Z0-9_]{1,100}', reason):
        return type(error).__name__.upper()
    archive_error = reason == 'SYSTEM_SECURITY_ARCHIVE_UNREVIEWED'
    query_error = reason == 'SYSTEM_SECURITY_PACKAGE_QUERY_FAILED'
    untrusted_error = reason == 'SYSTEM_SECURITY_UNTRUSTED_PATH'
    if not reason.startswith('SYSTEM_SECURITY_'):
        return reason
    # Report the checked product line and fixed file attributes only. Never
    # emit the raw pathname, command, traceback, file contents or environment.
    rejected, caller = None, None
    locations, seen = [], set()
    for _ in range(4 if archive_error else 1):
        if error is None or id(error) in seen:
            break
        seen.add(id(error))
        trace = error.__traceback__
        for _ in range(64):
            if trace is None:
                break
            if Path(trace.tb_frame.f_code.co_filename).name == 'system-security-inventory.py':
                caller, rejected = rejected, trace
                locations.append(trace)
            trace = trace.tb_next
        # The native decoder deliberately hides its exception context from
        # public traceback output. Its checked refusal line remains useful.
        error = error.__context__
    if rejected is None:
        return reason
    reason += '_L' + str(rejected.tb_lineno)
    if caller is not None:
        reason += '_FROM' + str(caller.tb_lineno)
    frame = rejected.tb_frame.f_locals
    if not archive_error and not query_error and not untrusted_error:
        return reason
    if query_error:
        diagnostic = getattr(frame.get('process'), 'native_query_diagnostic', None)
        if not isinstance(diagnostic, dict):
            return reason
        program = diagnostic.get('program')
        programs = {'apt-get', 'apt-cache', 'dpkg-query', 'dpkg', 'gpgv', 'node', 'psql', 'pg_dump', 'pg_restore', 'gpg', 'curl', 'tar', 'localedef', 'systemctl'}
        if program in programs:
            reason += '_' + program.replace('-', '_').upper()
        kind = diagnostic.get('failureKind')
        if kind in ('timeout', 'output_limit', 'exit', 'child_pending', 'unclassified'):
            reason += '_' + kind.upper()
        status = diagnostic.get('exit')
        if type(status) is int and -255 <= status <= 255:
            reason += '_EXIT' + ('NEG' + str(-status) if status < 0 else str(status))
        for key, label in (('stdoutBytes', 'OUT'), ('stderrBytes', 'ERR')):
            value = diagnostic.get(key)
            if type(value) is int and 0 <= value < 10**12:
                reason += '_' + label + str(value)
        if len(reason) > 199:
            return 'SYSTEM_SECURITY_PACKAGE_QUERY_FAILED_L' + str(rejected.tb_lineno)
        return reason
    if archive_error:
        def detail(token):
            nonlocal reason
            if len(reason) + len(token) + 1 <= 199:
                reason += '_' + token

        # Hash only bounded in-memory ar bytes. No file is opened for diagnosis.
        for location in locations:
            values = location.tb_frame.f_locals
            raw = values.get('raw', values.get('data'))
            if (type(raw) is bytes and 8 < len(raw) <= 256 * 1024**2
                    and raw[:8] == b'!<arch>\n'):
                detail('H' + hashlib.sha256(raw).hexdigest().upper())
                detail('RAW' + str(len(raw)))
                break
        part = frame.get('part')
        if part in ('control', 'data'):
            detail(part.upper())
        limit = frame.get('limit')
        if type(limit) is int and 0 < limit <= 256 * 1024**2:
            detail('LIMIT' + str(limit))
        archive = frame.get('archive')
        if type(archive) is bytes and len(archive) <= 256 * 1024**2 + 1:
            detail('BYTES' + str(len(archive)))
        programs = {'usr/bin/node': 'NODEJS',
                    'usr/lib/postgresql/16/bin/postgres': 'PG16',
                    'usr/lib/postgresql/16/bin/psql': 'PGCLIENT16'}
        labels = set()
        for location in locations:
            values = location.tb_frame.f_locals
            names = values.get('wanted', values.get('names'))
            if type(names) in (list, tuple, set, frozenset) and len(names) <= 16:
                for name, label in programs.items():
                    if name in names:
                        labels.add(label)
        for label in sorted(labels):
            detail(label)
        return reason
    info = frame.get('info')
    if isinstance(info, os.stat_result):
        reason += f'_M{info.st_mode:o}_U{info.st_uid}_G{info.st_gid}_N{info.st_nlink}_B{info.st_size}'
    # Limit reported names to fixed, public installation paths.
    files = {
        '/opt/incudal/.env': 'PANEL_ENV',
        '/opt/incudal/server/dist/app.js': 'BACKEND_ENTRY',
        '/var/lib/incudal-system-security': 'MAINTENANCE_DIR',
        '/var/lib/incudal-system-security/runtime-integrity.json': 'INTEGRITY_RECEIPT',
        '/var/cache/apt/archives': 'APT_CACHE',
        '/usr/share/keyrings/debian-archive-keyring.gpg': 'DEBIAN_LEGACY_KEYRING',
        '/usr/share/keyrings/debian-archive-keyring.pgp': 'DEBIAN_KEYRING',
        '/etc/postgresql/16/main/postgresql.conf': 'PG_CONFIG',
        '/etc/postgresql/16/main/pg_hba.conf': 'PG_HBA',
        '/etc/postgresql/16/main/start.conf': 'PG_START',
        '/etc/postgresql/16/main/pg_ctl.conf': 'PG_CTL',
        '/var/lib/postgresql/16/main/postgresql.auto.conf': 'PG_AUTO',
    }
    for key in ('path', 'root', 'cache', 'file'):
        value = frame.get(key)
        if isinstance(value, (Path, str)) and str(value) in files:
            return reason + '_' + files[str(value)]
    return reason


def guest_scope(scope):
    identity = scope['id']
    need(re.fullmatch('[a-f0-9]{32}', identity) and re.fullmatch('[a-f0-9]{48}', scope['challenge']),
         'INVALID_GUEST_SCOPE')
    need(os.geteuid() == 0, 'UNEXPECTED_GUEST_USER')
    need(Path('/sys/class/dmi/id/product_uuid').read_text().strip().lower() ==
         str(uuid.UUID(hex=identity)), 'UNEXPECTED_GUEST_UUID')
    need(Path('/sys/class/block/vda/serial').read_text().strip() ==
         'r6-' + identity[:12], 'UNEXPECTED_GUEST_DISK')
    need(Path('/var/lib/cloud/data/instance-id').read_text().strip() ==
         'runtime-' + identity, 'UNEXPECTED_CLOUD_INSTANCE')
    need(Path('/etc/os-release').read_text().find('VERSION_ID="13"') >= 0, 'UNEXPECTED_GUEST_OS')
    need(run(['getconf', 'GNU_LIBC_VERSION'], 10, capture_output=True).stdout.strip() == b'glibc 2.41',
         'UNEXPECTED_LIBC_SERIES')
    need(re.fullmatch('[a-f0-9]{40}', scope['commit']) and
         scope['package'] == 'incudal-v1.8.14-test.' + scope['commit'][:7] + '-linux-amd64.tar.gz',
         'UNEXPECTED_PACKAGE')


def apt_preferences(names, version):
    need(re.fullmatch(r'[0-9][a-z0-9A-Z.:+~-]{0,96}', version), 'INVALID_BASELINE_VERSION')
    return 'Package: ' + ' '.join(names) + '\nPin: version ' + version + '\nPin-Priority: 1001\n'


def check_network_profile(scope):
    run(['systemctl', 'is-active', '--quiet', 'runtime-lab-network.service'], 15)
    result = run(['systemctl', 'show', 'systemd-networkd.service',
                  '-p', 'LoadState', '-p', 'ActiveState', '-p', 'MainPID', '-p', 'DropInPaths'],
                 15, capture_output=True, text=True)
    state = dict(line.split('=', 1) for line in result.stdout.splitlines())
    need(state.get('LoadState') == 'loaded', 'LAB_NETWORKD_LOAD_STATE_CHANGED')
    need(state.get('ActiveState') == 'inactive' and state.get('MainPID') == '0', 'LAB_NETWORKD_RUNNING')
    need(state.get('DropInPaths') == '', 'LAB_NETWORKD_DROPIN_PRESENT')
    links = json.loads(run(['ip', '-j', 'link', 'show'], 15, capture_output=True).stdout)
    mac = '02:00:66:' + ':'.join(scope['id'][i:i + 2] for i in (0, 2, 4))
    matching = [link for link in links if link.get('address') == mac]
    need(len(matching) == 1 and type(matching[0].get('ifindex')) is int and matching[0]['ifindex'] > 0
         and isinstance(matching[0].get('ifname'), str) and matching[0]['ifname'], 'LAB_STATIC_LINK_CHANGED')
    link = matching[0]
    addresses = json.loads(run(['ip', '-j', '-4', 'addr', 'show', 'dev', link['ifname']],
                               15, capture_output=True).stdout)
    need(len(addresses) == 1 and addresses[0].get('ifindex') == link['ifindex']
         and addresses[0].get('ifname') == link['ifname']
         and any(a.get('family') == 'inet' and a.get('local') == '10.0.2.15' and a.get('prefixlen') == 24
                 for a in addresses[0]['addr_info']), 'LAB_STATIC_ADDRESS_CHANGED')
    routes = json.loads(run(['ip', '-j', '-4', 'route', 'show', 'default'], 15, capture_output=True).stdout)
    need(len(routes) == 1 and routes[0].get('dev') == link['ifname']
         and routes[0].get('gateway') == '10.0.2.2', 'LAB_STATIC_ROUTE_CHANGED')


def install(scope):
    mount = GUEST / 'input'
    mount.mkdir(mode=0o700)
    run(['mount', '-o', 'ro,nosuid,nodev,noexec', '/dev/disk/by-label/RUNTIMEPKG', str(mount)], 20)
    package = mount / scope['package']
    need(not Path('/opt/incudal').exists() and digest(package) == scope['tarSha256'], 'NOT_FRESH_OR_PACKAGE_CHANGED')
    cache = Path('/tmp/incudal')
    cache.mkdir(mode=0o700)
    for name in (package.name, package.name + '.sig'):
        shutil.copyfile(mount / name, cache / name)
    (cache / (package.name + '.sha256')).write_text(scope['tarSha256'] + '  ' + package.name + '\n')
    with tarfile.open(package, 'r:gz') as archive:
        installers = [m for m in archive if m.name.removeprefix('./') == 'scripts/install-panel.sh']
        need(len(installers) == 1 and installers[0].isfile() and installers[0].uid == 0 and
             not installers[0].mode & 0o022 and installers[0].size <= 1024**2, 'INVALID_INSTALLER')
        (GUEST / 'installer.sh').write_bytes(archive.extractfile(installers[0]).read())

    # Freeze only the four real pre-update versions in this new test machine
    # so installer prerequisites cannot consume the patch before the test.
    before = run(['dpkg-query', '-W', '-f=' + chr(36) + '{Version}', 'libc6'], 20,
                 capture_output=True, text=True).stdout
    names = ['libc6', 'libc-bin', 'libc-l10n', 'locales', 'locales-all']
    preferences = Path('/etc/apt/preferences.d/99-incudal-runtime-test')
    original = apt_preferences(names, before)
    with preferences.open('x') as stream:
        stream.write(original)
    prefs = {'DEBIAN_FRONTEND': 'noninteractive', 'ONBOARDING_PUBLIC_HOST': 'gateway.example.com',
             'PATH': '/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin',
             'HOME': '/root', 'LANG': 'C.UTF-8'}
    run(['apt-get', '-o', 'APT::Update::Error-Mode=any', 'update'], 240,
        stdout=subprocess.DEVNULL)
    run(['localedef', '-i', 'en_US', '-f', 'UTF-8', 'en_US.UTF-8'], 90)
    with (GUEST / 'installer-private.log').open('xb') as private:
        run(['/bin/bash', str(GUEST / 'installer.sh')], 1800, input=b'installer@example.invalid\n3\n',
            stdout=private, stderr=subprocess.STDOUT, env=prefs)
    need(preferences.read_text() == original, 'TEST_PACKAGE_PREFERENCE_CHANGED')
    # Only the two reviewed native libraries enter this transaction. The
    # original planner/worker still verifies the actual APT plan and package DB.
    preferences.write_text(apt_preferences(['libc-l10n', 'locales', 'locales-all'], before))
    root = Path('/opt/incudal/current').resolve() if Path('/opt/incudal/current').exists() else Path('/opt/incudal')
    info = json.loads((root / 'version.json').read_bytes())
    catalog = json.loads((root / 'vendor/gateway/catalog.json').read_bytes())
    need(info['version'] == 'v1.8.14-test.' + scope['commit'][:7] and
         info['gitCommit'] == scope['commit'][:12] and catalog['sourceCommit'] == scope['commit'],
         'INSTALLED_SOURCE_MISMATCH')
    # Suppress the competing timer in this VM before starting the explicit transaction.
    run(['systemctl', 'disable', '--now', 'incudal-system-security.timer'], 30)
    return root


def runtime(root):
    import importlib.util
    path = root / 'scripts/system-security-inventory.py'
    spec = importlib.util.spec_from_file_location('signed_controller_inventory', path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    need(module.AUTOMATIC_RUNTIME_MAINTENANCE_ENABLED is False, 'AUTOMATIC_RUNTIME_GATE_CHANGED')
    capture_native_query_diagnostics(module, GUEST)
    return module


def host(lab, commit, package):
    need(os.environ.get('RUNNER_ENVIRONMENT') == 'github-hosted' and os.environ.get('GITHUB_ACTIONS') == 'true'
         and os.geteuid() != 0 and re.fullmatch('[a-f0-9]{40}', commit)
         and lab == Path(os.environ['RUNNER_TEMP']) / 'controller-runtime-lab'
         and package == f'incudal-v1.8.14-test.{commit[:7]}-linux-amd64.tar.gz', 'NOT_HOSTED_LAB')
    image = lab / 'debian.qcow2'
    run(['curl', '--proto', '=https', '--proto-redir', '=https', '--retry', '2', '-fsSL', IMAGE_URL,
         '-o', str(image)], 240)
    need(image.stat().st_size == 341180416 and digest(image) == IMAGE_SHA, 'DEBIAN_IMAGE_CHANGED')
    image_info = json.loads(subprocess.check_output(['qemu-img', 'info', '--output=json', str(image)], timeout=20))
    need(image_info['format'] == 'qcow2' and not image_info.get('backing-filename') and
         not image_info.get('snapshots'), 'INVALID_BASE_IMAGE')
    image.chmod(0o400)
    disk = lab / 'runtime.qcow2'
    run(['qemu-img', 'create', '-q', '-f', 'qcow2', '-F', 'qcow2', '-b', str(image), str(disk), '20G'], 60)
    identity = uuid.uuid4().hex
    scope = {'id': identity, 'challenge': secrets.token_hex(24), 'commit': commit,
             'package': package, 'tarSha256': digest(lab / package)}
    source = Path(__file__).resolve().parent
    payload = {'scope.json': json.dumps(scope).encode(), 'lab.py': Path(__file__).read_bytes(),
               'transaction.py': (source / 'controller-runtime-transaction.py').read_bytes()}
    for name, body in payload.items():
        (lab / name).write_bytes(body)
    unit = ('[Unit]\nDescription=Disposable runtime acceptance\nAfter=network-online.target runtime-lab-network.service\n'
            'Wants=network-online.target\nRequires=runtime-lab-network.service\n[Service]\nType=oneshot\nUMask=0077\nTimeoutStartSec=55min\n'
            'ExecStart=/usr/bin/python3 -I -B /root/controller-runtime-lab/lab.py guest\n'
            '[Install]\nWantedBy=multi-user.target\n')
    mac = '02:00:66:' + ':'.join(identity[i:i + 2] for i in (0, 2, 4))
    static = ('#!/bin/sh\nset -eu\n'
              f'p=$(ip -j link show | python3 -c \'import json,sys; ifname, = [i["ifname"] for i in json.load(sys.stdin) if i["address"] == "{mac}"]; print(ifname)\')\n'
              'ip link set "$p" up\nip addr replace 10.0.2.15/24 dev "$p"\n'
              'ip route replace default via 10.0.2.2 dev "$p"\n'
              'if test -L /etc/resolv.conf; then unlink /etc/resolv.conf; fi\n'
              'printf "nameserver 10.0.2.3\\n" > /etc/resolv.conf\n')
    # NoCloud DHCP is useful during the initial boot. Afterwards this guest's
    # sole network owner is the MAC-bound static unit. The image's netplan
    # generator recreates networkd startup links on every daemon-reload.
    # Disable the generator, keeping the vendor networkd.service loaded so
    # production code still checks its unit hash, inactivity and PID.
    configure = ('#!/bin/sh\nset -eu\n'
                 'test -x /usr/lib/systemd/system-generators/netplan\n'
                 'install -d -m 0755 /etc/systemd/system-generators\n'
                 'ln -s /dev/null /etc/systemd/system-generators/netplan\n'
                 'systemctl daemon-reload\n'
                 'systemctl disable --now systemd-networkd-wait-online.service systemd-networkd.socket systemd-networkd.service\n'
                 'systemctl enable --now runtime-lab-network.service\n'
                 'systemctl enable runtime-lab.service\n'
                 'systemctl start --no-block runtime-lab.service\n')
    static_unit = ('[Unit]\nDescription=Isolated QEMU static IPv4\nBefore=network-online.target\n'
                   '[Service]\nType=oneshot\nRemainAfterExit=yes\nExecStart=/usr/local/sbin/runtime-lab-network\n'
                   '[Install]\nWantedBy=multi-user.target\n')
    payload_files = [{'path': str(GUEST / name), 'encoding': 'b64', 'permissions': '0600',
                      'content': base64.b64encode(body).decode()} for name, body in payload.items()]
    config = {'disable_root': True, 'ssh_pwauth': False, 'users': [], 'write_files': payload_files + [
        {'path': '/etc/systemd/system/runtime-lab.service', 'permissions': '0644', 'content': unit},
        {'path': '/usr/local/sbin/runtime-lab-network', 'permissions': '0700', 'content': static},
        {'path': '/usr/local/sbin/runtime-lab-configure', 'permissions': '0700', 'content': configure},
        {'path': '/etc/systemd/system/runtime-lab-network.service', 'permissions': '0644', 'content': static_unit}],
        'runcmd': [['/usr/local/sbin/runtime-lab-configure']]}
    (lab / 'user-data').write_text('#cloud-config\n' + json.dumps(config))
    (lab / 'meta-data').write_text(json.dumps({'instance-id': 'runtime-' + identity, 'local-hostname': 'runtime-lab'}))
    network = {'version': 2, 'ethernets': {'uplink': {
        'match': {'macaddress': mac}, 'set-name': 'r6net0',
        'dhcp4': True, 'dhcp6': False, 'accept-ra': False,
    }}}
    (lab / 'network-config').write_text(json.dumps(network))
    def iso(label, output, names):
        run(['xorriso', '-as', 'mkisofs', '-quiet', '-r', '-J', '-joliet-long', '-V', label,
             '-o', str(lab / output), *names], 120, cwd=lab, stdout=subprocess.DEVNULL)
    iso('cidata', 'seed.iso', ['user-data', 'meta-data', 'network-config'])
    iso('RUNTIMEPKG', 'package.iso', [package, package + '.sig'])
    args = ['qemu-system-x86_64', '-nodefaults', '-no-user-config', '-accel', 'kvm', '-cpu', 'host',
            '-machine', 'q35,smm=off', '-m', '3072', '-smp', '2', '-uuid', str(uuid.UUID(hex=identity)),
            '-drive', f'file={disk},format=qcow2,if=none,id=root', '-device',
            'virtio-blk-pci,drive=root,bootindex=1,serial=r6-' + identity[:12], '-device', 'virtio-scsi-pci,id=scsi']
    for i, item in enumerate(('seed.iso', 'package.iso')):
        args += ['-drive', f'file={lab / item},format=raw,readonly=on,if=none,id=iso{i}',
                 '-device', f'scsi-cd,drive=iso{i},bus=scsi.0']
    args += ['-netdev', 'user,id=net0', '-device', 'virtio-net-pci,netdev=net0,romfile=,mac=' + mac, '-display', 'none',
             '-serial', 'file:' + str(lab / 'serial.log'), '-monitor', 'none']
    process = subprocess.Popen(args, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL)
    try:
        observe(process, lab / 'serial.log', scope)
    finally:
        if process.poll() is None:
            process.terminate()
            try:
                process.wait(timeout=20)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait(timeout=10)


def observe(process, path, scope):
    # Provide firmware / Linux / cloud-init evidence if the service never
    # reaches Python. Only these fixed labels can enter the public job log.
    milestones = {
        b'Linux version ': 'Linux kernel',
        b'Welcome to ': 'userspace',
        b"running 'init-local'": 'cloud-init local',
        b"running 'init'": 'cloud-init network',
        b'cloud-final.service': 'cloud-init final unit',
        b'Kernel panic': 'kernel panic',
        b'No bootable device': 'no bootable device',
    }
    boot_deadline = time.monotonic() + 8 * 60
    deadline = time.monotonic() + 90 * 60
    offset, partial, completed = 0, b'', []
    first_event = False
    while time.monotonic() < deadline:
        if path.exists():
            need(path.stat().st_size <= 32 * 1024**2, 'GUEST_CONSOLE_LIMIT')
            with path.open('rb') as log:
                log.seek(offset)
                data = log.read(1024**2)
            offset += len(data)
            lines = (partial + data).split(b'\n')
            partial = lines.pop()
            for line in lines:
                for marker in tuple(milestones):
                    if marker in line:
                        print('Guest console:', milestones.pop(marker), flush=True)
                _, marker, raw = line.partition(b'INCUDAL_RUNTIME_LAB ')
                if not marker or not raw.startswith(b'{'):
                    continue
                event = json.loads(raw)
                if event.get('challenge') != scope['challenge']:
                    continue
                first_event = True
                phase, status = event['phase'], event['status']
                need(phase in PHASES and status in ('begin', 'pass', 'fail') and
                     re.fullmatch(r'[A-Z0-9_]{0,200}', event['reason']), 'INVALID_GUEST_EVENT')
                print(f"{phase}: {status} {event['reason']}", flush=True)
                if status == 'fail':
                    raise ValueError('NATIVE_STAGE_FAILED')
                if status == 'pass':
                    need(len(completed) < len(PHASES) and phase == PHASES[len(completed)], 'UNEXPECTED_STAGE_ORDER')
                    completed.append(phase)
        if process.poll() is not None:
            need(process.returncode == 0 and tuple(completed) == PHASES, 'GUEST_COMPLETION_UNCONFIRMED')
            return
        need(first_event or time.monotonic() < boot_deadline, 'GUEST_STARTUP_EVENT_MISSING')
        time.sleep(.5)
    raise TimeoutError('NATIVE_TEST_WINDOW_EXPIRED')

def wait_original_database_start(module, before, cut, identity, report=None):
    """Observe only the original current-boot PG start, within its 20s query window."""
    need(isinstance(before, dict) and isinstance(cut, dict) and isinstance(identity, dict),
         'ORIGINAL_PG_INPUT_CHANGED')
    database, original = before.get('database'), before.get('identity')
    policy = cut.get('systemdPolicy')
    need(isinstance(database, dict) and isinstance(original, dict) and isinstance(policy, dict)
         and cut.get('database') == database and type(database.get('major')) is int
         and database['major'] == 16 and database.get('unit') == 'postgresql@16-main.service'
         and isinstance(database.get('unitHash'), str) and re.fullmatch('[a-f0-9]{64}', database['unitHash'])
         and not database.get('sharedReadOnly')
         and identity.get('id') == original.get('id') and identity.get('machine') == original.get('machine')
         and isinstance(identity.get('id'), str) and re.fullmatch('[a-f0-9]{32}', identity['id'])
         and isinstance(identity.get('machine'), str) and re.fullmatch('[a-f0-9]{64}', identity['machine'])
         and isinstance(identity.get('boot'), str)
         and re.fullmatch('[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}', identity['boot'])
         and isinstance(original.get('boot'), str)
         and re.fullmatch('[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}', original['boot'])
         and policy.get('bootId') == original.get('boot') != identity['boot']
         and (report is None or callable(report)), 'ORIGINAL_PG_PROOF_CHANGED')
    unit = database['unit']
    fields = ('Id', 'LoadState', 'ActiveState', 'SubState', 'Result', 'MainPID', 'InvocationID',
              'ExecMainPID', 'ExecMainStartTimestampMonotonic', 'FragmentPath', 'DropInPaths',
              'ExecStart', 'ExecStop', 'Job')
    deadline, queries = time.monotonic() + 20, 0
    bound, states = {}, []
    original_job, job_verified = None, False

    def lineage():
        need(BOOT_ID.read_text().strip() == identity['boot'], 'ORIGINAL_PG_BOOT_CHANGED')
        need(digest(Path('/etc/machine-id')) == identity['machine'], 'ORIGINAL_PG_MACHINE_CHANGED')

    def query(args):
        nonlocal queries
        lineage()
        remaining = deadline - time.monotonic()
        need(remaining > 0, 'ORIGINAL_PG_START_NOT_READY')
        value = module.command(args, min(20, remaining))
        queries += 1
        need(time.monotonic() < deadline, 'ORIGINAL_PG_START_NOT_READY')
        lineage()
        need(isinstance(value, str) and len(value) <= 16384, 'ORIGINAL_PG_QUERY_INVALID')
        return value

    def snapshot():
        raw = {}
        # --all is necessary: native systemctl emits Job= and DropInPaths= for empty properties.
        output = query(['systemctl', 'show', unit, '--all', '--no-pager', '--property=' + ','.join(fields)])
        for line in output.splitlines():
            key, separator, value = line.partition('=')
            need(separator and key in fields and key not in raw, 'ORIGINAL_PG_UNIT_INVALID')
            raw[key] = value
        need(set(raw) == set(fields) and raw['Id'] == unit and raw['LoadState'] == 'loaded'
             and raw['FragmentPath'] in ('/lib/systemd/system/postgresql@.service',
                                         '/usr/lib/systemd/system/postgresql@.service')
             and raw['DropInPaths'] == '', 'ORIGINAL_PG_UNIT_CHANGED')
        need(raw['Result'] == 'success' and raw['ActiveState'] != 'failed', 'ORIGINAL_PG_START_FAILED')
        for name, arguments in (('ExecStart', '--skip-systemctl-redirect 16-main start'),
                                ('ExecStop', '--skip-systemctl-redirect -m fast 16-main stop')):
            need(raw[name].count('argv[]=') == 1 and raw[name].count('path=') == 1
                 and 'path=/usr/bin/pg_ctlcluster ;' in raw[name]
                 and 'argv[]=/usr/bin/pg_ctlcluster ' + arguments + ' ;' in raw[name],
                 'ORIGINAL_PG_COMMAND_CHANGED')
        need(module.protected_hash(raw['FragmentPath']) == database['unitHash'], 'ORIGINAL_PG_UNIT_CHANGED')
        state = raw['ActiveState']
        need(state in ('inactive', 'activating', 'active')
             and raw['SubState'] in {'inactive': ('dead',), 'activating': ('start-pre', 'start', 'start-post'),
                                    'active': ('running',)}[state], 'ORIGINAL_PG_STATE_CHANGED')
        for key in ('MainPID', 'ExecMainPID', 'ExecMainStartTimestampMonotonic'):
            need(re.fullmatch('[0-9]{1,20}', raw[key]) and int(raw[key]) <= 2**64 - 1,
                 'ORIGINAL_PG_PROCESS_CHANGED')
            value = int(raw[key])
            need(key not in ('MainPID', 'ExecMainPID') or value == 0 or 2 <= value <= 2**31 - 1,
                 'ORIGINAL_PG_PROCESS_CHANGED')
            if key in bound:
                need(value == bound[key], 'ORIGINAL_PG_PROCESS_CHANGED')
            elif value:
                bound[key] = value
            raw[key] = value
        invocation = raw['InvocationID']
        need(invocation == '' or re.fullmatch('[a-f0-9]{32}', invocation), 'ORIGINAL_PG_INVOCATION_CHANGED')
        if 'InvocationID' in bound:
            need(invocation == bound['InvocationID'], 'ORIGINAL_PG_INVOCATION_CHANGED')
        elif invocation and invocation != '0' * 32:
            bound['InvocationID'] = invocation
        need(raw['Job'] == '' or re.fullmatch('0|[1-9][0-9]{0,9}', raw['Job']), 'ORIGINAL_PG_JOB_INVALID')
        raw['Job'] = int(raw['Job'] or '0')
        need(raw['Job'] <= 2**32 - 1, 'ORIGINAL_PG_JOB_INVALID')
        if not states or states[-1] != state:
            states.append(state)
            if report is not None:
                report(state)
        return raw

    current = snapshot()
    while True:
        job = current['Job']
        if job:
            need(original_job is None or original_job == job, 'ORIGINAL_PG_JOB_CHANGED')
            original_job = job
            rows = query(['systemctl', 'list-jobs', '--no-legend', '--plain', '--full', '--no-pager', unit]).splitlines()
            need(len(rows) <= 1, 'ORIGINAL_PG_JOB_CHANGED')
            if rows:
                parts = rows[0].split()
                need(len(parts) == 4 and parts[0] == str(job) and parts[1] == unit
                     and parts[2] == 'start' and parts[3] in ('waiting', 'running'), 'ORIGINAL_PG_JOB_CHANGED')
                job_verified = True
            else:
                # An original job may finish between the two native queries. Confirm ready, without a new job.
                current = snapshot()
                need(current['Job'] == 0 and current['ActiveState'] == 'active', 'ORIGINAL_PG_JOB_LOST')
                continue
        else:
            need(current['ActiveState'] == 'active', 'ORIGINAL_PG_JOB_LOST')
            current = snapshot()
            need(current['Job'] == 0 and current['ActiveState'] == 'active', 'ORIGINAL_PG_JOB_CHANGED')
            need(current['MainPID'] > 1 and current['ExecMainPID'] == current['MainPID']
                 and current['ExecMainStartTimestampMonotonic'] > 0 and 'InvocationID' in bound,
                 'ORIGINAL_PG_PROCESS_CHANGED')
            lineage()
            return {'unit': unit, 'bootId': identity['boot'], 'states': states, 'job': original_job,
                    'jobVerifiedWhilePresent': job_verified, 'pid': current['MainPID'],
                    'invocationId': current['InvocationID'], 'queries': queries,
                    'windowSeconds': 20, 'readOnly': True, 'serviceActions': 0}
        remaining = deadline - time.monotonic()
        need(remaining > 0, 'ORIGINAL_PG_START_NOT_READY')
        time.sleep(min(.1, remaining))
        current = snapshot()


def guest():
    import importlib.util
    scope = json.loads((GUEST / 'scope.json').read_bytes())
    phase = 'install'
    try:
        guest_scope(scope)
        check_network_profile(scope)
        identity = {'id': scope['id'], 'boot': BOOT_ID.read_text().strip(),
                    'machine': digest(Path('/etc/machine-id'))}
        path = GUEST / 'transaction.py'
        spec = importlib.util.spec_from_file_location('native_transaction_test', path)
        tx = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(tx)
        if not (GUEST / 'before.json').exists():
            guest_event(scope, phase, 'begin')
            root = install(scope)
            guest_event(scope, phase, 'pass')
            phase = 'candidate'
            guest_event(scope, phase, 'begin')
            check_network_profile(scope)
            module = runtime(root)
            before = tx.prepare(module, identity)
            before['root'] = str(root)
            save(GUEST / 'before.json', before)
            guest_event(scope, phase, 'pass')
            phase = 'installed'
            worker = subprocess.run([sys.executable, '-I', '-B', __file__, 'cut'], timeout=1800,
                                    stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            if worker.returncode != 75 and (GUEST / 'cut-error.json').exists():
                raise ValueError(json.loads((GUEST / 'cut-error.json').read_text())['reason'])
            need(worker.returncode == 75 and (GUEST / 'cut.json').exists(), 'INSTALL_CUT_FAILED')
            need(tx.read(GUEST / 'cut.json') == tx.read(JOURNAL), 'PERSISTED_CUT_CHANGED')
            guest_event(scope, phase, 'pass')
            guest_event(scope, 'reboot', 'begin')
            run(['/usr/bin/systemctl', 'reboot', '--no-block'], 15)
            return
        phase = 'reboot'
        before = tx.read(GUEST / 'before.json')
        need(before['identity']['id'] == identity['id'] and before['identity']['machine'] == identity['machine']
             and before['identity']['boot'] != identity['boot'], 'REBOOT_LINEAGE_CHANGED')
        guest_event(scope, phase, 'pass')
        cut = tx.read(GUEST / 'cut.json')
        module = runtime(Path(before['root']))
        phase = 'database'
        guest_event(scope, phase, 'begin')
        readiness = wait_original_database_start(
            module, before, cut, identity,
            report=lambda state: guest_event(scope, phase, 'begin', 'ORIGINAL_PG_' + state.upper()))
        save(GUEST / 'original-pg-readiness.json', readiness)
        client, retained = tx.fault(module, before, cut, identity, save)
        guest_event(scope, phase, 'pass')
        phase = 'client'
        tx.restore_client(module, before, client, retained)
        guest_event(scope, phase, 'pass')
        phase = 'recovery'
        guest_event(scope, phase, 'begin')
        tx.recover(module, before, cut, identity)
        guest_event(scope, phase, 'pass')
        guest_event(scope, 'complete', 'pass')
        run(['/usr/bin/systemctl', 'poweroff', '--no-block'], 15)
    except Exception as error:
        guest_event(scope, phase, 'fail', failure_reason(error))
        raise


def cut():
    import importlib.util
    guest_scope(json.loads((GUEST / 'scope.json').read_bytes()))
    path = GUEST / 'transaction.py'
    spec = importlib.util.spec_from_file_location('native_transaction_test', path)
    tx = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(tx)
    before = tx.read(GUEST / 'before.json')
    try:
        tx.install_cut(runtime(Path(before['root'])), before, save)
    except Exception as error:
        save(GUEST / 'cut-error.json', {'reason': failure_reason(error)})
        raise


if __name__ == '__main__':
    if sys.argv[1:] == ['guest']:
        guest()
    elif sys.argv[1:] == ['cut']:
        cut()
    elif len(sys.argv) == 5 and sys.argv[1] == 'host':
        host(Path(sys.argv[2]), sys.argv[3], sys.argv[4])
    else:
        raise SystemExit('Expected host, guest or cut')
