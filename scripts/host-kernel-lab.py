#!/usr/bin/env python3
"""Exercise a kernel update on a fresh Alpine VM and the same VM's original boot."""
import base64
import ast
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import socket
import stat
import subprocess
import sys
import time
import uuid

SOURCES = {
    'x86_64': ('946677073fbd8e6345a8f150ce4e1848e10bbb3daef8f05f6c26dcea0d82db23', 157810688),
    'aarch64': ('e83922eefe35a28eb5380fdb2ea0845c6a33c83be44a688ad08932014ceac3d2', 191823872),
}
STABLE_325_SOURCES = {
    'x86_64': ('af5290eea096885627ee65ec2642cdcf5fcd7737dfc0cb6c2bf5a7a4089639ba9d49a6f07fe535f87715f5efa687403474017d75e219bb505bc0b838697d22b2', 160235520),
    'aarch64': ('aa75553feb2d73eceb6c53ff93f2f979de4fa397bb8f169fa32d933d9120b0f182f7f019759c8417efcb2e2793120dd46da1e9efe4ba61fbf480043c4a2d55f5', 206503936),
}
ROOT = Path('/root/incudal-kernel-lab')
PRODUCTS = ['server/templates/host-kernel-maintenance.py', 'server/templates/host-security-maintenance.py',
            'server/templates/host-kernel-reconciliation.py',
            'scripts/test-host-kernel-boot-native.sh', 'scripts/host-kernel-lab-guest.sh',
            'scripts/test-host-management-network-live.py', 'scripts/refresh-host-gateway-endpoint.py', 'scripts/onboarding-gateway.py']


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def run(argv, timeout, **kwargs):
    return subprocess.run(argv, timeout=timeout, check=True, **kwargs)


def digest(path):
    with path.open('rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()


def open_kvm():
    path = '/dev/kvm'
    before = os.lstat(path)
    require(stat.S_ISCHR(before.st_mode) and before.st_uid == 0 and
            (os.major(before.st_rdev), os.minor(before.st_rdev)) == (10, 232), 'Unexpected KVM device')
    # The hosted machine can reset a device ACL between separate QEMU boots.
    # Grant only this runner user and confirm O_RDWR on the very same device.
    run(['sudo', '-n', 'setfacl', '-m', f'u:{os.getuid()}:rw', path], 15)
    fd = os.open(path, os.O_RDWR | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        require(os.path.samestat(before, os.fstat(fd)) and os.path.samestat(before, os.lstat(path)),
                'KVM device changed before boot')
    finally:
        os.close(fd)


def native_qemu_cpu(architecture, accelerator):
    require(isinstance(architecture, str) and architecture in SOURCES and isinstance(accelerator, str) and
            accelerator in {'kvm', 'tcg'}, 'Unsupported native CPU fixture')
    if accelerator == 'kvm':
        return 'host'
    require(architecture == 'aarch64', 'AMD64 runner requires KVM')
    # The ARM fixture does not require optional pointer authentication. Avoid
    # max's emulated QARMA5; the same native command budgets still apply.
    return 'max,pauth=off'


def native_sha_probe_allowed(architecture, accelerator):
    native_qemu_cpu(architecture, accelerator)
    return architecture == 'aarch64' and accelerator == 'tcg'


def native_phase_command(architecture, accelerator, software_sha, phase):
    native_qemu_cpu(architecture, accelerator)
    require(type(software_sha) is bool and phase in {'setup', 'base', 'pre-rollback', 'prepare-activation', 'activated', 'post-rollback',
            'subsequent-prepare-activation', 'subsequent-activated', 'qualification-summary'},
            'Invalid native phase fixture')
    command = 'bash /root/incudal-kernel-lab/host-kernel-lab-guest.sh ' + phase
    if software_sha:
        require(native_sha_probe_allowed(architecture, accelerator), 'Software SHA fixture requires ARM TCG')
        command = 'PAYINCUS_E04_ACCELERATOR=tcg PAYINCUS_E04_ARM_TCG_SHA=1 ' + command
    return command


def native_sha_qualification_summary(record, identity):
    keys = {'version', 'architecture', 'accelerator', 'identity', 'sha256', 'inputBytes', 'repetitions', 'default', 'software', 'selected'}
    expected = 'fbbab289f7f94b25736c58be46a994c441fd02552cc6022352e3d86d2fab7c83'
    if (not isinstance(record, dict) or set(record) != keys or type(record['version']) is not int or record['version'] != 1 or
            record['architecture'] != 'aarch64' or record['accelerator'] != 'tcg' or record['identity'] != identity or
            not isinstance(identity, str) or not re.fullmatch(r'[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}', identity) or
            record['sha256'] != expected or type(record['inputBytes']) is not int or record['inputBytes'] != 1024**2 or
            type(record['repetitions']) is not int or record['repetitions'] != 4 or type(record['selected']) is not bool):
        return None
    for key in ('default', 'software'):
        row = record[key]
        if row is not None and not (isinstance(row, dict) and set(row) == {'sha256', 'cpuNs', 'elapsedNs'} and row['sha256'] == expected and
                all(type(row[field]) is int and 0 < row[field] <= 5_000_000_000 for field in ('cpuNs', 'elapsedNs'))):
            return None
    eligible = all(record[key] is not None for key in ('default', 'software'))
    faster = eligible and all(record['software'][key] < record['default'][key] for key in ('cpuNs', 'elapsedNs'))
    if record['selected'] != faster:
        return None
    summary = {key: record[key] for key in ('architecture', 'accelerator', 'sha256', 'inputBytes', 'repetitions', 'selected')}
    for key in ('default', 'software'):
        if record[key] is not None:
            summary[key + 'CpuMs'] = record[key]['cpuNs'] // 1000000
            summary[key + 'ElapsedMs'] = record[key]['elapsedNs'] // 1000000
    summary['measurementUnavailable'] = not eligible
    return summary


MODULE_DIAGNOSTIC_NAMES = {'vmlinuz', 'modules.alias', 'modules.alias.bin', 'modules.builtin',
    'modules.builtin.alias.bin', 'modules.builtin.bin', 'modules.builtin.modinfo', 'modules.dep', 'modules.dep.bin',
    'modules.devname', 'modules.order', 'modules.softdep', 'modules.symbols', 'modules.symbols.bin', 'modules.weakdep'}
MODULE_DIAGNOSTIC_FIELDS = ('type', 'sha256', 'size', 'mode', 'uid', 'gid')
def native_module_path(path, *, directory=False):
    return (type(path) is str and len(path) <= 512 and (path in MODULE_DIAGNOSTIC_NAMES or re.fullmatch(
        r'kernel/(?:[A-Za-z0-9_+-][A-Za-z0-9_.+-]*/)*[A-Za-z0-9_+-][A-Za-z0-9_.+-]*\.ko(?:\.(?:gz|xz|zst))?', path) is not None or
        directory is True and re.fullmatch(r'kernel(?:/[A-Za-z0-9_+-][A-Za-z0-9_.+-]*)*', path) is not None))

def native_module_mismatch_summary(record):
    if type(record) is not dict or set(record) != {'relativePath', 'differences'} or not native_module_path(record['relativePath'], directory=True):
        return None
    changes = record['differences']
    if type(changes) is not dict or not 1 <= len(changes) <= len(MODULE_DIAGNOSTIC_FIELDS) or set(changes) - set(MODULE_DIAGNOSTIC_FIELDS):
        return None
    result = {}
    for key, pair in changes.items():
        if type(pair) is not dict or set(pair) != {'signed', 'actual'} or pair['signed'] == pair['actual']:
            return None
        for item in pair.values():
            if item is None:
                continue
            if key == 'type':
                valid = item in {'file', 'directory', 'symlink', 'missing', 'unknown'} if type(item) is str else False
            elif key == 'sha256':
                valid = type(item) is str and re.fullmatch(r'[a-f0-9]{64}', item) is not None
            else:
                limit = {'size': 768 * 1024**2, 'mode': 0o777, 'uid': 2**32 - 1, 'gid': 2**32 - 1}[key]
                valid = type(item) is int and 0 <= item <= limit
            if not valid:
                return None
        result[key] = dict(pair)
    return {'relativePath': record['relativePath'], 'differences': result}

def native_helper_summary(record):
    base = {'helper', 'outcome'}
    metrics = {'elapsedMs', 'selfCpuMs', 'requestExpiresAtMs', 'requestBeforeRemainingMs', 'requestAfterRemainingMs'}
    caller = {'callerFunction', 'callerLine'}
    if type(record) is not dict or type(record.get('helper')) is not str or record['helper'] not in {'kernel_cache_replica', 'kernel_payload'} or \
            type(record.get('outcome')) is not str or record['outcome'] not in {'returned', 'raised'}:
        return None
    if record.get('metricsUnavailable') is True:
        return dict(record) if set(record) == base | {'metricsUnavailable'} else None
    if set(record) not in (base | metrics, base | metrics | caller):
        return None
    if record['helper'] == 'kernel_payload' and (set(record) != base | metrics | caller or record.get('callerFunction') != 'source_transaction'):
        return None
    for key, lower, upper in [('elapsedMs', 0, 900000), ('selfCpuMs', 0, 900000), ('requestExpiresAtMs', 1, 2**53 - 1),
                               ('requestBeforeRemainingMs', -900000, 60000), ('requestAfterRemainingMs', -900000, 60000)]:
        if type(record[key]) is not int or not lower <= record[key] <= upper:
            return None
    if caller <= set(record) and (type(record['callerFunction']) is not str or
            re.fullmatch(r'[a-z_]{1,64}', record['callerFunction']) is None or type(record['callerLine']) is not int or not 0 < record['callerLine'] < 100000):
        return None
    return dict(record)

def native_apk_proof_summary(record):
    callers = {'copy_checked', 'kernel_payload', 'cache_manifest', 'private_cache_permissions',
               'kernel_cache_replica', 'signed_planning_cache', 'preserve_kernel_cache_file'}
    if type(record) is not dict or set(record) != {'apkProofs', 'metricsUnavailable', 'metricsDropped'} or \
            type(record['apkProofs']) is not list or len(record['apkProofs']) > 32 or \
            any(type(record[key]) is not bool for key in ('metricsUnavailable', 'metricsDropped')):
        return None
    keys = {'callerFunction', 'callerLine', 'successCalls', 'errorCalls', 'returnedBytes', 'elapsedMs', 'selfCpuMs'}
    seen = set()
    for row in record['apkProofs']:
        if type(row) is not dict or set(row) != keys or type(row['callerFunction']) is not str or row['callerFunction'] not in callers or \
                any(type(row[key]) is not int for key in keys - {'callerFunction'}) or \
                not 0 < row['callerLine'] < 100000 or not 0 < row['successCalls'] + row['errorCalls'] <= 8192 or \
                min(row['successCalls'], row['errorCalls'], row['returnedBytes'], row['elapsedMs'], row['selfCpuMs']) < 0 or \
                row['returnedBytes'] > 2**43 or max(row['elapsedMs'], row['selfCpuMs']) > 900000:
            return None
        if not row['successCalls'] and row['returnedBytes']: return None
        key = row['callerFunction'], row['callerLine']
        if key in seen: return None
        seen.add(key)
    if len(json.dumps(record, separators=(',', ':')).encode()) + len('E04_NATIVE_APK_PROOF_SUMMARY \n') > 8192: return None
    return record


def native_inspection_summary(diagnostic):
    if (type(diagnostic) is not dict or set(diagnostic) != {'reason', 'function', 'line', 'inspection'}
            or type(diagnostic['reason']) is not str or diagnostic['reason'] != 'HARDENING_KERNEL_NATIVE_PLAN_UNAVAILABLE'
            or type(diagnostic['function']) is not str or diagnostic['function'] != 'native_prepare' or type(diagnostic['line']) is not int
            or not 0 < diagnostic['line'] < 100000):
        return None
    row = diagnostic['inspection']
    if (type(row) is not dict or set(row) != {'phase', 'status', 'candidateVersion', 'expectedVersion', 'reason', 'sourceStep'}
            or type(row['phase']) is not str or row['phase'] != 'inspected'
            or type(row['status']) is not str or row['status'] not in {'available', 'blocked', 'up-to-date'}
            or type(row['sourceStep']) is not int or row['sourceStep'] not in (0, 1)):
        return None
    for key in ('candidateVersion', 'expectedVersion'):
        value = row[key]
        if value is None and key == 'candidateVersion':
            continue
        if type(value) is not str or len(value) > 64 or not re.fullmatch(r'[0-9]+\.[0-9]+\.[0-9]+-r[0-9]+', value):
            return None
    if row['reason'] is not None and (type(row['reason']) is not str or not re.fullmatch(r'HARDENING_[A-Z_]{1,90}', row['reason'])):
        return None
    return {'reason': diagnostic['reason'], 'function': diagnostic['function'], 'line': diagnostic['line'], 'inspection': dict(row)}


def native_signed_module_failure_line():
    try:
        source = Path(__file__).resolve().parents[1] / 'server/templates/host-kernel-maintenance.py'
        function, = [node for node in ast.parse(source.read_text()).body if isinstance(node, ast.FunctionDef) and node.name == 'signed_output_metadata']
        loop, = [node for node in function.body if isinstance(node, ast.For) and ast.unparse(node.iter) == 'signed.items()']
        call, = [node for node in ast.walk(loop) if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == 'fail' and node.args and isinstance(node.args[0], ast.Constant) and node.args[0].value == 'HARDENING_KERNEL_PACKAGE_PAYLOAD_INCOMPLETE']
        return call.lineno
    except (OSError, ValueError, SyntaxError): return None


def native_diagnostic_summary(diagnostic):
    if type(diagnostic) is dict and 'inspection' in diagnostic:
        return native_inspection_summary(diagnostic)
    if isinstance(diagnostic, dict) and 'apkProofs' in diagnostic:
        return native_apk_proof_summary(diagnostic)
    if isinstance(diagnostic, dict) and 'helper' in diagnostic:
        return native_helper_summary(diagnostic)
    if not isinstance(diagnostic, dict):
        return None
    if 'function' in diagnostic:
        if not (isinstance(diagnostic.get('reason'), str) and
                re.fullmatch(r'HARDENING_[A-Z_]{1,90}', diagnostic['reason']) and
                isinstance(diagnostic['function'], str) and re.fullmatch(r'[a-z_]{1,64}', diagnostic['function']) and
                type(diagnostic.get('line')) is int and 0 < diagnostic['line'] < 100000):
            return None
        summary = {key: diagnostic[key] for key in ('reason', 'line', 'function')}
        if 'callerFunction' in diagnostic or 'callerLine' in diagnostic:
            if not (isinstance(diagnostic.get('callerFunction'), str) and
                    re.fullmatch(r'[a-z_]{1,64}', diagnostic['callerFunction']) and
                    type(diagnostic.get('callerLine')) is int and 0 < diagnostic['callerLine'] < 100000):
                return None
            summary.update(callerFunction=diagnostic['callerFunction'], callerLine=diagnostic['callerLine'])
        if 'repository' in diagnostic:
            allowed = {'reason', 'function', 'line', 'repository'}
            row = diagnostic['repository']
            if (set(diagnostic) not in (allowed, allowed | {'callerFunction', 'callerLine'}) or
                    diagnostic['reason'] != 'HARDENING_KERNEL_PACKAGE_SOURCE_UNKNOWN' or diagnostic['function'] != 'official_repositories' or
                    type(row) is not dict or set(row) != {'requestedBranch', 'sourceBranch', 'component', 'duplicate'} or
                    type(row['requestedBranch']) is not str or not re.fullmatch(r'3[.]2[2-5]', row['requestedBranch']) or
                    type(row['sourceBranch']) is not str or not re.fullmatch(r'3[.][0-9]{1,2}|edge|unclassified', row['sourceBranch']) or
                    type(row['component']) is not str or row['component'] not in {'main', 'community', 'testing', 'unclassified'} or
                    type(row['duplicate']) is not bool):
                return None
            summary['repository'] = dict(row)
        if 'moduleMismatch' in diagnostic:
            allowed = {'reason', 'function', 'line', 'moduleMismatch'}
            if set(diagnostic) not in (allowed, allowed | {'callerFunction', 'callerLine'}):
                return None
            mismatch = native_module_mismatch_summary(diagnostic['moduleMismatch'])
            if mismatch is None or diagnostic['reason'] != 'HARDENING_KERNEL_PACKAGE_PAYLOAD_INCOMPLETE' or diagnostic['function'] != 'signed_output_metadata' or diagnostic['line'] != native_signed_module_failure_line():
                return None
            summary['moduleMismatch'] = mismatch
        return summary
    programs = {'apk', 'depmod', 'kmod', 'busybox', 'mkinitfs', 'grub-mkconfig', 'grub-script-check',
                'update-extlinux', 'chronyc', 'rc-service', 'incus'}
    if diagnostic.get('program') not in programs or type(diagnostic.get('exit')) is not int:
        return None
    summary = {'program': diagnostic['program'], 'exit': diagnostic['exit']}
    for key in ('stdoutBytes', 'stderrBytes', 'stderrPrefixBytes'):
        value = diagnostic.get(key)
        if type(value) is int and 0 <= value <= 64 * 1024**2:
            summary[key] = value
    for key in ('stderrPrefixSha256', 'stdoutSha256', 'stderrSha256'):
        value = diagnostic.get(key)
        if isinstance(value, str) and re.fullmatch(r'[a-f0-9]{64}', value):
            summary[key] = value
    for key in ('callerLine', 'productLine'):
        if key in diagnostic:
            value = diagnostic[key]
            if type(value) is not int or not 0 < value < 100000:
                return None
            summary[key] = value
    if 'callerFunction' in diagnostic:
        value = diagnostic['callerFunction']
        if not isinstance(value, str) or not re.fullmatch(r'[a-z_]{1,64}', value):
            return None
        summary['callerFunction'] = value
    if 'productReason' in diagnostic:
        value = diagnostic['productReason']
        if not isinstance(value, str) or not re.fullmatch(r'HARDENING_[A-Z_]{1,90}', value):
            return None
        summary['productReason'] = value
    if 'streamHashesUnavailable' in diagnostic:
        if diagnostic['streamHashesUnavailable'] is not True:
            return None
        summary['streamHashesUnavailable'] = True
    if diagnostic.get('diagnosticUnavailable') is True:
        summary['diagnosticUnavailable'] = True
    for key, limit in [('budgetMs', 900000), ('durationMs', 900000), ('requestRemainingMs', 60000),
                       ('processCpuMs', 2**40), ('processReadChars', 2**40), ('processWriteChars', 2**40)]:
        if key in diagnostic:
            number = diagnostic[key]
            if type(number) is not int or not 0 <= number <= limit:
                return None
            summary[key] = number
    if 'processMetricsUnavailable' in diagnostic:
        if diagnostic['processMetricsUnavailable'] is not True:
            return None
        summary['processMetricsUnavailable'] = True
    arguments = diagnostic.get('arguments', [])
    if not isinstance(arguments, list) or len(arguments) > 24 or any(not isinstance(arg, str) for arg in arguments):
        return None
    operations = {'update', 'policy', 'upgrade', 'fix', 'fetch', 'verify', 'status', 'tracking', '-a', '--help'}
    summary['operation'] = next((arg for arg in arguments if arg in operations), 'unspecified')
    errors = diagnostic.get('stderrPrefix', '')
    if not isinstance(errors, str) or len(errors) > 4096:
        return None
    classes = ((r'(?i)(?:unrecognized|unknown|invalid) option', 'OPTION_REJECTED'),
               (r'(?i)unable to select packages|unsatisfiable constraints', 'PACKAGE_SELECTION_FAILED'),
               (r'(?i)certificate verify failed|certificate verification failed', 'TLS_VERIFICATION_FAILED'),
               (r'(?i)permission denied', 'PERMISSION_DENIED'),
               (r'(?i)temporary error|network unreachable|connection refused|operation timed out', 'NETWORK_UNAVAILABLE'),
               (r'(?i)bad signature|signature verification failed|untrusted signature', 'SIGNATURE_REJECTED'))
    summary['errorClass'] = next((label for pattern, label in classes if re.search(pattern, errors)), 'UNCLASSIFIED_NATIVE_EXIT')
    option = re.search(r"""(?i)(?:unrecognized|unknown|invalid) option[: ]+['"]?(-{0,2}[a-z0-9-]+)""", errors)
    if option and any(arg.lstrip('-') == option[1].lstrip('-') for arg in arguments if arg.startswith('-')):
        summary['rejectedOption'] = option[1]
    encoded = diagnostic.get('stdoutBase64')
    if encoded is not None:
        if not isinstance(encoded, str) or len(encoded) > 5592408:
            return None
        try:
            raw = base64.b64decode(encoded, validate=True)
        except ValueError:
            return None
        if len(raw) != summary.get('stdoutBytes') or len(raw) > 4 * 1024**2 or hashlib.sha256(raw).hexdigest() != summary.get('stdoutSha256'):
            return None
        text = raw.decode('utf-8', errors='replace')
        actions = re.findall(r'\b(Installing|Removing|Purging|Downgrading|Upgrading|Reinstalling)\b', text)
        summary['planActionCounts'] = {name: actions.count(name) for name in
                                     ('Installing', 'Removing', 'Purging', 'Downgrading', 'Upgrading', 'Reinstalling')}
        rows = re.findall(r'(?:Installing|Removing|Purging|Downgrading|Upgrading|Reinstalling) ([a-zA-Z0-9+_.-]+) \(', text)
        summary['nonKernelPlanChange'] = any(name not in {'linux-virt', 'linux-lts'} for name in rows)
    encoded_errors = diagnostic.get('stderrBase64')
    if encoded_errors is not None:
        if not isinstance(encoded_errors, str) or len(encoded_errors) > 5592408:
            return None
        try:
            raw_errors = base64.b64decode(encoded_errors, validate=True)
        except ValueError:
            return None
        if len(raw_errors) != summary.get('stderrBytes') or len(raw_errors) + summary.get('stdoutBytes', 0) > 4 * 1024**2 or \
                hashlib.sha256(raw_errors).hexdigest() != summary.get('stderrSha256'):
            return None
    return summary


def native_diagnostic_summaries(path, first=False):
    result = []
    with path.open('rb') as log:
        if os.fstat(log.fileno()).st_size > 32 * 1024**2:
            return []
        while True:
            line = log.readline(8 * 1024**2 + 1)
            if not line:
                break
            if len(line) > 8 * 1024**2:
                return []
            prefixes = (b'E04_NATIVE_COMMAND_FAILURE ', b'E04_NATIVE_COMMAND_TRACE ', b'E04_NATIVE_PRODUCT_FAILURE ', b'E04_NATIVE_HELPER_TRACE ', b'E04_NATIVE_APK_PROOF_TRACE ')
            prefix = next((item for item in prefixes if line.startswith(item)), None)
            if prefix is None:
                continue
            if prefix == b'E04_NATIVE_APK_PROOF_TRACE ' and len(line) > 8192:
                continue
            try:
                summary = native_diagnostic_summary(json.loads(line[len(prefix):]))
            except (ValueError, TypeError):
                continue
            if summary is not None:
                if not first or len(result) < 12:
                    result.append(summary)
                if not first:
                    result = result[-12:]
    return result


class Lab:
    def __init__(self, arch, directory, repo):
        self.arch = arch
        self.branch = os.environ.get('PAYINCUS_KERNEL_LAB_BRANCH', '3.24')
        require(self.branch in {'3.24', '3.25'}, 'Unsupported native Alpine branch')
        self.arm = arch == 'aarch64'
        self.dir = directory
        self.repo = repo
        self.id = str(uuid.uuid4())
        self.port = 22873
        self.proc = None
        self.console = None
        self.emulator_log = None
        self.boot_console_start = 0
        self.accel = 'kvm' if os.path.exists('/dev/kvm') else 'tcg'
        self.software_sha = False
        self.boots = 0
        self.log = (directory / 'private.log').open('xb')

    def cmd(self, args, seconds, **kwargs):
        return run(args, seconds, stdout=self.log, stderr=self.log, **kwargs)

    def prepare(self):
        image = self.dir / 'alpine.qcow2'
        release = '3.25.0' if self.branch == '3.25' else '3.24.3'
        name = f'alpine-{release}-{self.arch}-cloudinit-r0.qcow2'
        url = 'https://dl-cdn.alpinelinux.org/alpine/v' + self.branch + '/releases/cloud/' + name
        self.cmd(['curl', '--proto', '=https', '--proto-redir', '=https', '--retry', '2',
                  '--connect-timeout', '20', '--speed-time', '30', '--speed-limit', '1024', '-fsSL', url, '-o', str(image)], 300)
        expected, size = (STABLE_325_SOURCES if self.branch == '3.25' else SOURCES)[self.arch]
        with image.open('rb') as stream:
            actual_digest = hashlib.file_digest(stream, 'sha512' if self.branch == '3.25' else 'sha256').hexdigest()
        require(image.stat().st_size == size and actual_digest == expected, 'Invalid public Alpine base')
        info = json.loads(subprocess.check_output(['qemu-img', 'info', '--output=json', str(image)], timeout=30))
        require(info['format'] == 'qcow2' and not info.get('backing-filename') and not info.get('snapshots'), 'Unexpected image layout')
        image.chmod(0o400)
        self.cmd(['qemu-img', 'create', '-q', '-f', 'qcow2', '-F', 'qcow2', '-b', str(image),
                  str(self.dir / 'disk.qcow2'), '10G'], 30)
        firmware_root = Path('/usr/share/AAVMF' if self.arm else '/usr/share/OVMF')
        code = 'AAVMF_CODE.fd' if self.arm else 'OVMF_CODE_4M.fd'
        variables = 'AAVMF_VARS.fd' if self.arm else 'OVMF_VARS_4M.fd'
        self.code = firmware_root / code
        self.var_template = firmware_root / variables
        require(self.code.is_file() and self.var_template.is_file(), 'Missing distribution UEFI firmware')
        shutil.copyfile(self.var_template, self.dir / 'vars.fd')
        for label in ['host', 'client']:
            self.cmd(['ssh-keygen', '-q', '-t', 'ed25519', '-N', '', '-f', str(self.dir / label)], 20)
        public = (self.dir / 'client.pub').read_text().strip()
        host = (self.dir / 'host.pub').read_text().split()
        with (self.dir / 'known_hosts').open('x') as out:
            out.write(f'[127.0.0.1]:{self.port} {host[0]} {host[1]}\n')
        def file(path, content, perm):
            return {'path': str(path), 'encoding': 'b64', 'permissions': perm,
                    'owner': 'root:root', 'content': base64.b64encode(content).decode()}
        contents = [file(ROOT / Path(rel).name, (self.repo / rel).read_bytes(), '0600') for rel in PRODUCTS]
        contents.extend([file(ROOT / 'id', (self.id + '\n').encode(), '0600'),
                         file(ROOT / 'arch', (self.arch + '\n').encode(), '0600')])
        password_hash = subprocess.check_output(['openssl', 'passwd', '-6', '-stdin'],
                                                input=secrets.token_bytes(32).hex().encode() + b'\n',
                                                timeout=10).decode().strip()
        require(password_hash.startswith('$6$'), 'Ephemeral account bootstrap failed')
        cfg = {'users': [{'name': 'root', 'lock_passwd': False, 'hashed_passwd': password_hash,
                          'ssh_authorized_keys': [public]}],
               'disable_root': False, 'ssh_pwauth': False, 'ssh_deletekeys': True,
               'ssh_genkeytypes': ['ed25519'], 'ssh': {'emit_keys_to_console': False},
               'package_update': False, 'package_upgrade': False, 'resize_rootfs': True,
               'growpart': {'mode': 'auto', 'devices': ['/']},
               'ssh_keys': {'ed25519_private': (self.dir / 'host').read_text(), 'ed25519_public': ' '.join(host)},
               'write_files': contents, 'runcmd': [['chmod', '0700', str(ROOT)]]}
        (self.dir / 'user-data').write_text('#cloud-config\n' + json.dumps(cfg))
        (self.dir / 'meta-data').write_text(json.dumps({'instance-id': 'kernel-' + self.id, 'local-hostname': 'kernel-lab'}))
        self.cmd(['xorriso', '-as', 'mkisofs', '-quiet', '-V', 'CIDATA', '-r', '-J', '-o', str(self.dir / 'seed.iso'),
                  'meta-data', 'user-data'], 30, cwd=self.dir)
        self.ssh = ['ssh', '-F', '/dev/null', '-p', str(self.port), '-i', str(self.dir / 'client'),
                    '-o', 'IdentitiesOnly=yes', '-o', 'BatchMode=yes', '-o', 'PasswordAuthentication=no',
                    '-o', 'KbdInteractiveAuthentication=no', '-o', 'ConnectTimeout=6', '-o', 'StrictHostKeyChecking=yes',
                    '-o', 'UserKnownHostsFile=' + str(self.dir / 'known_hosts'), '-o', 'GlobalKnownHostsFile=/dev/null',
                    '-o', 'HostKeyAlgorithms=ssh-ed25519', 'root@127.0.0.1']

    def start(self, fallback=False):
        require(self.proc is None, 'Previous VM still owned')
        with socket.socket() as port:
            port.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            port.bind(('127.0.0.1', self.port))
        self.boots += 1
        variables = self.dir / ('fallback-vars.fd' if fallback else 'vars.fd')
        if fallback:
            require(not variables.exists(), 'Unexpected fallback firmware state')
            shutil.copyfile(self.var_template, variables)
        self.boot_console_start = 0
        if self.accel == 'kvm':
            open_kvm()
            machine, cpu, accel = ('virt,gic-version=host' if self.arm else 'q35'), native_qemu_cpu(self.arch, 'kvm'), 'kvm'
        else:
            require(self.arm, 'AMD64 runner requires KVM')
            machine, cpu, accel = 'virt,gic-version=3', native_qemu_cpu(self.arch, 'tcg'), 'tcg,thread=multi'
        print(f'Booting {self.arch} using {self.accel}, CPU {cpu}, disk boot {self.boots}', flush=True)
        args = ['qemu-system-' + self.arch, '-nodefaults', '-no-user-config', '-accel', accel, '-cpu', cpu,
                '-machine', machine, '-m', '3072', '-smp', '2',
                '-drive', f'if=pflash,format=raw,readonly=on,file={self.code}',
                '-drive', f'if=pflash,format=raw,file={variables}',
                '-drive', f'if=none,id=main,format=qcow2,file={self.dir / "disk.qcow2"}',
                '-device', f'virtio-blk-pci,drive=main,serial=e04-{self.id[:12]},bootindex={2 if fallback else 1}',
                '-device', 'virtio-scsi-pci,id=scsi0',
                '-drive', f'if=none,id=seed,format=raw,readonly=on,media=cdrom,file={self.dir / "seed.iso"}',
                '-device', 'scsi-cd,drive=seed,bus=scsi0.0',
                '-netdev', f'user,id=n,hostfwd=tcp:127.0.0.1:{self.port}-:22', '-device', 'virtio-net-pci,netdev=n',
                '-device', 'virtio-rng-pci', '-display', 'none', '-monitor', 'none', '-serial', 'stdio']
        if fallback:
            # Exit naturally on the next guest-requested reboot, so the
            # subsequent transaction boots the root disk's staged kernel.
            args.extend(['-no-reboot', '-drive', f'if=none,id=return,format=raw,readonly=on,file={self.dir / "fallback.fat"}',
                         '-device', 'scsi-hd,drive=return,bus=scsi0.0,bootindex=1'])
        self.fallback_boot = fallback
        if self.arm:
            # virt's native MMIO devices avoid optional PCI option ROMs.
            devices = {'virtio-blk-pci': 'virtio-blk-device', 'virtio-scsi-pci': 'virtio-scsi-device',
                       'virtio-net-pci': 'virtio-net-device', 'virtio-rng-pci': 'virtio-rng-device'}
            for i, arg in enumerate(args):
                if arg == '-device':
                    name, comma, opts = args[i + 1].partition(',')
                    args[i + 1] = devices.get(name, name) + comma + opts
        self.console = (self.dir / f'console-{self.boots}.log').open('xb')
        self.emulator_log = (self.dir / f'qemu-{self.boots}.log').open('xb')
        self.proc = subprocess.Popen(args, stdin=subprocess.DEVNULL, stdout=self.console, stderr=self.emulator_log)

    def ssh_output(self, command, seconds=20):
        return run(self.ssh + [command], seconds, stdout=subprocess.PIPE, stderr=self.log).stdout.strip()

    def ready(self, old=None):
        # The ARM public runners expose no nested KVM. Measure their cold
        # emulated boot separately; every SSH attempt and product call is bounded.
        started = time.monotonic()
        end = started + (600 if self.accel == 'tcg' else 300)
        path = self.dir / f'console-{self.boots}.log'
        offset = self.boot_console_start
        markers = (b'Linux version ', b'Mounting root: ok', b'Welcome to Alpine Linux', b'login:')
        observed, partial = set(), b''
        query = ('set -eu; for f in /var/lib/cloud/data/instance-id /sys/class/block/vda/serial '
                 '/proc/sys/kernel/random/boot_id; do test -s "$f" || test -r "$f" || exit 75; done; '
                 'printf "%s\\n" "$(cat /var/lib/cloud/data/instance-id)" "$(cat /sys/class/block/vda/serial)" '
                 '"$(uname -m)" "$(cat /proc/sys/kernel/random/boot_id)"')
        while time.monotonic() < end:
            if self.proc.poll() is not None:
                # This file contains only the emulator's stderr. Guest stdout
                # and firmware console use their own file and are never printed.
                self.emulator_log.flush()
                with (self.dir / f'qemu-{self.boots}.log').open('rb') as messages:
                    reason = messages.read(2048).decode(errors='replace')
                reason = re.sub(r"[^A-Za-z0-9 /,.:_=()-]", " ", reason)
                raise ValueError(f'VM exited before SSH ({self.proc.returncode}): {reason[:400]}')
            size = path.stat().st_size
            require(offset <= size <= 32 * 1024**2, 'Unexpected guest console size')
            with path.open('rb') as log:
                log.seek(offset)
                data = log.read(min(size - offset, 1024**2))
            offset += len(data)
            scanned = partial + data
            for n, marker in enumerate(markers):
                if marker in scanned and n not in observed:
                    print(f'Guest boot stage {n + 1} after {time.monotonic() - started:.1f}s', flush=True)
                    observed.add(n)
            require(b'Kernel panic - not syncing' not in scanned and
                    b'Launching initramfs emergency recovery shell' not in scanned, 'Guest kernel/root mount failed')
            partial = scanned[-128:]
            try:
                # An absent first-boot cloud-init marker is transient. Explicit
                # separators preserve fields even when a sysfs read has no LF.
                response = self.ssh_output(query, min(10, max(1, end - time.monotonic()))).decode().splitlines()
            except (subprocess.CalledProcessError, subprocess.TimeoutExpired):
                time.sleep(min(2, max(0, end - time.monotonic())))
                continue
            require(len(response) == 4, 'SSH boot identity field count changed')
            for actual, wanted, field in zip(response, ('kernel-' + self.id, 'e04-' + self.id[:12], self.arch),
                                               ('NoCloud instance ID', 'virtio root disk serial', 'guest architecture')):
                require(actual == wanted, 'Unexpected SSH ' + field)
            require(re.fullmatch(r'[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}', response[3]), 'Invalid guest boot ID')
            if response[3] != old:
                print(f'Authenticated {self.arch} guest after {time.monotonic() - started:.1f}s', flush=True)
                return response[3]
            time.sleep(1)
        raise TimeoutError('Original SSH boot identity unavailable')

    def phase(self, name, reboot=False):
        if reboot:
            self.boot_console_start = (self.dir / f'console-{self.boots}.log').stat().st_size
        command = native_phase_command(self.arch, self.accel, self.software_sha, name)
        if self.branch == '3.25':
            command = 'PAYINCUS_KERNEL_LAB_CANDIDATE=7.3.9-r0 ' + command
        elif os.environ.get('PAYINCUS_HOST_MAINTENANCE_VALIDATION') == '1':
            # This maintenance run pins the currently inspected official patch.
            # The original E04 path still requires its original 6.18.66 tuple.
            command = 'PAYINCUS_KERNEL_LAB_CANDIDATE=6.18.68-r0 ' + command
        proc = subprocess.run(self.ssh + [command],
                              timeout=900, stdout=self.log, stderr=self.log)
        if proc.returncode and not (reboot and proc.returncode == 255):
            # Print only the product's constrained error code, never raw customer data or keys.
            self.log.flush()
            with (self.dir / 'private.log').open('rb') as log:
                log.seek(max(0, log.seek(0, os.SEEK_END) - 65536))
                tail = log.read(65536)
            # Publish fixed facts only; complete APK streams stay private.
            for summary in native_diagnostic_summaries(self.dir / 'private.log'):
                kind = 'APK_PROOF' if 'apkProofs' in summary else 'HELPER' if 'helper' in summary else 'PRODUCT' if 'function' in summary else 'COMMAND'
                print('E04_NATIVE_' + kind + '_SUMMARY ' + json.dumps(summary, separators=(',', ':')), flush=True)
            codes = re.findall(rb'\b(?:HARDENING_[A-Z_]{1,90}|E04_GUEST_FAILURE phase=[a-z-]{1,30} line=[0-9]{1,5})\b', tail)
            systems = re.findall(rb'E04_GUEST_KERNEL release=[0-9.]{1,20} original=[0-9A-Za-z.-]{1,64} target=[0-9A-Za-z._-]{1,64}', tail)
            for system in systems[-2:]: print(system.decode(), flush=True)
            # The guest's ERR trap runs after the Python driver and can emit
            # more than once. Keep its line and the driver's original code.
            reasons = ', '.join(dict.fromkeys(code.decode() for code in codes[-6:]))
            raise ValueError(name + ' failed' + (': ' + reasons if reasons else ''))
        if not reboot:
            if name == 'pre-rollback':
                self.log.flush()
                # Keep the first cold source/download timings as well as the
                # existing final failure diagnostics; both use the same cap.
                for summary in native_diagnostic_summaries(self.dir / 'private.log', first=True):
                    kind = 'APK_PROOF' if 'apkProofs' in summary else 'HELPER' if 'helper' in summary else 'PRODUCT' if 'function' in summary else 'COMMAND'
                    print('E04_NATIVE_' + kind + '_SUMMARY ' + json.dumps(summary, separators=(',', ':')), flush=True)
            print(name + ' passed', flush=True)

    def qualify_sha(self):
        # Qualify only this already authenticated ARM TCG guest, before any
        # root request exists. Product command environments/budgets stay fixed.
        if not native_sha_probe_allowed(self.arch, self.accel):
            return
        command = ('PAYINCUS_E04_ACCELERATOR=tcg PAYINCUS_HOST_KERNEL_NATIVE=1 PAYINCUS_HOST_KERNEL_DISPOSABLE_VM=1 '
                   'bash /root/incudal-kernel-lab/test-host-kernel-boot-native.sh qualify-sha')
        try:
            reply = self.ssh_output(command, 30)
        except (subprocess.CalledProcessError, subprocess.TimeoutExpired):
            try:
                self.log.flush()
                for summary in native_diagnostic_summaries(self.dir / 'private.log'):
                    kind = 'APK_PROOF' if 'apkProofs' in summary else 'HELPER' if 'helper' in summary else 'PRODUCT' if 'function' in summary else 'COMMAND'
                    print('E04_NATIVE_' + kind + '_SUMMARY ' + json.dumps(summary, separators=(',', ':')), flush=True)
            except Exception:
                pass
            raise
        require(len(reply) <= 4096, 'SHA qualification output exceeded its bound')
        record = json.loads(reply)
        summary = native_sha_qualification_summary(record, self.id)
        require(summary is not None, 'Invalid ARM TCG SHA qualification')
        self.software_sha = summary['selected']
        print('E04_ARM_TCG_SHA_QUALIFICATION ' + json.dumps(summary, separators=(',', ':')), flush=True)

    def poweroff(self):
        proc = subprocess.run(self.ssh + ['sync; poweroff'], timeout=45, stdout=self.log, stderr=self.log)
        require(proc.returncode in (0, 255), 'Poweroff refused')
        require(self.proc.wait(timeout=150) == 0, 'QEMU poweroff failed')
        self.proc = None
        self.console.close()
        self.emulator_log.close()

    def resume_root_after_fallback_reboot(self):
        require(self.fallback_boot is True and self.proc is not None, 'Fallback reboot is not owned')
        require(self.proc.wait(timeout=150) == 0, 'Fallback QEMU did not exit on the guest reboot')
        self.proc = None
        self.console.close()
        self.emulator_log.close()
        self.start()

    def fallback(self):
        expected = {}
        rows = self.ssh_output('cat /root/incudal-kernel-lab/fallback.sha256').decode().splitlines()
        for row in rows:
            match = re.fullmatch(r'([0-9a-f]{64})  /root/incudal-kernel-lab/(fallback\.efi|original-kernel|original-initrd)', row)
            require(match and match[2] not in expected, 'Invalid fallback manifest')
            expected[match[2]] = match[1]
        require(set(expected) == {'fallback.efi', 'original-kernel', 'original-initrd'}, 'Incomplete fallback manifest')
        for name, sha in expected.items():
            dest = self.dir / name
            with dest.open('xb') as stream:
                run(self.ssh + ['cat /root/incudal-kernel-lab/' + name], 90, stdout=stream, stderr=self.log)
            require(0 < dest.stat().st_size < 128 * 1024**2 and digest(dest) == sha, 'Fallback member mismatch')
        fat = self.dir / 'fallback.fat'
        self.cmd(['truncate', '-s', '256M', str(fat)], 10)
        self.cmd(['mkfs.vfat', '-F', '32', '-n', 'E04RETURN', str(fat)], 30)
        self.cmd(['mmd', '-i', str(fat), '::/EFI', '::/EFI/BOOT', '::/boot'], 20)
        for name, target in [('fallback.efi', 'EFI/BOOT/' + ('BOOTAA64.EFI' if self.arm else 'BOOTX64.EFI')),
                             ('original-kernel', 'boot/vmlinuz-virt'), ('original-initrd', 'boot/initramfs-virt')]:
            self.cmd(['mcopy', '-i', str(fat), str(self.dir / name), '::/' + target], 30)

    def check(self):
        self.prepare()
        self.start()
        first = self.ready()
        init = subprocess.run(self.ssh + ['cloud-init status --wait --format=json'], stdout=subprocess.PIPE,
                              stderr=self.log, timeout=360)
        require(init.returncode in (0, 2) and len(init.stdout) <= 65536, 'NoCloud completion query failed')
        result = json.loads(init.stdout)
        # Warn categories and fatal module names are bounded and contain no
        # seed values. A recoverable cloud-init result still fails the task.
        if init.returncode or result.get('status') != 'done' or result.get('errors') or result.get('recoverable_errors'):
            report = json.dumps(result, ensure_ascii=True)
            classes = sorted(set(re.findall(r'(?i)deprecated|deprecation|schema|users.groups|ssh.authkey.fingerprints|'
                                            r'resizefs|growpart|set.passwords|set.hostname|update.hostname|'
                                            r'write.files|scripts.user|invalid|permission.denied', report)))
            raise ValueError('NoCloud startup degraded: ' + ','.join(classes or ['unclassified']))
        self.cmd(self.ssh + ['apk add --no-cache bash util-linux'], 360)
        for rel in PRODUCTS:
            result = self.ssh_output('sha256sum ' + str(ROOT / Path(rel).name)).split()
            require(len(result) == 2 and result[0].decode() == digest(self.repo / rel), 'Guest test source mismatch')
        limit = self.ssh_output('ulimit -n', 10).decode()
        require(re.fullmatch(r'[0-9]{1,7}', limit) is not None, 'Invalid native descriptor limit')
        print('E04_NATIVE_NOFILE ' + limit, flush=True)
        self.phase('setup')
        self.poweroff()
        self.start()
        base = self.ready(old=first)
        self.phase('base')
        self.qualify_sha()
        self.phase('pre-rollback')
        self.phase('prepare-activation', reboot=True)
        active = self.ready(old=base)
        self.phase('activated')
        self.fallback()
        self.poweroff()
        self.start(fallback=True)
        final = self.ready(old=active)
        require(final not in (first, base), 'Repeated boot ID')
        self.phase('post-rollback')
        self.phase('subsequent-prepare-activation', reboot=True)
        self.resume_root_after_fallback_reboot()
        repeated = self.ready(old=final)
        require(repeated not in (first, base, active, final), 'Repeated subsequent boot ID')
        self.phase('subsequent-activated')
        self.phase('qualification-summary')
        raw = self.ssh_output('cat /root/incudal-kernel-lab/phase-summary.out')
        require(0 < len(raw) <= 8192, 'Native acceptance receipt unavailable')
        receipt = json.loads(raw)
        require(receipt['schema'] == 'e04-native-qualified-boot-rollback-subsequent-patch-v1' and
                receipt['architecture'] == self.arch and receipt['bootId'] == repeated and
                receipt['branch'] == self.branch and receipt['flavor'] == 'linux-virt' and receipt['bootloader'] == 'grub' and
                receipt['rollbackBeforeReboot'] is True and receipt['rollbackAfterReboot'] is True and
                receipt['subsequentPatchTransaction'] is True and receipt['originalIdentityPreserved'] is True,
                'Native acceptance receipt mismatch')
        receipt.update(sourceCommit=os.environ['GITHUB_SHA'], nativeBoots=len({first, base, active, final, repeated}),
                       qemuStarts=self.boots)
        (self.dir / 'native-qualified.json').write_text(json.dumps(receipt, sort_keys=True, indent=2) + '\n')
        print('E04_NATIVE_QUALIFIED ' + json.dumps(receipt, separators=(',', ':')), flush=True)
        self.poweroff()

    def close(self):
        if self.proc is not None:
            if self.proc.poll() is None:
                self.proc.terminate()
                try:
                    self.proc.wait(timeout=15)
                except subprocess.TimeoutExpired:
                    self.proc.kill()
                    self.proc.wait(timeout=10)
            self.console.close()
            self.emulator_log.close()
        self.log.close()


def main():
    require(len(sys.argv) == 2 and sys.argv[1] in SOURCES and os.uname().machine == sys.argv[1],
            'Wrong test architecture')
    require(os.geteuid() != 0 and os.environ.get('GITHUB_ACTIONS') == 'true'
            and os.environ.get('RUNNER_ENVIRONMENT') == 'github-hosted'
            and os.environ.get('GITHUB_REPOSITORY') == 'masta-lee/mastaincus'
            and (os.environ.get('GITHUB_REF') == 'refs/heads/main' or
                 os.environ.get('PAYINCUS_HOST_MAINTENANCE_VALIDATION') == '1' and os.environ.get('GITHUB_REF', '').startswith('refs/heads/codex/')),
            'Hosted native-architecture runner required')
    if os.path.exists('/dev/kvm') or sys.argv[1] == 'x86_64':
        require(os.access('/dev/kvm', os.R_OK | os.W_OK), 'KVM present but inaccessible, or AMD64 runner missing KVM')
    repo = Path(__file__).resolve().parents[1]
    require(subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=repo, text=True).strip() ==
            os.environ['GITHUB_SHA'], 'Checkout commit mismatch')
    require(sys.platform == 'linux', 'Linux port semantics required')
    run([sys.executable, '-B', str(repo / 'scripts/test-host-kernel-maintenance.py'), 'KernelLabPortProbeTests'], 30)
    directory = Path(os.environ['RUNNER_TEMP']) / 'incudal-host-kernel-lab'
    directory.mkdir(mode=0o700)
    for rel in PRODUCTS:
        print(f'{Path(rel).name} SHA256 {digest(repo / rel)}', flush=True)
    lab = Lab(sys.argv[1], directory, repo)
    try:
        lab.check()
    finally:
        lab.close()


if __name__ == '__main__':
    main()
