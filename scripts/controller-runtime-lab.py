#!/usr/bin/env python3
"""One disposable Debian controller. Only fixed, sanitized events reach CI."""

import ast
import base64
import hashlib
import json
import math
import os
from pathlib import Path
import re
import secrets
import stat
import shutil
import subprocess
import sys
import tarfile
import time
import traceback
import types
import uuid

IMAGE_URL = ('https://cloud.debian.org/images/cloud/trixie/20261103-2651/'
             'debian-13-genericcloud-amd64-20261103-2651.qcow2')
IMAGE_SHA = 'de9d63f5e5ec5927d7548bc05b6043b87457b8c1cb9bcb95365168e8d0293b4f'
GUEST = Path('/root/controller-runtime-lab')
JOURNAL = Path('/var/lib/incudal-system-security/runtime-maintenance.json')
BOOT_ID = Path('/proc/sys/kernel/random/boot_id')
PHASES = ('install', 'candidate', 'installed', 'reboot', 'database', 'client', 'recovery', 'complete')
FAILURE_SOURCES = {}
BACKEND_DRAIN_SOURCE = None
SNAPSHOT_BUDGET_SOURCE = None
SNAPSHOT_STAGE_TIMINGS = None


IMAGE_PROFILES = {
    'amd64': {'url': IMAGE_URL, 'sha256': IMAGE_SHA, 'bytes': 341180416,
              'machine': 'x86_64', 'mode': 'amd64-kvm', 'serial': '/dev/ttyS0'},
    'arm64': {'url': 'https://cloud.debian.org/images/cloud/trixie/20261103-2651/'
              'debian-13-genericcloud-arm64-20261103-2651.qcow2',
              'sha256': '178e4a70e7a35e1dc7f3b5c319fb30dea8878a948d0ae7447756597871f12b7c',
              'bytes': 337641472, 'machine': 'aarch64', 'mode': 'arm64-tcg', 'serial': '/dev/ttyAMA0'},
}


def controller_test_profile(architecture, test_mode):
    need(type(architecture) is str and architecture in IMAGE_PROFILES and type(test_mode) is str
         and test_mode == IMAGE_PROFILES[architecture]['mode'], 'UNREVIEWED_CONTROLLER_TEST_MODE')
    return IMAGE_PROFILES[architecture]


def scope_architecture(scope):
    architecture = scope.get('architecture', 'amd64')
    controller_test_profile(architecture, scope.get('testMode', 'amd64-kvm'))
    return architecture


def arm_firmware(lab):
    root = Path('/usr/share/AAVMF')
    verified = run(['dpkg', '--verify', 'qemu-efi-aarch64'], 20, capture_output=True)
    need(verified.stdout == verified.stderr == b'', 'ARM_FIRMWARE_PACKAGE_CHANGED')
    result = {}
    for role, name in (('code', 'AAVMF_CODE.fd'), ('variables', 'AAVMF_VARS.fd')):
        path = root / name
        first = path.lstat()
        need(first.st_uid == 0 and (stat.S_ISREG(first.st_mode) or stat.S_ISLNK(first.st_mode)),
             'ARM_FIRMWARE_UNREVIEWED')
        if stat.S_ISLNK(first.st_mode):
            target = str(path.readlink())
            prefix = 'AAVMF_CODE' if role == 'code' else 'AAVMF_VARS'
            need(re.fullmatch(prefix + r'(?:[._][A-Za-z0-9_-]+)?[.]fd', target) is not None,
                 'ARM_FIRMWARE_LINK_UNREVIEWED')
        canonical = path.resolve(strict=True)
        info = canonical.lstat()
        need(canonical.parent == root and stat.S_ISREG(info.st_mode) and info.st_uid == 0
             and info.st_nlink == 1 and not info.st_mode & 0o022 and 0 < info.st_size <= 128 * 1024**2,
             'ARM_FIRMWARE_UNREVIEWED')
        owner = run(['dpkg-query', '-S', str(canonical)], 20, capture_output=True, text=True).stdout.strip()
        need(re.fullmatch(r'qemu-efi-aarch64(?::(?:arm64|all))?: ' + re.escape(str(canonical)), owner)
             is not None, 'ARM_FIRMWARE_PACKAGE_UNREVIEWED')
        result[role] = {'path': str(canonical), 'sha256': digest(canonical), 'bytes': info.st_size}
    variables = lab / 'firmware-vars.fd'
    need(not variables.exists() and not variables.is_symlink(), 'ARM_FIRMWARE_COPY_EXISTS')
    with Path(result['variables']['path']).open('rb') as source, variables.open('xb') as output:
        shutil.copyfileobj(source, output)
        output.flush()
        os.fsync(output.fileno())
    variables.chmod(0o600)
    need(digest(variables) == result['variables']['sha256'] and
         digest(Path(result['code']['path'])) == result['code']['sha256'], 'ARM_FIRMWARE_CHANGED')
    save(lab / 'firmware.json', result)
    return Path(result['code']['path']), variables


def arm_qemu_platform(lab, identity):
    need(re.fullmatch(r'[a-f0-9]{32}', identity) is not None, 'INVALID_ARM_VM_IDENTITY')
    code, variables = arm_firmware(lab)
    identifier = str(uuid.UUID(hex=identity))
    return ['qemu-system-aarch64', '-nodefaults', '-no-user-config', '-accel', 'tcg,thread=multi',
            '-cpu', 'max,pauth=off', '-machine', 'virt,gic-version=3', '-m', '3072', '-smp', '2',
            '-uuid', identifier, '-smbios', 'type=1,uuid=' + identifier,
            '-drive', 'if=pflash,format=raw,readonly=on,file=' + str(code),
            '-drive', 'if=pflash,format=raw,file=' + str(variables)]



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
    profile = IMAGE_PROFILES[scope_architecture(scope)]
    with open(profile['serial'], 'wb', buffering=0) as serial:
        serial.write(msg.encode())


def register_failure_source(path, label):
    """Register literal field names from the already bound test/signed source."""
    try:
        path = Path(path)
        local = Path(__file__).resolve()
        # pnpm invokes scripts from server/../scripts. Normalize that spelling
        # without following an alias to a different file; retain the original
        # spelling as the registered traceback filename.
        local_spelling = Path(os.path.abspath(path))
        allowed = (label == 'E' and path.resolve() == local or
                   label == 'T' and local_spelling in (GUEST / 'transaction.py', local.with_name('controller-runtime-transaction.py')) or
                   label == 'P' and (local_spelling == local.with_name('system-security-inventory.py') or
                     re.fullmatch(r'/opt/incudal(?:/releases/[A-Za-z0-9._-]+)?/scripts/system-security-inventory[.]py', str(path))))
        if not allowed:
            return False
        before = path.lstat()
        if not stat_is_regular_source(before, path):
            return False
        with path.open('rb') as handle:
            first = os.fstat(handle.fileno())
            raw = handle.read(1024 * 1024 + 1)
            after = os.fstat(handle.fileno())
        common = lambda row: (row.st_dev, row.st_ino, row.st_size, row.st_mtime_ns, row.st_mode)
        if len(raw) > 1024 * 1024 or common(before) != common(first) or common(first) != common(after) or common(before) != common(path.lstat()):
            return False
        tree = ast.parse(raw)
        keys = {node.slice.value for node in ast.walk(tree) if isinstance(node, ast.Subscript)
                and isinstance(node.slice, ast.Constant) and isinstance(node.slice.value, str)
                and re.fullmatch(r'[A-Za-z_][A-Za-z0-9_]{0,79}', node.slice.value)}
        functions = {node.name for node in ast.walk(tree) if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))}
        functions.update(('<module>', '<lambda>', '<genexpr>', '<listcomp>', '<dictcomp>', '<setcomp>'))
        FAILURE_SOURCES[str(path)] = {'label': label, 'keys': keys, 'functions': functions,
                                    'sourceSha256': hashlib.sha256(raw).hexdigest()}
        return True
    except BaseException:
        return False  # optional diagnosis must never replace the original failure


def stat_is_regular_source(info, path):
    import stat
    return stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and not path.is_symlink() and 0 < info.st_size <= 1024 * 1024


def backend_wait_state_reason(reason, state, queries, started, current, shared):
    failed = reason == 'ORIGINAL_BACKEND_START_FAILED'
    allowed_states = ('inactive', 'activating', 'active', 'failed') if failed else ('inactive', 'activating', 'active')
    allowed_results = ('success', 'exit-code', 'signal', 'core-dump', 'timeout', 'resources',
                       'protocol', 'start-limit-hit', 'watchdog', 'oom-kill') if failed else ('success',)
    if (type(state) is not dict or set(state) != {'MainPID', 'ActiveState', 'Result'}
            or type(queries) is not int or not 0 <= queries <= 128 or type(shared) is not bool
            or type(started) not in (int, float) or type(current) not in (int, float)
            or not math.isfinite(started) or not math.isfinite(current) or not 0 <= started <= current <= 10**12
            or current - started > 60 or type(state['MainPID']) is not str
            or re.fullmatch(r'0|[1-9][0-9]{0,9}', state['MainPID']) is None or int(state['MainPID']) >= 2**31
            or type(state['ActiveState']) is not str or type(state['Result']) is not str
            or state['ActiveState'] not in allowed_states or state['Result'] not in allowed_results):
        return reason
    detail = ('_AS' + state['ActiveState'].upper()
              + ('_R' + state['Result'].upper().replace('-', '_') if failed else '')
              + '_PID' + state['MainPID'] + '_Q' + str(queries)
              + '_MS' + str(round((current - started) * 1000)) + '_SH' + str(int(shared)))
    return reason + detail if len(reason + detail) <= 199 else reason


def backend_wait_failure_reason(error, reason):
    try:
        if type(error) is not ValueError or error.args not in (('ORIGINAL_BACKEND_START_NOT_READY',), ('ORIGINAL_BACKEND_START_FAILED',)):
            return reason
        trace, frame = error.__traceback__, None
        for _ in range(64):
            if trace is None:
                break
            current = trace.tb_frame
            filename = current.f_code.co_filename
            source = FAILURE_SOURCES.get(filename)
            function = current.f_globals.get('wait_original_backend_start')
            if (source is not None and source['label'] == 'T'
                    and current.f_code.co_name == 'wait_original_backend_start'
                    and type(function) is types.FunctionType and function.__code__ is current.f_code
                    and function.__globals__ is current.f_globals and current.f_globals.get('__file__') == filename):
                frame = current
            trace = trace.tb_next
        if trace is not None or frame is None:
            return reason
        values = frame.f_locals
        return backend_wait_state_reason(reason, values.get('state'), values.get('queries'),
                                         values.get('started'), values.get('last_clock'), values.get('last_shared') is not None)
    except BaseException:
        return reason


def register_backend_drain_source(module, path):
    """Bind only the function loaded from the already checked product source."""
    global BACKEND_DRAIN_SOURCE
    BACKEND_DRAIN_SOURCE = None
    try:
        filename = str(path)
        source = FAILURE_SOURCES.get(filename)
        if type(module) is not types.ModuleType or source is None or source['label'] != 'P':
            return False
        function = module.__dict__.get('prepare_runtime_boot_recovery')
        if (type(function) is not types.FunctionType or function.__globals__ is not module.__dict__
                or function.__code__.co_name != 'prepare_runtime_boot_recovery'
                or function.__code__.co_filename != filename or module.__file__ != filename):
            return False
        BACKEND_DRAIN_SOURCE = (function.__code__, filename, module.__dict__)
        return True
    except BaseException:
        return False


def backend_drain_state_reason(reason, state, current, stop_issued, recovery):
    # No other local, journal field, output or value is inspected or emitted.
    if (type(state) is not dict or len(state) != 3
            or set(state) != {'MainPID', 'ActiveState', 'Result'}
            or type(current) not in (dict, type(None)) or type(stop_issued) is not bool
            or type(recovery) is not dict):
        return reason
    pid, active, result = (state.get(key) for key in ('MainPID', 'ActiveState', 'Result'))
    phase, requested = recovery.get('phase'), recovery.get('stopRequested', False)
    if (type(pid) is not str or not re.fullmatch(r'0|[1-9][0-9]{0,9}', pid) or int(pid) >= 2**31
            or type(active) is not str or active not in ('active', 'reloading', 'inactive', 'failed',
                'activating', 'deactivating', 'maintenance', 'refreshing')
            or type(result) is not str or result not in ('success', 'exit-code', 'signal', 'core-dump',
                'timeout', 'resources', 'protocol', 'start-limit-hit', 'watchdog', 'oom-kill')
            or type(phase) is not str or phase not in ('prepared', 'stopping-backend', 'drained', 'stopping-database')
            or type(requested) is not bool):
        return reason
    details = (f'_PID{pid}_AS{active.upper()}_RS{result.upper().replace("-", "_")}'
               f'_C{int(current is not None)}_S{int(stop_issued)}'
               f'_PH{phase.upper().replace("-", "_")}_RQ{int(requested)}')
    return reason + details if len(reason) + len(details) <= 199 else reason


def backend_drain_failure_reason(error, reason):
    try:
        source = BACKEND_DRAIN_SOURCE
        if (source is None or type(error) is not ValueError or len(error.args) != 1
                or type(error.args[0]) is not str
                or error.args[0] != 'SYSTEM_SECURITY_BACKEND_DRAIN_UNCONFIRMED'):
            return reason
        trace, last = error.__traceback__, None
        for _ in range(64):
            if trace is None:
                break
            last, trace = trace, trace.tb_next
        if trace is not None or last is None:
            return reason
        frame = last.tb_frame
        if (frame.f_code is not source[0] or frame.f_code.co_filename != source[1]
                or frame.f_globals is not source[2]):
            return reason
        values = frame.f_locals
        return backend_drain_state_reason(reason, values.get('state'), values.get('current', object()),
            values.get('stop_issued'), values.get('recovery'))
    except BaseException:
        return reason  # optional diagnosis cannot replace the original refusal


def register_snapshot_budget_source(module, path):
    """Bind reviewed inventory sources and the unchanged snapshot budget closure."""
    global SNAPSHOT_BUDGET_SOURCE
    SNAPSHOT_BUDGET_SOURCE = None
    try:
        filename = str(path)
        source = FAILURE_SOURCES.get(filename)
        if (type(module) is not types.ModuleType or source is None or source['label'] != 'P'
                or source['sourceSha256'] not in {'9e17814cafdf4a20cc72fdd7ed54c5589bc2b30c8f827eddb493c7212bb0a432', 'b466c6f72b4fee340fb3b4214aa7633c33d35b920d92e1fad3f0fef277addf54', '3d7d681a2034623c86946ae8b09c7f71cfe4ed8b6a4be25981fc65ea0226994e', '77d25503fb421ec960a27532af4a66499bf9e8b4a198c62e6c44b74604ba87de',
                    'c813626528512eac8b553a8f33815543a38c1175e69cdcb96be8492aad62192e',
                    'cbc20386cf04e17a2655281ca213b11016ca2af4031b731d75e44668d1c4e9d8',
                    '334e654bb4d95db6814db7af64db3d987a64989b5ee4699a7b41bab071c6cf8c'}):
            return False
        reader = module.__dict__.get('snapshot_read')
        if (type(reader) is not types.FunctionType or reader.__globals__ is not module.__dict__
                or reader.__code__.co_name != 'snapshot_read' or reader.__code__.co_filename != filename
                or module.__file__ != filename or module.__dict__.get('time') is not time):
            return False
        spend = [code for code in reader.__code__.co_consts if type(code) is types.CodeType and code.co_name == 'spend']
        if len(spend) != 1 or spend[0].co_filename != filename or spend[0].co_freevars != ('budget',):
            return False
        SNAPSHOT_BUDGET_SOURCE = (reader.__code__, spend[0], filename, module.__dict__, time.monotonic)
        return True
    except BaseException:
        return False


def snapshot_budget_state_reason(reason, budget, clock):
    # Only the two fixed numeric budget fields are read. No URL, request,
    # headers, other locals or custom dictionary/numeric accessors are touched.
    if type(budget) is not dict or len(budget) != 2:
        return reason
    requests, started = budget.get('requests'), budget.get('started')
    if (type(requests) is not int or not 0 <= requests <= 12 or type(started) not in (int, float)
            or not 0 <= started <= 10**12 or not math.isfinite(started)):
        return reason
    now = clock()
    if type(now) not in (int, float) or not 0 <= now <= 10**12 or not math.isfinite(now) or now < started:
        return reason
    elapsed = now - started
    if not 0 <= elapsed <= 3600:
        return reason
    details = '_REQ' + str(requests) + '_ELMS' + str(int(elapsed * 1000))
    return reason + details if len(reason) + len(details) <= 199 else reason


def snapshot_budget_failure_reason(error, reason):
    try:
        source = SNAPSHOT_BUDGET_SOURCE
        if (type(source) is not tuple or len(source) != 5 or type(source[3]) is not dict
                or type(error) is not ValueError or len(error.args) != 1 or type(error.args[0]) is not str
                or error.args[0] != 'SYSTEM_SECURITY_BEFORE_SOURCE_UNAVAILABLE'
                or source[3].get('time') is not time or time.monotonic is not source[4]):
            return reason
        trace, locations = error.__traceback__, []
        for _ in range(64):
            if trace is None:
                break
            locations.append(trace)
            trace = trace.tb_next
        if trace is not None or not locations:
            return reason
        last = locations[-1].tb_frame
        if last.f_code is not source[1] or last.f_globals is not source[3]:
            return reason
        outer = next((item.tb_frame for item in reversed(locations[:-1])
                      if item.tb_frame.f_code is source[0] and item.tb_frame.f_globals is source[3]), None)
        if outer is None:
            return reason
        budget = last.f_locals.get('budget')
        if budget is not outer.f_locals.get('budget'):
            return reason
        return snapshot_budget_state_reason(reason, budget, source[4])
    except BaseException:
        return reason


def capture_snapshot_timings(module):
    """Observe the unchanged authenticated functions; never extend their budget."""
    global SNAPSHOT_STAGE_TIMINGS
    SNAPSHOT_STAGE_TIMINGS = None
    source = SNAPSHOT_BUDGET_SOURCE
    if (type(source) is not tuple or len(source) != 5 or type(module) is not types.ModuleType
            or source[3] is not module.__dict__):
        return False
    functions = {}
    for name, label in (('snapshot_read', 'network'), ('snapshot_release_fields', 'signature'),
                        ('snapshot_package_record', 'parser')):
        function = module.__dict__.get(name)
        if (type(function) is not types.FunctionType or function.__globals__ is not source[3]
                or function.__code__.co_filename != source[2] or function.__code__.co_name != name):
            return False
        functions[name] = function, label
    records = []
    def observed(function, label):
        def call(*args, **kwargs):
            try:
                wall, cpu = time.monotonic(), time.process_time()
            except BaseException:
                wall, cpu = None, None
            try:
                return function(*args, **kwargs)
            finally:
                try:
                    elapsed = time.monotonic() - wall, time.process_time() - cpu
                    if len(records) < 96 and all(type(value) in (int, float) and math.isfinite(value)
                                               and 0 <= value <= 3600 for value in elapsed):
                        records.append({'stage': label, 'wallMs': int(elapsed[0] * 1000),
                                        'cpuMs': int(elapsed[1] * 1000)})
                except BaseException:
                    pass
        call.__wrapped__ = function
        return call
    for name, (function, label) in functions.items():
        module.__dict__[name] = observed(function, label)
    SNAPSHOT_STAGE_TIMINGS = source, records
    return True


def snapshot_timing_reason(reason):
    try:
        source, records = SNAPSHOT_STAGE_TIMINGS
        if source is not SNAPSHOT_BUDGET_SOURCE or type(records) is not list or not 1 <= len(records) <= 96:
            return reason
        total = {stage: [0, 0] for stage in ('network', 'signature', 'parser')}
        for row in records:
            if (type(row) is not dict or set(row) != {'stage', 'wallMs', 'cpuMs'}
                    or type(row['stage']) is not str or row['stage'] not in total
                    or any(type(row[key]) is not int or not 0 <= row[key] <= 3600000 for key in ('wallMs', 'cpuMs'))):
                return reason
            for index, key in enumerate(('wallMs', 'cpuMs')):
                total[row['stage']][index] += row[key]
        suffix = '_NWMS' + str(total['network'][0]) + '_GWMS' + str(total['signature'][0])
        suffix += '_PWMS' + str(total['parser'][0]) + '_PCMS' + str(total['parser'][1])
        return reason + suffix if len(reason) + len(suffix) <= 199 else reason
    except BaseException:
        return reason


def backend_exit_diagnostic(state, messages):
    """Publish fixed numeric exit status and a finite cause label, never messages."""
    if type(state) is not dict or type(messages) is not list or len(messages) > 32:
        return None
    values = []
    for key in ('ExecMainCode', 'ExecMainStatus'):
        value = state.get(key)
        if type(value) is not str or not re.fullmatch('[0-9]{1,3}', value) or int(value) > 255:
            return None
        values.append(int(value))
    cause = 'UNKNOWN'
    for message in messages:
        if type(message) is not str or len(message) > 8192:
            return None
        if 'error while loading shared libraries' in message or 'symbol lookup error' in message:
            cause = 'NATIVE_LOADER'; break
        if re.search(r'GLIBC_[0-9.]+.*not found', message):
            cause = 'NATIVE_VERSION'; break
        if 'P1001' in message or 'ECONNREFUSED' in message:
            cause = 'DATABASE_CONNECT'
    return {'code': values[0], 'status': values[1], 'cause': cause}


def capture_backend_exit(error):
    try:
        if (os.name != 'posix' or os.geteuid() != 0 or type(error) is not ValueError
                or error.args != ('SYSTEM_SECURITY_BACKEND_DRAIN_UNCONFIRMED',)):
            return None
        source = BACKEND_DRAIN_SOURCE
        trace = error.__traceback__
        for _ in range(64):
            if trace is None or trace.tb_next is None:
                break
            trace = trace.tb_next
        if (source is None or trace is None or trace.tb_next is not None
                or trace.tb_frame.f_code is not source[0] or trace.tb_frame.f_globals is not source[2]):
            return None
        info = GUEST.lstat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o077 or GUEST.is_symlink():
            return None
        command = source[2]['command']
        raw = command(['systemctl', 'show', 'incudal-backend.service',
                       '--property=ExecMainCode,ExecMainStatus,InvocationID'], 8)
        state = dict(line.split('=', 1) for line in raw.splitlines() if '=' in line)
        invocation = state.get('InvocationID')
        if type(invocation) is not str or not re.fullmatch('[a-f0-9]{32}', invocation):
            return None
        journal = command(['journalctl', '-b', '-u', 'incudal-backend.service',
                           '_SYSTEMD_INVOCATION_ID=' + invocation, '--no-pager', '--output=json', '-n', '32'], 8)
        if len(journal.encode('utf-8')) > 65536:
            return None
        messages = [json.loads(line).get('MESSAGE') for line in journal.splitlines()]
        result = backend_exit_diagnostic(state, messages)
        if result is not None:
            target = GUEST / ('backend-exit-' + str(os.getpid()) + '.private.json')
            save(target, {'state': state, 'journal': journal, 'diagnostic': result})
            target.chmod(0o600)
        return result
    except BaseException:
        return None


def keyerror_context(error):
    register_failure_source(Path(__file__), 'E')
    locations, trace = [], error.__traceback__
    innermost = None
    for _ in range(64):
        if trace is None:
            break
        innermost = trace
        record = FAILURE_SOURCES.get(trace.tb_frame.f_code.co_filename)
        function = trace.tb_frame.f_code.co_name
        if record is not None and function in record['functions'] and 0 < trace.tb_lineno < 10**7:
            locations.append({'label': record['label'], 'line': trace.tb_lineno,
                              'function': function.strip('<>').replace(' ', '_'),
                              'sourceSha256': record['sourceSha256']})
        trace = trace.tb_next
    key = None
    # A truncated trace cannot establish the actual origin of a missing key.
    if trace is None and innermost is not None:
        record = FAILURE_SOURCES.get(innermost.tb_frame.f_code.co_filename)
        if record is not None and innermost.tb_frame.f_code.co_name in record['functions']:
            value = error.args[0] if len(error.args) == 1 else None
            if type(value) is str and value in record['keys']:
                key = value
    return {'key': key, 'locations': locations}


def keyerror_reason(error):
    try:
        context = keyerror_context(error)
        reason = 'KEYERROR_K_' + context['key'].upper() if context['key'] is not None else 'KEYERROR_UNREVIEWED_KEY'
        # Export the deepest product and test positions, never raw paths/values.
        selected = {}
        for location in context['locations']:
            selected[location['label']] = location
        for label in ('P', 'T', 'E'):
            if label not in selected:
                continue
            value = selected[label]
            part = '_' + label + 'L' + str(value['line']) + '_F' + value['function'].upper()
            if len(reason) + len(part) <= 199:
                reason += part
        return reason
    except BaseException:
        return 'KEYERROR'


def capture_guest_failure(error, phase):
    """Write the complete traceback only inside the disposable root directory."""
    try:
        import stat
        if os.name != 'posix' or os.geteuid() != 0 or phase not in PHASES:
            return
        info = GUEST.lstat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o077 or GUEST.is_symlink():
            return
        data = ''.join(traceback.format_exception(type(error), error, error.__traceback__)).encode('utf8')
        if len(data) > 2 * 1024 * 1024:
            return
        name = GUEST / ('failure-' + phase + '-' + str(os.getpid()) + '.private.log')
        fd = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
        with os.fdopen(fd, 'wb') as output:
            output.write(data)
            output.flush()
            os.fsync(output.fileno())
    except BaseException:
        pass


def report_guest_failure(scope, phase, error):
    try:
        capture_guest_failure(error, phase)
    except BaseException:
        pass
    try:
        reason = failure_reason(error)
        detail = capture_backend_exit(error)
        if detail is not None:
            suffix = '_EC' + str(detail['code']) + '_ES' + str(detail['status']) + '_JC_' + detail['cause']
            if len(reason) + len(suffix) <= 199:
                reason += suffix
        guest_event(scope, phase, 'fail', reason)
    except BaseException:
        pass


def capture_native_query_diagnostics(module, directory):
    global SNAPSHOT_BUDGET_SOURCE
    SNAPSHOT_BUDGET_SOURCE = None
    try:
        if register_snapshot_budget_source(module, getattr(module, '__file__', None)):
            capture_snapshot_timings(module)
    except BaseException:
        pass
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
                except BaseException:
                    try:
                        process.native_query_diagnostic = {'program': Path(args[0]).name, 'exit': process.returncode,
                            'windowSeconds': timeout, 'elapsedSeconds': time.monotonic() - started, 'captureUnavailable': True}
                    except BaseException:
                        pass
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
            try:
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
            except BaseException:
                pass
            raise
        finally:
            module.subprocess.Popen = original_popen
    module.command = checked_command


def failure_reason(error):
    if isinstance(error, KeyError):
        return keyerror_reason(error)
    reason = str(error)
    original_error = error
    drain_error = reason == 'SYSTEM_SECURITY_BACKEND_DRAIN_UNCONFIRMED'
    if not re.fullmatch(r'[A-Z][A-Z0-9_]{1,100}', reason):
        return type(error).__name__.upper()
    if reason in ('ORIGINAL_BACKEND_START_NOT_READY', 'ORIGINAL_BACKEND_START_FAILED'):
        return backend_wait_failure_reason(error, reason)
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
    if drain_error:
        return backend_drain_failure_reason(original_error, reason)
    if reason.startswith('SYSTEM_SECURITY_BEFORE_SOURCE_UNAVAILABLE_L'):
        budget_reason = snapshot_budget_failure_reason(original_error, reason)
        return snapshot_timing_reason(budget_reason) if budget_reason != reason else reason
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
    architecture = scope_architecture(scope)
    need(os.uname().machine == IMAGE_PROFILES[architecture]['machine'], 'UNEXPECTED_GUEST_ARCHITECTURE')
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
         scope['package'] == 'incudal-v1.8.14-test.' + scope['commit'][:7] + '-linux-' + architecture + '.tar.gz',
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
    need(module.AUTOMATIC_RUNTIME_MAINTENANCE_ENABLED is True, 'AUTOMATIC_RUNTIME_GATE_CHANGED')
    register_failure_source(path, 'P')
    register_backend_drain_source(module, path)
    capture_native_query_diagnostics(module, GUEST)
    return module


def host(lab, commit, package, architecture='amd64', test_mode='amd64-kvm'):
    profile = controller_test_profile(architecture, test_mode)
    need(os.uname().machine == profile['machine'], 'UNEXPECTED_RUNNER_ARCHITECTURE')
    need(os.environ.get('RUNNER_ENVIRONMENT') == 'github-hosted' and os.environ.get('GITHUB_ACTIONS') == 'true'
         and os.geteuid() != 0 and re.fullmatch('[a-f0-9]{40}', commit)
         and lab == Path(os.environ['RUNNER_TEMP']) / 'controller-runtime-lab'
         and package == f'incudal-v1.8.14-test.{commit[:7]}-linux-{architecture}.tar.gz', 'NOT_HOSTED_LAB')
    save(lab / 'test-mode.json', {'architecture': architecture, 'testMode': test_mode,
         'accelerator': 'tcg' if architecture == 'arm64' else 'kvm',
         'hostMachine': os.uname().machine, 'kvmDevicePresent': Path('/dev/kvm').exists(),
         'testOnlyEmulation': architecture == 'arm64'})
    print('Controller test mode: ' + test_mode, flush=True)
    image = lab / 'debian.qcow2'
    run(['curl', '--proto', '=https', '--proto-redir', '=https', '--retry', '2', '-fsSL', profile['url'],
         '-o', str(image)], 240)
    need(image.stat().st_size == profile['bytes'] and digest(image) == profile['sha256'], 'DEBIAN_IMAGE_CHANGED')
    image_info = json.loads(subprocess.check_output(['qemu-img', 'info', '--output=json', str(image)], timeout=20))
    need(image_info['format'] == 'qcow2' and not image_info.get('backing-filename') and
         not image_info.get('snapshots'), 'INVALID_BASE_IMAGE')
    image.chmod(0o400)
    disk = lab / 'runtime.qcow2'
    run(['qemu-img', 'create', '-q', '-f', 'qcow2', '-F', 'qcow2', '-b', str(image), str(disk), '20G'], 60)
    identity = uuid.uuid4().hex
    scope = {'id': identity, 'challenge': secrets.token_hex(24), 'commit': commit,
             'package': package, 'tarSha256': digest(lab / package),
             'architecture': architecture, 'testMode': test_mode}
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
    if architecture == 'arm64':
        args = arm_qemu_platform(lab, identity) + args[args.index('-drive'):]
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


def prepare_reboot_backend_order():
    """Bind the test's startup ordering before capturing the original policy."""
    folder = Path('/etc/systemd/system/runtime-lab.service.d')
    need(os.name == 'posix' and os.geteuid() == 0, 'LAB_BACKEND_ORDER_ROOT_REQUIRED')
    for parent in (folder.parent, *folder.parent.parents):
        info = parent.lstat()
        need(stat.S_ISDIR(info.st_mode) and not stat.S_ISLNK(info.st_mode) and info.st_uid == 0
             and not info.st_mode & 0o022, 'LAB_BACKEND_ORDER_PARENT_UNTRUSTED')
    need(not folder.exists() and not folder.is_symlink(), 'LAB_BACKEND_ORDER_ALREADY_EXISTS')
    folder.mkdir(mode=0o700)
    target = folder / '20-after-original-backend.conf'
    fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, 'wb') as output:
        output.write(b'[Unit]\nAfter=incudal-backend.service\n')
        output.flush()
        os.fchmod(output.fileno(), 0o644)
        os.fsync(output.fileno())
    folder.chmod(0o755)
    directory = os.open(folder, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(directory)
    finally:
        os.close(directory)
    return {'testUnitOnly': True, 'existingBackendStartOrdered': True, 'backendServiceActions': 0}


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
        register_failure_source(path, 'T')
        if not (GUEST / 'before.json').exists():
            guest_event(scope, phase, 'begin')
            root = install(scope)
            prepare_reboot_backend_order()
            run(['systemctl', 'daemon-reload'], 20)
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
        client, retained = tx.fault(module, before, cut, identity, save,
            report=lambda step, position: guest_event(scope, phase, 'begin',
                'FAULT_' + step.replace('-', '_').upper() + '_' + position.upper()))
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
        report_guest_failure(scope, phase, error)
        raise


def cut():
    import importlib.util
    guest_scope(json.loads((GUEST / 'scope.json').read_bytes()))
    path = GUEST / 'transaction.py'
    spec = importlib.util.spec_from_file_location('native_transaction_test', path)
    tx = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(tx)
    register_failure_source(path, 'T')
    before = tx.read(GUEST / 'before.json')
    try:
        tx.install_cut(runtime(Path(before['root'])), before, save)
    except Exception as error:
        try:
            capture_guest_failure(error, 'installed')
        except BaseException:
            pass
        try:
            save(GUEST / 'cut-error.json', {'reason': failure_reason(error)})
        except BaseException:
            pass
        raise


if __name__ == '__main__':
    if sys.argv[1:] == ['guest']:
        guest()
    elif sys.argv[1:] == ['cut']:
        cut()
    elif len(sys.argv) == 5 and sys.argv[1] == 'host':
        host(Path(sys.argv[2]), sys.argv[3], sys.argv[4])
    elif len(sys.argv) == 7 and sys.argv[1] == 'host':
        host(Path(sys.argv[2]), sys.argv[3], sys.argv[4], sys.argv[5], sys.argv[6])
    else:
        raise SystemExit('Expected host, guest or cut')
