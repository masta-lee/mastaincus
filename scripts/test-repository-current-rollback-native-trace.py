#!/usr/bin/env python3
"""Inspect the fixed 4a rollback failure only on a disposable GitHub runner."""
import contextlib
import hashlib
import io
import json
import os
import re
import signal
import stat
import subprocess
import sys
import time

TARGET = '/usr/local/libexec/incudal/incudal-repository-source-startup'
SOURCE_COMMIT = '4a3d7c84aa66c2d2508344bfb8b0a6dd0bc54c78'
EXPECTED = '09cef9b5c92ea649d8ef03e97553a789313ff68897108322aeb3295d891ada83'
EXPECTED_BYTES = 13538
BODY_FILENAME = '<fixed-4a-repository-startup>'
FUNCTIONS = frozenset({
    '<module>', '<genexpr>', 'Directory', 'File', '__init__', 'check', 'close',
    'directory', 'facts', 'git_query', 'git_snapshot', 'hold', 'main', 'origin',
    'protected', 'read', 'read_fd', 'recheck', 'refuse', 'runtime', 'source_digest',
})
ERROR_TYPES = frozenset({'ValueError', 'PermissionError', 'FileNotFoundError',
                         'OSError', 'TimeoutExpired', 'TimeoutError'})
FACTS = ('st_dev', 'st_ino', 'st_uid', 'st_gid', 'st_mode', 'st_nlink', 'st_size',
         'st_mtime_ns', 'st_ctime_ns')
SYSTEM_ENV = {'PATH': '/usr/sbin:/usr/bin:/sbin:/bin', 'LC_ALL': 'C'}
BACKEND_UNIT = 'incudal-backend.service'
BACKEND_DBUS_PATH = '/org/freedesktop/systemd1/unit/incudal_2dbackend_2eservice'
rows = []


def refused():
    raise ValueError('CURRENT_ROLLBACK_CI_TRACE_REFUSED')


def observed_normalizer_pin(mode):
    arguments = sys.argv[1:]
    if arguments == [mode]:
        return EXPECTED, EXPECTED_BYTES
    if (len(arguments) != 5 or arguments[0] != mode
            or arguments[1] != '--expected-sha256' or arguments[3] != '--expected-bytes'
            or not re.fullmatch(r'[a-f0-9]{64}', arguments[2])
            or not re.fullmatch(r'[1-9][0-9]{0,6}', arguments[4])
            or int(arguments[4]) > 1024 * 1024):
        refused()
    return arguments[2], int(arguments[4])


def verify_observed_normalizer(helper, expected):
    if (helper.get('sha256') != expected[0] or helper.get('bytes') != expected[1]
            or helper.get('mode') != '0o755' or helper.get('uid') != 0
            or helper.get('gid') != 0 or helper.get('links') != 1):
        refused()


def verify_observed_normalizer_identity(before, after, expected):
    # The real root launcher reasserts root ownership after rollback. chown
    # changes ctime even when the complete content and inode stay identical.
    # Each read still binds its timestamps; the observation window binds the
    # signed bytes, protected metadata and original inode across those reads.
    verify_observed_normalizer(before, expected)
    verify_observed_normalizer(after, expected)
    for field in ('dev', 'ino'):
        if type(before.get(field)) is not int or before[field] < 0:
            refused()
    if any(before.get(field) != after.get(field) for field in
           ('sha256', 'bytes', 'uid', 'gid', 'mode', 'links', 'dev', 'ino')):
        refused()


def snapshot(info):
    return tuple(getattr(info, field) for field in FACTS)


def record(name, required=False):
    try:
        info = os.lstat(name)
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_gid != 0
                or info.st_mode & 0o022 or info.st_nlink != 1 or info.st_size > 1024 * 1024):
            refused()
        fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK)
        try:
            if snapshot(os.fstat(fd)) != snapshot(info):
                refused()
            raw = os.read(fd, info.st_size + 1)
            if (len(raw) != info.st_size or snapshot(os.fstat(fd)) != snapshot(info)
                    or snapshot(os.lstat(name)) != snapshot(info)):
                refused()
            return {'sha256': hashlib.sha256(raw).hexdigest(), 'bytes': info.st_size,
                    'uid': info.st_uid, 'gid': info.st_gid, 'mode': oct(stat.S_IMODE(info.st_mode)),
                    'links': info.st_nlink, 'dev': info.st_dev, 'ino': info.st_ino,
                    'mtimeNs': info.st_mtime_ns, 'ctimeNs': info.st_ctime_ns}, raw
        finally:
            os.close(fd)
    except FileNotFoundError:
        if required:
            refused()
        return {'missing': True}, None


def native_exec_metadata(property_name):
    if property_name not in ('ExecStartPre', 'ExecStartPost'):
        refused()
    result = subprocess.run(['/usr/bin/busctl', '--json=short', 'get-property',
                             'org.freedesktop.systemd1',
                             BACKEND_DBUS_PATH,
                             'org.freedesktop.systemd1.Service', property_name],
                            capture_output=True, timeout=15, check=True, env=SYSTEM_ENV)
    if len(result.stdout) > 65536:
        refused()
    reply = json.loads(result.stdout)
    if reply.get('type') != 'a(sasbttttuii)' or not isinstance(reply.get('data'), list):
        refused()
    commands = []
    for row in reply['data']:
        if not isinstance(row, list) or len(row) != 10:
            refused()
        executable, arguments, ignore, start_real, start_mono, stop_real, stop_mono, pid, code, status = row
        if (not isinstance(executable, str)
                or not re.fullmatch(r'/(?:usr|opt)/[A-Za-z0-9_./+-]{1,240}', executable)
                or not isinstance(arguments, list) or len(arguments) > 64
                or any(not isinstance(item, str) or len(item) > 8192 for item in arguments)
                or type(ignore) is not bool
                or any(type(value) is not int or not 0 <= value < 2**64
                       for value in (start_real, start_mono, stop_real, stop_mono))
                or type(pid) is not int or not 0 <= pid < 2**32
                or any(type(value) is not int or not -(2**31) <= value < 2**31
                       for value in (code, status))):
            refused()
        known = [name for name in ('harden-database.py', 'migrate-database',
                                  'incudal-online-task', 'incudal-repository-source-startup',
                                  'install-platform-backup.sh')
                 if name in executable or any(name in argument for argument in arguments)]
        commands.append({'executable': executable, 'knownEntries': known, 'ignoreErrors': ignore,
                         'repositoryStartupExactCommand': executable == '/usr/bin/env' and arguments == [
                             '/usr/bin/env', '-i', 'PATH=/usr/sbin:/usr/bin:/sbin:/bin',
                             'LC_ALL=C', '/usr/bin/bash', TARGET],
                         'argumentsSha256': hashlib.sha256(json.dumps(arguments, separators=(',', ':')).encode()).hexdigest(),
                         'startRealtimeUsec': start_real, 'startMonotonicUsec': start_mono,
                         'stopRealtimeUsec': stop_real, 'stopMonotonicUsec': stop_mono,
                         'pid': pid, 'exitStatus': status, 'exitCode': code,
                         'source': 'native-systemd-dbus-execution-tuple'})
    return commands


def unit_state():
    result = subprocess.run(['/usr/bin/systemctl', 'show', BACKEND_UNIT,
                             '--property=ActiveState,SubState,Result,ExecMainStatus,ExecMainCode,MainPID,ControlPID,InvocationID,FragmentPath,DropInPaths,NRestarts,ExecMainStartTimestampMonotonic,ActiveEnterTimestampMonotonic'],
                            capture_output=True, timeout=15, check=True, env=SYSTEM_ENV)
    if len(result.stdout) > 65536:
        refused()
    values = {}
    for line in result.stdout.decode('utf-8', 'strict').splitlines():
        key, separator, value = line.partition('=')
        if not separator:
            refused()
        if key in ('ActiveState', 'SubState', 'Result'):
            if not re.fullmatch(r'[a-z-]{1,64}', value):
                refused()
            values[key] = value
        elif key in ('ExecMainStatus', 'ExecMainCode', 'MainPID', 'ControlPID', 'NRestarts',
                     'ExecMainStartTimestampMonotonic', 'ActiveEnterTimestampMonotonic'):
            if not re.fullmatch(r'[0-9]{1,20}', value) or int(value) >= 2**64:
                refused()
            values[key] = int(value)
        elif key == 'InvocationID':
            if value and not re.fullmatch(r'[a-f0-9]{32}', value):
                refused()
            values[key] = value
        elif key in ('FragmentPath', 'DropInPaths'):
            paths = value.split()
            if key == 'FragmentPath' and len(paths) != 1:
                refused()
            if any(not re.fullmatch(r'/(?:etc|run|usr|lib)/[A-Za-z0-9_./@+-]{1,240}', path) for path in paths):
                refused()
            values[key] = [{'path': path, **record(path, required=True)[0]} for path in paths]
    values['ExecStartPre'] = native_exec_metadata('ExecStartPre')
    values['ExecStartPost'] = native_exec_metadata('ExecStartPost')
    return values


def observe_startup():
    """Read execution tuples throughout a real restart without changing units."""
    if (os.name != 'posix' or os.geteuid() != 0
            or os.environ.get('GITHUB_ACTIONS') != 'true'
            or os.environ.get('RUNNER_ENVIRONMENT') != 'github-hosted'):
        refused()
    mode = sys.argv[1]
    if mode not in ('--observe', '--observe-installed'):
        refused()
    expected = observed_normalizer_pin(mode)
    stopped = False

    def stop(signum, frame):
        nonlocal stopped
        stopped = True

    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGINT, stop)
    start = time.monotonic()
    start_real = time.time_ns() // 1000
    previous = None
    changes = 0
    output_bytes = 0

    def emit(value):
        nonlocal output_bytes
        line = json.dumps(value, sort_keys=True)
        output_bytes += len(line.encode()) + 1
        if output_bytes > 2 * 1024 * 1024:
            refused()
        print(line, flush=True)

    # The genuine old installer predates this guard. Start the read-only child
    # before its worker, accepting only absence until the candidate installs
    # these exact signed bytes. The original 300-second window includes this
    # wait; an existing invalid file is never treated as pending installation.
    helper, _ = record(TARGET, required=mode == '--observe')
    if helper.get('missing'):
        emit({'phase': 'current-startup-observer-await-install', 'readonly': True,
              'expectedNormalizerSha256': expected[0], 'expectedNormalizerBytes': expected[1],
              'deadlineSeconds': 300})
        while helper.get('missing'):
            if stopped or time.monotonic() - start > 300:
                refused()
            time.sleep(0.1)
            helper, _ = record(TARGET)
    verify_observed_normalizer(helper, expected)
    emit({'phase': 'current-startup-observer-ready', 'normalizer': helper,
          'sourceCommit': SOURCE_COMMIT if expected == (EXPECTED, EXPECTED_BYTES) else None,
          'expectedNormalizerSha256': expected[0], 'readonly': True,
          'intervalSeconds': 0.1, 'deadlineSeconds': 300})
    while not stopped:
        if time.monotonic() - start > 300:
            refused()
        state = unit_state()
        # A restart may cross the three independent property reads. Bind only
        # snapshots whose invocation and main process are still the same.
        identity = subprocess.run(['/usr/bin/systemctl', 'show', BACKEND_UNIT,
                                   '--property=InvocationID,MainPID,ExecMainStartTimestampMonotonic'],
                                  capture_output=True, timeout=15, check=True, env=SYSTEM_ENV)
        if len(identity.stdout) > 4096:
            refused()
        identity_fields = dict(line.split('=', 1) for line in identity.stdout.decode('utf-8', 'strict').splitlines())
        stable = identity_fields == {
            'InvocationID': state['InvocationID'], 'MainPID': str(state['MainPID']),
            'ExecMainStartTimestampMonotonic': str(state['ExecMainStartTimestampMonotonic'])}
        encoded = json.dumps({'stableInvocation': stable, 'unit': state}, sort_keys=True)
        if encoded != previous:
            changes += 1
            if changes > 256:
                refused()
            emit({'phase': 'current-startup-observer-snapshot', 'ordinal': changes,
                  'realtimeMicroseconds': time.time_ns() // 1000,
                  'monotonicNanoseconds': time.monotonic_ns(),
                  'stableInvocation': stable, 'unit': state})
            previous = encoded
        time.sleep(0.1)
    final_helper, _ = record(TARGET, required=True)
    verify_observed_normalizer_identity(helper, final_helper, expected)
    journal = subprocess.run(['/usr/bin/journalctl', '_PID=1', '--no-pager', '-n', '500',
                              '--since=@' + str(start_real // 1000000), '--output=json'],
                             capture_output=True, timeout=15, check=True, env=SYSTEM_ENV)
    if len(journal.stdout) > 2 * 1024 * 1024:
        refused()
    for line in journal.stdout.splitlines():
        entry = json.loads(line)
        message = entry.get('MESSAGE', '')
        timestamp = entry.get('__REALTIME_TIMESTAMP', '')
        if (isinstance(message, str) and
                (message in ('Reloading.', 'Reloading...') or message.startswith('Reloading finished in ')) and
                isinstance(timestamp, str) and re.fullmatch(r'[1-9][0-9]{0,19}', timestamp)):
            emit({'phase': 'current-startup-observer-manager-reload',
                  'realtimeMicroseconds': int(timestamp),
                  'messageSha256': hashlib.sha256(message.encode()).hexdigest()})
    emit({'phase': 'current-startup-observer-finished', 'snapshots': changes,
          'normalizer': final_helper, 'readonly': True,
          'executionSuccessDetermined': False})
    return 0


def report_startup_snapshot():
    if (os.name != 'posix' or os.geteuid() != 0
            or os.environ.get('GITHUB_ACTIONS') != 'true'
            or os.environ.get('RUNNER_ENVIRONMENT') != 'github-hosted'):
        refused()
    expected = observed_normalizer_pin('--snapshot')
    helper, _ = record(TARGET, required=True)
    verify_observed_normalizer(helper, expected)
    state = unit_state()
    identity = subprocess.run(['/usr/bin/systemctl', 'show', BACKEND_UNIT,
                               '--property=InvocationID,MainPID,ExecMainStartTimestampMonotonic'],
                              capture_output=True, timeout=15, check=True, env=SYSTEM_ENV)
    if len(identity.stdout) > 4096:
        refused()
    identity_fields = dict(line.split('=', 1) for line in identity.stdout.decode('utf-8', 'strict').splitlines())
    if identity_fields != {'InvocationID': state['InvocationID'], 'MainPID': str(state['MainPID']),
                           'ExecMainStartTimestampMonotonic': str(state['ExecMainStartTimestampMonotonic'])}:
        refused()
    final_helper, _ = record(TARGET, required=True)
    if final_helper != helper:
        refused()
    print(json.dumps({'phase': 'current-startup-execution-snapshot',
                      'normalizer': helper, 'unit': state, 'readonly': True}), flush=True)
    return 0


def journal_evidence():
    result = subprocess.run(['/usr/bin/journalctl', '-u', 'incudal-backend.service',
                             '--no-pager', '-n', '120', '--output=json'],
                            capture_output=True, timeout=15, check=True, env=SYSTEM_ENV)
    if len(result.stdout) > 2 * 1024 * 1024:
        refused()
    evidence = []
    hints = {'trusted manifest is missing': 'runtime-manifest-missing',
             'release file set or digest differs from trusted manifest': 'runtime-seal-differs',
             'release integrity verification failed': 'runtime-seal-byte-refusal',
             'Database compatibility': 'database-compatibility-message',
             'Refusing': 'explicit-refusal',
             'Failed to set up mount namespacing': 'systemd-namespace-setup-failed',
             'No such file or directory': 'missing-file-path',
             'Permission denied': 'access-denied',
             'Read-only file system': 'read-only-filesystem',
             'Start request repeated too quickly': 'systemd-start-rate-limited',
             'Scheduled restart job': 'systemd-automatic-restart',
             'Control process exited': 'systemd-control-exited',
             'Failed at step': 'systemd-step-failed',
             'Failed with result': 'systemd-unit-failed'}
    for line in result.stdout.splitlines():
        entry = json.loads(line)
        message = entry.get('MESSAGE')
        if not isinstance(message, str):
            continue
        codes = sorted(set(re.findall(r'\b(?:INCUDAL|DATABASE|AUTHENTICATION|FINANCIAL)_[A-Z0-9_]{2,120}\b', message)))
        standard_codes = sorted(set(re.findall(r'\b(?:ERR_[A-Z0-9_]{2,64}|P[0-9]{4}|EACCES|ENOENT|EPERM|ENOTDIR|EROFS|EADDRINUSE|ENOMEM)\b', message)))
        sqlstate_codes = sorted(set(re.findall(r'''(?:\bSQLSTATE[\s:=\[]+|\bcode["']?\s*[:=]\s*["'])([0-9A-Z]{5})(?:["'\]]|\b)''', message)))
        error_types = sorted(set(re.findall(r'\b(?:Error|TypeError|SyntaxError|ReferenceError|PrismaClientKnownRequestError|PrismaClientInitializationError)\b', message)))
        runtime_paths = sorted(set(re.findall(r'/(?:opt/incudal|usr/local/libexec/incudal|var/lib/incudal-(?:database|backup|ota))/[A-Za-z0-9_./+-]{1,240}', message)))
        matched = sorted(label for text, label in hints.items() if text in message)
        steps = sorted(set(re.findall(r'Failed at step ([A-Z_]{2,32})\b', message)))
        if not codes and not matched and not steps and not standard_codes and not error_types and not sqlstate_codes:
            continue
        invocations = {}
        for field in ('_SYSTEMD_INVOCATION_ID', 'INVOCATION_ID', 'OBJECT_SYSTEMD_INVOCATION_ID'):
            value = entry.get(field)
            if isinstance(value, str) and re.fullmatch(r'[a-f0-9]{32}', value):
                invocations[field] = value
        pid = entry.get('_PID', '')
        timestamp = entry.get('__REALTIME_TIMESTAMP')
        if not isinstance(timestamp, str) or not re.fullmatch(r'[1-9][0-9]{0,19}', timestamp):
            refused()
        evidence.append({'invocationIds': invocations, 'realtimeMicroseconds': int(timestamp),
                         'pid': int(pid) if isinstance(pid, str) and re.fullmatch(r'[0-9]{1,12}', pid) else None,
                         'knownCodes': codes, 'fixedHints': matched, 'failedSteps': steps,
                         'standardErrorCodes': standard_codes, 'errorTypes': error_types,
                         'sqlstateCodes': sqlstate_codes,
                         'safeRuntimePaths': runtime_paths,
                         'messageSha256': hashlib.sha256(message.encode('utf-8')).hexdigest()})
    return {'rawMessagesPrinted': False, 'lastEntryLimit': 120, 'sample': True,
            'truncatedPossible': True, 'sizeLimitScope': 'reject-after-capture', 'evidence': evidence}


@contextlib.contextmanager
def held_normalizer():
    info = os.lstat(TARGET)
    if (not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_gid != 0
            or stat.S_IMODE(info.st_mode) != 0o755 or info.st_nlink != 1
            or info.st_size != EXPECTED_BYTES):
        refused()
    fd = os.open(TARGET, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK)
    try:
        def check():
            if snapshot(os.fstat(fd)) != snapshot(info) or snapshot(os.lstat(TARGET)) != snapshot(info):
                refused()
            os.lseek(fd, 0, os.SEEK_SET)
            raw = os.read(fd, EXPECTED_BYTES + 1)
            if (len(raw) != EXPECTED_BYTES or hashlib.sha256(raw).hexdigest() != EXPECTED
                    or snapshot(os.fstat(fd)) != snapshot(info)):
                refused()
            return raw
        raw = check()
        yield raw, check
        check()
    finally:
        os.close(fd)


def location(frame):
    if frame.f_code.co_filename != BODY_FILENAME or frame.f_code.co_name not in FUNCTIONS:
        refused()
    return {'function': frame.f_code.co_name, 'bodyLine': frame.f_lineno}


def trace(frame, event, arg):
    if frame.f_code.co_filename != BODY_FILENAME or len(rows) >= 256:
        return trace
    if event == 'call' and frame.f_code.co_name == 'refuse':
        rows.append({'event': 'refuse', **location(frame.f_back)})
    elif event == 'exception':
        error = arg[1]
        name = type(error).__name__
        if name in ERROR_TYPES:
            number = getattr(error, 'errno', None)
            rows.append({'event': 'exception', **location(frame), 'type': name,
                         'errno': number if type(number) is int and 0 <= number <= 4095 else None})
    return trace


def timeout(signum, frame):
    raise TimeoutError('CURRENT_ROLLBACK_CI_TRACE_TIMEOUT')


def run():
    if (os.name != 'posix' or os.geteuid() != 0 or len(sys.argv) != 1
            or os.environ.get('GITHUB_ACTIONS') != 'true'
            or os.environ.get('RUNNER_ENVIRONMENT') != 'github-hosted'):
        refused()
    for name in ('/', '/usr', '/usr/local', '/usr/local/libexec', '/usr/local/libexec/incudal'):
        info = os.lstat(name)
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or info.st_gid != 0 or info.st_mode & 0o022:
            refused()
    # Capture the failed unit before stopping it. Never print argv/environment
    # or raw journal lines, which can contain generated test credentials.
    before_unit = unit_state()
    print(json.dumps({'phase': 'fixed-4a-current-rollback-unit-before',
                      'sourceCommit': SOURCE_COMMIT, 'unit': before_unit,
                      'scope': 'latest-unit-state-after-original-reproducer-return'}), flush=True)
    print(json.dumps({'phase': 'fixed-4a-current-rollback-journal-before',
                      'sourceCommit': SOURCE_COMMIT, **journal_evidence()}), flush=True)
    failed_normalizer = any('incudal-repository-source-startup' in entry['knownEntries']
                            and entry['exitStatus'] not in (None, 0)
                            for entry in before_unit.get('ExecStartPost', []))
    if not failed_normalizer:
        print(json.dumps({'phase': 'fixed-4a-current-rollback-normalizer-trace-skipped',
                          'sourceCommit': SOURCE_COMMIT,
                          'reason': 'latest-failed-unit-does-not-identify-normalizer-post-failure',
                          'normalizerExecuted': False, 'backendStoppedByTrace': False}), flush=True)
        return 0
    subprocess.run(['/usr/bin/systemctl', 'stop', 'incudal-backend.service'],
                   stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                   stderr=subprocess.DEVNULL, timeout=60, check=True, env=SYSTEM_ENV)
    stopped = unit_state()
    if stopped.get('MainPID') != 0 or stopped.get('ActiveState') not in ('inactive', 'failed'):
        refused()
    helper, raw = record(TARGET, required=True)
    if helper['sha256'] != EXPECTED or helper['bytes'] != EXPECTED_BYTES or helper['mode'] != '0o755':
        refused()
    shell = raw.decode('utf-8')
    marker, end = "<<'INCUDAL_RETIRED_HELPER_PY'\n", '\nINCUDAL_RETIRED_HELPER_PY'
    if shell.count(marker) != 1 or shell.count(end) != 1:
        refused()
    body = shell.split(marker, 1)[1].split(end, 1)[0] + '\n'
    current_path = '/opt/incudal/current'
    current_info = os.lstat(current_path)
    if (not stat.S_ISLNK(current_info.st_mode) or current_info.st_uid != 0
            or current_info.st_gid != 0 or current_info.st_nlink != 1):
        refused()
    current_link = os.readlink(current_path)
    app = os.path.realpath(current_path)
    if not re.fullmatch(r'/opt/incudal/releases/[A-Za-z0-9._+-]{1,160}', app):
        refused()
    selected = {'source': app + '/deploy/incudal-online-task.sh.example',
                'installed': '/usr/local/libexec/incudal/incudal-online-task',
                'databaseSecure': '/usr/local/libexec/incudal/database-secure-task'}
    states = {name: record(path)[0] for name, path in selected.items()}
    print(json.dumps({'phase': 'fixed-4a-current-rollback-helper-before',
                      'sourceCommit': SOURCE_COMMIT, 'normalizer': helper,
                      'currentLink': current_link,
                      'resolvedCurrent': app, 'helpers': states, 'unit': stopped}), flush=True)
    output, error = io.StringIO(), io.StringIO()
    old_handler = signal.signal(signal.SIGALRM, timeout)
    code = 0
    with held_normalizer() as (held_raw, normalizer_check):
        if held_raw != raw:
            refused()
        try:
            signal.alarm(60)
            sys.settrace(trace)
            with contextlib.redirect_stdout(output), contextlib.redirect_stderr(error):
                exec(compile(body, BODY_FILENAME, 'exec'), {'__name__': '__main__'})
        except SystemExit as status:
            code = 0 if status.code is None else status.code
            if type(code) is not int or not 0 <= code <= 255:
                refused()
        finally:
            sys.settrace(None)
            signal.alarm(0)
            signal.signal(signal.SIGALRM, old_handler)
        normalizer_check()
        if (snapshot(os.lstat(current_path)) != snapshot(current_info)
                or os.readlink(current_path) != current_link or os.path.realpath(current_path) != app):
            refused()
    print(json.dumps({'phase': 'fixed-4a-current-rollback-normalizer-trace',
                      'sourceCommit': SOURCE_COMMIT, 'normalizerSha256': EXPECTED,
                      'exitCode': code, 'trace': rows, 'traceLimitReached': len(rows) == 256,
                      'stdoutEmpty': output.getvalue() == '',
                      'normalizerFdAndNameUnchanged': True, 'currentLinkUnchanged': True,
                      'scope': 'conditional-original-normalizer-execution-in-disposable-runner',
                      'stderrFixedCodeOnly': error.getvalue() in ('', 'INCUDAL_RETIRED_HELPER_REFUSED\n')}), flush=True)
    print(json.dumps({'phase': 'fixed-4a-current-rollback-helper-after',
                      'helpers': {name: record(path)[0] for name, path in selected.items()}}), flush=True)
    return code


if __name__ == '__main__':
    try:
        if sys.argv[1:2] in (['--observe'], ['--observe-installed']):
            status = observe_startup()
        elif sys.argv[1:2] == ['--snapshot']:
            status = report_startup_snapshot()
        else:
            status = run()
    except BaseException as exception:
        name = type(exception).__name__
        print(json.dumps({'phase': 'fixed-4a-current-rollback-trace-failed',
                          'code': 'CURRENT_ROLLBACK_CI_TRACE_REFUSED',
                          'exceptionType': name if name in ERROR_TYPES else 'OtherError',
                          'trace': rows}), flush=True)
        status = 1
    raise SystemExit(status)
