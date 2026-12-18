#!/usr/bin/env bash
# Real Alpine VM phases. chroot/pivot_root and mocked uname are not boot evidence.
set -euo pipefail
if [[ "${PAYINCUS_HOST_KERNEL_NATIVE:-}" != "1" || "${PAYINCUS_HOST_KERNEL_DISPOSABLE_VM:-}" != "1" || "${EUID}" != "0" ]]; then
  printf '%s\n' 'HARDENING_KERNEL_NATIVE_DISPOSABLE_VM_REQUIRED' >&2
  exit 1
fi
phase="${1:-}"
case "$phase" in prepare|status|reboot|verify|reconcile|complete|rollback|qualify-sha|summary) ;; *) printf '%s\n' 'HARDENING_KERNEL_NATIVE_PHASE_UNKNOWN' >&2; exit 1 ;; esac
script_root="$(CDPATH= cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
kernel_module="${script_root}/../server/templates/host-kernel-maintenance.py"
if [[ ! -f "$kernel_module" ]]; then kernel_module="${script_root}/host-kernel-maintenance.py"; fi
apparmor_module="${script_root}/../server/templates/host-security-maintenance.py"
if [[ ! -f "$apparmor_module" ]]; then apparmor_module="${script_root}/host-security-maintenance.py"; fi
reconciliation_module="${script_root}/../server/templates/host-kernel-reconciliation.py"
if [[ ! -f "$reconciliation_module" ]]; then reconciliation_module="${script_root}/host-kernel-reconciliation.py"; fi
kernel_python=(python3 -I -B)
# Only the authenticated disposable ARM/TCG lab can request the measured
# dispatch. The Python driver checks its private qualification before any wire.
if [[ "${PAYINCUS_E04_ARM_TCG_SHA:-}" == "1" && "$phase" != "qualify-sha" ]]; then
  kernel_python=(env OPENSSL_armcap=0 python3 -I -B)
fi
"${kernel_python[@]}" - "$phase" "$kernel_module" "$apparmor_module" "$reconciliation_module" <<'PY'
import base64
import ast
import fcntl
import json
import os
from pathlib import Path
import re
import resource
import stat
import sys
import time
import types
import uuid

phase, source, apparmor_source, reconciliation_source = sys.argv[1:]
def fixed_module(name, source, limit):
    path = Path(source)
    for parent in [path, *path.parents]:
        proof = parent.lstat()
        if proof.st_uid != 0 or stat.S_ISLNK(proof.st_mode) or proof.st_mode & 0o022 or parent != path and not stat.S_ISDIR(proof.st_mode):
            raise ValueError('HARDENING_KERNEL_UNTRUSTED_PATH')
    proof = path.lstat()
    if not stat.S_ISREG(proof.st_mode) or proof.st_nlink != 1 or proof.st_size > limit:
        raise ValueError('HARDENING_KERNEL_UNTRUSTED_PATH')
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    try:
        before = os.fstat(fd)
        if (before.st_dev, before.st_ino, before.st_mode, before.st_size, before.st_mtime_ns, before.st_ctime_ns) != \
                (proof.st_dev, proof.st_ino, proof.st_mode, proof.st_size, proof.st_mtime_ns, proof.st_ctime_ns):
            raise ValueError('HARDENING_KERNEL_SOURCE_CHANGED')
        with os.fdopen(fd, 'rb', closefd=False) as stream:
            data = stream.read(limit + 1)
        after = os.fstat(fd)
        if len(data) != before.st_size or (before.st_mode, before.st_size, before.st_mtime_ns, before.st_ctime_ns) != \
                (after.st_mode, after.st_size, after.st_mtime_ns, after.st_ctime_ns):
            raise ValueError('HARDENING_KERNEL_SOURCE_CHANGED')
    finally:
        os.close(fd)
    namespace = types.ModuleType(name)
    namespace.__file__ = str(path)
    exec(compile(data, str(path), 'exec'), namespace.__dict__)
    return namespace

# Use both original recipe readers, as the packaged fixed transport does.
# A bare kernel module cannot declare an existing AppArmor journal idle.
module = fixed_module('native_host_kernel', source, 128 * 1024)
apparmor = fixed_module('native_host_apparmor', apparmor_source, 64 * 1024)
reconciliation = fixed_module('native_host_kernel_reconciliation', reconciliation_source, 64 * 1024)
if not callable(getattr(apparmor, 'assert_apparmor_idle', None)) or not callable(module.assert_kernel_idle):
    module.fail('HARDENING_KERNEL_OTHER_JOURNAL_UNKNOWN')
module.APPARMOR_JOURNAL_GUARD = apparmor.assert_apparmor_idle
apparmor.KERNEL_JOURNAL_GUARD = module.assert_kernel_idle
module.SOURCE_PLANNER = lambda *args: apparmor.kernel_prefix_sources(module.__dict__, *args)
apparmor.kernel_prefix_bind(module.__dict__)
print('E04_NATIVE_RUNTIME_NOFILE '+str(resource.getrlimit(resource.RLIMIT_NOFILE)[0])+' STAGE '+module.stage_boot.__name__,file=sys.stderr,flush=True)

# Publish only the class and fixed product frame of an uncaught binding error.
original_exception_hook = sys.excepthook
def native_exception_hook(kind, error, trace):
    if kind is TypeError:
        diagnostic = {'reason': 'HARDENING_KERNEL_NATIVE_TYPE_ERROR', 'function': 'native_driver', 'line': 1}
        frame = trace
        while frame is not None:
            if frame.tb_frame.f_code.co_filename == module.__file__ and re.fullmatch(r'[a-z_]{1,64}', frame.tb_frame.f_code.co_name):
                diagnostic.update(function=frame.tb_frame.f_code.co_name, line=frame.tb_lineno)
            frame = frame.tb_next
        print('E04_NATIVE_PRODUCT_FAILURE ' + json.dumps(diagnostic, separators=(',', ':')), file=sys.stderr, flush=True)
    original_exception_hook(kind, error, trace)
sys.excepthook = native_exception_hook

# Keep the original command and cleanup implementation. Its public error code
# intentionally hides subprocess output, so retain a bounded diagnostic while
# the temporary streams are still open on this disposable test machine.
original_command = module.command
original_popen = module.subprocess.Popen
original_fail = module.fail
MODULE_DIAGNOSTIC_NAMES = {'vmlinuz', 'modules.alias', 'modules.alias.bin', 'modules.builtin',
    'modules.builtin.alias.bin', 'modules.builtin.bin', 'modules.builtin.modinfo', 'modules.dep', 'modules.dep.bin',
    'modules.devname', 'modules.order', 'modules.softdep', 'modules.symbols', 'modules.symbols.bin', 'modules.weakdep'}
MODULE_DIAGNOSTIC_FIELDS = ('type', 'sha256', 'size', 'mode', 'uid', 'gid')
def native_module_path(path, *, directory=False):
    return (type(path) is str and len(path) <= 512 and (path in MODULE_DIAGNOSTIC_NAMES or re.fullmatch(
        r'kernel/(?:[A-Za-z0-9_+-][A-Za-z0-9_.+-]*/)*[A-Za-z0-9_+-][A-Za-z0-9_.+-]*\.ko(?:\.(?:gz|xz|zst))?', path) is not None or
        directory is True and re.fullmatch(r'kernel(?:/[A-Za-z0-9_+-][A-Za-z0-9_.+-]*)*', path) is not None))

def native_module_proof(proof):
    if proof is None:
        return {'type': 'missing'}
    if type(proof) is not dict:
        return {'type': 'unknown'}
    result = {'type': 'directory' if proof.get('directory') is True else
              'symlink' if proof.get('symlink') is True else 'file'}
    if type(proof.get('sha256')) is str and re.fullmatch(r'[a-f0-9]{64}', proof['sha256']):
        result['sha256'] = proof['sha256']
    for key, limit in (('size', 768 * 1024**2), ('mode', 0o777), ('uid', 2**32 - 1), ('gid', 2**32 - 1)):
        if type(proof.get(key)) is int and 0 <= proof[key] <= limit:
            result[key] = proof[key]
    return result

def diagnose_kernel_refusal(reason):
    # execute(inspect) intentionally turns a private exception into a blocked
    # plan. Retain its actual product caller before that conversion happens.
    try:
        frame = sys._getframe(1)
        if frame.f_code.co_filename == module.__file__ and isinstance(reason, str) and re.fullmatch(r'HARDENING_[A-Z_]{1,90}', reason):
            diagnostic = {'reason': reason, 'line': frame.f_lineno, 'function': frame.f_code.co_name}
            caller = frame.f_back
            observer = globals().get('diagnose_signed_output_metadata')
            if caller is not None and callable(observer) and caller.f_code is observer.__code__:
                caller = caller.f_back
            if caller is not None and caller.f_code.co_filename == module.__file__ and \
                    re.fullmatch(r'[a-z_]{1,64}', caller.f_code.co_name) and 0 < caller.f_lineno < 100000:
                diagnostic.update(callerFunction=caller.f_code.co_name, callerLine=caller.f_lineno)
            if frame.f_code.co_name == 'official_repositories' and reason == 'HARDENING_KERNEL_PACKAGE_SOURCE_UNKNOWN':
                branch = frame.f_locals.get('branch')
                url = frame.f_locals.get('url')
                path = getattr(url, 'path', '')
                repository = re.fullmatch(r'/(?:alpine/)?(v3[.][0-9]{1,2}|edge)/(main|community|testing)/?', path)
                if isinstance(branch, str) and re.fullmatch(r'3[.]2[2-5]', branch):
                    diagnostic['repository'] = {'requestedBranch': branch,
                        'sourceBranch': repository[1].removeprefix('v') if repository else 'unclassified',
                        'component': repository[2] if repository else 'unclassified',
                        'duplicate': repository is not None and repository[2] in frame.f_locals.get('seen', set())}
            print('E04_NATIVE_PRODUCT_FAILURE ' + json.dumps(diagnostic, separators=(',', ':')), file=sys.stderr, flush=True)
    except Exception:
        pass
    return original_fail(reason)
module.fail = diagnose_kernel_refusal
def native_process_metrics(pid):
    # command() keeps its own leader unreaped. Read only that PID's bounded
    # counters before wait; never publish command names, paths or proc data.
    try:
        if type(pid) is not int or pid < 2:
            raise ValueError()
        process = Path('/proc') / str(pid)
        with (process / 'stat').open() as stream:
            stat_before = stream.read(4097)
        fields = stat_before[stat_before.rfind(') ') + 2:].split()
        if len(stat_before) > 4096 or not stat_before.startswith(str(pid) + ' (') or \
                stat_before.rfind(') ') < len(str(pid)) + 2 or len(fields) < 20:
            raise ValueError()
        with (process / 'io').open() as stream:
            io_text = stream.read(8193)
        with (process / 'stat').open() as stream:
            stat_after = stream.read(4097)
        after = stat_after[stat_after.rfind(') ') + 2:].split()
        if len(io_text) > 8192 or len(stat_after) > 4096 or not stat_after.startswith(str(pid) + ' (') or \
                stat_after.rfind(') ') < len(str(pid)) + 2 or len(after) < 20 or after[19] != fields[19]:
            raise ValueError()
        io_values = dict(line.split(':', 1) for line in io_text.splitlines())
        ticks = int(fields[11]) + int(fields[12])
        frequency = os.sysconf('SC_CLK_TCK')
        result = {'processCpuMs': ticks * 1000 // frequency,
                  'processReadChars': int(io_values['rchar']), 'processWriteChars': int(io_values['wchar'])}
        if frequency <= 0 or any(type(number) is not int or not 0 <= number <= 2**40 for number in result.values()):
            raise ValueError()
        return result
    except (OSError, ValueError, KeyError, IndexError, ZeroDivisionError):
        return {'processMetricsUnavailable': True}


def diagnose_kernel_command(args, timeout=8, value=None, *, stdout_only=False):
    last_process = None
    started = time.monotonic()
    timing = {'budgetMs': max(1, int(timeout * 1000))}
    caller = sys._getframe(1)
    if caller.f_code.co_filename == module.__file__:
        timing.update(callerFunction=caller.f_code.co_name, callerLine=caller.f_lineno)
    if value is not None:
        timing['requestRemainingMs'] = max(0, int(value['expiresAt'] - time.time() * 1000))
        timing['budgetMs'] = max(1, min(timing['budgetMs'], timing['requestRemainingMs']))
    def launch(*positional, **keywords):
        nonlocal last_process
        process = original_popen(*positional, **keywords)
        last_process = process
        original_wait = process.wait
        def wait(*wait_args, **wait_keywords):
            metrics = native_process_metrics(process.pid)
            result = original_wait(*wait_args, **wait_keywords)
            try:
                output, errors = keywords['stdout'], keywords['stderr']
                stdout_size = os.fstat(output.fileno()).st_size
                stderr_size = os.fstat(errors.fileno()).st_size
                error_prefix = os.pread(errors.fileno(), 1024, 0)
                process.kernel_test_diagnostic = {
                    'program': Path(args[0]).name,
                    'arguments': [str(arg)[:512] for arg in args[1:]][:24],
                    'exit': result,
                    'stdoutBytes': stdout_size,
                    'stderrBytes': stderr_size,
                    'stderrPrefixBytes': len(error_prefix),
                    'stderrPrefixSha256': module.digest(error_prefix),
                    'stderrPrefix': error_prefix.decode('utf-8', errors='replace'),
                    'durationMs': max(0, int((time.monotonic() - started) * 1000)),
                    **timing, **metrics,
                }
                # Both complete streams stay in this private diagnostic only.
                # Keep the product's shared cap and leave offsets unchanged.
                if stdout_size + stderr_size <= 4 * 1024**2:
                    stdout = os.pread(output.fileno(), stdout_size, 0)
                    stderr = os.pread(errors.fileno(), stderr_size, 0)
                    if len(stdout) == stdout_size and len(stderr) == stderr_size and \
                            os.fstat(output.fileno()).st_size == stdout_size and os.fstat(errors.fileno()).st_size == stderr_size:
                        process.kernel_test_diagnostic.update(
                            stdoutSha256=module.digest(stdout), stderrSha256=module.digest(stderr),
                            stdoutBase64=base64.b64encode(stdout).decode(), stderrBase64=base64.b64encode(stderr).decode())
                    else:
                        process.kernel_test_diagnostic['streamHashesUnavailable'] = True
                else:
                    process.kernel_test_diagnostic['streamHashesUnavailable'] = True
            except Exception:
                process.kernel_test_diagnostic = {'program': Path(args[0]).name, 'exit': result, 'diagnosticUnavailable': True}
            return result
        process.wait = wait
        return process
    module.subprocess.Popen = launch
    try:
        result = original_command(args, timeout=timeout, value=value, stdout_only=stdout_only)
        if Path(args[0]).name == 'apk' and ('policy' in args or '--simulate' in args or 'fetch' in args or 'verify' in args):
            diagnostic = getattr(last_process, 'kernel_test_diagnostic', None)
            if diagnostic is not None:
                # Full bounded output remains in the host's private.log only.
                print('E04_NATIVE_COMMAND_TRACE ' + json.dumps(diagnostic, ensure_ascii=True, separators=(',', ':')), file=sys.stderr, flush=True)
        return result
    except BaseException as error:
        diagnostic = getattr(last_process, 'kernel_test_diagnostic', None)
        if diagnostic is not None:
            reason = str(error)
            if re.fullmatch(r'HARDENING_[A-Z_]{1,90}', reason):
                diagnostic['productReason'] = reason
            traceback = error.__traceback__
            while traceback is not None:
                frame = traceback.tb_frame
                if frame.f_code.co_filename == module.__file__ and frame.f_code.co_name == 'command':
                    diagnostic['productLine'] = traceback.tb_lineno
                traceback = traceback.tb_next
            print('E04_NATIVE_COMMAND_FAILURE ' + json.dumps(diagnostic, ensure_ascii=True, separators=(',', ':')), file=sys.stderr, flush=True)
        raise
    finally:
        module.subprocess.Popen = original_popen
module.command = diagnose_kernel_command

def native_signed_module_failure_line():
    tree = ast.parse(Path(module.__file__).read_text())
    function, = [node for node in tree.body if isinstance(node, ast.FunctionDef) and node.name == 'signed_output_metadata']
    loop, = [node for node in function.body if isinstance(node, ast.For) and ast.unparse(node.iter) == 'signed.items()']
    call, = [node for node in ast.walk(loop) if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == 'fail' and node.args and isinstance(node.args[0], ast.Constant) and node.args[0].value == 'HARDENING_KERNEL_PACKAGE_PAYLOAD_INCOMPLETE']
    return call.lineno
original_signed_output_metadata = module.signed_output_metadata
def diagnose_signed_output_metadata(transaction):
    try:
        return original_signed_output_metadata(transaction)
    except BaseException as error:
        try:
            if error.args == ('HARDENING_KERNEL_PACKAGE_PAYLOAD_INCOMPLETE',):
                trace = error.__traceback__
                while trace is not None:
                    frame = trace.tb_frame
                    if frame.f_code is original_signed_output_metadata.__code__ and frame.f_code.co_filename == module.__file__ and trace.tb_lineno == native_signed_module_failure_line():
                        path, proof = frame.f_locals.get('path'), frame.f_locals.get('proof')
                        signed, modules = frame.f_locals.get('signed'), frame.f_locals.get('modules')
                        actual_proof = modules.get(path) if type(modules) is dict and type(path) is str else None
                        is_directory = (type(proof) is dict and proof.get('directory') is True or
                                        type(actual_proof) is dict and actual_proof.get('directory') is True)
                        if native_module_path(path, directory=is_directory) and type(signed) is dict and signed.get(path) is proof:
                            expected, actual = native_module_proof(proof), native_module_proof(actual_proof)
                            changes = {key: {'signed': expected.get(key), 'actual': actual.get(key)}
                                       for key in MODULE_DIAGNOSTIC_FIELDS if expected.get(key) != actual.get(key)}
                            caller = sys._getframe(1)
                            diagnostic = {'reason': error.args[0], 'line': trace.tb_lineno, 'function': 'signed_output_metadata',
                                          'moduleMismatch': {'relativePath': path, 'differences': changes}}
                            if caller.f_code.co_filename == module.__file__:
                                diagnostic.update(callerFunction=caller.f_code.co_name, callerLine=caller.f_lineno)
                            if changes:
                                print('E04_NATIVE_PRODUCT_FAILURE ' + json.dumps(diagnostic, separators=(',', ':')), file=sys.stderr, flush=True)
                        break
                    trace = trace.tb_next
        except Exception:
            pass
        raise
module.signed_output_metadata = diagnose_signed_output_metadata

original_file_proof = module.file_proof
APK_PROOF_CALLERS = {'copy_checked', 'kernel_payload', 'cache_manifest', 'private_cache_permissions',
                     'kernel_cache_replica', 'signed_planning_cache', 'preserve_kernel_cache_file'}
APK_PROOF_METRICS = {}
APK_PROOF_UNAVAILABLE = False
APK_PROOF_DROPPED = False
def diagnose_apk_file_proof(path, *args, **kwargs):
    global APK_PROOF_UNAVAILABLE, APK_PROOF_DROPPED
    key = before = None
    try:
        frame = sys._getframe(1); owner = frame
        if frame.f_code.co_name in {'<dictcomp>', '<genexpr>'}: owner = frame.f_back
        if owner is not None and frame.f_code.co_filename == module.__file__ and owner.f_code.co_filename == module.__file__ and owner.f_code.co_name in APK_PROOF_CALLERS:
            item = Path(path)
            if item.is_relative_to(module.ROOT) and '..' not in item.parts and re.fullmatch(r'(?:\.kernel-copy-)?linux-(?:virt|lts)-[0-9][A-Za-z0-9+_.~-]{1,100}\.apk', item.name):
                key = owner.f_code.co_name, frame.f_lineno
                before = time.monotonic_ns(), time.process_time_ns()
    except BaseException:
        APK_PROOF_UNAVAILABLE = True
    result = None; success = False
    try:
        result = original_file_proof(path, *args, **kwargs); success = True
        return result
    finally:
        if before is not None:
            try:
                elapsed = max(0, (time.monotonic_ns() - before[0]) // 1000000)
                cpu = max(0, (time.process_time_ns() - before[1]) // 1000000)
                if key not in APK_PROOF_METRICS and len(APK_PROOF_METRICS) >= 32: APK_PROOF_DROPPED = True
                else:
                    row = APK_PROOF_METRICS.setdefault(key, {'callerFunction': key[0], 'callerLine': key[1],
                        'successCalls': 0, 'errorCalls': 0, 'returnedBytes': 0, 'elapsedMs': 0, 'selfCpuMs': 0})
                    row['successCalls' if success else 'errorCalls'] += 1
                    row['elapsedMs'] += elapsed; row['selfCpuMs'] += cpu
                    if success and type(result) is dict and type(result.get('size')) is int and 0 <= result['size'] <= 512*1024*1024:
                        row['returnedBytes'] += result['size']
                    elif success: APK_PROOF_UNAVAILABLE = True
            except BaseException:
                APK_PROOF_UNAVAILABLE = True
def emit_apk_proof_trace():
    try:
        record = {'apkProofs': [APK_PROOF_METRICS[key] for key in sorted(APK_PROOF_METRICS)],
                  'metricsUnavailable': APK_PROOF_UNAVAILABLE, 'metricsDropped': APK_PROOF_DROPPED}
        raw = 'E04_NATIVE_APK_PROOF_TRACE ' + json.dumps(record, separators=(',', ':'))
        if len((raw + '\n').encode()) <= 8192: print(raw, file=sys.stderr, flush=True)
    except BaseException:
        pass
module.file_proof = diagnose_apk_file_proof

original_kernel_cache_replica = module.kernel_cache_replica
def diagnose_kernel_cache_replica(archive, native, value, **kwargs):
    before = None
    outcome = 'raised'
    try:
        usage = resource.getrusage(resource.RUSAGE_SELF)
        caller = sys._getframe(1)
        before = (time.monotonic(), usage.ru_utime + usage.ru_stime,
                  value['expiresAt'], time.time() * 1000, caller.f_code.co_name, caller.f_lineno,
                  caller.f_code.co_filename == module.__file__)
    except Exception:
        pass
    try:
        result = original_kernel_cache_replica(archive, native, value, **kwargs)
        outcome = 'returned'
        return result
    finally:
        try:
            diagnostic = {'helper': 'kernel_cache_replica', 'outcome': outcome}
            if before is None:
                diagnostic['metricsUnavailable'] = True
            else:
                elapsed = time.monotonic() - before[0]
                usage = resource.getrusage(resource.RUSAGE_SELF)
                diagnostic.update(elapsedMs=max(0, int(elapsed * 1000)),
                    selfCpuMs=max(0, int((usage.ru_utime + usage.ru_stime - before[1]) * 1000)),
                    requestExpiresAtMs=before[2], requestBeforeRemainingMs=int(before[2] - before[3]),
                    requestAfterRemainingMs=int(before[2] - time.time() * 1000))
                if before[6]:
                    diagnostic.update(callerFunction=before[4], callerLine=before[5])
            print('E04_NATIVE_HELPER_TRACE ' + json.dumps(diagnostic, separators=(',', ':')), file=sys.stderr, flush=True)
        except Exception:
            pass
if os.uname().machine == 'aarch64':
    module.kernel_cache_replica = diagnose_kernel_cache_replica

original_kernel_payload = module.kernel_payload
def diagnose_kernel_payload(path, flavor, version):
    before = None; outcome = 'raised'
    try:
        caller = sys._getframe(1)
        if caller.f_code is module.source_transaction.__code__ and caller.f_globals is module.__dict__ and caller.f_code.co_filename == module.__file__:
            value = caller.f_locals.get('value')
            if type(value) is dict and type(value.get('expiresAt')) is int and 0 < value['expiresAt'] < 2**53:
                before = (time.monotonic_ns(), time.process_time_ns(), value['expiresAt'], time.time() * 1000, caller.f_lineno)
    except BaseException:
        pass
    try:
        result = original_kernel_payload(path, flavor, version); outcome = 'returned'
        return result
    finally:
        try:
            diagnostic = {'helper': 'kernel_payload', 'outcome': outcome}
            if before is None: diagnostic['metricsUnavailable'] = True
            else:
                diagnostic.update(elapsedMs=max(0, (time.monotonic_ns()-before[0])//1000000),
                    selfCpuMs=max(0, (time.process_time_ns()-before[1])//1000000), requestExpiresAtMs=before[2],
                    requestBeforeRemainingMs=int(before[2]-before[3]), requestAfterRemainingMs=int(before[2]-time.time()*1000),
                    callerFunction='source_transaction', callerLine=before[4])
            raw = 'E04_NATIVE_HELPER_TRACE ' + json.dumps(diagnostic, separators=(',', ':'))
            if len((raw+'\n').encode()) <= 8192: print(raw, file=sys.stderr, flush=True)
        except BaseException:
            pass
if os.uname().machine == 'aarch64':
    module.kernel_payload = diagnose_kernel_payload


SHA_PROBE_DIGEST = 'fbbab289f7f94b25736c58be46a994c441fd02552cc6022352e3d86d2fab7c83'
SHA_PROBE_PROGRAM = """import hashlib,json,time
data=bytes(range(256))*4096
started=time.monotonic_ns();cpu=time.process_time_ns()
for _ in range(4):
    actual=hashlib.sha256(data).hexdigest()
    if actual!='fbbab289f7f94b25736c58be46a994c441fd02552cc6022352e3d86d2fab7c83':raise ValueError('E04_SHA_INPUT_MISMATCH')
cpu=time.process_time_ns()-cpu;elapsed=time.monotonic_ns()-started
print(json.dumps({'sha256':actual,'cpuNs':cpu,'elapsedNs':elapsed},separators=(',',':')))
"""

def native_sha_measurement(row):
    return (isinstance(row, dict) and set(row) == {'sha256', 'cpuNs', 'elapsedNs'} and row['sha256'] == SHA_PROBE_DIGEST and
            all(type(row[key]) is int and 0 < row[key] <= 5_000_000_000 for key in ('cpuNs', 'elapsedNs')))

def native_sha_qualification(record, identity):
    keys = {'version', 'architecture', 'accelerator', 'identity', 'sha256', 'inputBytes', 'repetitions', 'default', 'software', 'selected'}
    if (not isinstance(record, dict) or set(record) != keys or type(record['version']) is not int or record['version'] != 1 or
            record['architecture'] != 'aarch64' or record['accelerator'] != 'tcg' or record['identity'] != identity or
            not isinstance(identity, str) or not module.UUID.fullmatch(identity) or record['sha256'] != SHA_PROBE_DIGEST or
            type(record['inputBytes']) is not int or record['inputBytes'] != 1024**2 or
            type(record['repetitions']) is not int or record['repetitions'] != 4 or type(record['selected']) is not bool or
            any(record[key] is not None and not native_sha_measurement(record[key]) for key in ('default', 'software'))):
        module.fail('HARDENING_KERNEL_NATIVE_SHA_QUALIFICATION_UNKNOWN')
    eligible = all(native_sha_measurement(record[key]) for key in ('default', 'software'))
    faster = eligible and all(record['software'][key] < record['default'][key] for key in ('cpuNs', 'elapsedNs'))
    if record['selected'] != faster:
        module.fail('HARDENING_KERNEL_NATIVE_SHA_QUALIFICATION_UNKNOWN')
    return record

def qualify_native_arm_tcg_sha():
    if os.uname().machine != 'aarch64' or os.environ.get('PAYINCUS_E04_ACCELERATOR') != 'tcg' or os.environ.get('OPENSSL_armcap') is not None:
        module.fail('HARDENING_KERNEL_NATIVE_SHA_QUALIFICATION_UNKNOWN')
    root = Path('/root/incudal-kernel-lab')
    identity = module.read(root / 'id', private=True, limit=64).decode().strip()
    if module.read(Path('/etc/incudal-onboarding-id'), limit=64).decode().strip() != identity or \
            module.read(root / 'arch', private=True, limit=32) != b'aarch64\n':
        module.fail('HARDENING_KERNEL_NATIVE_SHA_QUALIFICATION_UNKNOWN')
    target = root / 'arm-tcg-sha-qualification.json'
    if module.journal_present(target):
        module.fail('HARDENING_KERNEL_NATIVE_SHA_QUALIFICATION_UNKNOWN')
    program = Path(sys.executable).resolve(strict=True)
    before = module.file_proof(program)
    rows = {}
    for name in ('default', 'software'):
        environment = {'PATH': module.PATH_ENV, 'LC_ALL': 'C'}
        if name == 'software':
            environment['OPENSSL_armcap'] = '0'
        row = None
        try:
            result = module.subprocess.run([str(program), '-I', '-B', '-c', SHA_PROBE_PROGRAM], env=environment,
                                           capture_output=True, timeout=5)
            if result.returncode == 0 and len(result.stdout) <= 512 and len(result.stderr) <= 512:
                candidate = json.loads(result.stdout)
                if native_sha_measurement(candidate):
                    row = candidate
        except (OSError, ValueError, module.subprocess.TimeoutExpired):
            pass
        if module.file_proof(program) != before:
            module.fail('HARDENING_KERNEL_SOURCE_CHANGED')
        rows[name] = row
    eligible = all(native_sha_measurement(rows[key]) for key in rows)
    selected = eligible and all(rows['software'][key] < rows['default'][key] for key in ('cpuNs', 'elapsedNs'))
    record = native_sha_qualification({'version': 1, 'architecture': 'aarch64', 'accelerator': 'tcg', 'identity': identity,
        'sha256': SHA_PROBE_DIGEST, 'inputBytes': 1024**2, 'repetitions': 4, **rows, 'selected': selected}, identity)
    module.atomic(target, module.encoded(record))
    return record

def consume_native_arm_tcg_sha_qualification():
    if os.environ.get('PAYINCUS_E04_ARM_TCG_SHA') != '1':
        return False
    if os.uname().machine != 'aarch64' or os.environ.get('PAYINCUS_E04_ACCELERATOR') != 'tcg' or os.environ.get('OPENSSL_armcap') != '0':
        module.fail('HARDENING_KERNEL_NATIVE_SHA_QUALIFICATION_UNKNOWN')
    root = Path('/root/incudal-kernel-lab')
    identity = module.read(root / 'id', private=True, limit=64).decode().strip()
    record = native_sha_qualification(module.strict_json(module.read(root / 'arm-tcg-sha-qualification.json', private=True, limit=4096)), identity)
    if record['selected'] is not True or module.read(Path('/etc/incudal-onboarding-id'), limit=64).decode().strip() != identity:
        module.fail('HARDENING_KERNEL_NATIVE_SHA_QUALIFICATION_UNKNOWN')
    return True

marker = Path('/var/lib/incudal-kernel-native.disposable')
if module.read(marker, private=True, limit=128) != b'payincus-disposable-kernel-v1\n':
    module.fail('HARDENING_KERNEL_NATIVE_DISPOSABLE_VM_REQUIRED')
# A real PID1 rooted in this Alpine installation and a real Alpine package
# release are mandatory. Ubuntu runners with an Alpine chroot fail here.
root, pid1_root = os.stat('/'), os.stat('/proc/1/root')
if (root.st_dev, root.st_ino) != (pid1_root.st_dev, pid1_root.st_ino) or \
        Path('/proc/1/root/etc/alpine-release').read_bytes() != Path('/etc/alpine-release').read_bytes():
    module.fail('HARDENING_KERNEL_NATIVE_REAL_VM_REQUIRED')
if os.uname().machine not in {'x86_64', 'aarch64'} or not module.RELEASE.fullmatch(os.uname().release):
    module.fail('HARDENING_KERNEL_NATIVE_REAL_VM_REQUIRED')
if phase == 'qualify-sha':
    print(json.dumps(qualify_native_arm_tcg_sha(), separators=(',', ':')))
    sys.exit(0)
consume_native_arm_tcg_sha_qualification()
expected = os.environ.get('PAYINCUS_KERNEL_EXPECTED_CANDIDATE', '')
if not module.VERSION.fullmatch(expected):
    module.fail('HARDENING_KERNEL_NATIVE_EXPECTED_VERSION_REQUIRED')
evidence = Path('/var/lib/incudal-kernel-native-evidence')
def inspect_native_source(wire):
    # Every read-only call gets a fresh request, as in the controller. Reusing
    # the source's request would violate its original cache replay guard.
    # No active maintenance intent is created or reset by these inspections.
    source_step = 0
    for attempt in range(6):
        current = {**wire, 'requestId': wire['requestId'] if attempt == 0 else str(uuid.uuid4()),
                   'expiresAt': int(time.time() * 1000) + 59000}
        inspected = module.execute(current)
        if inspected['phase'] == 'inspected' and inspected['plan']['status'] == 'blocked':
            reason = inspected['plan'].get('reason')
            if reason == 'HARDENING_KERNEL_SOURCE_PREPARED' and source_step == 0:
                source_step = 1
                continue
            if reason in {'HARDENING_KERNEL_STEP_TIMEOUT', 'HARDENING_REQUEST_EXPIRED'} and attempt < 5:
                print('E04_NATIVE_INSPECTION_RETRY ' + json.dumps({'originalFailure': reason,
                    'readOnly': True, 'maximumCalls': 6, 'wireSeconds': 59}, separators=(',', ':')),
                    file=sys.stderr, flush=True)
                continue
            if isinstance(reason, str) and re.fullmatch(r'HARDENING_[A-Z_]{1,90}', reason):
                module.fail(reason)
        return inspected, source_step, current
    module.fail('HARDENING_KERNEL_NATIVE_PLAN_UNAVAILABLE')


def owned_preparation_retry(wire, error):
    # The controller retains this intent after a wire expiry. Exercise only
    # the original owned backup-preparation resume, without a fake receipt.
    if type(error) is not ValueError or error.args != ('HARDENING_REQUEST_EXPIRED',):
        return False
    try:
        path = module.ROOT / ('kernel-' + wire['requestId']) / 'preparation.json'
        if not module.journal_present(path):
            return False
        saved = module.validate_journal(module.strict_json(module.read(path, private=True, limit=module.MAX_JOURNAL_BYTES)))
        if (saved['phase'] != 'prepared-artifacts' or saved['prepareHash'] != module.ZERO or
                saved['identity'] != module.identity_fields(wire) or saved['plan']['planHash'] != wire['expectedPlanHash']):
            return False
        journal_path = module.ROOT / 'kernel-maintenance.json'
        journal = module.validate_journal(module.strict_json(module.read(journal_path, private=True, limit=module.MAX_JOURNAL_BYTES))) if module.journal_present(journal_path) else None
        if journal is not None and journal['identity']['requestId'] == wire['requestId']:
            return (journal['phase'] in {'prepared-artifacts', 'packages-installed', 'boot-staged', 'prepared'}
                    and journal['identity'] == module.identity_fields(wire)
                    and journal['plan']['planHash'] == wire['expectedPlanHash']
                    and wire['prepareHash'] in {module.ZERO, journal['prepareHash']})
        if journal is not None and (journal['phase'] not in {'activated', 'rolled-back'} or
                any(journal['identity'][key] != wire[key]
                    for key in ('nodeId', 'identityHash', 'recipe', 'architecture'))):
            return False
        return True
    except BaseException:
        return False

def owned_rollback_retry(wire, error):
    # The controller retains a failed rollback and retries the original intent.
    # A new wire deadline never grants a different journal or preparation.
    if type(error) is not ValueError or error.args != ('HARDENING_REQUEST_EXPIRED',):
        return False
    try:
        path = module.ROOT / 'kernel-maintenance.json'
        if not module.journal_present(path):
            return False
        saved = module.validate_journal(module.strict_json(module.read(path, private=True, limit=module.MAX_JOURNAL_BYTES)))
        return (wire['action'] == 'rollback' and wire['prepareHash'] != module.ZERO
                and saved['phase'] in {'prepared-artifacts', 'packages-installed', 'boot-staged', 'prepared', 'activated', 'rolled-back'}
                and saved['identity'] == module.identity_fields(wire)
                and saved['plan']['planHash'] == wire['expectedPlanHash']
                and saved['prepareHash'] == wire['prepareHash'])
    except BaseException:
        return False


def execute_owned_rollback(wire):
    for attempt in range(6):
        current = {**wire, 'expiresAt': int(time.time() * 1000) + 59000}
        try:
            return module.execute(current)
        except ValueError as error:
            if attempt == 5 or not owned_rollback_retry(current, error):
                raise
            print('E04_NATIVE_ROLLBACK_RESUME ' + json.dumps({'originalFailure': 'HARDENING_REQUEST_EXPIRED',
                'ownedRollbackVerified': True, 'sameRequestAndPlan': True,
                'maximumCalls': 6, 'wireSeconds': 59}, separators=(',', ':')), file=sys.stderr, flush=True)


def native_acceptance_summary(state, prior, identity, current_boot, running_release, architecture):
    if not isinstance(state, dict) or state['receipt']['phase'] != 'activated' or state['identity'] != identity or len(prior) != 2:
        module.fail('HARDENING_KERNEL_NATIVE_BOOT_UNCONFIRMED')
    plan = state['receipt']['plan']
    fixed = ('branch', 'flavor', 'bootloader', 'runningRelease', 'candidateVersion', 'candidateRelease')
    for item in [*prior, state]:
        if item['identity'] != identity or item['wire']['recipe'] != module.RECIPE or \
                item['wire']['architecture'] != architecture or item['beforeKernel'] != plan['runningRelease'] or \
                any(item['receipt']['plan'].get(k) != plan.get(k) for k in fixed):
            module.fail('HARDENING_KERNEL_NATIVE_ROLLBACK_UNCONFIRMED')
    if any(item['receipt']['phase'] != 'rolled-back' for item in prior) or \
            len({item['wire']['requestId'] for item in [*prior, state]}) != 3 or \
            sorted(item['receipt']['bootId'] != item['wire']['bootId'] for item in prior) != [False, True]:
        module.fail('HARDENING_KERNEL_NATIVE_ROLLBACK_UNCONFIRMED')
    after_rollback, = [item for item in prior if item['receipt']['bootId'] != item['wire']['bootId']]
    if state['wire']['bootId'] != after_rollback['receipt']['bootId'] or \
            current_boot in {item['wire']['bootId'] for item in [*prior, state]} or \
            state['receipt']['bootId'] != current_boot or running_release != plan['candidateRelease']:
        module.fail('HARDENING_KERNEL_NATIVE_BOOT_UNCONFIRMED')
    return {'schema': 'e04-native-qualified-boot-rollback-subsequent-patch-v1', 'recipe': module.RECIPE,
        'architecture': architecture, 'branch': plan['branch'], 'flavor': plan['flavor'], 'bootloader': plan['bootloader'],
        'bootId': current_boot, 'runningRelease': running_release, 'candidateVersion': plan['candidateVersion'],
        'rollbackBeforeReboot': True, 'rollbackAfterReboot': True, 'subsequentPatchTransaction': True,
        'originalIdentityPreserved': True, 'priorRolledBackRequests': len(prior)}

evidence.mkdir(mode=0o700, exist_ok=True)
module.protected(evidence, directory=True, private=True)
lock = evidence / 'test.lock'
fd = os.open(lock, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
module.protected(lock, private=True, limit=0)
fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
try:
    state_path = evidence / 'current.json'
    state = module.strict_json(module.read(state_path, private=True, limit=32768)) if module.journal_present(state_path) else None
    if state is not None and (not isinstance(state, dict) or set(state) != {'version', 'wire', 'receipt', 'beforeKernel', 'identity'} or type(state['version']) is not int or state['version'] != 1):
        module.fail('HARDENING_KERNEL_NATIVE_EVIDENCE_UNKNOWN')
    if phase == 'summary':
        if state is None:
            module.fail('HARDENING_KERNEL_NATIVE_BOOT_UNCONFIRMED')
        archives = sorted(evidence.glob('transaction-*.json'))
        if len(archives) != 2:
            module.fail('HARDENING_KERNEL_NATIVE_ROLLBACK_UNCONFIRMED')
        prior = []
        for path in archives:
            if not re.fullmatch(r'transaction-[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}[.]json', path.name):
                module.fail('HARDENING_KERNEL_NATIVE_EVIDENCE_UNKNOWN')
            item = module.strict_json(module.read(path, private=True, limit=32768))
            prior.append(item)
        print(json.dumps(native_acceptance_summary(state, prior, module.runtime_identity(), module.boot(),
            os.uname().release, os.uname().machine), separators=(',', ':')))
    elif phase == 'prepare':
        if state is not None:
            probe = module.execute({**state['wire'], 'action': 'status', 'expiresAt': int(time.time() * 1000) + 59000})
            if probe['phase'] in {'activated', 'rolled-back'}:
                archive = evidence / ('transaction-' + state['wire']['requestId'] + '.json')
                module.atomic(archive, module.read(state_path, private=True, limit=32768))
                state = None
        if state is None:
            wire = {'action': 'inspect', 'nodeId': Path('/etc/incudal-onboarding-id').read_text().strip(), 'requestId': str(uuid.uuid4()),
                    'identityHash': module.digest(module.encoded(module.runtime_identity())), 'bootId': module.boot(),
                    'prepareHash': module.ZERO, 'recipe': module.RECIPE, 'architecture': os.uname().machine,
                    'expiresAt': int(time.time() * 1000) + 59000, 'customers': [], 'expectedPlanHash': None}
            inspected, source_step, wire = inspect_native_source(wire)
            if inspected['phase'] != 'inspected' or inspected['plan']['status'] != 'available' or inspected['plan']['candidateVersion'] != expected:
                # Preserve the actual bounded plan that triggered this refusal.
                # No identities, hashes, paths or transport data are published.
                try:
                    print('E04_NATIVE_PRODUCT_FAILURE ' + json.dumps({'reason': 'HARDENING_KERNEL_NATIVE_PLAN_UNAVAILABLE',
                        'function': 'native_prepare', 'line': sys._getframe().f_lineno,
                        'inspection': {'phase': inspected['phase'], 'status': inspected['plan']['status'],
                            'candidateVersion': inspected['plan']['candidateVersion'], 'expectedVersion': expected,
                            'reason': inspected['plan']['reason'], 'sourceStep': source_step}}, separators=(',', ':')),
                        file=sys.stderr, flush=True)
                except BaseException:
                    pass
                module.fail('HARDENING_KERNEL_NATIVE_PLAN_UNAVAILABLE')
            wire.update(action='prepare', expectedPlanHash=inspected['plan']['planHash'])
            state = {'version': 1, 'wire': wire, 'receipt': inspected, 'beforeKernel': os.uname().release, 'identity': module.runtime_identity()}
            module.atomic(state_path, module.encoded(state))
        # Each prepare invocation is separately bounded by the real root
        # protocol; a failed stage is retained for same-cache continuation.
        for _ in range(6):
            wire = {**state['wire'], 'action': 'prepare', 'expiresAt': int(time.time() * 1000) + 59000}
            try:
                reply = module.execute(wire)
            except ValueError as error:
                if _ == 5 or not owned_preparation_retry(wire, error):
                    raise
                print('E04_NATIVE_PREPARATION_RESUME ' + json.dumps({'originalFailure': 'HARDENING_REQUEST_EXPIRED',
                    'ownedPreparationVerified': True, 'sameRequestAndPlan': True, 'maximumCalls': 6,
                    'maximumExpiryRetries': 5, 'wireSeconds': 59}, separators=(',', ':')), file=sys.stderr, flush=True)
                continue
            if reply['phase'] not in {'prepared-artifacts', 'packages-installed', 'boot-staged', 'prepared'}:
                module.fail('HARDENING_KERNEL_NATIVE_PHASE_UNKNOWN')
            state['wire'].update(prepareHash=reply['prepareHash'])
            state['receipt'] = reply
            module.atomic(state_path, module.encoded(state))
            if reply['phase'] == 'prepared':
                break
        if state['receipt']['phase'] != 'prepared':
            module.fail('HARDENING_KERNEL_NATIVE_PREPARE_INCOMPLETE')
    else:
        if state is None:
            module.fail('HARDENING_KERNEL_NATIVE_EVIDENCE_UNKNOWN')
        if state['receipt'].get('plan', {}).get('candidateVersion') != expected:
            module.fail('HARDENING_KERNEL_NATIVE_EXPECTED_VERSION_CHANGED')
        wire = {**state['wire'], 'action': phase, 'expiresAt': int(time.time() * 1000) + 59000}
        # The prepared request is already durable before reboot dispatch. A
        # lost SSH reply cannot cause this harness to invent a new request.
        if phase == 'reboot':
            module.atomic(state_path, module.encoded(state))
        reply = reconciliation.execute(module.__dict__, wire)['kernel'] if phase in {'reconcile','complete'} else execute_owned_rollback(wire) if phase == 'rollback' else module.execute(wire)
        state['receipt'] = reply
        module.atomic(state_path, module.encoded(state))
        if phase in {'verify','reconcile','complete'}:
            if reply['phase'] != 'activated' or reply['bootId'] == wire['bootId'] or os.uname().release != reply['plan']['candidateRelease'] or \
                    module.runtime_identity() != state['identity']:
                module.fail('HARDENING_KERNEL_NATIVE_BOOT_UNCONFIRMED')
        if phase == 'rollback' and reply['phase'] != 'rolled-back':
            module.fail('HARDENING_KERNEL_NATIVE_ROLLBACK_UNCONFIRMED')
    if phase != 'summary':
        print(json.dumps({'phase': state['receipt']['phase'], 'architecture': os.uname().machine,
                          'bootChanged': module.boot() != state['wire']['bootId'],
                          'runningRelease': os.uname().release,
                          'candidateVersion': state['receipt']['plan']['candidateVersion'],
                          'nativeVm': True}, separators=(',', ':')))
finally:
    emit_apk_proof_trace()
    os.close(fd)
PY
