"""Test-only --maintain entry for a source-bound disposable systemd fixture."""
import ast
import copy
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import time
import types

_DIAGNOSTIC_MODULE_CODE = sys._getframe().f_code

SOURCE = Path('/usr/local/libexec/incudal/system-security-inventory.py')
BASE_SHA256 = 'b466c6f72b4fee340fb3b4214aa7633c33d35b920d92e1fad3f0fef277addf54'
BASE_BYTES = 429373
FLAG = 'AUTOMATIC_RUNTIME_MAINTENANCE_ENABLED'
SERVICE = 'incudal-system-security.service'
UNIT = Path('/etc/systemd/system') / SERVICE
OVERRIDE = Path('/run/systemd/system') / (SERVICE + '.d/zz-e03-automatic-native.conf')
SCOPE_KEYS = {'version', 'fixtureRoot', 'bootId', 'machineSha256', 'sourceSha256', 'sourceGate',
              'workerSha256', 'unitSha256', 'overrideSha256', 'expiresAt'}
OBSERVED = {'maintain_system_packages', 'apply_patches', 'recover_runtime_maintenance',
            'install_runtime_patches', 'activate_runtime_libraries'}
PUBLIC_CODES = frozenset({
    'E03_AUTOMATIC_ARGUMENT_INVALID', 'E03_AUTOMATIC_CODE_UNREVIEWED', 'E03_AUTOMATIC_CONSTANT_UNREVIEWED',
    'E03_AUTOMATIC_DISPOSABLE_ROOT_REQUIRED', 'E03_AUTOMATIC_FILE_CHANGED', 'E03_AUTOMATIC_FILE_UNREVIEWED',
    'E03_AUTOMATIC_NONCONSTANT_CHANGE', 'E03_AUTOMATIC_NONEMPTY_OR_UNVERIFIED_DB', 'E03_AUTOMATIC_OVERRIDE_UNREVIEWED',
    'E03_AUTOMATIC_PATH_INVALID', 'E03_AUTOMATIC_PROFILE_ALREADY_ACTIVE', 'E03_AUTOMATIC_SCOPE_EXPIRED',
    'E03_AUTOMATIC_SCOPE_IDENTITY_CHANGED', 'E03_AUTOMATIC_SCOPE_INVALID', 'E03_AUTOMATIC_SOURCE_CHANGED',
    'E03_AUTOMATIC_SOURCE_UNREVIEWED', 'E03_AUTOMATIC_UNIT_IDENTITY_CHANGED', 'E03_AUTOMATIC_UNIT_OUTPUT_LIMIT',
    'E03_AUTOMATIC_WORKER_OR_UNIT_CHANGED', 'E03_AUTOMATIC_WORKER_REFUSED',
    'E03_AUTOMATIC_NATIVE_UNIT_NOT_COMPLETE', 'E03_AUTOMATIC_NATIVE_CHECK_NOT_DUE', 'E03_AUTOMATIC_NATIVE_CONTROL_FAILED',
})
PUBLIC_FUNCTIONS = {
    'worker': frozenset({'<module>', 'check', 'read_root_file', 'source_tree', 'derive_code', 'override_bytes',
        'validate_scope', 'observe_calls', 'execute_maintain', 'main', 'public_metadata', 'public_unit',
        'public_source_codes', 'public_source', 'public_failure', 'emit_failure'}),
    'adapter': frozenset({'<module>', 'create_file', 'worker_state', 'wait_worker_idle', 'wait_check_due', 'ensure_status', '__init__', 'setup', 'set_due', 'unit_state',
        'backup_receipts', 'run', 'close', 'failure_snapshot'}),
    'fixture': frozenset({'<module>', '<lambda>', 'automatic_round', 'rewrite_own_receipt', 'pg',
        'protected_configuration', 'same_backend', 'verify_receipt', 'library_for', 'mapped',
        'replace_identical_library', 'cleanup_step', 'emit_control_failure'}),
}
PUBLIC_CLASSES = {cls: cls.__name__ for cls in (AssertionError, ValueError, RuntimeError, OSError,
    FileNotFoundError, PermissionError, TimeoutError, TypeError, KeyError, SystemExit, KeyboardInterrupt,
    json.JSONDecodeError, UnicodeDecodeError, subprocess.CalledProcessError, subprocess.TimeoutExpired)}


def public_metadata():
    codes, functions = set(PUBLIC_CODES), dict(PUBLIC_FUNCTIONS)
    try:
        tree, _ = source_tree(read_root_file(SOURCE, BASE_BYTES))
        codes.update(node.value for node in ast.walk(tree) if isinstance(node, ast.Constant)
            and type(node.value) is str and re.fullmatch(r'SYSTEM_SECURITY_[A-Z0-9_]{1,160}', node.value))
        functions['inventory'] = frozenset({'<module>'} | {node.name for node in ast.walk(tree)
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))})
    except BaseException:
        pass  # Unconfirmed source must never authorize a public error string.
    return frozenset(codes), functions


def public_unit(value):
    if type(value) is not dict:
        return None
    result = {}
    for key in ('MainPID', 'ExecMainPID', 'ExecMainStartTimestampMonotonic', 'ExecMainStatus'):
        item = value.get(key)
        if type(item) is str and re.fullmatch(r'[0-9]{1,20}', item):
            result[key] = item
    states = {'ActiveState': {'inactive', 'failed', 'active', 'activating', 'deactivating', 'reloading'},
              'Result': {'success', 'exit-code', 'timeout', 'signal', 'core-dump', 'start-limit-hit',
                         'protocol', 'resources', 'watchdog', 'oom-kill'}}
    for key, allowed in states.items():
        if key in value:
            result[key] = value[key] if type(value[key]) is str and value[key] in allowed else 'unknown'
    return result


def public_source_codes(namespace):
    result = {}
    def add(code):
        if id(code) in result:
            return
        result[id(code)] = code
        for child in code.co_consts:
            if type(child) is types.CodeType:
                add(child)
    module_code = namespace.get('_DIAGNOSTIC_MODULE_CODE')
    if type(module_code) is types.CodeType:
        add(module_code)
    for value in namespace.values():
        members = vars(value).values() if type(value) is type else (value,)
        for member in members:
            if type(member) in (staticmethod, classmethod):
                member = member.__func__
            if type(member) is types.FunctionType and member.__globals__ is namespace:
                add(member.__code__)
    return result


def public_source(error, sources, functions):
    result = None
    known = {role: (namespace, public_source_codes(namespace)) for role, namespace in sources.items()
             if role in functions and type(namespace) is dict}
    trace = error.__traceback__
    for _ in range(256):
        if trace is None:
            break
        code = trace.tb_frame.f_code
        for role in ('fixture', 'adapter', 'worker', 'inventory'):
            namespace, objects = known.get(role, (None, {}))
            if trace.tb_frame.f_globals is namespace and code.co_name in functions.get(role, ()) \
                    and objects.get(id(code)) is code:
                if type(trace.tb_lineno) is int and 0 < trace.tb_lineno <= 20000:
                    result = {'role': role, 'function': code.co_name, 'line': trace.tb_lineno}
        trace = trace.tb_next
    return result


def public_failure(error, phase, sources, context=None):
    codes, functions = public_metadata()
    # Never stringify unknown exceptions or argument objects. Only an exact
    # single literal code can be compared with the authenticated code set.
    reason = error.args[0] if type(error) in PUBLIC_CLASSES and len(error.args) == 1 \
        and type(error.args[0]) is str else None
    allowed_phase = {'prepare', 'setup', 'local', 'idempotent', 'hold', 'bad-receipt', 'shared', 'final', 'cleanup', 'worker'}
    value = {'phase': phase if type(phase) is str and phase in allowed_phase else 'unknown',
        'exceptionClass': PUBLIC_CLASSES.get(type(error), 'Exception'),
        'reason': reason if type(reason) is str and len(reason) <= 200 and reason in codes else
                  ('E03_AUTOMATIC_WORKER_REFUSED' if phase == 'worker' else 'E03_AUTOMATIC_NATIVE_CONTROL_FAILED'),
        'source': public_source(error, sources, functions)}
    if type(context) is dict:
        value['unitBefore'] = public_unit(context.get('unitBefore'))
        value['unitLatest'] = public_unit(context.get('unitLatest'))
        value['diagnosticComplete'] = context.get('diagnosticComplete') is True
        worker_failure = context.get('workerFailure')
        if type(worker_failure) is dict:
            value['workerFailure'] = {key: worker_failure[key] for key in ('reason', 'exceptionClass')
                if type(worker_failure.get(key)) is str and ((key == 'reason' and worker_failure[key] in codes) or
                   (key == 'exceptionClass' and worker_failure[key] in set(PUBLIC_CLASSES.values()) | {'Exception'}))}
            location = worker_failure.get('source')
            if type(location) is dict and set(location) == {'role', 'function', 'line'} \
                    and type(location.get('role')) is str and type(location.get('function')) is str \
                    and location['function'] in functions.get(location['role'], ()) \
                    and type(location.get('line')) is int and 0 < location['line'] <= 20000:
                value['workerFailure']['source'] = dict(location)
        product_reason = context.get('productReason')
        if type(product_reason) is str and product_reason in codes:
            value['productReason'] = product_reason
        last = context.get('lastSource')
        if type(last) is dict and set(last) == {'role', 'function', 'line'} and last.get('role') == 'inventory' \
                and type(last.get('function')) is str and last['function'] in OBSERVED \
                and type(last.get('line')) is int and 0 < last['line'] <= 20000:
            value['lastSource'] = dict(last)
    return value


def emit_failure(error, phase, sources, context=None):
    try:
        output = 'E03_AUTOMATIC_DIAGNOSTIC ' + json.dumps(public_failure(error, phase, sources, context),
                                                       sort_keys=True, separators=(',', ':')) + '\n'
        if len(output.encode('utf8')) > 4096:
            return False
        sys.stdout.write(output)
        sys.stdout.flush()
        return True
    except BaseException:
        return False  # Diagnostic I/O never replaces the original failure/exit.


def check(value, code):
    if not value:
        raise ValueError(code)


def read_root_file(path, limit, private=False):
    check(type(path) is Path or isinstance(path, Path), 'E03_AUTOMATIC_PATH_INVALID')
    before = path.lstat()
    def facts(info):
        return (info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns,
                info.st_mode, info.st_uid, info.st_gid, info.st_nlink)
    check(stat.S_ISREG(before.st_mode) and before.st_uid == 0 and before.st_nlink == 1
          and not before.st_mode & (0o077 if private else 0o022) and not path.is_symlink()
          and 0 < before.st_size <= limit, 'E03_AUTOMATIC_FILE_UNREVIEWED')
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        first = os.fstat(fd)
        with os.fdopen(fd, 'rb', closefd=False) as stream:
            raw = stream.read(limit + 1)
        check(len(raw) <= limit and facts(before) == facts(first) == facts(os.fstat(fd)) == facts(path.lstat()),
              'E03_AUTOMATIC_FILE_CHANGED')
        return raw
    finally:
        os.close(fd)


def source_tree(raw):
    check(type(raw) is bytes and len(raw) in (BASE_BYTES, BASE_BYTES - 1), 'E03_AUTOMATIC_SOURCE_UNREVIEWED')
    false_line = (FLAG + '=False').encode()
    true_line = (FLAG + '=True').encode()
    if raw.count(false_line) == 1 and raw.count(true_line) == 0:
        original, enabled = raw, False
    elif raw.count(true_line) == 1 and raw.count(false_line) == 0:
        original, enabled = raw.replace(true_line, false_line, 1), True
    else:
        raise ValueError('E03_AUTOMATIC_SOURCE_UNREVIEWED')
    check(hashlib.sha256(original).hexdigest() == BASE_SHA256, 'E03_AUTOMATIC_SOURCE_UNREVIEWED')
    tree = ast.parse(raw)
    stores = [node for node in ast.walk(tree) if isinstance(node, ast.Name)
              and node.id == FLAG and isinstance(node.ctx, ast.Store)]
    bindings = [node for node in tree.body if isinstance(node, ast.Assign) and len(node.targets) == 1
                and isinstance(node.targets[0], ast.Name) and node.targets[0].id == FLAG]
    check(len(stores) == len(bindings) == 1 and isinstance(bindings[0].value, ast.Constant)
          and type(bindings[0].value.value) is bool and bindings[0].value.value is enabled,
          'E03_AUTOMATIC_CONSTANT_UNREVIEWED')
    return tree, enabled


def derive_code(raw):
    tree, source_gate = source_tree(raw)
    derived = copy.deepcopy(tree)
    binding = next(node for node in derived.body if isinstance(node, ast.Assign)
                   and isinstance(node.targets[0], ast.Name) and node.targets[0].id == FLAG)
    binding.value.value = True
    inverse = copy.deepcopy(derived)
    inverse_binding = next(node for node in inverse.body if isinstance(node, ast.Assign)
                           and isinstance(node.targets[0], ast.Name) and node.targets[0].id == FLAG)
    inverse_binding.value.value = source_gate
    check(ast.dump(tree, include_attributes=True) == ast.dump(inverse, include_attributes=True),
          'E03_AUTOMATIC_NONCONSTANT_CHANGE')
    return compile(derived, str(SOURCE), 'exec'), source_gate, tree


def override_bytes(scope):
    root = scope['fixtureRoot']
    return ('[Service]\nExecStart=\nExecStart=/usr/bin/python3 -I -B ' + root + '/worker.py --scope ' +
            root + '/maintain-scope.json\nEnvironment=GITHUB_ACTIONS=true\n'
            'Environment=RUNNER_ENVIRONMENT=github-hosted\n'
            'StandardOutput=append:' + root + '/worker-output.private.log\n'
            'StandardError=append:' + root + '/worker-output.private.log\n').encode()


def validate_scope(scope, path, now, boot_id, machine_hash):
    check(type(scope) is dict and set(scope) == SCOPE_KEYS and type(scope.get('version')) is int
          and scope['version'] == 1, 'E03_AUTOMATIC_SCOPE_INVALID')
    root = scope.get('fixtureRoot')
    check(type(root) is str and re.fullmatch(r'/tmp/incudal-runtime-library-native-[a-z0-9_]{8}', root)
          and path == Path(root) / 'maintain-scope.json', 'E03_AUTOMATIC_SCOPE_INVALID')
    check(type(scope.get('expiresAt')) is int and now < scope['expiresAt'] <= now + 45 * 60,
          'E03_AUTOMATIC_SCOPE_EXPIRED')
    check(type(scope.get('sourceGate')) is bool and type(scope.get('bootId')) is str
          and re.fullmatch(r'[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}', scope['bootId'])
          and scope['bootId'] == boot_id
          and scope['machineSha256'] == machine_hash, 'E03_AUTOMATIC_SCOPE_IDENTITY_CHANGED')
    for key in ('sourceSha256', 'workerSha256', 'unitSha256', 'overrideSha256', 'machineSha256'):
        check(type(scope.get(key)) is str and re.fullmatch(r'[a-f0-9]{64}', scope[key]),
              'E03_AUTOMATIC_SCOPE_INVALID')
    return Path(root)


def observe_calls(code, tree):
    codes = {node.co_name: node for node in code.co_consts if type(node) is types.CodeType
             and node.co_name in OBSERVED and node.co_filename == str(SOURCE)}
    check(set(codes) == OBSERVED, 'E03_AUTOMATIC_CODE_UNREVIEWED')
    due_lines = {ret.lineno for node in ast.walk(tree) if isinstance(node, ast.If)
                 and isinstance(node.test, ast.UnaryOp) and isinstance(node.test.op, ast.Not)
                 and isinstance(node.test.operand, ast.Call) and isinstance(node.test.operand.func, ast.Name)
                 and node.test.operand.func.id == 'security_patch_check_due'
                 for statement in node.body for ret in ast.walk(statement)
                 if isinstance(ret, ast.Return) and isinstance(ret.value, ast.Constant) and ret.value.value is None}
    report = {'calls': {name: 0 for name in sorted(OBSERVED)}, 'applyAutomatic': [],
              'applyReturns': [], 'complete': True}
    identities = {id(value): name for name, value in codes.items()}
    events = 0
    def profile(frame, event, arg):
        nonlocal events
        try:
            name = identities.get(id(frame.f_code))
            if name is None or frame.f_code is not codes[name] or event not in ('call', 'return'):
                return
            events += 1
            if events > 64:
                report['complete'] = False
                return
            report['lastSource'] = {'role': 'inventory', 'function': name, 'line': frame.f_lineno}
            if event == 'call':
                report['calls'][name] += 1
                if name == 'apply_patches':
                    automatic = frame.f_locals.get('automatic')
                    if type(automatic) is bool:
                        report['applyAutomatic'].append(automatic)
                    else:
                        report['complete'] = False
            elif name == 'apply_patches':
                report['applyReturns'].append({'line': frame.f_lineno,
                    'kind': 'not-due' if frame.f_lineno in due_lines else 'other'})
        except BaseException:
            report['complete'] = False  # observation never changes the product exception
    return profile, report


def execute_maintain(raw):
    code, source_gate, tree = derive_code(raw)
    check(sys.getprofile() is None, 'E03_AUTOMATIC_PROFILE_ALREADY_ACTIVE')
    profile, report = observe_calls(code, tree)
    previous_argv = sys.argv
    exit_code = 1
    try:
        sys.argv = [str(SOURCE), '--maintain']
        sys.setprofile(profile)
        try:
            exec(code, {'__name__': '__main__', '__file__': str(SOURCE), '__package__': None})
        except SystemExit as error:
            if type(error.code) is int and error.code in (0, 1):
                exit_code = error.code
    finally:
        sys.setprofile(None)
        sys.argv = previous_argv
    return {'productExit': exit_code, 'sourceGate': source_gate, 'derivedOnlyConstant': not source_gate,
            'productMode': '--maintain', 'observation': report}


def main(path):
    check(sys.platform == 'linux' and os.geteuid() == 0 and
          os.environ.get('GITHUB_ACTIONS') == 'true' and
          os.environ.get('RUNNER_ENVIRONMENT') == 'github-hosted' and
          not os.environ.get('GH_TOKEN') and not os.environ.get('GITHUB_TOKEN'),
          'E03_AUTOMATIC_DISPOSABLE_ROOT_REQUIRED')
    try:
        scope = json.loads(read_root_file(path, 8192, private=True))
    except (json.JSONDecodeError, UnicodeError):
        raise ValueError('E03_AUTOMATIC_SCOPE_INVALID') from None
    root = validate_scope(scope, path, int(time.time()),
        Path('/proc/sys/kernel/random/boot_id').read_text().strip(),
        hashlib.sha256(Path('/etc/machine-id').read_bytes()).hexdigest())
    info = root.lstat()
    check(stat.S_ISDIR(info.st_mode) and info.st_uid == 0 and not info.st_mode & 0o077
          and not root.is_symlink(), 'E03_AUTOMATIC_SCOPE_INVALID')
    for file, key in ((root / 'worker.py', 'workerSha256'), (UNIT, 'unitSha256'), (OVERRIDE, 'overrideSha256')):
        check(hashlib.sha256(read_root_file(file, 64 * 1024)).hexdigest() == scope[key],
              'E03_AUTOMATIC_WORKER_OR_UNIT_CHANGED')
    check(read_root_file(OVERRIDE, 8192) == override_bytes(scope), 'E03_AUTOMATIC_OVERRIDE_UNREVIEWED')
    result = subprocess.run(['/usr/bin/systemctl', 'show', SERVICE,
        '--property=MainPID,ExecMainPID,InvocationID,ActiveState,FragmentPath,DropInPaths'],
        check=True, capture_output=True, timeout=20)
    check(len(result.stdout) + len(result.stderr) <= 8192, 'E03_AUTOMATIC_UNIT_OUTPUT_LIMIT')
    values = dict(line.split('=', 1) for line in result.stdout.decode('utf8').splitlines() if '=' in line)
    invocation = os.environ.get('INVOCATION_ID')
    check(set(values) == {'MainPID', 'ExecMainPID', 'InvocationID', 'ActiveState', 'FragmentPath', 'DropInPaths'}
          and type(invocation) is str and re.fullmatch(r'[a-f0-9]{32}', invocation)
          and values.get('MainPID') == values.get('ExecMainPID') == str(os.getpid())
          and values.get('InvocationID') == invocation and values.get('ActiveState') == 'activating'
          and values.get('FragmentPath') == str(UNIT) and values.get('DropInPaths') == str(OVERRIDE),
          'E03_AUTOMATIC_UNIT_IDENTITY_CHANGED')
    raw = read_root_file(SOURCE, BASE_BYTES)
    _, source_gate = source_tree(raw)
    check(hashlib.sha256(raw).hexdigest() == scope['sourceSha256'] and source_gate is scope['sourceGate'],
          'E03_AUTOMATIC_SOURCE_CHANGED')
    # This adapter is only for the fresh-install activation fixture. It must
    # never be reused as the PG-down recovery worker in the separate OS lab.
    empty = subprocess.run(['/usr/sbin/runuser', '-u', 'postgres', '--', 'psql', '-X', '-At',
        '-v', 'ON_ERROR_STOP=1', '-d', 'incudal', '-c',
        'SELECT (SELECT count(*) FROM hosts),(SELECT count(*) FROM instances)'],
        check=True, capture_output=True, timeout=20,
        env={'PATH': '/usr/sbin:/usr/bin:/sbin:/bin', 'LC_ALL': 'C', 'LANG': 'C'})
    check(empty.stdout == b'0|0\n' and len(empty.stderr) <= 8192, 'E03_AUTOMATIC_NONEMPTY_OR_UNVERIFIED_DB')
    report = execute_maintain(raw)
    check(hashlib.sha256(read_root_file(SOURCE, BASE_BYTES)).hexdigest() == scope['sourceSha256'],
          'E03_AUTOMATIC_SOURCE_CHANGED')
    report.update(sourceSha256=scope['sourceSha256'], invocationId=invocation, workerPID=os.getpid())
    fd = os.open(root / ('worker-result-' + invocation + '.private.json'),
                 os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
    with os.fdopen(fd, 'w', encoding='utf8') as output:
        json.dump(report, output, sort_keys=True)
        output.flush()
        os.fsync(output.fileno())
    return report['productExit']


if __name__ == '__main__':
    try:
        check(len(sys.argv) == 3 and sys.argv[1] == '--scope', 'E03_AUTOMATIC_ARGUMENT_INVALID')
        raise SystemExit(main(Path(sys.argv[2])))
    except Exception as error:
        emit_failure(error, 'worker', {'worker': globals()})
        print('E03_AUTOMATIC_WORKER_REFUSED')
        raise SystemExit(1)
