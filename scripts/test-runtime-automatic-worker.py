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

SOURCE = Path('/usr/local/libexec/incudal/system-security-inventory.py')
BASE_SHA256 = '9e17814cafdf4a20cc72fdd7ed54c5589bc2b30c8f827eddb493c7212bb0a432'
BASE_BYTES = 424718
FLAG = 'AUTOMATIC_RUNTIME_MAINTENANCE_ENABLED'
SERVICE = 'incudal-system-security.service'
UNIT = Path('/etc/systemd/system') / SERVICE
OVERRIDE = Path('/run/systemd/system') / (SERVICE + '.d/zz-e03-automatic-native.conf')
SCOPE_KEYS = {'version', 'fixtureRoot', 'bootId', 'machineSha256', 'sourceSha256', 'sourceGate',
              'workerSha256', 'unitSha256', 'overrideSha256', 'expiresAt'}
OBSERVED = {'maintain_system_packages', 'apply_patches', 'recover_runtime_maintenance',
            'install_runtime_patches', 'activate_runtime_libraries'}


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
    except Exception:
        print('E03_AUTOMATIC_WORKER_REFUSED')
        raise SystemExit(1)
