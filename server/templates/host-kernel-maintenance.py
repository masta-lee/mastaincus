#!/usr/bin/env python3
"""Fixed empty-host kernel transaction; authenticated gateway, immutable journal, native boot gate."""
import fcntl
import base64
import gzip
import hashlib
import http.client
import json
import os
from pathlib import Path
import re
import shutil
import signal
import socket
import stat
import struct
import subprocess
import sys
import tarfile
import tempfile
import time
from urllib.parse import urlsplit

ROOT = Path('/var/lib/incudal-hardening')
RECIPE = 'alpine-kernel-patch-v1'
ZERO = '0' * 64
UUID = re.compile(r'[a-f0-9]{8}-(?:[a-f0-9]{4}-){3}[a-f0-9]{12}')
HASH = re.compile(r'[a-f0-9]{64}')
VERSION = re.compile(r'([1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)-r(0|[1-9][0-9]*)')
RELEASE = re.compile(r'([1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)-(0|[1-9][0-9]*)-(virt|lts)')
PHASES = {'prepared-artifacts', 'packages-installed', 'boot-staged', 'prepared', 'reboot-intent', 'activated', 'rolled-back'}
PATH_ENV = '/usr/sbin:/usr/bin:/sbin:/bin'
MAX_TREE_BYTES = 768 * 1024 * 1024
MAX_TREE_FILES = 20000
MAX_JOURNAL_BYTES = 32 * 1024 * 1024
LOCK_FD = None
APPARMOR_JOURNAL_GUARD = None; SOURCE_PLANNER = None; FETCH = None
MAINTENANCE_COORDINATION = None; PACKAGE_DRIFT_PROOF = None


def fail(code='HARDENING_KERNEL_JOURNAL_CONFLICT'):
    raise ValueError(code)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def encoded(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':'), ensure_ascii=True).encode()


def strict_json(data):
    def unique_object(fields):
        value = {}
        for key, field in fields:
            if key in value:
                fail()
            value[key] = field
        return value
    return json.loads(data, object_pairs_hook=unique_object, parse_constant=lambda _value: fail())

# Python 3.14 exists() hides EACCES/EIO; lstat proves absence.
def journal_present(path):
    try:
        path.lstat()
    except FileNotFoundError:
        return False
    except OSError:
        fail('HARDENING_KERNEL_OTHER_JOURNAL_UNKNOWN')
    return True


def exact_object(value, keys):
    if not isinstance(value, dict) or set(value) != set(keys):
        fail()
    return value


def protected(path, directory=False, private=False, limit=MAX_TREE_BYTES):
    path = Path(path)
    for parent in [path, *path.parents]:
        info = parent.lstat()
        if info.st_uid != 0 or stat.S_ISLNK(info.st_mode) or info.st_mode & 0o022:
            fail('HARDENING_KERNEL_UNTRUSTED_PATH')
        if parent != path and not stat.S_ISDIR(info.st_mode):
            fail('HARDENING_KERNEL_UNTRUSTED_PATH')
    info = path.lstat()
    if directory:
        if not stat.S_ISDIR(info.st_mode) or private and info.st_mode & 0o077:
            fail('HARDENING_KERNEL_UNTRUSTED_PATH')
    elif not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_size > limit or private and info.st_mode & 0o077:
        fail('HARDENING_KERNEL_UNTRUSTED_PATH')
    return info


def file_proof(path, private=False, limit=MAX_TREE_BYTES):
    info = protected(path, private=private, limit=limit)
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    try:
        opened = os.fstat(fd)
        if (opened.st_dev, opened.st_ino, opened.st_size, opened.st_mtime_ns, opened.st_mode) != (
                info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_mode):
            fail('HARDENING_KERNEL_SOURCE_CHANGED')
        hasher = hashlib.sha256()
        while True:
            chunk = os.read(fd, 1024 * 1024)
            if not chunk:
                break
            hasher.update(chunk)
        after = os.fstat(fd)
        if (after.st_size, after.st_mtime_ns, after.st_ctime_ns, after.st_mode) != (
                opened.st_size, opened.st_mtime_ns, opened.st_ctime_ns, opened.st_mode):
            fail('HARDENING_KERNEL_SOURCE_CHANGED')
    finally:
        os.close(fd)
    return {'sha256': hasher.hexdigest(), 'size': info.st_size, 'mode': stat.S_IMODE(info.st_mode), 'uid': info.st_uid, 'gid': info.st_gid}


def read(path, private=False, limit=1024 * 1024):
    proof = file_proof(path, private, limit)
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    try:
        with os.fdopen(fd, 'rb') as stream:
            data = stream.read(limit + 1)
        if len(data) != proof['size'] or digest(data) != proof['sha256']:
            fail('HARDENING_KERNEL_SOURCE_CHANGED')
        return data
    except BaseException:
        raise


def sync_directory(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def atomic(path, data, mode=0o600):
    protected(path.parent, directory=True)
    if path.exists() or path.is_symlink():
        protected(path)
    fd, temporary = tempfile.mkstemp(prefix='.kernel-write-', dir=path.parent)
    try:
        with os.fdopen(fd, 'wb') as stream:
            os.fchmod(stream.fileno(), mode)
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
        sync_directory(path.parent)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)

def cache_stat(path, directory=False): return module_alias_identity(protected(path, directory=directory, private=True))
CACHE_CHANGED = 'HARDENING_KERNEL_CACHE_CHANGED'
def copy_checked(source,destination,wanted,mode=None,gid=None,*,receipts=None,keep=False):
  if type(keep)is not bool or keep and receipts is None:fail(CACHE_CHANGED)
  if receipts is not None and(type(receipts)is not dict or type(receipts.get(''))is not tuple or len(receipts[''])!=9 or destination.name in receipts or mode is not None or gid is not None or type(wanted)is not dict or tuple(map(wanted.get,('mode','uid','gid')))!=(0o600,0,0)):
    fail(CACHE_CHANGED)
  if receipts is not None and cache_stat(destination.parent,True)[:6]!=receipts[''][:6]:fail(CACHE_CHANGED)
  if file_proof(source)!=wanted:
    fail('HARDENING_KERNEL_SOURCE_CHANGED')
  protected(destination.parent,directory=True)
  if destination.exists()or destination.is_symlink():
    protected(destination)
  temporary=destination.parent/('.kernel-copy-'+destination.name)
  wanted_mode=wanted['mode']if mode is None else mode;wanted_gid=wanted['gid']if gid is None else gid
  if temporary.exists()or temporary.is_symlink():
    copied=file_proof(temporary)
    if copied['size']>wanted['size']or copied['mode']!=wanted_mode or copied['gid']!=wanted_gid:
      fail('HARDENING_KERNEL_COPY_CHANGED')
    # Only authenticated copy prefixes.
    with source.open('rb')as original,temporary.open('rb')as partial:
      while True:
        chunk=partial.read(1024*1024)
        if not chunk:
          break
        if original.read(len(chunk))!=chunk:
          fail('HARDENING_KERNEL_COPY_CHANGED')
  input_fd=os.open(source,os.O_RDONLY|os.O_NOFOLLOW);output_fd=os.open(temporary,os.O_CREAT|os.O_WRONLY|os.O_TRUNC|os.O_NOFOLLOW,0o600);receipt_fd=None;held=lambda:module_alias_identity(os.fstat(receipt_fd))
  try:
    with os.fdopen(input_fd,'rb')as src,os.fdopen(output_fd,'wb')as dst:
      os.fchmod(dst.fileno(),wanted_mode);os.fchown(dst.fileno(),0,wanted_gid)
      shutil.copyfileobj(src,dst,1024*1024)
      dst.flush();os.fsync(dst.fileno())
    if receipts is not None:
      receipt_fd=os.open(temporary,os.O_RDONLY|os.O_NOFOLLOW);identity=held()
      if cache_stat(temporary)!=identity:fail(CACHE_CHANGED)
    copied=file_proof(Path(temporary))
    if copied['sha256']!=wanted['sha256']or copied['size']!=wanted['size']or file_proof(source)!=wanted:
      fail('HARDENING_KERNEL_SOURCE_CHANGED')
    if receipts is not None and(copied!=wanted or held()!=identity or cache_stat(temporary)!=identity):fail(CACHE_CHANGED)
    os.replace(temporary,destination);sync_directory(destination.parent)
    if receipts is not None:
      final=held()
      if final[:8]!=identity[:8]or cache_stat(destination)!=final:fail(CACHE_CHANGED)
      parent=cache_stat(destination.parent,True)
      if parent[:6]!=receipts[''][:6]:fail(CACHE_CHANGED)
      receipts[destination.name],receipts['']=(dict(copied),final),parent
    if keep:return receipt_fd
  finally:
    if receipt_fd is not None and(not keep or sys.exception()is not None):
      error=sys.exception()
      try:os.close(receipt_fd)
      except OSError:
        if error is None:raise
    # Retain interrupted-copy evidence.
    pass


def boot():
    value = Path('/proc/sys/kernel/random/boot_id').read_text().strip()
    if not UUID.fullmatch(value):
        fail('HARDENING_KERNEL_BOOT_UNKNOWN')
    return value


def current_request(value):
    if time.time() * 1000 >= value['expiresAt']:
        fail('HARDENING_REQUEST_EXPIRED')


def request(value):
    exact_object(value, {'action', 'nodeId', 'requestId', 'identityHash', 'bootId', 'prepareHash', 'recipe', 'architecture',
                         'expiresAt', 'customers', 'expectedPlanHash'})
    if not isinstance(value['action'], str) or value['action'] not in {'inspect', 'prepare', 'status', 'reboot', 'rollback', 'verify'}:
        fail('HARDENING_KERNEL_REQUEST_UNKNOWN')
    if any(not isinstance(value[key], str) or not UUID.fullmatch(value[key]) for key in ['nodeId', 'requestId', 'bootId']):
        fail('HARDENING_KERNEL_REQUEST_UNKNOWN')
    if any(not isinstance(value[key], str) or not HASH.fullmatch(value[key]) for key in ['identityHash', 'prepareHash']):
        fail('HARDENING_KERNEL_REQUEST_UNKNOWN')
    if value['recipe'] != RECIPE or not isinstance(value['architecture'], str) or value['architecture'] not in {'x86_64', 'aarch64'} or value['customers'] != []:
        fail('HARDENING_KERNEL_REQUEST_UNKNOWN')
    if value['action'] == 'inspect':
        if value['prepareHash'] != ZERO or value['expectedPlanHash'] is not None:
            fail('HARDENING_KERNEL_REQUEST_UNKNOWN')
    elif not isinstance(value['expectedPlanHash'], str) or not HASH.fullmatch(value['expectedPlanHash']):
        fail('HARDENING_KERNEL_REQUEST_UNKNOWN')
    now = time.time() * 1000
    if type(value['expiresAt']) is not int or not now < value['expiresAt'] <= now + 60000:
        fail('HARDENING_REQUEST_EXPIRED')
    return value


def identity(value):
    if read(Path('/etc/incudal-onboarding-id'), limit=256).decode().strip() != value['nodeId'] or os.uname().machine != value['architecture']:
        fail('HARDENING_IDENTITY_CHANGED')
    if any(Path(path).exists() for path in ['/opt/incudal', '/usr/local/sbin/incudal-onboarding-gateway',
            '/etc/incudal-onboarding-gateway', '/opt/incudal-gateway', '/etc/incudal-gateway']):
        fail('HARDENING_CONTROL_PLANE_TARGET')


def trusted_program(name):
    path = shutil.which(name, path=PATH_ENV)
    if not path:
        fail('HARDENING_KERNEL_TOOLS_REQUIRED')
    unresolved = Path(path)
    for parent in unresolved.parents:
        protected(parent, directory=True)
    if unresolved.is_symlink():
        info = unresolved.lstat()
        if info.st_uid != 0:
            fail('HARDENING_KERNEL_UNTRUSTED_PATH')
    resolved = unresolved.resolve(strict=True)
    proof = file_proof(resolved)
    if proof['mode'] & 0o111 == 0:
        fail('HARDENING_KERNEL_TOOLS_REQUIRED')
    return {'path': str(resolved), 'proof': proof}


def kernel_tool_command(baseline, name):
    tools = baseline['tools']
    # Keep canonical identity; dispatch fixed applets.
    if {key: trusted_program(key) for key in tools} != tools:
        fail('HARDENING_KERNEL_SOURCE_CHANGED')
    if name not in {'depmod', 'reboot'} or name not in tools:
        fail('HARDENING_KERNEL_UNTRUSTED_PATH')
    path = tools[name]['path']
    provider = Path(path).name
    if provider == name:
        return [path]
    if name == 'depmod' and provider in {'kmod', 'busybox'} or name == 'reboot' and provider == 'busybox':
        return [path, name]
    fail('HARDENING_KERNEL_UNTRUSTED_PATH')


def command_group_alive(group):
    checked, deadline = 0, time.monotonic() + 2
    for path in Path('/proc').iterdir():
        if not path.name.isdigit():
            continue
        checked += 1
        if checked > 65536 or time.monotonic() > deadline:
            fail('HARDENING_KERNEL_PROCESS_QUERY_INCOMPLETE')
        try:
            if os.getpgid(int(path.name)) != group:
                continue
            raw = (path / 'stat').read_text()
        except (FileNotFoundError, ProcessLookupError):
            continue
        at = raw.rfind(') ')
        fields = raw[at + 2:].split()
        if len(raw) > 8192 or at < 0 or len(fields) < 3:
            fail('HARDENING_KERNEL_PROCESS_QUERY_INCOMPLETE')
        if int(fields[2]) == group and fields[0] not in {'Z', 'X'}:
            return True
    return False


def command(args, timeout=8, value=None, *, stdout_only=False):
    if value is not None:
        current_request(value)
        timeout = min(timeout, max(0.001, (value['expiresAt'] - time.time() * 1000) / 1000))
    with tempfile.TemporaryFile() as out, tempfile.TemporaryFile() as errors:
        launch = {'executable': args[0]} if len(args) > 1 and Path(args[0]).name == 'kmod' and args[1] == 'depmod' else {}
        argv = [args[1], *args[2:]] if launch else args
        process = subprocess.Popen(argv, **launch, stdout=out, stderr=errors, start_new_session=True,
                                   env={'PATH': PATH_ENV, 'LC_ALL': 'C'}, pass_fds=(() if LOCK_FD is None else (LOCK_FD,)), umask=0o22 if Path(argv[0]).name == 'depmod' or Path(argv[0]).name == 'busybox' and argv[1:2] == ['depmod'] else -1)
        deadline = time.monotonic() + timeout
        unreaped = True
        try:
            while True:
                exited = os.waitid(os.P_PID, process.pid, os.WEXITED | os.WNOHANG | os.WNOWAIT)
                if os.fstat(out.fileno()).st_size + os.fstat(errors.fileno()).st_size > 4 * 1024 * 1024:
                    fail('HARDENING_KERNEL_PREPARE_FAILED')
                if exited is not None:
                    break
                if time.monotonic() >= deadline:
                    if value is not None:
                        current_request(value)
                    fail('HARDENING_KERNEL_STEP_TIMEOUT')
                time.sleep(min(.05, max(.001, deadline - time.monotonic())))
            if exited.si_code != os.CLD_EXITED or exited.si_status:
                fail('HARDENING_KERNEL_PREPARE_FAILED')
            if command_group_alive(process.pid):
                fail('HARDENING_KERNEL_CHILD_PENDING')
            if value is not None:
                current_request(value)
            out.seek(0); errors.seek(0)
            stdout = out.read(4 * 1024 * 1024)
            stderr = errors.read(4 * 1024 * 1024)
            if len(stdout) + len(stderr) > 4 * 1024 * 1024:
                fail('HARDENING_KERNEL_PREPARE_FAILED')
            process.wait(timeout=2)
            unreaped = False
            return stdout if stdout_only else stdout + stderr
        except BaseException:
            if unreaped:
                try:
                    os.killpg(process.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                try:
                    process.wait(timeout=2)
                except subprocess.TimeoutExpired:
                    fail('HARDENING_KERNEL_CHILD_PENDING')
            raise


def version_release(version, flavor):
    match = VERSION.fullmatch(version) if isinstance(version, str) and len(version) <= 64 else None
    if not match or flavor not in {'linux-virt', 'linux-lts'}:
        fail('HARDENING_KERNEL_VERSION_UNSUPPORTED')
    return '.'.join(match.groups()[:3]) + '-' + match[4] + '-' + flavor[6:]


def release_version(release, flavor):
    match = RELEASE.fullmatch(release) if isinstance(release, str) and len(release) <= 64 else None
    if not match or match[5] != flavor[6:]:
        fail('HARDENING_KERNEL_VERSION_UNSUPPORTED')
    return '.'.join(match.groups()[:3]) + '-r' + match[4]


def same_series(before, expected):
    a, b = VERSION.fullmatch(before), VERSION.fullmatch(expected)
    return bool(a and b and a.groups()[:2] == b.groups()[:2] and tuple(map(int, b.groups()[2:])) > tuple(map(int, a.groups()[2:])))


def installed_packages(value=None):
    try:
        output = command([trusted_program('apk')['path'], 'info', '-v'], timeout=8, value=value, stdout_only=True).decode()
    except ValueError as error:
        if str(error) != 'HARDENING_KERNEL_STEP_TIMEOUT':
            raise
        if value is not None:
            current_request(value)
        output = command([trusted_program('apk')['path'], 'info', '-v'], timeout=20, value=value, stdout_only=True).decode()
    result = {}
    for line in output.splitlines():
        match = re.fullmatch(r'([a-zA-Z0-9+_.-]+)-([0-9][a-zA-Z0-9+_.~-]*)', line)
        if not match or match[1] in result:
            fail('HARDENING_KERNEL_PACKAGE_INVENTORY_UNKNOWN')
        result[match[1]] = match[2]
    if not result or len(result) > 3000:
        fail('HARDENING_KERNEL_PACKAGE_INVENTORY_UNKNOWN')
    return result


def package_context():
    paths = ['/etc/alpine-release', '/etc/apk/world', '/etc/apk/repositories', '/lib/apk/db/installed']
    result = {path: file_proof(Path(path), limit=4 * 1024 * 1024) for path in paths}
    keys = Path('/etc/apk/keys')
    protected(keys, directory=True)
    entries = sorted(keys.iterdir())
    if not 1 <= len(entries) <= 32:
        fail('HARDENING_KERNEL_PACKAGE_SOURCE_UNKNOWN')
    result.update({str(path): file_proof(path, limit=16384) for path in entries})
    return result


def official_repositories(branch):
    text = read(Path('/etc/apk/repositories'), limit=65536).decode()
    if '\x00' in text or '\r' in text:
        fail('HARDENING_KERNEL_PACKAGE_SOURCE_UNKNOWN')
    seen = set()
    for line in text.splitlines():
        if not line.strip() or line.lstrip().startswith('#'):
            continue
        if line != line.strip() or len(line) > 256:
            fail('HARDENING_KERNEL_PACKAGE_SOURCE_UNKNOWN')
        url = urlsplit(line)
        if url.scheme not in {'http', 'https'} or not re.fullmatch(r'dl-(?:cdn|[1-9][0-9]?)\.alpinelinux\.org', url.netloc) or url.query or url.fragment:
            fail('HARDENING_KERNEL_PACKAGE_SOURCE_UNKNOWN')
        match = re.fullmatch(r'/alpine/v' + re.escape(branch) + r'/(main|community)/?', url.path)
        if not match or match[1] in seen:
            fail('HARDENING_KERNEL_PACKAGE_SOURCE_UNKNOWN')
        seen.add(match[1])
    if 'main' not in seen:
        fail('HARDENING_KERNEL_PACKAGE_SOURCE_UNKNOWN')
    return ('https://dl-cdn.alpinelinux.org/alpine/v' + branch + '/main\n' +
            ('https://dl-cdn.alpinelinux.org/alpine/v' + branch + '/community\n' if 'community' in seen else '')).encode()


def kernel_metadata_paths(flavor, release):
    if not isinstance(flavor, str) or flavor not in {'linux-virt', 'linux-lts'}:
        fail('HARDENING_KERNEL_UNTRUSTED_PATH')
    release_version(release, flavor)
    return {'config': '/boot/config-' + release, 'map': '/boot/System.map-' + release,
            'release': '/usr/share/kernel/' + flavor[6:] + '/kernel.release'}


def metadata_parent_guard(path, create=False):
    for parent in reversed(Path(path).parents):
        try:
            parent.lstat()
        except FileNotFoundError:
            if not create:
                continue
            parent.mkdir(mode=0o755)
        protected(parent, directory=True)


def metadata_proof(path):
    metadata_parent_guard(path)
    path = Path(path)
    try:
        path.lstat()
    except FileNotFoundError:
        return None
    proof = file_proof(path, limit=64 * 1024 * 1024)
    if proof['gid'] != 0:
        fail('HARDENING_KERNEL_UNTRUSTED_PATH')
    return proof


def package_metadata_snapshot(flavor, release):
    return {path: metadata_proof(path) for path in kernel_metadata_paths(flavor, release).values()}


def validate_metadata_payload(path, proof, plan):
    paths = kernel_metadata_paths(plan['flavor'], plan['candidateRelease'])
    if path not in paths.values():
        fail('HARDENING_KERNEL_PACKAGE_FORMAT_UNSUPPORTED')
    valid_proof(proof)
    if proof['gid'] != 0:
        fail('HARDENING_KERNEL_PACKAGE_FORMAT_UNSUPPORTED')
    if path == paths['release']:
        body = (plan['candidateRelease'] + '\n').encode()
        if proof['size'] != len(body) or proof['sha256'] != digest(body):
            fail('HARDENING_KERNEL_PACKAGE_FORMAT_UNSUPPORTED')


def expected_package_metadata(transaction):
    paths = kernel_metadata_paths(transaction['plan']['flavor'], transaction['plan']['candidateRelease'])
    return {path: transaction['payload'][path] for path in paths.values() if path in transaction['payload']}


def package_metadata_reservation(transaction, include_before=True):
    before = transaction['baseline'].get('packageMetadata')
    if before is None:
        return 0, 0  # Old journals retain the exact original resource policy.
    records = list(expected_package_metadata(transaction).items())
    if include_before:
        records += list(before.items())
    required = sum(proof['size'] * 2 for _, proof in records if proof is not None)
    boot_required = sum(proof['size'] * 2 for path, proof in records if path.startswith('/boot/') and proof is not None)
    return required, boot_required


def check_package_metadata_partial(state, strict_before=False):
    transaction = state['transaction']
    before = transaction['baseline'].get('packageMetadata')
    if before is None:
        return  # Never add fields or a new range to an old journal/hash.
    expected = expected_package_metadata(transaction)
    for path in set(before) | set(expected):
        actual = metadata_proof(path)
        accepted = [before[path]] if strict_before and path in before else [None]
        if not strict_before and path in before:
            accepted.append(before[path])
        if path in expected and not (strict_before and path in before):
            accepted.append(expected[path])
        if actual not in accepted:
            fail('HARDENING_KERNEL_CONFIGURATION_CHANGED')


def verify_package_metadata(transaction):
    if 'packageMetadata' not in transaction['baseline']:
        return
    for path, expected in expected_package_metadata(transaction).items():
        if metadata_proof(path) != expected:
            fail('HARDENING_KERNEL_PACKAGE_PAYLOAD_INCOMPLETE')


def metadata_backup_path(state, original):
    paths = kernel_metadata_paths(state['plan']['flavor'], state['plan']['runningRelease'])
    names = [name for name, path in paths.items() if path == original]
    if len(names) != 1:
        fail('HARDENING_KERNEL_UNTRUSTED_PATH')
    return run_directory(state) / 'metadata-before' / names[0]


def save_package_metadata_before(state, value):
    before = state['transaction']['baseline'].get('packageMetadata')
    if before is None:
        return
    check_package_metadata_partial(state, strict_before=True)
    directory = run_directory(state) / 'metadata-before'
    directory.mkdir(mode=0o700, exist_ok=True)
    protected(directory, directory=True, private=True)
    for path, proof in before.items():
        destination = metadata_backup_path(state, path)
        if proof is None:
            try:
                destination.lstat()
            except FileNotFoundError:
                continue
            fail('HARDENING_KERNEL_BACKUP_CHANGED')
        current_request(value)
        if metadata_proof(destination) is None:
            copy_checked(Path(path), destination, proof, mode=0o600)
        elif file_proof(destination, private=True) != backup_proof(proof):
            fail('HARDENING_KERNEL_BACKUP_CHANGED')
    sync_directory(directory)


def verify_package_metadata_backups(state):
    before = state['transaction']['baseline'].get('packageMetadata')
    if before is None:
        return
    for path, proof in before.items():
        backup = metadata_backup_path(state, path)
        if proof is None:
            try:
                backup.lstat()
            except FileNotFoundError:
                continue
            fail('HARDENING_KERNEL_BACKUP_CHANGED')
        if file_proof(backup, private=True) != backup_proof(proof):
            fail('HARDENING_KERNEL_BACKUP_CHANGED')


def rollback_package_metadata(state, inventory, value):
    transaction = state['transaction']
    before = transaction['baseline'].get('packageMetadata')
    if before is None:
        return
    validate_partial_inventory(transaction, inventory)
    verify_package_metadata_backups(state)
    expected = expected_package_metadata(transaction)
    release_path = kernel_metadata_paths(state['plan']['flavor'], state['plan']['runningRelease'])['release']
    committed = inventory[state['plan']['flavor']] == transaction['expectedInstalled'][state['plan']['flavor']]
    desired = {**before}
    if committed and release_path in expected:
        desired[release_path] = expected[release_path]
    for path, wanted in desired.items():
        actual = metadata_proof(path)
        allowed = [None, before[path], expected.get(path)]
        if actual not in allowed:
            fail('HARDENING_KERNEL_CONFIGURATION_CHANGED')
        if actual == wanted:
            continue
        current_request(value)
        metadata_parent_guard(path, create=wanted is not None)
        if metadata_proof(path) != actual:
            fail('HARDENING_KERNEL_SOURCE_CHANGED')
        if wanted is None:
            Path(path).unlink()
            sync_directory(Path(path).parent)
        elif committed and path == release_path and path in expected:
            atomic(Path(path), (state['plan']['candidateRelease'] + '\n').encode(), mode=wanted['mode'])
            if metadata_proof(path) != wanted:
                fail('HARDENING_KERNEL_ROLLBACK_INCOMPLETE')
        else:
            copy_checked(metadata_backup_path(state, path), Path(path), backup_proof(wanted), mode=wanted['mode'])


def verify_rollback_package_metadata(state, inventory=None):
    transaction = state['transaction']
    before = transaction['baseline'].get('packageMetadata')
    if before is None:
        return
    inventory = installed_packages() if inventory is None else inventory
    validate_partial_inventory(transaction, inventory)
    desired = {**before}
    release_path = kernel_metadata_paths(state['plan']['flavor'], state['plan']['runningRelease'])['release']
    expected = expected_package_metadata(transaction)
    if inventory[state['plan']['flavor']] == transaction['expectedInstalled'][state['plan']['flavor']] and release_path in expected:
        desired[release_path] = expected[release_path]
    if any(metadata_proof(path) != proof for path, proof in desired.items()):
        fail('HARDENING_KERNEL_ROLLBACK_INCOMPLETE')


def module_alias_metadata(flavor):
    if not isinstance(flavor, str) or flavor not in {'linux-virt', 'linux-lts'}:
        fail('HARDENING_KERNEL_UNTRUSTED_PATH')
    target = '/boot/vmlinuz-' + flavor[6:]
    return {'symlink': True, 'target': target, 'sha256': digest(target.encode()), 'size': len(target.encode()),
            'mode': 0o777, 'uid': 0, 'gid': 0, 'nlink': 1}


def valid_module_alias(proof, flavor):
    exact_object(proof, {'symlink', 'target', 'sha256', 'size', 'mode', 'uid', 'gid', 'nlink'})
    if proof['symlink'] is not True or any(type(proof[key]) is not int for key in ['size', 'mode', 'uid', 'gid', 'nlink']) or \
            not isinstance(proof['target'], str) or not isinstance(proof['sha256'], str) or proof != module_alias_metadata(flavor):
        fail('HARDENING_KERNEL_UNTRUSTED_PATH')


def module_alias_identity(info):
    return (info.st_dev, info.st_ino, info.st_mode, info.st_uid, info.st_gid, info.st_nlink,
            info.st_size, info.st_mtime_ns, info.st_ctime_ns)


def module_alias_proof(path, flavor):
    expected = module_alias_metadata(flavor)
    path = Path(path)
    if path.name != 'vmlinuz':
        fail('HARDENING_KERNEL_UNTRUSTED_PATH')
    protected(path.parent, directory=True)
    before = path.lstat()
    if not stat.S_ISLNK(before.st_mode) or before.st_uid != 0 or before.st_gid != 0 or before.st_nlink != 1 or \
            stat.S_IMODE(before.st_mode) != 0o777 or before.st_size != expected['size']:
        fail('HARDENING_KERNEL_UNTRUSTED_PATH')
    target = os.readlink(path)
    after = path.lstat()
    protected(path.parent, directory=True)
    if module_alias_identity(before) != module_alias_identity(after):
        fail('HARDENING_KERNEL_SOURCE_CHANGED')
    if target != expected['target']:
        fail('HARDENING_KERNEL_UNTRUSTED_PATH')
    return expected


def copy_module_alias(source, destination, wanted, flavor):
    valid_module_alias(wanted, flavor)
    source, destination = Path(source), Path(destination)
    if source.name != 'vmlinuz' or destination.name != 'vmlinuz':
        fail('HARDENING_KERNEL_UNTRUSTED_PATH')
    source_before = source.lstat()
    if module_alias_proof(source, flavor) != wanted or \
            module_alias_identity(source.lstat()) != module_alias_identity(source_before):
        fail('HARDENING_KERNEL_SOURCE_CHANGED')
    protected(destination.parent, directory=True)
    try:
        destination_before = destination.lstat()
    except FileNotFoundError:
        try:
            os.symlink(wanted['target'], destination)
        except FileExistsError:
            fail('HARDENING_KERNEL_COPY_CHANGED')
        destination_before = destination.lstat()
    if module_alias_proof(destination, flavor) != wanted or \
            module_alias_identity(destination.lstat()) != module_alias_identity(destination_before):
        fail('HARDENING_KERNEL_COPY_CHANGED')
    sync_directory(destination.parent)
    if module_alias_proof(source, flavor) != wanted or \
            module_alias_identity(source.lstat()) != module_alias_identity(source_before):
        fail('HARDENING_KERNEL_SOURCE_CHANGED')
    if module_alias_proof(destination, flavor) != wanted or \
            module_alias_identity(destination.lstat()) != module_alias_identity(destination_before):
        fail('HARDENING_KERNEL_COPY_CHANGED')


def module_manifest(path, require_modules=True, flavor=None, verified=None):
    path = Path(path)
    protected(path, directory=True)
    result, total = {}, 0
    pending = [path]
    while pending:
        base = pending.pop()
        protected(base, directory=True)
        children = []
        for child in base.iterdir():
            children.append(child)
            if len(result) + len(children) > MAX_TREE_FILES:
                fail('HARDENING_KERNEL_DISK_LOW')
        for child in sorted(children, key=lambda entry: entry.name):
            info = child.lstat()
            name = str(child.relative_to(path))
            if stat.S_ISDIR(info.st_mode):
                directory = protected(child, directory=True)
                result[name] = {'directory': True, 'mode': stat.S_IMODE(directory.st_mode)}
                pending.append(child)
                continue
            if stat.S_ISLNK(info.st_mode):
                if base != path or child.name != 'vmlinuz':
                    fail('HARDENING_KERNEL_UNTRUSTED_PATH')
                proof = module_alias_proof(child, flavor)
            else:
                memo = (None, None) if verified is None else verified.get(str(child), (None, None))
                proof = memo[0] if memo[0] and module_alias_identity(protected(child, limit=64 * 1024 * 1024)) == memo[1] else file_proof(child, limit=64 * 1024 * 1024)
            result[name] = proof
            total += proof['size']
            if total > MAX_TREE_BYTES or len(result) > MAX_TREE_FILES:
                fail('HARDENING_KERNEL_DISK_LOW')
    if require_modules and (not result or not any(name.endswith(('.ko', '.ko.gz', '.ko.xz', '.ko.zst')) for name in result)):
        fail('HARDENING_KERNEL_MODULES_UNKNOWN')
    return result

# Staging proof.
stage_manifest = module_manifest

def manifest_size(manifest):
    return sum(row.get('size', 0) for row in manifest.values())


def module_destination_directory(path, mode, allow_masked, additional_mode=None):
    try:
        path.mkdir(mode=mode)
        created = True
    except FileExistsError:
        created = False
    before = protected(path, directory=True)
    current = stat.S_IMODE(before.st_mode)
    allowed = {mode, mode & ~0o077} if allow_masked else {mode}
    if additional_mode is not None:
        if type(additional_mode) is not int or not 0 <= additional_mode <= 0o777 or additional_mode & 0o022:
            fail('HARDENING_KERNEL_BACKUP_CHANGED')
        allowed.add(additional_mode)
    if not created and current not in allowed:
        fail('HARDENING_KERNEL_BACKUP_CHANGED')
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        opened = os.fstat(fd)
        fields = lambda info: (info.st_dev, info.st_ino, info.st_mode, info.st_uid, info.st_gid, info.st_ctime_ns)
        if fields(opened) != fields(before):
            fail('HARDENING_KERNEL_BACKUP_CHANGED')
        if current != mode:
            os.fchmod(fd, mode)
            os.fsync(fd)
        after = os.fstat(fd)
        actual = protected(path, directory=True)
        if fields(actual) != fields(after) or (after.st_dev, after.st_ino, after.st_uid, after.st_gid) != \
                (opened.st_dev, opened.st_ino, opened.st_uid, opened.st_gid) or stat.S_IMODE(after.st_mode) != mode:
            fail('HARDENING_KERNEL_BACKUP_CHANGED')
    finally:
        os.close(fd)
    if created:
        sync_directory(path.parent)


def copy_modules(source, target, manifest, value=None, flavor=None, require_modules=True):
    if module_manifest(source, require_modules=require_modules, flavor=flavor) != manifest:
        fail('HARDENING_KERNEL_MODULES_CHANGED')
    target.mkdir(mode=0o700, exist_ok=True)
    protected(target, directory=True, private=True)
    for name, proof in sorted(manifest.items(), key=lambda pair: (pair[0].count('/'), pair[0])):
        if value is not None:
            current_request(value)
        destination = target / name
        if proof.get('directory') is True:
            module_destination_directory(destination, proof['mode'], allow_masked=True)
        elif proof.get('symlink') is True:
            if name != 'vmlinuz':
                fail('HARDENING_KERNEL_UNTRUSTED_PATH')
            copy_module_alias(source / name, destination, proof, flavor)
        elif destination.exists() and not (destination.parent / ('.kernel-copy-' + destination.name)).exists():
            if file_proof(destination) != proof:
                fail('HARDENING_KERNEL_BACKUP_CHANGED')
        else:
            if destination.exists() and file_proof(destination) != proof:
                fail('HARDENING_KERNEL_BACKUP_CHANGED')
            copy_checked(source / name, destination, proof)
    if module_manifest(target, require_modules=require_modules, flavor=flavor) != manifest:
        fail('HARDENING_KERNEL_MODULES_CHANGED')


def dtb_root(flavor):
    if flavor not in {'linux-virt', 'linux-lts'}:
        fail('HARDENING_KERNEL_UNTRUSTED_PATH')
    return '/boot/dtbs-' + flavor[6:]


def validate_dtb_tree(tree, allow_copy=False):
    if tree is None:
        return
    exact_object(tree, {'mode', 'entries'})
    if type(tree['mode']) is not int or not 0 <= tree['mode'] <= 0o777 or tree['mode'] & 0o022 or \
            not isinstance(tree['entries'], dict) or len(tree['entries']) >= MAX_TREE_FILES:
        fail()
    for name, proof in tree['entries'].items():
        if not isinstance(name, str) or len(name) > 480 or not re.fullmatch(r'[a-zA-Z0-9_.+-]+(?:/[a-zA-Z0-9_.+-]+)*', name) or \
                any(part in {'.', '..'} for part in name.split('/')):
            fail()
        parent = name.rpartition('/')[0]; parent_proof = tree['entries'].get(parent)
        if parent and (not isinstance(parent_proof, dict) or parent_proof.get('directory') is not True):
            fail()
        if isinstance(proof, dict) and proof.get('directory') is True:
            exact_object(proof, {'directory', 'mode'})
            if type(proof['mode']) is not int or not 0 <= proof['mode'] <= 0o777 or proof['mode'] & 0o022:
                fail()
        else:
            valid_proof(proof)
            if proof['gid'] != 0 or not name.endswith('.dtb'):
                fail()
        if any(part.startswith('.kernel-copy-') for part in name.split('/')) and \
                (not allow_copy or proof.get('directory') is True or not Path(name).name.startswith('.kernel-copy-')):
            fail()
    if manifest_size(tree['entries']) > MAX_TREE_BYTES:
        fail('HARDENING_KERNEL_DISK_LOW')


def dtb_tree(flavor, root=None, allow_copy=False):
    root = Path(dtb_root(flavor)) if root is None else root
    protected(root.parent, directory=True)
    try:
        info = root.lstat()
    except FileNotFoundError:
        return None
    info = protected(root, directory=True)
    entries = module_manifest(root, require_modules=False)
    directories = {name: protected(root / name, directory=True) for name, proof in entries.items() if proof.get('directory') is True}
    if info.st_gid != 0 or any(value.st_gid != 0 or stat.S_IMODE(value.st_mode) != entries[name]['mode'] for name, value in directories.items()):
        fail('HARDENING_KERNEL_UNTRUSTED_PATH')
    tree = {'mode': stat.S_IMODE(info.st_mode), 'entries': entries}
    validate_dtb_tree(tree, allow_copy)
    return tree


def expected_dtb_tree(transaction):
    root = dtb_root(transaction['plan']['flavor'])
    rows = {path: proof for path, proof in transaction['payload'].items() if path == root or path.startswith(root + '/')}
    if not rows:
        return None
    proof = rows.get(root)
    if 'deviceTree' not in transaction['baseline'] or proof != {'directory': True, 'mode': 0o755}:
        fail('HARDENING_KERNEL_PACKAGE_FORMAT_UNSUPPORTED')
    tree = {'mode': proof['mode'], 'entries': {path[len(root) + 1:]: proof for path, proof in rows.items() if path != root}}
    validate_dtb_tree(tree)
    old = transaction['baseline'].get('deviceTree'); validate_dtb_tree(old)
    if old and any((old['entries'][name].get('directory') is True) != (tree['entries'][name].get('directory') is True)
                   for name in set(old['entries']) & set(tree['entries'])):
        fail('HARDENING_KERNEL_BOOT_LAYOUT_UNSUPPORTED')
    if not any(proof.get('directory') is not True for proof in tree['entries'].values()) or \
            any(proof['mode'] != (0o755 if proof.get('directory') is True else 0o644) for proof in tree['entries'].values()):
        fail('HARDENING_KERNEL_PACKAGE_FORMAT_UNSUPPORTED')
    return tree


def guard_dtb_record(transaction):
    if 'deviceTree' not in transaction['baseline'] and journal_present(Path(dtb_root(transaction['plan']['flavor']))):
        fail('HARDENING_KERNEL_BOOT_FILES_CHANGED')


def dtb_reservation(transaction, include_before=True):
    old, new = transaction['baseline'].get('deviceTree'), expected_dtb_tree(transaction)
    rows = [tree['entries'] for tree in [old, new] if tree is not None]
    scratch = max([proof.get('size', 0) for row in rows for proof in row.values()] or [0])
    before = manifest_size(old['entries']) if include_before and old else 0
    after = manifest_size(new['entries']) if new else 0
    return 2 * (before + after + scratch), after + scratch


def check_partial_dtb(state, backup=False):
    transaction, flavor = state['transaction'], state['plan']['flavor']
    guard_dtb_record(transaction)
    old, new = transaction['baseline'].get('deviceTree'), expected_dtb_tree(transaction)
    root = run_directory(state) / 'dtbs-before' if backup else Path(dtb_root(flavor))
    before = {'mode': 0o700, 'entries': old['entries']} if backup and old is not None else old
    after = None if backup else new
    actual = dtb_tree(flavor, root, allow_copy=True)
    if actual is None:
        return None
    modes = {mode for tree in [before, after] if tree is not None for mode in [tree['mode'], tree['mode'] & ~0o077]}
    if actual['mode'] not in modes:
        fail('HARDENING_KERNEL_BACKUP_CHANGED' if backup else 'HARDENING_KERNEL_BOOT_FILES_CHANGED')
    for name, proof in actual['entries'].items():
        allowed = [tree['entries'].get(name) for tree in [before, after] if tree is not None]
        if proof.get('directory') is True:
            allowed += [{'directory': True, 'mode': item['mode'] & ~0o077} for item in allowed if item and item.get('directory') is True]
        if proof in allowed:
            continue
        leaf = Path(name)
        restored = str(leaf.parent / leaf.name.removeprefix('.kernel-copy-'))
        wanted = old['entries'].get(restored) if old is not None and leaf.name.startswith('.kernel-copy-') else None
        if wanted is None or wanted.get('directory') is True or proof.get('directory') is True or \
                proof['size'] > wanted['size'] or proof['mode'] != wanted['mode']:
            fail('HARDENING_KERNEL_BACKUP_CHANGED' if backup else 'HARDENING_KERNEL_BOOT_FILES_CHANGED')
        source = (Path(dtb_root(flavor)) if backup else run_directory(state) / 'dtbs-before') / restored
        temporary = root / name
        if file_proof(source) != wanted:
            fail('HARDENING_KERNEL_BACKUP_CHANGED')
        with os.fdopen(os.open(source, os.O_RDONLY | os.O_NOFOLLOW), 'rb') as original, \
                os.fdopen(os.open(temporary, os.O_RDONLY | os.O_NOFOLLOW), 'rb') as partial:
            while chunk := partial.read(1024 * 1024):
                if original.read(len(chunk)) != chunk:
                    fail('HARDENING_KERNEL_COPY_CHANGED')
        if file_proof(source) != wanted or file_proof(temporary) != proof:
            fail('HARDENING_KERNEL_SOURCE_CHANGED')
    return actual


def verify_dtb_backups(state):
    guard_dtb_record(state['transaction'])
    old = state['transaction']['baseline'].get('deviceTree')
    wanted = {'mode': 0o700, 'entries': old['entries']} if old is not None else None
    if dtb_tree(state['plan']['flavor'], run_directory(state) / 'dtbs-before') != wanted:
        fail('HARDENING_KERNEL_BACKUP_CHANGED')


def verify_dtb_tree(transaction, before=False):
    guard_dtb_record(transaction)
    if 'deviceTree' in transaction['baseline'] and dtb_tree(transaction['plan']['flavor']) != \
            (transaction['baseline']['deviceTree'] if before else expected_dtb_tree(transaction)):
        fail('HARDENING_KERNEL_BOOT_FILES_CHANGED')


def save_dtb_before(state, value):
    transaction, flavor = state['transaction'], state['plan']['flavor']
    verify_dtb_tree(transaction, before=True)
    old = transaction['baseline'].get('deviceTree')
    check_partial_dtb(state, backup=True)
    if old is not None:
        copy_modules(Path(dtb_root(flavor)), run_directory(state) / 'dtbs-before', old['entries'], value, require_modules=False)
    verify_dtb_backups(state)


def restore_dtb(state, value):
    transaction, flavor = state['transaction'], state['plan']['flavor']
    verify_dtb_backups(state)
    actual = check_partial_dtb(state)
    old, new, root = transaction['baseline'].get('deviceTree'), expected_dtb_tree(transaction), Path(dtb_root(flavor))
    for name, proof in sorted((actual or {}).get('entries', {}).items(), key=lambda row: row[0].count('/'), reverse=True):
        if old is not None and (name in old['entries'] or Path(name).name.startswith('.kernel-copy-')):
            continue
        current_request(value); target = root / name
        if proof.get('directory') is True:
            info = protected(target, directory=True)
            if stat.S_IMODE(info.st_mode) != proof['mode'] or info.st_gid != 0:
                fail('HARDENING_KERNEL_SOURCE_CHANGED')
            target.rmdir()
        else:
            if file_proof(target) != proof:
                fail('HARDENING_KERNEL_SOURCE_CHANGED')
            target.unlink()
        sync_directory(target.parent)
    current_request(value)
    if old is None:
        if actual is not None:
            info = protected(root, directory=True)
            if stat.S_IMODE(info.st_mode) != actual['mode'] or info.st_gid != 0:
                fail('HARDENING_KERNEL_SOURCE_CHANGED')
            root.rmdir(); sync_directory(root.parent)
    else:
        module_destination_directory(root, old['mode'], allow_masked=True, additional_mode=new['mode'] if new else None)
        for name, proof in sorted(old['entries'].items(), key=lambda row: (row[0].count('/'), row[0])):
            current_request(value); target = root / name
            candidate = new['entries'].get(name) if new else None
            if proof.get('directory') is True:
                module_destination_directory(target, proof['mode'], allow_masked=True,
                                             additional_mode=candidate['mode'] if candidate and candidate.get('directory') is True else None)
            else:
                actual = file_proof(target) if target.exists() else None
                if actual == proof and not journal_present(target.parent / ('.kernel-copy-' + target.name)):
                    continue
                if actual not in [None, proof, candidate]:
                    fail('HARDENING_KERNEL_BOOT_FILES_CHANGED')
                copy_checked(run_directory(state) / 'dtbs-before' / name, target, proof)
    verify_dtb_tree(transaction, before=True)


def linux_arguments(data, bootloader, flavor):
    text = data.decode()
    if '\x00' in text or '\r' in text:
        fail('HARDENING_KERNEL_BOOT_LAYOUT_UNSUPPORTED')
    if bootloader == 'grub':
        linux = re.findall(r'^\s*linux(?:efi)?\s+(\S+)\s+([^\n]+)$', text, re.M)
        initrd = re.findall(r'^\s*initrd(?:efi)?\s+(\S+)\s*$', text, re.M)
        if len(linux) != 1 or len(initrd) != 1 or linux[0][0] != '/boot/vmlinuz-' + flavor[6:] or initrd[0] != '/boot/initramfs-' + flavor[6:]:
            fail('HARDENING_KERNEL_BOOT_LAYOUT_UNSUPPORTED')
        args = linux[0][1].split()
    else:
        labels = re.findall(r'^\s*LABEL\s+(\S+)\s*$', text, re.I | re.M)
        linux = re.findall(r'^\s*(?:LINUX|KERNEL)\s+(\S+)\s*$', text, re.I | re.M)
        initrd = re.findall(r'^\s*INITRD\s+(\S+)\s*$', text, re.I | re.M)
        lines = re.findall(r'^\s*APPEND\s+([^\n]+)$', text, re.I | re.M)
        if len(labels) != 1 or linux != ['/boot/vmlinuz-' + flavor[6:]] and linux != ['vmlinuz-' + flavor[6:]] or \
                initrd not in [['/boot/initramfs-' + flavor[6:]], ['initramfs-' + flavor[6:]]] or len(lines) != 1:
            fail('HARDENING_KERNEL_BOOT_LAYOUT_UNSUPPORTED')
        args = lines[0].split()
    if any(not re.fullmatch(r'[A-Za-z0-9_=,.:/+@%-]+', arg) for arg in args) or sum(arg.startswith('root=') for arg in args) != 1:
        fail('HARDENING_KERNEL_BOOT_LAYOUT_UNSUPPORTED')
    return args


def runtime_identity():
    paths = [Path('/etc/incudal-onboarding-id'), Path('/var/lib/incus/server.crt')]
    ssh = sorted(Path('/etc/ssh').glob('ssh_host_*_key.pub'))
    if not ssh or len(ssh) > 8:
        fail('HARDENING_IDENTITY_MISSING')
    paths += ssh
    paths += [path for path in [Path('/etc/machine-id'), Path('/etc/incudal-agent.json'), Path('/etc/incudal-agent/config.json')]
              if path.exists()]
    wg = Path('/etc/wireguard')
    if wg.exists():
        protected(wg, directory=True)
        paths += sorted(wg.glob('*.conf'))
    return {str(path): file_proof(path, limit=1024 * 1024) for path in paths}


def boot_baseline(flavor, running):
    grub, extlinux = Path('/boot/grub/grub.cfg'), Path('/boot/extlinux.conf')
    if grub.exists() == extlinux.exists() or Path('/boot/loader/loader.conf').exists():
        fail('HARDENING_KERNEL_BOOT_LAYOUT_UNSUPPORTED')
    bootloader = 'grub' if grub.exists() else 'extlinux'
    config = grub if grub.exists() else extlinux
    arguments = linux_arguments(read(config), bootloader, flavor)
    artifacts = [config, Path('/boot/vmlinuz-' + flavor[6:]), Path('/boot/initramfs-' + flavor[6:])]
    for path in [Path('/boot/config-' + flavor[6:]), Path('/boot/System.map-' + flavor[6:])]:
        if path.exists():
            artifacts.append(path)
    controls = [Path('/etc/mkinitfs/mkinitfs.conf')]
    controls += sorted(Path('/etc/mkinitfs/features.d').glob('*'))
    controls += [Path('/etc/default/grub'), *sorted(Path('/etc/grub.d').glob('*'))] if bootloader == 'grub' else [Path('/etc/update-extlinux.conf')]
    if len(controls) > 128 or any(not path.exists() for path in controls):
        fail('HARDENING_KERNEL_TOOLS_REQUIRED')
    tools = ['apk', 'depmod', 'mkinitfs', 'incus', 'rc-service', 'chronyc', 'reboot']
    tools += ['grub-mkconfig', 'grub-script-check'] if bootloader == 'grub' else ['update-extlinux']
    result = {'bootloader': bootloader, 'config': str(config), 'arguments': arguments,
            'artifacts': {str(path): file_proof(path) for path in artifacts},
            'controls': {str(path): file_proof(path, limit=1024 * 1024) for path in controls},
            'tools': {name: trusted_program(name) for name in tools},
            'modules': module_manifest(Path('/lib/modules') / running, flavor=flavor),
            'packageMetadata': package_metadata_snapshot(flavor, running),
            'identity': runtime_identity(), 'cmdline': Path('/proc/cmdline').read_text().strip()}
    if os.uname().machine == 'aarch64':
        result['deviceTree'] = dtb_tree(flavor)
    return result

# Incus uses local UNIX only.
def local_incus(path, value=None, daemon=None):
    socket_path = Path('/var/lib/incus/unix.socket')
    protected(socket_path.parent, directory=True)
    info = socket_path.lstat()
    if not stat.S_ISSOCK(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o007:
        fail('HARDENING_KERNEL_INCUS_IDENTITY_UNKNOWN')
    if value is not None:
        current_request(value)
    class LocalConnection(http.client.HTTPConnection):
        def connect(self):
            self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            self.sock.settimeout(8)
            self.sock.connect(str(socket_path))
            credentials = self.sock.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize('3i'))
            pid, uid, _ = struct.unpack('3i', credentials)
            current = socket_path.lstat()
            if uid != 0 or (current.st_dev, current.st_ino) != (info.st_dev, info.st_ino):
                fail('HARDENING_KERNEL_INCUS_IDENTITY_UNKNOWN')
            if daemon is not None:
                verify_incus_peer(pid, daemon)
    client = LocalConnection('localhost', timeout=8)
    try:
        client.request('GET', path)
        response = client.getresponse()
        body = response.read(1024 * 1024 + 1)
        if response.status != 200 or len(body) > 1024 * 1024:
            fail('HARDENING_KERNEL_INCUS_UNREADY')
        decoded = strict_json(body)
        if not isinstance(decoded, dict) or decoded.get('type') != 'sync' or decoded.get('status_code') != 200:
            fail('HARDENING_KERNEL_INCUS_UNREADY')
        if value is not None:
            current_request(value)
        return decoded.get('metadata')
    finally:
        client.close()


def empty_remote(value=None, daemon=None):
    inventory = local_incus('/1.0/instances?recursion=1&all-projects=true', value, daemon)
    if not isinstance(inventory, list) or inventory:
        fail('HARDENING_KERNEL_HOST_OCCUPIED')
    operations = local_incus('/1.0/operations?recursion=1&all-projects=true', value, daemon)
    if not isinstance(operations, dict) or any(not isinstance(group, list) or any(not isinstance(row, dict) or
            not isinstance(row.get('status'), str) or row['status'] not in {'Success', 'Failure', 'Cancelled'} for row in group) for group in operations.values()):
        fail('HARDENING_KERNEL_HOST_BUSY')


def resources(required=256 * 1024 * 1024, boot_required=32 * 1024 * 1024):
    for path in ['/', '/boot', str(ROOT)]:
        space = os.statvfs(path)
        if space.f_flag & os.ST_RDONLY:
            fail('HARDENING_FILESYSTEM_READONLY')
        if space.f_bavail * space.f_frsize < (boot_required if path == '/boot' else required) or space.f_favail < 1024:
            fail('HARDENING_DISK_LOW')
    memory = re.search(r'^MemAvailable:\s+(\d+) kB$', Path('/proc/meminfo').read_text(), re.M)
    if not memory or int(memory[1]) < 128 * 1024:
        fail('HARDENING_MEMORY_LOW')
    for path in Path('/proc').iterdir():
        if not path.name.isdigit():
            continue
        try:
            name = (path / 'comm').read_text().strip()
        except OSError:
            continue
        if name in {'apk', 'apt', 'apt-get', 'dpkg', 'rpm', 'dnf'}:
            fail('HARDENING_PACKAGE_BUSY')


def installation_changes(output, before, flavor, expected=None, reinstall=False):
    text = output.decode() if isinstance(output, bytes) else output
    if re.search(r'\b(?:Installing|Removing|Purging|Downgrading)\b', text):
        fail('HARDENING_KERNEL_PACKAGE_PLAN_CHANGED')
    pattern = r'(Upgrading|Reinstalling) ([a-zA-Z0-9+_.-]+) \(([0-9][a-zA-Z0-9+_.~-]*)(?: -> ([0-9][a-zA-Z0-9+_.~-]*))?\)'
    changes = re.findall(pattern, text)
    if len(changes) != 1 or text.count('Upgrading ') + text.count('Reinstalling ') != 1:
        fail('HARDENING_KERNEL_PACKAGE_PLAN_CHANGED')
    action, name, old, new = changes[0]
    if name != flavor or name not in before:
        fail('HARDENING_KERNEL_PACKAGE_PLAN_CHANGED')
    if reinstall:
        if action != 'Reinstalling' or old != expected or new or before[name] != expected:
            fail('HARDENING_KERNEL_PACKAGE_PLAN_CHANGED')
        return expected
    if action != 'Upgrading' or old != before[name] or not same_series(old, new) or expected is not None and new != expected:
        fail('HARDENING_KERNEL_PACKAGE_PLAN_CHANGED')
    return new


def cache_manifest(path):
    protected(path, directory=True, private=True)
    files = sorted(path.iterdir())
    if not 2 <= len(files) <= 32:
        fail('HARDENING_KERNEL_CACHE_UNKNOWN')
    return {entry.name: file_proof(entry, private=True) for entry in files}


def kernel_payload(path,flavor,version):
  """Bound legacy payload bytes after native APK signature verification; reject unknown ADB."""
  initial=file_proof(path,private=True,limit=256*1024*1024)
  expected_release=version_release(version,flavor);arch=os.uname().machine
  dtbs=dtb_root(flavor)[1:]
  metadata_names=kernel_metadata_paths(flavor,expected_release)
  release_text=(expected_release+'\n').encode()
  result,metadata,signed,total,count={},None,False,0,0
  # Bound tar streaming.
  with os.fdopen(os.open(path,os.O_RDONLY|os.O_NOFOLLOW),'rb')as source:
   if source.read(2)!=b'\x1f\x8b':
    fail('HARDENING_KERNEL_PACKAGE_FORMAT_UNSUPPORTED')
   source.seek(0)
   with gzip.GzipFile(fileobj=source)as decoder,tarfile.open(fileobj=decoder,mode='r|',ignore_zeros=True,bufsize=10*1024)as archive:
    for entry in archive:
      total+=entry.size
      count+=1
      if total>MAX_TREE_BYTES or count>MAX_TREE_FILES:
        fail('HARDENING_KERNEL_DISK_LOW')
      name=entry.name.removeprefix('./').rstrip('/')
      if not name or name.startswith('/')or any(part in{'','.','..'}for part in name.split('/')):
        fail('HARDENING_KERNEL_PACKAGE_FORMAT_UNSUPPORTED')
      if name.startswith('.SIGN.'):
        if not entry.isfile()or signed or entry.size>16384:
          fail('HARDENING_KERNEL_PACKAGE_FORMAT_UNSUPPORTED')
        signed=True
        continue
      if name=='.PKGINFO':
        if not entry.isfile()or metadata is not None or entry.size>65536:
          fail('HARDENING_KERNEL_PACKAGE_FORMAT_UNSUPPORTED')
        metadata=archive.extractfile(entry).read().decode()
        continue
      if name.startswith('.'):
        if name not in{'.pre-install','.post-install','.pre-upgrade','.post-upgrade','.trigger'}or not entry.isfile()or entry.size>65536:
          fail('HARDENING_KERNEL_PACKAGE_FORMAT_UNSUPPORTED')
        continue
      if entry.isdir():
        if name==dtbs or name.startswith(dtbs+'/'):
          if arch!='aarch64' or entry.uid!=0 or entry.gid!=0 or entry.mode!=0o755 or \
              entry.size!=0 or entry.name.removeprefix('./')not in{name,name+'/'}or '/'+name in result:
            fail('HARDENING_KERNEL_PACKAGE_FORMAT_UNSUPPORTED')
          result['/'+name]={'directory':True,'mode':entry.mode}
          continue
        if entry.uid!=0 or entry.gid!=0 or entry.mode&0o022 or name not in{'boot','lib','lib/modules','lib/modules/'+expected_release,
            'usr','usr/share','usr/share/kernel','usr/share/kernel/'+flavor[6:]}and \
            not name.startswith('lib/modules/'+expected_release+'/'):
          fail('HARDENING_KERNEL_PACKAGE_FORMAT_UNSUPPORTED')
        continue
      if entry.issym():
        alias='lib/modules/'+expected_release+'/vmlinuz'
        proof=module_alias_metadata(flavor)
        if name!=alias or entry.name.removeprefix('./')!=alias or entry.linkname!=proof['target']or \
            entry.uid!=0 or entry.gid!=0 or entry.mode!=0o777 or entry.size!=0 or '/'+name in result:
          fail('HARDENING_KERNEL_PACKAGE_FORMAT_UNSUPPORTED')
        result['/'+name]=proof
        continue
      if not entry.isfile()or entry.uid!=0 or entry.gid!=0 or entry.mode&0o022 or entry.size>64*1024*1024:
        fail('HARDENING_KERNEL_PACKAGE_FORMAT_UNSUPPORTED')
      permitted=name in{'boot/vmlinuz-'+flavor[6:],'boot/config-'+flavor[6:],'boot/System.map-'+flavor[6:]}or \
        '/'+name in metadata_names.values()or \
        name.startswith('lib/modules/'+expected_release+'/')or \
        arch=='aarch64' and name.startswith(dtbs+'/')and name.endswith('.dtb')and entry.mode==0o644
      if not permitted or '/'+name in result:
        fail('HARDENING_KERNEL_PACKAGE_FORMAT_UNSUPPORTED')
      if '/'+name in metadata_names.values()and entry.mode>0o777:
        fail('HARDENING_KERNEL_PACKAGE_FORMAT_UNSUPPORTED')
      if '/'+name==metadata_names['release']and entry.size!=len(release_text):
        fail('HARDENING_KERNEL_PACKAGE_FORMAT_UNSUPPORTED')
      stream=archive.extractfile(entry)
      hasher=hashlib.sha256()
      release_body=bytearray()
      while True:
        chunk=stream.read(64*1024)
        if not chunk:
          break
        hasher.update(chunk)
        if '/'+name==metadata_names['release']:
          release_body.extend(chunk)
      if '/'+name==metadata_names['release']and bytes(release_body)!=release_text:
        fail('HARDENING_KERNEL_PACKAGE_FORMAT_UNSUPPORTED')
      result['/'+name]={'sha256':hasher.hexdigest(),'size':entry.size,'mode':entry.mode,'uid':0,'gid':0}
  expected_dtb_tree({'plan':{'flavor':flavor},'baseline':{'deviceTree':None},'payload':result})
  if file_proof(path,private=True)!=initial:
    fail('HARDENING_KERNEL_CACHE_CHANGED')
  if not signed or metadata is None or '/boot/vmlinuz-'+flavor[6:]not in result or \
      not any(path.endswith(('.ko','.ko.gz','.ko.xz','.ko.zst'))for path in result):
    fail('HARDENING_KERNEL_PACKAGE_FORMAT_UNSUPPORTED')
  for field,expected in{'pkgname':flavor,'pkgver':version,'arch':arch}.items():
    if re.findall(r'^[ \t]*'+field+r'[ \t]*=[ \t]*([^\r\n]*)$',metadata,re.M)!=[expected]:
      fail('HARDENING_KERNEL_PACKAGE_FORMAT_UNSUPPORTED')
  return result


def installed_payload_proof(path, proof, flavor, release):
    if isinstance(proof, dict) and proof.get('directory') is True:
        if path != dtb_root(flavor) and not path.startswith(dtb_root(flavor) + '/'):
            fail('HARDENING_KERNEL_PACKAGE_PAYLOAD_INCOMPLETE')
        info = protected(Path(path), directory=True)
        if info.st_gid != 0:
            fail('HARDENING_KERNEL_UNTRUSTED_PATH')
        return {'directory': True, 'mode': stat.S_IMODE(info.st_mode)}
    if isinstance(proof, dict) and proof.get('symlink') is True:
        if path != '/lib/modules/' + release + '/vmlinuz':
            fail('HARDENING_KERNEL_PACKAGE_PAYLOAD_INCOMPLETE')
        valid_module_alias(proof, flavor)
        return module_alias_proof(Path(path), flavor)
    return file_proof(Path(path))


def private_cache_permissions(path, *, receipts=None):
    parent = cache_stat(path, True)
    entries = list(path.iterdir())
    if receipts is not None and (type(receipts) is not dict or receipts.get('') != parent or {entry.name for entry in entries} != set(receipts) - {''}): fail(CACHE_CHANGED)
    for entry in entries:
        if receipts is not None:
            record = receipts[entry.name]
            if type(record) is not tuple or len(record) != 2 or type(record[1]) is not tuple or len(record[1]) != 9 or any(type(field) is not int for field in record[1]): fail(CACHE_CHANGED)
            valid_proof(record[0])
            if record[0]['mode'] != 0o600 or record[0]['uid'] != 0 or record[0]['gid'] != 0: fail(CACHE_CHANGED)
        proof = file_proof(entry) if receipts is None else record[0]
        if not re.fullmatch(r'(?:APKINDEX\.[a-f0-9]+\.tar\.gz|(?:[a-zA-Z0-9_.-]+\.)?adb|linux-(?:virt|lts)-[0-9][a-zA-Z0-9+_.~-]*\.apk)', entry.name):
            fail('HARDENING_KERNEL_CACHE_UNKNOWN')
        fd = os.open(entry, os.O_RDONLY | os.O_NOFOLLOW)
        try:
            if receipts is None:
                if file_proof(entry) != proof: fail('HARDENING_KERNEL_CACHE_CHANGED')
                os.fchmod(fd, 0o600)
                os.fsync(fd)
            elif cache_stat(entry) != record[1] or module_alias_identity(os.fstat(fd)) != record[1]: fail(CACHE_CHANGED)
        finally:
            os.close(fd)
    if receipts is None: sync_directory(path)
    elif cache_stat(path, True) != parent or {entry.name for entry in path.iterdir()} != set(receipts) - {''}: fail(CACHE_CHANGED)


def package_base(directory):
    return [trusted_program('apk')['path'], '--cache-dir', str(directory / 'cache'), '--repositories-file', str(directory / 'repositories'),
            '--timeout', '8']


def kernel_cache_locator(index_paths, flavor, version, architecture):
    # Index auth locates cache; APK trust still required.
    found = []
    for path in index_paths:
        before = file_proof(path, private=True, limit=16 * 1024 * 1024)
        payload, signed, expanded = None, False, 0
        try:
            with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW), 'rb') as stream:
                with gzip.GzipFile(fileobj=stream) as decoder, tarfile.open(
                        fileobj=decoder, mode='r|', ignore_zeros=True) as archive:
                    for number, member in enumerate(archive, 1):
                        expanded += member.size
                        if number > 64 or expanded > 16 * 1024 * 1024:
                            fail('HARDENING_KERNEL_CACHE_UNKNOWN')
                        name = member.name.removeprefix('./')
                        if name.startswith('.SIGN.'):
                            if signed or not member.isfile() or member.size > 16384:
                                fail('HARDENING_KERNEL_CACHE_UNKNOWN')
                            signed = True
                        elif name == 'APKINDEX':
                            if payload is not None or not member.isfile() or member.size > 16 * 1024 * 1024:
                                fail('HARDENING_KERNEL_CACHE_UNKNOWN')
                            payload = archive.extractfile(member).read().decode('utf-8')
                        elif name != 'DESCRIPTION' or not member.isfile() or member.size > 65536:
                            fail('HARDENING_KERNEL_CACHE_UNKNOWN')
        except (OSError, EOFError, tarfile.TarError, UnicodeError):
            fail('HARDENING_KERNEL_PACKAGE_FORMAT_UNSUPPORTED')
        if file_proof(path, private=True, limit=16 * 1024 * 1024) != before or not signed or payload is None:
            fail('HARDENING_KERNEL_CACHE_CHANGED')
        for block in payload.split('\n\n'):
            values = {}
            for line in block.splitlines():
                if len(line) >= 2 and line[:2] in {'P:', 'V:', 'A:', 'C:', 'S:'}:
                    key = line[0]
                    if key in values:
                        fail('HARDENING_KERNEL_PACKAGE_PLAN_CHANGED')
                    values[key] = line[2:]
            if all(values.get(key) == wanted for key, wanted in
                   [('P', flavor), ('V', version), ('A', architecture)]):
                checksum, size = values.get('C', ''), values.get('S', '')
                if not checksum.startswith('Q1') or not re.fullmatch(r'[1-9][0-9]{0,8}', size):
                    fail('HARDENING_KERNEL_PACKAGE_FORMAT_UNSUPPORTED')
                try:
                    raw = base64.b64decode(checksum[2:], validate=True)
                except ValueError:
                    fail('HARDENING_KERNEL_PACKAGE_FORMAT_UNSUPPORTED')
                if len(raw) != 20 or int(size) > 256 * 1024 * 1024:
                    fail('HARDENING_KERNEL_PACKAGE_FORMAT_UNSUPPORTED')
                found.append((flavor + '-' + version + '.' + raw.hex()[:8] + '.apk', int(size)))
    if len(found) != 1:
        fail('HARDENING_KERNEL_PACKAGE_PLAN_CHANGED')
    return found[0]


def kernel_cache_space(size, index_bytes, canonical_ready=False, replica_ready=False):
    return 64 * 1024 * 1024 + (3 + int(not canonical_ready) + int(not replica_ready)) * size + 2 * index_bytes


def preserve_kernel_cache_file(path, value):
    proof = file_proof(path, private=True, limit=256 * 1024 * 1024)
    evidence = ROOT / 'kernel-cache-evidence'
    evidence.mkdir(mode=0o700, exist_ok=True)
    protected(evidence, directory=True, private=True)
    target = evidence / (path.name + '-' + proof['sha256'] + '-' + str(int(time.time() * 1000)))
    if target.exists() or target.is_symlink() or file_proof(path, private=True) != proof:
        fail('HARDENING_KERNEL_CACHE_CHANGED')
    current_request(value)
    os.rename(path, target)
    sync_directory(path.parent)
    sync_directory(evidence)

def kernel_cache_replica(archive,native,value,*,fresh=False):
  if type(fresh)is not bool:fail(CACHE_CHANGED)
  wanted=file_proof(archive,private=True,limit=256*1024*1024)
  if journal_present(native)and file_proof(native,private=True)==wanted:
    return
  directory=ROOT/('kernel-cache-copy-'+wanted['sha256'])
  created=False
  if fresh:
    try:directory.mkdir(mode=0o700);created=True
    except FileExistsError:pass
  else:directory.mkdir(mode=0o700,exist_ok=True)
  protected(directory,directory=True,private=True)
  staged=directory/native.name
  scratch=directory/('.kernel-copy-'+native.name)
  if{path.name for path in directory.iterdir()}-{staged.name,scratch.name}:
    fail('HARDENING_KERNEL_CACHE_UNKNOWN')
  if journal_present(staged)and file_proof(staged,private=True)!=wanted:
    preserve_kernel_cache_file(staged,value)
  fd=None;receipts={'':cache_stat(directory,True)}if fresh and created and(wanted['mode'],wanted['uid'],wanted['gid'])==(0o600,0,0)else None
  try:
    try:
      fd=copy_checked(archive,staged,wanted,receipts=receipts,keep=True)if receipts is not None else copy_checked(archive,staged,wanted)
    except ValueError as error:
      if str(error)!='HARDENING_KERNEL_COPY_CHANGED' or not journal_present(scratch):raise
      preserve_kernel_cache_file(scratch,value);copy_checked(archive,staged,wanted)
    if file_proof(archive,private=True)!=wanted or fd is None and file_proof(staged,private=True)!=wanted:fail(CACHE_CHANGED)
    if fd is not None:
      private_cache_permissions(directory,receipts=receipts)
      before=module_alias_identity(os.fstat(fd))
      if before!=receipts[staged.name][1]:fail(CACHE_CHANGED)
    if journal_present(native):preserve_kernel_cache_file(native,value)
    current_request(value)
    os.replace(staged,native);sync_directory(directory);sync_directory(native.parent)
    if fd is None:
      if file_proof(native,private=True)!=wanted:fail(CACHE_CHANGED)
    elif module_alias_identity(os.fstat(fd))[:8]!=before[:8]or cache_stat(native)!=module_alias_identity(os.fstat(fd)):fail(CACHE_CHANGED)
    directory.rmdir();sync_directory(ROOT)
  finally:
    if fd is not None:
      error=sys.exception()
      try:os.close(fd)
      except OSError:
        if error is None:raise
def signed_policy_candidate(output, flavor, branch, architecture, installed):
    lines = output.decode().splitlines() if isinstance(output, bytes) else output.splitlines()
    if not lines or lines[0] != flavor + ' policy:' or len(lines) > 128:
        fail('HARDENING_KERNEL_PACKAGE_POLICY_UNKNOWN')
    rows, version = {}, None
    for line in lines[1:]:
        match = re.fullmatch(r'  ([0-9.]+-r[0-9]+):', line)
        if match:
            if not VERSION.fullmatch(match[1]) or match[1] in rows:
                fail('HARDENING_KERNEL_PACKAGE_POLICY_UNKNOWN')
            version = match[1]; rows[version] = []
            continue
        source = re.fullmatch(r'    (\S+)', line)
        if source is None or version is None:
            fail('HARDENING_KERNEL_PACKAGE_POLICY_UNKNOWN')
        address = source[1]
        if address not in {'lib/apk/db/installed', '/lib/apk/db/installed'} and not re.fullmatch(
                r'https://dl-cdn\.alpinelinux\.org/alpine/v' + re.escape(branch) + r'/(?:main|community)(?:/' + re.escape(architecture) + r'(?:/APKINDEX\.tar\.gz)?)?', address):
            fail('HARDENING_KERNEL_PACKAGE_SOURCE_UNKNOWN')
        rows[version].append(address)
    candidates = [version for version, sources in rows.items() if any(source.startswith('https://') for source in sources)]
    series = VERSION.fullmatch(installed).groups()[:2]
    compatible = [version for version in candidates if VERSION.fullmatch(version).groups()[:2] == series]
    if not compatible:
        fail('HARDENING_KERNEL_SERIES_CHANGE_REQUIRED')
    candidate = max(compatible, key=lambda item: tuple(map(int, VERSION.fullmatch(item).groups())))
    if candidate != installed and not same_series(installed, candidate):
        fail('HARDENING_KERNEL_PACKAGE_DOWNGRADE_REFUSED')
    return candidate
def signed_planning_cache(value, directory, branch, flavor, expected, base, *, verify_payload=True, receipts=None, source_only=False):
    if type(verify_payload) is not bool or type(source_only) is not bool or source_only and (verify_payload or receipts is None): fail('HARDENING_KERNEL_PACKAGE_PLAN_CHANGED')
    if receipts is not None and (verify_payload is not False or type(receipts) is not dict or set(receipts) != {''} or receipts[''] != cache_stat(directory / 'cache', True) or any((directory / 'cache').iterdir())): fail(CACHE_CHANGED)
    shared = ROOT / ('kernel-planning-cache-' + branch + '-' + flavor + '-' + value['architecture'])
    shared.mkdir(mode=0o700, exist_ok=True)
    protected(shared, directory=True, private=True)
    args = list(base)
    args[args.index('--cache-dir') + 1] = str(shared)
    command([*args, 'update'], timeout=10, value=value)
    private_cache_permissions(shared)
    policy = command([*args, 'policy', flavor], timeout=8, value=value)
    selected = signed_policy_candidate(policy, flavor, branch, value['architecture'], expected[flavor])
    output = command([*args, '--no-scripts', '--no-commit-hooks', '--simulate', 'upgrade', flavor], timeout=8, value=value)
    text = output.decode()
    if not re.search(r'\b(?:Installing|Upgrading|Downgrading|Removing|Purging|Reinstalling)\b', text):
        if selected != expected[flavor]:
            fail('HARDENING_KERNEL_WORLD_CONSTRAINT')
        return None
    candidate = installation_changes(text, expected, flavor)
    if candidate != selected:
        fail('HARDENING_KERNEL_PACKAGE_PLAN_CHANGED')
    index_files = [path for path in shared.iterdir() if path.name.endswith(('.tar.gz', '.adb'))]
    if not 1 <= len(index_files) <= 8:
        fail('HARDENING_KERNEL_CACHE_UNKNOWN')
    if any(path.name.endswith('.adb') for path in index_files):
        fail('HARDENING_KERNEL_PACKAGE_FORMAT_UNSUPPORTED')
    native_name, package_size = kernel_cache_locator(index_files, flavor, candidate, value['architecture'])
    index_bytes = sum(file_proof(path, private=True)['size'] for path in index_files)
    archive = shared / (flavor + '-' + candidate + '.apk')
    native = shared / native_name
    verified=False; sources={}
    if journal_present(archive):
        before = file_proof(archive, private=True, limit=256 * 1024 * 1024)
        try:
            command([trusted_program('apk')['path'], '--no-network', 'verify', str(archive)], timeout=8, value=value)
        except ValueError as error:
            if str(error) != 'HARDENING_KERNEL_PREPARE_FAILED':
                raise
            rejected = ROOT / 'kernel-cache-evidence'
            rejected.mkdir(mode=0o700, exist_ok=True)
            protected(rejected, directory=True, private=True)
            target = rejected / (archive.name + '-' + before['sha256'] + '-' + str(int(time.time() * 1000)))
            if target.exists() or target.is_symlink() or file_proof(archive, private=True) != before:
                fail('HARDENING_KERNEL_CACHE_CHANGED')
            current_request(value)
            os.rename(archive, target)
            sync_directory(shared)
            sync_directory(rejected)
        else:
            # Keep their cache; never quarantine/retry them.
            if verify_payload: kernel_payload(archive, flavor, candidate)
            verified = True
    if not verified:
        resources(kernel_cache_space(package_size, index_bytes), 16 * 1024 * 1024)
        fetch = [*args, 'fetch', '--output', str(shared), flavor]; command(FETCH(fetch, branch, candidate, policy, value) if FETCH else fetch, timeout=10, value=value)
        private_cache_permissions(shared)
        if not journal_present(archive):
            fail('HARDENING_KERNEL_PACKAGE_PLAN_CHANGED')
        command([trusted_program('apk')['path'], '--no-network', 'verify', str(archive)], timeout=8, value=value)
        if verify_payload: kernel_payload(archive, flavor, candidate)
    canonical = file_proof(archive, private=True, limit=256 * 1024 * 1024)
    if canonical['size'] != package_size: fail('HARDENING_KERNEL_PACKAGE_PLAN_CHANGED')
    replica_ready = journal_present(native) and file_proof(native, private=True) == canonical
    resources(kernel_cache_space(package_size, index_bytes, True, replica_ready), 16 * 1024 * 1024)
    kernel_cache_replica(archive, native, value, fresh=receipts is not None)
    if kernel_cache_locator(index_files, flavor, candidate, value['architecture']) != (native_name, package_size):
        fail('HARDENING_KERNEL_PACKAGE_PLAN_CHANGED')
    for source in [*index_files, archive, native]:
        proof = canonical if source in (archive, native) else file_proof(source, private=True)
        if source_only: sources[source.name] = proof
        else: copy_checked(source, directory / 'cache' / source.name, proof, **({} if receipts is None else {'receipts': receipts}))
    return (candidate,native_name,package_size,sources) if source_only else candidate
def fixed_context(context):
    return {path: proof for path, proof in context.items() if path != '/lib/apk/db/installed'}
def simulate_original(transaction, directory, value, current, reinstall=False):
    base = [*package_base(directory), '--no-scripts', '--no-commit-hooks']
    expected = transaction['plan']['candidateVersion']
    flavor = transaction['plan']['flavor']
    atoms = [flavor]
    args = [*base, '--no-network', '--simulate', 'fix', '--reinstall', *atoms] if reinstall else [*base, '--no-network', '--simulate', 'upgrade', *atoms]
    output = command(args, timeout=8, value=value)
    installation_changes(output, current, flavor, expected, reinstall)
def plan_public(transaction):
    return transaction['plan']
def source_transaction(value, directory, previous=None):
    """Signed planning; fully parse only the copied transaction archive below."""
    current_request(value)
    branch_match = re.fullmatch(r'(3\.(?:22|23|24))\.[0-9]+(?:_alpha[0-9]+)?\n?', read(Path('/etc/alpine-release'), limit=64).decode())
    if not branch_match:
        fail('HARDENING_KERNEL_BRANCH_UNSUPPORTED')
    branch = branch_match[1]
    context = package_context()
    before = installed_packages(value)
    flavors = [name for name in ['linux-virt', 'linux-lts'] if name in before]
    if len(flavors) != 1:
        fail('HARDENING_KERNEL_FLAVOR_AMBIGUOUS')
    flavor, running = flavors[0], os.uname().release
    if not VERSION.fullmatch(before[flavor]) or not RELEASE.fullmatch(running) or release_version(running, flavor) is None:
        fail('HARDENING_KERNEL_VERSION_UNSUPPORTED')
    baseline = boot_baseline(flavor, running)
    source = official_repositories(branch)
    directory.mkdir(mode=0o700, exist_ok=False)
    atomic(directory / 'planning.json', encoded({'version': 1, 'identity': identity_fields(value), 'phase': 'source-only'}))
    cache = directory / 'cache'
    cache.mkdir(mode=0o700)
    receipts = {'': cache_stat(cache, True)}
    atomic(directory / 'repositories', source)
    base = package_base(directory)
    reactivation = running != version_release(before[flavor], flavor)
    if reactivation:
        if previous is None or previous['phase'] != 'rolled-back' or previous['identity']['nodeId'] != value['nodeId'] or \
                previous['identity']['identityHash'] != value['identityHash'] or previous['identity']['architecture'] != value['architecture'] or \
                previous['plan']['flavor'] != flavor or previous['plan']['candidateVersion'] != before[flavor] or \
                previous['plan']['runningRelease'] != running or not same_series(release_version(running, flavor), before[flavor]):
            fail('HARDENING_KERNEL_RUNNING_PACKAGE_MISMATCH')
        old_transaction = previous['transaction']
        verify_rollback_files(previous, strict=False)
        if before[flavor] != old_transaction['expectedInstalled'][flavor]:
            fail('HARDENING_KERNEL_PACKAGE_PLAN_CHANGED')
        old_directory = run_directory(previous)
        if cache_manifest(old_directory / 'cache') != old_transaction['cache'] or read(old_directory / 'repositories', private=True) != source:
            fail('HARDENING_KERNEL_CACHE_CHANGED')
        for name, proof in old_transaction['cache'].items():
            copy_checked(old_directory / 'cache' / name, cache / name, proof)
        expected = before[flavor]
    else:
        expected=SOURCE_PLANNER(value,directory,branch,flavor,before,base,context,baseline,source,receipts) if SOURCE_PLANNER else signed_planning_cache(value,directory,branch,flavor,before,base,verify_payload=False,receipts=receipts)
        if expected is None:
            if package_context() != context or installed_packages(value) != before:
                fail('HARDENING_KERNEL_SOURCE_CHANGED')
            return {'status': 'up-to-date', 'branch': branch, 'flavor': flavor, 'bootloader': baseline['bootloader'],
                    'runningRelease': running, 'installedVersion': before[flavor], 'candidateVersion': None,
                    'candidateRelease': None, 'planHash': None, 'reason': None}, None
    private_cache_permissions(cache, **({} if reactivation else {'receipts': receipts}))
    archive = cache / (flavor + '-' + expected + '.apk')
    command([trusted_program('apk')['path'], '--no-network', 'verify', str(archive)], timeout=8, value=value)
    payload = kernel_payload(archive, flavor, expected)
    if not reactivation:
        private_cache_permissions(cache, receipts=receipts)
        if not 2 <= len(receipts)-1 <= 32: fail('HARDENING_KERNEL_CACHE_UNKNOWN')
    transaction = {'plan': {'status': 'available', 'branch': branch, 'flavor': flavor, 'bootloader': baseline['bootloader'],
                           'runningRelease': running, 'installedVersion': before[flavor], 'candidateVersion': expected,
                           'candidateRelease': version_release(expected, flavor), 'planHash': None, 'reason': None},
                   'context': context, 'installed': before, 'expectedInstalled': {**before, flavor: expected},
                   'baseline': baseline, 'cache': cache_manifest(cache) if reactivation else {name: dict(row[0]) for name, row in receipts.items() if name}, 'payload': payload, 'reactivation': reactivation,
                   'staging': None, 'candidateArtifacts': None, 'candidateModules': None}
    expected_dtb_tree(transaction)
    simulate_original(transaction, directory, value, before, reinstall=reactivation)
    simulate_original(transaction, directory, value, before, reinstall=reactivation)
    if installed_packages(value) != before or package_context() != context or boot_baseline(flavor, running) != baseline or cache_manifest(cache) != transaction['cache']:
        fail('HARDENING_KERNEL_SOURCE_CHANGED')
    if not reactivation: private_cache_permissions(cache, receipts=receipts)
    transaction['plan']['planHash'] = digest(encoded({key: field for key, field in transaction.items() if key not in {'staging', 'candidateArtifacts', 'candidateModules'}}))
    current_request(value)
    return transaction['plan'], transaction


def cleanup_inspection(directory):
    if not directory.exists():
        return
    if directory.parent != ROOT or not re.fullmatch(r'kernel-inspect-' + UUID.pattern, directory.name):
        fail('HARDENING_KERNEL_UNTRUSTED_PATH')
    protected(directory, directory=True, private=True)
    entries = list(directory.iterdir())
    if {entry.name for entry in entries} - {'repositories', 'cache', 'planning.json'}:
        fail('HARDENING_KERNEL_UNTRUSTED_PATH')
    for entry in entries:
        if entry.name == 'cache':
            protected(entry, directory=True, private=True)
            for child in entry.iterdir():
                protected(child)
                child.unlink()
            entry.rmdir()
        else:
            protected(entry)
            entry.unlink()
    directory.rmdir()
    sync_directory(ROOT)


def identity_fields(value):
    return {key: value[key] for key in ['nodeId', 'requestId', 'identityHash', 'bootId', 'recipe', 'architecture', 'expectedPlanHash']}


def run_directory(state):
    request_id = state['identity']['requestId']
    if not isinstance(request_id, str) or not UUID.fullmatch(request_id):
        fail()
    return ROOT / ('kernel-' + request_id)


def valid_proof(proof):
    exact_object(proof, {'sha256', 'size', 'mode', 'uid', 'gid'})
    if not isinstance(proof['sha256'], str) or not HASH.fullmatch(proof['sha256']) or \
            any(type(proof[key]) is not int for key in ['size', 'mode', 'uid', 'gid']) or \
            not 0 <= proof['size'] <= MAX_TREE_BYTES or proof['uid'] != 0 or proof['gid'] < 0 or not 0 <= proof['mode'] <= 0o777 or proof['mode'] & 0o022:
        fail()


def signed_output_metadata(transaction):
    candidates, modules, baseline = transaction['candidateArtifacts'], transaction['candidateModules'], transaction['baseline']
    expected_dtb_tree(transaction)
    if candidates is None or modules is None:
        return
    if candidates[baseline['config']] != baseline['artifacts'][baseline['config']]:
        fail('HARDENING_KERNEL_BOOT_ARGUMENTS_CHANGED')
    prefix = '/lib/modules/' + transaction['plan']['candidateRelease'] + '/'
    signed = {}
    for path, proof in transaction['payload'].items():
        if path == dtb_root(transaction['plan']['flavor']) or path.startswith(dtb_root(transaction['plan']['flavor']) + '/'):
            continue
        elif path in kernel_metadata_paths(transaction['plan']['flavor'], transaction['plan']['candidateRelease']).values():
            validate_metadata_payload(path, proof, transaction['plan'])
        elif path.startswith('/boot/'):
            before = baseline['artifacts'].get(path)
            if before is None or candidates.get(path) != {**proof, 'mode': before['mode'], 'gid': before['gid']}:
                fail('HARDENING_KERNEL_PACKAGE_PAYLOAD_INCOMPLETE')
        elif path.startswith(prefix):
            signed[path[len(prefix):]] = proof
        else:
            fail('HARDENING_KERNEL_PACKAGE_FORMAT_UNSUPPORTED')
    generated = {'modules.alias', 'modules.alias.bin', 'modules.builtin', 'modules.builtin.alias.bin', 'modules.builtin.bin',
                 'modules.builtin.modinfo', 'modules.dep', 'modules.dep.bin', 'modules.devname', 'modules.order',
                 'modules.softdep', 'modules.symbols', 'modules.symbols.bin', 'modules.weakdep'}
    for path, proof in signed.items():
        if modules.get(path) != proof:
            fail('HARDENING_KERNEL_PACKAGE_PAYLOAD_INCOMPLETE')
    for path, proof in modules.items():
        if proof.get('directory') is not True and path not in signed and path not in generated:
            fail('HARDENING_KERNEL_MODULES_UNKNOWN')


def validate_journal(state):
    exact_object(state, {'version', 'identity', 'phase', 'prepareHash', 'plan', 'transaction', 'reboot', 'rolledBackAt'})
    if type(state['version']) is not int or state['version'] != 1 or not isinstance(state['phase'], str) or state['phase'] not in PHASES or not isinstance(state['prepareHash'], str) or not HASH.fullmatch(state['prepareHash']):
        fail()
    saved = exact_object(state['identity'], {'nodeId', 'requestId', 'identityHash', 'bootId', 'recipe', 'architecture', 'expectedPlanHash'})
    request({**saved, 'action': 'status', 'prepareHash': state['prepareHash'], 'expiresAt': int(time.time() * 1000) + 59000, 'customers': []})
    transaction = exact_object(state['transaction'], {'plan', 'context', 'installed', 'expectedInstalled', 'baseline', 'cache', 'payload',
                                                       'reactivation', 'staging', 'candidateArtifacts', 'candidateModules'})
    plan = exact_object(state['plan'], {'status', 'branch', 'flavor', 'bootloader', 'runningRelease', 'installedVersion', 'candidateVersion', 'candidateRelease', 'planHash', 'reason'})
    if transaction['plan'] != plan or plan['status'] != 'available' or plan['branch'] not in {'3.22', '3.23', '3.24'} or \
            plan['flavor'] not in {'linux-virt', 'linux-lts'} or plan['bootloader'] not in {'grub', 'extlinux'} or plan['reason'] is not None or \
            plan['planHash'] != saved['expectedPlanHash'] or version_release(plan['candidateVersion'], plan['flavor']) != plan['candidateRelease'] or \
            type(transaction['reactivation']) is not bool:
        fail()
    original_hash_input = {key: field for key, field in transaction.items() if key not in {'staging', 'candidateArtifacts', 'candidateModules'}}
    original_hash_input['plan'] = {**plan, 'planHash': None}
    if digest(encoded(original_hash_input)) != plan['planHash']:
        fail('HARDENING_KERNEL_PLAN_CHANGED')
    before, expected = transaction['installed'], transaction['expectedInstalled']
    if not isinstance(before, dict) or not 1 <= len(before) <= 3000 or any(not re.fullmatch(r'[a-zA-Z0-9+_.-]+', key) or
            not isinstance(version, str) or not re.fullmatch(r'[0-9][a-zA-Z0-9+_.~-]*', version) for key, version in before.items()) or \
            before.get(plan['flavor']) != plan['installedVersion'] or expected != {**before, plan['flavor']: plan['candidateVersion']}:
        fail()
    if transaction['reactivation']:
        if plan['installedVersion'] != plan['candidateVersion'] or not same_series(release_version(plan['runningRelease'], plan['flavor']), plan['candidateVersion']):
            fail()
    elif plan['runningRelease'] != version_release(plan['installedVersion'], plan['flavor']) or not same_series(plan['installedVersion'], plan['candidateVersion']):
        fail()
    baseline = transaction['baseline']
    baseline_keys = {'bootloader', 'config', 'arguments', 'artifacts', 'controls', 'tools', 'modules', 'identity', 'cmdline'}
    if not isinstance(baseline, dict) or not baseline_keys <= set(baseline) or set(baseline) - baseline_keys - {'packageMetadata', 'deviceTree'}:
        fail()
    if 'deviceTree' in baseline:
        if saved['architecture'] != 'aarch64':
            fail()
        validate_dtb_tree(baseline['deviceTree'])
    expected_dtb_tree(transaction)
    if 'packageMetadata' in baseline:
        metadata = baseline['packageMetadata']
        if not isinstance(metadata, dict) or set(metadata) != set(kernel_metadata_paths(plan['flavor'], plan['runningRelease']).values()):
            fail()
        for proof in metadata.values():
            if proof is not None:
                valid_proof(proof)
                if proof['gid'] != 0:
                    fail()
    suffix = plan['flavor'][6:]
    config = '/boot/grub/grub.cfg' if plan['bootloader'] == 'grub' else '/boot/extlinux.conf'
    if baseline['bootloader'] != plan['bootloader'] or baseline['config'] != config or not isinstance(baseline['arguments'], list) or not isinstance(baseline['cmdline'], str) or len(baseline['cmdline']) > 65536:
        fail()
    mandatory = {config, '/boot/vmlinuz-' + suffix, '/boot/initramfs-' + suffix}
    if not isinstance(baseline['artifacts'], dict) or not mandatory <= set(baseline['artifacts']) or \
            set(baseline['artifacts']) - mandatory - {'/boot/config-' + suffix, '/boot/System.map-' + suffix}:
        fail()
    for mapping, module_payload in [(baseline['artifacts'], False), (baseline['controls'], False), (baseline['identity'], False),
            (transaction['context'], False), (transaction['payload'], True), (transaction['cache'], False)]:
        if not isinstance(mapping, dict) or not 1 <= len(mapping) <= MAX_TREE_FILES:
            fail()
        for path, proof in mapping.items():
            if not isinstance(path, str) or len(path) > 512 or '\x00' in path or '..' in Path(path).parts:
                fail()
            metadata_paths = kernel_metadata_paths(plan['flavor'], plan['candidateRelease'])
            if module_payload and path in metadata_paths.values():
                validate_metadata_payload(path, proof, plan)
            elif module_payload and (path == dtb_root(plan['flavor']) or path.startswith(dtb_root(plan['flavor']) + '/')):
                continue
            elif module_payload and isinstance(proof, dict) and proof.get('symlink') is True:
                if path != '/lib/modules/' + plan['candidateRelease'] + '/vmlinuz':
                    fail()
                valid_module_alias(proof, plan['flavor'])
            else:
                valid_proof(proof)
    if not isinstance(baseline['modules'], dict) or not 1 <= len(baseline['modules']) <= MAX_TREE_FILES:
        fail()
    for path, proof in baseline['modules'].items():
        if not isinstance(path, str) or not re.fullmatch(r'[a-zA-Z0-9_./+-]+', path) or path.startswith('/') or '..' in Path(path).parts:
            fail()
        if isinstance(proof, dict) and proof.get('directory') is True:
            exact_object(proof, {'directory', 'mode'})
            if type(proof['mode']) is not int or not 0 <= proof['mode'] <= 0o777 or proof['mode'] & 0o022:
                fail()
        elif isinstance(proof, dict) and proof.get('symlink') is True:
            if path != 'vmlinuz':
                fail()
            valid_module_alias(proof, plan['flavor'])
        else:
            valid_proof(proof)
    for name, tool in baseline['tools'].items():
        exact_object(tool, {'path', 'proof'})
        if name not in {'apk', 'depmod', 'mkinitfs', 'incus', 'rc-service', 'chronyc', 'reboot', 'grub-mkconfig', 'grub-script-check', 'update-extlinux'} or \
                not isinstance(tool['path'], str) or not tool['path'].startswith(('/bin/', '/sbin/', '/usr/bin/', '/usr/sbin/')):
            fail()
        valid_proof(tool['proof'])
    if transaction['staging'] is not None:
        exact_object(transaction['staging'], {'started'})
        if transaction['staging']['started'] is not True:
            fail()
    if transaction['candidateArtifacts'] is not None:
        if not isinstance(transaction['candidateArtifacts'], dict) or set(transaction['candidateArtifacts']) != set(baseline['artifacts']):
            fail()
        for proof in transaction['candidateArtifacts'].values():
            valid_proof(proof)
    if transaction['candidateModules'] is not None:
        if not isinstance(transaction['candidateModules'], dict) or not 1 <= len(transaction['candidateModules']) <= MAX_TREE_FILES:
            fail()
        for path, proof in transaction['candidateModules'].items():
            if not isinstance(path, str) or not re.fullmatch(r'[a-zA-Z0-9_./+-]+', path) or path.startswith('/') or '..' in Path(path).parts:
                fail()
            if isinstance(proof, dict) and proof.get('directory') is True:
                exact_object(proof, {'directory', 'mode'})
                if type(proof['mode']) is not int or not 0 <= proof['mode'] <= 0o777 or proof['mode'] & 0o022:
                    fail()
            elif isinstance(proof, dict) and proof.get('symlink') is True:
                if path != 'vmlinuz':
                    fail()
                valid_module_alias(proof, plan['flavor'])
            else:
                valid_proof(proof)
    if state['phase'] in {'boot-staged', 'prepared', 'reboot-intent', 'activated'} and (
            transaction['candidateArtifacts'] is None or transaction['candidateModules'] is None):
        fail()
    signed_output_metadata(transaction)
    if state['reboot'] is not None:
        exact_object(state['reboot'], {'issuedAt', 'originalBootId'})
        if type(state['reboot']['issuedAt']) is not int or state['reboot']['issuedAt'] <= 0 or state['reboot']['originalBootId'] != saved['bootId'] or state['phase'] not in {'reboot-intent', 'activated', 'rolled-back'}:
            fail()
    if state['phase'] in {'reboot-intent', 'activated'} and state['reboot'] is None or \
            state['phase'] in {'prepared', 'reboot-intent', 'activated'} and state['prepareHash'] == ZERO or \
            state['phase'] in {'prepared-artifacts', 'packages-installed', 'boot-staged'} and state['prepareHash'] != ZERO or \
            state['phase'] != 'rolled-back' and state['rolledBackAt'] is not None or \
            state['phase'] == 'activated' and transaction['staging'] is None or \
            state['phase'] == 'rolled-back' and (type(state['rolledBackAt']) is not int or state['rolledBackAt'] <= 0 or
                                                state['reboot'] is not None and state['prepareHash'] == ZERO):
        fail()
    return state


def assert_kernel_idle(value):
    """Under the original flock, check immutable terminal evidence, not today's customers/boot."""
    if not isinstance(value, dict) or not isinstance(value.get('nodeId'), str) or not UUID.fullmatch(value['nodeId']) or \
            not isinstance(value.get('identityHash'), str) or not HASH.fullmatch(value['identityHash']) or \
            not isinstance(value.get('architecture'), str) or value['architecture'] not in {'x86_64', 'aarch64'}:
        fail('HARDENING_KERNEL_OTHER_JOURNAL_UNKNOWN')
    path = ROOT / 'kernel-maintenance.json'
    if not journal_present(path):
        return
    try:
        state = validate_journal(strict_json(read(path, private=True, limit=MAX_JOURNAL_BYTES)))
    except (OSError, ValueError, TypeError, KeyError, AttributeError) as error:
        if re.fullmatch(r'HARDENING_[A-Z_]{1,90}', str(error)):
            raise
        fail('HARDENING_KERNEL_OTHER_JOURNAL_UNKNOWN')
    if any(state['identity'][key] != value[key] for key in ['nodeId', 'identityHash', 'architecture']):
        fail('HARDENING_KERNEL_OTHER_JOURNAL_UNKNOWN')
    if state['phase'] not in {'activated', 'rolled-back'}:
        fail('HARDENING_KERNEL_OTHER_MAINTENANCE')

    if state['prepareHash'] != ZERO and (not state['transaction']['candidateArtifacts'] or
                                        not state['transaction']['candidateModules'] or
                                        state['transaction']['staging'] is None or
                                        state['prepareHash'] != preparation_hash(state)):
        fail('HARDENING_KERNEL_JOURNAL_CONFLICT')


def assert_apparmor_idle(value):

    if callable(APPARMOR_JOURNAL_GUARD):
        APPARMOR_JOURNAL_GUARD(value)
    elif journal_present(ROOT / 'maintenance.json'):
        fail('HARDENING_KERNEL_OTHER_JOURNAL_UNKNOWN')


def receipt(value, state=None, plan=None):
    return {'version': 1, 'nodeId': value['nodeId'], 'requestId': value['requestId'], 'identityHash': value['identityHash'],
            'originalBootId': value['bootId'], 'bootId': boot(), 'architecture': value['architecture'], 'recipe': RECIPE,
            'prepareHash': ZERO if state is None else state['prepareHash'],
            'phase': 'inspected' if plan is not None else 'absent' if state is None else state['phase'],
            'plan': plan if plan is not None else None if state is None else state['plan']}


def check_fixed_baseline(transaction, include_boot=False):
    baseline = transaction['baseline']
    guard_dtb_record(transaction)
    if fixed_context(package_context()) != fixed_context(transaction['context']) or runtime_identity() != baseline['identity']:
        fail('HARDENING_IDENTITY_CHANGED')
    if {path: file_proof(Path(path), limit=1024 * 1024) for path in baseline['controls']} != baseline['controls'] or \
            {name: trusted_program(name) for name in baseline['tools']} != baseline['tools']:
        fail('HARDENING_KERNEL_CONFIGURATION_CHANGED')
    if Path('/proc/cmdline').read_text().strip() != baseline['cmdline']:
        fail('HARDENING_KERNEL_CONFIGURATION_CHANGED')
    if include_boot and {path: file_proof(Path(path)) for path in baseline['artifacts']} != baseline['artifacts']:
        fail('HARDENING_KERNEL_BOOT_FILES_CHANGED')
    if include_boot:
        verify_dtb_tree(transaction, before=True)


def check_original_cache(state, value):
    directory = run_directory(state)
    transaction = state['transaction']
    protected(directory, directory=True, private=True)
    if cache_manifest(directory / 'cache') != transaction['cache'] or read(directory / 'repositories', private=True) != official_repositories(state['plan']['branch']):
        fail('HARDENING_KERNEL_CACHE_CHANGED')
    archive = directory / 'cache' / (state['plan']['flavor'] + '-' + state['plan']['candidateVersion'] + '.apk')
    command([transaction['baseline']['tools']['apk']['path'], '--no-network', 'verify', str(archive)], timeout=8, value=value)
    if kernel_payload(archive, state['plan']['flavor'], state['plan']['candidateVersion']) != transaction['payload']:
        fail('HARDENING_KERNEL_CACHE_CHANGED')


def before_path(state, original):
    return run_directory(state) / 'before' / Path(original).name


def backup_proof(proof):
    return {**proof, 'mode': 0o600}


def save_before(state, value):
    transaction = state['transaction']
    baseline = transaction['baseline']
    directory = run_directory(state)
    metadata_required, boot_metadata_required = package_metadata_reservation(transaction)
    dtb_required, boot_dtb_required = dtb_reservation(transaction)
    required = manifest_size(baseline['modules']) * 2 + manifest_size(transaction['cache']) + manifest_size(baseline['artifacts']) * 2 + metadata_required + dtb_required + 64 * 1024 * 1024
    boot_required = manifest_size(baseline['artifacts']) * 2 + boot_metadata_required + boot_dtb_required + 16 * 1024 * 1024
    resources(required, boot_required)
    current_request(value)
    save_package_metadata_before(state, value)
    save_dtb_before(state, value)
    backup = directory / 'before'
    backup.mkdir(mode=0o700, exist_ok=True)
    protected(backup, directory=True, private=True)
    for path, proof in baseline['artifacts'].items():
        current_request(value)
        destination = before_path(state, path)
        if destination.exists():
            if file_proof(destination, private=True) != backup_proof(proof):
                fail('HARDENING_KERNEL_BACKUP_CHANGED')
        else:
            copy_checked(Path(path), destination, proof, mode=0o600)
    old_modules = directory / 'old-modules'
    copy_modules(Path('/lib/modules') / state['plan']['runningRelease'], old_modules, baseline['modules'], value,
                 flavor=state['plan']['flavor'])
    current_request(value)
    check_fixed_baseline(transaction, include_boot=True)
    if installed_packages(value) != transaction['installed'] or package_context() != transaction['context']:
        fail('HARDENING_KERNEL_SOURCE_CHANGED')
    check_package_metadata_partial(state, strict_before=True)


def save_journal(state, value):
    identity(value)
    validate_journal(state)
    atomic(ROOT / 'kernel-maintenance.json', encoded(state))
    if callable(MAINTENANCE_COORDINATION): MAINTENANCE_COORDINATION(state, value, True)


def verify_original_backups(state):
    baseline = state['transaction']['baseline']
    verify_dtb_backups(state)
    verify_package_metadata_backups(state)
    for path, proof in baseline['artifacts'].items():
        if file_proof(before_path(state, path), private=True) != backup_proof(proof):
            fail('HARDENING_KERNEL_BACKUP_CHANGED')
    if module_manifest(run_directory(state) / 'old-modules', flavor=state['plan']['flavor']) != baseline['modules']:
        fail('HARDENING_KERNEL_BACKUP_CHANGED')


def check_partial_boot(state):
    transaction, baseline = state['transaction'], state['transaction']['baseline']
    check_partial_dtb(state)
    candidates = transaction['candidateArtifacts'] or {}
    for path, before in baseline['artifacts'].items():
        if not Path(path).exists() and not Path(path).is_symlink():
            if path in transaction['payload'] and state['phase'] in {'prepared-artifacts', 'packages-installed', 'rolled-back'}:
                protected(Path(path).parent, directory=True)
                continue
            fail('HARDENING_KERNEL_BOOT_FILES_CHANGED')
        actual = file_proof(Path(path))
        approved = [before]
        if path in transaction['payload']:
            approved.append(transaction['payload'][path])
        if path in candidates:
            approved.append(candidates[path])
        if actual not in approved:
            fail('HARDENING_KERNEL_BOOT_FILES_CHANGED')


def validate_partial_inventory(transaction, current):
    before, expected = transaction['installed'], transaction['expectedInstalled']
    if set(current) != set(before) or any(version not in {before[name], expected[name]} for name, version in current.items()):
        fail('HARDENING_KERNEL_PACKAGE_PLAN_CHANGED')


def install_original(state, value):
    transaction = state['transaction']
    directory = run_directory(state)
    check_fixed_baseline(transaction)
    verify_original_backups(state)
    check_partial_boot(state)
    check_package_metadata_partial(state)
    check_original_cache(state, value)
    empty_remote(value)
    metadata_required, boot_metadata_required = package_metadata_reservation(transaction, include_before=False)
    dtb_required, boot_dtb_required = dtb_reservation(transaction, include_before=False)
    resources(256 * 1024 * 1024 + metadata_required + dtb_required, 32 * 1024 * 1024 + boot_metadata_required + boot_dtb_required)
    current = installed_packages(value)
    validate_partial_inventory(transaction, current)
    expected, flavor = state['plan']['candidateVersion'], state['plan']['flavor']

    reinstall = current[flavor] == expected
    simulate_original(transaction, directory, value, current, reinstall)
    simulate_original(transaction, directory, value, current, reinstall)
    if installed_packages(value) != current:
        fail('HARDENING_KERNEL_PACKAGE_PLAN_CHANGED')
    check_fixed_baseline(transaction)
    check_partial_boot(state)
    check_package_metadata_partial(state)
    if cache_manifest(directory / 'cache') != transaction['cache']:
        fail('HARDENING_KERNEL_CACHE_CHANGED')
    current_request(value)
    base = [*package_base(directory), '--no-scripts', '--no-commit-hooks']
    args = [*base, '--no-network', 'fix', '--reinstall', flavor] if reinstall else [*base, '--no-network', 'upgrade', flavor]
    command(args, timeout=30, value=value)
    if installed_packages(value) != transaction['expectedInstalled']:
        fail('HARDENING_KERNEL_PACKAGE_PLAN_CHANGED')
    check_fixed_baseline(transaction)
    for path, proof in transaction['payload'].items():
        if installed_payload_proof(path, proof, flavor, state['plan']['candidateRelease']) != proof:
            fail('HARDENING_KERNEL_PACKAGE_PAYLOAD_INCOMPLETE')
    # Keep old modules private; verify all signed bytes.
    verify_dtb_tree(transaction)
    state['phase'] = 'packages-installed'
    save_journal(state, value)


def staging_directory(state):
    return run_directory(state) / 'staging'


def candidate_path(state, original):
    return staging_directory(state) / Path(original).name


def check_staging_paths(state):
    directory = staging_directory(state)
    protected(directory, directory=True, private=True)
    permitted = {Path(path).name for path in state['transaction']['baseline']['artifacts']}
    for path in directory.iterdir():
        if path.name not in permitted:
            fail('HARDENING_KERNEL_STAGING_CHANGED')
        protected(path)


def stage_boot(state, value):
    transaction, baseline = state['transaction'], state['transaction']['baseline']
    check_fixed_baseline(transaction)
    verify_original_backups(state)
    check_original_cache(state, value)
    if installed_packages(value) != transaction['expectedInstalled']:
        fail('HARDENING_KERNEL_PACKAGE_PLAN_CHANGED')
    verified = {}
    for path, proof in transaction['payload'].items():
        stamp = module_alias_identity(Path(path).lstat())
        if installed_payload_proof(path, proof, state['plan']['flavor'], state['plan']['candidateRelease']) != proof or module_alias_identity(Path(path).lstat()) != stamp:
            fail('HARDENING_KERNEL_PACKAGE_PAYLOAD_INCOMPLETE')
        verified[str(Path(path))] = (dict(proof), stamp)
    check_partial_boot(state)
    check_package_metadata_partial(state)
    verify_package_metadata(transaction)
    verify_dtb_tree(transaction)
    empty_remote(value)
    current_request(value)
    directory = staging_directory(state)
    if not directory.exists():
        directory.mkdir(mode=0o700)
        sync_directory(directory.parent)
    check_staging_paths(state)
    if transaction['staging'] is None:
        transaction['staging'] = {'started': True}
        save_journal(state, value)

    release = state['plan']['candidateRelease']
    current_request(value)
    command([*kernel_tool_command(baseline, 'depmod'), '-a', release], timeout=10, value=value)
    initramfs = '/boot/initramfs-' + state['plan']['flavor'][6:]
    initramfs_candidate = candidate_path(state, initramfs)
    command([baseline['tools']['mkinitfs']['path'], '-o', str(initramfs_candidate), release], timeout=25, value=value)
    os.chmod(initramfs_candidate, baseline['artifacts'][initramfs]['mode'])
    os.chown(initramfs_candidate, 0, baseline['artifacts'][initramfs]['gid'])
    with initramfs_candidate.open('rb') as stream:
        os.fsync(stream.fileno())
    configuration = baseline['config']
    if state['plan']['bootloader'] == 'grub':
        output = candidate_path(state, configuration)
        command([baseline['tools']['grub-mkconfig']['path'], '-o', str(output)], timeout=10, value=value)
        if linux_arguments(read(output), 'grub', state['plan']['flavor']) != baseline['arguments']:
            fail('HARDENING_KERNEL_BOOT_ARGUMENTS_CHANGED')
        command([baseline['tools']['grub-script-check']['path'], str(output)], timeout=8, value=value)
    else:
        help_text = command([baseline['tools']['update-extlinux']['path'], '--help'], value=value).decode()
        if '--conf' not in help_text:
            fail('HARDENING_KERNEL_BOOT_GENERATOR_UNSUPPORTED')
        command([baseline['tools']['update-extlinux']['path'], '--conf', str(candidate_path(state, configuration))], timeout=10, value=value)
        if linux_arguments(read(candidate_path(state, configuration)), 'extlinux', state['plan']['flavor']) != baseline['arguments']:
            fail('HARDENING_KERNEL_BOOT_ARGUMENTS_CHANGED')

    original_configuration = read(before_path(state, configuration), private=True)
    atomic(candidate_path(state, configuration), original_configuration, baseline['artifacts'][configuration]['mode'])
    os.chown(candidate_path(state, configuration), 0, baseline['artifacts'][configuration]['gid'])
    with candidate_path(state, configuration).open('rb') as stream:
        os.fsync(stream.fileno())
    for path, before in baseline['artifacts'].items():
        if path in {configuration, initramfs}:
            continue
        actual = file_proof(Path(path))
        expected = transaction['payload'].get(path, before)
        if actual != expected:
            fail('HARDENING_KERNEL_PACKAGE_PAYLOAD_INCOMPLETE')
        copy_checked(Path(path), candidate_path(state, path), actual, mode=before['mode'], gid=before['gid'])
    sync_directory(directory)
    check_staging_paths(state)
    candidates = {path: file_proof(candidate_path(state, path)) for path in baseline['artifacts']}
    for path, proof in candidates.items():
        if proof['mode'] != baseline['artifacts'][path]['mode'] or proof['gid'] != baseline['artifacts'][path]['gid']:
            fail('HARDENING_KERNEL_BOOT_FILES_CHANGED')
    transaction['candidateArtifacts'] = candidates
    transaction['candidateModules'] = stage_manifest(Path('/lib/modules') / release, flavor=state['plan']['flavor'], verified=verified)
    signed_output_metadata(transaction)
    current_request(value)
    state['phase'] = 'boot-staged'
    save_journal(state, value)


def preparation_hash(state):
    transaction = state['transaction']
    return digest(encoded([state['identity'], state['plan']['planHash'], transaction['expectedInstalled'],
                           transaction['baseline']['artifacts'], transaction['candidateArtifacts'], transaction['candidateModules']]))


def commit_boot(state, value):
    transaction, baseline = state['transaction'], state['transaction']['baseline']
    check_fixed_baseline(transaction)
    verify_original_backups(state)
    check_original_cache(state, value)
    check_staging_paths(state)
    verify_package_metadata(transaction)
    verify_dtb_tree(transaction)
    if installed_packages(value) != transaction['expectedInstalled'] or \
            module_manifest(Path('/lib/modules') / state['plan']['candidateRelease'], flavor=state['plan']['flavor']) != transaction['candidateModules']:
        fail('HARDENING_KERNEL_PACKAGE_PAYLOAD_INCOMPLETE')
    for path, proof in transaction['candidateArtifacts'].items():
        if file_proof(candidate_path(state, path)) != proof:
            fail('HARDENING_KERNEL_STAGING_CHANGED')
    check_partial_boot(state)
    empty_remote(value)
    for path, proof in transaction['candidateArtifacts'].items():
        current_request(value)
        identity(value)
        check_partial_boot(state)
        if file_proof(Path(path)) != proof:
            copy_checked(candidate_path(state, path), Path(path), proof)
    check_fixed_baseline(transaction)
    if {path: file_proof(Path(path)) for path in baseline['artifacts']} != transaction['candidateArtifacts']:
        fail('HARDENING_KERNEL_PREPARE_INCOMPLETE')
    verify_dtb_tree(transaction)
    empty_remote(value)
    current_request(value)
    state['prepareHash'] = preparation_hash(state)
    state['phase'] = 'prepared'
    save_journal(state, value)


def incus_openrc_service():
    directory = Path('/etc/init.d')
    protected(directory, directory=True)
    scripts = set()
    for name, other in [('incusd', 'incus'), ('incus', 'incusd')]:
        path = directory / name
        try:
            info = path.lstat()
        except FileNotFoundError:
            continue
        if stat.S_ISLNK(info.st_mode):
            if info.st_uid != 0 or os.readlink(path) not in (other, (directory / other).as_posix()):
                fail('HARDENING_KERNEL_INCUS_IDENTITY_UNKNOWN')
            path = directory / other
        try:
            info = protected(path)
        except FileNotFoundError:
            fail('HARDENING_KERNEL_INCUS_IDENTITY_UNKNOWN')
        if not info.st_mode & 0o111:
            fail('HARDENING_KERNEL_INCUS_IDENTITY_UNKNOWN')
        scripts.add(path.name)
    if len(scripts) != 1:
        fail('HARDENING_KERNEL_INCUS_IDENTITY_UNKNOWN')
    return scripts.pop()


def verify_incus_peer(pid, daemon):

    try:
        if pid > 1 and os.path.samestat(daemon, Path('/usr/sbin/incusd').lstat()) and \
                os.path.samestat(daemon, os.stat('/proc/' + str(pid) + '/exe')):
            return
    except OSError:
        pass
    fail('HARDENING_KERNEL_INCUS_IDENTITY_UNKNOWN')


def runtime_services(state, value):
    tools = state['transaction']['baseline']['tools']
    service = incus_openrc_service()
    daemon = protected(Path('/usr/sbin/incusd'))
    if not daemon.st_mode & 0o111:
        fail('HARDENING_KERNEL_INCUS_IDENTITY_UNKNOWN')
    empty_remote(value, daemon)
    command([tools['rc-service']['path'], service, 'status'], timeout=8, value=value)
    command([tools['rc-service']['path'], 'lxcfs', 'status'], timeout=8, value=value)
    tracking = command([tools['chronyc']['path'], '-n', 'tracking'], timeout=5, value=value).decode()
    offset = re.search(r'^System time\s*:\s*([0-9.]+) seconds (?:fast|slow) of NTP time\s*$', tracking, re.M)
    if not re.search(r'^Leap status\s*:\s*Normal\s*$', tracking, re.M) or not offset or abs(float(offset[1])) > 5:
        fail('HARDENING_KERNEL_CLOCK_UNREADY')
    # IPv4-only controller supported; do not change the resolver.
    current_request(value)
    if not socket.getaddrinfo('dl-cdn.alpinelinux.org', 443, socket.AF_INET, socket.SOCK_STREAM):
        fail('HARDENING_KERNEL_DNS_UNREADY')
    current_request(value)


def verify_prepared(state, value):
    transaction = state['transaction']
    if state['prepareHash'] != preparation_hash(state):
        fail('HARDENING_KERNEL_PREPARE_CHANGED')
    check_fixed_baseline(transaction)
    check_original_cache(state, value)
    current = installed_packages(value)
    if current != transaction['expectedInstalled']:
        if not callable(PACKAGE_DRIFT_PROOF): fail('HARDENING_KERNEL_PACKAGE_INVENTORY_CHANGED')
        PACKAGE_DRIFT_PROOF(state, value, current)
    if {path: file_proof(Path(path)) for path in transaction['baseline']['artifacts']} != transaction['candidateArtifacts']:
        fail('HARDENING_KERNEL_BOOT_FILES_CHANGED')
    if module_manifest(Path('/lib/modules') / state['plan']['candidateRelease'], flavor=state['plan']['flavor']) != transaction['candidateModules']:
        fail('HARDENING_KERNEL_MODULES_CHANGED')
    verify_package_metadata(transaction)
    verify_dtb_tree(transaction)
    runtime_services(state, value)


def restore_module_tree(state):
    baseline = state['transaction']['baseline']
    original = Path('/lib/modules') / state['plan']['runningRelease']
    backup = run_directory(state) / 'old-modules'
    manifest = baseline['modules']
    flavor = state['plan']['flavor']
    if module_manifest(backup, flavor=flavor) != manifest:
        fail('HARDENING_KERNEL_BACKUP_CHANGED')
    if original.exists() or original.is_symlink():
        root = protected(original, directory=True)
        if stat.S_IMODE(root.st_mode) not in {0o755, 0o700}:
            fail('HARDENING_KERNEL_MODULES_CHANGED')
        actual = module_manifest(original, require_modules=False, flavor=flavor)
        partial = []
        for path, proof in actual.items():
            if path in manifest:
                if proof != manifest[path]:
                    expected = manifest[path]
                    if not (set(proof) == set(expected) == {'directory', 'mode'} and
                            proof.get('directory') is True and expected.get('directory') is True and
                            proof['mode'] == expected['mode'] & ~0o077):
                        fail('HARDENING_KERNEL_MODULES_CHANGED')
                continue
            name = Path(path)
            if not name.name.startswith('.kernel-copy-'):
                fail('HARDENING_KERNEL_MODULES_CHANGED')
            restored = str(name.parent / name.name.removeprefix('.kernel-copy-'))
            if restored not in manifest or manifest[restored].get('directory') is True or manifest[restored].get('symlink') is True:
                fail('HARDENING_KERNEL_MODULES_CHANGED')
            target = original / restored
            if target.exists() and file_proof(target) != manifest[restored]:
                fail('HARDENING_KERNEL_MODULES_CHANGED')
            partial.append(restored)
        # Original-tree proof permits only 0755/known umask077.
        module_destination_directory(original, 0o755, allow_masked=True)
        for path in partial:
            copy_checked(backup / path, original / path, manifest[path])
    else:
        protected(original.parent, directory=True)
        module_destination_directory(original, 0o755, allow_masked=False)
    for path, proof in sorted(manifest.items(), key=lambda pair: (pair[0].count('/'), pair[0])):
        target = original / path
        if proof.get('directory') is True:
            module_destination_directory(target, proof['mode'], allow_masked=True)
        elif proof.get('symlink') is True:
            if path != 'vmlinuz':
                fail('HARDENING_KERNEL_UNTRUSTED_PATH')
            copy_module_alias(backup / path, target, proof, flavor)
        elif not target.exists():
            copy_checked(backup / path, target, proof)
        elif file_proof(target) != proof:
            fail('HARDENING_KERNEL_MODULES_CHANGED')
    if module_manifest(original, flavor=flavor) != manifest:
        fail('HARDENING_KERNEL_ROLLBACK_INCOMPLETE')
    sync_directory(original)


def verify_rollback_files(state, strict=True, inventory=None):
    baseline = state['transaction']['baseline']
    verify_rollback_package_metadata(state, inventory)
    verify_dtb_tree(state['transaction'], before=True)
    if strict:
        check_fixed_baseline(state['transaction'])
    elif runtime_identity() != baseline['identity'] or Path('/proc/cmdline').read_text().strip() != baseline['cmdline']:
        fail('HARDENING_IDENTITY_CHANGED')
    if {path: file_proof(Path(path)) for path in baseline['artifacts']} != baseline['artifacts'] or \
            module_manifest(Path('/lib/modules') / state['plan']['runningRelease'], flavor=state['plan']['flavor']) != baseline['modules']:
        fail('HARDENING_KERNEL_ROLLBACK_INCOMPLETE')


def rollback(state, value):
    if state['phase'] == 'rolled-back':
        verify_rollback_files(state)
        return
    current = boot()
    if state['reboot'] is not None:

        if current == state['identity']['bootId'] or os.uname().release != state['plan']['runningRelease']:
            fail('HARDENING_KERNEL_ROLLBACK_BOOT_UNCONFIRMED')
    elif current != state['identity']['bootId']:
        fail('HARDENING_IDENTITY_CHANGED')
    check_fixed_baseline(state['transaction'])
    verify_original_backups(state)
    check_partial_boot(state)
    check_package_metadata_partial(state)
    current_inventory = installed_packages(value)
    validate_partial_inventory(state['transaction'], current_inventory)
    empty_remote(value)
    restore_dtb(state, value)
    restore_module_tree(state)
    for path, before in state['transaction']['baseline']['artifacts'].items():
        current_request(value)
        check_partial_boot(state)
        if not Path(path).exists() or file_proof(Path(path)) != before:
            copy_checked(before_path(state, path), Path(path), backup_proof(before), mode=before['mode'])
    rollback_package_metadata(state, current_inventory, value)
    verify_rollback_files(state, inventory=current_inventory)
    if installed_packages(value) != current_inventory:
        fail('HARDENING_KERNEL_PACKAGE_PLAN_CHANGED')

    state['phase'] = 'rolled-back'
    state['rolledBackAt'] = int(time.time() * 1000)
    save_journal(state, value)


def verify_terminal(state, value):
    if state['identity']['nodeId'] != value['nodeId'] or state['identity']['identityHash'] != value['identityHash'] or state['identity']['architecture'] != value['architecture']:
        fail('HARDENING_IDENTITY_CHANGED')
    if state['phase'] == 'activated':
        if boot() == state['identity']['bootId'] or os.uname().release != state['plan']['candidateRelease']:
            fail('HARDENING_KERNEL_BOOT_UNCONFIRMED')
        transaction = state['transaction']
        if state['prepareHash'] != preparation_hash(state) or runtime_identity() != transaction['baseline']['identity'] or \
                {path: file_proof(Path(path)) for path in transaction['baseline']['artifacts']} != transaction['candidateArtifacts'] or \
                module_manifest(Path('/lib/modules') / state['plan']['candidateRelease'], flavor=state['plan']['flavor']) != transaction['candidateModules']:
            fail('HARDENING_KERNEL_ARCHIVE_CONFLICT')
        verify_package_metadata(transaction)
        verify_dtb_tree(transaction)
        empty_remote(value)
    elif state['phase'] == 'rolled-back':
        verify_rollback_files(state, strict=False)
        empty_remote(value)
    else:
        fail('HARDENING_KERNEL_OTHER_MAINTENANCE')


def archive_terminal(state, value):
    verify_terminal(state, value)
    old_path = ROOT / 'kernel-maintenance.json'
    archive = ROOT / ('kernel-maintenance-' + state['identity']['requestId'] + '.json')
    if archive.exists() or archive.is_symlink():
        if read(archive, private=True, limit=MAX_JOURNAL_BYTES) != read(old_path, private=True, limit=MAX_JOURNAL_BYTES):
            fail('HARDENING_KERNEL_ARCHIVE_CONFLICT')
    else:
        atomic(archive, read(old_path, private=True, limit=MAX_JOURNAL_BYTES))
    # Fsync archive before publishing requests.
    sync_directory(ROOT)


def archive_source_only(directory, value):
    protected(directory, directory=True, private=True)
    if directory != ROOT / ('kernel-' + value['requestId']):
        fail('HARDENING_KERNEL_ORPHAN_PREPARATION')
    marker = exact_object(strict_json(read(directory / 'planning.json', private=True, limit=4096)), {'version', 'identity', 'phase'})
    if marker['version'] != 1 or marker['identity'] != identity_fields(value) or marker['phase'] != 'source-only' or \
            {entry.name for entry in directory.iterdir()} - {'planning.json', 'repositories', 'cache'}:
        fail('HARDENING_KERNEL_ORPHAN_PREPARATION')
    for entry in directory.iterdir():
        protected(entry, directory=entry.name == 'cache', private=True)
        if entry.name == 'cache':
            for child in entry.iterdir():
                protected(child)
    target = ROOT / ('kernel-source-only-' + value['requestId'] + '-' + str(int(time.time() * 1000)))
    if target.exists() or target.is_symlink():
        fail('HARDENING_KERNEL_ARCHIVE_CONFLICT')
    # Preserve pre-write residue and the signed plan.

    os.rename(directory, target)
    sync_directory(ROOT)


def execute(raw):
    global LOCK_FD
    value = request(raw)
    if os.getuid() != 0:
        fail('HARDENING_ADMIN_REQUIRED')
    identity(value)
    ROOT.mkdir(mode=0o700, exist_ok=True)
    protected(ROOT, directory=True, private=True)
    lock = ROOT / 'maintenance.lock'
    fd = os.open(lock, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
    try:
        protected(lock, private=True, limit=0)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            fail('HARDENING_REMOTE_BUSY')
        LOCK_FD = fd
        assert_apparmor_idle(value)
        journal = ROOT / 'kernel-maintenance.json'
        state = validate_journal(strict_json(read(journal, private=True, limit=MAX_JOURNAL_BYTES))) if journal_present(journal) else None
        matching = state is not None and state['identity'] == identity_fields(value)
        if callable(MAINTENANCE_COORDINATION): MAINTENANCE_COORDINATION(state, value)
        if value['action'] == 'inspect':
            if state and state['phase'] not in {'activated', 'rolled-back'}:
                fail('HARDENING_KERNEL_OTHER_MAINTENANCE')
            # UUID names prevent unrelated cleanup.
            import uuid
            scratch = ROOT / ('kernel-inspect-' + str(uuid.uuid4()))
            try:
                plan, _ = source_transaction(value, scratch, state)
                return receipt(value, plan=plan)
            except ValueError as error:
                code = str(error)
                if not re.fullmatch(r'HARDENING_[A-Z_]{1,90}', code):
                    raise
                return receipt(value, plan={'status': 'blocked', 'branch': None, 'flavor': None, 'bootloader': None,
                    'runningRelease': None, 'installedVersion': None, 'candidateVersion': None, 'candidateRelease': None,
                    'planHash': None, 'reason': code})
            finally:
                cleanup_inspection(scratch)
        if state is not None and not matching:
            if value['action'] == 'status' and value['prepareHash'] == ZERO and state['phase'] in {'activated', 'rolled-back'}:
                verify_terminal(state, value)
                return receipt(value)
            if value['action'] != 'prepare' or state['phase'] not in {'activated', 'rolled-back'}:
                fail('HARDENING_KERNEL_JOURNAL_CONFLICT')
        if state is None and value['action'] == 'status':
            if value['prepareHash'] != ZERO:
                fail()
            return receipt(value)
        if value['action'] == 'prepare' and not matching:
            if boot() != value['bootId'] or value['prepareHash'] != ZERO:
                fail('HARDENING_IDENTITY_CHANGED')
            empty_remote(value)
            current_request(value)
            directory = ROOT / ('kernel-' + value['requestId'])
            prepared_plan = directory / 'preparation.json'
            if directory.exists() and not prepared_plan.exists():
                archive_source_only(directory, value)
            if directory.exists() or directory.is_symlink():
                protected(directory, directory=True, private=True)
                if not prepared_plan.exists():
                    fail('HARDENING_KERNEL_ORPHAN_PREPARATION')
                new_state = validate_journal(strict_json(read(prepared_plan, private=True, limit=MAX_JOURNAL_BYTES)))
                if new_state['identity'] != identity_fields(value) or new_state['phase'] != 'prepared-artifacts':
                    fail('HARDENING_KERNEL_ORPHAN_PREPARATION')
                check_original_cache(new_state, value)
                check_fixed_baseline(new_state['transaction'], include_boot=True)
            else:
                plan, transaction = source_transaction(value, directory, state)
                if transaction is None or plan['planHash'] != value['expectedPlanHash']:
                    fail('HARDENING_KERNEL_PLAN_CHANGED')
                new_state = {'version': 1, 'identity': identity_fields(value), 'phase': 'prepared-artifacts', 'prepareHash': ZERO,
                             'plan': plan, 'transaction': transaction, 'reboot': None, 'rolledBackAt': None}
                current_request(value)
                atomic(prepared_plan, encoded(new_state))
            save_before(new_state, value)
            if state is not None:
                archive_terminal(state, value)
            current_request(value)
            empty_remote(value)
            # Persist before images before any APK write.

            save_journal(new_state, value)
            return receipt(value, new_state)
        if state is None or not matching or value['prepareHash'] not in {ZERO, state['prepareHash']}:
            fail()
        if value['action'] == 'status':
            return receipt(value, state)
        if value['action'] == 'prepare':
            if boot() != value['bootId']:
                fail('HARDENING_IDENTITY_CHANGED')
            if state['phase'] == 'prepared-artifacts':
                install_original(state, value)
            elif state['phase'] == 'packages-installed':
                stage_boot(state, value)
            elif state['phase'] == 'boot-staged':
                commit_boot(state, value)
            elif state['phase'] == 'prepared':
                verify_prepared(state, value)
            else:
                fail('HARDENING_KERNEL_PREPARE_STATE_UNKNOWN')
            return receipt(value, state)
        if value['action'] == 'rollback':
            rollback(state, value)
            return receipt(value, state)
        if value['prepareHash'] != state['prepareHash'] or state['prepareHash'] == ZERO:
            fail('HARDENING_KERNEL_PREPARE_CHANGED')
        if value['action'] == 'verify':
            if state['phase'] not in {'reboot-intent', 'activated'} or state['reboot'] is None or boot() == value['bootId']:
                fail('HARDENING_KERNEL_BOOT_UNCONFIRMED')
            if os.uname().release != state['plan']['candidateRelease'] or Path('/proc/sys/kernel/osrelease').read_text().strip() != state['plan']['candidateRelease']:
                fail('HARDENING_KERNEL_BOOT_MISMATCH')
            verify_prepared(state, value)
            current_request(value)
            state['phase'] = 'activated'
            save_journal(state, value)
            return receipt(value, state)
        # Transport loss never permits a second reboot.

        if state['phase'] in {'reboot-intent', 'activated'}:
            return receipt(value, state)
        if state['phase'] != 'prepared' or boot() != value['bootId']:
            fail('HARDENING_KERNEL_REBOOT_UNCONFIRMED')
        verify_prepared(state, value)
        empty_remote(value)
        current_request(value)
        identity(value)
        reboot_command = kernel_tool_command(state['transaction']['baseline'], 'reboot')
        state['reboot'] = {'issuedAt': int(time.time() * 1000), 'originalBootId': value['bootId']}
        state['phase'] = 'reboot-intent'
        save_journal(state, value)
        if kernel_tool_command(state['transaction']['baseline'], 'reboot') != reboot_command:
            fail('HARDENING_KERNEL_SOURCE_CHANGED')
        subprocess.Popen(reboot_command, stdin=subprocess.DEVNULL,
                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, pass_fds=(fd,), env={'PATH': PATH_ENV, 'LC_ALL': 'C'})
        return receipt(value, state)
    finally:
        LOCK_FD = None
        os.close(fd)


def main():
    try:
        data = sys.stdin.buffer.read(8193)
        if len(data) > 8192:
            fail('HARDENING_KERNEL_REQUEST_UNKNOWN')
        print(json.dumps(execute(strict_json(data)), separators=(',', ':')))
    except BaseException as error:
        code = str(error)
        print(json.dumps({'error': code if re.fullmatch(r'HARDENING_[A-Z_]{1,90}', code) else 'HARDENING_KERNEL_PREPARE_FAILED'}))
        raise SystemExit(1)


if __name__ == '__main__':
    main()
