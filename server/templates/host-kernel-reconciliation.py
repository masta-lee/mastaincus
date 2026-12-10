#!/usr/bin/env python3
"""Fixed companion for the original kernel journal. No caller paths/packages/code.

The gateway loads this packaged, hash-bound module with the original kernel
module. Ordinary verify never accepts inventory drift; explicit reconciliation
requires complete native-signature, archive-manifest and current-file proof.
"""
import gzip
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import tarfile
import time

VERSION = 1
MAX_ARCHIVE = 64 * 1024 * 1024
MAX_FILES = 20000
MAX_PAYLOAD = 256 * 1024 * 1024
MAX_PROOF = 16 * 1024 * 1024
LEAVES = frozenset(('openssl', 'libssl3', 'libcrypto3', 'curl', 'libcurl', 'ca-certificates',
    'lxc', 'lxc-libs', 'sqlite-libs', 'libseccomp', 'libcap2', 'acl-libs', 'libattr', 'libuv',
    'lz4-libs', 'zstd-libs', 'xz-libs', 'libintl', 'libgcc', 'tar', 'gzip', 'xz',
    'squashfs-tools', 'rsync', 'rsync-openrc', 'libpsl', 'libidn2', 'libunistring', 'c-ares',
    'brotli-libs', 'nghttp2-libs'))
# Keep the same reviewed interpreter/split-package tuples as the Agent's
# security planner. Reconciliation proves their installed files; it never
# authorizes an interpreter replacement, dependency addition or package write.
PYTHON = frozenset(('python3', 'python3-ndbm', 'pyc', 'python3-pyc', 'python3-pycache-pyc0'))
PYTHON_BEFORE = frozenset(('3.14.8-r0', '3.14.10-r1', '3.14.10-r2', '3.14.11-r0'))
PYTHON_TARGET = frozenset(('3.14.10-r2', '3.14.11-r0'))
PYTHON_META = frozenset(('pyc', 'python3-pyc'))
UUID = re.compile(r'[a-f0-9]{8}-(?:[a-f0-9]{4}-){3}[a-f0-9]{12}')
HASH = re.compile(r'[a-f0-9]{64}')
PACKAGE = re.compile(r'[a-zA-Z0-9+_.-]+')
VALUE = re.compile(r'[0-9][a-zA-Z0-9+_.~-]*')
OWNER_KEYS = {'version', 'kind', 'requestId', 'identityHash', 'bootId', 'phase', 'prepareHash', 'updatedAt'}


def fail(code='HARDENING_KERNEL_RECONCILIATION_INVALID'):
    raise ValueError(code)


def encoded(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':'), ensure_ascii=True).encode()


def valid_owner(value):
    if type(value) is not dict or set(value) != OWNER_KEYS or type(value['version']) is not int or value['version'] != VERSION or \
            type(value['kind']) is not str or value['kind'] not in {'kernel', 'apparmor'} or not all(type(value[key]) is str and UUID.fullmatch(value[key]) for key in ['requestId', 'bootId']) or \
            not all(type(value[key]) is str and HASH.fullmatch(value[key]) for key in ['identityHash', 'prepareHash']) or \
            type(value['phase']) is not str or value['phase'] not in {'prepared-artifacts', 'packages-installed', 'boot-staged', 'prepared',
                'preparing', 'reboot-intent', 'waiting-boot', 'restoring', 'activated', 'customers-restored', 'verified', 'rolled-back'} or \
            type(value['updatedAt']) is not int or value['updatedAt'] <= 0:
        fail('HARDENING_MAINTENANCE_OWNER_CONFLICT')
    return value


def agent_owner_allowed(kernel, value):
    # The Agent's versioned journal shares this exact root flock. Keeping it
    # separate preserves v1 kernel ownership after a completed package update.
    agent_path = kernel['ROOT'] / 'agent-maintenance-v2.json'
    if kernel['journal_present'](agent_path):
        agent = kernel['strict_json'](kernel['read'](agent_path, private=True, limit=2 * 1024 * 1024))
        keys = {'version', 'kind', 'requestId', 'identityHash', 'bootId', 'nodeId', 'architecture', 'prepareHash', 'phase', 'plan'}
        if type(agent) is not dict or set(agent) != keys or type(agent['version']) is not int or agent['version'] != 2 or \
                type(agent['kind']) is not str or agent['kind'] not in {'packages', 'services', 'tools'} or type(agent['architecture']) is not str or agent['architecture'] not in {'amd64', 'arm64'} or \
                not all(type(agent[key]) is str and UUID.fullmatch(agent[key]) for key in ['requestId', 'bootId', 'nodeId']) or \
                not all(type(agent[key]) is str and HASH.fullmatch(agent[key]) for key in ['identityHash', 'prepareHash']) or \
                type(agent['phase']) is not str or agent['phase'] not in {'preparing', 'applying', 'verifying', 'finished', 'unknown', 'blocked'} or \
                type(agent['plan']) is not dict or hashlib.sha256(encoded({**agent, 'phase': '', 'prepareHash': ''})).hexdigest() != agent['prepareHash'] or \
                agent['nodeId'] != value['nodeId'] or agent['architecture'] != {'x86_64': 'amd64', 'aarch64': 'arm64'}[value['architecture']]:
            fail('HARDENING_MAINTENANCE_OWNER_CONFLICT')
        if agent['kind'] == 'services':
            if set(agent['plan']) != {'observationHash', 'pending'} or type(agent['plan']['observationHash']) is not str or \
                    not HASH.fullmatch(agent['plan']['observationHash']) or type(agent['plan']['pending']) is not list or \
                    not 1 <= len(agent['plan']['pending']) <= 4 or any(type(item) is not str or item not in {'lxcfs', 'clock', 'dns', 'packages'} for item in agent['plan']['pending']) or \
                    len(set(agent['plan']['pending'])) != len(agent['plan']['pending']):
                fail('HARDENING_MAINTENANCE_OWNER_CONFLICT')
        elif agent['kind'] == 'tools':
            plan = agent['plan']
            if set(plan) not in ({'operation', 'baselineHash', 'targets'}, {'operation', 'baselineHash', 'targets', 'cacheId', 'cacheHash', 'expectedHash'}) or \
                    type(plan['operation']) is not str or plan['operation'] not in {'provisioning-tools', 'legacy-world'} or \
                    type(plan['baselineHash']) is not str or not HASH.fullmatch(plan['baselineHash']) or type(plan['targets']) is not list or \
                    not 1 <= len(plan['targets']) <= 128 or any(type(name) is not str or not PACKAGE.fullmatch(name) for name in plan['targets']) or len(set(plan['targets'])) != len(plan['targets']):
                fail('HARDENING_MAINTENANCE_OWNER_CONFLICT')
            if 'cacheId' in plan and (type(plan['cacheId']) is not str or not re.fullmatch(r'\.tool-packages-[0-9]+', plan['cacheId']) or \
                    any(type(plan[key]) is not str or not HASH.fullmatch(plan[key]) for key in ['cacheHash', 'expectedHash'])):
                fail('HARDENING_MAINTENANCE_OWNER_CONFLICT')
        else:
            plan = agent['plan']
            if set(plan) != {'before', 'expected', 'constraints', 'cacheId', 'cacheFiles', 'targets'} or \
                    any(type(plan[key]) is not dict or not 1 <= len(plan[key]) <= 4096 or any(type(name) is not str or not PACKAGE.fullmatch(name) or \
                        type(version) is not str or not VALUE.fullmatch(version) for name, version in plan[key].items()) for key in ['before', 'expected']) or \
                    type(plan['constraints']) is not list or len(plan['constraints']) != 3 or type(plan['cacheId']) is not str or not re.fullmatch(r'\.security-packages-[0-9]+', plan['cacheId']) or \
                    type(plan['cacheFiles']) is not dict or not 2 <= len(plan['cacheFiles']) <= 256 or 'repositories' not in plan['cacheFiles'] or \
                    any(type(name) is not str or not re.fullmatch(r'(?:repositories|installed|APKINDEX\.[a-f0-9]+\.tar\.gz|[a-zA-Z0-9+_.-]+-[0-9][a-zA-Z0-9+_.~-]*\.apk)', name) or \
                        type(digest) is not str or not HASH.fullmatch(digest) for name, digest in plan['cacheFiles'].items()) or \
                    type(plan['targets']) is not list or not 1 <= len(plan['targets']) <= 128 or any(type(name) is not str or not PACKAGE.fullmatch(name) for name in plan['targets']) or len(set(plan['targets'])) != len(plan['targets']):
                fail('HARDENING_MAINTENANCE_OWNER_CONFLICT')
            for index, constraint in enumerate(plan['constraints']):
                if type(constraint) is not dict or set(constraint) != {'path', 'hash', 'mode'} or \
                        constraint['path'] != ['/etc/alpine-release', '/etc/apk/repositories', '/etc/apk/world'][index] or \
                        type(constraint['hash']) is not str or not HASH.fullmatch(constraint['hash']) or type(constraint['mode']) is not int or \
                        not 0 <= constraint['mode'] <= 0o777 or constraint['mode'] & 0o022:
                    fail('HARDENING_MAINTENANCE_OWNER_CONFLICT')
        if agent['phase'] != 'finished':
            fail('HARDENING_BUSY')


def owner_record(kernel, state, value, committed=False, complete=False):
    agent_owner_allowed(kernel, value)
    owner_path = kernel['ROOT'] / 'maintenance-owner.json'
    if kernel['journal_present'](owner_path):
        current = valid_owner(kernel['strict_json'](kernel['read'](owner_path, private=True, limit=4096)))
        if current['phase'] not in {'verified', 'rolled-back'} and any(current[key] != value[key] for key in ['requestId', 'identityHash', 'bootId']):
            fail('HARDENING_MAINTENANCE_OWNER_CONFLICT')
        if not committed and current['phase'] == 'verified' and state is not None and state['phase'] == 'activated' and \
                all(current[key] == value[key] for key in ['requestId', 'identityHash', 'bootId']): return
    if state is None or state['identity'] != kernel['identity_fields'](value):
        return
    record = {'version': VERSION, 'kind': 'kernel', 'requestId': value['requestId'], 'identityHash': value['identityHash'],
        'bootId': value['bootId'], 'phase': 'verified' if committed and complete and state['phase'] == 'activated' else state['phase'],
        'prepareHash': state['prepareHash'], 'updatedAt': int(time.time() * 1000)}
    kernel['current_request'](value)
    kernel['atomic'](owner_path, encoded(record))


def changes(before, current):
    if type(before) is not dict or type(current) is not dict or set(before) != set(current):
        fail('HARDENING_KERNEL_PACKAGE_INVENTORY_CHANGED')
    changed = {}
    for package in sorted(before):
        old, new = before[package], current[package]
        if type(package) is not str or type(old) is not str or type(new) is not str:
            fail('HARDENING_KERNEL_PACKAGE_INVENTORY_CHANGED')
        if old == new:
            continue
        a, b = re.match(r'^([0-9]+)(?:\.|-r)', old), re.match(r'^([0-9]+)(?:\.|-r)', new)
        if package not in LEAVES | PYTHON or not PACKAGE.fullmatch(package) or not VALUE.fullmatch(old) or not VALUE.fullmatch(new) or \
                package not in PYTHON | {'ca-certificates'} and (not a or not b or a[1] != b[1]):
            fail('HARDENING_KERNEL_PACKAGE_INVENTORY_CHANGED')
        if package == 'ca-certificates' and not all(re.fullmatch(r'[0-9]{8}-r[0-9]+', version) for version in [old, new]):
            fail('HARDENING_KERNEL_PACKAGE_INVENTORY_CHANGED')
        changed[package] = {'before': old, 'after': new}
    if not 1 <= len(changed) <= 32:
        fail('HARDENING_KERNEL_PACKAGE_INVENTORY_CHANGED')
    if PYTHON.intersection(changed):
        old, new = before.get('python3'), current.get('python3')
        if old not in PYTHON_BEFORE or new not in PYTHON_TARGET or old == '3.14.11-r0' and new != old:
            fail('HARDENING_KERNEL_PACKAGE_INVENTORY_CHANGED')
        for name in PYTHON.intersection(before):
            if name == 'python3-ndbm':
                allowed_before = {'3.14.10-r2', '3.14.10-r3'} if old == '3.14.10-r2' else {old}
                allowed_after = {'3.14.10-r2', '3.14.10-r3'} if new == '3.14.10-r2' else {new}
                if before[name] not in {'3.14.10-r2', '3.14.10-r3', '3.14.11-r0'} or \
                        before[name] not in allowed_before or current[name] not in allowed_after or \
                        current[name] in {'3.14.10-r3', '3.14.11-r0'} and current.get('gdbm') != '1.26-r0':
                    fail('HARDENING_KERNEL_PACKAGE_INVENTORY_CHANGED')
            elif before[name] != old or current[name] != new:
                fail('HARDENING_KERNEL_PACKAGE_INVENTORY_CHANGED')
    return changed


def package_manifest(kernel, path, package, version, architecture):
    original = kernel['file_proof'](path, private=True, limit=MAX_ARCHIVE)
    seen, result, metadata, signed, expanded, hooks = set(), {}, None, False, 0, False
    try:
        with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW), 'rb') as source:
            if source.read(2) != b'\x1f\x8b':
                fail('HARDENING_KERNEL_PACKAGE_FORMAT_UNSUPPORTED')
            source.seek(0)
            with gzip.GzipFile(fileobj=source) as decoder, tarfile.open(fileobj=decoder, mode='r|', ignore_zeros=True) as archive:
                for entry in archive:
                    expanded += entry.size
                    name = entry.name.removeprefix('./').rstrip('/')
                    if not name or name.startswith('/') or any(part in {'', '.', '..'} for part in name.split('/')) or \
                            name in seen or len(seen) >= MAX_FILES or expanded > MAX_PAYLOAD or entry.size > MAX_ARCHIVE:
                        fail('HARDENING_KERNEL_PACKAGE_FORMAT_UNSUPPORTED')
                    seen.add(name)
                    if name.startswith('.SIGN.'):
                        if signed or not entry.isfile() or entry.size > 16384:
                            fail('HARDENING_KERNEL_PACKAGE_FORMAT_UNSUPPORTED')
                        signed = True
                        continue
                    if name == '.PKGINFO':
                        if metadata is not None or not entry.isfile() or entry.size > 65536:
                            fail('HARDENING_KERNEL_PACKAGE_FORMAT_UNSUPPORTED')
                        metadata = archive.extractfile(entry).read().decode('utf-8')
                        continue
                    if name.startswith('.'):
                        if name not in {'.pre-install', '.post-install', '.pre-upgrade', '.post-upgrade', '.trigger'} or not entry.isfile() or entry.size > 65536:
                            fail('HARDENING_KERNEL_PACKAGE_FORMAT_UNSUPPORTED')
                        hooks = True
                        continue
                    if entry.uid != 0 or entry.gid != 0 or entry.mode > 0o777 or not entry.issym() and entry.mode & 0o022:
                        fail('HARDENING_KERNEL_PACKAGE_FORMAT_UNSUPPORTED')
                    target = '/' + name
                    if target == '/boot' or target.startswith(('/boot/', '/lib/modules/', '/etc/incudal-', '/var/lib/incudal-')) or \
                            target.startswith(('/root/', '/proc/', '/sys/', '/dev/')):
                        fail('HARDENING_KERNEL_RECONCILIATION_INVALID')
                    if entry.isdir():
                        result[target] = {'directory': True, 'mode': entry.mode, 'uid': 0, 'gid': 0}
                    elif entry.issym():
                        link = entry.linkname
                        if entry.size != 0 or not link or len(link) > 512 or '\x00' in link or link.startswith('/') or '..' in Path(link).parts:
                            fail('HARDENING_KERNEL_PACKAGE_FORMAT_UNSUPPORTED')
                        result[target] = {'symlink': True, 'target': link, 'mode': entry.mode, 'uid': 0, 'gid': 0}
                    elif entry.isfile():
                        digest = hashlib.sha256()
                        stream = archive.extractfile(entry)
                        while True:
                            chunk = stream.read(65536)
                            if not chunk:
                                break
                            digest.update(chunk)
                        result[target] = {'sha256': digest.hexdigest(), 'size': entry.size, 'mode': entry.mode, 'uid': 0, 'gid': 0}
                    else:
                        fail('HARDENING_KERNEL_PACKAGE_FORMAT_UNSUPPORTED')
    except (OSError, EOFError, tarfile.TarError, UnicodeError):
        fail('HARDENING_KERNEL_PACKAGE_FORMAT_UNSUPPORTED')
    if not signed or metadata is None or kernel['file_proof'](path, private=True, limit=MAX_ARCHIVE) != original:
        fail('HARDENING_KERNEL_RECONCILIATION_INVALID')
    for field, expected in [('pkgname', package), ('pkgver', version)]:
        if re.findall(r'^[ \t]*' + field + r'[ \t]*=[ \t]*([^\r\n]*)$', metadata, re.M) != [expected]:
            fail('HARDENING_KERNEL_RECONCILIATION_INVALID')
    arch = re.findall(r'^[ \t]*arch[ \t]*=[ \t]*([^\r\n]*)$', metadata, re.M)
    if arch not in [[architecture], ['noarch']]:
        fail('HARDENING_KERNEL_RECONCILIATION_INVALID')
    if not result:
        dependencies = re.findall(r'^[ \t]*depend[ \t]*=[ \t]*([^\r\n]*)$', metadata, re.M)
        expected = [] if package == 'pyc' else ['python3-pycache-pyc0=' + version, 'pyc']
        if package not in PYTHON_META or version not in PYTHON_TARGET or hooks or arch != ['noarch'] or \
                re.findall(r'^[ \t]*origin[ \t]*=[ \t]*([^\r\n]*)$', metadata, re.M) != ['python3'] or \
                re.findall(r'^[ \t]*size[ \t]*=[ \t]*([^\r\n]*)$', metadata, re.M) != ['0'] or \
                sorted(dependencies) != sorted(expected):
            fail('HARDENING_KERNEL_RECONCILIATION_INVALID')
    return result


def verify_manifest(kernel, manifest):
    for address, proof in manifest.items():
        path = Path(address)
        kernel['protected'](path.parent, directory=True)
        if proof.get('directory'):
            info = kernel['protected'](path, directory=True)
            actual = {'directory': True, 'mode': stat.S_IMODE(info.st_mode), 'uid': info.st_uid, 'gid': info.st_gid}
        elif proof.get('symlink'):
            info = path.lstat()
            if not stat.S_ISLNK(info.st_mode) or info.st_nlink != 1:
                fail('HARDENING_KERNEL_RECONCILIATION_INVALID')
            actual = {'symlink': True, 'target': os.readlink(path), 'mode': stat.S_IMODE(info.st_mode), 'uid': info.st_uid, 'gid': info.st_gid}
        else:
            actual = kernel['file_proof'](path, limit=MAX_ARCHIVE)
        if actual != proof:
            fail('HARDENING_KERNEL_RECONCILIATION_INVALID')


def private_cache(kernel, path):
    kernel['protected'](path, directory=True, private=True)
    files = list(path.iterdir())
    if len(files) > 96:
        fail('HARDENING_KERNEL_RECONCILIATION_INVALID')
    for entry in files:
        if not re.fullmatch(r'(?:APKINDEX\.[a-f0-9]+\.tar\.gz|[a-zA-Z0-9+_.-]+-[0-9][a-zA-Z0-9+_.~-]*\.apk)', entry.name):
            fail('HARDENING_KERNEL_PACKAGE_FORMAT_UNSUPPORTED')
        before = kernel['protected'](entry, limit=MAX_ARCHIVE)
        fd = os.open(entry, os.O_RDONLY | os.O_NOFOLLOW)
        try:
            actual = os.fstat(fd)
            if not stat.S_ISREG(actual.st_mode) or actual.st_uid != 0 or actual.st_nlink != 1 or \
                    (actual.st_dev, actual.st_ino, actual.st_size, actual.st_mtime_ns) != (before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns):
                fail('HARDENING_KERNEL_RECONCILIATION_INVALID')
            os.fchmod(fd, 0o600)
            os.fsync(fd)
        finally:
            os.close(fd)


def prove_package_drift(kernel, state, value, current):
    changed = changes(state['transaction']['expectedInstalled'], current)
    identity = kernel['identity_fields'](value)
    directory = kernel['run_directory'](state) / ('reconcile-' + hashlib.sha256(encoded(current)).hexdigest())
    directory.mkdir(mode=0o700, exist_ok=True)
    kernel['protected'](directory, directory=True, private=True)
    cache = directory / 'cache'
    cache.mkdir(mode=0o700, exist_ok=True)
    kernel['protected'](cache, directory=True, private=True)
    repositories = kernel['official_repositories'](state['plan']['branch'])
    kernel['atomic'](directory / 'repositories', repositories)
    base = kernel['package_base'](directory)
    kernel['resources'](MAX_PAYLOAD, 16 * 1024 * 1024)
    kernel['command']([*base, 'update'], timeout=10, value=value)
    private_cache(kernel, cache)
    indexes = sorted(cache.glob('APKINDEX.*.tar.gz'))
    if not 1 <= len(indexes) <= 8:
        fail('HARDENING_KERNEL_PACKAGE_FORMAT_UNSUPPORTED')
    proofs = {}
    for package, change in changed.items():
        kernel['current_request'](value)
        order = kernel['command']([base[0], 'version', '-t', change['before'], change['after']], timeout=5, value=value, stdout_only=True).decode().strip()
        if order != '<':
            fail('HARDENING_KERNEL_PACKAGE_INVENTORY_CHANGED')
        locator = kernel['kernel_cache_locator'](indexes, package, change['after'], value['architecture'])
        archive = cache / (package + '-' + change['after'] + '.apk')
        if not kernel['journal_present'](archive):
            # Native APK skips zero-installed-size metapackages in ordinary
            # cache downloads. Fetch only these reviewed exact metadata tuples;
            # the signed index, signature and complete payload checks still run.
            fetch = ['--recursive', '--output', str(cache), package + '=' + change['after']] if package in PYTHON_META else ['--output', str(cache), package]
            kernel['command']([*base, 'fetch', *fetch], timeout=10, value=value)
            private_cache(kernel, cache)
        if not kernel['journal_present'](archive):
            fail('HARDENING_KERNEL_RECONCILIATION_REQUIRED')
        canonical = kernel['file_proof'](archive, private=True, limit=MAX_ARCHIVE)
        if canonical['size'] != locator[1]:
            fail('HARDENING_KERNEL_RECONCILIATION_INVALID')
        kernel['command']([base[0], '--no-network', 'verify', str(archive)], timeout=8, value=value)
        manifest = package_manifest(kernel, archive, package, change['after'], value['architecture'])
        if kernel['file_proof'](archive, private=True, limit=MAX_ARCHIVE) != canonical:
            fail('HARDENING_KERNEL_RECONCILIATION_INVALID')
        verify_manifest(kernel, manifest)
        proofs[package] = {**change, 'archive': canonical, 'manifest': manifest}
    if kernel['installed_packages'](value) != current:
        fail('HARDENING_KERNEL_PACKAGE_INVENTORY_CHANGED')
    for proof in proofs.values():
        verify_manifest(kernel, proof['manifest'])
    kernel['current_request'](value)
    result = {'version': VERSION, 'identity': identity, 'originalPrepareHash': state['prepareHash'],
        'originalInventoryHash': hashlib.sha256(encoded(state['transaction']['expectedInstalled'])).hexdigest(),
        'currentInventoryHash': hashlib.sha256(encoded(current)).hexdigest(), 'packages': proofs,
        'candidateArtifactsHash': hashlib.sha256(encoded(state['transaction']['candidateArtifacts'])).hexdigest(),
        'candidateModulesHash': hashlib.sha256(encoded(state['transaction']['candidateModules'])).hexdigest(),
        'bootId': kernel['boot'](), 'checkedAt': int(time.time() * 1000)}
    body = encoded(result)
    if len(body) > MAX_PROOF:
        fail('HARDENING_KERNEL_RECONCILIATION_INVALID')
    proof_hash = hashlib.sha256(body).hexdigest()
    proof_path = directory / ('proof-' + proof_hash + '.json')
    if kernel['journal_present'](proof_path):
        if kernel['read'](proof_path, private=True, limit=MAX_PROOF) != body:
            fail('HARDENING_KERNEL_RECONCILIATION_INVALID')
    else:
        kernel['atomic'](proof_path, body)
    return proof_hash


def execute(kernel, raw):
    if type(raw) is not dict or raw.get('action') not in {'inspect', 'prepare', 'status', 'reboot', 'rollback', 'verify', 'reconcile', 'complete'}:
        fail('HARDENING_KERNEL_REQUEST_UNKNOWN')
    action = raw['action']
    operation = {**raw, 'action': 'verify'} if action in {'reconcile', 'complete'} else raw
    kernel['request'](operation)
    proof_hash = None
    def drift(state, value, current):
        nonlocal proof_hash
        if action not in {'reconcile', 'complete'} or state['phase'] not in {'reboot-intent', 'activated'} or \
                state['reboot'] is None or kernel['boot']() == value['bootId']:
            fail('HARDENING_KERNEL_PACKAGE_INVENTORY_CHANGED')
        proof_hash = prove_package_drift(kernel, state, value, current)
    original_owner, original_drift = kernel.get('MAINTENANCE_COORDINATION'), kernel.get('PACKAGE_DRIFT_PROOF')
    kernel['MAINTENANCE_COORDINATION'] = lambda state, value, committed=False: owner_record(kernel, state, value, committed, action == 'complete')
    kernel['PACKAGE_DRIFT_PROOF'] = drift if action in {'reconcile', 'complete'} else None
    try:
        result = kernel['execute'](operation)
        if action in {'reconcile', 'complete'}:
            if result['phase'] != 'activated' or result['prepareHash'] != raw['prepareHash']:
                fail('HARDENING_KERNEL_RECONCILIATION_INVALID')
            if action == 'complete':
                # Released by the committed-journal hook while the original
                # root flock is still held, only after full verify succeeds.
                owner = valid_owner(kernel['strict_json'](kernel['read'](kernel['ROOT'] / 'maintenance-owner.json', private=True, limit=4096)))
                if owner['phase'] != 'verified' or owner['requestId'] != raw['requestId'] or owner['prepareHash'] != raw['prepareHash']:
                    fail('HARDENING_MAINTENANCE_OWNER_CONFLICT')
            return {'version': VERSION, 'kernel': result, 'proofHash': proof_hash or '0' * 64}
        return result
    finally:
        kernel['MAINTENANCE_COORDINATION'], kernel['PACKAGE_DRIFT_PROOF'] = original_owner, original_drift
