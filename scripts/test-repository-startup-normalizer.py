#!/usr/bin/env python3
"""Run the actual metadata normalizer in new private Linux roots, never /opt.

The optional original archive adds exact historical or v1.8.15 current helper cases.
Only four fixed path constants are mapped; identity, Git and file checks run.
"""
import contextlib
import argparse
import hashlib
import io
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import tarfile
import tempfile

REPO = Path(__file__).resolve().parents[1]
OLD = b'https://github.com/mastalee928/payincus.git'
NEW = b'https://github.com/masta-lee/mastaincus.git'
HISTORICAL_HELPER = '15fd9cac0a7af20a2a8499b10637c7d3696c99ef1abe81eacce728134011219a'
RECOVERY_A241_HELPER = '9a12a1a9b680ba2b86d6d232f24962aae1dea7bee6c3a93af6f4292f3007e77c'
PREVIOUS_HELPER = '2c2407c17f6997c01e3997fbb040fb302c66a3854346746b08891e9822f1e820'
CURRENT = REPO.joinpath('deploy/incudal-online-task.sh.example').read_bytes()
PRE_BATCH_HELPER = '5ab311eb30e4eff76c6f1fd96939f73bc7315fce9b695a5c10c517d7be4dcf23'
PRE_BATCH_BYTES = REPO.joinpath('scripts/fixtures/recovery-pre-batch-root-helper.sh').read_bytes()
assert hashlib.sha256(PRE_BATCH_BYTES).hexdigest() == PRE_BATCH_HELPER
# Reconstruct the exact preceding official bytes, then pin the entire result.
# This is real retained code, not a fabricated helper authorized by a test hash.
PREVIOUS_BYTES = re.sub(rb'^verify_shared_env_alias\(\) \{\n.*?^\}\n\n', b'', PRE_BATCH_BYTES, flags=re.M | re.S)
PREVIOUS_BYTES = PREVIOUS_BYTES.replace(
    b'    [[ "$target" == "$app_dir/"* ]] || verify_shared_env_alias "$link" "$target" "$app_dir" ||\n      fail "release symlink escapes the sealed tree"',
    b'    [[ "$target" == "$app_dir/"* ]] || fail "release symlink escapes the sealed tree"')
assert hashlib.sha256(PREVIOUS_BYTES).hexdigest() == PREVIOUS_HELPER
INSTALLER = REPO.joinpath('scripts/install-panel.sh').read_text()
BEGIN, END = "<<'INCUDAL_RETIRED_HELPER_PY'\n", '\nINCUDAL_RETIRED_HELPER_PY'
assert INSTALLER.count(BEGIN) == 1 and INSTALLER.count(END) == 1
NORMALIZER = INSTALLER.split(BEGIN, 1)[1].split(END, 1)[0] + '\n'
pins = re.search(r'PINNED_STARTUP_HELPERS = frozenset\(\{(.*?)\}\)', NORMALIZER, re.S)
assert pins and set(re.findall(r"'([a-f0-9]{64})'", pins[1])) == {
    hashlib.sha256(CURRENT).hexdigest(), PRE_BATCH_HELPER, PREVIOUS_HELPER, HISTORICAL_HELPER,
}


def write(path, raw, mode=0o600):
    with path.open('xb') as file:
        os.fchmod(file.fileno(), mode)
        file.write(raw)
        file.flush()
        os.fsync(file.fileno())


def git(root, home, *args):
    result = subprocess.run(['/usr/bin/git', '-C', str(root), *args],
                            stdin=subprocess.DEVNULL, capture_output=True, timeout=15,
                            env={'PATH': '/usr/sbin:/usr/bin:/sbin:/bin',
                                 'HOME': str(home), 'LC_ALL': 'C', 'GIT_OPTIONAL_LOCKS': '0'})
    assert result.returncode == 0


def normalize(root, seals, helpers, home, before_recheck=None):
    body = NORMALIZER
    for name, path in [('ROOT', root), ('SEALS', seals), ('HELPERS', helpers), ('HOME', home)]:
        matches = re.findall(r'^' + name + r' = .+$', body, re.M)
        assert len(matches) == 1
        body = body.replace(matches[0], name + ' = ' + repr(str(path)))
    out, err, status, fired = io.StringIO(), io.StringIO(), 0, False
    def trace(frame, event, arg):
        nonlocal fired
        if before_recheck is not None and not fired and event == 'call' and \
           frame.f_code.co_filename == '<actual-repository-normalizer>' and frame.f_code.co_name == 'recheck':
            fired = True
            before_recheck()
        return trace
    previous_trace = sys.gettrace()
    try:
        if before_recheck is not None: sys.settrace(trace)
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            exec(compile(body, '<actual-repository-normalizer>', 'exec'), {'__name__': '__main__'})
    except SystemExit as failure:
        status = failure.code
    finally:
        sys.settrace(previous_trace)
    assert before_recheck is None or fired
    return status, out.getvalue(), err.getvalue()


def case(stage, label, source=CURRENT, seal='valid', atomic=False, origin=NEW,
         installed_converted=False, mutation=None, accepted=True, installed_override=None, secure=None):
    folder = stage / label
    folder.mkdir(mode=0o700)
    root, seals, helpers, home = (folder / leaf for leaf in ('app', 'seals', 'helpers', 'cache'))
    for path in (root, seals, helpers, home):
        path.mkdir(mode=0o700)
    app = root
    if atomic:
        (root / 'releases').mkdir(mode=0o700)
        app = root / 'releases' / 'test-release'
        app.mkdir(mode=0o700)
        (root / 'current').symlink_to('releases/test-release')
    (app / 'deploy').mkdir(mode=0o700)
    template = app / 'deploy' / 'incudal-online-task.sh.example'
    write(template, source, 0o644)
    git(root, home, 'init', '--quiet')
    git(root, home, 'remote', 'add', 'origin', origin.decode())
    for sample in (root / '.git' / 'hooks').glob('*.sample'):
        sample.chmod(0o644)
    convertible = OLD in source and NEW not in source
    converted = source.replace(OLD, NEW) if convertible else source
    installed = helpers / 'incudal-online-task'
    write(installed, installed_override if installed_override is not None else (converted if installed_converted else source), 0o755)
    if secure is not None:
        secure_file = helpers / 'database-secure-task'
        secure_bytes = installed_override if installed_override is not None else CURRENT
        write(secure_file, secure_bytes + (b'\n# modified\n' if secure == 'changed' else b''), 0o755)
        if secure == 'writable': secure_file.chmod(0o777)
        elif secure == 'hardlink': os.link(secure_file, folder / 'secure-extra-link')
        else: assert secure in ('matching', 'changed')
    key = hashlib.sha256(str(app).encode()).hexdigest()
    seal_path = seals / (key + '.sha256')
    if seal in ('valid', 'old', 'malformed', 'missing-links'):
        digest = hashlib.sha256(source).hexdigest() if seal in ('valid', 'missing-links') else HISTORICAL_HELPER
        raw = (digest + '  ./deploy/incudal-online-task.sh.example\n').encode()
        write(seal_path, b'invalid\n' if seal == 'malformed' else raw)
        if seal != 'missing-links':
            write(seals / (key + '.sha256.links'), b'')
    elif seal == 'flat-only':
        flat_key = hashlib.sha256(str(root).encode()).hexdigest()
        write(seals / (flat_key + '.sha256'),
              (HISTORICAL_HELPER + '  ./deploy/incudal-online-task.sh.example\n').encode())
        write(seals / (flat_key + '.sha256.links'), b'')
    else:
        assert seal == 'missing'
    marker = home / 'unexpected-execution'
    sentinel = home / 'sentinel.sh'
    write(sentinel, ('#!/bin/sh\nprintf x >> ' + str(marker) + '\n').encode(), 0o755)
    if mutation == 'installed-bytes':
        with installed.open('ab') as file: file.write(b'\n# changed\n')
    elif mutation == 'source-bytes':
        with template.open('ab') as file: file.write(b'\n# changed\n')
    elif mutation == 'source-writable':
        template.chmod(0o666)
    elif mutation == 'installed-writable':
        installed.chmod(0o777)
    elif mutation == 'source-hardlink':
        os.link(template, folder / 'extra-link')
    elif mutation == 'source-symlink':
        original = template.with_name('original-source')
        template.rename(original)
        template.symlink_to(original.name)
    elif mutation == 'parent-writable':
        (app / 'deploy').chmod(0o777)
    elif mutation == 'local-filter':
        git(root, home, 'config', '--local', 'filter.test.clean', str(sentinel))
    elif mutation == 'global-filter':
        write(home / '.gitconfig', ('[filter "lfs"]\n\tclean = ' + str(sentinel) +
                                   '\n\tsmudge = ' + str(sentinel) + '\n\tprocess = ' + str(sentinel) + '\n').encode())
    elif mutation == 'global-hooks':
        write(home / '.gitconfig', ('[core]\n\thooksPath = ' + str(home) + '\n').encode())
    elif mutation == 'global-include':
        included = home / 'included-config'
        write(included, b'[user]\n\tname = test\n')
        write(home / '.gitconfig', ('[include]\n\tpath = ' + str(included) + '\n').encode())
    elif mutation == 'url-rewrite':
        git(root, home, 'config', '--local', 'url.https://untrusted.invalid/.insteadOf', NEW.decode())
    elif mutation == 'duplicate-origin':
        git(root, home, 'config', '--local', '--add', 'remote.origin.url', OLD.decode())
    elif mutation == 'executable-hook':
        write(root / '.git' / 'hooks' / 'pre-push', sentinel.read_bytes(), 0o755)
    else:
        assert mutation is None or mutation in ('recheck-source-swap', 'recheck-installed-swap',
                                                'recheck-config-change', 'recheck-current-change')
    before_source = template.read_bytes()
    before_installed = installed.read_bytes()
    before_local = (root / '.git' / 'config').read_bytes()
    before_global = (home / '.gitconfig').read_bytes() if (home / '.gitconfig').exists() else None
    before_seals = {path.name: path.read_bytes() for path in seals.iterdir()}
    race = {}
    def named_identity(path):
        info = path.lstat()
        return (info.st_dev, info.st_ino, info.st_uid, info.st_gid, info.st_mode,
                info.st_nlink, info.st_size, info.st_mtime_ns, info.st_ctime_ns)
    def change_after_read():
        if mutation in ('recheck-source-swap', 'recheck-installed-swap'):
            target = template if mutation == 'recheck-source-swap' else installed
            replacement = target.with_name('race-replacement')
            write(replacement, target.read_bytes(), stat.S_IMODE(target.stat().st_mode))
            replacement.replace(target)
        elif mutation == 'recheck-config-change':
            with (root / '.git' / 'config').open('ab') as file: file.write(b'\n# concurrent edit\n')
        elif mutation == 'recheck-current-change':
            assert atomic
            other = root / 'releases' / 'other-release'
            other.mkdir(mode=0o700)
            link = root / 'new-current'
            link.symlink_to('releases/other-release')
            link.replace(root / 'current')
        else:
            raise AssertionError(mutation)
        race['source'] = template.read_bytes()
        race['installed'] = installed.read_bytes()
        race['config'] = (root / '.git' / 'config').read_bytes()
        race['identities'] = {str(path): named_identity(path) for path in [template, installed, root / '.git' / 'config']}
        if atomic:
            race['current'] = (named_identity(root / 'current'), os.readlink(root / 'current'))
    racing = mutation is not None and mutation.startswith('recheck-')
    status, out, err = normalize(root, seals, helpers, home, change_after_read if racing else None)
    assert status == (0 if accepted else 1), label
    assert not out and err == ('' if accepted else 'INCUDAL_RETIRED_HELPER_REFUSED\n'), label
    assert template.read_bytes() == race.get('source', before_source), label
    source_digest = hashlib.sha256(source).hexdigest()
    retained = secure == 'matching' and (
        source_digest == HISTORICAL_HELPER and installed_override in (CURRENT, PRE_BATCH_BYTES, PREVIOUS_BYTES)
        or source_digest == RECOVERY_A241_HELPER and installed_override in (CURRENT, PRE_BATCH_BYTES)
        or source_digest == PREVIOUS_HELPER and installed_override in (CURRENT, PRE_BATCH_BYTES)
        or source_digest == PRE_BATCH_HELPER and installed_override == CURRENT)
    expected_installed = before_installed if retained else (converted if origin == NEW else source)
    assert installed.read_bytes() == (expected_installed if accepted else race.get('installed', before_installed)), label
    assert (root / '.git' / 'config').read_bytes() == race.get('config', before_local), label
    assert ((home / '.gitconfig').read_bytes() if (home / '.gitconfig').exists() else None) == before_global, label
    assert {path.name: path.read_bytes() for path in seals.iterdir()} == before_seals, label
    if racing:
        assert {name: named_identity(Path(name)) for name in race['identities']} == race['identities'], label
        if atomic:
            assert (named_identity(root / 'current'), os.readlink(root / 'current')) == race['current'], label
    assert not marker.exists(), label
    assert not list(helpers.glob('.incudal-online-task.repository-*')), label
    print('PASS repository startup:', label, flush=True)


def root_task_gate(stage, label, mode, seal_state, node):
    """Execute the mapped actual root wrapper with positive and refusal controls.

    Its own constants and maintenance paths point only into this new fixture.
    The ordinary seal command prepares a valid baseline before tamper cases.
    """
    folder = stage / label
    folder.mkdir(mode=0o700)
    root, seals, helpers, home = (folder / leaf for leaf in ('app', 'seals', 'helpers', 'cache'))
    for path in (root, seals, helpers, home): path.mkdir(mode=0o700)
    (root / 'deploy').mkdir(mode=0o700)
    template = root / 'deploy' / 'incudal-online-task.sh.example'
    write(template, CURRENT, 0o644)
    write(root / 'package.json', b'{"type":"commonjs"}\n', 0o644)
    scripts = root / 'server' / 'dist' / 'scripts'
    scripts.mkdir(mode=0o700, parents=True)
    marker = folder / 'worker-executed'
    worker = ('require("node:fs").writeFileSync(' + repr(str(marker)) + ', "executed");process.exit(99);\n').encode()
    for name in ('run-system-update-task.js', 'rollback-system-update-task.js'):
        write(scripts / name, worker, 0o644)
    git(root, home, 'init', '--quiet')
    git(root, home, 'remote', 'add', 'origin', NEW.decode())
    for sample in (root / '.git' / 'hooks').glob('*.sample'): sample.chmod(0o644)
    write(helpers / 'incudal-online-task', CURRENT, 0o755)
    write(helpers / 'systemctl', b'#!/bin/sh\nexit 98\n', 0o755)
    (helpers / 'ota-path').mkdir(mode=0o700)
    write(helpers / 'ota-path' / 'chown', b'#!/bin/sh\nexit 98\n', 0o755)
    body = CURRENT.decode()
    for name, path in [('INSTALL_DIR', root), ('MANIFEST_DIR', seals), ('HELPER_DIR', helpers), ('ROOT_CACHE_DIR', home)]:
        matches = re.findall(r'^readonly ' + name + r'="[^"]+"$', body, re.M)
        assert len(matches) == 1
        body = body.replace(matches[0], 'readonly ' + name + '="' + str(path) + '"')
    for old, new in [('/var/lib/incudal-platform-operation.lock', str(folder / 'operation.lock')),
                     ('/var/lib/incudal-backup/recovery-hold.json', str(folder / 'no-recovery-hold')),
                     ('/var/lib/incudal-gateway-controller/enrollment.json', str(folder / 'no-enrollment')),
                     ('/var/lib/incudal-database/migration.url', str(folder / 'no-migration-url')),
                     ('/usr/local/libexec/incudal/legacy-database-startup.mjs', str(folder / 'no-legacy-database-startup.mjs'))]:
        assert old in body
        body = body.replace(old, new)
    # Build runners use setup-node's tool cache before a panel installer has
    # supplied /usr/bin/node. Only this private wrapper uses the copied tool.
    assert '/usr/bin/node' in body
    body = body.replace('/usr/bin/node', str(node))
    driver = folder / 'actual-root-helper.sh'
    write(driver, body.encode(), 0o755)
    def run(action, *args):
        return subprocess.run(['/usr/bin/bash', str(driver), action, *args], stdin=subprocess.DEVNULL,
                              capture_output=True, timeout=30,
                              env={'PATH': '/usr/sbin:/usr/bin:/sbin:/bin', 'HOME': str(home), 'LC_ALL': 'C'})
    if seal_state != 'missing':
        if seal_state == 'old': template.write_bytes(b'# authentic previous tree fixture\n')
        prepared = run('seal')
        assert prepared.returncode == 0, label
        if seal_state == 'old': template.write_bytes(CURRENT)
        elif seal_state == 'runtime-changed':
            with (scripts / 'run-system-update-task.js').open('ab') as file: file.write(b'\n// altered runtime\n')
        elif seal_state != 'valid':
            raise AssertionError(seal_state)
    status, out, err = normalize(root, seals, helpers, home)
    assert status == 0 and not out and not err, label
    before_seals = {path.name: path.read_bytes() for path in seals.iterdir()}
    result = run(mode, '1')
    if seal_state == 'valid':
        if result.returncode != 99 or not marker.exists() or marker.read_bytes() != b'executed':
            # This wrapper has only fixture paths, a literal worker and an empty
            # environment. Preserve its bounded failure, never live service logs.
            print(json.dumps({'phase': 'root-fixture-worker-diagnostic', 'label': label,
                              'exitCode': result.returncode, 'workerMarkerExists': marker.exists(),
                              'systemNodeExists': Path('/usr/bin/node').exists(),
                              'systemNodeExecutable': os.access('/usr/bin/node', os.X_OK),
                              'fixtureNodeExecutable': os.access(node, os.X_OK),
                              'stderrSuffix': result.stderr[-1024:].decode('utf-8', 'replace').replace(str(folder), '<fixture>')}),
                  flush=True)
        assert result.returncode == 99 and marker.read_bytes() == b'executed', label
        assert b'trusted manifest' not in result.stderr, label
    else:
        assert result.returncode != 0 and b'trusted manifest' in result.stderr, label
        assert not marker.exists(), label
    assert template.read_bytes() == CURRENT, label
    assert {path.name: path.read_bytes() for path in seals.iterdir()} == before_seals, label
    print('PASS actual root task gate:', label, flush=True)


def copy_node(source, stage):
    """Copy the explicitly selected test tool, without changing a system path."""
    source = Path(source)
    assert source.is_absolute()
    fd = os.open(source, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    fields = ('st_dev', 'st_ino', 'st_uid', 'st_gid', 'st_mode', 'st_nlink',
              'st_size', 'st_mtime_ns', 'st_ctime_ns')
    facts = lambda info: tuple(getattr(info, key) for key in fields)
    target = stage / 'node-fixture'
    digest = hashlib.sha256()
    try:
        before = os.fstat(fd)
        assert stat.S_ISREG(before.st_mode) and before.st_nlink == 1 and \
               not before.st_mode & 0o022 and before.st_mode & 0o111 and 0 < before.st_size <= 256 * 1024 * 1024
        assert facts(source.lstat()) == facts(before)
        with target.open('xb') as output:
            os.fchmod(output.fileno(), 0o755)
            total = 0
            while True:
                block = os.read(fd, 1024 * 1024)
                if not block: break
                if not total: assert block.startswith(b'\x7fELF')
                total += len(block)
                assert total <= before.st_size
                output.write(block)
                digest.update(block)
            assert total == before.st_size
            output.flush()
            os.fsync(output.fileno())
        assert facts(os.fstat(fd)) == facts(before) and facts(source.lstat()) == facts(before)
    finally:
        os.close(fd)
    assert target.stat().st_uid == target.stat().st_gid == 0 and target.stat().st_nlink == 1
    with target.open('rb') as file: assert hashlib.file_digest(file, 'sha256').hexdigest() == digest.hexdigest()
    return target, digest.hexdigest()


def main():
    assert sys.platform.startswith('linux') and os.geteuid() == 0
    parent = Path('/root').lstat()
    assert stat.S_ISDIR(parent.st_mode) and parent.st_uid == parent.st_gid == 0 and not parent.st_mode & 0o022
    parser = argparse.ArgumentParser()
    parser.add_argument('legacy_archive', nargs='?')
    parser.add_argument('--legacy-helper', help='exact original helper bytes already verified from the retained archive')
    parser.add_argument('--recovery-helper', help='exact frozen a241 recovery helper; its original seal remains required')
    parser.add_argument('--node', default='/usr/bin/node', help='absolute resolved Node from the installed system or current build toolchain')
    args = parser.parse_args()
    assert not (args.legacy_archive and args.legacy_helper)
    historical = None
    baseline_current = None
    if args.legacy_archive is not None:
        with tarfile.open(args.legacy_archive, 'r:gz') as archive:
            member = archive.getmember('./deploy/incudal-online-task.sh.example')
            assert member.isfile() and 0 < member.size <= 65536
            original = archive.extractfile(member).read()
            identity = (len(original), hashlib.sha256(original).hexdigest())
            if identity == (15127, HISTORICAL_HELPER):
                historical = original
            else:
                assert identity == (20681, 'c2a63020a260a24eeae8a1cd583c422a4918e3cd2365e62df8dd339989ed9ea4')
                assert original == CURRENT, 'original v1.8.15 helper must match its exact retained current bytes'
                baseline_current = original
    elif args.legacy_helper:
        historical = Path(args.legacy_helper).read_bytes()
        assert len(historical) == 15127 and hashlib.sha256(historical).hexdigest() == HISTORICAL_HELPER
    recovery = None
    recovery_path = Path(args.recovery_helper) if args.recovery_helper else REPO / 'scripts/fixtures/recovery-a241-root-helper.sh'
    recovery = recovery_path.read_bytes()
    assert len(recovery) == 16323 and hashlib.sha256(recovery).hexdigest() == RECOVERY_A241_HELPER
    count = 0
    with tempfile.TemporaryDirectory(prefix='incudal-repository-startup-test-', dir='/root') as temp:
        stage = Path(temp)
        node, node_sha = copy_node(args.node, stage)
        scenarios = [
            ('preceding-official-flat-no-seal', {'source': PREVIOUS_BYTES, 'seal': 'missing'}),
            ('preceding-official-atomic-sealed', {'source': PREVIOUS_BYTES, 'atomic': True}),
            ('preceding-official-source-tamper-refused', {'source': PREVIOUS_BYTES, 'seal': 'missing', 'mutation': 'source-bytes', 'accepted': False}),
            ('preceding-official-installed-tamper-refused', {'source': PREVIOUS_BYTES, 'seal': 'missing', 'mutation': 'installed-bytes', 'accepted': False}),
            ('flat-current-sealed', {}),
            ('flat-current-old-seal', {'seal': 'old'}),
            ('flat-current-missing-seal', {'seal': 'missing'}),
            ('atomic-current-flat-only-seal', {'seal': 'flat-only', 'atomic': True}),
            ('atomic-current-sealed', {'atomic': True}),
            ('current-source-changed-old-seal', {'seal': 'old', 'mutation': 'source-bytes', 'accepted': False}),
            ('current-source-changed-no-seal', {'seal': 'missing', 'mutation': 'source-bytes', 'accepted': False}),
            ('installed-changed-no-seal', {'seal': 'missing', 'mutation': 'installed-bytes', 'accepted': False}),
            ('unrecognized-valid-source-seal', {'source': CURRENT + b'\n# authenticated future helper\n'}),
            ('unrecognized-no-seal-refused', {'source': CURRENT + b'\n# unknown\n', 'seal': 'missing', 'accepted': False}),
            ('unrecognized-old-seal-refused', {'source': CURRENT + b'\n# unknown\n', 'seal': 'old', 'accepted': False}),
            ('unrecognized-malformed-seal-refused', {'source': CURRENT + b'\n# unknown\n', 'seal': 'malformed', 'accepted': False}),
            ('unrecognized-missing-links-refused', {'source': CURRENT + b'\n# unknown\n', 'seal': 'missing-links', 'accepted': False}),
            ('source-writable-refused', {'mutation': 'source-writable', 'accepted': False}),
            ('source-hardlink-refused', {'mutation': 'source-hardlink', 'accepted': False}),
            ('source-symlink-refused', {'mutation': 'source-symlink', 'accepted': False}),
            ('parent-writable-refused', {'mutation': 'parent-writable', 'accepted': False}),
            ('installed-writable-refused', {'mutation': 'installed-writable', 'accepted': False}),
            ('no-seal-local-filter-refused', {'seal': 'missing', 'mutation': 'local-filter', 'accepted': False}),
            ('no-seal-global-filter-never-executed', {'seal': 'missing', 'mutation': 'global-filter'}),
            ('no-seal-global-hooks-refused', {'seal': 'missing', 'mutation': 'global-hooks', 'accepted': False}),
            ('no-seal-global-include-refused', {'seal': 'missing', 'mutation': 'global-include', 'accepted': False}),
            ('no-seal-url-rewrite-refused', {'seal': 'missing', 'mutation': 'url-rewrite', 'accepted': False}),
            ('no-seal-duplicate-origin-refused', {'seal': 'missing', 'mutation': 'duplicate-origin', 'accepted': False}),
            ('no-seal-executable-hook-refused', {'seal': 'missing', 'mutation': 'executable-hook', 'accepted': False}),
            ('custom-origin-refused', {'origin': b'https://untrusted.invalid/project.git', 'seal': 'missing', 'accepted': False}),
            ('recheck-source-name-swap-refused', {'seal': 'missing', 'mutation': 'recheck-source-swap', 'accepted': False}),
            ('recheck-installed-name-swap-refused', {'seal': 'missing', 'mutation': 'recheck-installed-swap', 'accepted': False}),
            ('recheck-config-edit-refused', {'seal': 'missing', 'mutation': 'recheck-config-change', 'accepted': False}),
            ('recheck-current-switch-refused', {'seal': 'missing', 'atomic': True, 'mutation': 'recheck-current-change', 'accepted': False}),
        ]
        scenarios += [
            ('pre-batch-retained-current-secure', {'source': PRE_BATCH_BYTES, 'installed_override': CURRENT, 'secure': 'matching'}),
            ('pre-batch-current-without-proof-refused', {'source': PRE_BATCH_BYTES, 'installed_override': CURRENT, 'accepted': False}),
            ('previous-retained-current-secure', {'source': PREVIOUS_BYTES, 'installed_override': CURRENT, 'secure': 'matching'}),
            ('previous-retained-pre-batch-secure', {'source': PREVIOUS_BYTES, 'installed_override': PRE_BATCH_BYTES, 'secure': 'matching'}),
            ('current-source-older-launcher-refused', {'source': CURRENT, 'installed_override': PRE_BATCH_BYTES, 'secure': 'matching', 'accepted': False}),
        ]
        if baseline_current is not None:
            scenarios.extend([
                ('original-v15-current-flat-sealed', {'source': baseline_current}),
                ('original-v15-current-atomic-sealed', {'source': baseline_current, 'atomic': True}),
                ('original-v15-current-source-tamper-refused', {'source': baseline_current, 'mutation': 'source-bytes', 'accepted': False}),
                ('original-v15-current-older-launcher-refused', {'source': baseline_current, 'installed_override': PRE_BATCH_BYTES, 'secure': 'matching', 'accepted': False}),
            ])
        if historical is not None:
            scenarios.extend([
                ('original-retained-previous-secure', {'source': historical, 'seal': 'missing', 'installed_override': PREVIOUS_BYTES, 'secure': 'matching'}),
                ('original-retained-previous-secure-without-proof-refused', {'source': historical, 'seal': 'missing', 'installed_override': PREVIOUS_BYTES, 'accepted': False}),
                ('original-flat-old-origin', {'source': historical, 'origin': OLD, 'seal': 'missing'}),
                ('original-flat-new-origin', {'source': historical, 'seal': 'missing'}),
                ('original-atomic-new-origin-no-seal', {'source': historical, 'seal': 'flat-only', 'atomic': True}),
                ('original-converted-to-old-origin', {'source': historical, 'origin': OLD, 'installed_converted': True, 'seal': 'missing'}),
                ('original-converted-new-origin', {'source': historical, 'installed_converted': True, 'seal': 'missing'}),
                ('original-changed-no-seal-refused', {'source': historical, 'seal': 'missing', 'mutation': 'source-bytes', 'accepted': False}),
                ('original-recheck-swap-cleans-own-temp', {'source': historical, 'seal': 'missing', 'mutation': 'recheck-installed-swap', 'accepted': False}),
                ('original-retained-secure-new-origin', {'source': historical, 'seal': 'missing', 'installed_override': CURRENT, 'secure': 'matching'}),
                ('original-retained-secure-old-origin', {'source': historical, 'seal': 'missing', 'origin': OLD, 'installed_override': CURRENT, 'secure': 'matching'}),
                ('original-retained-secure-missing-proof-refused', {'source': historical, 'seal': 'missing', 'installed_override': CURRENT, 'accepted': False}),
                ('original-retained-secure-changed-proof-refused', {'source': historical, 'seal': 'missing', 'installed_override': CURRENT, 'secure': 'changed', 'accepted': False}),
                ('original-retained-secure-writable-proof-refused', {'source': historical, 'seal': 'missing', 'installed_override': CURRENT, 'secure': 'writable', 'accepted': False}),
                ('original-retained-secure-hardlink-proof-refused', {'source': historical, 'seal': 'missing', 'installed_override': CURRENT, 'secure': 'hardlink', 'accepted': False}),
                ('unknown-source-retained-secure-refused', {'source': historical + b'\n# unknown\n', 'installed_override': CURRENT, 'secure': 'matching', 'accepted': False}),
                ('original-retained-secure-current-recheck-refused', {'source': historical, 'seal': 'missing', 'atomic': True, 'mutation': 'recheck-current-change', 'installed_override': CURRENT, 'secure': 'matching', 'accepted': False}),
            ])
        if recovery is not None:
            scenarios += [
                ('recovery-a241-pre-batch-secure', {'source': recovery, 'installed_override': PRE_BATCH_BYTES, 'secure': 'matching'}),
                ('recovery-a241-pre-batch-missing-proof-refused', {'source': recovery, 'installed_override': PRE_BATCH_BYTES, 'accepted': False}),
                ('recovery-a241-current-secure-flat', {'source': recovery, 'installed_override': CURRENT, 'secure': 'matching'}),
                ('recovery-a241-current-secure-atomic', {'source': recovery, 'atomic': True, 'installed_override': CURRENT, 'secure': 'matching'}),
                ('recovery-a241-current-secure-old-origin', {'source': recovery, 'atomic': True, 'origin': OLD, 'installed_override': CURRENT, 'secure': 'matching'}),
                ('recovery-a241-missing-seal-refused', {'source': recovery, 'seal': 'missing', 'installed_override': CURRENT, 'secure': 'matching', 'accepted': False}),
                ('recovery-a241-missing-links-refused', {'source': recovery, 'seal': 'missing-links', 'installed_override': CURRENT, 'secure': 'matching', 'accepted': False}),
                ('recovery-a241-malformed-seal-refused', {'source': recovery, 'seal': 'malformed', 'installed_override': CURRENT, 'secure': 'matching', 'accepted': False}),
                ('recovery-a241-old-seal-refused', {'source': recovery, 'seal': 'old', 'installed_override': CURRENT, 'secure': 'matching', 'accepted': False}),
                ('recovery-a241-missing-secure-copy-refused', {'source': recovery, 'installed_override': CURRENT, 'accepted': False}),
                ('recovery-a241-changed-secure-copy-refused', {'source': recovery, 'installed_override': CURRENT, 'secure': 'changed', 'accepted': False}),
                ('recovery-a241-writable-secure-copy-refused', {'source': recovery, 'installed_override': CURRENT, 'secure': 'writable', 'accepted': False}),
                ('recovery-a241-hardlink-secure-copy-refused', {'source': recovery, 'installed_override': CURRENT, 'secure': 'hardlink', 'accepted': False}),
                ('recovery-a241-previous-secure-refused', {'source': recovery, 'installed_override': PREVIOUS_BYTES, 'secure': 'matching', 'accepted': False}),
                ('recovery-a241-unknown-source-refused', {'source': recovery + b'\n# unknown\n', 'installed_override': CURRENT, 'secure': 'matching', 'accepted': False}),
                ('recovery-a241-current-recheck-refused', {'source': recovery, 'atomic': True, 'mutation': 'recheck-current-change', 'installed_override': CURRENT, 'secure': 'matching', 'accepted': False}),
            ]
        for label, kwargs in scenarios:
            case(stage, label, **kwargs)
            count += 1
        for mode in ('update', 'rollback'):
            for seal_state in ('missing', 'old', 'runtime-changed', 'valid'):
                root_task_gate(stage, mode + '-' + seal_state, mode, seal_state, node)
                count += 1
        with node.open('rb') as file: assert hashlib.file_digest(file, 'sha256').hexdigest() == node_sha
    print('PASS native repository startup:', count, 'cases; only new private roots modified', flush=True)


if __name__ == '__main__':
    main()
