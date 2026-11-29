"""Native fixture adapter; never installed by the product or used in production."""
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import stat
import time

spec = importlib.util.spec_from_file_location('e03_automatic_worker',
    Path(__file__).with_name('test-runtime-automatic-worker.py'))
worker = importlib.util.module_from_spec(spec)
spec.loader.exec_module(worker)
WORKER_SHA256 = 'aa0972c0fc1242b9746fc64e521da943a532c304e36cfe10c644751558f862a7'


def create_file(path, raw, mode):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, mode)
    with os.fdopen(fd, 'wb') as output:
        os.fchmod(output.fileno(), mode)
        output.write(raw)
        output.flush()
        os.fsync(output.fileno())


class AutomaticNativeFixture:
    def __init__(self, module, root, packages):
        self.module, self.root, self.packages = module, root, packages
        self.gate = module.AUTOMATIC_RUNTIME_MAINTENANCE_ENABLED
        self.records = []
        self.created_override_dir = False
        self.override_raw = None
        self.pin = Path('/etc/apt/preferences.d') / ('zz-e03-native-' + root.name[-8:])
        self.pin_raw = None
        assert type(self.gate) is bool and re.fullmatch(r'/tmp/incudal-runtime-library-native-[a-z0-9_]{8}', str(root))
        assert module.command(['systemctl', 'show', worker.SERVICE, '--property=MainPID', '--value'], 20) == '0'
        assert module.command(['systemctl', 'show', worker.SERVICE, '--property=DropInPaths', '--value'], 20) == ''
        self.unit_raw = worker.read_root_file(worker.UNIT, 8192)
        assert b'ExecStart=/usr/bin/python3 -I -B ' + str(worker.SOURCE).encode() + b' --maintain\n' in self.unit_raw
        assert b'TimeoutStartSec=90min\n' in self.unit_raw
        self.unit_sha = hashlib.sha256(self.unit_raw).hexdigest()
        raw = worker.read_root_file(worker.SOURCE, worker.BASE_BYTES)
        _, gate = worker.source_tree(raw)
        assert gate is self.gate
        self.source_sha = hashlib.sha256(raw).hexdigest()
        self.status = Path('/var/lib/incudal-system-security/status.json')

    def setup(self):
        # Keep this run activation-only. No fictitious package revision or
        # obsolete version is introduced to make a package-update test pass.
        assert len(self.packages) <= 20000 and not self.pin.exists() and not self.pin.is_symlink()
        lines = []
        for key, version in sorted(self.packages.items()):
            assert re.fullmatch(r'[a-z0-9+.-]+:[a-z0-9-]+', key)
            assert type(version) is str and re.fullmatch(r'[^\s\x00-\x1f]{1,200}', version)
            lines.append('Package: ' + key + '\nPin: version ' + version + '\nPin-Priority: 1001\n')
        self.pin_raw = ('\n'.join(lines) + '\n').encode()
        assert len(self.pin_raw) <= 1024 * 1024
        create_file(self.pin, self.pin_raw, 0o644)
        if self.gate:
            return  # final enabled candidate uses the original unit directly
        payload = Path(__file__).with_name('test-runtime-automatic-worker.py').read_bytes()
        assert hashlib.sha256(payload).hexdigest() == WORKER_SHA256
        create_file(self.root / 'worker.py', payload, 0o600)
        create_file(self.root / 'worker-output.private.log', b'', 0o600)
        parent = worker.OVERRIDE.parent
        if not parent.exists():
            parent.mkdir(mode=0o755)
            self.created_override_dir = True
        info = parent.lstat()
        assert stat.S_ISDIR(info.st_mode) and info.st_uid == 0 and not info.st_mode & 0o022 and not parent.is_symlink()
        assert not worker.OVERRIDE.exists() and not worker.OVERRIDE.is_symlink()
        self.override_raw = worker.override_bytes({'fixtureRoot': str(self.root)})
        create_file(worker.OVERRIDE, self.override_raw, 0o644)
        self.scope = {'version': 1, 'fixtureRoot': str(self.root),
            'bootId': Path('/proc/sys/kernel/random/boot_id').read_text().strip(),
            'machineSha256': hashlib.sha256(Path('/etc/machine-id').read_bytes()).hexdigest(),
            'sourceSha256': self.source_sha, 'sourceGate': self.gate, 'workerSha256': WORKER_SHA256,
            'unitSha256': self.unit_sha, 'overrideSha256': hashlib.sha256(self.override_raw).hexdigest(),
            'expiresAt': int(time.time()) + 45 * 60}
        create_file(self.root / 'maintain-scope.json', (json.dumps(self.scope, sort_keys=True) + '\n').encode(), 0o600)
        self.module.command(['systemctl', 'daemon-reload'], 30)

    def set_due(self):
        self.module.protected_hash(self.status, private=True)
        value = json.loads(self.status.read_bytes())
        assert type(value) is dict and type(value.get('checkedAt')) is str
        value['nextPatchCheckAt'] = value['checkedAt']
        self.module.persist(value)

    def unit_state(self):
        properties = 'MainPID,ExecMainPID,ExecMainStartTimestampMonotonic,ActiveState,Result,ExecMainStatus'
        raw = self.module.command(['systemctl', 'show', worker.SERVICE, '--property=' + properties], 20)
        result = dict(line.split('=', 1) for line in raw.splitlines() if '=' in line)
        assert set(result) == set(properties.split(','))
        for name in ('MainPID', 'ExecMainPID', 'ExecMainStartTimestampMonotonic', 'ExecMainStatus'):
            assert re.fullmatch(r'[0-9]{1,20}', result[name])
        return result

    def backup_receipts(self):
        result = {}
        for directory in Path('/var/lib/incudal-system-security').glob('runtime-backup-*'):
            assert re.fullmatch(r'runtime-backup-[a-f0-9]{32}', directory.name) and not directory.is_symlink()
            receipt = directory / 'completed.json'
            if receipt.exists():
                result[directory.name] = hashlib.sha256(worker.read_root_file(receipt, 1024 * 1024, private=True)).hexdigest()
        return result

    def run(self, phase, natural=False, expected_exit=0):
        assert phase in ('local', 'idempotent', 'hold', 'bad-receipt', 'shared', 'final')
        assert worker.read_root_file(worker.UNIT, 8192) == self.unit_raw
        assert hashlib.sha256(worker.read_root_file(worker.SOURCE, worker.BASE_BYTES)).hexdigest() == self.source_sha
        before = self.unit_state()
        assert before['MainPID'] == '0'
        old_files = set(self.root.glob('worker-result-*.private.json'))
        status_before = self.status.read_bytes()
        backups_before = self.backup_receipts()
        if natural:
            self.module.command(['systemctl', 'start', 'incudal-system-security.timer'], 30)
        else:
            # A failed product exit is expected in the corrupt-receipt case;
            # --no-block lets the fixture inspect the original result itself.
            self.module.command(['systemctl', 'start', '--no-block', worker.SERVICE], 20)
        deadline = time.monotonic() + 15 * 60
        while time.monotonic() < deadline:
            after = self.unit_state()
            if (int(after['ExecMainStartTimestampMonotonic']) > int(before['ExecMainStartTimestampMonotonic'])
                    and after['MainPID'] == '0' and after['ActiveState'] in ('inactive', 'failed')):
                break
            time.sleep(.5)
        else:
            raise ValueError('E03_AUTOMATIC_NATIVE_UNIT_NOT_COMPLETE')
        assert int(after['ExecMainPID']) > 1 and int(after['ExecMainStatus']) == expected_exit
        assert after['Result'] == ('success' if expected_exit == 0 else 'exit-code')
        report = None
        if not self.gate:
            new_files = set(self.root.glob('worker-result-*.private.json')) - old_files
            assert len(new_files) == 1
            file = new_files.pop()
            report = json.loads(worker.read_root_file(file, 32 * 1024, private=True))
            assert report['productExit'] == expected_exit and report['productMode'] == '--maintain'
            assert report['sourceSha256'] == self.source_sha and report['sourceGate'] is False
            assert report['derivedOnlyConstant'] is True and report['workerPID'] == int(after['ExecMainPID'])
            observation = report['observation']
            assert observation['complete'] is True and observation['calls']['maintain_system_packages'] == 1
            if phase == 'hold':
                assert observation['calls']['apply_patches'] == 0
            else:
                assert observation['applyAutomatic'] == [True]
            if phase in ('local', 'shared', 'final'):
                assert observation['calls']['activate_runtime_libraries'] == 1
                assert observation['calls']['install_runtime_patches'] == 0
            elif phase == 'idempotent':
                assert observation['calls']['install_runtime_patches'] == 0
                assert observation['calls']['activate_runtime_libraries'] <= 1
                if observation['applyReturns'][-1]['kind'] == 'not-due':
                    assert observation['calls']['activate_runtime_libraries'] == 0
                    assert self.status.read_bytes() == status_before
            elif phase == 'bad-receipt':
                assert observation['calls']['recover_runtime_maintenance'] == 1
                assert observation['calls']['activate_runtime_libraries'] == observation['calls']['install_runtime_patches'] == 0
        self.module.protected_hash(self.status, private=True)
        value = json.loads(self.status.read_bytes())
        if phase == 'hold':
            assert self.status.read_bytes() == status_before
        if phase in ('idempotent', 'hold', 'bad-receipt'):
            assert self.backup_receipts() == backups_before
        if phase == 'idempotent':
            self.module.command(['systemctl', 'stop', 'incudal-system-security.timer'], 30)
        assert self.module.debian_installed_packages() == self.packages
        self.records.append({'phase': phase, 'naturalTimer': natural, 'expectedExit': expected_exit,
            'unitBefore': before, 'unitAfter': after, 'sourceGate': self.gate,
            'testDerivedOnlyConstant': not self.gate, 'report': report})
        return value

    def close(self):
        self.module.command(['systemctl', 'stop', 'incudal-system-security.timer'], 30)
        assert self.unit_state()['MainPID'] == '0'  # never kill an active recovery worker
        if self.override_raw is not None:
            assert worker.read_root_file(worker.OVERRIDE, 8192) == self.override_raw
            worker.OVERRIDE.unlink()
            if self.created_override_dir:
                worker.OVERRIDE.parent.rmdir()
            self.module.command(['systemctl', 'daemon-reload'], 30)
        if self.pin_raw is not None:
            assert worker.read_root_file(self.pin, 1024 * 1024) == self.pin_raw
            self.pin.unlink()
        assert worker.read_root_file(worker.UNIT, 8192) == self.unit_raw
        assert hashlib.sha256(worker.read_root_file(worker.SOURCE, worker.BASE_BYTES)).hexdigest() == self.source_sha
        assert self.module.command(['systemctl', 'show', worker.SERVICE, '--property=DropInPaths', '--value'], 20) == ''
        # Restore the actual source policy through the original persistence
        # function; preserve every activation/history field and failure.
        self.module.persist(json.loads(self.status.read_bytes()))
        assert json.loads(self.status.read_bytes())['automaticRuntimeMaintenance']['newTransactionsEnabled'] is self.gate
        create_file(self.root / 'automatic-summary.private.json',
            (json.dumps({'sourceGate': self.gate, 'sourceSha256': self.source_sha,
                         'nativePackageUpdates': False, 'records': self.records}, sort_keys=True) + '\n').encode(), 0o600)
