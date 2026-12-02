"""Native fixture adapter; never installed by the product or used in production."""
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import stat
import sys
import time

_DIAGNOSTIC_MODULE_CODE = sys._getframe().f_code

spec = importlib.util.spec_from_file_location('e03_automatic_worker',
    Path(__file__).with_name('test-runtime-automatic-worker.py'))
worker = importlib.util.module_from_spec(spec)
spec.loader.exec_module(worker)
WORKER_SHA256 = 'eb29f08aca2388cfb60e77371d0243fdb4c249d150bb8d83ad0a79ab20e220ec'
LAST_DIAGNOSTIC = {'phase': 'prepare', 'unitBefore': None, 'unitLatest': None}


def create_file(path, raw, mode):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, mode)
    with os.fdopen(fd, 'wb') as output:
        os.fchmod(output.fileno(), mode)
        output.write(raw)
        output.flush()
        os.fsync(output.fileno())


def worker_state(module):
    properties = 'MainPID,ExecMainPID,ExecMainStartTimestampMonotonic,ActiveState,Result,ExecMainStatus'
    raw = module.command(['systemctl', 'show', worker.SERVICE, '--property=' + properties], 20)
    result = dict(line.split('=', 1) for line in raw.splitlines() if '=' in line)
    assert set(result) == set(properties.split(','))
    for name in ('MainPID', 'ExecMainPID', 'ExecMainStartTimestampMonotonic', 'ExecMainStatus'):
        assert re.fullmatch(r'[0-9]{1,20}', result[name])
    return result


def wait_worker_idle(module, deadline):
    # Stopping the timer prevents another tick; it does not stop its active
    # oneshot. Preserve that worker and wait for its actual natural exit.
    first = None
    while time.monotonic() < deadline:
        state = worker_state(module)
        if first is None:
            first = state
            LAST_DIAGNOSTIC['unitBefore'] = first
        LAST_DIAGNOSTIC['unitLatest'] = state
        if state['MainPID'] == '0' and state['ActiveState'] in ('inactive', 'failed'):
            return {'unitBefore': first, 'unitAfter': state}
        time.sleep(.5)
    raise ValueError('E03_AUTOMATIC_NATIVE_UNIT_NOT_COMPLETE')


def wait_check_due(module, status, deadline):
    # persist() deliberately schedules a failed/pending receipt for retry.
    # Await that real deadline within the existing phase window rather than
    # treating the first not-due tick as a failed library activation.
    began = time.monotonic()
    while time.monotonic() < deadline:
        value = json.loads(worker.read_root_file(status, 128 * 1024, private=True))
        assert type(value) is dict
        if module.security_patch_check_due(value):
            return time.monotonic() - began
        time.sleep(.5)
    raise ValueError('E03_AUTOMATIC_NATIVE_CHECK_NOT_DUE')


def ensure_status(module, status):
    # A fresh timer may not have run before this fixture stops it. Create only
    # a genuinely absent receipt, through the original full inventory/persist
    # path; an existing failure, unsafe file or racing creation stays intact.
    try:
        module.protected_hash(status, private=True)
    except FileNotFoundError:
        if status.is_symlink() or status.exists():
            raise
        module.persist(module.inventory(all_loaded_code=True))
        module.protected_hash(status, private=True)


class AutomaticNativeFixture:
    def __init__(self, module, root, packages):
        LAST_DIAGNOSTIC.update(phase='setup', unitBefore=None, unitLatest=None)
        self.module, self.root, self.packages = module, root, packages
        self.gate = module.AUTOMATIC_RUNTIME_MAINTENANCE_ENABLED
        self.records = []
        self.created_override_dir = False
        self.override_raw = None
        self.pin = Path('/etc/apt/preferences.d') / ('zz-e03-native-' + root.name[-8:])
        self.pin_raw = None
        assert type(self.gate) is bool and re.fullmatch(r'/tmp/incudal-runtime-library-native-[a-z0-9_]{8}', str(root))
        main_pid = module.command(['systemctl', 'show', worker.SERVICE, '--property=MainPID', '--value'], 20)
        LAST_DIAGNOSTIC['unitBefore'] = LAST_DIAGNOSTIC['unitLatest'] = {'MainPID': main_pid}
        assert main_pid == '0'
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
        LAST_DIAGNOSTIC['phase'] = 'setup'
        ensure_status(self.module, self.status)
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
        return worker_state(self.module)

    def backup_receipts(self):
        result = {}
        for directory in Path('/var/lib/incudal-system-security').glob('runtime-backup-*'):
            assert re.fullmatch(r'runtime-backup-[a-f0-9]{32}', directory.name) and not directory.is_symlink()
            receipt = directory / 'completed.json'
            if receipt.exists():
                result[directory.name] = hashlib.sha256(worker.read_root_file(receipt, 1024 * 1024, private=True)).hexdigest()
        return result

    def run(self, phase, natural=False, expected_exit=0, deadline=None):
        assert phase in ('local', 'idempotent', 'hold', 'bad-receipt', 'shared', 'final')
        latest_deadline = time.monotonic() + 15 * 60
        if deadline is None:
            deadline = latest_deadline
        else:
            assert type(deadline) is float and deadline <= latest_deadline
        LAST_DIAGNOSTIC.update(phase=phase, unitBefore=None, unitLatest=None)
        assert worker.read_root_file(worker.UNIT, 8192) == self.unit_raw
        assert hashlib.sha256(worker.read_root_file(worker.SOURCE, worker.BASE_BYTES)).hexdigest() == self.source_sha
        due_wait = wait_check_due(self.module, self.status, deadline) if phase in ('local', 'shared', 'final') else 0
        before = self.unit_state()
        LAST_DIAGNOSTIC['unitBefore'] = LAST_DIAGNOSTIC['unitLatest'] = before
        assert before['MainPID'] == '0'
        old_files = set(self.root.glob('worker-result-*.private.json'))
        self.diagnostic_old_files = old_files
        output = self.root / 'worker-output.private.log'
        try:
            self.diagnostic_output_offset = output.stat().st_size if output.exists() else 0
        except BaseException:
            self.diagnostic_output_offset = None
        status_before = self.status.read_bytes()
        backups_before = self.backup_receipts()
        if natural:
            self.module.command(['systemctl', 'start', 'incudal-system-security.timer'], 30)
        else:
            # A failed product exit is expected in the corrupt-receipt case;
            # --no-block lets the fixture inspect the original result itself.
            self.module.command(['systemctl', 'start', '--no-block', worker.SERVICE], 20)
        while time.monotonic() < deadline:
            after = self.unit_state()
            LAST_DIAGNOSTIC['unitLatest'] = after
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
            'dueWaitSeconds': due_wait,
            'unitBefore': before, 'unitAfter': after, 'sourceGate': self.gate,
            'testDerivedOnlyConstant': not self.gate, 'report': report})
        return value

    def failure_snapshot(self):
        # Read only already-produced fixture diagnostics. No new unit query,
        # stop, retry, launch, package command or untrusted raw output is emitted.
        value = {**LAST_DIAGNOSTIC, 'diagnosticComplete': False}
        try:
            raw = worker.read_root_file(self.root / 'worker-output.private.log', 1024 * 1024, private=True)
            offset = getattr(self, 'diagnostic_output_offset', len(raw))
            assert type(offset) is int and 0 <= offset <= len(raw)
            for line in raw[offset:].decode('utf8').splitlines():
                if line.startswith('E03_AUTOMATIC_DIAGNOSTIC '):
                    candidate = json.loads(line[len('E03_AUTOMATIC_DIAGNOSTIC '):])
                    if type(candidate) is dict:
                        value['workerFailure'] = candidate
                elif line.startswith('{'):
                    candidate = json.loads(line)
                    if type(candidate) is dict and candidate.get('patchState') == 'failed' and type(candidate.get('error')) is str:
                        value['productReason'] = candidate['error']
            files = set(self.root.glob('worker-result-*.private.json')) - getattr(self, 'diagnostic_old_files', set())
            if len(files) == 1:
                file = files.pop()
                report = json.loads(worker.read_root_file(file, 32 * 1024, private=True))
                latest = LAST_DIAGNOSTIC.get('unitLatest') or {}
                if report.get('sourceSha256') == self.source_sha and report.get('productMode') == '--maintain' \
                        and type(report.get('workerPID')) is int and str(report['workerPID']) == latest.get('ExecMainPID') \
                        and file.name == 'worker-result-' + report.get('invocationId', '') + '.private.json' \
                        and type(report.get('observation')) is dict:
                    value['lastSource'] = report['observation'].get('lastSource')
            value['diagnosticComplete'] = True
        except BaseException:
            pass  # Missing/changing diagnostics preserve the original exception.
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
