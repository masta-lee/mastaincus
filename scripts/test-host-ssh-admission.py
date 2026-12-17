import importlib.util
from pathlib import Path
import os
import stat
import subprocess
import sys
import tempfile
import types
import unittest
from unittest.mock import Mock, patch
import uuid

spec = importlib.util.spec_from_file_location('host_ssh_admission', Path(__file__).parents[1] / 'server/templates/host-ssh-admission.py')
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)


class AdmissionTests(unittest.TestCase):
    def test_new_vendor_keyword_case_preserves_effective_values(self):
        output=b'LoginGraceTime 120\nPasswordAuthentication yes\nAuthorizedKeysFile /Root/CaseSensitive.Keys\n'
        with patch.object(module.subprocess,'run',return_value=types.SimpleNamespace(stdout=output)):
            self.assertEqual(self.real_effective(),['authorizedkeysfile /Root/CaseSensitive.Keys','logingracetime 120','passwordauthentication yes'])

    def setUp(self):
        directory = tempfile.TemporaryDirectory(prefix='ssh-admission-fixture-')
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.ssh = self.root / 'ssh'
        self.ssh.mkdir()
        self.config = self.ssh / 'sshd_config'
        self.original = b'PasswordAuthentication yes\nPermitRootLogin yes\nPort 2222\n'
        self.config.write_bytes(self.original)
        self.baseline = ['logingracetime 120', 'passwordauthentication yes', 'permitrootlogin yes', 'port 2222']
        for key, value in [('SSH', self.ssh), ('CONFIG', self.config)]:
            p = patch.object(module, key, value); p.start(); self.addCleanup(p.stop)
        if sys.platform == 'win32':
            p = patch.object(module.os, 'O_NOFOLLOW', 131072, create=True); p.start(); self.addCleanup(p.stop)
        self.real_reader = module.read_file
        self.real_directory = module.trusted_directory
        self.real_effective = module.effective
        # Portable file/rollback tests do not claim native Linux ownership or
        # sshd acceptance. The native Alpine SSH/SFTP test runs the real helper.
        def read_fixture(file):
            info = file.lstat()
            if file.is_symlink() or not file.is_file():
                raise ValueError('untrusted fixture')
            fields = {key: getattr(info, key) for key in ['st_dev', 'st_ino', 'st_mtime_ns', 'st_size', 'st_nlink']}
            return file.read_bytes(), types.SimpleNamespace(**fields, st_uid=0, st_gid=0, st_mode=stat.S_IFREG | 0o644)
        p = patch.object(module, 'read_file', side_effect=read_fixture); p.start(); self.addCleanup(p.stop)
        p = patch.object(module, 'trusted_directory'); p.start(); self.addCleanup(p.stop)
        p = patch.object(module.os, 'fchown', create=True); p.start(); self.addCleanup(p.stop)
        if sys.platform == 'win32':
            p = patch.object(module.os, 'fchmod', create=True); p.start(); self.addCleanup(p.stop)
        self.reload = Mock()
        p = patch.object(module, 'reload_listener', self.reload); p.start(); self.addCleanup(p.stop)
        p = patch.object(module, 'listener', return_value=42); p.start(); self.addCleanup(p.stop)
        p = patch.object(module, 'validate'); self.validate = p.start(); self.addCleanup(p.stop)
        def effective(file=None):
            data = (file or self.config).read_bytes()
            return sorted('logingracetime 30' if row == 'logingracetime 120' and data.startswith(module.MARKER) else row for row in self.baseline)
        self.effective = effective
        p = patch.object(module, 'effective', side_effect=effective); p.start(); self.addCleanup(p.stop)
        self.opts = self.root / 'sshd-options'
        real_path = module.Path
        p = patch.object(module, 'Path', side_effect=lambda value: self.opts if str(value) == '/etc/conf.d/sshd' else real_path(value)); p.start(); self.addCleanup(p.stop)

    def test_default_only_and_interrupted_reload(self):
        self.assertEqual(module.repair_default(), 'ready')
        expected = module.MARKER + self.original
        self.assertEqual(self.config.read_bytes(), expected)
        self.reload.assert_called_once_with(42)
        self.assertEqual(module.repair_default(), 'ready')
        self.assertEqual(self.config.read_bytes(), expected)
        self.assertEqual(self.reload.call_count, 2)
        self.assertEqual(list(self.ssh.glob('.incudal-ssh-admission-*')), [])

    def test_explicit_global_and_include_settings_preserved(self):
        for value in ['0', '30', '120', '2m', '0 # custom']:
            for separator in [' ', '=']:
                data = self.original + ('LoginGraceTime' + separator + value + '\n').encode()
                self.config.write_bytes(data)
                self.assertEqual(module.repair_default(), 'preserved')
                self.assertEqual(self.config.read_bytes(), data)
        included = self.ssh / 'administrator.conf'
        included.write_text('Match Address 192.0.2.1\n  LoginGraceTime 60\n')
        data = self.original + ('Include ' + str(included).replace('\\', '/') + '\n').encode()
        self.config.write_bytes(data)
        self.assertEqual(module.repair_default(), 'preserved')
        self.assertEqual(self.config.read_bytes(), data)
        self.reload.assert_not_called()

    def test_nondefault_effective_or_custom_startup_options_preserved(self):
        self.baseline[0] = 'logingracetime 60'
        self.assertEqual(module.repair_default(), 'preserved')
        self.baseline[0] = 'logingracetime 120'
        self.opts.write_text('SSHD_OPTS="-o LoginGraceTime=120"\n')
        self.assertEqual(module.repair_default(), 'preserved')
        self.assertEqual(self.config.read_bytes(), self.original)
        self.reload.assert_not_called()

    def test_invalid_or_changed_candidate_cannot_touch_original(self):
        self.validate.side_effect = subprocess.CalledProcessError(1, ['sshd', '-t'])
        with self.assertRaises(subprocess.CalledProcessError): module.repair_default()
        self.assertEqual(self.config.read_bytes(), self.original)
        self.reload.assert_not_called()
        self.validate.side_effect = None
        with patch.object(module, 'effective', side_effect=lambda file=None: ['passwordauthentication no'] if file and file != self.config else self.effective(file)):
            with self.assertRaisesRegex(ValueError, 'unexpected policy'): module.repair_default()
        self.assertEqual(self.config.read_bytes(), self.original)
        self.assertEqual(list(self.ssh.glob('.incudal-ssh-admission-*')), [])

    def test_failed_reload_restores_exact_configuration(self):
        self.reload.side_effect = [OSError('reload failed'), None]
        with self.assertRaises(OSError): module.repair_default()
        self.assertEqual(self.config.read_bytes(), self.original)
        self.assertEqual(self.reload.call_count, 2)
        self.assertEqual(self.effective(), sorted(self.baseline))

    def test_rollback_follows_only_the_current_verified_listener(self):
        self.reload.side_effect = [OSError('reload failed'), None]
        with patch.object(module, 'listener', side_effect=[4242, 4242, 5151]):
            with self.assertRaises(OSError): module.repair_default()
        self.assertEqual(self.config.read_bytes(), self.original)
        self.assertEqual([call.args for call in self.reload.call_args_list], [(4242,), (5151,)])

    def test_failed_effective_verification_rolls_back(self):
        with patch.object(module, 'effective', side_effect=lambda file=None: ['passwordauthentication no'] if file is None and self.config.read_bytes().startswith(module.MARKER) else self.effective(file)):
            with self.assertRaisesRegex(ValueError, 'effective policy'): module.repair_default()
        self.assertEqual(self.config.read_bytes(), self.original)
        self.assertEqual(self.reload.call_count, 2)

    def test_concurrent_administrator_edit_is_preserved(self):
        changed = self.original + b'LogLevel VERBOSE\n'
        self.validate.side_effect = lambda _: self.config.write_bytes(changed)
        with self.assertRaisesRegex(ValueError, 'configuration changed'): module.repair_default()
        self.assertEqual(self.config.read_bytes(), changed)
        self.reload.assert_not_called()

    def test_untrusted_directory_and_file_metadata_rejected(self):
        directory = Mock(); directory.parents = []
        for mode, uid in [(stat.S_IFLNK | 0o777, 0), (stat.S_IFDIR | 0o777, 0), (stat.S_IFDIR | 0o755, 1000)]:
            directory.lstat.return_value = types.SimpleNamespace(st_mode=mode, st_uid=uid)
            with self.assertRaises(ValueError): self.real_directory(directory)
        directory.lstat.return_value = types.SimpleNamespace(st_mode=stat.S_IFDIR | 0o755, st_uid=0)
        self.real_directory(directory)
        for properties in [dict(st_mode=stat.S_IFLNK | 0o777), dict(st_uid=1000), dict(st_mode=stat.S_IFREG | 0o666), dict(st_nlink=2), dict(st_size=1048577)]:
            fields = dict(st_mode=stat.S_IFREG | 0o644, st_uid=0, st_nlink=1, st_size=1)
            fields.update(properties)
            with patch.object(module.os, 'open', return_value=99), patch.object(module.os, 'fstat', return_value=types.SimpleNamespace(**fields)), patch.object(module.os, 'close'):
                with self.assertRaises(ValueError): self.real_reader(self.config)

    def test_unknown_include_cannot_change_host(self):
        self.config.write_text('Include ../../administrator.conf\n')
        self.assertEqual(module.repair_default(), 'preserved')
        self.reload.assert_not_called()

    def test_original_identity_and_uninstalled_host_required(self):
        node = str(uuid.uuid4())
        folder = self.root / 'node'; folder.mkdir()
        identity = self.root / 'identity'; identity.write_text(node)
        release = self.root / 'os-release'; release.write_text('ID=alpine\n')
        real_path = Path
        paths = {'/etc/incudal-onboarding-id': identity, '/etc/os-release': release, '/root/.incudal-onboarding': folder.parent}
        # Map only the native path facade; production has no test-root switch.
        with patch.object(module, 'Path', side_effect=lambda value: paths.get(str(value), self.root / 'absent' / str(value).lstrip('/'))), patch.object(module.os, 'geteuid', return_value=0, create=True), patch.object(module, 'repair_default') as repair:
            paths['/root/.incudal-onboarding'] = self.root
            target = self.root / node; target.mkdir()
            for file in ['install.phase', 'install.exit']:
                receipt = target / file; receipt.write_text('original')
                self.assertEqual(module.main(node), 'preserved')
                receipt.unlink()
            repair.assert_not_called()
            identity.write_text(str(uuid.uuid4()))
            with self.assertRaisesRegex(ValueError, 'identity'): module.main(node)
            repair.assert_not_called()


class ListenerTests(unittest.TestCase):
    def setUp(self):
        if os.name == 'nt':
            signal = patch.object(module.signal, 'SIGHUP', 1, create=True)
            signal.start(); self.addCleanup(signal.stop)

    def test_owned_hup_can_follow_a_verified_replacement_daemon(self):
        with patch.object(module, 'listener', side_effect=[4242, 5151, 5151, 5151]), patch.object(module.os, 'kill') as kill, patch.object(module.time, 'sleep'):
            self.assertEqual(module.reload_listener(4242), 5151)
        kill.assert_called_once_with(4242, module.signal.SIGHUP)

    def test_changed_listener_before_owned_hup_is_never_signaled(self):
        with patch.object(module, 'listener', return_value=5151), patch.object(module.os, 'kill') as kill:
            with self.assertRaisesRegex(ValueError, 'listener changed'): module.reload_listener(4242)
        kill.assert_not_called()

    def test_unverified_replacement_cannot_complete_reloading(self):
        with patch.object(module, 'listener', side_effect=[4242, ValueError('listener namespace differs'), ValueError('listener binary differs')]), patch.object(module.os, 'kill') as kill, patch.object(module.time, 'sleep'), patch.object(module.time, 'monotonic', side_effect=[0, 1, 2, 4]):
            with self.assertRaisesRegex(ValueError, 'listener unavailable'): module.reload_listener(4242)
        kill.assert_called_once_with(4242, module.signal.SIGHUP)


if __name__ == '__main__':
    unittest.main()
