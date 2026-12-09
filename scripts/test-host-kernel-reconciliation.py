#!/usr/bin/env python3
"""Companion controls use explicit synthetic kernels; no host/network/real APK writes."""
import ast
import contextlib
import gzip
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import stat
import sys
import tarfile
import tempfile
import types
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
if os.name == 'nt':
    sys.modules.setdefault('fcntl', types.SimpleNamespace(LOCK_EX=2, LOCK_NB=4, flock=lambda *_: None))
spec = importlib.util.spec_from_file_location('kernel_reconciliation', ROOT / 'server/templates/host-kernel-reconciliation.py')
module = importlib.util.module_from_spec(spec); spec.loader.exec_module(module)
UUID = '00000000-0000-4000-8000-000000000001'
HASH = 'a' * 64


class ReconciliationTests(unittest.TestCase):
    def owner(self):
        return {'version': 1, 'kind': 'kernel', 'requestId': UUID, 'identityHash': HASH, 'bootId': UUID,
                'phase': 'reboot-intent', 'prepareHash': HASH, 'updatedAt': 1}

    def test_owner_exact_types_and_untrusted_structure_refuse(self):
        self.assertEqual(module.valid_owner(self.owner()), self.owner())
        for delta in [{'version': True}, {'kind': []}, {'kind': 'other'}, {'phase': ['verified']}, {'phase': 'unknown'},
                      {'requestId': 'invalid'}, {'identityHash': 'A' * 64}, {'prepareHash': []}, {'updatedAt': 0}, {'updatedAt': True}, {'extra': 1}]:
            with self.subTest(delta=delta), self.assertRaisesRegex(ValueError, 'OWNER_CONFLICT'):
                module.valid_owner({**self.owner(), **delta})

    def test_agent_v2_owner_blocks_kernel_and_apparmor_and_keeps_original_hash(self):
        plan = {'observationHash': HASH, 'pending': ['clock']}
        owner = {'version': 2, 'kind': 'services', 'requestId': UUID, 'identityHash': HASH, 'bootId': UUID,
            'nodeId': UUID, 'architecture': 'amd64', 'prepareHash': '', 'phase': 'applying', 'plan': plan}
        owner['prepareHash'] = hashlib.sha256(module.encoded({**owner, 'phase': '', 'prepareHash': ''})).hexdigest()
        original = json.dumps(owner)
        kernel = {'ROOT': Path('/var/lib/incudal-hardening'), 'journal_present': lambda _: True,
            'strict_json': json.loads, 'read': lambda *_args, **_kwargs: json.dumps(owner)}
        request = {'nodeId': UUID, 'architecture': 'x86_64'}
        for phase in ['preparing', 'applying', 'verifying', 'unknown', 'blocked']:
            owner['phase'] = phase
            with self.subTest(phase=phase), self.assertRaisesRegex(ValueError, 'HARDENING_BUSY'): module.agent_owner_allowed(kernel, request)
        owner['phase'] = 'finished'; module.agent_owner_allowed(kernel, request)
        for delta in [{'nodeId': '00000000-0000-4000-8000-000000000002'}, {'version': True}, {'extra': 1},
                {'prepareHash': '0'*64}, {'plan': {**plan, 'pending': ['clock','clock']}}]:
            before = dict(owner); owner.update(delta)
            with self.subTest(delta=list(delta)), self.assertRaisesRegex(ValueError, 'OWNER_CONFLICT'): module.agent_owner_allowed(kernel, request)
            owner = before
        source = (ROOT / 'scripts/onboarding-gateway.py').read_text()
        self.assertIn("recovery_scope['agent_owner_allowed'](kernel_scope,value)", source)
        self.assertEqual(json.loads(original)['prepareHash'], owner['prepareHash'])

    def test_drift_requires_same_package_set_and_fixed_leaf_policy(self):
        before = {'linux-virt': '6.18.66-r0', 'libseccomp': '2.6.1-r0', 'xz': '5.8.4-r0'}
        current = {**before, 'libseccomp': '2.6.2-r0', 'xz': '5.8.5-r0'}
        self.assertEqual(module.changes(before, current), {'libseccomp': {'before': '2.6.1-r0', 'after': '2.6.2-r0'}, 'xz': {'before': '5.8.4-r0', 'after': '5.8.5-r0'}})
        for changed in [{**current, 'unknown': '1.0-r0'}, {'xz': '5.8.5-r0'}, {**current, 'linux-virt': '6.18.67-r0'},
                        {**current, 'xz': '6.0-r0'}, {**current, 'xz': []}, before]:
            with self.subTest(current=changed), self.assertRaisesRegex(ValueError, 'INVENTORY_CHANGED'):
                module.changes(before, changed)

    def package_owner(self, files, phase='finished'):
        plan = {'before': {'libseccomp': '2.6.1-r0'}, 'expected': {'libseccomp': '2.6.2-r0'},
            'constraints': [{'path': path, 'hash': HASH, 'mode': 0o600} for path in
                ['/etc/alpine-release', '/etc/apk/repositories', '/etc/apk/world']],
            'cacheId': '.security-packages-123', 'cacheFiles': {'repositories': HASH,
                'APKINDEX.0abc12ef.tar.gz': HASH, 'libseccomp-2.6.2-r0.0abc12ef.apk': HASH, **files},
            'targets': ['libseccomp']}
        owner = {'version': 2, 'kind': 'packages', 'requestId': UUID, 'identityHash': HASH, 'bootId': UUID,
            'nodeId': UUID, 'architecture': 'amd64', 'prepareHash': '', 'phase': phase, 'plan': plan}
        owner['prepareHash'] = hashlib.sha256(module.encoded({**owner, 'phase': '', 'prepareHash': ''})).hexdigest()
        body = json.dumps(owner)
        kernel = {'ROOT': Path('/var/lib/incudal-hardening'), 'journal_present': lambda _: True,
            'strict_json': json.loads, 'read': lambda *_args, **_kwargs: body}
        return kernel, {'nodeId': UUID, 'architecture': 'x86_64'}, owner, body

    def test_completed_agent_package_owner_accepts_fixed_installed_index_and_preserves_busy_fence(self):
        kernel, request, owner, body = self.package_owner({'installed': HASH})
        module.agent_owner_allowed(kernel, request)
        self.assertEqual(json.dumps(owner), body)
        for phase in ['preparing', 'applying', 'verifying', 'unknown', 'blocked']:
            kernel, request, _, _ = self.package_owner({'installed': HASH}, phase)
            with self.subTest(phase=phase), self.assertRaisesRegex(ValueError, 'HARDENING_BUSY'):
                module.agent_owner_allowed(kernel, request)

    def test_agent_package_owner_refuses_similar_index_names_and_bad_hashes_even_when_finished(self):
        for files in [{name: HASH} for name in ['installed.new', '../installed', '/installed', 'installed/entry',
                'APKINDEX.unknown.tar.gz', 'future-helper.py']] + [{'installed': 'a' * 63}, {'installed': []}]:
            kernel, request, _, _ = self.package_owner(files)
            with self.subTest(files=list(files)), self.assertRaisesRegex(ValueError, 'OWNER_CONFLICT'):
                module.agent_owner_allowed(kernel, request)

    def kernel(self, directory):
        root = Path(directory)
        original = {'identity': {'nodeId': UUID, 'requestId': UUID, 'identityHash': HASH, 'bootId': UUID, 'recipe': 'alpine-kernel-patch-v1', 'architecture': 'x86_64', 'expectedPlanHash': HASH},
                    'phase': 'reboot-intent', 'prepareHash': HASH, 'reboot': {'issuedAt': 1},
                    'plan': {'branch': '3.24'}, 'transaction': {'expectedInstalled': {'libseccomp': '2.6.1-r0'}}}
        storage, writes, commands = {}, [], []
        scope = {'ROOT': root, 'identity_fields': lambda value: {key: value[key] for key in original['identity']},
                 'journal_present': lambda path: str(path) in storage, 'strict_json': json.loads,
                 'read': lambda path, **_: storage[str(path)], 'current_request': lambda value: None,
                 'atomic': lambda path, value: (storage.__setitem__(str(path), value), writes.append((str(path), value))),
                 'boot': lambda: '00000000-0000-4000-8000-000000000002',
                 'request': lambda value: value, 'MAINTENANCE_COORDINATION': None, 'PACKAGE_DRIFT_PROOF': None}
        wire = {**original['identity'], 'action': 'reconcile', 'prepareHash': HASH, 'expiresAt': 100, 'customers': []}
        return scope, original, wire, storage, writes, commands

    def test_original_lock_hooks_and_explicit_action_are_required(self):
        with tempfile.TemporaryDirectory() as directory:
            kernel, state, wire, storage, writes, _ = self.kernel(directory)
            def execute(value):
                kernel['MAINTENANCE_COORDINATION'](state, value)
                kernel['PACKAGE_DRIFT_PROOF'](state, value, {'libseccomp': '2.6.2-r0'})
                state['phase'] = 'activated'
                kernel['MAINTENANCE_COORDINATION'](state, value, True)
                return {'phase': 'activated', 'prepareHash': HASH}
            kernel['execute'] = execute
            with patch.object(module, 'prove_package_drift', return_value='b' * 64) as proof:
                result = module.execute(kernel, wire)
                self.assertEqual(result['proofHash'], 'b' * 64)
                self.assertEqual(state['prepareHash'], HASH)
                self.assertEqual(json.loads(storage[str(Path(directory) / 'maintenance-owner.json')])['phase'], 'activated')
                complete = module.execute(kernel, {**wire, 'action': 'complete'})
                self.assertEqual(complete['kernel']['phase'], 'activated')
                self.assertEqual(json.loads(storage[str(Path(directory) / 'maintenance-owner.json')])['phase'], 'verified')
                self.assertEqual(proof.call_count, 2)
            self.assertIsNone(kernel['MAINTENANCE_COORDINATION']); self.assertIsNone(kernel['PACKAGE_DRIFT_PROOF'])
            self.assertTrue(writes)

    def test_ordinary_verify_never_uses_drift_and_failure_never_releases(self):
        with tempfile.TemporaryDirectory() as directory:
            kernel, state, wire, storage, _, _ = self.kernel(directory)
            def refused(value):
                kernel['MAINTENANCE_COORDINATION'](state, value)
                if not callable(kernel['PACKAGE_DRIFT_PROOF']): raise ValueError('HARDENING_KERNEL_PACKAGE_INVENTORY_CHANGED')
                raise ValueError('HARDENING_KERNEL_RECONCILIATION_INVALID')
            kernel['execute'] = refused
            with patch.object(module, 'prove_package_drift', side_effect=AssertionError('no ordinary drift')) as proof:
                with self.assertRaisesRegex(ValueError, 'INVENTORY_CHANGED'): module.execute(kernel, {**wire, 'action': 'verify'})
                proof.assert_not_called()
            with self.assertRaisesRegex(ValueError, 'RECONCILIATION_INVALID'): module.execute(kernel, {**wire, 'action': 'complete'})
            self.assertEqual(json.loads(storage[str(Path(directory) / 'maintenance-owner.json')])['phase'], 'reboot-intent')
            self.assertEqual(state['prepareHash'], HASH)
            self.assertIsNone(kernel['MAINTENANCE_COORDINATION']); self.assertIsNone(kernel['PACKAGE_DRIFT_PROOF'])

    def archive(self, path, extra=(), content=b'checked-library'):
        with path.open('wb') as source, tarfile.open(fileobj=source, mode='w:gz') as tar:
            for name, body in [('.SIGN.RSA.fixture', b'synthetic-not-a-real-signature'), ('.PKGINFO', b'pkgname = libseccomp\npkgver = 2.6.2-r0\narch = x86_64\n')]:
                item = tarfile.TarInfo(name); item.size = len(body); item.mode = 0o644; tar.addfile(item, io.BytesIO(body))
            item = tarfile.TarInfo('usr/lib/libseccomp.so.2'); item.size = len(content); item.mode = 0o755; tar.addfile(item, io.BytesIO(content))
            for name, kind, target in extra:
                item = tarfile.TarInfo(name); item.mode = 0o777 if kind == 'symlink' else 0o644
                if kind == 'symlink': item.type = tarfile.SYMTYPE; item.linkname = target; tar.addfile(item)
                elif kind == 'hardlink': item.type = tarfile.LNKTYPE; item.linkname = target; tar.addfile(item)
                else: item.size = 1; tar.addfile(item, io.BytesIO(b'x'))

    # Only synthetic archive parsing runs on Windows; root/NOFOLLOW validation
    # retains its native Linux tests. Never emulate a host maintenance success.
    @patch.object(os, 'O_NOFOLLOW', getattr(os, 'O_NOFOLLOW', 0), create=True)
    def test_signed_payload_shape_is_bounded_and_current_files_must_match(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'libseccomp-2.6.2-r0.apk'; self.archive(path)
            def proof(path, **_):
                if path.name.endswith('.apk'): return {'sha256': hashlib.sha256(path.read_bytes()).hexdigest(), 'size': path.stat().st_size, 'mode': 0o600, 'uid': 0, 'gid': 0}
                return {'sha256': hashlib.sha256(b'checked-library').hexdigest(), 'size': len(b'checked-library'), 'mode': 0o755, 'uid': 0, 'gid': 0}
            kernel = {'file_proof': proof, 'protected': lambda *_args, **_kwargs: None}
            manifest = module.package_manifest(kernel, path, 'libseccomp', '2.6.2-r0', 'x86_64')
            module.verify_manifest(kernel, manifest)
            with self.assertRaisesRegex(ValueError, 'RECONCILIATION_INVALID'):
                module.verify_manifest({**kernel, 'file_proof': lambda *_args, **_kwargs: {'sha256': '0' * 64}}, manifest)
            for extra in [('boot/vmlinuz-virt', 'file', ''), ('../escape', 'file', ''), ('usr/lib/link', 'symlink', '../secret'),
                          ('usr/lib/link', 'hardlink', 'usr/lib/libseccomp.so.2'), ('usr/lib/libseccomp.so.2', 'file', '')]:
                self.archive(path, [extra])
                with self.subTest(extra=extra), self.assertRaises(ValueError): module.package_manifest(kernel, path, 'libseccomp', '2.6.2-r0', 'x86_64')
            self.archive(path)
            with self.assertRaises(ValueError): module.package_manifest(kernel, path, 'libseccomp', '2.6.1-r0', 'x86_64')
            with self.assertRaises(ValueError): module.package_manifest(kernel, path, 'libseccomp', '2.6.2-r0', 'aarch64')

    def test_module_bounds_and_original_journal_schema_are_preserved(self):
        product = ROOT / 'server/templates/host-kernel-maintenance.py'
        self.assertLessEqual(product.stat().st_size, 128 * 1024)
        self.assertLessEqual((ROOT / 'server/templates/host-kernel-reconciliation.py').stat().st_size, 65536)
        source = product.read_text()
        function, = [item for item in ast.parse(source).body if isinstance(item, ast.FunctionDef) and item.name == 'validate_journal']
        self.assertNotIn('reconciliation', ast.unparse(function))
        verify, = [item for item in ast.parse(source).body if isinstance(item, ast.FunctionDef) and item.name == 'verify_prepared']
        self.assertIn('installed_packages(value)', ast.unparse(verify))
        self.assertIn('module_manifest(', ast.unparse(verify))
        self.assertIn('PACKAGE_DRIFT_PROOF', ast.unparse(verify))
        self.assertIn('save_journal(state, value)', source)


if __name__ == '__main__': unittest.main()
