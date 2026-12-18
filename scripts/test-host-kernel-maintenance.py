#!/usr/bin/env python3
"""Kernel transaction fixtures; these do not prove an Alpine kernel booted."""
import copy
import ast
import base64
import contextlib
import errno
import gzip
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import re
import signal
import shutil
import socket
import stat
import subprocess
import sys
import tarfile
import tempfile
import time
import types
import unittest
import uuid
from contextlib import ExitStack
from unittest.mock import patch

if os.name == 'nt':
    sys.modules.setdefault('fcntl', types.SimpleNamespace(LOCK_EX=2, LOCK_NB=4, flock=lambda *_: None))
source = Path(__file__).parents[1] / 'server/templates/host-kernel-maintenance.py'
if not source.exists():
    source = Path(__file__).with_name('host-kernel-maintenance.py')
spec = importlib.util.spec_from_file_location('host_kernel_maintenance', source)
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)
apparmor_source = source.with_name('host-security-maintenance.py')
apparmor_spec = importlib.util.spec_from_file_location('host_apparmor_maintenance', apparmor_source)
apparmor_module = importlib.util.module_from_spec(apparmor_spec)
apparmor_spec.loader.exec_module(apparmor_module)
module.SOURCE_PLANNER = lambda *args: apparmor_module.kernel_prefix_sources(module.__dict__, *args)
module.kernel_prefix_sources = module.SOURCE_PLANNER
module.kernel_prefix_record = lambda path: apparmor_module.kernel_prefix_record(module.__dict__, path)
module.kernel_prefix_cache = lambda path: apparmor_module.kernel_prefix_cache(module.__dict__, path)


def mock_apkindex(payload, *, signed=True, extra=()):
    """Parser-only fixture; .SIGN is deliberately not a valid APK signature."""
    body = io.BytesIO()
    members = ([('.SIGN.RSA.test-only', b'unit fixture; no signature trust')] if signed else [])
    members += [('APKINDEX', payload.encode() if isinstance(payload, str) else payload), *extra]
    with tarfile.open(fileobj=body, mode='w', format=tarfile.USTAR_FORMAT) as archive:
        for name, data in members:
            entry = tarfile.TarInfo(name)
            entry.size, entry.mode, entry.uid, entry.gid = len(data), 0o600, 0, 0
            archive.addfile(entry, io.BytesIO(data))
    return gzip.compress(body.getvalue(), mtime=0)


def mock_apkindex_record(flavor='linux-virt', version='6.12.118-r0', architecture='x86_64', size=17):
    # The prefix is a fixed captured cache-name example; the remaining bytes
    # and record are synthetic, not an authenticated Alpine package index.
    checksum = 'Q1' + base64.b64encode(bytes.fromhex('d09fb3a0' + '11' * 16)).decode()
    return '\n'.join(['P:' + flavor, 'V:' + version, 'A:' + architecture, 'C:' + checksum, 'S:' + str(size)]) + '\n'


@unittest.skipUnless(Path(__file__).with_name('host-kernel-lab.py').is_file() and
                     Path(__file__).with_name('test-host-kernel-boot-native.sh').is_file(),
                     'native test-entry diagnostics are checked from their repository sources')
class KernelNativeDiagnosticTests(unittest.TestCase):
    def test_host_native_receipt_requires_selected_branch_and_original_guards(self):
        tree=ast.parse(Path(__file__).with_name('host-kernel-lab.py').read_text())
        lab,=[node for node in tree.body if isinstance(node,ast.ClassDef) and node.name=='Lab']
        check,=[node for node in lab.body if isinstance(node,ast.FunctionDef) and node.name=='check']
        guard,=[node for node in ast.walk(check) if isinstance(node,ast.Call) and isinstance(node.func,ast.Name) and node.func.id=='require'
                and any(isinstance(arg,ast.Constant) and arg.value=='Native acceptance receipt mismatch' for arg in node.args)]
        code=compile(ast.fix_missing_locations(ast.Module(body=[ast.Expr(value=guard)],type_ignores=[])),'<native-receipt-test>','exec')
        for branch in ['3.24','3.25']:
            for architecture in ['x86_64','aarch64']:
                receipt={'schema':'e04-native-qualified-boot-rollback-subsequent-patch-v1','architecture':architecture,'bootId':'subsequent',
                         'branch':branch,'flavor':'linux-virt','bootloader':'grub','rollbackBeforeReboot':True,'rollbackAfterReboot':True,
                         'subsequentPatchTransaction':True,'originalIdentityPreserved':True}
                scope={'self':types.SimpleNamespace(branch=branch,arch=architecture),'receipt':receipt,'repeated':'subsequent','require':self.lab.require}
                exec(code,scope)
                for delta in [{'branch':'3.25' if branch=='3.24' else '3.24'},{'branch':'3.26'},{'architecture':'other'},
                              {'bootId':'prior'},{'schema':'other'},{'flavor':'linux-lts'},{'bootloader':'extlinux'},
                              *[{key:value} for key in ['rollbackBeforeReboot','rollbackAfterReboot','subsequentPatchTransaction','originalIdentityPreserved'] for value in [False,1]]]:
                    with self.subTest(branch=branch,architecture=architecture,delta=delta),self.assertRaises(ValueError):
                        exec(code,{**scope,'receipt':{**receipt,**delta}})

    def test_subsequent_native_receipt_requires_both_rollbacks_and_same_original_identity(self):
        import copy
        source = Path(__file__).with_name('test-host-kernel-boot-native.sh').read_text()
        body = source.split("<<'PY'\n", 1)[1].rsplit('\nPY', 1)[0]
        node, = [item for item in ast.parse(body).body if isinstance(item, ast.FunctionDef) and item.name == 'native_acceptance_summary']
        namespace = {'module': module}
        exec(compile(ast.Module(body=[node], type_ignores=[]), '<native-acceptance-control>', 'exec'), namespace)
        identity = {'original': 'fixed'}
        plan = {'branch': '3.24', 'flavor': 'linux-virt', 'bootloader': 'grub', 'runningRelease': '6.18.58-0-virt',
                'candidateVersion': '6.18.66-r0', 'candidateRelease': '6.18.66-0-virt', 'installedVersion': '6.18.66-r0', 'planHash': 'a' * 64}
        def row(request, before, after, phase):
            return {'wire': {'requestId': request, 'bootId': before, 'recipe': module.RECIPE, 'architecture': 'x86_64'},
                    'receipt': {'bootId': after, 'phase': phase, 'plan': copy.deepcopy(plan)},
                    'identity': dict(identity), 'beforeKernel': plan['runningRelease']}
        prior = [row('first', 'base', 'base', 'rolled-back'), row('second', 'base', 'fallback', 'rolled-back')]
        prior[0]['receipt']['plan'].update(installedVersion='6.18.58-r0', planHash='b' * 64)
        state = row('third', 'fallback', 'subsequent', 'activated')
        summary = namespace['native_acceptance_summary'](state, prior, identity, 'subsequent', plan['candidateRelease'], 'x86_64')
        self.assertTrue(summary['subsequentPatchTransaction']); self.assertTrue(summary['originalIdentityPreserved'])
        for variant in ('missing', 'duplicate', 'identity', 'branch', 'candidate', 'not-after-rollback', 'not-rebooted', 'architecture'):
            a, b = copy.deepcopy(state), copy.deepcopy(prior)
            if variant == 'missing': b.pop()
            elif variant == 'duplicate': a['wire']['requestId'] = b[0]['wire']['requestId']
            elif variant == 'identity': b[1]['identity'] = {'changed': 'fixed'}
            elif variant == 'branch': b[0]['receipt']['plan']['branch'] = '3.22'
            elif variant == 'candidate': b[0]['receipt']['plan']['candidateRelease'] = '6.19.1-0-virt'
            elif variant == 'not-after-rollback': a['wire']['bootId'] = 'other'
            elif variant == 'not-rebooted': a['wire']['bootId'] = 'subsequent'
            elif variant == 'architecture': b[0]['wire']['architecture'] = 'aarch64'
            with self.subTest(variant=variant), self.assertRaises(ValueError):
                namespace['native_acceptance_summary'](a, b, identity, 'subsequent', plan['candidateRelease'], 'x86_64')

    @classmethod
    def setUpClass(cls):
        path = Path(__file__).with_name('host-kernel-lab.py')
        spec = importlib.util.spec_from_file_location('kernel_lab_diagnostic_test', path)
        cls.lab = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(cls.lab)

    def diagnostic(self, raw):
        return {'program': 'apk', 'arguments': ['--repositories-file', '/private/DO_NOT_EMIT',
                '--simulate', 'upgrade', 'linux-virt'], 'exit': 0, 'stdoutBytes': len(raw),
                'stderrBytes': 0, 'stderrPrefix': '', 'stdoutSha256': hashlib.sha256(raw).hexdigest(),
                'stdoutBase64': base64.b64encode(raw).decode()}

    def test_public_summary_has_only_checked_native_facts_and_plan_classes(self):
        raw = b'Upgrading linux-virt (6.18.58-r0 -> 6.18.65-r0)\nUpgrading DO_NOT_EMIT (1.0-r0 -> 1.1-r0)\n'
        result = self.lab.native_diagnostic_summary(self.diagnostic(raw))
        self.assertEqual(result['planActionCounts']['Upgrading'], 2)
        self.assertIs(result['nonKernelPlanChange'], True)
        self.assertEqual(result['operation'], 'upgrade')
        self.assertEqual(result['stdoutSha256'], hashlib.sha256(raw).hexdigest())
        self.assertNotIn('DO_NOT_EMIT', json.dumps(result))
        self.assertNotIn('stdoutBase64', result); self.assertNotIn('arguments', result)
        legacy = self.diagnostic(b'')
        legacy.pop('stdoutBase64');legacy.pop('stdoutSha256')
        legacy.update(exit=-9,stderrPrefix="apk: unrecognized option: '--no-scripts'")
        legacy['arguments'].append('--no-scripts')
        self.assertEqual(self.lab.native_diagnostic_summary(legacy)['errorClass'], 'OPTION_REJECTED')
        self.assertEqual(self.lab.native_diagnostic_summary(legacy)['rejectedOption'], '--no-scripts')

    def test_changed_stream_and_unchecked_native_fields_are_not_published(self):
        original = self.diagnostic(b'Upgrading linux-virt (6.18.58-r0 -> 6.18.65-r0)\n')
        for changes in [{'stdoutSha256': 'a'*64}, {'stdoutBytes': original['stdoutBytes']+1},
                        {'stdoutBase64': 'invalid#base64'}, {'program': 'DO_NOT_EMIT'},
                        {'arguments': ['/private/DO_NOT_EMIT']*25}, {'exit': True}]:
            with self.subTest(changes=changes):
                self.assertIsNone(self.lab.native_diagnostic_summary({**original, **changes}))
        for row in [{'reason': 'DO_NOT_EMIT','line': 1,'function':'installation_changes'},
                    {'reason': 'HARDENING_KERNEL_PACKAGE_PLAN_CHANGED','line': True,'function':'installation_changes'},
                    {'reason': 'HARDENING_KERNEL_PACKAGE_PLAN_CHANGED','line': 1,'function':['DO_NOT_EMIT']}]:
            self.assertIsNone(self.lab.native_diagnostic_summary(row))

    def test_private_complete_stream_is_kept_while_public_summaries_are_bounded(self):
        raw = b'Upgrading linux-virt (6.18.58-r0 -> 6.18.65-r0)\n' + b'PRIVATE_DATA\n'*7000
        record = self.diagnostic(raw)
        body = b'E04_NATIVE_COMMAND_TRACE '+json.dumps(record).encode()+b'\n'
        with tempfile.TemporaryDirectory()as directory:
            path = Path(directory)/'private.log'
            path.write_bytes(body)
            result = self.lab.native_diagnostic_summaries(path)
            self.assertEqual(path.read_bytes(), body)
            self.assertEqual(len(result), 1)
            self.assertEqual(result[0]['stdoutBytes'], len(raw))
            self.assertNotIn('PRIVATE_DATA', json.dumps(result))
            path.write_bytes(body*13)
            self.assertEqual(len(self.lab.native_diagnostic_summaries(path)), 12)

    def test_native_refusal_captures_the_original_product_caller_and_keeps_its_error(self):
        source = Path(__file__).with_name('test-host-kernel-boot-native.sh').read_text()
        body = source.split("<<'PY'\n", 1)[1].rsplit('\nPY', 1)[0]
        function, = [item for item in ast.parse(body).body if isinstance(item, ast.FunctionDef) and item.name=='diagnose_kernel_refusal']
        namespace = {'module': module, 'original_fail': module.fail, 'sys':sys, 're':__import__('re'), 'json':json}
        exec(compile(ast.Module(body=[function],type_ignores=[]), '<native-refusal-test>', 'exec'), namespace)
        stderr = io.StringIO()
        with patch.object(module,'fail',namespace['diagnose_kernel_refusal']),contextlib.redirect_stderr(stderr),self.assertRaisesRegex(ValueError,'^HARDENING_KERNEL_PACKAGE_PLAN_CHANGED$'):
            module.installation_changes('Upgrading private-package (1.0-r0 -> 1.1-r0)', {'linux-virt':'6.18.58-r0'}, 'linux-virt')
        prefix = 'E04_NATIVE_PRODUCT_FAILURE '
        self.assertTrue(stderr.getvalue().startswith(prefix))
        row = json.loads(stderr.getvalue()[len(prefix):])
        self.assertEqual(row['function'],'installation_changes')
        self.assertEqual(row['reason'],'HARDENING_KERNEL_PACKAGE_PLAN_CHANGED')
        self.assertGreater(row['line'],0);self.assertNotIn('private-package',stderr.getvalue())

    def test_native_expiry_retains_only_the_actual_fixed_product_caller(self):
        source = Path(__file__).with_name('test-host-kernel-boot-native.sh').read_text()
        body = source.split("<<'PY'\n", 1)[1].rsplit('\nPY', 1)[0]
        function, = [item for item in ast.parse(body).body if isinstance(item, ast.FunctionDef) and item.name == 'diagnose_kernel_refusal']
        namespace = {'module': module, 'original_fail': module.fail, 'sys': sys, 're': __import__('re'), 'json': json}
        exec(compile(ast.Module(body=[function], type_ignores=[]), '<native-expiry-test>', 'exec'), namespace)
        stderr = io.StringIO()
        with patch.object(module, 'fail', namespace['diagnose_kernel_refusal']), contextlib.redirect_stderr(stderr), \
                patch.object(module.subprocess, 'Popen', side_effect=AssertionError('expired request cannot launch')), \
                self.assertRaisesRegex(ValueError, '^HARDENING_REQUEST_EXPIRED$'):
            module.command(['/PRIVATE_DO_NOT_EMIT'], value={'expiresAt': 0})
        row = json.loads(stderr.getvalue().removeprefix('E04_NATIVE_PRODUCT_FAILURE '))
        self.assertEqual(row['reason'], 'HARDENING_REQUEST_EXPIRED'); self.assertEqual(row['function'], 'current_request')
        self.assertEqual(row['callerFunction'], 'command')
        command, = [item for item in ast.parse(Path(module.__file__).read_text()).body if isinstance(item, ast.FunctionDef) and item.name == 'command']
        expected, = [item.lineno for item in ast.walk(command) if isinstance(item, ast.Call) and isinstance(item.func, ast.Name) and item.func.id == 'current_request' and item.lineno < command.lineno + 5]
        self.assertEqual(row['callerLine'], expected)
        self.assertEqual(self.lab.native_diagnostic_summary(row), row); self.assertNotIn('PRIVATE', stderr.getvalue())
        for changed in [{'callerLine': True}, {'callerLine': 0}, {'callerLine': 100000}, {'callerFunction': '/PRIVATE'}, {'callerFunction': None}]:
            with self.subTest(changed=changed):
                self.assertIsNone(self.lab.native_diagnostic_summary({**row, **changed}))
        for removed in ['callerFunction', 'callerLine']:
            changed = dict(row); changed.pop(removed)
            self.assertIsNone(self.lab.native_diagnostic_summary(changed))

    def test_native_repository_refusal_reports_only_fixed_branch_and_duplicate_facts(self):
        source = Path(__file__).with_name('test-host-kernel-boot-native.sh').read_text()
        body = source.split("<<'PY'\n", 1)[1].rsplit('\nPY', 1)[0]
        function, = [item for item in ast.parse(body).body if isinstance(item, ast.FunctionDef) and item.name == 'diagnose_kernel_refusal']
        namespace = {'module': module, 'original_fail': module.fail, 'sys': sys, 're': re, 'json': json}
        exec(compile(ast.Module(body=[function], type_ignores=[]), '<native-repository-test>', 'exec'), namespace)
        main = b'https://dl-cdn.alpinelinux.org/alpine/v3.25/main\n'
        cases = [(main + main, '3.25', 'main', True),
                 (main + b'https://dl-cdn.alpinelinux.org/alpine/edge/community\n', 'edge', 'community', False),
                 (main + b'https://dl-cdn.alpinelinux.org/alpine/v3.24/community\n', '3.24', 'community', False),
                 (b'https://DO_NOT_EMIT:DO_NOT_EMIT@private.invalid/alpine/v3.25/main\n', '3.25', 'main', False)]
        for raw, branch, component, duplicate in cases:
            stderr = io.StringIO()
            with self.subTest(branch=branch, duplicate=duplicate), patch.object(module, 'read', return_value=raw), \
                    patch.object(module, 'fail', namespace['diagnose_kernel_refusal']), contextlib.redirect_stderr(stderr), \
                    self.assertRaisesRegex(ValueError, '^HARDENING_KERNEL_PACKAGE_SOURCE_UNKNOWN$'):
                module.official_repositories('3.25')
            row = json.loads(stderr.getvalue().removeprefix('E04_NATIVE_PRODUCT_FAILURE '))
            self.assertEqual(row['repository'], {'requestedBranch': '3.25', 'sourceBranch': branch, 'component': component, 'duplicate': duplicate})
            self.assertEqual(self.lab.native_diagnostic_summary(row), row)
            self.assertNotIn('DO_NOT_EMIT', stderr.getvalue()); self.assertNotIn('private.invalid', stderr.getvalue())
            for delta in [{'sourceBranch': 'DO_NOT_EMIT'}, {'component': '/private'}, {'duplicate': 1},
                          {'requestedBranch': 'edge'}, {'credential': 'DO_NOT_EMIT'}]:
                self.assertIsNone(self.lab.native_diagnostic_summary({**row, 'repository': {**row['repository'], **delta}}))

    def test_original_stable_325_cdn_retains_same_branch_and_alias_rejections(self):
        current='https://cdn.alpinelinux.org/v3.25/'
        legacy='https://dl-cdn.alpinelinux.org/alpine/v3.25/'
        for raw in [current+'main\n'+current+'community\n', legacy+'main\n'+current+'community\n', current+'main\n'+legacy+'community\n']:
            with patch.object(module,'read',return_value=raw.encode()):
                self.assertEqual(module.official_repositories('3.25'),(legacy+'main\n'+legacy+'community\n').encode())
        for branch,raw in [('3.25',current+'main\n'+legacy+'main\n'),('3.25',current+'main?untrusted=1'),
                           ('3.25',current+'main#extra'),('3.25',current+'testing'),('3.25','http://cdn.alpinelinux.org/v3.25/main'),
                           ('3.25','https://cdn.alpinelinux.org/v3.24/main'),('3.24','https://cdn.alpinelinux.org/v3.24/main'),
                           ('3.25','https://cdn.alpinelinux.org/alpine/v3.25/main'),
                           ('3.25','https://cdn.alpinelinux.org.evil.invalid/v3.25/main'),
                           ('3.25','https://private@cdn.alpinelinux.org/v3.25/main'),('3.25','https://cdn.alpinelinux.org:443/v3.25/main')]:
            with self.subTest(branch=branch), patch.object(module,'read',return_value=raw.encode()), \
                    self.assertRaisesRegex(ValueError,'^HARDENING_KERNEL_PACKAGE_SOURCE_UNKNOWN$'):
                module.official_repositories(branch)
        for branch in ['3.22','3.23','3.24']:
            for host in ['dl-cdn.alpinelinux.org','dl-1.alpinelinux.org']:
                for protocol in ['http','https']:
                    raw=protocol+'://'+host+'/alpine/v'+branch+'/main\n'
                    with patch.object(module,'read',return_value=raw.encode()):
                        self.assertEqual(module.official_repositories(branch),('https://dl-cdn.alpinelinux.org/alpine/v'+branch+'/main\n').encode())

    def sha_native_namespace(self):
        source = Path(__file__).with_name('test-host-kernel-boot-native.sh').read_text()
        body = source.split("<<'PY'\n", 1)[1].rsplit('\nPY', 1)[0]
        names = {'native_sha_measurement', 'native_sha_qualification', 'qualify_native_arm_tcg_sha', 'consume_native_arm_tcg_sha_qualification'}
        selected = [item for item in ast.parse(body).body if isinstance(item, ast.FunctionDef) and item.name in names or
                    isinstance(item, ast.Assign) and any(isinstance(target, ast.Name) and target.id in {'SHA_PROBE_DIGEST', 'SHA_PROBE_PROGRAM'} for target in item.targets)]
        self.assertEqual({item.name for item in selected if isinstance(item, ast.FunctionDef)}, names)
        namespace = {'module': module, 'os': os, 'sys': sys, 'Path': Path, 'json': json}
        exec(compile(ast.Module(body=selected, type_ignores=[]), '<native-sha-fixture-test>', 'exec'), namespace)
        return namespace

    def test_native_anonymous_or_invalid_caller_preserves_the_original_refusal_fields(self):
        source = Path(__file__).with_name('test-host-kernel-boot-native.sh').read_text()
        body = source.split("<<'PY'\n", 1)[1].rsplit('\nPY', 1)[0]
        function, = [item for item in ast.parse(body).body if isinstance(item, ast.FunctionDef) and item.name == 'diagnose_kernel_refusal']
        for caller_name, line, filename in [('<dictcomp>', 701, module.__file__), ('<listcomp>', 702, module.__file__),
                                          ('<lambda>', 703, module.__file__), ('command', 0, module.__file__),
                                          ('command', 100000, module.__file__), ('command', 314, '/PRIVATE_SOURCE')]:
            caller = types.SimpleNamespace(f_code=types.SimpleNamespace(co_filename=filename, co_name=caller_name), f_lineno=line)
            frame = types.SimpleNamespace(f_code=types.SimpleNamespace(co_filename=module.__file__, co_name='current_request'), f_lineno=215, f_back=caller)
            stderr = io.StringIO()
            namespace = {'module': module, 'original_fail': module.fail, 'sys': types.SimpleNamespace(_getframe=lambda _: frame, stderr=stderr),
                         're': __import__('re'), 'json': json}
            exec(compile(ast.Module(body=[function], type_ignores=[]), '<anonymous-native-refusal-test>', 'exec'), namespace)
            with self.subTest(caller=caller_name, line=line), contextlib.redirect_stderr(stderr), self.assertRaisesRegex(ValueError, '^HARDENING_REQUEST_EXPIRED$'):
                namespace['diagnose_kernel_refusal']('HARDENING_REQUEST_EXPIRED')
            row = json.loads(stderr.getvalue().removeprefix('E04_NATIVE_PRODUCT_FAILURE '))
            self.assertEqual(row, {'reason': 'HARDENING_REQUEST_EXPIRED', 'function': 'current_request', 'line': 215})
            self.assertEqual(self.lab.native_diagnostic_summary(row), row); self.assertNotIn('PRIVATE', stderr.getvalue())

    def sha_qualification(self, *, selected=True):
        digest = 'fbbab289f7f94b25736c58be46a994c441fd02552cc6022352e3d86d2fab7c83'
        return {'version': 1, 'architecture': 'aarch64', 'accelerator': 'tcg', 'identity': '22222222-3333-4444-5555-666666666666',
                'sha256': digest, 'inputBytes': 1024**2, 'repetitions': 4, 'selected': selected,
                'default': {'sha256': digest, 'cpuNs': 90000000, 'elapsedNs': 100000000},
                'software': {'sha256': digest, 'cpuNs': 40000000, 'elapsedNs': 50000000}}

    def test_software_sha_qualification_requires_same_input_and_both_faster_clocks(self):
        namespace = self.sha_native_namespace(); original = self.sha_qualification(); identity = original['identity']
        self.assertEqual(namespace['native_sha_qualification'](original, identity), original)
        self.assertIs(self.lab.native_sha_qualification_summary(original, identity)['selected'], True)
        self.assertNotIn('identity', self.lab.native_sha_qualification_summary(original, identity))
        for key, value in [('cpuNs', 90000000), ('cpuNs', 95000000), ('elapsedNs', 100000000), ('elapsedNs', 110000000)]:
            with self.subTest(clock=key, value=value):
                row = copy.deepcopy(original); row['software'][key] = value; row['selected'] = False
                self.assertEqual(namespace['native_sha_qualification'](row, identity), row)
                self.assertIs(self.lab.native_sha_qualification_summary(row, identity)['selected'], False)
                row['selected'] = True
                with self.assertRaisesRegex(ValueError, '^HARDENING_KERNEL_NATIVE_SHA_QUALIFICATION_UNKNOWN$'):
                    namespace['native_sha_qualification'](row, identity)
                self.assertIsNone(self.lab.native_sha_qualification_summary(row, identity))
        for key in ('default', 'software'):
            row = copy.deepcopy(original); row[key] = None; row['selected'] = False
            self.assertEqual(namespace['native_sha_qualification'](row, identity), row)
            summary = self.lab.native_sha_qualification_summary(row, identity)
            self.assertIs(summary['selected'], False); self.assertIs(summary['measurementUnavailable'], True)

    def test_software_sha_qualification_rejects_forged_identity_input_and_measurements(self):
        namespace = self.sha_native_namespace(); original = self.sha_qualification(); identity = original['identity']
        changed = [{'version': True}, {'architecture': 'x86_64'}, {'accelerator': 'kvm'}, {'identity': str(uuid.uuid4())},
                   {'sha256': '0' * 64}, {'inputBytes': True}, {'inputBytes': 1024**2 - 1}, {'repetitions': 5}, {'selected': 1},
                   {'PRIVATE': 'DO_NOT_EMIT'}]
        for key, value in [('sha256', '0' * 64), ('cpuNs', True), ('cpuNs', 0), ('cpuNs', 5_000_000_001),
                           ('elapsedNs', -1), ('elapsedNs', '10'), ('PRIVATE', 'DO_NOT_EMIT')]:
            row = dict(original['software']); row[key] = value; changed.append({'software': row})
        for delta in changed:
            with self.subTest(fields=list(delta)), self.assertRaisesRegex(ValueError, '^HARDENING_KERNEL_NATIVE_SHA_QUALIFICATION_UNKNOWN$'):
                namespace['native_sha_qualification']({**original, **delta}, identity)
            self.assertIsNone(self.lab.native_sha_qualification_summary({**original, **delta}, identity))
        self.assertIsNone(self.lab.native_sha_qualification_summary(original, '/PRIVATE'))
        self.assertIsNone(self.lab.native_sha_qualification_summary(original, True))

    def test_software_sha_phase_choice_never_changes_amd_kvm_or_the_default_arm_command(self):
        phases = ['setup', 'base', 'pre-rollback', 'prepare-activation', 'activated', 'post-rollback',
                  'subsequent-prepare-activation', 'subsequent-activated', 'qualification-summary']
        for architecture, accelerator in [('x86_64', 'kvm'), ('aarch64', 'kvm'), ('aarch64', 'tcg')]:
            with self.subTest(architecture=architecture, accelerator=accelerator):
                self.assertEqual(self.lab.native_sha_probe_allowed(architecture, accelerator), architecture == 'aarch64' and accelerator == 'tcg')
                for phase in phases:
                    original = 'bash /root/incudal-kernel-lab/host-kernel-lab-guest.sh ' + phase
                    self.assertEqual(self.lab.native_phase_command(architecture, accelerator, False, phase), original)
                    if architecture == 'aarch64' and accelerator == 'tcg':
                        self.assertEqual(self.lab.native_phase_command(architecture, accelerator, True, phase),
                                         'PAYINCUS_E04_ACCELERATOR=tcg PAYINCUS_E04_ARM_TCG_SHA=1 ' + original)
                    else:
                        with self.assertRaises(ValueError):self.lab.native_phase_command(architecture, accelerator, True, phase)
        for architecture, accelerator, selected, phase in [('aarch64', 'tcg', 1, 'base'), ('aarch64', 'tcg', True, '/PRIVATE'),
                                                          ('unknown', 'tcg', False, 'base'), ('x86_64', 'tcg', False, 'base')]:
            with self.subTest(architecture=architecture, accelerator=accelerator), self.assertRaises(ValueError):
                self.lab.native_phase_command(architecture, accelerator, selected, phase)

    def test_software_sha_probe_uses_two_independent_bounded_interpreters_before_selection(self):
        namespace = self.sha_native_namespace(); record = self.sha_qualification(); launches = []; writes = []
        def launch(args, **options):
            launches.append((copy.deepcopy(args), copy.deepcopy(options)))
            row = record['default' if len(launches) == 1 else 'software']
            return types.SimpleNamespace(returncode=0, stdout=json.dumps(row).encode(), stderr=b'')
        def read(path, **options):
            return {'id': record['identity'].encode() + b'\n', 'incudal-onboarding-id': record['identity'].encode() + b'\n', 'arch': b'aarch64\n'}[Path(path).name]
        with ExitStack() as stack:
            stack.enter_context(patch.object(module.os, 'uname', return_value=types.SimpleNamespace(machine='aarch64'), create=True))
            stack.enter_context(patch.dict(os.environ, {'PAYINCUS_E04_ACCELERATOR': 'tcg'}, clear=True))
            stack.enter_context(patch.object(module, 'read', side_effect=read)); stack.enter_context(patch.object(module, 'journal_present', return_value=False))
            stack.enter_context(patch.object(module, 'file_proof', return_value={'sha256': 'a' * 64, 'size': 17}))
            stack.enter_context(patch.object(module.subprocess, 'run', side_effect=launch))
            stack.enter_context(patch.object(module, 'atomic', side_effect=lambda path, data: writes.append((path, data))))
            self.assertEqual(namespace['qualify_native_arm_tcg_sha'](), record)
        self.assertEqual(len(launches), 2); self.assertEqual(launches[0][0], launches[1][0])
        self.assertEqual(launches[0][0][1:4], ['-I', '-B', '-c'])
        self.assertEqual(launches[0][1], {'env': {'PATH': module.PATH_ENV, 'LC_ALL': 'C'}, 'capture_output': True, 'timeout': 5})
        self.assertEqual(launches[1][1], {'env': {'PATH': module.PATH_ENV, 'LC_ALL': 'C', 'OPENSSL_armcap': '0'}, 'capture_output': True, 'timeout': 5})
        self.assertEqual(len(writes), 1); self.assertEqual(writes[0][0].name, 'arm-tcg-sha-qualification.json')
        self.assertEqual(module.strict_json(writes[0][1]), record); self.assertLess(len(writes[0][1]), 4096)
        tree = ast.parse(namespace['SHA_PROBE_PROGRAM'])
        loops = [item for item in ast.walk(tree) if isinstance(item, ast.For)]
        self.assertEqual(len(loops), 1); self.assertEqual(ast.unparse(loops[0].iter), 'range(4)')
        self.assertEqual(hashlib.sha256(bytes(range(256)) * 4096).hexdigest(), namespace['SHA_PROBE_DIGEST'])

    def test_software_sha_probe_timeout_or_bad_digest_keeps_default_without_more_probes(self):
        namespace = self.sha_native_namespace(); record = self.sha_qualification()
        cases = [module.subprocess.TimeoutExpired(['fixed-python'], 5),
                 types.SimpleNamespace(returncode=1, stdout=b'', stderr=b'bounded failure'),
                 types.SimpleNamespace(returncode=0, stdout=b'not-json', stderr=b''),
                 types.SimpleNamespace(returncode=0, stdout=json.dumps({**record['software'], 'sha256': '0' * 64}).encode(), stderr=b''),
                 types.SimpleNamespace(returncode=0, stdout=b'x' * 513, stderr=b'')]
        for outcome in cases:
            writes = []; launches = []
            def run(args, **options):
                launches.append(args)
                if len(launches) == 1:return types.SimpleNamespace(returncode=0, stdout=json.dumps(record['default']).encode(), stderr=b'')
                if isinstance(outcome, BaseException):raise outcome
                return outcome
            with self.subTest(outcome=type(outcome).__name__), ExitStack() as stack:
                stack.enter_context(patch.object(module.os, 'uname', return_value=types.SimpleNamespace(machine='aarch64'), create=True))
                stack.enter_context(patch.dict(os.environ, {'PAYINCUS_E04_ACCELERATOR': 'tcg'}, clear=True))
                stack.enter_context(patch.object(module, 'read', side_effect=lambda path, **_: b'aarch64\n' if Path(path).name == 'arch' else record['identity'].encode() + b'\n'))
                stack.enter_context(patch.object(module, 'journal_present', return_value=False))
                stack.enter_context(patch.object(module, 'file_proof', return_value={'sha256': 'a' * 64, 'size': 17}))
                stack.enter_context(patch.object(module.subprocess, 'run', side_effect=run))
                stack.enter_context(patch.object(module, 'atomic', side_effect=lambda path, data: writes.append(data)))
                reply = namespace['qualify_native_arm_tcg_sha']()
                self.assertEqual(len(launches), 2); self.assertEqual(len(writes), 1)
                self.assertIsNone(reply['software']); self.assertIs(reply['selected'], False)
                self.assertIs(self.lab.native_sha_qualification_summary(reply, record['identity'])['measurementUnavailable'], True)

    def test_software_sha_consumption_requires_private_qualified_record_and_same_vm(self):
        namespace = self.sha_native_namespace(); record = self.sha_qualification(); reads = []
        def read(path, **options):
            reads.append((Path(path).name, options))
            return module.encoded(record) if Path(path).name.endswith('.json') else record['identity'].encode() + b'\n'
        with ExitStack() as stack:
            stack.enter_context(patch.object(module.os, 'uname', return_value=types.SimpleNamespace(machine='aarch64'), create=True))
            stack.enter_context(patch.dict(os.environ, {'PAYINCUS_E04_ARM_TCG_SHA': '1', 'PAYINCUS_E04_ACCELERATOR': 'tcg', 'OPENSSL_armcap': '0'}, clear=True))
            stack.enter_context(patch.object(module, 'read', side_effect=read))
            self.assertIs(namespace['consume_native_arm_tcg_sha_qualification'](), True)
        self.assertEqual(reads[1], ('arm-tcg-sha-qualification.json', {'private': True, 'limit': 4096}))
        with patch.dict(os.environ, {}, clear=True), patch.object(module, 'read', side_effect=AssertionError('default dispatch must not consume qualification')):
            self.assertIs(namespace['consume_native_arm_tcg_sha_qualification'](), False)
        for machine, environment in [('x86_64', {'PAYINCUS_E04_ARM_TCG_SHA': '1', 'PAYINCUS_E04_ACCELERATOR': 'tcg', 'OPENSSL_armcap': '0'}),
                                     ('aarch64', {'PAYINCUS_E04_ARM_TCG_SHA': '1', 'PAYINCUS_E04_ACCELERATOR': 'kvm', 'OPENSSL_armcap': '0'}),
                                     ('aarch64', {'PAYINCUS_E04_ARM_TCG_SHA': '1', 'PAYINCUS_E04_ACCELERATOR': 'tcg'})]:
            with patch.object(module.os, 'uname', return_value=types.SimpleNamespace(machine=machine), create=True), \
                    patch.dict(os.environ, environment, clear=True), patch.object(module, 'read', side_effect=AssertionError('unqualified dispatch cannot read record')), \
                    self.assertRaisesRegex(ValueError, '^HARDENING_KERNEL_NATIVE_SHA_QUALIFICATION_UNKNOWN$'):
                namespace['consume_native_arm_tcg_sha_qualification']()
        rejected = [dict(record, identity=str(uuid.uuid4())), dict(record, software=None, selected=False), dict(record, selected=False)]
        for changed in rejected:
            with self.subTest(recordIdentity=changed['identity']), \
                    patch.object(module.os, 'uname', return_value=types.SimpleNamespace(machine='aarch64'), create=True), \
                    patch.dict(os.environ, {'PAYINCUS_E04_ARM_TCG_SHA': '1', 'PAYINCUS_E04_ACCELERATOR': 'tcg', 'OPENSSL_armcap': '0'}, clear=True), \
                    patch.object(module, 'read', side_effect=lambda path, **_: module.encoded(changed) if Path(path).name.endswith('.json') else record['identity'].encode() + b'\n'), \
                    patch.object(module, 'execute', side_effect=AssertionError('unknown qualification cannot reach wire')), \
                    self.assertRaisesRegex(ValueError, '^HARDENING_KERNEL_NATIVE_SHA_QUALIFICATION_UNKNOWN$'):
                namespace['consume_native_arm_tcg_sha_qualification']()

    def test_software_sha_qualification_is_once_after_authenticated_base_and_outside_requests(self):
        tree = ast.parse(Path(self.lab.__file__).read_text())
        cls, = [item for item in tree.body if isinstance(item, ast.ClassDef) and item.name == 'Lab']
        flow, = [item for item in cls.body if isinstance(item, ast.FunctionDef) and item.name == 'check']
        calls = [item for item in ast.walk(flow) if isinstance(item, ast.Call) and isinstance(item.func, ast.Attribute) and
                 isinstance(item.func.value, ast.Name) and item.func.value.id == 'self']
        probes = [item for item in calls if item.func.attr == 'qualify_sha']
        self.assertEqual(len(probes), 1)
        base, = [item for item in calls if item.func.attr == 'phase' and item.args and isinstance(item.args[0], ast.Constant) and item.args[0].value == 'base']
        prepare, = [item for item in calls if item.func.attr == 'phase' and item.args and isinstance(item.args[0], ast.Constant) and item.args[0].value == 'pre-rollback']
        ready = [item for item in calls if item.func.attr == 'ready' and item.lineno < base.lineno]
        self.assertTrue(ready); self.assertLess(base.lineno, probes[0].lineno); self.assertLess(probes[0].lineno, prepare.lineno)
        with patch.object(self.lab.Lab, 'ssh_output', side_effect=AssertionError('AMD/KVM must not run qualification')):
            for architecture, accelerator in [('x86_64', 'kvm'), ('aarch64', 'kvm')]:
                self.lab.Lab.qualify_sha(types.SimpleNamespace(arch=architecture, accel=accelerator))

    def test_software_sha_failure_only_publishes_existing_summaries_and_keeps_original_exception(self):
        product = {'reason': 'HARDENING_REQUEST_EXPIRED', 'line': 215, 'function': 'current_request',
                   'callerFunction': 'command', 'callerLine': 310, 'private': 'PRIVATE_DO_NOT_EMIT'}
        command = self.diagnostic(b'PRIVATE_STDOUT_DO_NOT_EMIT\n')
        command.update(exit=1, arguments=['/PRIVATE_COMMAND_DO_NOT_EMIT', 'fetch'],
                       stderrPrefix='permission denied: PRIVATE_STDERR_DO_NOT_EMIT')
        valid = (b'E04_NATIVE_PRODUCT_FAILURE ' + json.dumps(product).encode() + b'\n' +
                 b'E04_NATIVE_COMMAND_FAILURE ' + json.dumps(command).encode() + b'\n')
        invalid = (b'PRIVATE_RAW_DO_NOT_EMIT\n' + b'E04_NATIVE_PRODUCT_FAILURE ' +
                   json.dumps({**product, 'function': '/PRIVATE_FUNCTION_DO_NOT_EMIT'}).encode() + b'\n' +
                   b'E04_NATIVE_COMMAND_FAILURE ' + json.dumps({**command, 'program': 'ssh'}).encode() + b'\n' +
                   b'E04_NATIVE_PRODUCT_FAILURE not-json-PRIVATE_DO_NOT_EMIT\n')
        expected_command = ('PAYINCUS_E04_ACCELERATOR=tcg PAYINCUS_HOST_KERNEL_NATIVE=1 PAYINCUS_HOST_KERNEL_DISPOSABLE_VM=1 '
                            'bash /root/incudal-kernel-lab/test-host-kernel-boot-native.sh qualify-sha')
        for exception_type in (self.lab.subprocess.CalledProcessError, self.lab.subprocess.TimeoutExpired):
            for with_valid in (False, True):
                with self.subTest(exception=exception_type.__name__, checked_records=with_valid), tempfile.TemporaryDirectory() as directory:
                    argv = ['PRIVATE_SSH_DO_NOT_EMIT', 'PRIVATE_CREDENTIAL_DO_NOT_EMIT']
                    stdout, stderr = b'PRIVATE_EXCEPTION_STDOUT_DO_NOT_EMIT', b'PRIVATE_EXCEPTION_STDERR_DO_NOT_EMIT'
                    error = (exception_type(23, argv, output=stdout, stderr=stderr)
                             if exception_type is self.lab.subprocess.CalledProcessError else
                             exception_type(argv, 30, output=stdout, stderr=stderr))
                    calls = []
                    def ssh_output(actual, seconds):
                        calls.append((actual, seconds))
                        raise error
                    path = Path(directory) / 'private.log'
                    body = invalid + (valid if with_valid else b'')
                    with path.open('wb') as log:
                        log.write(body)
                        lab = types.SimpleNamespace(arch='aarch64', accel='tcg', dir=Path(directory), log=log,
                                                    ssh_output=ssh_output, software_sha=False)
                        public, errors = io.StringIO(), io.StringIO()
                        with contextlib.redirect_stdout(public), contextlib.redirect_stderr(errors), self.assertRaises(exception_type) as raised:
                            self.lab.Lab.qualify_sha(lab)
                        self.assertIs(raised.exception, error); self.assertIs(error.cmd, argv)
                        self.assertIs(error.output, stdout); self.assertIs(error.stderr, stderr)
                        self.assertEqual(calls, [(expected_command, 30)]); self.assertIs(lab.software_sha, False)
                        self.assertEqual(path.read_bytes(), body); self.assertEqual(errors.getvalue(), '')
                        self.assertNotIn('PRIVATE', public.getvalue())
                        lines = public.getvalue().splitlines()
                        self.assertEqual(len(lines), 2 if with_valid else 0)
                        if with_valid:
                            self.assertTrue(lines[0].startswith('E04_NATIVE_PRODUCT_SUMMARY '))
                            self.assertEqual(json.loads(lines[0].split(' ', 1)[1]), {key: value for key, value in product.items() if key != 'private'})
                            self.assertTrue(lines[1].startswith('E04_NATIVE_COMMAND_SUMMARY '))
                            checked = json.loads(lines[1].split(' ', 1)[1])
                            self.assertEqual((checked['program'], checked['operation'], checked['errorClass']), ('apk', 'fetch', 'PERMISSION_DENIED'))
                            for key in ('arguments', 'stderrPrefix', 'stdoutBase64'):
                                self.assertNotIn(key, checked)

    def test_software_sha_diagnostic_io_failure_cannot_replace_original_nonzero_or_timeout(self):
        for exception_type in (self.lab.subprocess.CalledProcessError, self.lab.subprocess.TimeoutExpired):
            for fail_flush in (False, True):
                with self.subTest(exception=exception_type.__name__, fail_flush=fail_flush):
                    argv = ['PRIVATE_SSH_DO_NOT_EMIT']
                    error = exception_type(23, argv) if exception_type is self.lab.subprocess.CalledProcessError else exception_type(argv, 30)
                    calls = []
                    def ssh_output(actual, seconds):
                        calls.append(seconds)
                        raise error
                    def flush():
                        if fail_flush:
                            raise OSError('PRIVATE_FLUSH_DO_NOT_EMIT')
                    lab = types.SimpleNamespace(arch='aarch64', accel='tcg', dir=Path('/PRIVATE_PATH_DO_NOT_EMIT'),
                                                log=types.SimpleNamespace(flush=flush), ssh_output=ssh_output, software_sha=False)
                    public, errors = io.StringIO(), io.StringIO()
                    with patch.object(self.lab, 'native_diagnostic_summaries', side_effect=OSError('PRIVATE_SCAN_DO_NOT_EMIT')) as scan, \
                            contextlib.redirect_stdout(public), contextlib.redirect_stderr(errors), self.assertRaises(exception_type) as raised:
                        self.lab.Lab.qualify_sha(lab)
                    self.assertIs(raised.exception, error); self.assertIs(error.cmd, argv)
                    self.assertEqual(calls, [30]); self.assertIs(lab.software_sha, False)
                    self.assertEqual(scan.call_count, 0 if fail_flush else 1)
                    self.assertEqual(public.getvalue(), ''); self.assertEqual(errors.getvalue(), '')

    def native_diagnostic_functions(self):
        source = Path(__file__).with_name('test-host-kernel-boot-native.sh').read_text()
        body = source.split("<<'PY'\n", 1)[1].rsplit('\nPY', 1)[0]
        names = {'native_process_metrics', 'diagnose_kernel_command'}
        functions = [item for item in ast.parse(body).body if isinstance(item, ast.FunctionDef) and item.name in names]
        self.assertEqual({item.name for item in functions}, names)
        return functions

    def test_native_process_counter_reader_is_bounded_and_checks_the_same_unreaped_pid(self):
        function = next(item for item in self.native_diagnostic_functions() if item.name == 'native_process_metrics')
        def stat_row(pid=987, start=42):
            fields = ['Z'] + ['0'] * 19
            fields[11], fields[12], fields[19] = '2', '3', str(start)
            return str(pid) + ' (apk) ' + ' '.join(fields) + '\n'
        good_io = 'rchar:44660000\nwchar:44615895\n'
        cases = [(stat_row(), stat_row(), good_io, 100, True),
                 ('missing separator', stat_row(), good_io, 100, False),
                 (stat_row() + 'x' * 4097, stat_row(), good_io, 100, False),
                 (stat_row(), stat_row(pid=988), good_io, 100, False),
                 (stat_row(), stat_row(start=43), good_io, 100, False),
                 (stat_row(), stat_row(), 'wchar:17\n', 100, False),
                 (stat_row(), stat_row(), 'rchar:-1\nwchar:17\n', 100, False),
                 (stat_row(), stat_row(), 'rchar:17\nwchar:' + str(2**40 + 1) + '\n', 100, False),
                 (stat_row(), stat_row(), good_io + 'x' * 8193, 100, False),
                 (stat_row(), stat_row(), good_io, 0, False)]
        for before, after, io_text, frequency, success in cases:
            with self.subTest(success=success, frequency=frequency, beforeLength=len(before), ioLength=len(io_text)):
                remaining = [before, after]
                class ProcFixture:
                    def __init__(self, path): self.path = str(path)
                    def __truediv__(self, part): return ProcFixture(self.path + '/' + str(part))
                    def open(self):
                        if self.path == '/proc/987/stat': return io.StringIO(remaining.pop(0))
                        if self.path == '/proc/987/io': return io.StringIO(io_text)
                        raise FileNotFoundError()
                namespace = {'Path': ProcFixture, 'os': types.SimpleNamespace(sysconf=lambda _: frequency)}
                exec(compile(ast.Module(body=[function], type_ignores=[]), '<native-counter-fixture>', 'exec'), namespace)
                result = namespace['native_process_metrics'](987)
                self.assertEqual(result, {'processCpuMs': 50, 'processReadChars': 44_660_000,
                    'processWriteChars': 44_615_895} if success else {'processMetricsUnavailable': True})
                self.assertNotIn('apk', json.dumps(result))
                self.assertEqual(namespace['native_process_metrics'](True), {'processMetricsUnavailable': True})

    def test_native_command_observation_keeps_arguments_limits_results_and_original_cleanup(self):
        function = next(item for item in self.native_diagnostic_functions() if item.name == 'diagnose_kernel_command')
        for status in (0, -9):
            with self.subTest(status=status):
                flags, calls, ticks = {'reaped': False, 'metrics': 0}, [], [100.0, 110.0]
                body, error = b'PRIVATE_PACKAGE_STREAM\n', b'PRIVATE_ERROR_STREAM\n'
                streams = {11: body, 12: error}
                value, args = {'expiresAt': 2_059_000}, ['/sbin/apk', '--cache-dir', '/private/DO_NOT_EMIT', 'fetch', 'linux-virt']
                def original_wait(*positional, **keywords):
                    self.assertEqual(keywords, {'timeout': 2})
                    flags['reaped'] = True
                    return status
                process = types.SimpleNamespace(pid=987, wait=original_wait)
                original_popen = lambda *positional, **keywords: process
                fake_module = types.SimpleNamespace(subprocess=types.SimpleNamespace(Popen=original_popen), digest=module.digest,
                                                    __file__='<not-the-fixture-caller>')
                def original_command(actual, **keywords):
                    calls.append((actual, keywords))
                    current = fake_module.subprocess.Popen(actual,
                        stdout=types.SimpleNamespace(fileno=lambda: 11), stderr=types.SimpleNamespace(fileno=lambda: 12))
                    current.wait(timeout=2)
                    if status: raise ValueError('HARDENING_KERNEL_STEP_TIMEOUT')
                    return b'original-result'
                def metrics(pid):
                    self.assertEqual(pid, 987); self.assertFalse(flags['reaped'])
                    flags['metrics'] += 1
                    return {'processCpuMs': 8500, 'processReadChars': 44_660_000, 'processWriteChars': 44_615_895}
                namespace = {'module': fake_module, 'original_command': original_command,
                    'original_popen': original_popen, 'native_process_metrics': metrics, 'Path': Path,
                    'time': types.SimpleNamespace(monotonic=lambda: ticks.pop(0), time=lambda: 2000.0),
                    'os': types.SimpleNamespace(fstat=lambda fd: types.SimpleNamespace(st_size=len(streams[fd])),
                                               pread=lambda fd, size, offset: streams[fd][offset:offset + size]),
                    'base64': base64, 'sys': sys, 'json': json, 're': __import__('re')}
                exec(compile(ast.Module(body=[function], type_ignores=[]), '<native-command-fixture>', 'exec'), namespace)
                output = io.StringIO()
                with contextlib.redirect_stderr(output):
                    if status:
                        with self.assertRaisesRegex(ValueError, '^HARDENING_KERNEL_STEP_TIMEOUT$'):
                            namespace['diagnose_kernel_command'](args, timeout=10, value=value, stdout_only=True)
                    else:
                        self.assertEqual(namespace['diagnose_kernel_command'](args, timeout=10, value=value, stdout_only=True),
                                         b'original-result')
                self.assertEqual(calls, [(args, {'timeout': 10, 'value': value, 'stdout_only': True})])
                self.assertIs(calls[0][0], args); self.assertIs(calls[0][1]['value'], value)
                self.assertIs(fake_module.subprocess.Popen, original_popen)
                self.assertEqual(flags, {'reaped': True, 'metrics': 1})
                diagnostic = process.kernel_test_diagnostic
                self.assertTrue(output.getvalue().startswith('E04_NATIVE_COMMAND_FAILURE ' if status else
                                                             'E04_NATIVE_COMMAND_TRACE '))
                self.assertEqual([diagnostic[key] for key in ('budgetMs', 'durationMs', 'requestRemainingMs')],
                                 [10000, 10000, 59000])
                self.assertEqual(diagnostic['processWriteChars'], 44_615_895)
                self.assertEqual(base64.b64decode(diagnostic['stdoutBase64']), body)
                self.assertEqual(base64.b64decode(diagnostic['stderrBase64']), error)
                self.assertEqual(diagnostic['stderrSha256'], hashlib.sha256(error).hexdigest())
                if status: self.assertEqual(diagnostic['productReason'], 'HARDENING_KERNEL_STEP_TIMEOUT')
                public = self.lab.native_diagnostic_summary(diagnostic)
                self.assertEqual(public['budgetMs'], 10000); self.assertEqual(public['durationMs'], 10000)
                self.assertNotIn('PRIVATE', json.dumps(public)); self.assertNotIn('DO_NOT_EMIT', json.dumps(public))

    def test_public_native_timing_and_io_facts_reject_unchecked_numbers_and_mark_unavailable(self):
        original = {**self.diagnostic(b''), 'budgetMs': 10000, 'durationMs': 10123, 'requestRemainingMs': 59000,
                    'processCpuMs': 8000, 'processReadChars': 44_660_000, 'processWriteChars': 44_615_895}
        public = self.lab.native_diagnostic_summary(original)
        for key in ('budgetMs', 'durationMs', 'requestRemainingMs', 'processCpuMs', 'processReadChars', 'processWriteChars'):
            self.assertEqual(public[key], original[key])
            for value in (True, -1, float('nan'), 'PRIVATE', 2**40 + 1):
                self.assertIsNone(self.lab.native_diagnostic_summary({**original, key: value}))
        for changes in [{'budgetMs': 900001}, {'durationMs': 900001}, {'requestRemainingMs': 60001},
                        {'processMetricsUnavailable': 'PRIVATE'}, {'processMetricsUnavailable': False}]:
            self.assertIsNone(self.lab.native_diagnostic_summary({**original, **changes}))
        self.assertIs(self.lab.native_diagnostic_summary({**self.diagnostic(b''), 'processMetricsUnavailable': True})[
                      'processMetricsUnavailable'], True)

    def test_native_cpu_fixture_only_disables_pauth_for_arm_tcg_and_keeps_host_kvm(self):
        self.assertEqual(self.lab.native_qemu_cpu('aarch64', 'tcg'), 'max,pauth=off')
        for architecture in ('x86_64', 'aarch64'):
            self.assertEqual(self.lab.native_qemu_cpu(architecture, 'kvm'), 'host')
        for architecture, accelerator in [('x86_64', 'tcg'), ('unknown', 'kvm'), ('aarch64', 'unknown'),
                                         (None, 'kvm'), (['aarch64'], 'tcg'), ('aarch64', True), ('aarch64', ['tcg'])]:
            with self.subTest(architecture=architecture, accelerator=accelerator), self.assertRaises(ValueError):
                self.lab.native_qemu_cpu(architecture, accelerator)

    def test_first_and_latest_native_timing_summaries_keep_original_caps_and_private_log(self):
        bodies = []
        for index in range(13):
            row = {**self.diagnostic(('PRIVATE_STREAM_' + str(index)).encode()), 'durationMs': index}
            bodies.append(b'E04_NATIVE_COMMAND_TRACE ' + json.dumps(row).encode() + b'\n')
        raw = b''.join(bodies)
        with tempfile.TemporaryDirectory(prefix='native-timing-cap-') as directory:
            path = Path(directory) / 'private.log'; path.write_bytes(raw)
            first = self.lab.native_diagnostic_summaries(path, first=True)
            latest = self.lab.native_diagnostic_summaries(path)
            self.assertEqual([row['durationMs'] for row in first], list(range(12)))
            self.assertEqual([row['durationMs'] for row in latest], list(range(1, 13)))
            self.assertEqual(path.read_bytes(), raw)
            self.assertNotIn('PRIVATE_STREAM', json.dumps(first + latest))
            self.assertNotIn('stdoutBase64', json.dumps(first + latest))
            with patch.object(self.lab.os, 'fstat', return_value=types.SimpleNamespace(st_size=32*1024**2+1)):
                self.assertEqual(self.lab.native_diagnostic_summaries(path, first=True), [])
            # A later oversized line still rejects the whole read, even when
            # the first twelve valid summaries have already been collected.
            large = raw + b'x' * (8*1024**2+1)
            class MemoryLog(io.BytesIO):
                def fileno(self): return 91
            fake_path = types.SimpleNamespace(open=lambda *_: MemoryLog(large))
            with patch.object(self.lab.os, 'fstat', return_value=types.SimpleNamespace(st_size=len(large))):
                self.assertEqual(self.lab.native_diagnostic_summaries(fake_path, first=True), [])
                self.assertEqual(self.lab.native_diagnostic_summaries(fake_path), [])

    def inspection_diagnostic(self):
        return {'reason': 'HARDENING_KERNEL_NATIVE_PLAN_UNAVAILABLE', 'function': 'native_prepare', 'line': 518,
                'inspection': {'phase': 'inspected', 'status': 'available', 'candidateVersion': '6.12.119-r0',
                               'expectedVersion': '6.12.118-r0', 'reason': None, 'sourceStep': 1}}

    def test_native_unavailable_plan_preserves_actual_candidate_and_source_step(self):
        row = self.inspection_diagnostic()
        self.assertEqual(self.lab.native_diagnostic_summary(row), row)
        for status, candidate, reason in [('blocked', None, 'HARDENING_KERNEL_SOURCE_PREPARED'),
                                          ('up-to-date', None, None)]:
            current = {**row, 'inspection': {**row['inspection'], 'status': status,
                                            'candidateVersion': candidate, 'reason': reason}}
            self.assertEqual(self.lab.native_diagnostic_summary(current), current)

    def test_native_unavailable_plan_rejects_unknown_unbounded_or_custom_fields(self):
        row = self.inspection_diagnostic()
        class ForeignString(str): pass
        changes = [('phase', []), ('phase', ForeignString('inspected')), ('status', {}), ('status', 'PRIVATE'),
                   ('candidateVersion', 'PRIVATE'), ('candidateVersion', '1'*65+'.1.1-r0'),
                   ('expectedVersion', None), ('reason', 'PRIVATE_TOKEN'), ('sourceStep', True), ('sourceStep', 2)]
        invalid = [{**row, 'private': 'PRIVATE'}, {**row, 'inspection': {**row['inspection'], 'private': 'PRIVATE'}}]
        invalid += [{**row, 'inspection': {**row['inspection'], key: value}} for key, value in changes]
        for current in invalid:
            with self.subTest(current=current): self.assertIsNone(self.lab.native_diagnostic_summary(current))

    def test_native_unavailable_plan_reader_preserves_private_source_bytes(self):
        row = self.inspection_diagnostic()
        raw = b'E04_NATIVE_PRODUCT_FAILURE ' + json.dumps(row).encode() + b'\n'
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory)/'private.log'; path.write_bytes(raw)
            self.assertEqual(self.lab.native_diagnostic_summaries(path), [row])
            self.assertEqual(path.read_bytes(), raw)

    def test_failed_native_plan_publication_preserves_original_refusal(self):
        source = Path(__file__).with_name('test-host-kernel-boot-native.sh').read_text()
        body = source.split("<<'PY'\n", 1)[1].rsplit('\nPY', 1)[0]
        nodes = [node for node in ast.walk(ast.parse(body)) if isinstance(node, ast.If) and
                 any(isinstance(item, ast.Expr) and isinstance(item.value, ast.Call) and
                     isinstance(item.value.func, ast.Attribute) and item.value.func.attr == 'fail' and
                     item.value.args and isinstance(item.value.args[0], ast.Constant) and
                     item.value.args[0].value == 'HARDENING_KERNEL_NATIVE_PLAN_UNAVAILABLE' for item in node.body)]
        self.assertEqual(len(nodes), 1)
        original = ValueError('HARDENING_KERNEL_NATIVE_PLAN_UNAVAILABLE')
        def refused(code):
            self.assertEqual(code, str(original)); raise original
        def failed(*args, **kwargs): raise OSError('PRIVATE_DIAGNOSTIC_ERROR')
        for target in ('json', 'print'):
            scope = {'inspected': {'phase': 'inspected', 'plan': {'status': 'available',
                'candidateVersion': '6.12.119-r0', 'reason': None}}, 'expected': '6.12.118-r0', 'source_step': 1,
                'module': types.SimpleNamespace(fail=refused), 'sys': sys, 'json': json, 'print': lambda *args, **kwargs: None}
            if target == 'json': scope['json'] = types.SimpleNamespace(dumps=failed)
            else: scope['print'] = failed
            try: exec(compile(ast.Module(body=nodes, type_ignores=[]), 'native-plan-guard', 'exec'), scope)
            except ValueError as error: self.assertIs(error, original)
            else: self.fail('Expected original native refusal')

    def metadata_native_namespace(self):
        source = Path(__file__).with_name('test-host-kernel-boot-native.sh').read_text()
        body = source.split("<<'PY'\n", 1)[1].rsplit('\nPY', 1)[0]
        names = {'native_module_path', 'native_module_proof', 'diagnose_kernel_refusal',
                 'diagnose_signed_output_metadata', 'diagnose_kernel_cache_replica', 'native_signed_module_failure_line'}
        constants = {'MODULE_DIAGNOSTIC_NAMES', 'MODULE_DIAGNOSTIC_FIELDS'}
        selected = [item for item in ast.parse(body).body if isinstance(item, ast.FunctionDef) and item.name in names or
                    isinstance(item, ast.Assign) and any(isinstance(target, ast.Name) and target.id in constants for target in item.targets)]
        self.assertEqual({item.name for item in selected if isinstance(item, ast.FunctionDef)}, names)
        namespace = {'module': module, 'original_fail': module.fail, 'original_signed_output_metadata': module.signed_output_metadata,
                     'original_kernel_cache_replica': module.kernel_cache_replica, 'sys': sys, 'json': json,
                     're': __import__('re'), 'time': time, 'ast': ast, 'Path': Path}
        exec(compile(ast.Module(body=selected, type_ignores=[]), '<native-metadata-observer-test>', 'exec'), namespace)
        return namespace

    def metadata_transaction(self, expected, actual, path='modules.dep'):
        config = '/boot/config-virt'
        return {'candidateArtifacts': {config: {'sha256': 'c'*64}}, 'candidateModules': {path: actual},
                'baseline': {'config': config, 'artifacts': {config: {'sha256': 'c'*64}}},
                'plan': {'candidateRelease': '6.12.118-0-virt', 'flavor': 'linux-virt'},
                'payload': {'/lib/modules/6.12.118-0-virt/' + path: expected}}

    def invoke_metadata_observer(self, namespace, transaction, error, output):
        def original_fail(reason):
            self.assertEqual(reason, error.args[0])
            raise error
        namespace['original_fail'] = original_fail
        caller = {'observe': namespace['diagnose_signed_output_metadata']}
        exec(compile('def stage_boot(transaction):\n    return observe(transaction)\n', module.__file__, 'exec'), caller)
        with patch.object(module, 'fail', namespace['diagnose_kernel_refusal']), \
                patch.object(module, 'expected_dtb_tree', return_value=None), \
                patch.object(module, 'file_proof', side_effect=AssertionError('observer must not read files')) as read, \
                patch.object(module, 'command', side_effect=AssertionError('observer must not run commands')) as command, \
                contextlib.redirect_stderr(output), self.assertRaises(ValueError) as raised:
            caller['stage_boot'](transaction)
        self.assertIs(raised.exception, error)
        read.assert_not_called(); command.assert_not_called()

    def metadata_records(self, output):
        prefix = 'E04_NATIVE_PRODUCT_FAILURE '
        return [json.loads(line[len(prefix):]) for line in output.getvalue().splitlines() if line.startswith(prefix)]

    def test_native_signed_module_mismatch_reads_only_original_failed_frame_and_keeps_caller(self):
        proof = {'sha256': 'a'*64, 'size': 2048, 'mode': 0o644, 'uid': 0, 'gid': 0}
        cases = [(key, {**proof, key: value}, proof, 'modules.dep') for key, value in
                 [('sha256', 'b'*64), ('size', 2049), ('mode', 0o600), ('uid', 1), ('gid', 1)]]
        cases += [('mode', {'directory': True, 'mode': 0o700}, {'directory': True, 'mode': 0o755}, 'kernel/drivers/net')]
        for key, actual, expected, path in cases:
            with self.subTest(field=key, path=path):
                namespace = self.metadata_native_namespace(); output = io.StringIO()
                error = ValueError('HARDENING_KERNEL_PACKAGE_PAYLOAD_INCOMPLETE')
                self.invoke_metadata_observer(namespace, self.metadata_transaction(expected, actual, path), error, output)
                rows = self.metadata_records(output); self.assertEqual(len(rows), 2)
                self.assertEqual(rows[0]['callerFunction'], 'stage_boot')
                self.assertEqual(rows[1]['callerFunction'], 'stage_boot')
                self.assertEqual(rows[1]['callerLine'], rows[0]['callerLine'])
                mismatch = rows[1]['moduleMismatch']
                self.assertEqual(mismatch, {'relativePath': path, 'differences': {key: {'signed': expected[key], 'actual': actual[key]}}})
                self.assertEqual(self.lab.native_diagnostic_summary(rows[1]), rows[1])
                self.assertEqual(rows[1]['line'], namespace['native_signed_module_failure_line']()); self.assertEqual(error.args, ('HARDENING_KERNEL_PACKAGE_PAYLOAD_INCOMPLETE',))

    def test_native_signed_module_mismatch_public_paths_and_types_are_bounded(self):
        namespace = self.metadata_native_namespace(); path = namespace['native_module_path']; proof = namespace['native_module_proof']
        for value in ['vmlinuz', 'modules.dep', 'modules.alias.bin', 'kernel/drivers/net/test.ko',
                      'kernel/drivers/net/test.ko.gz', 'kernel/drivers/net/test.ko.xz', 'kernel/drivers/net/test.ko.zst']:
            self.assertTrue(path(value)); self.assertTrue(self.lab.native_module_path(value))
        for value in ['kernel', 'kernel/drivers/net']:
            self.assertTrue(path(value, directory=True)); self.assertFalse(path(value))
        for value in ['/private/id_rsa', '../modules.dep', 'kernel/../test.ko', 'kernel//test.ko', 'kernel/.hidden.ko',
                      'build', 'source', 'kernel/' + 'a'*510 + '.ko', '', None, ['modules.dep']]:
            self.assertFalse(path(value, directory=True)); self.assertFalse(self.lab.native_module_path(value, directory=True))
        for value, kind in [(None, 'missing'), (object(), 'unknown'), ({'directory': True, 'mode': 0o755, 'target': '/PRIVATE'}, 'directory'),
                            ({'symlink': True, 'target': '/PRIVATE'}, 'symlink'), ({'sha256': 'a'*64, 'size': 1}, 'file')]:
            result = proof(value); self.assertEqual(result['type'], kind)
            self.assertFalse(set(result) - {'type', 'sha256', 'size', 'mode', 'uid', 'gid'})
            self.assertNotIn('PRIVATE', json.dumps(result)); self.assertNotIn('target', result)

    def test_native_signed_module_mismatch_other_exception_or_frame_never_grants_diagnostic(self):
        expected = {'sha256': 'a'*64, 'size': 1, 'mode': 0o644, 'uid': 0, 'gid': 0}
        for scenario in ['other-code', 'other-frame', 'boot-payload-frame', 'hidden-only', 'unapproved-file-path']:
            namespace = self.metadata_native_namespace(); output = io.StringIO()
            transaction = self.metadata_transaction(expected, {**expected, 'size': 2})
            code = 'HARDENING_KERNEL_PACKAGE_PAYLOAD_INCOMPLETE'
            if scenario == 'other-code':
                transaction['candidateArtifacts']['/boot/config-virt'] = {'sha256': 'b'*64}
                code = 'HARDENING_KERNEL_BOOT_ARGUMENTS_CHANGED'
            elif scenario == 'other-frame':
                def unrelated(value): module.fail(code)
                namespace['original_signed_output_metadata'] = unrelated
            elif scenario == 'boot-payload-frame':
                transaction['payload'] = {'/boot/unregistered': expected}
            elif scenario == 'hidden-only':
                transaction = self.metadata_transaction({**expected, 'target': '/PRIVATE_SIGNED'}, {**expected, 'target': '/PRIVATE_ACTUAL'})
            elif scenario == 'unapproved-file-path':
                transaction = self.metadata_transaction(expected, {**expected, 'size': 2}, 'kernel/id_rsa')
            self.invoke_metadata_observer(namespace, transaction, ValueError(code), output)
            self.assertTrue(all('moduleMismatch' not in row for row in self.metadata_records(output)))
            self.assertNotIn('PRIVATE', output.getvalue()); self.assertNotIn('id_rsa', output.getvalue())

    def test_native_signed_module_diagnostic_failure_preserves_original_exception(self):
        proof = {'sha256': 'a'*64, 'size': 1, 'mode': 0o644, 'uid': 0, 'gid': 0}
        for failed in ['proof', 'json', 'write', 'flush']:
            namespace = self.metadata_native_namespace(); output = io.StringIO()
            def diagnostic_error(*args, **kwargs): raise OSError('PRIVATE_DIAGNOSTIC_FAILURE')
            if failed == 'proof': namespace['native_module_proof'] = diagnostic_error
            elif failed == 'json': namespace['json'] = types.SimpleNamespace(dumps=diagnostic_error)
            elif failed == 'write': output.write = diagnostic_error
            elif failed == 'flush': output.flush = diagnostic_error
            error = ValueError('HARDENING_KERNEL_PACKAGE_PAYLOAD_INCOMPLETE')
            with self.subTest(failed=failed):
                self.invoke_metadata_observer(namespace, self.metadata_transaction(proof, {**proof, 'size': 2}), error, output)
                self.assertNotIn('PRIVATE', output.getvalue()); self.assertNotIn('target', output.getvalue())

    def test_public_module_mismatch_rejects_unknown_or_malformed_fields(self):
        base = {'reason': 'HARDENING_KERNEL_PACKAGE_PAYLOAD_INCOMPLETE', 'function': 'signed_output_metadata', 'line': self.lab.native_signed_module_failure_line(),
                'moduleMismatch': {'relativePath': 'modules.dep', 'differences': {'sha256': {'signed': 'a'*64, 'actual': 'b'*64}}}}
        self.assertEqual(self.lab.native_diagnostic_summary(base), base)
        invalid = [{**base, 'private': 'PRIVATE'}, {**base, 'reason': 'HARDENING_REQUEST_EXPIRED'}, {**base, 'function': 'stage_boot'},
                   {**base, 'line': base['line']+1}, {**base, 'line': True}]
        for key, values in [('size', [True, -1, 768*1024**2+1, float('nan'), 'PRIVATE']), ('mode', [True, -1, 0o1000]),
                            ('uid', [True, -1, 2**32]), ('gid', [True, -1, 2**32]), ('sha256', ['A'*64, 'a'*63, 'PRIVATE']),
                            ('type', ['PRIVATE', True, [], {}])]:
            for value in values:
                invalid.append({**base, 'moduleMismatch': {'relativePath': 'modules.dep', 'differences': {key: {'signed': None, 'actual': value}}}})
        invalid += [{**base, 'moduleMismatch': value} for value in
                    [{'relativePath': '/PRIVATE', 'differences': {}}, {**base['moduleMismatch'], 'target': '/PRIVATE'},
                     {'relativePath': 'modules.dep', 'differences': {}}, {'relativePath': 'modules.dep', 'differences': {'target': {'signed': None, 'actual': '/PRIVATE'}}},
                     {'relativePath': 'modules.dep', 'differences': {'size': {'signed': 1, 'actual': 1}}},
                     {'relativePath': 'modules.dep', 'differences': {'size': {'signed': 1}}},
                     {'relativePath': 'modules.dep', 'differences': {'size': {'signed': 1, 'actual': 2, 'private': '/PRIVATE'}}}]]
        for record in invalid:
            with self.subTest(record=record): self.assertIsNone(self.lab.native_diagnostic_summary(record))

    def helper_observer_namespace(self, *, after_wall=2003.0):
        namespace = self.metadata_native_namespace(); calls = []
        usages = [types.SimpleNamespace(ru_utime=10.0, ru_stime=2.0), types.SimpleNamespace(ru_utime=11.0, ru_stime=2.5)]
        resource_calls = []
        def usage(who): resource_calls.append(who); return usages.pop(0)
        monotonic, wall = [100.0, 103.0], [2000.0, after_wall]
        namespace['resource'] = types.SimpleNamespace(RUSAGE_SELF='self-only', getrusage=usage)
        namespace['time'] = types.SimpleNamespace(monotonic=lambda: monotonic.pop(0), time=lambda: wall.pop(0))
        output = io.StringIO()
        frame = types.SimpleNamespace(f_code=types.SimpleNamespace(co_name='signed_planning_cache', co_filename=module.__file__), f_lineno=1471)
        namespace['sys'] = types.SimpleNamespace(_getframe=lambda _: frame, stderr=output)
        def original(*args): calls.append(args); return result
        result = object(); namespace['original_kernel_cache_replica'] = original
        return namespace, calls, resource_calls, result, output

    def test_native_cache_helper_observer_is_single_passthrough_and_self_cpu_only(self):
        namespace, calls, resource_calls, result, output = self.helper_observer_namespace()
        archive, native, value = object(), object(), {'expiresAt': 2_059_000, 'PRIVATE': 'never publish'}
        before = dict(value)
        self.assertIs(namespace['diagnose_kernel_cache_replica'](archive, native, value), result)
        self.assertEqual(len(calls), 1); self.assertIs(calls[0][0], archive); self.assertIs(calls[0][1], native); self.assertIs(calls[0][2], value)
        self.assertEqual(resource_calls, ['self-only', 'self-only']); self.assertEqual(value, before)
        row = json.loads(output.getvalue().removeprefix('E04_NATIVE_HELPER_TRACE '))
        self.assertEqual(row, {'helper': 'kernel_cache_replica', 'outcome': 'returned', 'elapsedMs': 3000, 'selfCpuMs': 1500,
            'requestExpiresAtMs': 2_059_000, 'requestBeforeRemainingMs': 59000, 'requestAfterRemainingMs': 56000,
            'callerFunction': 'signed_planning_cache', 'callerLine': 1471})
        self.assertEqual(self.lab.native_diagnostic_summary(row), row); self.assertNotIn('PRIVATE', output.getvalue())

    def test_native_cache_helper_failure_retains_expiry_and_original_exception(self):
        namespace, calls, resource_calls, _, output = self.helper_observer_namespace(after_wall=2060.0)
        namespace['sys'] = sys
        error = ValueError('HARDENING_REQUEST_EXPIRED'); value = {'expiresAt': 2_059_000}
        def original_fail(reason): self.assertEqual(reason, error.args[0]); raise error
        namespace['original_fail'] = original_fail
        class Location:
            name = 'linux-virt.apk'
            def __truediv__(self, name): return self
            def mkdir(self, **kwargs): pass
            def iterdir(self): return iter(())
        location = Location()
        def original(*args): calls.append(args); return module.kernel_cache_replica(*args)
        namespace['original_kernel_cache_replica'] = original
        with patch.object(module, 'ROOT', location), patch.object(module, 'protected', return_value=None), \
                patch.object(module, 'file_proof', return_value={'sha256': 'a'*64}), \
                patch.object(module, 'journal_present', return_value=False), patch.object(module, 'copy_checked', return_value=None), \
                patch.object(module.os, 'replace', side_effect=AssertionError('expired request cannot publish')) as publish, \
                patch.object(module, 'fail', namespace['diagnose_kernel_refusal']), contextlib.redirect_stderr(output), \
                self.assertRaises(ValueError) as caught:
            namespace['diagnose_kernel_cache_replica'](object(), location, value)
        self.assertIs(caught.exception, error); self.assertEqual(len(calls), 1); self.assertEqual(value, {'expiresAt': 2_059_000})
        publish.assert_not_called(); self.assertEqual(resource_calls, ['self-only', 'self-only'])
        lines = output.getvalue().splitlines(); product = json.loads(lines[0].removeprefix('E04_NATIVE_PRODUCT_FAILURE '))
        helper = json.loads(lines[1].removeprefix('E04_NATIVE_HELPER_TRACE '))
        self.assertEqual(product['function'], 'current_request'); self.assertEqual(product['callerFunction'], 'kernel_cache_replica')
        replica = next(node for node in ast.parse(source.read_bytes()).body if isinstance(node, ast.FunctionDef) and node.name == 'kernel_cache_replica')
        request_call, = [node for node in ast.walk(replica) if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == 'current_request']
        self.assertEqual(product['callerLine'], request_call.lineno); self.assertEqual(helper['outcome'], 'raised'); self.assertEqual(helper['requestAfterRemainingMs'], -1000)
        self.assertEqual(self.lab.native_diagnostic_summary(product), product); self.assertEqual(self.lab.native_diagnostic_summary(helper), helper)

    def test_native_cache_helper_diagnostic_unavailable_does_not_replace_result_or_error(self):
        for failure in ['before-usage', 'after-usage', 'before-monotonic', 'after-monotonic', 'before-wall', 'after-wall', 'json', 'write', 'flush']:
            for raises in [False, True]:
                namespace, calls, _, result, output = self.helper_observer_namespace()
                error = ValueError('HARDENING_REQUEST_EXPIRED'); value = {'expiresAt': 2_059_000}
                def original(*args):
                    calls.append(args)
                    if raises: raise error
                    return result
                namespace['original_kernel_cache_replica'] = original
                def diagnostic_error(*args, **kwargs): raise OSError('PRIVATE_OBSERVER_FAILURE')
                if failure.endswith('usage') or failure.endswith('monotonic') or failure.endswith('wall'):
                    attribute = 'getrusage' if failure.endswith('usage') else 'monotonic' if failure.endswith('monotonic') else 'time'
                    host = namespace['resource'] if failure.endswith('usage') else namespace['time']; saved = getattr(host, attribute)
                    count = [0]
                    def observed(*args):
                        count[0] += 1
                        if count[0] == (1 if failure.startswith('before') else 2): diagnostic_error()
                        return saved(*args)
                    setattr(host, attribute, observed)
                elif failure == 'json': namespace['json'] = types.SimpleNamespace(dumps=diagnostic_error)
                elif failure == 'write': output.write = diagnostic_error
                elif failure == 'flush': output.flush = diagnostic_error
                with self.subTest(failure=failure, raises=raises):
                    if raises:
                        with self.assertRaises(ValueError) as caught: namespace['diagnose_kernel_cache_replica'](object(), object(), value)
                        self.assertIs(caught.exception, error)
                    else: self.assertIs(namespace['diagnose_kernel_cache_replica'](object(), object(), value), result)
                    self.assertEqual(len(calls), 1); self.assertEqual(value, {'expiresAt': 2_059_000}); self.assertNotIn('PRIVATE', output.getvalue())
                    if failure.startswith('before'):
                        self.assertEqual(json.loads(output.getvalue().removeprefix('E04_NATIVE_HELPER_TRACE ')),
                                         {'helper': 'kernel_cache_replica', 'outcome': 'returned' if not raises else 'raised', 'metricsUnavailable': True})
        source = Path(__file__).with_name('test-host-kernel-boot-native.sh').read_text().split("<<'PY'\n", 1)[1].rsplit('\nPY', 1)[0]
        install, = [item for item in ast.parse(source).body if isinstance(item, ast.If) and
                    any(isinstance(node, ast.Name) and node.id == 'diagnose_kernel_cache_replica' for node in ast.walk(item))]
        self.assertEqual(ast.unparse(install.test), "os.uname().machine == 'aarch64'")

    def test_public_helper_summary_is_strict_and_keeps_first_latest_caps(self):
        _, _, _, _, output = self.helper_observer_namespace()
        base = {'helper': 'kernel_cache_replica', 'outcome': 'returned', 'elapsedMs': 3000, 'selfCpuMs': 1500,
                'requestExpiresAtMs': 2_059_000, 'requestBeforeRemainingMs': 59000, 'requestAfterRemainingMs': 56000}
        for record in [base, {**base, 'outcome': 'raised'}, {**base, 'callerFunction': 'signed_planning_cache', 'callerLine': 1471},
                       {'helper': 'kernel_cache_replica', 'outcome': 'raised', 'metricsUnavailable': True}]:
            self.assertEqual(self.lab.native_diagnostic_summary(record), record)
        invalid = [{**base, 'helper': 'PRIVATE'}, {**base, 'outcome': 'PRIVATE'}, {**base, 'outcome': []},
                   {**base, 'outcome': {}}, {**base, 'outcome': True}, {**base, 'childCpuMs': 1},
                   {**base, 'callerFunction': 'signed_planning_cache'}, {**base, 'callerLine': 1},
                   {**base, 'callerFunction': '/PRIVATE', 'callerLine': 1}, {**base, 'metricsUnavailable': True},
                   {'helper': 'kernel_cache_replica', 'outcome': 'raised', 'metricsUnavailable': False}]
        for key, lower, upper in [('elapsedMs', 0, 900000), ('selfCpuMs', 0, 900000), ('requestExpiresAtMs', 1, 2**53-1),
                                  ('requestBeforeRemainingMs', -900000, 60000), ('requestAfterRemainingMs', -900000, 60000)]:
            invalid += [{**base, key: value} for value in [True, float('nan'), 'PRIVATE', lower-1, upper+1]]
        for record in invalid:
            with self.subTest(record=record): self.assertIsNone(self.lab.native_diagnostic_summary(record))
        raw = b''.join(b'E04_NATIVE_HELPER_TRACE ' + json.dumps({**base, 'elapsedMs': index}).encode() + b'\n' for index in range(13))
        with tempfile.TemporaryDirectory(prefix='native-helper-cap-') as directory:
            path = Path(directory)/'private.log'; path.write_bytes(raw)
            self.assertEqual([row['elapsedMs'] for row in self.lab.native_diagnostic_summaries(path, first=True)], list(range(12)))
            self.assertEqual([row['elapsedMs'] for row in self.lab.native_diagnostic_summaries(path)], list(range(1, 13)))
            for status, phase in [(1, 'prepare-activation'), (0, 'pre-rollback')]:
                public = io.StringIO()
                with path.open('ab') as log, patch.object(self.lab.subprocess, 'run', return_value=types.SimpleNamespace(returncode=status)), \
                        contextlib.redirect_stdout(public):
                    lab = types.SimpleNamespace(dir=Path(directory), log=log, ssh=['PRIVATE_SSH'], arch='aarch64', accel='tcg', software_sha=False, branch='3.24')
                    if status:
                        with self.assertRaisesRegex(ValueError, 'prepare-activation failed'): self.lab.Lab.phase(lab, phase)
                    else: self.lab.Lab.phase(lab, phase)
                self.assertEqual(public.getvalue().count('E04_NATIVE_HELPER_SUMMARY '), 12)
                self.assertNotIn('E04_NATIVE_COMMAND_SUMMARY ', public.getvalue()); self.assertNotIn('PRIVATE', public.getvalue())
            self.assertEqual(path.read_bytes(), raw)
            with patch.object(self.lab.os, 'fstat', return_value=types.SimpleNamespace(st_size=32*1024**2+1)):
                self.assertEqual(self.lab.native_diagnostic_summaries(path), [])

    def test_canonical_multicall_failure_retains_checked_two_stream_proofs_without_private_output(self):
        errors = b"kmod: unrecognized option '-a'\nPRIVATE_ERROR_AND_PATH\n"
        record = {**self.diagnostic(b'PRIVATE_STDOUT'), 'program': 'kmod', 'arguments': ['-a', '/private/DO_NOT_EMIT'],
                  'exit': 1, 'stderrBytes': len(errors), 'stderrPrefix': errors.decode(),
                  'stderrSha256': hashlib.sha256(errors).hexdigest(), 'stderrBase64': base64.b64encode(errors).decode(),
                  'callerFunction': 'stage_original', 'callerLine': 1844, 'productReason': 'HARDENING_KERNEL_PREPARE_FAILED',
                  'productLine': 317}
        public = self.lab.native_diagnostic_summary(record)
        self.assertEqual(public['program'], 'kmod'); self.assertEqual(public['exit'], 1)
        self.assertEqual(public['stderrSha256'], hashlib.sha256(errors).hexdigest())
        self.assertEqual(public['callerLine'], 1844); self.assertEqual(public['productLine'], 317)
        self.assertNotIn('PRIVATE', json.dumps(public)); self.assertNotIn('Base64', json.dumps(public))
        for change in [{'stderrSha256': '0' * 64}, {'stderrBytes': len(errors) + 1}, {'stderrBase64': 'invalid!'},
                       {'productLine': True}, {'callerFunction': '/private/DO_NOT_EMIT'}, {'productReason': 'PRIVATE'}]:
            self.assertIsNone(self.lab.native_diagnostic_summary({**record, **change}))


def base_request():
    return {'action': 'inspect', 'nodeId': str(uuid.uuid4()), 'requestId': str(uuid.uuid4()), 'identityHash': 'a' * 64,
            'bootId': str(uuid.uuid4()), 'prepareHash': module.ZERO, 'recipe': module.RECIPE, 'architecture': 'x86_64',
            'expiresAt': int(module.time.time() * 1000) + 59000, 'customers': [], 'expectedPlanHash': None}


def apparmor_request(value):
    return {**{key: field for key, field in value.items() if key != 'expectedPlanHash'},
            'action': 'prepare', 'recipe': 'alpine-apparmor-grub-v1', 'prepareHash': None,
            'requestId': str(uuid.uuid4()), 'bootId': str(uuid.uuid4()),
            'customers': [{'name': 'sold-customer', 'uuid': str(uuid.uuid4()), 'attempt': str(uuid.uuid4()),
                          'state': 'running', 'autostart': 'true'}]}


def apk3_package_names(args, installed, action):
    # APK 3.0.6 fix_main and upgrade_main both call foreach_matching_name.
    # Its no-wildcard branch looks up each full argv string as a package name;
    # it does not parse a dependency/version atom before selecting packages.
    names = [arg for arg in args[args.index(action) + 1:] if not arg.startswith('-')]
    if not names or any(name not in installed for name in names):
        raise ValueError('HARDENING_KERNEL_PREPARE_FAILED')
    return names


# Exact successful APK3 info stdout and its separate corrupt-cache warnings.
# Captured from the disposable Alpine fixture; contains only public package data.
APK3_CAPTURED_INFO_STDOUT = b"""alpine-base-3.24.3-r0
alpine-baselayout-3.7.2-r1
alpine-baselayout-data-3.7.2-r1
alpine-conf-3.22.0-r0
alpine-keys-2.6-r0
alpine-release-3.24.3-r0
apk-tools-3.0.8-r0
blkid-2.42.3-r1
bridge-1.5-r5
busybox-1.37.0-r31
busybox-binsh-1.37.0-r31
busybox-mdev-openrc-1.37.0-r31
busybox-openrc-1.37.0-r31
busybox-suid-1.37.0-r31
ca-certificates-bundle-20261020-r0
chrony-4.8-r7
chrony-common-4.8-r7
chrony-openrc-4.8-r7
cloud-init-26.1-r3
cloud-init-datasource-akamai-26.1-r3
cloud-init-datasource-akamai-pyc-26.1-r3
cloud-init-datasource-aliyun-26.1-r3
cloud-init-datasource-aliyun-pyc-26.1-r3
cloud-init-datasource-altcloud-26.1-r3
cloud-init-datasource-altcloud-pyc-26.1-r3
cloud-init-datasource-azure-26.1-r3
cloud-init-datasource-azure-pyc-26.1-r3
cloud-init-datasource-bigstep-26.1-r3
cloud-init-datasource-bigstep-pyc-26.1-r3
cloud-init-datasource-cloudcix-26.1-r3
cloud-init-datasource-cloudcix-pyc-26.1-r3
cloud-init-datasource-cloudsigma-26.1-r3
cloud-init-datasource-cloudsigma-pyc-26.1-r3
cloud-init-datasource-cloudstack-26.1-r3
cloud-init-datasource-cloudstack-pyc-26.1-r3
cloud-init-datasource-configdrive-26.1-r3
cloud-init-datasource-configdrive-pyc-26.1-r3
cloud-init-datasource-digitalocean-26.1-r3
cloud-init-datasource-digitalocean-pyc-26.1-r3
cloud-init-datasource-ec2-26.1-r3
cloud-init-datasource-ec2-pyc-26.1-r3
cloud-init-datasource-exoscale-26.1-r3
cloud-init-datasource-exoscale-pyc-26.1-r3
cloud-init-datasource-gce-26.1-r3
cloud-init-datasource-gce-pyc-26.1-r3
cloud-init-datasource-hetzner-26.1-r3
cloud-init-datasource-hetzner-pyc-26.1-r3
cloud-init-datasource-ibmcloud-26.1-r3
cloud-init-datasource-ibmcloud-pyc-26.1-r3
cloud-init-datasource-lxd-26.1-r3
cloud-init-datasource-lxd-pyc-26.1-r3
cloud-init-datasource-maas-26.1-r3
cloud-init-datasource-maas-pyc-26.1-r3
cloud-init-datasource-nocloud-26.1-r3
cloud-init-datasource-nocloud-pyc-26.1-r3
cloud-init-datasource-nwcs-26.1-r3
cloud-init-datasource-nwcs-pyc-26.1-r3
cloud-init-datasource-opennebula-26.1-r3
cloud-init-datasource-opennebula-pyc-26.1-r3
cloud-init-datasource-openstack-26.1-r3
cloud-init-datasource-openstack-pyc-26.1-r3
cloud-init-datasource-oracle-26.1-r3
cloud-init-datasource-oracle-pyc-26.1-r3
cloud-init-datasource-ovf-26.1-r3
cloud-init-datasource-ovf-pyc-26.1-r3
cloud-init-datasource-rbx-26.1-r3
cloud-init-datasource-rbx-pyc-26.1-r3
cloud-init-datasource-scaleway-26.1-r3
cloud-init-datasource-scaleway-pyc-26.1-r3
cloud-init-datasource-smartos-26.1-r3
cloud-init-datasource-smartos-pyc-26.1-r3
cloud-init-datasource-upcloud-26.1-r3
cloud-init-datasource-upcloud-pyc-26.1-r3
cloud-init-datasource-vmware-26.1-r3
cloud-init-datasource-vmware-pyc-26.1-r3
cloud-init-datasource-vultr-26.1-r3
cloud-init-datasource-vultr-pyc-26.1-r3
cloud-init-datasource-wsl-26.1-r3
cloud-init-datasource-wsl-pyc-26.1-r3
cloud-init-datasources-26.1-r3
cloud-init-openrc-26.1-r3
cloud-init-pyc-26.1-r3
cloud-utils-growpart-0.33-r1
cryptsetup-libs-2.8.6-r0
device-mapper-libs-2.03.35-r3
dhcpcd-10.5.2-r1
dhcpcd-openrc-10.5.2-r1
doas-6.8.2-r8
dosfstools-4.2-r2
e2fsprogs-1.47.4-r0
e2fsprogs-extra-1.47.4-r0
e2fsprogs-libs-1.47.4-r0
gdbm-1.26-r0
ifupdown-ng-0.13.0-r0
ifupdown-ng-iproute2-0.13.0-r0
iproute2-minimal-7.0.0-r0
json-c-0.18-r1
kmod-34.2-r1
kmod-libs-34.2-r1
lddtree-1.27-r0
libapk-3.0.8-r0
libblkid-2.42.3-r1
libbsd-0.12.2-r0
libbz2-1.0.8-r6
libcap2-2.78-r0
libcom_err-1.47.4-r0
libcrypto3-3.5.9-r0
libeconf-0.8.3-r0
libedit-20260508.3.1-r1
libelf-0.195-r0
libexpat-2.9.0-r0
libfdisk-2.42.3-r1
libffi-3.5.2-r1
libgcc-15.2.0-r5
libmd-1.2.0-r0
libmnl-1.0.5-r2
libmount-2.42.3-r1
libncursesw-6.6_p20260516-r0
libnvme-1.16.2-r0
libnvmemi-1.16.2-r0
libpanelw-6.6_p20260516-r0
libseccomp-2.6.1-r0
libsmartcols-2.42.3-r1
libssl3-3.5.9-r0
libstdc++-15.2.0-r5
libuuid-2.42.3-r1
limine-bios-12.9.4-r0
limine-bios-updater-12.9.4-r0
limine-efi-updater-12.9.4-r0
limine-efi-x86_64-12.9.4-r0
limine-tool-12.9.4-r0
linux-pam-1.7.1-r2
linux-virt-6.18.58-r0
mdev-conf-4.10-r0
mkinitfs-3.14.1-r0
mount-2.42.3-r1
mpdecimal-4.0.1-r0
musl-1.2.6-r3
musl-utils-1.2.6-r3
ncurses-terminfo-base-6.6_p20260516-r0
nvme-cli-2.16-r1
openrc-0.63.2-r0
openrc-user-0.63.2-r0
openssh-10.3_p1-r1
openssh-client-common-10.3_p1-r1
openssh-client-default-10.3_p1-r1
openssh-keygen-10.3_p1-r1
openssh-server-10.3_p1-r1
openssh-server-common-10.3_p1-r1
openssh-server-common-openrc-10.3_p1-r1
openssh-server-pam-10.3_p1-r1
openssh-sftp-server-10.3_p1-r1
partx-2.42.3-r1
popt-1.19-r4
py3-attrs-26.1.0-r0
py3-attrs-pyc-26.1.0-r0
py3-certifi-2026.2.25-r1
py3-certifi-pyc-2026.2.25-r1
py3-charset-normalizer-3.4.9-r0
py3-charset-normalizer-pyc-3.4.9-r0
py3-configobj-5.0.9-r2
py3-configobj-pyc-5.0.9-r2
py3-idna-3.16-r0
py3-idna-pyc-3.16-r0
py3-jinja2-3.1.6-r1
py3-jinja2-pyc-3.1.6-r1
py3-jsonpatch-1.33-r5
py3-jsonpatch-pyc-1.33-r5
py3-jsonpointer-3.1.1-r0
py3-jsonpointer-pyc-3.1.1-r0
py3-jsonschema-4.26.0-r0
py3-jsonschema-pyc-4.26.0-r0
py3-jsonschema-specifications-2025.9.1-r2
py3-jsonschema-specifications-pyc-2025.9.1-r2
py3-markupsafe-3.0.3-r1
py3-markupsafe-pyc-3.0.3-r1
py3-referencing-0.37.0-r1
py3-referencing-pyc-0.37.0-r1
py3-requests-2.33.1-r0
py3-requests-pyc-2.33.1-r0
py3-rpds-py-0.30.0-r2
py3-rpds-py-pyc-0.30.0-r2
py3-typing-extensions-4.15.0-r1
py3-typing-extensions-pyc-4.15.0-r1
py3-urllib3-2.7.0-r0
py3-urllib3-pyc-2.7.0-r0
py3-yaml-6.0.3-r2
py3-yaml-pyc-6.0.3-r2
pyc-3.14.8-r0
python3-3.14.8-r0
python3-pyc-3.14.8-r0
python3-pycache-pyc0-3.14.8-r0
readline-8.3.3-r1
scanelf-1.3.9-r1
sfdisk-2.42.3-r1
sgdisk-1.0.10-r1
shadow-4.18.0-r1
skalibs-libs-2.15.0.0-r0
sqlite-libs-3.53.4-r0
ssl_client-1.37.0-r31
tzdata-2026e-r0
utmps-libs-0.1.3.3-r0
xz-libs-5.8.4-r0
yaml-0.2.5-r2
zlib-1.3.2-r1
zstd-libs-1.5.7-r2
"""
APK3_CAPTURED_INFO_STDERR = b"""WARNING: opening from cache https://dl-cdn.alpinelinux.org/alpine/v3.24/main/x86_64/APKINDEX.tar.gz: unexpected end of file
WARNING: opening from cache https://dl-cdn.alpinelinux.org/alpine/v3.24/community/x86_64/APKINDEX.tar.gz: unexpected end of file
"""


class KernelPlanTests(unittest.TestCase):
    def test_verified_kernel_tool_command_keeps_canonical_proofs_and_adds_only_fixed_applets(self):
        proof = {'sha256': 'a' * 64, 'size': 100, 'mode': 0o755, 'uid': 0, 'gid': 0}
        for name, provider, applet in [('depmod', 'depmod', None), ('depmod', 'kmod', 'depmod'),
                                       ('depmod', 'busybox', 'depmod'), ('reboot', 'reboot', None),
                                       ('reboot', 'busybox', 'reboot')]:
            with self.subTest(name=name, provider=provider):
                tools = {name: {'path': '/sbin/' + provider, 'proof': proof},
                         'mkinitfs': {'path': '/sbin/mkinitfs', 'proof': proof}}
                before = copy.deepcopy(tools)
                with patch.object(module, 'trusted_program', side_effect=lambda key: tools[key]) as lookup:
                    self.assertEqual(module.kernel_tool_command({'tools': tools}, name),
                                     ['/sbin/' + provider, applet] if applet else ['/sbin/' + provider])
                self.assertEqual({call.args[0] for call in lookup.call_args_list}, set(tools))
                self.assertEqual(tools, before)

    def test_kernel_tool_command_refuses_unknown_provider_or_any_changed_baseline_proof(self):
        proof = {'sha256': 'a' * 64, 'size': 100, 'mode': 0o755, 'uid': 0, 'gid': 0}
        for name, provider in [('depmod', 'unknown'), ('reboot', 'kmod'), ('reboot', 'unknown')]:
            tools = {name: {'path': '/sbin/' + provider, 'proof': proof}}
            with patch.object(module, 'trusted_program', side_effect=lambda key: tools[key]), \
                    self.assertRaisesRegex(ValueError, '^HARDENING_KERNEL_UNTRUSTED_PATH$'):
                module.kernel_tool_command({'tools': tools}, name)
        tools = {'depmod': {'path': '/sbin/kmod', 'proof': proof}, 'reboot': {'path': '/bin/busybox', 'proof': proof}}
        for key in tools:
            for field, value in [('path', '/sbin/other'), ('proof', {**proof, 'sha256': 'b' * 64})]:
                changed = copy.deepcopy(tools); changed[key][field] = value
                with patch.object(module, 'trusted_program', side_effect=lambda name: changed[name]), \
                        self.assertRaisesRegex(ValueError, '^HARDENING_KERNEL_SOURCE_CHANGED$'):
                    module.kernel_tool_command({'tools': tools}, 'depmod')

    def kernel_index_fixture(self, body, *, suffix='.tar.gz'):
        stack = ExitStack()
        root = Path(stack.enter_context(tempfile.TemporaryDirectory(prefix='kernel-index-parser-'))).resolve()
        index = root / ('APKINDEX.mock' + suffix)
        index.write_bytes(body)
        def proof(path, **unused):
            path = Path(path)
            self.assertTrue(path.is_relative_to(root))
            data = path.read_bytes()
            return {'sha256': module.digest(data), 'size': len(data), 'mode': 0o600, 'uid': 0, 'gid': 0}
        stack.enter_context(patch.object(module, 'file_proof', side_effect=proof))
        stack.enter_context(patch.object(module.os, 'O_NOFOLLOW', getattr(os, 'O_NOFOLLOW', 0), create=True))
        return stack, index, proof

    def test_signed_index_locator_uses_the_native_hash_name_and_exact_size(self):
        for flavor in ('linux-virt', 'linux-lts'):
            for architecture in ('x86_64', 'aarch64'):
                with self.subTest(flavor=flavor, architecture=architecture):
                    stack, index, _ = self.kernel_index_fixture(mock_apkindex(
                        mock_apkindex_record(flavor, architecture=architecture, size=44_615_895)))
                    with stack:
                        self.assertEqual(module.kernel_cache_locator([index], flavor, '6.12.118-r0', architecture),
                            (flavor + '-6.12.118-r0.d09fb3a0.apk', 44_615_895))

    def test_kernel_index_locator_rejects_duplicate_identity_fields_and_records(self):
        record = mock_apkindex_record()
        for body in [record + 'P:linux-virt\n', record + 'V:6.13.1-r0\n', record + 'A:aarch64\n',
                     record + 'C:Q1unknown\n', record + 'S:99\n', record + '\n' + record]:
            with self.subTest(body=body):
                stack, index, _ = self.kernel_index_fixture(mock_apkindex(body))
                with stack, self.assertRaisesRegex(ValueError, '^HARDENING_KERNEL_PACKAGE_PLAN_CHANGED$'):
                    module.kernel_cache_locator([index], 'linux-virt', '6.12.118-r0', 'x86_64')
        stack, index, _ = self.kernel_index_fixture(mock_apkindex(record))
        with stack, self.assertRaisesRegex(ValueError, '^HARDENING_KERNEL_PACKAGE_PLAN_CHANGED$'):
            module.kernel_cache_locator([index, index], 'linux-virt', '6.12.118-r0', 'x86_64')

    def test_kernel_index_locator_rejects_unknown_checksums_sizes_and_wrong_identity(self):
        record = mock_apkindex_record()
        checksum = next(line for line in record.splitlines() if line.startswith('C:'))
        for delta in ['C:Q2' + checksum[4:], 'C:Q1bad!', 'C:Q1' + base64.b64encode(b'x' * 19).decode(),
                      'C:Q1' + base64.b64encode(b'x' * 21).decode(), 'S:0', 'S:01', 'S:-1',
                      'S:268435457', 'S:9999999999']:
            body = record.replace(checksum if delta.startswith('C:') else 'S:17', delta)
            with self.subTest(delta=delta):
                stack, index, _ = self.kernel_index_fixture(mock_apkindex(body))
                with stack, self.assertRaisesRegex(ValueError, '^HARDENING_KERNEL_PACKAGE_FORMAT_UNSUPPORTED$'):
                    module.kernel_cache_locator([index], 'linux-virt', '6.12.118-r0', 'x86_64')
        for flavor, version, architecture in [('linux-lts', '6.12.118-r0', 'x86_64'),
                ('linux-virt', '6.12.119-r0', 'x86_64'), ('linux-virt', '6.12.118-r0', 'aarch64')]:
            stack, index, _ = self.kernel_index_fixture(mock_apkindex(record))
            with stack, self.assertRaisesRegex(ValueError, '^HARDENING_KERNEL_PACKAGE_PLAN_CHANGED$'):
                module.kernel_cache_locator([index], flavor, version, architecture)

    def test_kernel_index_locator_rejects_unknown_formats_members_and_source_changes(self):
        for data, code in [(b'ADB fixture', 'HARDENING_KERNEL_PACKAGE_FORMAT_UNSUPPORTED'),
                (mock_apkindex(mock_apkindex_record(), extra=[('unknown', b'no')]), 'HARDENING_KERNEL_CACHE_UNKNOWN'),
                (mock_apkindex(mock_apkindex_record(), signed=False), 'HARDENING_KERNEL_CACHE_CHANGED'),
                (mock_apkindex(b'\xff'), 'HARDENING_KERNEL_PACKAGE_FORMAT_UNSUPPORTED')]:
            stack, index, _ = self.kernel_index_fixture(data)
            with stack, self.assertRaisesRegex(ValueError, '^' + code + '$'):
                module.kernel_cache_locator([index], 'linux-virt', '6.12.118-r0', 'x86_64')
        stack, index, proof = self.kernel_index_fixture(mock_apkindex(mock_apkindex_record()))
        with stack, patch.object(module, 'file_proof', side_effect=[proof(index), {**proof(index), 'sha256': '0' * 64}]), \
                self.assertRaisesRegex(ValueError, '^HARDENING_KERNEL_CACHE_CHANGED$'):
            module.kernel_cache_locator([index], 'linux-virt', '6.12.118-r0', 'x86_64')

    def test_kernel_cache_space_accounts_for_both_transaction_copies_and_atomic_scratch(self):
        size, indexes, margin = 44_615_895, 528_746, 64 * 1024 * 1024
        self.assertEqual(module.kernel_cache_space(size, indexes), margin + 5 * size + 2 * indexes)
        self.assertEqual(module.kernel_cache_space(size, indexes, True, False), margin + 4 * size + 2 * indexes)
        self.assertEqual(module.kernel_cache_space(size, indexes, True, True), margin + 3 * size + 2 * indexes)

    def test_kernel_index_member_count_and_expanded_size_are_bounded(self):
        for data in [mock_apkindex(mock_apkindex_record(), extra=[('DESCRIPTION', b'') for _ in range(63)]),
                     mock_apkindex(mock_apkindex_record() + 'x' * (16 * 1024 * 1024))]:
            stack, index, _ = self.kernel_index_fixture(data)
            with stack, self.assertRaisesRegex(ValueError, '^HARDENING_KERNEL_CACHE_UNKNOWN$'):
                module.kernel_cache_locator([index], 'linux-virt', '6.12.118-r0', 'x86_64')

    def test_inventory_timeout_rechecks_tool_and_retries_once_with_original_request(self):
        request = base_request()
        calls = []
        tools = [{'path': '/first/apk'}, {'path': '/second/apk'}]

        def command(args, timeout, value, *, stdout_only):
            self.assertIs(stdout_only, True)
            calls.append((args, timeout, value))
            if len(calls) == 1:
                raise ValueError('HARDENING_KERNEL_STEP_TIMEOUT')
            return b'linux-virt-6.18.58-r0\nbaselayout-3.7.0-r0\n'

        with patch.object(module, 'trusted_program', side_effect=tools) as lookup, \
                patch.object(module, 'command', side_effect=command), \
                patch.object(module, 'current_request', wraps=module.current_request) as expiry:
            self.assertEqual(module.installed_packages(request), {'linux-virt': '6.18.58-r0', 'baselayout': '3.7.0-r0'})
        self.assertEqual([(args, timeout) for args, timeout, _ in calls],
                         [(['/first/apk', 'info', '-v'], 8), (['/second/apk', 'info', '-v'], 20)])
        self.assertTrue(all(value is request for _, _, value in calls))
        self.assertEqual(lookup.call_count, 2)
        expiry.assert_called_once_with(request)

    def test_inventory_second_timeout_stops_without_third_attempt(self):
        with patch.object(module, 'trusted_program', return_value={'path': '/trusted/apk'}) as lookup, \
                patch.object(module, 'command', side_effect=ValueError('HARDENING_KERNEL_STEP_TIMEOUT')) as command:
            with self.assertRaisesRegex(ValueError, '^HARDENING_KERNEL_STEP_TIMEOUT$'):
                module.installed_packages()
        self.assertEqual(lookup.call_count, 2)
        self.assertEqual([call.kwargs['timeout'] for call in command.call_args_list], [8, 20])

    def test_inventory_non_timeout_and_cleanup_failures_never_retry(self):
        for code in ('HARDENING_KERNEL_PREPARE_FAILED', 'HARDENING_KERNEL_CHILD_PENDING',
                     'HARDENING_REQUEST_EXPIRED', 'HARDENING_KERNEL_UNTRUSTED_PATH'):
            with self.subTest(code=code), \
                    patch.object(module, 'trusted_program', return_value={'path': '/trusted/apk'}) as lookup, \
                    patch.object(module, 'command', side_effect=ValueError(code)) as command:
                with self.assertRaisesRegex(ValueError, '^' + code + '$'):
                    module.installed_packages()
            self.assertEqual(command.call_count, 1)
            self.assertEqual(lookup.call_count, 1)

    def test_inventory_expired_original_request_prevents_second_tool_and_command(self):
        request = base_request()
        request['expiresAt'] = 1
        with patch.object(module, 'trusted_program', return_value={'path': '/trusted/apk'}) as lookup, \
                patch.object(module, 'command', side_effect=ValueError('HARDENING_KERNEL_STEP_TIMEOUT')) as command:
            with self.assertRaisesRegex(ValueError, '^HARDENING_REQUEST_EXPIRED$'):
                module.installed_packages(request)
        self.assertEqual(command.call_count, 1)
        self.assertEqual(lookup.call_count, 1)
        self.assertEqual(request['expiresAt'], 1)

    def test_inventory_retry_still_requires_complete_unique_package_rows(self):
        for output in (b'', b'linux-virt-6.18.58-r0\nlinux-virt-6.18.58-r0\n',
                       b'linux-virt-6.18.58-r0\nwarning: unknown row\n', b'\xff'):
            with self.subTest(output=output), \
                    patch.object(module, 'trusted_program', return_value={'path': '/trusted/apk'}), \
                    patch.object(module, 'command', side_effect=[ValueError('HARDENING_KERNEL_STEP_TIMEOUT'), output]) as command:
                with self.assertRaises((ValueError, UnicodeDecodeError)):
                    module.installed_packages()
            self.assertEqual(command.call_count, 2)

    def test_inventory_retry_rejects_a_newly_untrusted_tool_before_another_process(self):
        with patch.object(module, 'trusted_program', side_effect=[{'path': '/first/apk'}, ValueError('HARDENING_KERNEL_UNTRUSTED_PATH')]) as lookup, \
                patch.object(module, 'command', side_effect=ValueError('HARDENING_KERNEL_STEP_TIMEOUT')) as command:
            with self.assertRaisesRegex(ValueError, '^HARDENING_KERNEL_UNTRUSTED_PATH$'):
                module.installed_packages()
        self.assertEqual(command.call_count, 1)
        self.assertEqual(lookup.call_count, 2)

    def test_strict_json_rejects_duplicate_keys_at_every_depth_and_nonfinite_numbers(self):
        value = {'one': [{'two': {'hash': 'a' * 64}}]}
        self.assertEqual(module.strict_json(module.encoded(value)), value)
        for data in [b'{"version":1,"version":1}', b'{"identity":{"nodeId":"same","nodeId":"same"}}',
                     b'{"proofs":[{"mode":384,"mode":384}]}', b'{"size":NaN}', b'{"size":Infinity}',
                     b'{"size":-Infinity}']:
            with self.subTest(data=data), self.assertRaises(ValueError):
                module.strict_json(data)

    def test_request_exact_fields_types_and_empty_customer_inventory(self):
        value = base_request()
        self.assertEqual(module.request(value), value)
        for delta in [{'customers': [{}]}, {'expectedPlanHash': 'b' * 64}, {'prepareHash': None}, {'recipe': 'alpine-apparmor-grub-v1'},
                      {'action': ['inspect']}, {'architecture': ['x86_64']}, {'expiresAt': True}, {'expiresAt': 0},
                      {'expiresAt': value['expiresAt'] + 60000}, {'packages': ['linux-virt']}, {'path': '/boot/vmlinuz-virt'}]:
            with self.subTest(delta=delta), self.assertRaises((ValueError, TypeError)):
                module.request({**value, **delta})
        for action in ['prepare', 'status', 'reboot', 'verify', 'rollback']:
            self.assertEqual(module.request({**value, 'action': action, 'expectedPlanHash': 'b' * 64})['action'], action)

    def test_kernel_release_revision_and_same_series(self):
        self.assertEqual(module.version_release('6.12.118-r0', 'linux-virt'), '6.12.118-0-virt')
        self.assertEqual(module.release_version('6.12.118-12-lts', 'linux-lts'), '6.12.118-r12')
        for before, after, allowed in [('6.12.9-r0', '6.12.10-r0', True), ('6.12.118-r9', '6.12.118-r10', True),
                                      ('6.12.118-r0', '6.13.1-r0', False), ('6.12.118-r0', '6.12.118-r0', False),
                                      ('6.12.118-r0', '6.12.100-r9', False), ('6.12.118-r0', '6.12.118-r00', False)]:
            self.assertEqual(module.same_series(before, after), allowed)
        with self.assertRaises(ValueError):
            module.release_version('6.12.118-0-virt', 'linux-lts')

    def test_only_original_kernel_upgrade_and_exact_reinstall(self):
        before = {'linux-virt': '6.12.100-r0', 'incus': '6.20-r0'}
        good = '(1/1) Upgrading linux-virt (6.12.100-r0 -> 6.12.118-r0)\nOK: 210 MiB in 30 packages\n'
        self.assertEqual(module.installation_changes(good, before, 'linux-virt'), '6.12.118-r0')
        for output in [good + 'Installing new-package (1.0-r0)\n', good.replace('6.12.118', '6.13.1'),
                       good + 'Upgrading incus (6.20-r0 -> 6.21-r0)\n', good * 2,
                       'Reinstalling linux-virt (6.12.100-r0)\n', 'Removing linux-virt (6.12.100-r0)\n']:
            with self.assertRaises(ValueError):
                module.installation_changes(output, before, 'linux-virt')
        installed = {**before, 'linux-virt': '6.12.118-r0'}
        self.assertEqual(module.installation_changes('Reinstalling linux-virt (6.12.118-r0)', installed, 'linux-virt', '6.12.118-r0', True), '6.12.118-r0')
        for output in ['Reinstalling incus (6.20-r0)', 'Reinstalling linux-virt (6.12.100-r0)',
                       'Reinstalling linux-virt (6.12.118-r0)\nReinstalling incus (6.20-r0)']:
            with self.assertRaises(ValueError):
                module.installation_changes(output, installed, 'linux-virt', '6.12.118-r0', True)

    def test_apk3_upgrade_and_reinstall_use_bare_name_but_exact_original_cached_version(self):
        for flavor in ('linux-virt', 'linux-lts'):
            before, expected = '6.12.100-r0', '6.12.118-r0'
            installed = {flavor: expected, 'incus': '6.20-r0'}
            transaction = {'plan': {'flavor': flavor, 'candidateVersion': expected}}
            calls = []
            def command(args, **unused):
                calls.append(args)
                self.assertIn('--no-network', args)
                self.assertIn('--simulate', args)
                self.assertEqual(args.count('--no-scripts'), 1)
                self.assertEqual(args.count('--no-commit-hooks'), 1)
                action = 'fix' if 'fix' in args else 'upgrade'
                self.assertEqual(apk3_package_names(args, installed, action), [flavor])
                if 'fix' in args:
                    return ('Reinstalling ' + flavor + ' (' + installed[flavor] + ')\n').encode()
                return ('Upgrading ' + flavor + ' (' + before + ' -> ' + expected + ')\n').encode()
            with patch.object(module, 'package_base', return_value=['/sbin/apk']), \
                    patch.object(module, 'command', side_effect=command):
                # The real APK name lookup rejects the former argument even
                # though that exact version is installed and in the old cache.
                for action in ('fix', 'upgrade'):
                    with self.assertRaisesRegex(ValueError, 'PREPARE_FAILED'):
                        apk3_package_names(['apk', action, flavor + '=' + expected], installed, action)
                module.simulate_original(transaction, Path('fixture-cache'), base_request(), installed, reinstall=True)
                module.simulate_original(transaction, Path('fixture-cache'), base_request(), {**installed, flavor: before})
            self.assertEqual(calls[0][-1], flavor)
            self.assertEqual(calls[1][-1], flavor)
            for reinstall in (False, True):
                prefix = 'Reinstalling ' + flavor + ' (' if reinstall else 'Upgrading ' + flavor + ' (' + before + ' -> '
                current = installed if reinstall else {**installed, flavor: before}
                for output in [(prefix + '6.12.119-r0)\n').encode(), (prefix + '6.13.1-r0)\n').encode(),
                               (prefix + expected + ')\nReinstalling incus (6.20-r0)\n').encode(),
                               (prefix + expected + ')\nInstalling hidden (1-r0)\n').encode()]:
                    with self.subTest(flavor=flavor, reinstall=reinstall, output=output), \
                            patch.object(module, 'package_base', return_value=['/sbin/apk']), \
                            patch.object(module, 'command', return_value=output), self.assertRaises(ValueError):
                        module.simulate_original(transaction, Path('fixture-cache'), base_request(), current, reinstall=reinstall)

    def test_grub_and_extlinux_keep_root_console_security_arguments(self):
        args = ['root=UUID=original', 'console=ttyS0', 'apparmor=1', 'security=apparmor', 'lsm=landlock,apparmor,bpf']
        grub = ('menuentry stable {\n linux /boot/vmlinuz-virt ' + ' '.join(args) + '\n initrd /boot/initramfs-virt\n}\n').encode()
        extlinux = ('LABEL stable\n KERNEL /boot/vmlinuz-virt\n INITRD /boot/initramfs-virt\n APPEND ' + ' '.join(args) + '\n').encode()
        self.assertEqual(module.linux_arguments(grub, 'grub', 'linux-virt'), args)
        self.assertEqual(module.linux_arguments(extlinux, 'extlinux', 'linux-virt'), args)
        for data, loader in [(grub + grub, 'grub'), (grub.replace(b'vmlinuz-virt', b'vmlinuz-lts'), 'grub'),
                             (grub.replace(b'root=UUID=original', b'root=UUID=original root=UUID=second'), 'grub'),
                             (extlinux + b'LABEL second\n', 'extlinux'), (extlinux.replace(b'initramfs-virt', b'initramfs-other'), 'extlinux')]:
            with self.assertRaises(ValueError):
                module.linux_arguments(data, loader, 'linux-virt')

    def test_partial_package_commit_only_before_or_expected(self):
        transaction = {'installed': {'linux-virt': '6.12.100-r0', 'incus': '6.20-r0'},
                       'expectedInstalled': {'linux-virt': '6.12.118-r0', 'incus': '6.20-r0'}}
        module.validate_partial_inventory(transaction, transaction['installed'])
        module.validate_partial_inventory(transaction, transaction['expectedInstalled'])
        for value in [{'linux-virt': '6.12.110-r0', 'incus': '6.20-r0'}, {'linux-virt': '6.12.118-r0'},
                      {**transaction['expectedInstalled'], 'incus': '6.21-r0'}, {**transaction['expectedInstalled'], 'unknown': '1.0-r0'}]:
            with self.assertRaises(ValueError):
                module.validate_partial_inventory(transaction, value)

    def test_current_signed_policy_distinguishes_world_constraint_from_up_to_date(self):
        policy = 'linux-virt policy:\n  6.12.100-r0:\n    /lib/apk/db/installed\n  6.12.118-r0:\n    https://dl-cdn.alpinelinux.org/alpine/v3.22/main\n'
        self.assertEqual(module.signed_policy_candidate(policy, 'linux-virt', '3.22', 'x86_64', '6.12.100-r0'), '6.12.118-r0')
        for data in [policy.replace('6.12.118', '6.13.1'), policy.replace('dl-cdn.alpinelinux.org', 'untrusted.example'),
                     policy.replace('v3.22', 'edge'), policy + 'Installing hidden (1.0-r0)\n']:
            with self.assertRaises(ValueError):
                module.signed_policy_candidate(data, 'linux-virt', '3.22', 'x86_64', '6.12.100-r0')

    def signed_kernel_cache_fixture(self, flavor, *, selected=None, cached=False, unreadable=False, unsupported=False,
                                    native_cached=False, verify_payload=True):
        before, expected = '6.12.100-r0', '6.12.118-r0'
        value = base_request()
        with tempfile.TemporaryDirectory(prefix='kernel-exact-download-') as name:
            root = Path(name).resolve()
            directory = root / 'transaction'
            (directory / 'cache').mkdir(parents=True)
            shared = root / ('kernel-planning-cache-3.22-' + flavor + '-x86_64')
            shared.mkdir(mode=0o700)
            archive = shared / (flavor + '-' + expected + '.apk')
            native = shared / (flavor + '-' + expected + '.d09fb3a0.apk')
            if cached or unreadable:
                archive.write_bytes(b'original signed-package fixture; no native signature claim')
            if native_cached:
                native.write_bytes(archive.read_bytes())
            original_archive = archive.read_bytes() if archive.is_file() else None
            calls, copies, spaces, payload_calls = [], [], [], []
            package_size = len(original_archive if original_archive is not None else b'candidate fixture')
            policy = (flavor + ' policy:\n  ' + before + ':\n    /lib/apk/db/installed\n  ' + expected +
                      ':\n    https://dl-cdn.alpinelinux.org/alpine/v3.22/main\n').encode()
            def command(args, **unused):
                calls.append(args)
                # APK3 exposes script/commit-hook flags only to applets whose
                # optgroup_commit is set. Exercise the real package_base below
                # so global flags cannot make metadata/download calls fail.
                if args[-1] == 'update' or 'policy' in args or 'fetch' in args:
                    self.assertNotIn('--no-scripts', args)
                    self.assertNotIn('--no-commit-hooks', args)
                elif 'upgrade' in args or 'fix' in args:
                    self.assertEqual(args.count('--no-scripts'), 1)
                    self.assertEqual(args.count('--no-commit-hooks'), 1)
                if args[-1] == 'update':
                    (shared / 'APKINDEX.abc.tar.gz').write_bytes(mock_apkindex(
                        mock_apkindex_record(flavor, size=package_size)))
                    return b''
                if 'policy' in args:
                    return policy
                if '--simulate' in args:
                    return ('Upgrading ' + flavor + ' (' + before + ' -> ' + expected + ')\n').encode()
                if 'fetch' in args:
                    # Model the independently observed APK 3 MATCH_EXACT name
                    # lookup. A recursive fetch would escape the single-kernel
                    # cache policy; this fixture grants neither alternative.
                    if args[-1] != flavor or '--recursive' in args:
                        raise ValueError('HARDENING_KERNEL_PREPARE_FAILED')
                    chosen = selected or expected
                    (shared / (flavor + '-' + chosen + '.apk')).write_bytes(b'candidate fixture')
                    return b''
                if '--no-network' in args and 'verify' in args:
                    self.assertEqual(args[-1], str(archive))
                    return b''
                self.fail('no package installation or other command belongs to signed planning')
            def proof(path, **unused):
                path = Path(path)
                self.assertTrue(path.is_relative_to(root))
                body = path.read_bytes()
                return {'sha256': module.digest(body), 'size': len(body), 'mode': 0o600, 'uid': 0, 'gid': 0}
            def copy(source, destination, wanted):
                self.assertEqual(proof(source), wanted)
                destination = Path(destination)
                stage = root / ('kernel-cache-copy-' + proof(archive)['sha256'])
                self.assertTrue(destination.is_relative_to(directory / 'cache') or destination == stage / native.name)
                copies.append(destination)
                Path(destination).write_bytes(Path(source).read_bytes())
            real_lstat = Path.lstat
            def lstat(path, *args, **kwargs):
                if unreadable and path == archive:
                    raise PermissionError('fixture cache IO denied')
                return real_lstat(path, *args, **kwargs)
            def payload(*args):
                payload_calls.append(args)
                if unsupported:
                    raise ValueError('HARDENING_KERNEL_PACKAGE_FORMAT_UNSUPPORTED')
                return {'fixture': True}
            with ExitStack() as stack:
                for key, replacement in [('ROOT', root), ('protected', lambda path, **unused: Path(path)),
                    ('private_cache_permissions', lambda *_: None), ('trusted_program', lambda *_: {'path': '/sbin/apk'}),
                    ('command', command), ('file_proof', proof), ('copy_checked', copy), ('kernel_payload', payload),
                    ('resources', lambda *args: spaces.append(args)), ('sync_directory', lambda *_: None)]:
                    stack.enter_context(patch.object(module, key, replacement))
                stack.enter_context(patch.object(module.os, 'O_NOFOLLOW', getattr(os, 'O_NOFOLLOW', 0), create=True))
                stack.enter_context(patch.object(Path, 'lstat', lstat))
                options = {} if verify_payload is True else {'verify_payload': verify_payload}
                expected_error = ValueError if unreadable or selected and selected != expected or unsupported and verify_payload else None
                if expected_error:
                    with self.assertRaises(expected_error) as rejected:
                        module.signed_planning_cache(value, directory, '3.22', flavor, {flavor: before},
                            module.package_base(directory), **options)
                    self.assertEqual(str(rejected.exception), 'HARDENING_KERNEL_OTHER_JOURNAL_UNKNOWN' if unreadable else
                        'HARDENING_KERNEL_PACKAGE_FORMAT_UNSUPPORTED' if unsupported else 'HARDENING_KERNEL_PACKAGE_PLAN_CHANGED')
                else:
                    self.assertEqual(module.signed_planning_cache(value, directory, '3.22', flavor, {flavor: before},
                        module.package_base(directory), **options), expected)
                    self.assertEqual({path.name for path in (directory / 'cache').iterdir()},
                        {'APKINDEX.abc.tar.gz', archive.name, native.name})
                    self.assertEqual(native.read_bytes(), archive.read_bytes())
                    self.assertEqual((directory / 'cache' / native.name).read_bytes(), archive.read_bytes())
                    self.assertEqual(len([path for path in copies if path.parent.name.startswith('kernel-cache-copy-')]),
                                     0 if native_cached else 1)
                    index_bytes = (shared / 'APKINDEX.abc.tar.gz').stat().st_size
                    self.assertEqual(spaces[-1], (module.kernel_cache_space(package_size, index_bytes, True, native_cached),
                                                 16 * 1024 * 1024))
                    self.assertEqual(len(payload_calls), int(verify_payload))
                    if not cached:
                        self.assertEqual(spaces[0], (module.kernel_cache_space(package_size, index_bytes), 16 * 1024 * 1024))
            fetches = [args for args in calls if 'fetch' in args]
            self.assertEqual(len(fetches), 0 if cached or unreadable else 1)
            if original_archive is not None:
                self.assertEqual(archive.read_bytes(), original_archive, 'valid or unreadable original cache remains evidence')

    def test_apk3_download_only_fixed_kernel_name_then_exact_signed_candidate(self):
        for flavor in ('linux-virt', 'linux-lts'):
            for selected in (None, '6.12.119-r0', '6.13.1-r0'):
                with self.subTest(flavor=flavor, selected=selected):
                    self.signed_kernel_cache_fixture(flavor, selected=selected)

    def test_original_signed_kernel_cache_is_reused_and_unsupported_format_not_redownloaded(self):
        for unsupported in (False, True):
            with self.subTest(unsupported=unsupported):
                self.signed_kernel_cache_fixture('linux-virt', cached=True, unsupported=unsupported)

    def test_unreadable_original_kernel_cache_never_becomes_download_authority(self):
        self.signed_kernel_cache_fixture('linux-virt', unreadable=True)

    def test_valid_native_kernel_cache_replica_is_reused_without_another_shared_copy(self):
        self.signed_kernel_cache_fixture('linux-virt', cached=True, native_cached=True)

    def test_deferred_cold_and_cached_planning_keep_signature_size_and_copy_guards(self):
        for cached in (False, True):
            with self.subTest(cached=cached):
                self.signed_kernel_cache_fixture('linux-virt', cached=cached, unsupported=True, verify_payload=False)
                self.signed_kernel_cache_fixture('linux-virt', cached=cached, unsupported=True)
        self.signed_kernel_cache_fixture('linux-virt', selected='6.12.119-r0', verify_payload=False)

    def test_deferred_payload_policy_refuses_non_boolean_before_any_command_or_cache(self):
        for policy in (None, 0, 1, 'false', [], {}):
            with self.subTest(policy=policy), patch.object(module, 'command', side_effect=AssertionError('invalid policy cannot execute')) as command, \
                    self.assertRaisesRegex(ValueError, '^HARDENING_KERNEL_PACKAGE_PLAN_CHANGED$'):
                module.signed_planning_cache(base_request(), Path('/must-not-create'), '3.22', 'linux-virt', {}, [], verify_payload=policy)
            command.assert_not_called()

    def deferred_transaction_control(self, refusal=None):
        steps = []; value = {**base_request(), 'action': 'prepare', 'expectedPlanHash': 'a'*64}; original_expiry = value['expiresAt']
        before = {'linux-virt': '6.12.100-r0'}; candidate = '6.12.118-r0'
        package = b'synthetic package bytes; no native signature trust is claimed'
        payload_proof = {'sha256': 'a'*64, 'size': 17, 'mode': 0o644, 'uid': 0, 'gid': 0}
        cache_proofs = {'linux-virt-'+candidate+'.apk': {'sha256': module.digest(package), 'size': len(package), 'mode': 0o600, 'uid': 0, 'gid': 0},
                        'APKINDEX.abc.tar.gz': {'sha256': module.digest(b'synthetic index'), 'size': 15, 'mode': 0o600, 'uid': 0, 'gid': 0}}
        payload_result = {'/lib/modules/6.12.118-0-virt/modules.alias': payload_proof}
        error = ValueError('HARDENING_KERNEL_PREPARE_FAILED' if refusal == 'signature' else 'HARDENING_KERNEL_PACKAGE_FORMAT_UNSUPPORTED')
        with tempfile.TemporaryDirectory(prefix='kernel-deferred-transaction-') as name, ExitStack() as stack:
            directory = Path(name)/'transaction'; archive = directory/'cache'/('linux-virt-'+candidate+'.apk')
            def planning(actual, target, branch, flavor, inventory, base, **options):
                self.assertIs(actual, value); self.assertIs(options.pop('verify_payload'), False)
                self.assertEqual(set(options), {'receipts'}); self.assertEqual(set(options['receipts']), {''})
                self.assertEqual((target, branch, flavor, inventory), (directory, '3.22', 'linux-virt', before))
                archive.write_bytes(package); (target/'cache'/'APKINDEX.abc.tar.gz').write_bytes(b'synthetic index')
                options['receipts'].update({name: (proof, (1, 3, stat.S_IFREG|0o600, 0, 0, 1, proof['size'], 1, 1)) for name, proof in cache_proofs.items()})
                steps.append('planning-copied'); return candidate
            def verify(args, **options):
                self.assertEqual(args, ['/sbin/apk', '--no-network', 'verify', str(archive)])
                self.assertEqual(options, {'timeout': 8, 'value': value}); steps.append('transaction-signature')
                if refusal == 'signature': raise error
                return b''
            def parse(path, flavor, version):
                self.assertEqual((path, flavor, version), (archive, 'linux-virt', candidate))
                self.assertEqual(path.read_bytes(), package); steps.append('transaction-payload')
                if refusal == 'payload': raise error
                return payload_result
            def readonly_file(path, **kwargs):
                if Path(path).as_posix() == '/etc/alpine-release': return b'3.22.0\n'
                if Path(path).as_posix() == '/etc/apk/repositories': return b'https://dl-cdn.alpinelinux.org/alpine/v3.22/main\n'
                self.fail('unexpected planning read')
            replacements = {'read': readonly_file, 'package_context': lambda: {},
                'installed_packages': lambda *args: dict(before), 'boot_baseline': lambda *args: {'bootloader': 'grub'},
                'atomic': lambda *args: None, 'package_base': lambda *args: ['/sbin/apk'], 'signed_planning_cache': planning,
                'private_cache_permissions': lambda *args, **kwargs: None, 'trusted_program': lambda *args: {'path': '/sbin/apk'},
                'cache_stat': lambda *args: (1, 2, stat.S_IFDIR | 0o700, 0, 0, 2, 0, 1, 1),
                'command': verify, 'kernel_payload': parse, 'cache_manifest': lambda *args: dict(cache_proofs),
                'expected_dtb_tree': lambda *args: None, 'simulate_original': lambda *args, **kwargs: steps.append('simulate'),
                'save_journal': lambda *args: self.fail('planning cannot persist a maintenance journal')}
            for key, replacement in replacements.items(): stack.enter_context(patch.object(module, key, replacement))
            stack.enter_context(patch.object(module.os, 'uname', return_value=types.SimpleNamespace(release='6.12.100-0-virt', machine='x86_64'), create=True))
            stack.enter_context(patch.object(module.subprocess, 'Popen', side_effect=AssertionError('planning cannot install or launch services')))
            if refusal:
                with self.assertRaises(ValueError) as caught: module.source_transaction(value, directory)
                self.assertIs(caught.exception, error)
            else:
                plan, transaction = module.source_transaction(value, directory)
                self.assertEqual(plan['status'], 'available'); self.assertIs(transaction['payload'], payload_result)
        self.assertEqual(value['expiresAt'], original_expiry)
        return steps

    def test_transaction_copy_has_one_complete_parse_after_native_verify_and_two_original_simulations(self):
        self.assertEqual(self.deferred_transaction_control(), ['planning-copied', 'transaction-signature', 'transaction-payload', 'simulate', 'simulate'])

    def test_invalid_transaction_signature_or_payload_refuses_before_simulation_or_journal(self):
        self.assertEqual(self.deferred_transaction_control('signature'), ['planning-copied', 'transaction-signature'])
        self.assertEqual(self.deferred_transaction_control('payload'), ['planning-copied', 'transaction-signature', 'transaction-payload'])

    def test_openrc_service_uses_the_installed_daemon_or_legacy_name(self):
        for names, aliases, expected in [
                ({'incusd'}, {}, 'incusd'), ({'incus'}, {}, 'incus'),
                ({'incusd'}, {'incus': 'incusd'}, 'incusd'),
                ({'incus'}, {'incusd': '/etc/init.d/incus'}, 'incus'),
                (set(), {}, None), ({'incus', 'incusd'}, {}, None),
                (set(), {'incus': 'incusd'}, None),
                ({'incus'}, {'incusd': '/other/incus'}, None)]:
            with self.subTest(names=names, aliases=aliases):
                def status(path):
                    if path.name in aliases:
                        return types.SimpleNamespace(st_uid=0, st_mode=stat.S_IFLNK | 0o777)
                    if path.name in names:
                        return types.SimpleNamespace(st_uid=0, st_mode=stat.S_IFREG | 0o755)
                    raise FileNotFoundError()
                def protected(path, directory=False):
                    if directory:
                        self.assertEqual(path, Path('/etc/init.d'))
                        return
                    info = status(path)
                    self.assertTrue(stat.S_ISREG(info.st_mode))
                    return info
                with patch.object(Path, 'lstat', status), patch.object(module, 'protected', protected), \
                        patch.object(os, 'readlink', side_effect=lambda path: aliases[path.name]):
                    if expected is None:
                        with self.assertRaisesRegex(ValueError, 'INCUS_IDENTITY_UNKNOWN'):
                            module.incus_openrc_service()
                    else:
                        self.assertEqual(module.incus_openrc_service(), expected)

    def test_local_peer_requires_the_live_installed_executable_identity(self):
        actual = types.SimpleNamespace(st_dev=2, st_ino=19)
        different = types.SimpleNamespace(st_dev=2, st_ino=23)
        for pid, installed, peer, valid in [(48, actual, actual, True), (1, actual, actual, False),
                (48, actual, different, False), (48, different, actual, False), (48, actual, None, False)]:
            with self.subTest(pid=pid, installed=installed, peer=peer):
                with patch.object(Path, 'lstat', return_value=installed), \
                        patch.object(os, 'stat', return_value=peer, side_effect=FileNotFoundError() if peer is None else None) as lookup:
                    if valid:
                        module.verify_incus_peer(pid, actual)
                        lookup.assert_called_once_with('/proc/48/exe')
                    else:
                        with self.assertRaisesRegex(ValueError, 'INCUS_IDENTITY_UNKNOWN'):
                            module.verify_incus_peer(pid, actual)

    def test_runtime_check_uses_selected_openrc_service_and_refuses_its_failure(self):
        state = {'transaction': {'baseline': {'tools': {'rc-service': {'path': '/sbin/rc-service'}}}}}
        value = base_request()
        binary = types.SimpleNamespace(st_mode=stat.S_IFREG | 0o755)
        for name in ('incusd', 'incus'):
            with self.subTest(name=name), patch.object(module, 'incus_openrc_service', return_value=name), \
                    patch.object(module, 'protected', return_value=binary) as trusted, \
                    patch.object(module, 'empty_remote') as check_empty, \
                    patch.object(module, 'command', side_effect=ValueError('service failed')) as run:
                with self.assertRaisesRegex(ValueError, 'service failed'):
                    module.runtime_services(state, value)
                trusted.assert_called_once_with(Path('/usr/sbin/incusd'))
                check_empty.assert_called_once_with(value, binary)
                run.assert_called_once_with(['/sbin/rc-service', name, 'status'], timeout=8, value=value)

    def test_all_project_instances_and_operations_are_required(self):
        for inventory, operations, allowed in [([], {}, True), ([{'name': 'stopped', 'status': 'Stopped'}], {}, False),
                                               ([], {'pending': [{'status': 'Pending', 'project': 'other'}]}, False),
                                               ([], {'success': [{'status': 'Success'}]}, True), ([], {'pending': 'unknown'}, False),
                                               ([], {'pending': [{'status': ['Success']}]}, False),
                                               ([], {'pending': [{'status': {'phase': 'Success'}}]}, False)]:
            calls = []
            def local(path, *_):
                calls.append(path)
                return inventory if '/instances?' in path else operations
            with patch.object(module, 'local_incus', side_effect=local):
                if allowed:
                    module.empty_remote()
                else:
                    with self.assertRaises(ValueError):
                        module.empty_remote()
            self.assertEqual(calls[0], '/1.0/instances?recursion=1&all-projects=true')
            if len(calls) > 1:
                self.assertEqual(calls[1], '/1.0/operations?recursion=1&all-projects=true')

    def test_payload_is_streamed_and_rejects_unreviewed_paths(self):
        def tar(entries):
            stream = io.BytesIO()
            with tarfile.open(fileobj=stream, mode='w') as archive:
                for name, data in entries:
                    info = tarfile.TarInfo(name)
                    info.mode = 0o755 if data is None else 0o644
                    info.uid = info.gid = 0
                    if data is None:
                        info.type = tarfile.DIRTYPE
                        archive.addfile(info)
                    else:
                        info.size = len(data)
                        archive.addfile(info, io.BytesIO(data))
            return gzip.compress(stream.getvalue())
        # These are synthetic parsing fixtures, not valid signed packages.
        control = b'pkgname = linux-virt\npkgver = 6.12.118-r0\narch = x86_64\n'
        cases = [(control, [], True), (control, [('../outside', b'x')], False), (control, [('etc/passwd', b'x')], False),
                 (control, [('boot', None), ('lib', None), ('lib/modules', None), ('lib/modules/6.12.118-0-virt', None),
                            ('lib/modules/6.12.118-0-virt/kernel', None)], True),
                 (control, [('etc/unreviewed-kernel-path', None)], False),
                 (control, [('lib/modules/6.12.119-0-virt/kernel', None)], False),
                 (control, [('boot/vmlinuz-virt', b'duplicate kernel')], False),
                 (control, [('lib/modules/6.12.118-0-virt/kernel/test.ko', b'duplicate module')], False)]
        cases += [(control + duplicate, [], False) for duplicate in [b'pkgname = other-kernel\n', b'pkgver = 6.12.119-r0\n',
                                                                    b'arch = aarch64\n', b' pkgname=other-kernel\n']]
        for control_data, extra, accepted in cases:
            data = tar([('.SIGN.RSA.test.pub', b'fixture-only')]) + tar([('.PKGINFO', control_data)]) + tar([
                ('boot/vmlinuz-virt', b'candidate'), ('lib/modules/6.12.118-0-virt/kernel/test.ko', b'module'), *extra])
            with tempfile.TemporaryDirectory() as directory:
                path = Path(directory) / 'linux-virt-6.12.118-r0.apk'
                path.write_bytes(data)
                def proof(file, **_):
                    body = Path(file).read_bytes()
                    return {'sha256': hashlib.sha256(body).hexdigest(), 'size': len(body), 'mode': 0o600, 'uid': 0, 'gid': 0}
                with patch.object(module, 'file_proof', side_effect=proof), patch.object(module.os, 'O_NOFOLLOW', getattr(os, 'O_NOFOLLOW', 0), create=True), \
                        patch.object(module.os, 'uname', return_value=types.SimpleNamespace(machine='x86_64'), create=True):
                    if accepted:
                        payload = module.kernel_payload(path, 'linux-virt', '6.12.118-r0')
                        self.assertEqual(payload['/boot/vmlinuz-virt']['sha256'], module.digest(b'candidate'))
                    else:
                        with self.assertRaises(ValueError):
                            module.kernel_payload(path, 'linux-virt', '6.12.118-r0')


class KernelApkProofTraceTests(unittest.TestCase):
    def namespace(self, original=None):
        text=Path(__file__).with_name('test-host-kernel-boot-native.sh').read_text()
        body=text.split("<<'PY'\n",1)[1].rsplit('\nPY',1)[0]; tree=ast.parse(body)
        names={'diagnose_apk_file_proof','emit_apk_proof_trace'}
        constants={'APK_PROOF_CALLERS','APK_PROOF_METRICS','APK_PROOF_UNAVAILABLE','APK_PROOF_DROPPED'}
        selected=[node for node in tree.body if isinstance(node,ast.FunctionDef) and node.name in names or
                  isinstance(node,ast.Assign) and any(isinstance(target,ast.Name) and target.id in constants for target in node.targets)]
        ticks={'wall':0,'cpu':0}
        def wall(): ticks['wall']+=9000000; return ticks['wall']
        def cpu(): ticks['cpu']+=4000000; return ticks['cpu']
        ns={'module':module,'Path':Path,'sys':sys,'re':re,'json':json,
            'time':types.SimpleNamespace(monotonic_ns=wall,process_time_ns=cpu),
            'original_file_proof':original or (lambda *args,**kwargs:{'size':42,'secret':'DO_NOT_EMIT'})}
        exec(compile(ast.Module(body=selected,type_ignores=[]),'apk-proof-diagnostics','exec'),ns)
        return ns

    def caller(self,ns,name='copy_checked',line=1,path=None):
        context={'file_proof':ns['diagnose_apk_file_proof'],'path':path or module.ROOT/'kernel-planning-cache-3.24-linux-virt-x86_64'/'linux-virt-6.18.65-r0.apk'}
        exec(compile('\n'*(line-1)+'def '+name+'():\n    return file_proof(path,private=True)\n',module.__file__,'exec'),context)
        return context[name]

    def emitted(self,ns):
        stream=io.StringIO()
        with contextlib.redirect_stderr(stream): ns['emit_apk_proof_trace']()
        raw=stream.getvalue(); self.assertLessEqual(len(raw.encode()),8192)
        self.assertTrue(raw.startswith('E04_NATIVE_APK_PROOF_TRACE '))
        self.assertNotIn('DO_NOT_EMIT',raw); self.assertNotIn(str(module.ROOT),raw)
        return json.loads(raw.split(' ',1)[1])

    def test_same_caller_aggregates_only_sizes_and_clocks_without_changing_return_object(self):
        result={'size':42,'secret':'DO_NOT_EMIT'}; forwarded=[]
        def original(*args,**kwargs): forwarded.append((args,kwargs)); return result
        ns=self.namespace(original); call=self.caller(ns)
        self.assertIs(call(),result); self.assertIs(call(),result)
        row,=self.emitted(ns)['apkProofs']
        self.assertEqual(row,{'callerFunction':'copy_checked','callerLine':2,'successCalls':2,'errorCalls':0,
                              'returnedBytes':84,'elapsedMs':18,'selfCpuMs':8})
        self.assertEqual(len(forwarded),2); self.assertEqual(forwarded[0][1],{'private':True})

    def test_original_exception_identity_is_preserved_and_partial_size_is_not_invented(self):
        error=ValueError('DO_NOT_EMIT')
        def original(*args,**kwargs): raise error
        ns=self.namespace(original)
        with self.assertRaises(ValueError) as caught: self.caller(ns)()
        self.assertIs(caught.exception,error); row,=self.emitted(ns)['apkProofs']
        self.assertEqual((row['successCalls'],row['errorCalls'],row['returnedBytes']),(0,1,0))

    def test_unknown_caller_outside_root_or_traversal_is_not_recorded(self):
        for name,path in [('unknown',None),('copy_checked',Path('/outside/linux-virt-6.18.65-r0.apk')),
                          ('copy_checked',module.ROOT/'..'/'linux-virt-6.18.65-r0.apk'),('copy_checked',module.ROOT/'plain-file')]:
            with self.subTest(name=name,path=path):
                ns=self.namespace(); self.assertEqual(self.caller(ns,name,path=path)()['size'],42)
                self.assertEqual(self.emitted(ns)['apkProofs'],[])

    def test_sampler_or_output_failure_does_not_replace_original_return_or_exception(self):
        for failure in (OSError('DO_NOT_EMIT'),SystemExit(91)):
            for original_error in (None,ValueError('DO_NOT_EMIT')):
                with self.subTest(failure=type(failure).__name__,error=bool(original_error)):
                    result={'size':42}
                    def original(*args,**kwargs):
                        if original_error: raise original_error
                        return result
                    ns=self.namespace(original)
                    def clock(): raise failure
                    ns['time'].monotonic_ns=clock
                    if original_error:
                        with self.assertRaises(ValueError) as caught: self.caller(ns)()
                        self.assertIs(caught.exception,original_error)
                    else: self.assertIs(self.caller(ns)(),result)
                    self.assertTrue(self.emitted(ns)['metricsUnavailable'])
                    ns['json']=types.SimpleNamespace(dumps=lambda *args,**kwargs:clock())
                    ns['emit_apk_proof_trace']()

    def test_diagnostic_group_cap_preserves_calls_and_marks_missing_groups(self):
        ns=self.namespace()
        for line in range(1,41): self.assertEqual(self.caller(ns,line=line)()['size'],42)
        record=self.emitted(ns); self.assertEqual(len(record['apkProofs']),32); self.assertTrue(record['metricsDropped'])

    def test_public_proof_summary_rejects_paths_bad_types_unknown_callers_duplicates_and_excess(self):
        path=Path(__file__).with_name('host-kernel-lab.py'); spec=importlib.util.spec_from_file_location('apk_proof_summary_lab',path)
        lab=importlib.util.module_from_spec(spec);spec.loader.exec_module(lab)
        ns=self.namespace(); self.caller(ns)(); good=self.emitted(ns)
        self.assertEqual(lab.native_diagnostic_summary(good),good)
        row=good['apkProofs'][0]
        cases=[{**good,'path':'DO_NOT_EMIT'},{**good,'metricsUnavailable':1},{**good,'apkProofs':[row,row]},
               {**good,'apkProofs':[row]*33}]
        for changed in ({'path':'DO_NOT_EMIT'},{'callerFunction':'unknown'},{'callerFunction':[]},{'callerLine':True},
                        {'successCalls':8193},{'returnedBytes':2**43+1},{'elapsedMs':900001},{'errorCalls':-1},
                        {'successCalls':0,'errorCalls':1,'returnedBytes':42}):
            cases.append({**good,'apkProofs':[{**row,**changed}]})
        for record in cases:
            with self.subTest(keys=set(record)): self.assertIsNone(lab.native_diagnostic_summary(record))

    def test_proof_trace_is_emitted_from_original_finally_and_uses_existing_summary_cap(self):
        text=Path(__file__).with_name('test-host-kernel-boot-native.sh').read_text()
        self.assertRegex(text,r'finally:\n    emit_apk_proof_trace\(\)\n    os.close\(fd\)')
        path=Path(__file__).with_name('host-kernel-lab.py'); spec=importlib.util.spec_from_file_location('apk_proof_cap_lab',path)
        lab=importlib.util.module_from_spec(spec);spec.loader.exec_module(lab)
        ns=self.namespace(); self.caller(ns)(); record=self.emitted(ns)
        with tempfile.TemporaryDirectory(prefix='apk-proof-traces-') as name:
            output=Path(name)/'private.log'; output.write_text(('E04_NATIVE_APK_PROOF_TRACE '+json.dumps(record)+'\n')*13)
            self.assertEqual(len(lab.native_diagnostic_summaries(output)),12)

    def test_raw_proof_trace_boundary_rejects_oversized_padding_and_keeps_later_valid_record(self):
        path=Path(__file__).with_name('host-kernel-lab.py'); spec=importlib.util.spec_from_file_location('apk_proof_raw_limit_lab',path)
        lab=importlib.util.module_from_spec(spec);spec.loader.exec_module(lab)
        ns=self.namespace(); self.caller(ns)(); record=self.emitted(ns)
        raw=('E04_NATIVE_APK_PROOF_TRACE '+json.dumps(record,separators=(',',':'))).encode()
        with tempfile.TemporaryDirectory(prefix='apk-proof-raw-limit-') as name:
            output=Path(name)/'private.log'
            output.write_bytes(raw+b' '*(8192-len(raw)-1)+b'\n')
            self.assertEqual(lab.native_diagnostic_summaries(output),[record])
            output.write_bytes(raw+b' '*(8193-len(raw)-1)+b'\n'+raw+b'\n')
            self.assertEqual(lab.native_diagnostic_summaries(output),[record])


class KernelPayloadSpanDiagnosticsTests(unittest.TestCase):
    def namespace(self,original=None):
        text=Path(__file__).with_name('test-host-kernel-boot-native.sh').read_text()
        tree=ast.parse(text.split("<<'PY'\n",1)[1].rsplit('\nPY\n',1)[0])
        function=next(n for n in tree.body if isinstance(n,ast.FunctionDef) and n.name=='diagnose_kernel_payload')
        spy=types.ModuleType('payload_span_template');spy.__file__=module.__file__
        ticks={'wall':0,'cpu':0,'epoch':1000.0}
        def wall():ticks['wall']+=9000000;return ticks['wall']
        def cpu():ticks['cpu']+=4000000;return ticks['cpu']
        def epoch():ticks['epoch']+=.001;return ticks['epoch']
        ns={'module':spy,'sys':sys,'time':types.SimpleNamespace(monotonic_ns=wall,process_time_ns=cpu,time=epoch),
            'json':json,'original_kernel_payload':original or (lambda *args: {'secret':'DO_NOT_EMIT'})}
        exec(compile(ast.Module(body=[function],type_ignores=[]),'payload-span-diagnostics','exec'),ns)
        spy.__dict__.update(callback=ns['diagnose_kernel_payload'],path=Path('/private/DO_NOT_EMIT.apk'),expiry=1050000)
        exec(compile("def source_transaction():\n    value={'expiresAt':expiry,'secret':'DO_NOT_EMIT'}\n    return callback(path,'linux-virt','6.18.65-r0')\n",spy.__file__,'exec'),spy.__dict__)
        return ns,spy

    def observed(self,call):
        stream=io.StringIO()
        with contextlib.redirect_stderr(stream): result=call()
        text=stream.getvalue();self.assertLessEqual(len(text.encode()),8192)
        self.assertNotIn('DO_NOT_EMIT',text);self.assertNotIn('/private/',text)
        return result,json.loads(text.split(' ',1)[1])

    def test_fixed_payload_span_reads_only_real_template_expiry_and_preserves_return_identity(self):
        result={'secret':'DO_NOT_EMIT'};calls=[]
        def original(*args):calls.append(args);return result
        _,spy=self.namespace(original);returned,record=self.observed(spy.source_transaction)
        self.assertIs(returned,result);self.assertEqual(calls,[(spy.path,'linux-virt','6.18.65-r0')])
        self.assertEqual(record,{'helper':'kernel_payload','outcome':'returned','elapsedMs':9,'selfCpuMs':4,
            'requestExpiresAtMs':1050000,'requestBeforeRemainingMs':49999,'requestAfterRemainingMs':49998,
            'callerFunction':'source_transaction','callerLine':3})

    def test_payload_original_exception_identity_is_preserved_and_failure_span_is_bounded(self):
        error=ValueError('DO_NOT_EMIT');stream=io.StringIO()
        def original(*args):raise error
        _,spy=self.namespace(original)
        with contextlib.redirect_stderr(stream),self.assertRaises(ValueError) as caught:spy.source_transaction()
        self.assertIs(caught.exception,error);self.assertNotIn('DO_NOT_EMIT',stream.getvalue())
        record=json.loads(stream.getvalue().split(' ',1)[1]);self.assertEqual(record['outcome'],'raised')
        self.assertEqual(record['elapsedMs'],9)

    def test_unknown_caller_and_foreign_globals_cannot_supply_trusted_expiry(self):
        ns,spy=self.namespace()
        _,record=self.observed(lambda:ns['diagnose_kernel_payload'](spy.path,'linux-virt','6.18.65-r0'))
        self.assertEqual(record,{'helper':'kernel_payload','outcome':'returned','metricsUnavailable':True})
        foreign={'callback':ns['diagnose_kernel_payload'],'path':spy.path}
        exec(compile("def source_transaction():\n    value={'expiresAt':1050000}\n    return callback(path,'linux-virt','6.18.65-r0')\n",spy.__file__,'exec'),foreign)
        _,record=self.observed(foreign['source_transaction'])
        self.assertTrue(record.get('metricsUnavailable'));self.assertNotIn('requestExpiresAtMs',record)
        same_code=types.FunctionType(spy.source_transaction.__code__,{**spy.__dict__})
        _,record=self.observed(same_code);self.assertTrue(record.get('metricsUnavailable'))
        exec(compile("def other():\n    value={'expiresAt':1050000}\n    return callback(path,'linux-virt','6.18.65-r0')\n",spy.__file__,'exec'),spy.__dict__)
        _,record=self.observed(spy.other);self.assertTrue(record.get('metricsUnavailable'))
        spy.source_transaction.__code__=spy.source_transaction.__code__.replace(co_filename='/private/DO_NOT_EMIT.py')
        _,record=self.observed(spy.source_transaction);self.assertTrue(record.get('metricsUnavailable'))

    def test_payload_clock_or_emission_failure_does_not_replace_original_result_or_exception(self):
        for diagnostic_error in (OSError('DO_NOT_EMIT'),SystemExit(73)):
            for original_error in (None,ValueError('DO_NOT_EMIT')):
                for when in ('before','after'):
                    with self.subTest(diagnostic=type(diagnostic_error).__name__,original=bool(original_error),when=when):
                        result=object()
                        def failed():raise diagnostic_error
                        def original(*args):
                            if when=='after':ns['time'].monotonic_ns=failed
                            if original_error:raise original_error
                            return result
                        ns,spy=self.namespace(original)
                        if when=='before':ns['time'].monotonic_ns=failed
                        with contextlib.redirect_stderr(io.StringIO()):
                            if original_error:
                                with self.assertRaises(ValueError) as caught:spy.source_transaction()
                                self.assertIs(caught.exception,original_error)
                            else:self.assertIs(spy.source_transaction(),result)
                        ns['json']=types.SimpleNamespace(dumps=lambda *args,**kwargs:failed())
                        if original_error:
                            with self.assertRaises(ValueError) as caught:spy.source_transaction()
                            self.assertIs(caught.exception,original_error)
                        else:self.assertIs(spy.source_transaction(),result)

    def test_payload_summary_requires_exact_helper_name_fields_and_trusted_source_caller(self):
        path=Path(__file__).with_name('host-kernel-lab.py');spec=importlib.util.spec_from_file_location('payload_span_lab',path)
        lab=importlib.util.module_from_spec(spec);spec.loader.exec_module(lab)
        _,spy=self.namespace();_,record=self.observed(spy.source_transaction)
        self.assertEqual(lab.native_diagnostic_summary(record),record)
        self.assertEqual(lab.native_diagnostic_summary({'helper':'kernel_payload','outcome':'returned','metricsUnavailable':True}),
            {'helper':'kernel_payload','outcome':'returned','metricsUnavailable':True})
        for changed in ({'helper':[]},{'callerFunction':'other'},{'callerLine':True},{'path':'DO_NOT_EMIT'},{'requestAfterRemainingMs':-900001}):
            with self.subTest(changed=changed):self.assertIsNone(lab.native_diagnostic_summary({**record,**changed}))
        self.assertIsNone(lab.native_diagnostic_summary({key:value for key,value in record.items() if key!='callerFunction'}))


class KernelLabPortProbeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        path=Path(__file__).with_name('host-kernel-lab.py')
        spec=importlib.util.spec_from_file_location('kernel_port_probe_lab',path)
        cls.lab=importlib.util.module_from_spec(spec);spec.loader.exec_module(cls.lab)
        tree=ast.parse(path.read_bytes()); lab_class=next(node for node in tree.body if isinstance(node,ast.ClassDef) and node.name=='Lab')
        function=copy.deepcopy(next(node for node in lab_class.body if isinstance(node,ast.FunctionDef) and node.name=='start'))
        index=next(i for i,node in enumerate(function.body) if isinstance(node,ast.AugAssign)
                   and isinstance(node.target,ast.Attribute) and node.target.attr=='boots')
        function.body=function.body[:index]
        # Execute the exact driver's qualification/probe prefix, ending before
        # the original boot increment. VM/KVM/SSH code is never included.
        if len(function.body)!=2 or not isinstance(function.body[1],ast.With): raise AssertionError('unexpected port probe prefix')
        namespace={'require':cls.lab.require,'socket':socket}
        exec(compile(ast.fix_missing_locations(ast.Module(body=[function],type_ignores=[])),str(path),'exec'),namespace)
        cls.probe=staticmethod(namespace['start'])

    def test_probe_uses_qemu_reuseaddr_and_same_fixed_loopback_port_before_boot_increment(self):
        calls=[]
        class FakeSocket:
            def __enter__(self): return self
            def __exit__(self,*args): calls.append('closed')
            def setsockopt(self,*args): calls.append(('option',args))
            def bind(self,address): calls.append(('bind',address))
        state=types.SimpleNamespace(proc=None,port=54321,boots=17)
        with patch.object(socket,'socket',return_value=FakeSocket()): self.assertIsNone(self.probe(state))
        self.assertEqual(calls,[('option',(socket.SOL_SOCKET,socket.SO_REUSEADDR,1)),('bind',('127.0.0.1',54321)),'closed'])
        self.assertEqual(state.boots,17)

    def test_previous_owned_process_still_refuses_before_any_probe(self):
        state=types.SimpleNamespace(proc=object(),port=54321,boots=17)
        with patch.object(socket,'socket',side_effect=AssertionError('active owned VM cannot probe')) as factory, \
                self.assertRaisesRegex(ValueError,'^Previous VM still owned$'):
            self.probe(state)
        factory.assert_not_called(); self.assertEqual(state.boots,17)

    def test_unknown_os_error_propagates_original_object_and_does_not_advance_boot(self):
        error=OSError(errno.EACCES,'synthetic error; do not replace')
        class FakeSocket:
            def __enter__(self): return self
            def __exit__(self,*args): pass
            def setsockopt(self,*args): pass
            def bind(self,address): raise error
        state=types.SimpleNamespace(proc=None,port=54321,boots=17)
        with patch.object(socket,'socket',return_value=FakeSocket()), self.assertRaises(OSError) as caught:
            self.probe(state)
        self.assertIs(caught.exception,error); self.assertEqual(state.boots,17)

    @unittest.skipUnless(sys.platform=='linux','requires actual Linux TIME_WAIT semantics, no root/VM')
    def test_actual_linux_owned_timewait_refuses_original_probe_then_accepts_qemu_reuseaddr(self):
        with ExitStack() as stack:
            listener=socket.socket(); stack.callback(listener.close)
            listener.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1); listener.bind(('127.0.0.1',0)); listener.listen(1); listener.settimeout(2)
            address=listener.getsockname(); client=socket.socket(); stack.callback(client.close); client.settimeout(2); client.connect(address)
            accepted,_=listener.accept(); stack.callback(accepted.close); accepted.settimeout(2)
            accepted.shutdown(socket.SHUT_WR); self.assertEqual(client.recv(1),b'')
            client.close(); self.assertEqual(accepted.recv(1),b''); accepted.close(); listener.close()
            needle='0100007F:'+format(address[1],'04X'); deadline=time.monotonic()+2; observed=False
            while time.monotonic()<deadline:
                rows=Path('/proc/net/tcp').read_text().splitlines()[1:]
                if any(len(row.split())>3 and row.split()[1]==needle and row.split()[3]=='06' for row in rows):
                    observed=True; break
                time.sleep(.005)
            self.assertTrue(observed,'owned loopback TIME_WAIT must be actually observed')
            with socket.socket() as original, self.assertRaises(OSError) as caught: original.bind(address)
            self.assertEqual(caught.exception.errno,errno.EADDRINUSE)
            state=types.SimpleNamespace(proc=None,port=address[1],boots=17)
            self.assertIsNone(self.probe(state)); self.assertEqual(state.boots,17)

    @unittest.skipUnless(sys.platform=='linux','requires actual Linux LISTEN refusal, no root/VM')
    def test_actual_linux_live_listener_refuses_with_or_without_reuseaddr(self):
        for reuse in (0,1):
            with self.subTest(reuse=reuse), socket.socket() as listener:
                listener.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,reuse)
                listener.bind(('127.0.0.1',0)); listener.listen(1)
                state=types.SimpleNamespace(proc=None,port=listener.getsockname()[1],boots=17)
                with self.assertRaises(OSError) as caught: self.probe(state)
                self.assertEqual(caught.exception.errno,errno.EADDRINUSE); self.assertEqual(state.boots,17)

    @unittest.skipUnless(sys.platform=='linux','requires actual Linux ordinary bound conflict, no root/VM')
    def test_actual_linux_plain_active_bound_socket_still_refuses(self):
        with socket.socket() as bound:
            bound.bind(('127.0.0.1',0)); state=types.SimpleNamespace(proc=None,port=bound.getsockname()[1],boots=17)
            with self.assertRaises(OSError) as caught: self.probe(state)
            self.assertEqual(caught.exception.errno,errno.EADDRINUSE); self.assertEqual(state.boots,17)


class KernelStreamAndClockTests(unittest.TestCase):
    """Actual gzip/tar parsing and pure clock controls; no native signature claim."""
    STREAM_BUFFER_BYTES=10*1024
    def package(self, flavor='linux-virt', architecture='x86_64', extra=(), small_members=32):
        release = '6.12.118-0-'+flavor[6:]; expected = {}
        def entry(name, body=b'', **options):
            info = tarfile.TarInfo(name); info.mode=0o644; info.uid=info.gid=0; info.size=len(body)
            for key, value in options.items(): setattr(info, key, value)
            return info, body
        def tar(rows):
            output = io.BytesIO()
            with tarfile.open(fileobj=output, mode='w', format=tarfile.USTAR_FORMAT) as archive:
                for info, body in rows: archive.addfile(info, io.BytesIO(body) if info.isfile() else None)
            return gzip.compress(output.getvalue(), mtime=0)
        kernel = (bytes(range(251))*9000)+b'kernel-tail'; module_body = (bytes(range(239))*5000)+b'module-tail'
        rows = [entry('boot/vmlinuz-'+flavor[6:], kernel), entry('lib/modules/'+release+'/kernel/test.ko', module_body),
                entry('boot/config-'+release, b'CONFIG_TEST=y\n'), entry('boot/System.map-'+release, b'fixture-map\n'),
                entry('usr/share/kernel/'+flavor[6:]+'/kernel.release', (release+'\n').encode()),
                entry('lib/modules/'+release+'/vmlinuz', type=tarfile.SYMTYPE, mode=0o777, linkname='/boot/vmlinuz-'+flavor[6:])]
        rows += [entry('lib/modules/'+release+'/kernel/module'+str(i)+'.ko', bytes([i%251])*(137+(i%31)*67)) for i in range(small_members)]
        if architecture == 'aarch64':
            rows += [entry('boot/dtbs-'+flavor[6:], type=tarfile.DIRTYPE, mode=0o755),
                     entry('boot/dtbs-'+flavor[6:]+'/vendor', type=tarfile.DIRTYPE, mode=0o755),
                     entry('boot/dtbs-'+flavor[6:]+'/vendor/board.dtb', b'fixture-board')]
        for info, body in rows:
            if info.isdir(): expected['/'+info.name]={'directory':True,'mode':info.mode}
            elif info.issym(): expected['/'+info.name]=module.module_alias_metadata(flavor)
            else: expected['/'+info.name]={'sha256':hashlib.sha256(body).hexdigest(),'size':len(body),'mode':info.mode,'uid':0,'gid':0}
        rows += [entry(name, body, **options) for name, body, options in extra]
        control = ('pkgname = '+flavor+'\npkgver = 6.12.118-r0\narch = '+architecture+'\n').encode()
        return tar([entry('.SIGN.RSA.test.pub', b'synthetic parser fixture')])+tar([entry('.PKGINFO', control)])+tar(rows), expected

    def parse(self, data, flavor='linux-virt', architecture='x86_64', reference_buffer=False, changed_proof=False, buffer_override=None):
        reads=[]; proofs=[]; base_decoder=gzip.GzipFile; base_open=tarfile.open
        class Decoder(base_decoder):
            def read(self, size=-1): reads.append(size); return super().read(size)
        def opened(*args, **kwargs):
            self.assertEqual(kwargs['mode'], 'r|'); self.assertIs(kwargs['ignore_zeros'], True)
            self.assertEqual(kwargs['bufsize'], self.STREAM_BUFFER_BYTES)
            if buffer_override is not None:
                self.assertIn(buffer_override,(tarfile.RECORDSIZE,128*1024,1024*1024)); kwargs['bufsize']=buffer_override
            elif reference_buffer: kwargs['bufsize']=tarfile.RECORDSIZE
            return base_open(*args, **kwargs)
        with tempfile.TemporaryDirectory(prefix='kernel-large-stream-') as name, ExitStack() as stack:
            path=Path(name)/'fixture.apk'; path.write_bytes(data)
            def proof(file, **options):
                body=Path(file).read_bytes(); proofs.append((Path(file), options))
                return {'sha256':'0'*64 if changed_proof and len(proofs)>1 else hashlib.sha256(body).hexdigest(),
                        'size':len(body),'mode':0o600,'uid':0,'gid':0}
            stack.enter_context(patch.object(module, 'file_proof', side_effect=proof))
            stack.enter_context(patch.object(module.gzip, 'GzipFile', Decoder))
            stack.enter_context(patch.object(module.tarfile, 'open', side_effect=opened))
            stack.enter_context(patch.object(module.os, 'O_NOFOLLOW', getattr(os, 'O_NOFOLLOW', 0), create=True))
            uname=stack.enter_context(patch.object(module.os, 'uname', return_value=types.SimpleNamespace(machine=architecture), create=True))
            metadata=stack.enter_context(patch.object(module, 'kernel_metadata_paths', wraps=module.kernel_metadata_paths))
            result=module.kernel_payload(path, flavor, '6.12.118-r0')
            self.assertEqual(uname.call_count, 1); self.assertEqual(metadata.call_count, 1)
            self.assertEqual(proofs, [(path, {'private':True,'limit':256*1024*1024}), (path, {'private':True})])
            return result, reads

    def test_large_concatenated_gzip_stream_preserves_all_outputs_and_fixed_read_bound(self):
        for flavor in ('linux-virt','linux-lts'):
            for architecture in ('x86_64','aarch64'):
                with self.subTest(flavor=flavor, architecture=architecture):
                    data, expected=self.package(flavor, architecture)
                    result, reads=self.parse(data, flavor, architecture)
                    reference, small_reads=self.parse(data, flavor, architecture, reference_buffer=True)
                    self.assertEqual(result, expected); self.assertEqual(reference, expected)
                    self.assertTrue(reads); self.assertTrue(all(0<size<=self.STREAM_BUFFER_BYTES for size in reads))
                    self.assertIn(self.STREAM_BUFFER_BYTES, reads); self.assertIn(tarfile.RECORDSIZE, small_reads)

    def test_many_small_and_large_members_preserve_complete_output_for_all_three_bounded_buffers(self):
        data,expected=self.package(small_members=4096)
        for size in (tarfile.RECORDSIZE,128*1024,1024*1024):
            with self.subTest(bufsize=size):
                result,reads=self.parse(data,buffer_override=size)
                self.assertEqual(result,expected); self.assertTrue(all(0<read<=size for read in reads))

    def test_large_stream_refuses_bad_gzip_crc_truncation_and_non_gzip_format(self):
        data,_=self.package(); corrupted=bytearray(data); corrupted[-8]^=1
        for bad in (b'ADB'+data[3:], bytes(corrupted), data[:-1], data[:-8], b'\x1f\x8bnot-gzip'):
            with self.subTest(length=len(bad)), self.assertRaises((ValueError,OSError,EOFError,tarfile.TarError)):
                self.parse(bad)

    def test_large_stream_still_refuses_unknown_duplicate_and_foreign_owner_members(self):
        for extra in (('../outside',b'x',{}), ('etc/passwd',b'x',{}), ('boot/vmlinuz-virt',b'duplicate',{}),
                      ('lib/modules/6.12.118-0-virt/kernel/foreign.ko',b'x',{'uid':1}),
                      ('lib/modules/6.12.118-0-virt/kernel/foreign.ko',b'x',{'gid':1}),
                      ('lib/modules/6.12.118-0-virt/kernel/foreign.ko',b'x',{'mode':0o666})):
            data,_=self.package(extra=[extra])
            with self.subTest(extra=extra), self.assertRaises(ValueError): self.parse(data)

    def test_large_stream_preserves_post_full_apk_proof_refusal(self):
        data,_=self.package()
        with self.assertRaisesRegex(ValueError, '^HARDENING_KERNEL_CACHE_CHANGED$'):
            self.parse(data, changed_proof=True)

    def test_large_stream_preserves_expanded_byte_and_member_count_caps(self):
        data,_=self.package()
        for name, value in (('MAX_TREE_BYTES',1024*1024), ('MAX_TREE_FILES',3)):
            with self.subTest(cap=name), patch.object(module,name,value), \
                    self.assertRaisesRegex(ValueError, '^HARDENING_KERNEL_DISK_LOW$'):
                self.parse(data)

    def clock_source(self):
        source=Path(__file__).with_name('host-kernel-lab-guest.sh').read_text()
        function=re.search(r"(?ms)^clock_ready\(\) \{\n    LC_ALL=C chronyc -n tracking \| python3 -c '\n(.*?)\n'\n\}",source)
        self.assertIsNotNone(function)
        return source,function[0],function[1]

    def clock_status(self, data):
        _,_,program=self.clock_source(); output=io.StringIO(); errors=io.StringIO()
        with patch.object(sys,'stdin',io.StringIO(data)), contextlib.redirect_stdout(output), contextlib.redirect_stderr(errors):
            with self.assertRaises(SystemExit) as caught: exec(compile(program,'clock_ready','exec'),{})
        self.assertEqual(output.getvalue(),''); self.assertEqual(errors.getvalue(),'')
        return caught.exception.code

    def test_clock_wait_accepts_only_legal_normal_offset_with_original_five_second_boundary(self):
        for value in ('0','0.000001','4.999999','5','5.','.5'):
            for direction in ('fast','slow'):
                with self.subTest(value=value,direction=direction):
                    self.assertEqual(self.clock_status('System time : '+value+' seconds '+direction+' of NTP time\nLeap status : Normal\n'),0)

    def test_clock_wait_refuses_unknown_nonfinite_malformed_or_excess_offset(self):
        normal='System time : 0 seconds fast of NTP time\nLeap status : Normal\n'
        bad=[normal.replace('Normal',value) for value in ('Not synchronised','Unknown','normal','PRIVATE_DO_NOT_EMIT','')]
        bad += [normal.replace('0 seconds',value+' seconds') for value in ('5.000001','-0.1','+0.1','NaN','inf','5e0','1..2','')]
        bad += ['Leap status : Normal\n','System time : 0 seconds fast of NTP time\n','',normal.replace('of NTP time','bad units')]
        for data in bad:
            with self.subTest(length=len(data)): self.assertEqual(self.clock_status(data),1)

    def test_clock_wait_refuses_duplicate_fields_and_bounded_read_overflow(self):
        normal='System time : 0 seconds fast of NTP time\nLeap status : Normal\n'
        for data in (normal+'Leap status : Normal\n',normal+'Leap status : Unknown\n',
                     normal+'System time : 1 seconds slow of NTP time\n',normal+'System time : malformed\n',normal+'x'*8193):
            with self.subTest(length=len(data)): self.assertEqual(self.clock_status(data),1)

    def test_candidate_verification_follows_original_bounded_clock_wait(self):
        source,_,_=self.clock_source(); active=re.search(r'(?ms)^    activated(?:\|subsequent-activated)?\)\n(.*?)^        ;;',source)[1]
        self.assertIn('host_ready; phase verify',active); self.assertNotIn('phase verify; host_ready',active)
        self.assertLess(active.index('$(uname -r) == "$candidate"'),active.index('host_ready; phase verify'))
        ready=re.search(r'(?ms)^host_ready\(\) \{\n(.*?)^\}',source)[1]
        self.assertIn('for round in $(seq 1 45); do',ready); self.assertIn('if clock_ready; then return; fi',ready)
        self.assertIn('sleep 2',ready); self.assertRegex(ready,r'done\s+return 1')
        self.assertIn('set -Eeuo pipefail',source)

    @unittest.skipUnless(os.name=='posix' and shutil.which('bash'), 'requires a POSIX bash fixture, no root or VM')
    def test_clock_command_failure_cannot_be_converted_to_successful_parsed_output(self):
        _,function,_=self.clock_source(); normal='System time : 0 seconds fast of NTP time\nLeap status : Normal\n'
        script='set -Eeuo pipefail\nchronyc(){ cat; return "$E04_FAKE_STATUS"; }\n'+function+'\nif clock_ready; then exit 0; else exit 9; fi\n'
        for status,expected in ((0,0),(7,9)):
            with self.subTest(status=status):
                result=subprocess.run(['bash','-c',script],input=normal,text=True,capture_output=True,
                    env={**os.environ,'E04_FAKE_STATUS':str(status)},timeout=10)
                self.assertEqual(result.returncode,expected); self.assertEqual(result.stdout,''); self.assertEqual(result.stderr,'')


class KernelFreshCacheProofTests(unittest.TestCase):
    """Portable FD/content controls; root ownership/mode syscalls are modeled."""
    @contextlib.contextmanager
    def fixture(self):
        with tempfile.TemporaryDirectory(prefix='kernel-fresh-copy-') as name, ExitStack() as stack:
            root = Path(name).resolve(); shared = root/'shared'; cache = root/'cache'
            shared.mkdir(); cache.mkdir(); reads = []; modes = {}; mutations = {}
            real_fstat = os.fstat
            if os.name == 'nt':
                import ctypes
                from ctypes import wintypes
                import msvcrt
                real_open = os.open
                win = ctypes.WinDLL('kernel32', use_last_error=True)
                win.CreateFileW.argtypes = [wintypes.LPCWSTR,wintypes.DWORD,wintypes.DWORD,wintypes.LPVOID,
                                           wintypes.DWORD,wintypes.DWORD,wintypes.HANDLE]
                win.CreateFileW.restype = wintypes.HANDLE
                win.CloseHandle.argtypes = [wintypes.HANDLE]
                win.CloseHandle.restype = wintypes.BOOL
                def open_posix_rename_model(path, flags, *args, **kwargs):
                    if Path(path).name.startswith('.kernel-copy-') and flags == (os.O_RDONLY | getattr(os,'O_NOFOLLOW',0)):
                        # Windows normally forbids rename of an open CRT fd.
                        # Share-delete models the POSIX held-fd operation here.
                        handle = win.CreateFileW(str(path),0x80000000,0x7,None,3,0x00200000,None)
                        if handle == ctypes.c_void_p(-1).value: raise ctypes.WinError(ctypes.get_last_error())
                        try: return msvcrt.open_osfhandle(handle,os.O_RDONLY)
                        except BaseException: win.CloseHandle(handle); raise
                    return real_open(path,flags,*args,**kwargs)
                stack.enter_context(patch.object(module.os,'open',side_effect=open_posix_rename_model))
            def info(actual):
                values = {field: getattr(actual, field) for field in ('st_dev', 'st_ino', 'st_mode', 'st_uid', 'st_gid',
                    'st_nlink', 'st_size', 'st_mtime_ns', 'st_ctime_ns')}
                values.update(st_uid=0, st_gid=0, st_mode=stat.S_IFMT(actual.st_mode) | modes.get(actual.st_ino,
                    0o700 if stat.S_ISDIR(actual.st_mode) else 0o600),
                    st_ctime_ns=(actual.st_mtime_ns if os.name == 'nt' else actual.st_ctime_ns) + mutations.get(actual.st_ino, 0))
                return types.SimpleNamespace(**values)
            def protected(path, directory=False, private=False, limit=module.MAX_TREE_BYTES):
                path = Path(path); actual = info(path.lstat())
                if path.is_symlink() or (directory and not stat.S_ISDIR(actual.st_mode)) or \
                        (not directory and (not stat.S_ISREG(actual.st_mode) or actual.st_nlink != 1 or actual.st_size > limit)) or \
                        actual.st_mode & (0o077 if private else 0o022):
                    module.fail('HARDENING_KERNEL_UNTRUSTED_PATH')
                return actual
            def proof(path, private=False, limit=module.MAX_TREE_BYTES):
                path = Path(path); actual = protected(path, private=private, limit=limit); reads.append(path)
                body = path.read_bytes()
                return {'sha256': module.digest(body), 'size': len(body), 'mode': stat.S_IMODE(actual.st_mode), 'uid': 0, 'gid': 0}
            stack.enter_context(patch.object(module, 'protected', side_effect=protected))
            stack.enter_context(patch.object(module, 'file_proof', side_effect=proof))
            stack.enter_context(patch.object(module.os, 'fstat', side_effect=lambda fd: info(real_fstat(fd))))
            chmod = stack.enter_context(patch.object(module.os, 'fchmod', create=True))
            chown = stack.enter_context(patch.object(module.os, 'fchown', create=True))
            sync = stack.enter_context(patch.object(module.os, 'fsync'))
            directory_sync = stack.enter_context(patch.object(module, 'sync_directory'))
            stack.enter_context(patch.object(module.os, 'O_NOFOLLOW', getattr(os, 'O_NOFOLLOW', 0), create=True))
            copied = {'': module.cache_stat(cache, True)}
            def put(leaf='linux-virt-6.12.118-r0.apk', body=b'bound synthetic package bytes'):
                source = shared/leaf; source.write_bytes(body); destination = cache/leaf
                wanted = proof(source, private=True)
                module.copy_checked(source, destination, wanted, receipts=copied)
                return source, destination, wanted
            yield types.SimpleNamespace(root=root, shared=shared, cache=cache, copied=copied, reads=reads,
                modes=modes, mutations=mutations, put=put, proof=proof, chmod=chmod, chown=chown, sync=sync,
                directory_sync=directory_sync)

    def test_fresh_final_file_is_fully_bound_before_permission_receipt_avoids_repeat_hash_or_chmod(self):
        with self.fixture() as f:
            for leaf in ('APKINDEX.abc.tar.gz', 'linux-virt-6.12.118-r0.apk', 'linux-virt-6.12.118-r0.d09fb3a0.apk'):
                source, destination, wanted = f.put(leaf)
                self.assertEqual(f.reads.count(source), 2, 'caller proof and fresh final source hash; copied bytes receive their own full temporary hash')
                self.assertNotIn(destination, f.reads, 'fresh receipt reuses the fully read temporary inode')
                self.assertIn(destination.parent/('.kernel-copy-'+leaf), f.reads)
                self.assertEqual(f.copied[leaf][0], wanted)
                self.assertEqual(f.copied[leaf][1], module.cache_stat(destination))
            before = (len(f.reads), f.chmod.call_count, f.sync.call_count, f.directory_sync.call_count)
            module.private_cache_permissions(f.cache, receipts=f.copied)
            self.assertEqual(before, (len(f.reads), f.chmod.call_count, f.sync.call_count, f.directory_sync.call_count))

    def test_default_permission_normalization_keeps_both_complete_proofs_and_chmod_fsync(self):
        with self.fixture() as f:
            _, destination, _ = f.put(); before = f.reads.count(destination)
            chmod, sync, directory_sync = f.chmod.call_count, f.sync.call_count, f.directory_sync.call_count
            module.private_cache_permissions(f.cache)
            self.assertEqual(f.reads.count(destination) - before, 2)
            self.assertEqual((f.chmod.call_count-chmod, f.sync.call_count-sync, f.directory_sync.call_count-directory_sync), (1, 1, 1))

    def test_copy_rejects_source_substitution_before_open_even_with_identical_bytes(self):
        with self.fixture() as f:
            source=f.shared/'linux-virt-6.12.118-r0.apk';source.write_bytes(b'original source binding')
            wanted=f.proof(source);destination=f.cache/source.name;original_open=os.open;changed=[]
            def substitute(path,flags,*args,**kwargs):
                if Path(path)==source and flags==os.O_RDONLY|getattr(os,'O_NOFOLLOW',0) and not changed:
                    source.rename(f.shared/'retained-original.apk');source.write_bytes(b'original source binding');changed.append(True)
                return original_open(path,flags,*args,**kwargs)
            with patch.object(module.os,'open',side_effect=substitute),self.assertRaisesRegex(ValueError,'^HARDENING_KERNEL_SOURCE_CHANGED$'):
                module.copy_checked(source,destination,wanted,receipts=f.copied)
            self.assertTrue(changed);self.assertFalse(destination.exists());self.assertNotIn(source.name,f.copied)

    def test_copy_keeps_fresh_source_hash_after_destination_read_with_restored_timestamps(self):
        with self.fixture() as f:
            source=f.shared/'linux-virt-6.12.118-r0.apk';source.write_bytes(b'original source bytes')
            wanted=f.proof(source);destination=f.cache/source.name;original_proof=module.file_proof;before=source.stat();changed=[]
            def mutate(path,*args,**kwargs):
                result=original_proof(path,*args,**kwargs)
                if Path(path).name.startswith('.kernel-copy-') and not changed:
                    source.write_bytes(b'x'*before.st_size);os.utime(source,ns=(before.st_atime_ns,before.st_mtime_ns));changed.append(True)
                return result
            with patch.object(module,'file_proof',side_effect=mutate),self.assertRaisesRegex(ValueError,'^HARDENING_KERNEL_SOURCE_CHANGED$'):
                module.copy_checked(source,destination,wanted,receipts=f.copied)
            self.assertTrue(changed);self.assertFalse(destination.exists());self.assertNotIn(source.name,f.copied)

    def test_fresh_full_temporary_read_has_an_already_held_matching_fd(self):
        with self.fixture() as f:
            original=module.file_proof; observed=[]
            def proof(path,*args,**kwargs):
                if Path(path).name.startswith('.kernel-copy-'):
                    frame=sys._getframe(1)
                    while frame and frame.f_code.co_name!='copy_checked': frame=frame.f_back
                    self.assertIsNotNone(frame); fd=frame.f_locals['receipt_fd']
                    self.assertIsInstance(fd,int)
                    self.assertEqual(module.module_alias_identity(os.fstat(fd)),module.cache_stat(path))
                    observed.append(True)
                return original(path,*args,**kwargs)
            with patch.object(module,'file_proof',side_effect=proof): f.put()
            self.assertEqual(observed,[True])

    def test_fresh_temporary_path_substitution_refuses_before_rename(self):
        with self.fixture() as f:
            original=module.cache_stat; renames=[]
            def replaced(path,directory=False):
                result=original(path,directory)
                if Path(path).name.startswith('.kernel-copy-'): return tuple([result[0],result[1]+1,*result[2:]])
                return result
            with patch.object(module,'cache_stat',side_effect=replaced), patch.object(module.os,'replace',side_effect=lambda *args:renames.append(args)), \
                    self.assertRaisesRegex(ValueError,'^HARDENING_KERNEL_CACHE_CHANGED$'):
                f.put()
            self.assertEqual(renames,[])

    def test_fresh_fd_close_failure_keeps_original_exception_and_closes_once(self):
        with self.fixture() as f:
            original=ValueError('HARDENING_KERNEL_SOURCE_CHANGED'); close_error=OSError(errno.EIO,'close fixture')
            real_proof=module.file_proof; real_close=os.close; closed=[]
            def proof(path,*args,**kwargs):
                if Path(path).name.startswith('.kernel-copy-'): raise original
                return real_proof(path,*args,**kwargs)
            def close(fd): real_close(fd); closed.append(fd); raise close_error
            with patch.object(module,'file_proof',side_effect=proof), patch.object(module.os,'close',side_effect=close), \
                    self.assertRaises(ValueError) as caught: f.put()
            self.assertIs(caught.exception,original); self.assertEqual(len(closed),1)
            with self.assertRaises(OSError) as invalid: os.fstat(closed[0])
            self.assertEqual(invalid.exception.errno,errno.EBADF)

    def test_successful_fresh_copy_does_not_hide_its_fd_close_error(self):
        with self.fixture() as f:
            error=OSError(errno.EIO,'close fixture'); real_close=os.close; closed=[]
            def close(fd): real_close(fd); closed.append(fd); raise error
            with patch.object(module.os,'close',side_effect=close), self.assertRaises(OSError) as caught: f.put()
            self.assertIs(caught.exception,error); self.assertEqual(len(closed),1)
            with self.assertRaises(OSError): os.fstat(closed[0])

    def test_keep_fd_requires_fresh_receipts_and_transfers_only_successful_checked_fd(self):
        with self.fixture() as f:
            source=f.shared/'linux-virt-6.12.118-r0.apk';source.write_bytes(b'fd transfer fixture');wanted=f.proof(source)
            for keep in (True,1,None):
                with self.subTest(keep=keep), self.assertRaisesRegex(ValueError,'^HARDENING_KERNEL_CACHE_CHANGED$'):
                    module.copy_checked(source,f.cache/source.name,wanted,keep=keep)
            fd=module.copy_checked(source,f.cache/source.name,wanted,receipts=f.copied,keep=True)
            try:
                self.assertEqual(module.module_alias_identity(os.fstat(fd)),f.copied[source.name][1])
                self.assertEqual(os.read(fd,1024),source.read_bytes())
            finally: os.close(fd)

    def test_kept_copy_failure_closes_fd_once_without_transferring_or_masking_original_failure(self):
        with self.fixture() as f:
            source=f.shared/'linux-virt-6.12.118-r0.apk';source.write_bytes(b'failed transfer fixture');wanted=f.proof(source)
            original=ValueError('HARDENING_KERNEL_SOURCE_CHANGED');close_error=OSError(errno.EIO,'failed transfer close fixture')
            original_proof=module.file_proof;real_close=os.close;closed=[]
            def proof(path,*args,**kwargs):
                if Path(path).name.startswith('.kernel-copy-'): raise original
                return original_proof(path,*args,**kwargs)
            def close(fd): real_close(fd);closed.append(fd);raise close_error
            with patch.object(module,'file_proof',side_effect=proof),patch.object(module.os,'close',side_effect=close),self.assertRaises(ValueError) as caught:
                module.copy_checked(source,f.cache/source.name,wanted,receipts=f.copied,keep=True)
            self.assertIs(caught.exception,original);self.assertEqual(len(closed),1)
            with self.assertRaises(OSError): os.fstat(closed[0])

    def helper_paths(self,f):
        archive=f.shared/'linux-virt-6.12.118-r0.apk';archive.write_bytes(b'helper fresh full checked package')
        wanted=f.proof(archive)
        return archive,f.shared/'linux-virt-6.12.118-r0.d09fb3a0.apk',wanted,{'expiresAt':int(time.time()*1000)+59000}

    def test_fresh_helper_holds_same_full_temporary_proof_fd_across_both_renames_and_keeps_source_shas(self):
        with self.fixture() as f, patch.object(module,'ROOT',f.root):
            archive,native,wanted,value=self.helper_paths(f);original_proof=module.file_proof;original_replace=os.replace;held=[];renames=[]
            def proof(path,*args,**kwargs):
                if Path(path).name.startswith('.kernel-copy-'):
                    frame=sys._getframe(1)
                    while frame and frame.f_code.co_name!='copy_checked': frame=frame.f_back
                    held.append(frame.f_locals['receipt_fd'])
                return original_proof(path,*args,**kwargs)
            def replace(source,destination):
                self.assertEqual(len(held),1);self.assertEqual(os.fstat(held[0]).st_ino,Path(source).stat().st_ino)
                original_replace(source,destination);renames.append(Path(destination))
            with patch.object(module,'file_proof',side_effect=proof),patch.object(module.os,'replace',side_effect=replace):
                module.kernel_cache_replica(archive,native,value,fresh=True)
            self.assertEqual(len(renames),2);self.assertEqual(renames[-1],native)
            self.assertEqual(f.reads.count(archive),4,'caller, helper wanted, fresh source after copy, helper source post')
            self.assertEqual(f.reads.count(renames[0]),0,'complete held temporary proof replaces redundant staged hash')
            self.assertEqual(f.reads.count(native),0,'held FD crosses the second rename; no redundant native hash')
            self.assertEqual(native.read_bytes(),archive.read_bytes())
            with self.assertRaises(OSError): os.fstat(held[0])

    def test_fresh_helper_existing_stage_uses_original_full_proof_path_even_when_requested_fresh(self):
        with self.fixture() as f, patch.object(module,'ROOT',f.root):
            archive,native,wanted,value=self.helper_paths(f)
            directory=f.root/('kernel-cache-copy-'+wanted['sha256']);directory.mkdir()
            staged=directory/native.name
            module.kernel_cache_replica(archive,native,value,fresh=True)
            self.assertEqual(f.reads.count(archive),4)
            self.assertEqual(f.reads.count(staged),1)
            self.assertEqual(f.reads.count(native),1)

    def test_fresh_helper_expired_request_retains_complete_stage_then_continues_same_full_source(self):
        with self.fixture() as f,patch.object(module,'ROOT',f.root):
            archive,native,wanted,value=self.helper_paths(f);original_copy=module.copy_checked;retained=[]
            def copy(*args,**kwargs):
                fd=original_copy(*args,**kwargs);retained.append(fd);return fd
            with patch.object(module,'copy_checked',side_effect=copy),self.assertRaisesRegex(ValueError,'^HARDENING_REQUEST_EXPIRED$'):
                module.kernel_cache_replica(archive,native,{'expiresAt':1},fresh=True)
            self.assertEqual(len(retained),1)
            with self.assertRaises(OSError): os.fstat(retained[0])
            stage=f.root/('kernel-cache-copy-'+wanted['sha256'])/native.name
            self.assertEqual(f.proof(stage),wanted);self.assertFalse(native.exists())
            module.kernel_cache_replica(archive,native,value,fresh=True)
            self.assertEqual(f.proof(native),wanted);self.assertFalse(stage.parent.exists())

    def test_fresh_helper_second_rename_allows_only_ctime_and_closes_fd_on_each_refusal(self):
        for changed in range(9):
            with self.subTest(field=changed),self.fixture() as f,patch.object(module,'ROOT',f.root):
                archive,native,_,value=self.helper_paths(f);original_replace=os.replace;original_identity=module.module_alias_identity;renames=[];retained=[]
                original_copy=module.copy_checked
                def copy(*args,**kwargs):
                    fd=original_copy(*args,**kwargs);retained.append(fd);return fd
                def replace(source,destination): original_replace(source,destination);renames.append(Path(destination))
                def identity(info):
                    result=original_identity(info)
                    if len(renames)==2 and info.st_ino==native.stat().st_ino:
                        values=list(result);values[changed]+=1;return tuple(values)
                    return result
                with patch.object(module,'copy_checked',side_effect=copy),patch.object(module.os,'replace',side_effect=replace),patch.object(module,'module_alias_identity',side_effect=identity):
                    if changed==8: module.kernel_cache_replica(archive,native,value,fresh=True)
                    else:
                        with self.assertRaisesRegex(ValueError,'^HARDENING_KERNEL_CACHE_CHANGED$'): module.kernel_cache_replica(archive,native,value,fresh=True)
                self.assertEqual(len(retained),1)
                with self.assertRaises(OSError): os.fstat(retained[0])

    def test_fresh_helper_close_error_preserves_original_refusal_and_success_error_propagates(self):
        for failure in (False,True):
            with self.subTest(failure=failure),self.fixture() as f,patch.object(module,'ROOT',f.root):
                archive,native,_,value=self.helper_paths(f);original_copy=module.copy_checked;real_close=os.close;retained=[];closed=[]
                original=ValueError('HARDENING_KERNEL_CACHE_CHANGED');close_error=OSError(errno.EIO,'helper close fixture')
                def copy(*args,**kwargs):
                    fd=original_copy(*args,**kwargs);retained.append(fd);return fd
                def close(fd):
                    real_close(fd)
                    if retained and fd==retained[0]: closed.append(fd);raise close_error
                def permissions(*args,**kwargs):
                    if failure: raise original
                    return original_permissions(*args,**kwargs)
                original_permissions=module.private_cache_permissions
                with patch.object(module,'copy_checked',side_effect=copy),patch.object(module.os,'close',side_effect=close),patch.object(module,'private_cache_permissions',side_effect=permissions):
                    with self.assertRaises(ValueError if failure else OSError) as caught: module.kernel_cache_replica(archive,native,value,fresh=True)
                self.assertIs(caught.exception,original if failure else close_error);self.assertEqual(closed,retained)
                with self.assertRaises(OSError): os.fstat(retained[0])

    def test_fresh_helper_rename_content_fault_is_rejected_by_next_full_source_copy_before_plan(self):
        with self.fixture() as f,patch.object(module,'ROOT',f.root):
            archive,native,wanted,value=self.helper_paths(f);original_replace=os.replace;renames=[]
            def replace(source,destination):
                original_replace(source,destination);renames.append(Path(destination))
                if len(renames)==2:
                    info=native.stat();native.write_bytes(b'X'*info.st_size);os.utime(native,ns=(info.st_atime_ns,info.st_mtime_ns))
            with patch.object(module.os,'replace',side_effect=replace): module.kernel_cache_replica(archive,native,value,fresh=True)
            with self.assertRaisesRegex(ValueError,'^HARDENING_KERNEL_SOURCE_CHANGED$'):
                module.copy_checked(native,f.cache/native.name,wanted,receipts=f.copied)
            self.assertEqual(set(f.copied),{''});self.assertFalse((f.cache/native.name).exists())

    def test_owned_rename_ctime_change_is_allowed_but_other_eight_identity_changes_refuse(self):
        for changed in range(9):
            with self.subTest(field=changed), self.fixture() as f:
                original_replace=os.replace; original_identity=module.module_alias_identity; moved=[]
                def replace(source,destination):
                    original_replace(source,destination); moved.append(Path(destination).stat().st_ino)
                def identity(info):
                    result=original_identity(info)
                    if moved and info.st_ino==moved[0]:
                        values=list(result); values[changed]+=1; return tuple(values)
                    return result
                with patch.object(module.os,'replace',side_effect=replace), patch.object(module,'module_alias_identity',side_effect=identity):
                    if changed==8: f.put(); module.private_cache_permissions(f.cache,receipts=f.copied)
                    else:
                        with self.assertRaisesRegex(ValueError,'^HARDENING_KERNEL_CACHE_CHANGED$'): f.put()

    def test_rename_gap_content_fault_is_not_frozen_by_fd_and_final_full_manifest_detects_it(self):
        with self.fixture() as f:
            f.put('APKINDEX.abc.tar.gz'); original_replace=os.replace
            def corrupt_before_rename(source,destination):
                if Path(destination).name=='linux-virt-6.12.118-r0.apk':
                    info=Path(source).stat(); body=Path(source).read_bytes(); Path(source).write_bytes(b'X'+body[1:])
                    os.utime(source,ns=(info.st_atime_ns,info.st_mtime_ns))
                original_replace(source,destination)
            with patch.object(module.os,'replace',side_effect=corrupt_before_rename): f.put()
            module.private_cache_permissions(f.cache,receipts=f.copied)
            expected={name:row[0] for name,row in f.copied.items() if name}
            self.assertNotEqual(module.cache_manifest(f.cache),expected)

    def test_default_copy_returns_none_and_preserves_verified_prefix_and_unknown_prefix_contracts(self):
        for prefix in (None, b'original ', b'unknown'):
            with self.subTest(prefix=prefix), self.fixture() as f:
                source = f.shared/'linux-virt-6.12.118-r0.apk'; source.write_bytes(b'original signed source bytes')
                destination = f.cache/source.name; scratch = f.cache/('.kernel-copy-'+source.name)
                if prefix is not None: scratch.write_bytes(prefix)
                wanted = f.proof(source, private=True)
                if prefix == b'unknown':
                    with self.assertRaisesRegex(ValueError, '^HARDENING_KERNEL_COPY_CHANGED$'):
                        module.copy_checked(source, destination, wanted)
                    self.assertEqual(scratch.read_bytes(), prefix); self.assertFalse(destination.exists())
                else:
                    self.assertIsNone(module.copy_checked(source, destination, wanted))
                    self.assertEqual(destination.read_bytes(), source.read_bytes()); self.assertFalse(scratch.exists())
                    self.assertNotIn(destination, f.reads, 'default copy does not enter the new receipt readback branch')

    def test_reactivation_preserves_default_copy_and_full_permission_normalization(self):
        with self.fixture() as f, ExitStack() as stack:
            for leaf in ('APKINDEX.abc.tar.gz', 'linux-virt-6.12.118-r0.apk', 'linux-virt-6.12.118-r0.d09fb3a0.apk'): f.put(leaf)
            value = base_request(); before = {'linux-virt': '6.12.118-r0'}; running = '6.12.100-0-virt'
            cached = module.cache_manifest(f.cache); directory = f.root/'transaction'; calls = []
            previous = {'phase': 'rolled-back', 'identity': {key: value[key] for key in ('nodeId', 'identityHash', 'architecture')},
                'plan': {'flavor': 'linux-virt', 'candidateVersion': before['linux-virt'], 'runningRelease': running},
                'transaction': {'expectedInstalled': before, 'cache': cached}}
            original_copy, original_permissions = module.copy_checked, module.private_cache_permissions
            def copy(source, destination, wanted, **options):
                self.assertEqual(options, {}); calls.append('default-copy'); return original_copy(source, destination, wanted)
            def permissions(path, **options):
                self.assertEqual(options, {}); calls.append('default-permissions'); return original_permissions(path)
            def read(path, **options):
                if Path(path).as_posix() == '/etc/alpine-release': return b'3.22.0\n'
                if Path(path) == f.root/'repositories': return b'https://dl-cdn.alpinelinux.org/alpine/v3.22/main\n'
                self.fail('unexpected reactivation read')
            replacements = {'read': read, 'package_context': lambda: {}, 'installed_packages': lambda *args: dict(before),
                'boot_baseline': lambda *args: {'bootloader': 'grub'}, 'official_repositories': lambda *args: read(f.root/'repositories'),
                'atomic': lambda *args: None, 'trusted_program': lambda *args: {'path': '/sbin/apk'},
                'verify_rollback_files': lambda *args, **kwargs: None, 'run_directory': lambda *args: f.root,
                'copy_checked': copy, 'private_cache_permissions': permissions,
                'signed_planning_cache': lambda *args, **kwargs: self.fail('reactivation cannot use fresh planning'),
                'command': lambda *args, **kwargs: calls.append('native-verify') or b'',
                'kernel_payload': lambda *args: calls.append('payload') or {}, 'expected_dtb_tree': lambda *args: None,
                'simulate_original': lambda *args, **kwargs: calls.append('simulate')}
            for key, replacement in replacements.items(): stack.enter_context(patch.object(module, key, replacement))
            stack.enter_context(patch.object(module.os, 'uname', return_value=types.SimpleNamespace(release=running, machine='x86_64'), create=True))
            plan, transaction = module.source_transaction(value, directory, previous)
            self.assertTrue(transaction['reactivation']); self.assertEqual(transaction['cache'], cached)
            self.assertEqual(calls, ['default-copy']*3 + ['default-permissions', 'native-verify', 'payload', 'simulate', 'simulate'])

    def test_source_changed_after_authenticated_canonical_refuses_before_copy(self):
        with self.fixture() as f:
            source = f.shared/'linux-virt-6.12.118-r0.apk'; source.write_bytes(b'original')
            wanted = f.proof(source, private=True); source.write_bytes(b'replaced')
            destination = f.cache/source.name
            with self.assertRaisesRegex(ValueError, '^HARDENING_KERNEL_SOURCE_CHANGED$'):
                module.copy_checked(source, destination, wanted, receipts=f.copied)
            self.assertFalse(destination.exists()); self.assertEqual(set(f.copied), {''})

    def test_same_inode_content_change_with_restored_mtime_refuses_changed_ctime(self):
        with self.fixture() as f:
            _, destination, _ = f.put(); before = destination.stat(); body = destination.read_bytes()
            destination.write_bytes(b'X'+body[1:]); os.utime(destination, ns=(before.st_atime_ns, before.st_mtime_ns))
            # Windows ctime is creation time. Model POSIX's mandatory changed ctime;
            # the separate Linux/root test below runs the actual syscall property.
            f.mutations[before.st_ino] = 1
            with self.assertRaises(ValueError): module.private_cache_permissions(f.cache, receipts=f.copied)

    def test_same_content_new_inode_never_reuses_an_original_copy_receipt(self):
        with self.fixture() as f:
            _, destination, _ = f.put(); replacement = f.root/'replacement'; replacement.write_bytes(destination.read_bytes())
            self.assertNotEqual(replacement.stat().st_ino, destination.stat().st_ino)
            os.replace(replacement, destination)
            with self.assertRaises(ValueError): module.private_cache_permissions(f.cache, receipts=f.copied)

    def test_permissions_or_uid_gid_nlink_changes_refuse(self):
        for field, changed in [('st_mode', stat.S_IFREG|0o640), ('st_uid', 7), ('st_gid', 7), ('st_nlink', 2)]:
            with self.subTest(field=field), self.fixture() as f:
                _, destination, _ = f.put(); original = module.cache_stat; inode = destination.stat().st_ino
                def changed_stat(path, directory=False):
                    result = original(path, directory)
                    if result[1] == inode:
                        values = list(result); values[{'st_mode': 2, 'st_uid': 3, 'st_gid': 4, 'st_nlink': 5}[field]] = changed
                        return tuple(values)
                    return result
                with patch.object(module, 'cache_stat', side_effect=changed_stat), self.assertRaises(ValueError):
                    module.private_cache_permissions(f.cache, receipts=f.copied)

    def test_extra_known_unknown_or_scratch_files_refuse_without_an_unregistered_hash(self):
        for leaf in ('APKINDEX.def.tar.gz', 'unknown', '.kernel-copy-linux-virt-6.12.118-r0.apk'):
            with self.subTest(leaf=leaf), self.fixture() as f:
                f.put(); (f.cache/leaf).write_bytes(b'unregistered'); before = len(f.reads)
                with self.assertRaises(ValueError): module.private_cache_permissions(f.cache, receipts=f.copied)
                self.assertEqual(len(f.reads), before)

    def test_unknown_copy_prefix_still_refuses_and_preserves_original_bytes(self):
        with self.fixture() as f:
            source = f.shared/'linux-virt-6.12.118-r0.apk'; source.write_bytes(b'original-long-source')
            destination = f.cache/source.name; scratch = f.cache/('.kernel-copy-'+source.name); scratch.write_bytes(b'unknown')
            with self.assertRaisesRegex(ValueError, '^HARDENING_KERNEL_COPY_CHANGED$'):
                module.copy_checked(source, destination, f.proof(source), receipts=f.copied)
            self.assertEqual(scratch.read_bytes(), b'unknown'); self.assertFalse(destination.exists())

    def test_default_permissions_refuses_content_changed_between_its_original_two_proofs(self):
        with self.fixture() as f:
            _, destination, _ = f.put(); original = module.file_proof; calls = []
            def change(path, *args, **kwargs):
                result = original(path, *args, **kwargs); calls.append(path)
                if len(calls) == 1: destination.write_bytes(b'unknown replacement')
                return result
            with patch.object(module, 'file_proof', side_effect=change), self.assertRaisesRegex(ValueError, '^HARDENING_KERNEL_CACHE_CHANGED$'):
                module.private_cache_permissions(f.cache)

    def test_final_full_manifest_refuses_after_simulation_content_change_even_with_unchanged_metadata(self):
        with self.fixture() as f, ExitStack() as stack:
            names=('APKINDEX.abc.tar.gz','linux-virt-6.12.118-r0.apk','linux-virt-6.12.118-r0.d09fb3a0.apk')
            for name in names: f.put(name)
            value={**base_request(),'action':'prepare','expectedPlanHash':'a'*64}; directory=f.root/'transaction'; before={'linux-virt':'6.12.100-r0'}
            receipts_box=[]; calls=[]; masked={}; sealed=[]; original_identity=module.module_alias_identity; original_encoded=module.encoded
            def planning(actual,target,branch,flavor,inventory,base,**options):
                self.assertIs(options['verify_payload'],False); receipts=options['receipts']; receipts_box.append(receipts)
                for name in names: module.copy_checked(f.shared/name,target/'cache'/name,f.proof(f.shared/name,private=True),receipts=receipts)
                return '6.12.118-r0'
            def simulate(*args,**kwargs):
                calls.append('simulate')
                if len(calls)==2:
                    target=directory/'cache'/names[-1]; body=target.read_bytes(); stamp=receipts_box[0][target.name][1]
                    target.write_bytes(b'X'+body[1:]); masked[target.stat().st_ino]=stamp
                    masked[(directory/'cache').stat().st_ino]=receipts_box[0]['']
                    module.private_cache_permissions(directory/'cache',receipts=receipts_box[0])
            def read(path,**kwargs):
                if Path(path).as_posix()=='/etc/alpine-release': return b'3.22.0\n'
                self.fail('unexpected final-manifest control read')
            def encoded(value):
                if isinstance(value,dict) and {'plan','cache','payload'} <= set(value):
                    sealed.append(value); self.fail('changed content cannot seal a plan')
                return original_encoded(value)
            replacements={'read':read,'package_context':lambda:{},'installed_packages':lambda *args:dict(before),
                'boot_baseline':lambda *args:{'bootloader':'grub'},'official_repositories':lambda *args:b'fixed-test-source\n',
                'atomic':lambda *args:None,'trusted_program':lambda *args:{'path':'/sbin/apk'},
                'signed_planning_cache':planning,'command':lambda *args,**kwargs:b'',
                'kernel_payload':lambda *args:{},'expected_dtb_tree':lambda *args:None,'simulate_original':simulate,
                'encoded':encoded,'save_journal':lambda *args:self.fail('changed content cannot publish a journal'),
                'module_alias_identity':lambda info:masked.get(info.st_ino,original_identity(info))}
            for key,replacement in replacements.items(): stack.enter_context(patch.object(module,key,replacement))
            stack.enter_context(patch.object(module.os,'uname',return_value=types.SimpleNamespace(release='6.12.100-0-virt',machine='x86_64'),create=True))
            # Model a content fault/coarse timestamp without claiming any specific
            # filesystem can guarantee fresh timestamps. Full SHA must still refuse.
            with self.assertRaisesRegex(ValueError,'^HARDENING_KERNEL_SOURCE_CHANGED$'):
                module.source_transaction(value,directory)
            self.assertEqual(calls,['simulate','simulate'])
            self.assertEqual(sealed,[])

    def test_wrong_directory_or_malformed_receipt_refuses(self):
        for mutation in ('directory', 'missing', 'record', 'identity', 'proof', 'mode'):
            with self.subTest(mutation=mutation), self.fixture() as f:
                _, destination, _ = f.put(); copied = dict(f.copied); proof, identity = copied[destination.name]
                if mutation == 'directory': copied[''] = tuple([999, *copied[''][1:]])
                if mutation == 'missing': del copied[destination.name]
                if mutation == 'record': copied[destination.name] = False
                if mutation == 'identity': copied[destination.name] = (proof, tuple([True, *identity[1:]]))
                if mutation == 'proof': copied[destination.name] = ({**proof, 'extra': 1}, identity)
                if mutation == 'mode': copied[destination.name] = ({**proof, 'mode': 0o640}, identity)
                with self.assertRaises(ValueError): module.private_cache_permissions(f.cache, receipts=copied)

    def test_path_replacement_after_open_cannot_be_authorized_by_the_original_fd(self):
        with self.fixture() as f:
            _, destination, _ = f.put(); replacement = f.root/'replacement'; replacement.write_bytes(destination.read_bytes())
            original = os.open; original_stat = module.cache_stat; changed = []
            def replace_after_open(path, *args, **kwargs):
                fd = original(path, *args, **kwargs)
                try:
                    if Path(path) == destination and not changed:
                        if os.name != 'nt': os.replace(replacement, destination)
                        changed.append(True)
                except BaseException: os.close(fd); raise
                return fd
            def replaced_path_stat(path, directory=False):
                result = original_stat(path, directory)
                if os.name == 'nt' and Path(path) == destination and changed:
                    result = tuple([result[0], replacement.stat().st_ino, *result[2:]])
                return result
            with patch.object(module.os, 'open', side_effect=replace_after_open), \
                    patch.object(module, 'cache_stat', side_effect=replaced_path_stat), self.assertRaises(ValueError):
                module.private_cache_permissions(f.cache, receipts=f.copied)

    def test_directory_change_after_last_fd_check_refuses(self):
        with self.fixture() as f:
            f.put(); original = os.close; changed = []
            def inject_after_close(fd):
                original(fd)
                if not changed: (f.cache/'unknown').write_bytes(b'unregistered'); changed.append(True)
            with patch.object(module.os, 'close', side_effect=inject_after_close), self.assertRaises(ValueError):
                module.private_cache_permissions(f.cache, receipts=f.copied)

    def test_fresh_planning_requires_empty_bound_transaction_and_fixed_deferred_policy_before_effects(self):
        for mutation in ('default-policy', 'foreign-directory', 'nonempty', 'invalid-map'):
            with self.subTest(mutation=mutation), self.fixture() as f:
                directory = f.root/'transaction'; directory.mkdir(); cache = directory/'cache'; cache.mkdir()
                copied = {'': module.cache_stat(cache, True)}; policy = False
                if mutation == 'default-policy': policy = True
                if mutation == 'foreign-directory': copied[''] = f.copied['']
                if mutation == 'nonempty': (cache/'unknown').write_bytes(b'unregistered')
                if mutation == 'invalid-map': copied = False
                with patch.object(module, 'command', side_effect=AssertionError('invalid fresh policy cannot execute')) as command, \
                        self.assertRaisesRegex(ValueError, '^HARDENING_KERNEL_CACHE_CHANGED$'):
                    module.signed_planning_cache(base_request(), directory, '3.22', 'linux-virt', {}, [],
                        verify_payload=policy, receipts=copied)
                command.assert_not_called()

    def test_real_signed_planning_and_checked_copy_flow_deliver_only_bound_private_receipts(self):
        with self.fixture() as f, ExitStack() as stack:
            before, candidate, flavor = '6.12.100-r0', '6.12.118-r0', 'linux-virt'
            directory = f.root/'transaction'; directory.mkdir(); cache = directory/'cache'; cache.mkdir()
            receipts = {'': module.cache_stat(cache, True)}; package = b'synthetic package; native signatures are not claimed'
            shared = f.root/'kernel-planning-cache-3.22-linux-virt-x86_64'; calls = []
            def command(args, **options):
                calls.append(args)
                if args[-1] == 'update':
                    (shared/'APKINDEX.abc.tar.gz').write_bytes(mock_apkindex(mock_apkindex_record(size=len(package))))
                    return b''
                if 'policy' in args:
                    return (flavor+' policy:\n  '+before+':\n    /lib/apk/db/installed\n  '+candidate+
                            ':\n    https://dl-cdn.alpinelinux.org/alpine/v3.22/main\n').encode()
                if '--simulate' in args: return ('Upgrading '+flavor+' ('+before+' -> '+candidate+')\n').encode()
                if 'fetch' in args: (shared/(flavor+'-'+candidate+'.apk')).write_bytes(package); return b''
                if 'verify' in args: return b''
                self.fail('no installation or other command belongs to signed planning')
            for key, replacement in [('ROOT', f.root), ('command', command), ('resources', lambda *args: None),
                    ('trusted_program', lambda *args: {'path': '/sbin/apk'}),
                    ('kernel_payload', lambda *args: self.fail('fresh planning must defer the discarded payload parse'))]:
                stack.enter_context(patch.object(module, key, replacement))
            self.assertEqual(module.signed_planning_cache(base_request(), directory, '3.22', flavor,
                {flavor: before}, module.package_base(directory), verify_payload=False, receipts=receipts), candidate)
            self.assertEqual(set(receipts) - {''}, {entry.name for entry in cache.iterdir()})
            self.assertEqual(len(receipts), 4)
            reads = len(f.reads); module.private_cache_permissions(cache, receipts=receipts)
            self.assertEqual(len(f.reads), reads)
            self.assertEqual(len([args for args in calls if 'verify' in args]), 1)
            for entry in cache.iterdir(): self.assertEqual(module.file_proof(entry, private=True), receipts[entry.name][0])

    @unittest.skipUnless(os.name == 'posix' and hasattr(os, 'getuid') and os.getuid() == 0,
                         'requires isolated Linux root filesystem fixtures')
    def test_native_fresh_copy_ctime_inode_mode_and_extra_file_refusals(self):
        for mutation in ('content-restored-mtime', 'inode', 'mode', 'extra'):
            with self.subTest(mutation=mutation), tempfile.TemporaryDirectory(prefix='kernel-fresh-native-', dir='/var/lib') as name:
                root = Path(name); root.chmod(0o700); source = root/'linux-virt-6.12.118-r0.apk'
                source.write_bytes(b'native file proof fixture; no APK signature claim'); source.chmod(0o600)
                cache = root/'cache'; cache.mkdir(mode=0o700); destination = cache/source.name
                copied = {'': module.cache_stat(cache, True)}
                module.copy_checked(source, destination, module.file_proof(source, private=True), receipts=copied)
                module.private_cache_permissions(cache, receipts=copied)
                if mutation == 'content-restored-mtime':
                    before = destination.stat(); body = destination.read_bytes(); destination.write_bytes(b'X'+body[1:])
                    os.utime(destination, ns=(before.st_atime_ns, before.st_mtime_ns))
                    self.assertNotEqual(before.st_ctime_ns, destination.stat().st_ctime_ns)
                elif mutation == 'inode':
                    replacement = root/'replacement'; replacement.write_bytes(destination.read_bytes()); replacement.chmod(0o600)
                    os.replace(replacement, destination)
                elif mutation == 'mode': destination.chmod(0o640)
                else: (cache/'unknown').write_bytes(b'unregistered')
                with self.assertRaises(ValueError): module.private_cache_permissions(cache, receipts=copied)


class KernelAliasPlanTests(unittest.TestCase):
    def test_alias_proof_has_exact_fields_and_explicit_flavor(self):
        for flavor in ['linux-virt', 'linux-lts']:
            target = '/boot/vmlinuz-' + flavor[6:]
            expected = {'symlink': True, 'target': target, 'sha256': hashlib.sha256(target.encode()).hexdigest(),
                        'size': len(target.encode()), 'mode': 0o777, 'uid': 0, 'gid': 0, 'nlink': 1}
            self.assertEqual(module.module_alias_metadata(flavor), expected)
            module.valid_module_alias(expected, flavor)
            self.assertEqual(len(expected), 8)
        for unknown in [None, '', 'virt', 'linux-other', [], True]:
            with self.assertRaises(ValueError):
                module.module_alias_metadata(unknown)

    def test_alias_proof_rejects_foreign_flavor_owner_type_and_extra_fields(self):
        proof = module.module_alias_metadata('linux-virt')
        for change in [{'symlink': 1}, {'mode': 0o755}, {'uid': 1}, {'gid': 1}, {'nlink': 2}, {'nlink': True},
                       {'size': True}, {'sha256': 'a' * 64}, {'target': '/boot/../boot/vmlinuz-virt'},
                       {'unknown': 'field'}]:
            with self.subTest(change=change), self.assertRaises(ValueError):
                module.valid_module_alias({**proof, **change}, 'linux-virt')
        with self.assertRaises(ValueError):
            module.valid_module_alias(module.module_alias_metadata('linux-lts'), 'linux-virt')
        with self.assertRaises(ValueError):
            module.valid_proof(proof)
        with self.assertRaises(ValueError):
            module.valid_proof({'sha256': 'a' * 64, 'size': 18, 'uid': 0, 'gid': 0, 'mode': 0o777})

    def test_installed_payload_only_uses_alias_reader_at_exact_signed_release_path(self):
        proof = module.module_alias_metadata('linux-virt')
        release = '6.12.118-0-virt'
        path = '/lib/modules/' + release + '/vmlinuz'
        with patch.object(module, 'module_alias_proof', return_value=proof) as alias, \
                patch.object(module, 'file_proof', side_effect=AssertionError('alias must remain opaque')):
            self.assertEqual(module.installed_payload_proof(path, proof, 'linux-virt', release), proof)
            alias.assert_called_once_with(Path(path), 'linux-virt')
            for wrong in ['/boot/vmlinuz-virt', '/lib/modules/' + release + '/kernel/vmlinuz',
                          '/lib/modules/6.12.119-0-virt/vmlinuz']:
                with self.subTest(path=wrong), self.assertRaises(ValueError):
                    module.installed_payload_proof(wrong, proof, 'linux-virt', release)
            with self.assertRaises(ValueError):
                module.installed_payload_proof(path, proof, 'linux-lts', release)

    def alias_apk(self, flavor='linux-virt', architecture='x86_64', name=None, target=None, kind=tarfile.SYMTYPE,
                  mode=0o777, uid=0, gid=0, size=0, duplicate=False):
        release = '6.12.118-0-' + flavor[6:]
        name = 'lib/modules/' + release + '/vmlinuz' if name is None else name
        target = '/boot/vmlinuz-' + flavor[6:] if target is None else target
        def tar(entries):
            output = io.BytesIO()
            with tarfile.open(fileobj=output, mode='w') as archive:
                for entry, body in entries:
                    archive.addfile(entry, None if body is None else io.BytesIO(body))
            return gzip.compress(output.getvalue())
        def regular(name, body):
            entry = tarfile.TarInfo(name);entry.uid = entry.gid = 0;entry.mode = 0o644;entry.size = len(body)
            return entry, body
        signature = tar([regular('.SIGN.RSA.test.pub', b'synthetic parsing input, not an authenticated package')])
        control = tar([regular('.PKGINFO', ('pkgname = ' + flavor + '\npkgver = 6.12.118-r0\narch = ' + architecture + '\n').encode())])
        entry = tarfile.TarInfo(name);entry.type = kind;entry.linkname = target
        entry.mode, entry.uid, entry.gid, entry.size = mode, uid, gid, size
        entries = [regular('boot/vmlinuz-' + flavor[6:], b'candidate'),
                   regular('lib/modules/' + release + '/kernel/test.ko', b'module'), (entry, None)]
        if duplicate:
            entries.append((copy.copy(entry), None))
        return signature + control + tar(entries)

    def parse_alias_apk(self, data, flavor='linux-virt', architecture='x86_64'):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'fixture.apk';path.write_bytes(data)
            def proof(file, **_):
                body = Path(file).read_bytes()
                return {'sha256': hashlib.sha256(body).hexdigest(), 'size': len(body), 'mode': 0o600, 'uid': 0, 'gid': 0}
            with patch.object(module, 'file_proof', side_effect=proof), \
                    patch.object(module.os, 'O_NOFOLLOW', getattr(os, 'O_NOFOLLOW', 0), create=True), \
                    patch.object(module.os, 'uname', return_value=types.SimpleNamespace(machine=architecture), create=True):
                return module.kernel_payload(path, flavor, '6.12.118-r0')

    def test_synthetic_payload_alias_supports_both_flavors_and_architectures(self):
        for flavor in ['linux-virt', 'linux-lts']:
            for architecture in ['x86_64', 'aarch64']:
                with self.subTest(flavor=flavor, architecture=architecture):
                    payload = self.parse_alias_apk(self.alias_apk(flavor, architecture), flavor, architecture)
                    path = '/lib/modules/6.12.118-0-' + flavor[6:] + '/vmlinuz'
                    self.assertEqual(payload[path], module.module_alias_metadata(flavor))
                    self.assertEqual(payload['/boot/vmlinuz-' + flavor[6:]]['sha256'], module.digest(b'candidate'))

    def test_synthetic_payload_refuses_noncanonical_aliases_and_hardlinks(self):
        cases = [{'name': 'lib/modules/6.12.118-0-virt/kernel/vmlinuz'},
                 {'name': 'lib/modules/6.12.119-0-virt/vmlinuz'}, {'name': 'lib/modules/6.12.118-0-virt/other'},
                 {'name': '../vmlinuz'}, {'name': 'lib/modules/6.12.118-0-virt/vmlinuz/'},
                 {'target': '/boot/vmlinuz-lts'}, {'target': '../../boot/vmlinuz-virt'},
                 {'target': '/boot/../boot/vmlinuz-virt'}, {'target': '/boot//vmlinuz-virt'},
                 {'kind': tarfile.LNKTYPE}, {'mode': 0o755}, {'mode': 0o4777}, {'uid': 1}, {'gid': 1},
                 {'duplicate': True}]
        for case in cases:
            with self.subTest(case=case), self.assertRaises(ValueError):
                self.parse_alias_apk(self.alias_apk(**case))


class KernelMetadataPlanTests(unittest.TestCase):
    def metadata_apk(self, flavor='linux-virt', architecture='x86_64', changes=None, extra=()):
        release = '6.12.118-0-' + flavor[6:]
        def entry(name, body, **options):
            info = tarfile.TarInfo(name)
            info.uid = info.gid = 0; info.mode = 0o644; info.size = len(body)
            for key, value in options.items():
                setattr(info, key, value)
            return info, body
        def tar(entries):
            stream = io.BytesIO()
            with tarfile.open(fileobj=stream, mode='w') as archive:
                for info, body in entries:
                    archive.addfile(info, io.BytesIO(body) if info.isfile() else None)
            return gzip.compress(stream.getvalue())
        metadata = [('boot/config-' + release, b'CONFIG_TEST=y\n'), ('boot/System.map-' + release, b'fixture-map\n'),
                    ('usr/share/kernel/' + flavor[6:] + '/kernel.release', (release + '\n').encode())]
        entries = [entry('boot/vmlinuz-' + flavor[6:], b'candidate'),
                   entry('lib/modules/' + release + '/kernel/test.ko', b'module')]
        for name, body in metadata:
            changes_at_path = (changes or {}).get(name, {})
            entries.append(entry(changes_at_path.get('name', name), changes_at_path.get('body', body),
                                 **{key: value for key, value in changes_at_path.items() if key not in {'name', 'body'}}))
        entries.extend(entry(name, body, **options) for name, body, options in extra)
        # This fixture tests tar parsing only. It carries no real signature.
        return tar([entry('.SIGN.RSA.test.pub', b'synthetic parsing fixture')]) + \
            tar([entry('.PKGINFO', ('pkgname = ' + flavor + '\npkgver = 6.12.118-r0\narch = ' + architecture + '\n').encode())]) + tar(entries)

    def parse(self, data, flavor='linux-virt', architecture='x86_64'):
        return KernelAliasPlanTests.parse_alias_apk(self, data, flavor, architecture)

    def test_metadata_paths_are_exact_same_flavor_and_release(self):
        for flavor in ('linux-virt', 'linux-lts'):
            release = '6.12.118-0-' + flavor[6:]
            self.assertEqual(module.kernel_metadata_paths(flavor, release),
                             {'config': '/boot/config-' + release, 'map': '/boot/System.map-' + release,
                              'release': '/usr/share/kernel/' + flavor[6:] + '/kernel.release'})
            for wrong in ('../6.12.118-0-' + flavor[6:], '6.12.118-r0', '6.12.118-0-other', None):
                with self.subTest(flavor=flavor, release=wrong), self.assertRaises((ValueError, TypeError)):
                    module.kernel_metadata_paths(flavor, wrong)
        for flavor in ('linux-other', 'virt', None, [], True):
            with self.subTest(flavor=flavor), self.assertRaises(ValueError):
                module.kernel_metadata_paths(flavor, '6.12.118-0-virt')

    def test_synthetic_metadata_supports_both_flavors_and_architectures(self):
        for flavor in ('linux-virt', 'linux-lts'):
            for architecture in ('x86_64', 'aarch64'):
                with self.subTest(flavor=flavor, architecture=architecture):
                    payload = self.parse(self.metadata_apk(flavor, architecture), flavor, architecture)
                    release = '6.12.118-0-' + flavor[6:]
                    paths = module.kernel_metadata_paths(flavor, release)
                    self.assertEqual(set(payload), {'/boot/vmlinuz-' + flavor[6:],
                        '/lib/modules/' + release + '/kernel/test.ko', *paths.values()})
                    release_body = (release + '\n').encode()
                    self.assertEqual(payload[paths['release']], {'sha256': module.digest(release_body),
                        'size': len(release_body), 'mode': 0o644, 'uid': 0, 'gid': 0})

    def test_metadata_release_requires_exact_version_and_one_lf(self):
        path = 'usr/share/kernel/virt/kernel.release'
        for body in (b'6.12.118-0-virt', b'6.12.118-0-virt\r\n', b'6.12.118-0-virt\n\n',
                     b'6.12.119-0-virt\n', b'6.12.118-0-lts\n', b''):
            with self.subTest(body=body), self.assertRaises(ValueError):
                self.parse(self.metadata_apk(changes={path: {'body': body}}))

    def test_metadata_archive_cannot_expand_paths_or_admit_foreign_owners_and_links(self):
        paths = module.kernel_metadata_paths('linux-virt', '6.12.118-0-virt')
        for path in paths.values():
            for options in ({'uid': 1}, {'gid': 1}, {'mode': 0o666}, {'mode': 0o4755},
                            {'type': tarfile.SYMTYPE, 'linkname': '/etc/passwd'},
                            {'type': tarfile.LNKTYPE, 'linkname': '/boot/vmlinuz-virt'}):
                with self.subTest(path=path, options=options), self.assertRaises(ValueError):
                    self.parse(self.metadata_apk(changes={path.lstrip('/'): options}))
        for wrong in ('boot/config-6.12.119-0-virt', 'boot/System.map-6.12.118-0-lts',
                      'usr/share/kernel/lts/kernel.release', 'usr/share/kernel/virt/unreviewed',
                      '../usr/share/kernel/virt/kernel.release'):
            with self.subTest(path=wrong), self.assertRaises(ValueError):
                self.parse(self.metadata_apk(changes={'usr/share/kernel/virt/kernel.release': {'name': wrong}}))
        for name, options in (('usr/local', {'type': tarfile.DIRTYPE}), ('usr/share/kernel/lts', {'type': tarfile.DIRTYPE}),
                              ('usr/share/kernel/virt/kernel.release', {})):
            with self.subTest(extra=name), self.assertRaises(ValueError):
                self.parse(self.metadata_apk(extra=[(name, b'', options)]))

    def test_metadata_journal_proofs_reject_false_types_and_noncanonical_release_digest(self):
        plan = {'flavor': 'linux-virt', 'candidateRelease': '6.12.118-0-virt'}
        path = '/usr/share/kernel/virt/kernel.release'
        body = b'6.12.118-0-virt\n'
        proof = {'sha256': module.digest(body), 'size': len(body), 'mode': 0o644, 'uid': 0, 'gid': 0}
        module.validate_metadata_payload(path, proof, plan)
        for changes in ({'gid': 1}, {'uid': True}, {'size': True}, {'mode': 0o666}, {'mode': 0o4755},
                        {'sha256': 'a' * 64}, {'size': len(body) - 1}, {'unknown': True}):
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                module.validate_metadata_payload(path, {**proof, **changes}, plan)
        with self.assertRaises(ValueError):
            module.validate_metadata_payload('/usr/share/kernel/lts/kernel.release', proof, plan)


class KernelDeviceTreePlanTests(unittest.TestCase):
    def entries(self, flavor='linux-virt'):
        root = 'boot/dtbs-' + flavor[6:]
        return [(root, b'', {'type': tarfile.DIRTYPE, 'mode': 0o755}),
                (root + '/vendor', b'', {'type': tarfile.DIRTYPE, 'mode': 0o755}),
                (root + '/vendor/board.dtb', b'fixture-board-bytes', {})]

    def parse(self, entries, flavor='linux-virt', architecture='aarch64'):
        body = KernelMetadataPlanTests.metadata_apk(self, flavor, architecture, extra=entries)
        return KernelAliasPlanTests.parse_alias_apk(self, body, flavor, architecture)

    def transaction(self, payload, old=None, flavor='linux-virt'):
        return {'plan': {'flavor': flavor}, 'baseline': {'deviceTree': old}, 'payload': payload}

    def test_dtb_parser_proves_every_fixed_flavor_member_only_for_aarch64(self):
        for flavor in ['linux-virt', 'linux-lts']:
            payload = self.parse(self.entries(flavor), flavor)
            root = '/boot/dtbs-' + flavor[6:]
            self.assertEqual(payload[root], {'directory': True, 'mode': 0o755})
            self.assertEqual(payload[root + '/vendor/board.dtb']['sha256'], module.digest(b'fixture-board-bytes'))
            candidate = module.expected_dtb_tree(self.transaction(payload, flavor=flavor))
            self.assertEqual(candidate['entries']['vendor/board.dtb'], payload[root + '/vendor/board.dtb'])
            with self.assertRaises(ValueError): self.parse(self.entries(flavor), flavor, 'x86_64')

    def test_dtb_archive_refuses_wrong_owners_modes_types_links_and_extra_paths(self):
        for which, changes in [(0, {'uid': 1}), (0, {'gid': 1}), (0, {'mode': 0o700}), (0, {'mode': 0o4777}),
                               (0, {'type': tarfile.SYMTYPE, 'linkname': '/boot'}),
                               (2, {'uid': 1}), (2, {'gid': 1}), (2, {'mode': 0o755}), (2, {'mode': 0o666}),
                               (2, {'type': tarfile.SYMTYPE, 'linkname': '/etc/passwd'}),
                               (2, {'type': tarfile.LNKTYPE, 'linkname': '/boot/vmlinuz-virt'})]:
            entries = self.entries(); name, body, options = entries[which]
            entries[which] = (name, body, {**options, **changes})
            with self.subTest(which=which, changes=changes), self.assertRaises(ValueError): self.parse(entries)
        for path in ['boot/dtbs-lts/vendor/board.dtb', 'boot/dtbs-virt/vendor/board.txt',
                     'boot/dtbs-virt/../outside.dtb', 'boot/dtbs-virt//board.dtb', 'etc/unrelated.dtb']:
            entries = self.entries(); entries[-1] = (path, entries[-1][1], {})
            with self.subTest(path=path), self.assertRaises(ValueError): self.parse(entries)

    def test_dtb_overlay_preserves_complete_tree_and_original_proof_rules(self):
        for flavor in ['linux-virt','linux-lts']:
            root='boot/dtbs-'+flavor[6:]
            overlay=(root+'/vendor/board.dtbo',b'fixture-overlay-bytes',{})
            comma=(root+'/vendor/board,display.dtb',b'fixture-comma-device-tree',{})
            entries=self.entries(flavor)+[overlay,comma]
            payload=self.parse(entries,flavor)
            proof=payload['/'+overlay[0]]
            self.assertEqual(proof,{'sha256':module.digest(overlay[1]),'size':len(overlay[1]),'mode':0o644,'uid':0,'gid':0})
            tree=module.expected_dtb_tree(self.transaction(payload,flavor=flavor))
            self.assertEqual(tree['entries']['vendor/board.dtbo'],proof)
            self.assertEqual(tree['entries']['vendor/board,display.dtb']['sha256'],module.digest(comma[1]))
            with self.assertRaises(ValueError):self.parse(entries,flavor,'x86_64')
            for changes in [{'uid':1},{'gid':1},{'mode':0o755},{'mode':0o666},
                            {'type':tarfile.SYMTYPE,'linkname':'/etc/passwd'},{'type':tarfile.LNKTYPE,'linkname':'/boot/vmlinuz-virt'}]:
                with self.subTest(flavor=flavor,changes=changes),self.assertRaises(ValueError):
                    self.parse(self.entries(flavor)+[(overlay[0],overlay[1],changes)],flavor)
            for changed in [entries+[overlay],entries[1:],entries[:1]+entries[2:]]:
                with self.assertRaises(ValueError):self.parse(changed,flavor)
            for changes in [{'gid':1},{'uid':True},{'size':True},{'sha256':'unknown'},{'symlink':True}]:
                bad=copy.deepcopy(tree);bad['entries']['vendor/board.dtbo'].update(changes)
                with self.assertRaises(ValueError):module.validate_dtb_tree(bad)

    def test_dtb_payload_requires_one_root_closed_parents_and_no_duplicate_members(self):
        entries = self.entries()
        for changed in [entries[1:], [entries[0], entries[2]], entries + [entries[0]], entries + [entries[-1]]]:
            with self.subTest(changed=changed), self.assertRaises(ValueError): self.parse(changed)

    def test_dtb_tree_proof_rejects_false_types_unclosed_paths_unknown_fields_and_copy_intent(self):
        payload = self.parse(self.entries())
        tree = module.expected_dtb_tree(self.transaction(payload))
        cases = [{**tree, 'mode': True}, {**tree, 'mode': 0o777}, {**tree, 'extra': 'untrusted'},
                 {'mode': 0o755, 'entries': {'../outside.dtb': tree['entries']['vendor/board.dtb']}},
                 {'mode': 0o755, 'entries': {'missing/board.dtb': tree['entries']['vendor/board.dtb']}},
                 {'mode': 0o755, 'entries': {'.kernel-copy-board.dtb': tree['entries']['vendor/board.dtb']}}]
        for proof in [{**tree['entries']['vendor/board.dtb'], 'gid': 1},
                      {**tree['entries']['vendor/board.dtb'], 'size': True},
                      {**tree['entries']['vendor/board.dtb'], 'symlink': True}]:
            cases.append({'mode': 0o755, 'entries': {'board.dtb': proof}})
        for changed in cases:
            with self.subTest(changed=changed), self.assertRaises(ValueError): module.validate_dtb_tree(changed)

    def test_dtb_disk_budget_contains_old_new_and_atomic_scratch_and_keeps_tree_caps(self):
        self.assertLessEqual(source.stat().st_size, 128 * 1024, 'the authenticated template byte limit must not grow')
        payload = self.parse(self.entries()); new = module.expected_dtb_tree(self.transaction(payload))
        old = copy.deepcopy(new); old['entries']['vendor/board.dtb']['size'] = 8000
        transaction = self.transaction(payload, old)
        total = module.manifest_size(new['entries'])
        self.assertEqual(module.dtb_reservation(transaction), (2 * (8000 + total + 8000), total + 8000))
        self.assertEqual(module.dtb_reservation(transaction, include_before=False), (2 * (total + 8000), total + 8000))
        oversized = copy.deepcopy(old); oversized['entries']['vendor/board.dtb']['size'] = module.MAX_TREE_BYTES
        oversized['entries']['vendor/second.dtb'] = dict(new['entries']['vendor/board.dtb'])
        with self.assertRaisesRegex(ValueError, '^HARDENING_KERNEL_DISK_LOW$'): module.validate_dtb_tree(oversized)
        with patch.object(module, 'MAX_TREE_FILES', 2), self.assertRaises(ValueError): module.validate_dtb_tree(old)

    def test_dtb_plan_refuses_file_directory_kind_conflicts_before_any_write(self):
        payload = self.parse(self.entries()); old = module.expected_dtb_tree(self.transaction(payload))
        changed = dict(payload)
        changed['/boot/dtbs-virt/vendor/board.dtb'] = {'directory': True, 'mode': 0o755}
        changed['/boot/dtbs-virt/vendor/board.dtb/child.dtb'] = old['entries']['vendor/board.dtb']
        with patch.object(module, 'copy_checked', side_effect=AssertionError('conflict cannot write')), \
                patch.object(module, 'module_destination_directory', side_effect=AssertionError('conflict cannot mkdir')), \
                self.assertRaisesRegex(ValueError, '^HARDENING_KERNEL_BOOT_LAYOUT_UNSUPPORTED$'):
            module.expected_dtb_tree(self.transaction(changed, old))
        self.assertEqual(old, module.expected_dtb_tree(self.transaction(payload)))


class KernelMulticallDispatchTests(unittest.TestCase):
    def test_command_deadline_distinguishes_expired_authority_and_reaps_the_original_child(self):
        for value, timeout, clock, reason in [
                (None, .5, [1, 1, 1], 'HARDENING_KERNEL_STEP_TIMEOUT'),
                ({'expiresAt': 1500}, 8, [1, 1, 2], 'HARDENING_REQUEST_EXPIRED'),
                ({'expiresAt': 100000}, .5, [1, 1, 1], 'HARDENING_KERNEL_STEP_TIMEOUT')]:
            with self.subTest(reason=reason, value=value), ExitStack() as stack:
                original = copy.deepcopy(value); reaped = []
                process = types.SimpleNamespace(pid=987, wait=lambda **options: reaped.append(options))
                stack.enter_context(patch.object(module.subprocess, 'Popen', return_value=process))
                for name, number in [('P_PID', 1), ('WEXITED', 2), ('WNOHANG', 4), ('WNOWAIT', 8)]:
                    stack.enter_context(patch.object(module.os, name, number, create=True))
                stack.enter_context(patch.object(module.os, 'waitid', return_value=None, create=True))
                stack.enter_context(patch.object(module.signal, 'SIGKILL', 9, create=True))
                kill = stack.enter_context(patch.object(module.os, 'killpg', create=True))
                stack.enter_context(patch.object(module.time, 'time', side_effect=clock))
                stack.enter_context(patch.object(module.time, 'monotonic', side_effect=[0, 1]))
                with self.assertRaisesRegex(ValueError, '^' + reason + '$'):
                    module.command(['/usr/bin/fixed-command'], timeout=timeout, value=value)
                kill.assert_called_once_with(987, signal.SIGKILL)
                self.assertEqual(reaped, [{'timeout': 2}]); self.assertEqual(value, original)

    def test_depmod_child_umask_is_fixed_without_changing_parent_or_other_children(self):
        cases = [(['/sbin/depmod', '-a', '6.12.118-0-virt'], 0o022),
                 (['/sbin/kmod', 'depmod', '-a', '6.12.118-0-virt'], 0o022),
                 (['/bin/busybox', 'depmod', '-a', '6.12.118-0-virt'], 0o022),
                 (['/sbin/kmod', '--version'], -1), (['/bin/busybox', 'reboot'], -1),
                 (['/usr/bin/mkinitfs', '--help'], -1), (['/usr/bin/python3', '-c', 'pass'], -1)]
        for args, expected in cases:
            with self.subTest(args=args), ExitStack() as stack:
                captured = []
                def popen(actual, **options):
                    captured.append((actual, options))
                    return types.SimpleNamespace(pid=987, wait=lambda **_: 0)
                stack.enter_context(patch.object(module.subprocess, 'Popen', side_effect=popen))
                stack.enter_context(patch.object(module, 'command_group_alive', return_value=False))
                stack.enter_context(patch.object(module.os, 'umask', side_effect=AssertionError('parent umask must never change')))
                for name, value in [('P_PID', 1), ('WEXITED', 2), ('WNOHANG', 4), ('WNOWAIT', 8), ('CLD_EXITED', 1)]:
                    stack.enter_context(patch.object(module.os, name, value, create=True))
                stack.enter_context(patch.object(module.os, 'waitid', return_value=types.SimpleNamespace(si_code=1, si_status=0), create=True))
                original = list(args)
                self.assertEqual(module.command(args, timeout=3), b'')
                self.assertEqual(len(captured), 1); self.assertEqual(captured[0][1].get('umask', -1), expected)
                self.assertEqual(args, original)

    def test_signed_generated_metadata_still_requires_original_mode_and_complete_proof(self):
        config = '/boot/config-virt'; proof = {'sha256': 'a'*64, 'size': 17, 'mode': 0o644, 'uid': 0, 'gid': 0}
        transaction = {'candidateArtifacts': {config: {'sha256': 'b'*64}}, 'candidateModules': {'modules.alias': dict(proof)},
                       'baseline': {'config': config, 'artifacts': {config: {'sha256': 'b'*64}}},
                       'plan': {'candidateRelease': '6.12.118-0-virt', 'flavor': 'linux-virt'},
                       'payload': {'/lib/modules/6.12.118-0-virt/modules.alias': proof}}
        with patch.object(module, 'expected_dtb_tree', return_value=None):
            self.assertIsNone(module.signed_output_metadata(transaction))
            for key, changed in [('mode', 0o600), ('sha256', 'c'*64), ('size', 18), ('uid', 1), ('gid', 1)]:
                transaction['candidateModules']['modules.alias'] = {**proof, key: changed}
                with self.subTest(field=key), self.assertRaisesRegex(ValueError, '^HARDENING_KERNEL_PACKAGE_PAYLOAD_INCOMPLETE$'):
                    module.signed_output_metadata(transaction)

    def test_canonical_kmod_uses_only_fixed_depmod_argv0_without_mutating_caller_or_other_commands(self):
        for args, expected, executable in [
                (['/usr/bin/kmod', 'depmod', '-a', '6.18.65-0-virt'], ['depmod', '-a', '6.18.65-0-virt'], '/usr/bin/kmod'),
                (['/bin/busybox', 'depmod', '-a', '6.18.65-0-virt'], ['/bin/busybox', 'depmod', '-a', '6.18.65-0-virt'], None),
                (['/sbin/depmod', '-a', '6.18.65-0-virt'], ['/sbin/depmod', '-a', '6.18.65-0-virt'], None),
                (['/usr/bin/kmod', '--version'], ['/usr/bin/kmod', '--version'], None),
                (['/usr/bin/kmod', 'reboot'], ['/usr/bin/kmod', 'reboot'], None)]:
            with self.subTest(program=args[0], executable=executable), ExitStack() as stack:
                original = list(args); captured = []
                def popen(actual, **options):
                    captured.append((actual, options))
                    options['stdout'].write(b'bounded original output'); options['stdout'].flush()
                    return types.SimpleNamespace(pid=987, wait=lambda **_: 0)
                stack.enter_context(patch.object(module.subprocess, 'Popen', side_effect=popen))
                stack.enter_context(patch.object(module, 'command_group_alive', return_value=False))
                stack.enter_context(patch.object(module, 'LOCK_FD', 91))
                for name, value in [('P_PID', 1), ('WEXITED', 2), ('WNOHANG', 4), ('WNOWAIT', 8), ('CLD_EXITED', 1)]:
                    stack.enter_context(patch.object(module.os, name, value, create=True))
                stack.enter_context(patch.object(module.os, 'waitid', return_value=types.SimpleNamespace(si_code=1, si_status=0), create=True))
                self.assertEqual(module.command(args, timeout=3, stdout_only=True), b'bounded original output')
                self.assertEqual(args, original); self.assertEqual(len(captured), 1)
                actual, options = captured[0]
                self.assertEqual(actual, expected); self.assertEqual(options.get('executable'), executable)
                if executable is None:self.assertIs(actual, args); self.assertNotIn('executable', options)
                else:self.assertIsNot(actual, args)
                self.assertEqual(options['env'], {'PATH': module.PATH_ENV, 'LC_ALL': 'C'})
                self.assertEqual(options['pass_fds'], (91,)); self.assertIs(options['start_new_session'], True)


@unittest.skipUnless(os.name == 'posix' and hasattr(os, 'waitid') and hasattr(os, 'getuid') and os.getuid() == 0,
                     'requires isolated Linux subprocess fixtures')
class KernelCommandTests(unittest.TestCase):
    def test_real_depmod_generates_original0644_under_parent0077_and_other_child_stays_private(self):
        # The real depmod writes only this disposable -b tree; no live module
        # directory is changed. Also exercise Python's native Popen umask.
        tool = module.trusted_program('depmod')
        with tempfile.TemporaryDirectory(prefix='incudal-depmod-child-mask-', dir='/var/lib') as directory:
            root = Path(directory); release = '6.12.118-0-virt'
            modules = root/'lib/modules'/release; modules.mkdir(parents=True)
            for name in ['modules.order', 'modules.builtin', 'modules.builtin.modinfo']:
                (modules/name).write_bytes(b'')
            original = os.umask(0o077)
            try:
                module.command([*module.kernel_tool_command({'tools': {'depmod': tool}}, 'depmod'), '-b', str(root), '-a', release], timeout=8)
                alias = modules/'modules.alias'
                self.assertTrue(alias.is_file()); self.assertEqual(stat.S_IMODE(alias.stat().st_mode), 0o644)
                private = root/'private-other-child'
                module.command([sys.executable, '-c', 'from pathlib import Path;import sys;Path(sys.argv[1]).write_bytes(b"private")', str(private)], timeout=8)
                self.assertEqual(stat.S_IMODE(private.stat().st_mode), 0o600)
                self.assertEqual(os.umask(0o077), 0o077, 'depmod must not alter its parent umask')
            finally:
                os.umask(original)

    def test_real_canonical_kmod_help_dispatch_matches_the_original_depmod_alias(self):
        tool = module.trusted_program('depmod'); canonical = Path(tool['path'])
        if canonical.name != 'kmod':self.skipTest('the native host uses another depmod provider')
        before = module.file_proof(canonical)
        alias = shutil.which('depmod', path=module.PATH_ENV)
        self.assertEqual(Path(alias).resolve(strict=True), canonical)
        expected = module.subprocess.run([alias, '--help'], capture_output=True, timeout=3,
                                  env={'PATH': module.PATH_ENV, 'LC_ALL': 'C'})
        self.assertEqual(expected.returncode, 0); self.assertLessEqual(len(expected.stdout) + len(expected.stderr), 16384)
        self.assertEqual(module.command([str(canonical), 'depmod', '--help'], timeout=3), expected.stdout + expected.stderr)
        self.assertEqual(module.file_proof(canonical), before)

    def inventory_output_program(self, directory, stdout, stderr, exit_code=0):
        program = Path(directory) / 'apk-output'
        program.write_text('\n'.join(['#!' + sys.executable, 'import sys',
            "assert sys.argv[1:] == ['info', '-v']",
            'sys.stdout.buffer.write(' + repr(stdout) + ')',
            'sys.stderr.buffer.write(' + repr(stderr) + ')',
            'sys.exit(' + repr(exit_code) + ')']) + '\n')
        program.chmod(0o700)
        return program

    def test_real_inventory_parses_captured_206_rows_without_stderr_cache_warnings(self):
        self.assertEqual(hashlib.sha256(APK3_CAPTURED_INFO_STDOUT).hexdigest(),
                         'e9f876f704888d9f2eefc76d2ee3915d33870690af3d0b79d2233124027ee83a')
        self.assertEqual(hashlib.sha256(APK3_CAPTURED_INFO_STDERR).hexdigest(),
                         '898266b4812c8101de86bea810308b9497b2e205222f2e60aeced796154356d7')
        with tempfile.TemporaryDirectory(prefix='incudal-kernel-inventory-streams-', dir='/var/lib') as directory:
            program = self.inventory_output_program(directory, APK3_CAPTURED_INFO_STDOUT, APK3_CAPTURED_INFO_STDERR)
            with patch.object(module, 'trusted_program', return_value={'path': str(program)}):
                inventory = module.installed_packages()
            self.assertEqual(len(inventory), 206)
            self.assertEqual(inventory['linux-virt'], '6.18.58-r0')
            self.assertEqual(inventory['alpine-base'], '3.24.3-r0')

    def test_real_inventory_still_rejects_invalid_stdout_with_expected_stderr(self):
        outputs = [b'', APK3_CAPTURED_INFO_STDOUT + b'linux-virt-6.18.58-r0\n',
            APK3_CAPTURED_INFO_STDOUT + APK3_CAPTURED_INFO_STDERR, b'\xff',
            b''.join(('fixture-' + str(at) + '-1.0-r0\n').encode() for at in range(3001))]
        for output in outputs:
            with self.subTest(bytes=len(output)), tempfile.TemporaryDirectory(
                    prefix='incudal-kernel-inventory-invalid-', dir='/var/lib') as directory:
                program = self.inventory_output_program(directory, output, APK3_CAPTURED_INFO_STDERR)
                with patch.object(module, 'trusted_program', return_value={'path': str(program)}), \
                        self.assertRaises((ValueError, UnicodeDecodeError)):
                    module.installed_packages()

    def test_real_inventory_cannot_accept_valid_rows_after_nonzero_exit(self):
        with tempfile.TemporaryDirectory(prefix='incudal-kernel-inventory-nonzero-', dir='/var/lib') as directory:
            program = self.inventory_output_program(directory, APK3_CAPTURED_INFO_STDOUT, APK3_CAPTURED_INFO_STDERR, 7)
            with patch.object(module, 'trusted_program', return_value={'path': str(program)}) as lookup, \
                    self.assertRaisesRegex(ValueError, '^HARDENING_KERNEL_PREPARE_FAILED$'):
                module.installed_packages()
            self.assertEqual(lookup.call_count, 1, 'nonzero exit cannot be treated as an inventory timeout')

    def test_real_stdout_only_keeps_the_combined_four_mib_output_limit(self):
        for stdout_size, stderr_size in [(0, 4 * 1024 * 1024 + 1),
                                        (2 * 1024 * 1024 + 1, 2 * 1024 * 1024 + 1)]:
            program = ('import sys;sys.stdout.buffer.write(b"x"*' + str(stdout_size) + ');'
                       'sys.stderr.buffer.write(b"y"*' + str(stderr_size) + ')')
            with self.subTest(stdout_size=stdout_size, stderr_size=stderr_size), \
                    self.assertRaisesRegex(ValueError, '^HARDENING_KERNEL_PREPARE_FAILED$'):
                module.command([sys.executable, '-c', program], timeout=8, stdout_only=True)
        self.assertEqual(module.command([sys.executable, '-c',
            'import sys;sys.stderr.buffer.write(b"y"*(4*1024*1024))'], timeout=8, stdout_only=True), b'')

    def test_real_stdout_only_still_reaps_a_detached_writer_before_reply(self):
        with tempfile.TemporaryDirectory(prefix='incudal-kernel-stdout-group-', dir='/var/lib') as directory:
            record = Path(directory) / 'original-child.json'
            try:
                with patch.object(module.subprocess, 'Popen', side_effect=self.ready_popen(record, allow_exited_parent=True)), \
                        self.assertRaisesRegex(ValueError, '^HARDENING_KERNEL_CHILD_PENDING$'):
                    module.command(self.background_command(record, False), timeout=4, stdout_only=True)
                self.assertTrue(record.exists())
                deadline = time.monotonic() + 1
                while self.child_alive(record) and time.monotonic() < deadline:
                    time.sleep(.02)
                self.assertFalse(self.child_alive(record), 'stdout-only selection cannot bypass process-group cleanup')
            finally:
                self.cleanup_child(record)

    def inventory_program(self, directory, with_child):
        record, attempts = Path(directory) / 'original-child.json', Path(directory) / 'attempts'
        child = ('import json,os,sys,time;from pathlib import Path;'
                 'raw=Path("/proc/self/stat").read_text();fields=raw[raw.rfind(") ")+2:].split();'
                 'Path(sys.argv[1]).write_text(json.dumps({"pid":os.getpid(),"start":fields[19]}));'
                 'time.sleep(30)')
        lines = ['#!' + sys.executable, 'import json,os,subprocess,sys,time', 'from pathlib import Path',
                 "assert sys.argv[1:] == ['info', '-v']", 'attempts=Path(' + repr(str(attempts)) + ')',
                 'record=Path(' + repr(str(record)) + ')', 'if not attempts.exists():', "    attempts.write_text('first')"]
        if with_child:
            lines += ['    subprocess.Popen([sys.executable,"-c",' + repr(child) + ',str(record)],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)',
                      '    deadline=time.monotonic()+10', '    while not record.exists() and time.monotonic()<deadline: time.sleep(.01)',
                      '    assert record.exists()',
                      '    raw=Path("/proc/self/stat").read_text();fields=raw[raw.rfind(") ")+2:].split()',
                      '    record.with_name(record.name+".parent-ready").write_text(json.dumps({"pid":os.getpid(),"start":fields[19]}))']
        lines += ['    time.sleep(30)', 'else:', '    print("linux-virt-6.18.58-r0\\nbaselayout-3.7.0-r0")']
        program = Path(directory) / 'apk'
        program.write_text('\n'.join(lines) + '\n')
        program.chmod(0o700)
        return program, record

    def test_real_inventory_retry_reaps_first_group_before_second_lookup(self):
        with tempfile.TemporaryDirectory(prefix='incudal-kernel-inventory-', dir='/var/lib') as directory:
            program, record = self.inventory_program(directory, True)
            original_command = module.command
            budgets, lookups = [], []

            def lookup(name):
                self.assertEqual(name, 'apk')
                if lookups:
                    self.assertFalse(self.child_alive(record), 'the first writer must be stopped before accepting a retry tool')
                lookups.append(name)
                return {'path': str(program), 'proof': module.file_proof(program)}

            def command(args, timeout, value, *, stdout_only):
                self.assertIs(stdout_only, True)
                budgets.append(timeout)
                # The exact 8/20 budgets are checked above; shorten only this
                # synthetic sleeping process fixture, preserving real cleanup.
                if len(budgets) == 1:
                    with patch.object(module.subprocess, 'Popen', side_effect=self.ready_popen(record)):
                        return original_command(args, timeout=2, value=value, stdout_only=stdout_only)
                return original_command(args, timeout=4, value=value, stdout_only=stdout_only)

            try:
                with patch.object(module, 'trusted_program', side_effect=lookup), patch.object(module, 'command', side_effect=command):
                    self.assertEqual(module.installed_packages(), {'linux-virt': '6.18.58-r0', 'baselayout': '3.7.0-r0'})
                self.assertEqual(budgets, [8, 20])
                self.assertEqual(len(lookups), 2)
                self.assertTrue(record.exists())
                self.assertFalse(self.child_alive(record))
            finally:
                self.cleanup_child(record)

    def test_real_inventory_timeout_cannot_extend_original_request_expiry(self):
        with tempfile.TemporaryDirectory(prefix='incudal-kernel-expiry-', dir='/var/lib') as directory:
            program, record = self.inventory_program(directory, False)
            request = base_request()
            request['expiresAt'] = int(time.time() * 1000) + 2000
            original_expiry = request['expiresAt']
            original_popen = module.subprocess.Popen
            processes = []

            def popen(*args, **kwargs):
                process = original_popen(*args, **kwargs)
                processes.append(process)
                return process

            with patch.object(module, 'trusted_program', return_value={'path': str(program)}) as lookup, \
                    patch.object(module.subprocess, 'Popen', side_effect=popen):
                with self.assertRaisesRegex(ValueError, '^HARDENING_REQUEST_EXPIRED$'):
                    module.installed_packages(request)
            self.assertEqual(lookup.call_count, 1, 'expired authority cannot resolve a second retry executable')
            self.assertEqual(len(processes), 1)
            self.assertTrue(all(process.poll() is not None for process in processes))
            self.assertEqual(request['expiresAt'], original_expiry)

    def child_alive(self, record):
        if not record.exists():
            return False
        identity = json.loads(record.read_text())
        try:
            raw = Path('/proc/' + str(identity['pid']) + '/stat').read_text()
        except (FileNotFoundError, ProcessLookupError):
            return False
        fields = raw[raw.rfind(') ') + 2:].split()
        return fields[19] == identity['start'] and fields[0] not in {'Z', 'X'}

    def test_exited_proc_stat_is_dead_but_permission_errors_remain_failures(self):
        with tempfile.TemporaryDirectory(prefix='incudal-kernel-command-', dir='/var/lib') as directory:
            record=Path(directory)/'known-fixture.json'
            record.write_text(json.dumps({'pid':12345,'start':'100'}))
            original=Path.read_text
            def read_with_error(error):
                def read(path,*args,**kwargs):
                    if path==Path('/proc/12345/stat'):raise error
                    return original(path,*args,**kwargs)
                return read
            for error in (FileNotFoundError(errno.ENOENT,'fixture has exited'),
                          ProcessLookupError(errno.ESRCH,'fixture has exited')):
                with patch.object(Path,'read_text',autospec=True,side_effect=read_with_error(error)):
                    self.assertFalse(self.child_alive(record))
            with patch.object(Path,'read_text',autospec=True,side_effect=read_with_error(PermissionError(errno.EACCES,'fixture access refused'))):
                with self.assertRaises(PermissionError):self.child_alive(record)

    def cleanup_child(self, record):
        if not self.child_alive(record):
            return
        identity = json.loads(record.read_text())
        arguments = Path('/proc/' + str(identity['pid']) + '/cmdline').read_bytes().split(b'\0')
        self.assertIn(str(record).encode(), arguments, 'only this exact synthetic test child may be terminated')
        os.kill(identity['pid'], signal.SIGKILL)
        deadline = time.monotonic() + 2
        while self.child_alive(record) and time.monotonic() < deadline:
            time.sleep(.02)
        self.assertFalse(self.child_alive(record))

    def ready_popen(self, record, allow_exited_parent=False):
        native = module.subprocess.Popen
        parent_record = record.with_name(record.name + '.parent-ready')
        def spawn(*args, **kwargs):
            self.assertIs(kwargs.get('start_new_session'), True)
            process = native(*args, **kwargs)
            deadline = time.monotonic() + 10
            try:
                while time.monotonic() < deadline:
                    # Keep the leader unreaped: command() owns its PID/group.
                    exited = os.waitid(os.P_PID, process.pid, os.WEXITED | os.WNOHANG | os.WNOWAIT)
                    if exited is not None and not (allow_exited_parent and exited.si_code == os.CLD_EXITED and exited.si_status == 0):
                        self.fail('controlled fixture parent exited before writer-ready acknowledgement')
                    try:
                        child = json.loads(record.read_text())
                        parent = json.loads(parent_record.read_text())
                        child_raw = Path('/proc/' + str(child['pid']) + '/stat').read_text()
                        parent_raw = Path('/proc/' + str(process.pid) + '/stat').read_text()
                        child_fields = child_raw[child_raw.rfind(') ') + 2:].split()
                        parent_fields = parent_raw[parent_raw.rfind(') ') + 2:].split()
                        arguments = Path('/proc/' + str(child['pid']) + '/cmdline').read_bytes().split(b'\0')
                    except (FileNotFoundError, ProcessLookupError, json.JSONDecodeError):
                        time.sleep(.01)
                        continue
                    self.assertEqual(set(child), {'pid', 'start'})
                    self.assertEqual(set(parent), {'pid', 'start'})
                    self.assertIs(type(child['pid']), int)
                    self.assertEqual(parent['pid'], process.pid)
                    self.assertEqual(parent['start'], parent_fields[19])
                    self.assertEqual(child['start'], child_fields[19])
                    self.assertEqual(int(child_fields[2]), process.pid)
                    self.assertNotIn(child_fields[0], {'Z', 'X'})
                    self.assertIn(str(record).encode(), arguments)
                    return process
                self.fail('controlled writer-ready handshake exceeded its fixed 10-second setup bound')
            except BaseException:
                try:
                    os.killpg(process.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                process.wait(timeout=2)
                raise
        return spawn

    def background_command(self, record, wait):
        child = ('import json,os,sys,time;from pathlib import Path;'
                 'raw=Path("/proc/self/stat").read_text();fields=raw[raw.rfind(") ")+2:].split();'
                 'Path(sys.argv[1]).write_text(json.dumps({"pid":os.getpid(),"start":fields[19]}));'
                 'time.sleep(30)')
        parent = ('import json,os,subprocess,sys,time;from pathlib import Path;'
                  'subprocess.Popen([sys.executable,"-c",sys.argv[1],sys.argv[2]],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL);'
                  'record=Path(sys.argv[2]);deadline=time.monotonic()+10\n'
                  'while not record.exists() and time.monotonic()<deadline: time.sleep(.01)\n'
                  'assert record.exists()\n'
                  'raw=Path("/proc/self/stat").read_text();fields=raw[raw.rfind(") ")+2:].split()\n'
                  'record.with_name(record.name+".parent-ready").write_text(json.dumps({"pid":os.getpid(),"start":fields[19]}))\n' +
                  ('time.sleep(30)\n' if wait else ''))
        return [sys.executable, '-c', parent, child, str(record)]

    def test_real_timeout_terminates_the_command_group_before_replay(self):
        with tempfile.TemporaryDirectory(prefix='incudal-kernel-command-', dir='/var/lib') as directory:
            record = Path(directory) / 'original-child.json'
            try:
                with patch.object(module.subprocess, 'Popen', side_effect=self.ready_popen(record)), \
                        self.assertRaisesRegex(ValueError, '^HARDENING_KERNEL_STEP_TIMEOUT$'):
                    module.command(self.background_command(record, True), timeout=2)
                self.assertTrue(record.exists(), 'the background writer started before the parent timed out')
                deadline = time.monotonic() + 1
                while self.child_alive(record) and time.monotonic() < deadline:
                    time.sleep(.02)
                self.assertFalse(self.child_alive(record), 'a timed-out generator cannot retain its writer or task lock')
            finally:
                self.cleanup_child(record)

    def test_real_successful_parent_cannot_leave_a_detached_writer_in_its_group(self):
        with tempfile.TemporaryDirectory(prefix='incudal-kernel-command-', dir='/var/lib') as directory:
            record = Path(directory) / 'original-child.json'
            try:
                with patch.object(module.subprocess, 'Popen', side_effect=self.ready_popen(record, allow_exited_parent=True)), \
                        self.assertRaisesRegex(ValueError, '^HARDENING_KERNEL_CHILD_PENDING$'):
                    module.command(self.background_command(record, False), timeout=4)
                self.assertTrue(record.exists())
                deadline = time.monotonic() + 1
                while self.child_alive(record) and time.monotonic() < deadline:
                    time.sleep(.02)
                self.assertFalse(self.child_alive(record))
            finally:
                self.cleanup_child(record)

    def test_real_output_and_failure_keep_fixed_error_boundaries(self):
        program = 'import sys;sys.stdout.buffer.write(b"original-out");sys.stderr.buffer.write(b"original-error")'
        self.assertEqual(module.command([sys.executable, '-c', program], timeout=3), b'original-outoriginal-error')
        with self.assertRaisesRegex(ValueError, '^HARDENING_KERNEL_PREPARE_FAILED$'):
            module.command([sys.executable, '-c', program + ';sys.exit(1)'], timeout=3)

    def test_real_oversized_output_is_refused_without_reading_it_into_the_reply(self):
        with self.assertRaisesRegex(ValueError, '^HARDENING_KERNEL_PREPARE_FAILED$'):
            module.command([sys.executable, '-c', 'import sys;sys.stdout.buffer.write(b"x"*(5*1024*1024))'], timeout=3)


@unittest.skipUnless(os.name == 'posix' and hasattr(os, 'getuid') and os.getuid() == 0, 'requires isolated Linux root tool-link fixtures')
class KernelToolLinkFilesystemTests(unittest.TestCase):
    def fixture(self, depmod_provider='kmod'):
        stack = ExitStack()
        root = Path(stack.enter_context(tempfile.TemporaryDirectory(prefix='kernel-tool-link-unit-', dir='/var/lib'))).resolve()
        root.chmod(0o700)
        binaries, links = root / 'bin', root / 'sbin'
        binaries.mkdir(mode=0o755); links.mkdir(mode=0o755)
        for name in ['kmod', 'busybox', 'incus', 'unknown']:
            path = binaries / name
            path.write_bytes(('non-executed fixture ' + name).encode()); path.chmod(0o755)
        (links / 'depmod').symlink_to('../bin/' + depmod_provider)
        (links / 'reboot').symlink_to('../bin/busybox')
        stack.enter_context(patch.object(module, 'PATH_ENV', str(links) + ':' + str(binaries)))
        # These cases only resolve paths and construct argv, never invoke a tool.
        stack.enter_context(patch.object(module, 'command', side_effect=AssertionError('tool-link fixture cannot execute commands')))
        stack.enter_context(patch.object(module.subprocess, 'Popen', side_effect=AssertionError('tool-link fixture cannot launch processes')))
        baseline = {'tools': {name: module.trusted_program(name) for name in ['depmod', 'reboot', 'incus']}}
        return stack, root, baseline

    def test_real_root_links_keep_exact_canonical_proofs_and_fixed_multicall_applets(self):
        for provider in ['kmod', 'busybox']:
            with self.subTest(provider=provider):
                stack, root, baseline = self.fixture(provider)
                with stack:
                    before = copy.deepcopy(baseline)
                    self.assertEqual(module.kernel_tool_command(baseline, 'depmod'), [str(root / 'bin' / provider), 'depmod'])
                    self.assertEqual(module.kernel_tool_command(baseline, 'reboot'), [str(root / 'bin/busybox'), 'reboot'])
                    self.assertEqual(baseline, before)
                    for name, proof in baseline['tools'].items():
                        self.assertEqual(module.trusted_program(name), proof)

    def test_real_changed_link_target_or_any_other_tool_content_refuses_original_baseline(self):
        for change in ['depmod-link', 'reboot-link', 'other-tool']:
            with self.subTest(change=change):
                stack, root, baseline = self.fixture()
                with stack:
                    if change == 'other-tool':
                        (root / 'bin/incus').write_bytes(b'changed non-executed fixture')
                    else:
                        name = change.removesuffix('-link'); path = root / 'sbin' / name
                        path.unlink(); path.symlink_to('../bin/' + ('busybox' if name == 'depmod' else 'kmod'))
                    with self.assertRaisesRegex(ValueError, '^HARDENING_KERNEL_SOURCE_CHANGED$'):
                        module.kernel_tool_command(baseline, 'depmod')

    def test_real_unknown_provider_untrusted_link_owner_or_writable_tool_is_refused(self):
        for change in ['unknown-provider', 'link-owner', 'writable-tool']:
            with self.subTest(change=change):
                stack, root, baseline = self.fixture('unknown' if change == 'unknown-provider' else 'kmod')
                with stack:
                    if change == 'link-owner': os.lchown(root / 'sbin/depmod', 65534, 65534)
                    elif change == 'writable-tool': (root / 'bin/kmod').chmod(0o777)
                    with self.assertRaisesRegex(ValueError, '^HARDENING_KERNEL_UNTRUSTED_PATH$'):
                        module.kernel_tool_command(baseline, 'depmod')


@unittest.skipUnless(os.name == 'posix' and hasattr(os, 'getuid') and os.getuid() == 0, 'requires isolated Linux root alias fixtures')
class KernelModuleAliasFilesystemTests(unittest.TestCase):
    def tree(self, parent, name, flavor):
        root = Path(parent) / name;root.mkdir(mode=0o755)
        kernel = root / 'kernel';kernel.mkdir(mode=0o755)
        module_file = kernel / 'test.ko';module_file.write_bytes(b'ordinary module bytes');module_file.chmod(0o644)
        os.symlink('/boot/vmlinuz-' + flavor[6:], root / 'vmlinuz')
        return root

    def test_manifest_backup_and_idempotent_copy_never_follow_kernel_alias(self):
        for flavor in ['linux-virt', 'linux-lts']:
            with self.subTest(flavor=flavor), tempfile.TemporaryDirectory(prefix='incudal-kernel-alias-', dir='/var/lib') as directory:
                root = Path(directory);root.chmod(0o700)
                source = self.tree(root, 'source', flavor)
                destination = root / 'backup'
                original_stat, original_proof = os.stat, module.file_proof
                def no_boot_stat(path, *args, **kwargs):
                    self.assertFalse(str(path).startswith('/boot/vmlinuz-'), 'alias target must never be statted')
                    return original_stat(path, *args, **kwargs)
                def ordinary_proof(path, *args, **kwargs):
                    self.assertNotEqual(Path(path).name, 'vmlinuz', 'alias must not use the regular reader')
                    self.assertFalse(str(path).startswith('/boot/vmlinuz-'))
                    return original_proof(path, *args, **kwargs)
                with patch.object(module.os, 'stat', side_effect=no_boot_stat), patch.object(module, 'file_proof', side_effect=ordinary_proof):
                    manifest = module.module_manifest(source, flavor=flavor)
                    self.assertEqual(manifest['vmlinuz'], module.module_alias_metadata(flavor))
                    module.copy_modules(source, destination, manifest, flavor=flavor)
                    self.assertEqual(module.module_manifest(destination, flavor=flavor), manifest)
                    copied_before = (destination / 'vmlinuz').lstat()
                    module.copy_modules(source, destination, manifest, flavor=flavor)
                    self.assertEqual(module.module_alias_identity((destination / 'vmlinuz').lstat()),
                                     module.module_alias_identity(copied_before))
                self.assertEqual(os.readlink(destination / 'vmlinuz'), '/boot/vmlinuz-' + flavor[6:])
                self.assertFalse((destination / '.kernel-copy-vmlinuz').exists())

    def test_link_reader_requires_context_and_rejects_foreign_or_relative_targets(self):
        for target in ['/boot/vmlinuz-lts', '/boot/vmlinuz-evil', '../../boot/vmlinuz-virt', '/boot/../boot/vmlinuz-virt']:
            with self.subTest(target=target), tempfile.TemporaryDirectory(prefix='incudal-kernel-alias-', dir='/var/lib') as directory:
                root = Path(directory);root.chmod(0o700)
                path = root / 'vmlinuz';os.symlink(target, path)
                before = path.lstat()
                with self.assertRaises(ValueError):
                    module.module_alias_proof(path, 'linux-virt')
                self.assertEqual(os.readlink(path), target)
                self.assertEqual(module.module_alias_identity(path.lstat()), module.module_alias_identity(before))
        with tempfile.TemporaryDirectory(prefix='incudal-kernel-alias-', dir='/var/lib') as directory:
            root = Path(directory);root.chmod(0o700)
            tree = self.tree(root, 'tree', 'linux-virt')
            with self.assertRaises(ValueError):
                module.module_manifest(tree)

    def test_manifest_refuses_nested_alias_and_other_symlinks(self):
        for name in ['kernel/vmlinuz', 'kernel/test-link.ko', 'other']:
            with self.subTest(name=name), tempfile.TemporaryDirectory(prefix='incudal-kernel-alias-', dir='/var/lib') as directory:
                root = Path(directory);root.chmod(0o700)
                tree = self.tree(root, 'tree', 'linux-virt')
                (tree / 'vmlinuz').unlink()
                os.symlink('/boot/vmlinuz-virt', tree / name)
                with self.assertRaises(ValueError):
                    module.module_manifest(tree, flavor='linux-virt')
                self.assertEqual(os.readlink(tree / name), '/boot/vmlinuz-virt')

    def test_link_reader_refuses_foreign_owner_and_hardlinked_symlink(self):
        for change in ['owner', 'hardlink']:
            with self.subTest(change=change), tempfile.TemporaryDirectory(prefix='incudal-kernel-alias-', dir='/var/lib') as directory:
                root = Path(directory);root.chmod(0o700)
                path = root / 'vmlinuz';os.symlink('/boot/vmlinuz-virt', path)
                if change == 'owner':
                    os.lchown(path, 65534, 65534)
                else:
                    os.link(path, root / 'hardlinked-alias', follow_symlinks=False)
                with self.assertRaises(ValueError):
                    module.module_alias_proof(path, 'linux-virt')
                self.assertEqual(os.readlink(path), '/boot/vmlinuz-virt')

    def test_link_reader_rejects_same_literal_replacement_during_readlink(self):
        with tempfile.TemporaryDirectory(prefix='incudal-kernel-alias-', dir='/var/lib') as directory:
            root = Path(directory);root.chmod(0o700)
            source = root / 'source';source.mkdir(mode=0o700)
            path = source / 'vmlinuz';os.symlink('/boot/vmlinuz-virt', path)
            original = os.readlink
            def replace_on_read(link):
                target = original(link)
                path.rename(root / 'retained-original-link');os.symlink(target, path)
                return target
            with patch.object(module.os, 'readlink', side_effect=replace_on_read), \
                    self.assertRaisesRegex(ValueError, '^HARDENING_KERNEL_SOURCE_CHANGED$'):
                module.module_alias_proof(path, 'linux-virt')
            self.assertEqual(original(path), '/boot/vmlinuz-virt')

    def test_copy_refuses_unknown_destination_and_wrong_destination_name(self):
        for kind in ['regular', 'foreign-link', 'wrong-name']:
            with self.subTest(kind=kind), tempfile.TemporaryDirectory(prefix='incudal-kernel-alias-', dir='/var/lib') as directory:
                root = Path(directory);root.chmod(0o700)
                source = self.tree(root, 'source', 'linux-virt') / 'vmlinuz'
                output = root / 'output';output.mkdir(mode=0o700)
                destination = output / ('unknown' if kind == 'wrong-name' else 'vmlinuz')
                if kind == 'regular':
                    destination.write_bytes(b'preserve unknown destination');destination.chmod(0o600)
                elif kind == 'foreign-link':
                    os.symlink('/boot/vmlinuz-evil', destination)
                with self.assertRaises(ValueError):
                    module.copy_module_alias(source, destination, module.module_alias_metadata('linux-virt'), 'linux-virt')
                if kind == 'regular':
                    self.assertEqual(destination.read_bytes(), b'preserve unknown destination')
                elif kind == 'foreign-link':
                    self.assertEqual(os.readlink(destination), '/boot/vmlinuz-evil')
                else:
                    self.assertFalse(os.path.lexists(destination))

    def test_exclusive_alias_copy_refuses_a_creation_race_and_preserves_the_other_link(self):
        with tempfile.TemporaryDirectory(prefix='incudal-kernel-alias-', dir='/var/lib') as directory:
            root = Path(directory);root.chmod(0o700)
            source = self.tree(root, 'source', 'linux-virt') / 'vmlinuz'
            output = root / 'output';output.mkdir(mode=0o700);destination = output / 'vmlinuz'
            native = os.symlink
            def race(target, path):
                native('/boot/vmlinuz-evil', path)
                return native(target, path)
            with patch.object(module.os, 'symlink', side_effect=race), \
                    self.assertRaisesRegex(ValueError, '^HARDENING_KERNEL_COPY_CHANGED$'):
                module.copy_module_alias(source, destination, module.module_alias_metadata('linux-virt'), 'linux-virt')
            self.assertEqual(os.readlink(destination), '/boot/vmlinuz-evil')

    def test_copy_detects_source_replacement_after_exclusive_creation(self):
        with tempfile.TemporaryDirectory(prefix='incudal-kernel-alias-', dir='/var/lib') as directory:
            root = Path(directory);root.chmod(0o700)
            source = self.tree(root, 'source', 'linux-virt') / 'vmlinuz'
            output = root / 'output';output.mkdir(mode=0o700);destination = output / 'vmlinuz'
            native = os.symlink
            def replace_source(target, path):
                native(target, path)
                source.rename(root / 'retained-original-link');native('/boot/vmlinuz-virt', source)
            with patch.object(module.os, 'symlink', side_effect=replace_source), \
                    self.assertRaisesRegex(ValueError, '^HARDENING_KERNEL_SOURCE_CHANGED$'):
                module.copy_module_alias(source, destination, module.module_alias_metadata('linux-virt'), 'linux-virt')
            self.assertEqual(os.readlink(source), '/boot/vmlinuz-virt')
            self.assertEqual(os.readlink(destination), '/boot/vmlinuz-virt')


class KernelSignedMetadataWorkTests(unittest.TestCase):
    def fixture(self):
        proof={'sha256':'a'*64,'size':17,'mode':0o644,'uid':0,'gid':0};config='/boot/grub/grub.cfg'
        release='6.18.67-0-virt';modules={'kernel/module-'+str(n)+'.ko':dict(proof)for n in range(6000)}
        return {'plan':{'flavor':'linux-virt','candidateRelease':release},
            'baseline':{'config':config,'artifacts':{config:dict(proof)},'deviceTree':None},
            'candidateArtifacts':{config:dict(proof)},'candidateModules':modules,
            'payload':{'/lib/modules/'+release+'/'+name:dict(proof)for name in modules}}

    def test_large_signed_tree_keeps_every_proof_with_bounded_metadata_path_validation(self):
        state=self.fixture();before=module.encoded(state)
        with patch.object(module,'kernel_metadata_paths',wraps=module.kernel_metadata_paths)as metadata:
            module.signed_output_metadata(state)
        self.assertEqual(metadata.call_count,1);self.assertEqual(module.encoded(state),before)

    def test_large_tree_still_rejects_changed_proof_unknown_payload_and_extra_module(self):
        for change in ('proof','payload','extra','boot'):
            state=self.fixture()
            if change=='proof':state['candidateModules']['kernel/module-0.ko']['sha256']='b'*64
            elif change=='payload':state['payload']['/etc/unknown']={'sha256':'a'*64,'size':17,'mode':0o644,'uid':0,'gid':0}
            elif change=='extra':state['candidateModules']['kernel/unknown.ko']=dict(state['candidateModules']['kernel/module-0.ko'])
            else:state['candidateArtifacts']['/boot/grub/grub.cfg']['sha256']='b'*64
            with self.subTest(change=change),self.assertRaises(ValueError):module.signed_output_metadata(state)

    def test_release_metadata_keeps_exact_body_version_and_permissions(self):
        for invalid in (False,True):
            state=self.fixture();body=(state['plan']['candidateRelease']+'\n').encode()
            proof={'sha256':module.digest(body),'size':len(body),'mode':0o644,'uid':0,'gid':0}
            if invalid:proof['sha256']='b'*64
            state['payload']['/usr/share/kernel/virt/kernel.release']=proof
            if invalid:
                with self.assertRaisesRegex(ValueError,'^HARDENING_KERNEL_PACKAGE_FORMAT_UNSUPPORTED$'):module.signed_output_metadata(state)
            else:module.signed_output_metadata(state)


class KernelGrubScratchTests(unittest.TestCase):
    """Execute the actual generator branch; native journal/commit tests are separate."""
    def control(self, refusal=None):
        program = ast.parse(source.read_text(encoding='utf8'))
        stage = next(node for node in program.body if isinstance(node, ast.FunctionDef) and node.name == 'stage_boot')
        branch = next(node for node in stage.body if isinstance(node, ast.If) and
                      ast.unparse(node.test) == "state['plan']['bootloader'] == 'grub'")
        code = compile(ast.Module(body=[branch], type_ignores=[]), str(source), 'exec')
        with tempfile.TemporaryDirectory(prefix='kernel-grub-control-') as name:
            root = Path(name); directory = root / 'original-request' / 'staging'; directory.mkdir(parents=True)
            original = b'menuentry stable {\n linux /boot/vmlinuz-virt root=UUID=original console=ttyS0 apparmor=1\n initrd /boot/initramfs-virt\n}\n'
            (directory / 'grub.cfg').write_bytes(original)
            (directory / 'initramfs-virt').write_bytes(b'original staged initramfs')
            baseline = {'arguments': module.linux_arguments(original, 'grub', 'linux-virt'),
                        'tools': {name: {'path': '/sbin/' + name} for name in ('grub-mkconfig', 'grub-script-check')}}
            value = {**base_request(), 'action': 'prepare', 'expectedPlanHash': 'a' * 64}
            state = {'plan': {'bootloader': 'grub', 'flavor': 'linux-virt', 'planHash': 'a' * 64},
                     'identity': module.identity_fields(value), 'prepareHash': module.ZERO, 'phase': 'packages-installed', 'reboot': None}
            journal = root / 'kernel-maintenance.json'; journal.write_bytes(module.encoded(state))
            original_state, original_request = copy.deepcopy(state), copy.deepcopy(value)
            journal_bytes = journal.read_bytes(); staged = {path.name: path.read_bytes() for path in directory.iterdir()}
            commands = []; failure = [refusal]; outputs = []
            def command(args, **options):
                commands.append(args); self.assertIs(options['value'], value)
                if args[0] == '/sbin/grub-mkconfig':
                    self.assertEqual(options['timeout'], 10); self.assertEqual(args[1], '-o')
                    output = Path(args[2]); outputs.append(output)
                    self.assertEqual(output.name, 'grub.cfg')
                    pending = output.with_name(output.name + '.new'); pending.write_bytes(original)
                    if failure[0] in ('expiry', 'generation'):
                        raise ValueError('HARDENING_REQUEST_EXPIRED' if failure[0] == 'expiry' else 'HARDENING_KERNEL_PREPARE_FAILED')
                    if failure[0] == 'arguments': pending.write_bytes(original.replace(b'root=UUID=original', b'root=UUID=changed'))
                    os.replace(pending, output)
                else:
                    self.assertEqual(args, ['/sbin/grub-script-check', str(outputs[-1])]); self.assertEqual(options['timeout'], 8)
                    if failure[0] == 'script': raise ValueError('HARDENING_KERNEL_PREPARE_FAILED')
                return b''
            namespace = {'tempfile': tempfile, 'Path': Path, 'directory': directory, 'baseline': baseline,
                         'configuration': '/boot/grub/grub.cfg', 'state': state, 'value': value, 'command': command,
                         'read': lambda path: Path(path).read_bytes(), 'linux_arguments': module.linux_arguments, 'fail': module.fail,
                         'candidate_path': lambda *args: directory / 'grub.cfg'}
            if refusal:
                expected = {'expiry': 'HARDENING_REQUEST_EXPIRED', 'generation': 'HARDENING_KERNEL_PREPARE_FAILED',
                            'arguments': 'HARDENING_KERNEL_BOOT_ARGUMENTS_CHANGED', 'script': 'HARDENING_KERNEL_PREPARE_FAILED'}[refusal]
                with self.assertRaisesRegex(ValueError, '^' + expected + '$'): exec(code, namespace)
                self.assertEqual({path.name: path.read_bytes() for path in directory.iterdir()}, staged)
                self.assertEqual(list(directory.parent.iterdir()), [directory])
                self.assertEqual(state, original_state); self.assertEqual(value, original_request); self.assertEqual(journal.read_bytes(), journal_bytes)
                failure[0] = None
            exec(code, namespace)
            self.assertEqual({path.name: path.read_bytes() for path in directory.iterdir()}, staged)
            self.assertEqual(list(directory.parent.iterdir()), [directory])
            self.assertTrue(all(output.parent != directory and output.parent.parent == directory.parent for output in outputs))
            self.assertEqual(state, original_state); self.assertEqual(value, original_request); self.assertEqual(journal.read_bytes(), journal_bytes)
            return commands

    def test_generator_expiry_and_failure_cleanup_then_resume_the_same_request(self):
        for refusal in ('expiry', 'generation'):
            with self.subTest(refusal=refusal):
                self.assertEqual(len(self.control(refusal)), 3)

    def test_changed_arguments_and_script_failure_still_refuse_and_leave_no_residue(self):
        self.assertEqual(len(self.control('arguments')), 3)
        self.assertEqual(len(self.control('script')), 4)

    def test_success_preserves_the_original_staged_configuration_and_wire_budget(self):
        self.assertEqual(len(self.control()), 2)


@unittest.skipUnless(os.name == 'posix' and hasattr(os, 'getuid') and os.getuid() == 0, 'requires isolated Linux root filesystem fixtures')
class KernelFilesystemTests(unittest.TestCase):
    def fixture(self, include_alias=False, include_metadata=False, include_dtbs=False, dtbs_present=True):
        stack = ExitStack()
        directory = stack.enter_context(tempfile.TemporaryDirectory(prefix='incudal-kernel-unit-', dir='/var/lib'))
        root, fs = Path(directory), Path(directory) / 'fs'
        root.chmod(0o700)
        fs.mkdir(mode=0o700)
        original_path = Path
        def mapped(value):
            text = str(value)
            return fs / text.lstrip('/') if text.startswith(('/boot/', '/etc/', '/lib/', '/opt/', '/proc/', '/sbin/', '/usr/', '/var/lib/incus/')) else original_path(value)
        def put(path, data, mode=0o644):
            target = mapped(path)
            self.assertTrue(target.is_relative_to(fs), 'every fixture write must stay in its private fake filesystem')
            target.parent.mkdir(parents=True, exist_ok=True, mode=0o755)
            target.write_bytes(data)
            target.chmod(mode)
            return target
        value = base_request()
        if include_dtbs:
            value['architecture'] = 'aarch64'
        boot_id, current_boot, running = value['bootId'], [value['bootId']], ['6.12.100-0-virt']
        put('/etc/incudal-onboarding-id', (value['nodeId'] + '\n').encode())
        put('/etc/apk/world', b'linux-virt\nincus\n')
        put('/etc/apk/repositories', b'https://dl-cdn.alpinelinux.org/alpine/v3.22/main\n')
        put('/etc/alpine-release', b'3.22.2\n')
        put('/lib/apk/db/installed', b'original-db\n')
        put('/proc/cmdline', b'root=UUID=original console=ttyS0 apparmor=1\n')
        put('/proc/sys/kernel/osrelease', running[0].encode())
        before_config = b'menuentry stable {\n linux /boot/vmlinuz-virt root=UUID=original console=ttyS0 apparmor=1\n initrd /boot/initramfs-virt\n}\n'
        put('/boot/grub/grub.cfg', before_config, 0o600)
        put('/boot/vmlinuz-virt', b'old-kernel')
        put('/boot/initramfs-virt', b'old-initramfs')
        put('/lib/modules/6.12.100-0-virt/kernel/test.ko', b'old-module')
        if include_alias:
            os.symlink('/boot/vmlinuz-virt', mapped('/lib/modules/6.12.100-0-virt/vmlinuz'))
        if include_metadata:
            put('/boot/config-6.12.100-0-virt', b'old-config')
            put('/boot/System.map-6.12.100-0-virt', b'old-map')
            put('/usr/share/kernel/virt/kernel.release', b'6.12.100-0-virt\n')
        if include_dtbs and dtbs_present:
            put('/boot/dtbs-virt/vendor/board.dtb', b'old-device-tree')
            put('/boot/dtbs-virt/vendor/obsolete.dtb', b'old-obsolete-tree')
            for path in ['/boot/dtbs-virt', '/boot/dtbs-virt/vendor']:
                mapped(path).chmod(0o755)
        put('/etc/mkinitfs/mkinitfs.conf', b'features="base ext4"\n')
        put('/etc/default/grub', b'GRUB_CMDLINE_LINUX_DEFAULT="console=ttyS0 apparmor=1"\n')
        put('/etc/ssh/ssh_host_ed25519_key.pub', b'fixture-original-public-key\n')
        put('/var/lib/incus/server.crt', b'fixture-original-public-certificate\n')
        identity = {'/etc/incudal-onboarding-id': module.file_proof(mapped('/etc/incudal-onboarding-id')),
                    '/etc/ssh/ssh_host_ed25519_key.pub': module.file_proof(mapped('/etc/ssh/ssh_host_ed25519_key.pub'))}
        tools = {}
        for name in ['apk', 'depmod', 'mkinitfs', 'incus', 'rc-service', 'chronyc', 'reboot', 'grub-mkconfig', 'grub-script-check']:
            path = '/sbin/' + name
            tools[name] = {'path': path, 'proof': module.file_proof(put(path, ('fixture ' + name).encode(), 0o755))}
        inventory = {'linux-virt': '6.12.100-r0', 'incus': '6.20-r0'}
        context_paths = ['/etc/alpine-release', '/etc/apk/world', '/etc/apk/repositories', '/lib/apk/db/installed']
        context = lambda: {path: module.file_proof(mapped(path)) for path in context_paths}
        artifact_paths = ['/boot/grub/grub.cfg', '/boot/vmlinuz-virt', '/boot/initramfs-virt']
        def source_transaction(request, target, previous=None):
            installed = inventory['linux-virt']
            candidate = '6.12.118-r0' if installed == '6.12.100-r0' else installed if running[0] != module.version_release(installed, 'linux-virt') else \
                '6.12.' + str(int(installed.split('.')[2].split('-')[0]) + 1) + '-r0'
            candidate_release = module.version_release(candidate, 'linux-virt')
            target.mkdir(mode=0o700)
            (target / 'cache').mkdir(mode=0o700)
            (target / 'cache' / 'APKINDEX.abc.tar.gz').write_bytes(b'synthetic index; no native signature acceptance')
            (target / 'cache' / ('linux-virt-' + candidate + '.apk')).write_bytes(b'synthetic apk; no native signature acceptance')
            for entry in (target / 'cache').iterdir():
                entry.chmod(0o600)
            module.atomic(target / 'repositories', b'https://dl-cdn.alpinelinux.org/alpine/v3.22/main\n')
            plan = {'status': 'available', 'branch': '3.22', 'flavor': 'linux-virt', 'bootloader': 'grub', 'runningRelease': running[0],
                    'installedVersion': installed, 'candidateVersion': candidate, 'candidateRelease': candidate_release, 'planHash': None, 'reason': None}
            payload = {'/boot/vmlinuz-virt': {'sha256': module.digest(b'new-kernel'), 'size': 10, 'mode': 0o644, 'uid': 0, 'gid': 0},
                       '/lib/modules/' + candidate_release + '/kernel/test.ko': {'sha256': module.digest(b'new-module'), 'size': 10, 'mode': 0o644, 'uid': 0, 'gid': 0}}
            if include_alias:
                payload['/lib/modules/' + candidate_release + '/vmlinuz'] = module.module_alias_metadata('linux-virt')
            if include_metadata:
                for path, data in [(('/boot/config-' + candidate_release), b'new-config'),
                                   (('/boot/System.map-' + candidate_release), b'new-map'),
                                   ('/usr/share/kernel/virt/kernel.release', (candidate_release + '\n').encode())]:
                    payload[path] = {'sha256': module.digest(data), 'size': len(data), 'mode': 0o644, 'uid': 0, 'gid': 0}
            transaction = {'plan': plan, 'context': context(), 'installed': dict(inventory), 'expectedInstalled': {**inventory, 'linux-virt': candidate},
                           'baseline': {'bootloader': 'grub', 'config': '/boot/grub/grub.cfg',
                                        'arguments': module.linux_arguments(before_config, 'grub', 'linux-virt'),
                                        'artifacts': {path: module.file_proof(mapped(path)) for path in artifact_paths},
                                        'controls': {path: module.file_proof(mapped(path)) for path in ['/etc/mkinitfs/mkinitfs.conf', '/etc/default/grub']},
                                        'tools': tools, 'modules': module.module_manifest(mapped('/lib/modules/' + running[0]), flavor='linux-virt'),
                                        'identity': identity, 'cmdline': mapped('/proc/cmdline').read_text().strip()},
                           'cache': module.cache_manifest(target / 'cache'), 'payload': payload,
                           'reactivation': installed == candidate, 'staging': None, 'candidateArtifacts': None, 'candidateModules': None}
            if include_metadata:
                transaction['baseline']['packageMetadata'] = module.package_metadata_snapshot('linux-virt', running[0])
            if include_dtbs:
                transaction['baseline']['deviceTree'] = module.dtb_tree('linux-virt')
                for path in ['/boot/dtbs-virt', '/boot/dtbs-virt/vendor']:
                    payload[path] = {'directory': True, 'mode': 0o755}
                for path, body in [('/boot/dtbs-virt/vendor/board.dtb', b'new-device-tree'),
                                   ('/boot/dtbs-virt/vendor/new.dtb', b'new-added-tree')]:
                    payload[path] = {'sha256': module.digest(body), 'size': len(body), 'mode': 0o644, 'uid': 0, 'gid': 0}
                module.expected_dtb_tree(transaction)
            plan['planHash'] = module.digest(module.encoded({key: field for key, field in transaction.items() if key not in {'staging', 'candidateArtifacts', 'candidateModules'}}))
            return plan, transaction
        commands = []
        def command(args, **_):
            commands.append(args)
            program = Path(args[0]).name
            expected, selected_names = inventory['linux-virt'], []
            if program == 'apk' and ('fix' in args or 'upgrade' in args):
                action = 'fix' if 'fix' in args else 'upgrade'
                selected_names = apk3_package_names(args, inventory, action)
                self.assertEqual(selected_names, ['linux-virt'])
                # The original private cache fixes the candidate independently
                # of the bare argv, as the real signed offline solver does.
                cache = Path(args[args.index('--cache-dir') + 1])
                candidates = [entry.name[len('linux-virt-'):-4] for entry in cache.iterdir()
                              if entry.name.startswith('linux-virt-') and entry.name.endswith('.apk')]
                self.assertEqual(len(candidates), 1)
                expected = candidates[0]
                self.assertTrue(module.VERSION.fullmatch(expected))
            if program == 'apk' and '--simulate' in args:
                return ''.join('Reinstalling ' + name + ' (' + expected + ')\n' for name in selected_names).encode() if 'fix' in args else \
                    ('Upgrading linux-virt (' + inventory['linux-virt'] + ' -> ' + expected + ')\n').encode()
            if program == 'apk' and ('upgrade' in args or 'fix' in args):
                inventory['linux-virt'] = expected
                put('/lib/apk/db/installed', b'expected-db\n')
                put('/boot/vmlinuz-virt', b'new-kernel')
                put('/lib/modules/' + module.version_release(expected, 'linux-virt') + '/kernel/test.ko', b'new-module')
                if include_alias:
                    alias = mapped('/lib/modules/' + module.version_release(expected, 'linux-virt') + '/vmlinuz')
                    try:
                        alias.lstat()
                    except FileNotFoundError:
                        os.symlink('/boot/vmlinuz-virt', alias)
                    else:
                        self.assertEqual(os.readlink(alias), '/boot/vmlinuz-virt')
                if include_metadata:
                    for old in ['/boot/config-' + running[0], '/boot/System.map-' + running[0]]:
                        path = mapped(old)
                        self.assertTrue(path.is_relative_to(fs))
                        try:
                            path.unlink()
                        except FileNotFoundError:
                            pass
                    installed_release = module.version_release(expected, 'linux-virt')
                    put('/boot/config-' + installed_release, b'new-config')
                    put('/boot/System.map-' + installed_release, b'new-map')
                    put('/usr/share/kernel/virt/kernel.release', (installed_release + '\n').encode())
                if include_dtbs:
                    obsolete = mapped('/boot/dtbs-virt/vendor/obsolete.dtb')
                    self.assertTrue(obsolete.is_relative_to(fs))
                    if obsolete.exists(): obsolete.unlink()
                    put('/boot/dtbs-virt/vendor/board.dtb', b'new-device-tree')
                    put('/boot/dtbs-virt/vendor/new.dtb', b'new-added-tree')
                    for path in ['/boot/dtbs-virt', '/boot/dtbs-virt/vendor']:
                        mapped(path).chmod(0o755)
                return b'OK\n'
            if program == 'mkinitfs':
                Path(args[args.index('-o') + 1]).write_bytes(b'new-initramfs')
                Path(args[args.index('-o') + 1]).chmod(0o644)
            elif program == 'grub-mkconfig':
                output = Path(args[args.index('-o') + 1])
                output.write_bytes(before_config + b'# generated candidate\n')
                output.chmod(0o600)
            return b''
        def cache_check(state, request):
            self.assertEqual(module.cache_manifest(module.run_directory(state) / 'cache'), state['transaction']['cache'])
        for name, replacement in [('ROOT', root), ('Path', mapped), ('boot', lambda: current_boot[0]), ('source_transaction', source_transaction),
                                  ('empty_remote', lambda *_: None), ('resources', lambda *_: None), ('runtime_identity', lambda: identity),
                                  ('package_context', context), ('installed_packages', lambda *_: dict(inventory)), ('trusted_program', lambda name: tools[name]),
                                  ('command', command), ('check_original_cache', cache_check), ('runtime_services', lambda *_: None)]:
            stack.enter_context(patch.object(module, name, replacement))
        stack.enter_context(patch.object(apparmor_module, 'ROOT', root))
        stack.enter_context(patch.object(module, 'APPARMOR_JOURNAL_GUARD', lambda caller: apparmor_module.assert_apparmor_idle(caller)))
        stack.enter_context(patch.object(module.os, 'uname', return_value=types.SimpleNamespace(machine=value['architecture'], release=running[0])))
        # Release is read dynamically when a simulated different boot arrives.
        stack.enter_context(patch.object(module.os, 'uname', side_effect=lambda: types.SimpleNamespace(machine=value['architecture'], release=running[0])))
        return stack, root, fs, value, current_boot, running, inventory, commands, put

    def prepared(self, value):
        inspected = module.execute(value)
        value = {**value, 'action': 'prepare', 'expectedPlanHash': inspected['plan']['planHash']}
        phases = []
        for _ in range(4):
            receipt = module.execute({**value, 'expiresAt': int(module.time.time() * 1000) + 59000})
            phases.append(receipt['phase'])
        self.assertEqual(phases, ['prepared-artifacts', 'packages-installed', 'boot-staged', 'prepared'])
        return {**value, 'prepareHash': receipt['prepareHash']}, receipt

    def activated(self, value, current_boot, running, put):
        request, _ = self.prepared(value)
        with patch.object(module.subprocess, 'Popen', return_value=object()):
            module.execute({**request, 'action': 'reboot'})
        current_boot[0] = str(uuid.uuid4()); running[0] = '6.12.118-0-virt'
        put('/proc/sys/kernel/osrelease', running[0].encode())
        module.execute({**request, 'action': 'verify'})
        return module.strict_json((module.ROOT / 'kernel-maintenance.json').read_bytes())

    def metadata_artifacts(self, value, root):
        inspected = module.execute(value)
        request = {**value, 'action': 'prepare', 'expectedPlanHash': inspected['plan']['planHash']}
        self.assertEqual(module.execute(request)['phase'], 'prepared-artifacts')
        return request, module.strict_json((root / 'kernel-maintenance.json').read_bytes())

    def test_grub_failures_resume_original_journal_without_polluting_staging(self):
        for refusal in ('expiry', 'generation', 'arguments', 'script'):
            stack, root, fs, value, _, _, inventory, commands, _ = self.fixture()
            with stack, self.subTest(refusal=refusal):
                request, _ = self.metadata_artifacts(value, root)
                self.assertEqual(module.execute(request)['phase'], 'packages-installed')
                journal = root / 'kernel-maintenance.json'; original = module.strict_json(journal.read_bytes())
                original_request = copy.deepcopy(request); original_inventory = dict(inventory)
                original_boot = {path: (fs / path).read_bytes() for path in ('boot/vmlinuz-virt', 'boot/initramfs-virt', 'boot/grub/grub.cfg')}
                command = module.command; outputs = []
                def interrupt(args, **options):
                    program = Path(args[0]).name
                    if program == 'grub-mkconfig':
                        output = Path(args[args.index('-o') + 1]); outputs.append(output)
                        output.with_name(output.name + '.new').write_bytes(b'interrupted native generator output')
                        if refusal in ('expiry', 'generation'):
                            raise ValueError('HARDENING_REQUEST_EXPIRED' if refusal == 'expiry' else 'HARDENING_KERNEL_PREPARE_FAILED')
                    result = command(args, **options)
                    if program == 'grub-mkconfig' and refusal == 'arguments':
                        output.write_bytes(output.read_bytes().replace(b'root=UUID=original', b'root=UUID=changed'))
                    if program == 'grub-script-check' and refusal == 'script': raise ValueError('HARDENING_KERNEL_PREPARE_FAILED')
                    return result
                expected = 'HARDENING_REQUEST_EXPIRED' if refusal == 'expiry' else \
                    'HARDENING_KERNEL_BOOT_ARGUMENTS_CHANGED' if refusal == 'arguments' else 'HARDENING_KERNEL_PREPARE_FAILED'
                with patch.object(module, 'command', interrupt), self.assertRaisesRegex(ValueError, '^' + expected + '$'):
                    module.execute(request)
                after = module.strict_json(journal.read_bytes())
                self.assertEqual(after['phase'], 'packages-installed'); self.assertEqual(after['transaction']['staging'], {'started': True})
                expected_journal = copy.deepcopy(original); expected_journal['transaction']['staging'] = {'started': True}
                self.assertEqual(after, expected_journal)
                staging = module.staging_directory(after)
                self.assertEqual(list(staging.iterdir()), [staging / 'initramfs-virt'])
                self.assertTrue(all(output.parent != staging and not output.parent.exists() for output in outputs))
                self.assertEqual(request, original_request); self.assertEqual(inventory, original_inventory)
                self.assertEqual({path: (fs / path).read_bytes() for path in original_boot}, original_boot)
                installs = sum('fix' in args or 'upgrade' in args for args in commands)
                self.assertEqual(module.execute(request)['phase'], 'boot-staged')
                self.assertEqual(sum('fix' in args or 'upgrade' in args for args in commands), installs)
                self.assertEqual(module.execute(request)['phase'], 'prepared')
                prepared = module.strict_json(journal.read_bytes())
                self.assertEqual(prepared['identity'], original['identity']); self.assertEqual(prepared['plan'], original['plan'])
                self.assertIsNone(prepared['reboot']); self.assertEqual(request, original_request)

    def test_private_staging_checkpoint_never_skips_current_commit_baseline_or_occupancy(self):
        for changed in ('controls', 'occupancy'):
            with self.subTest(changed=changed):
                stack, root, fs, value, _, _, _, _, put = self.fixture()
                with stack:
                    request, _ = self.metadata_artifacts(value, root)
                    self.assertEqual(module.execute(request)['phase'], 'packages-installed')
                    paths = ['boot/vmlinuz-virt', 'boot/initramfs-virt', 'boot/grub/grub.cfg']
                    original = {path: (fs / path).read_bytes() for path in paths}
                    command, appeared = module.command, [False]
                    def generating(args, **options):
                        result = command(args, **options)
                        if Path(args[0]).name == 'mkinitfs':
                            appeared[0] = True
                            if changed == 'controls': put('/etc/default/grub', b'changed-control\n')
                        return result
                    def idle(*_):
                        if changed == 'occupancy' and appeared[0]: module.fail('HARDENING_KERNEL_HOST_OCCUPIED')
                    with patch.object(module, 'command', side_effect=generating), patch.object(module, 'empty_remote', side_effect=idle):
                        staged = module.execute(request)
                        self.assertEqual(staged['phase'], 'boot-staged'); self.assertEqual(staged['prepareHash'], module.ZERO)
                        self.assertEqual({path: (fs / path).read_bytes() for path in paths}, original)
                        reason = 'HARDENING_KERNEL_CONFIGURATION_CHANGED' if changed == 'controls' else 'HARDENING_KERNEL_HOST_OCCUPIED'
                        with self.assertRaisesRegex(ValueError, '^' + reason + '$'): module.execute(request)
                        self.assertEqual({path: (fs / path).read_bytes() for path in paths}, original)
                        saved = module.strict_json((root / 'kernel-maintenance.json').read_bytes())
                        self.assertEqual(saved['phase'], 'boot-staged'); self.assertEqual(saved['prepareHash'], module.ZERO)

    def test_real_transport_manifest_binding_preserves_verified_staging_and_complete_commit(self):
        stack, root, fs, value, _, _, _, _, _ = self.fixture()
        with stack:
            request, _ = self.metadata_artifacts(value, root)
            self.assertEqual(module.execute(request)['phase'], 'packages-installed')
            with patch.object(module, 'module_manifest', module.module_manifest), patch.object(module, 'stage_boot', module.stage_boot):
                apparmor_module.kernel_manifest_bind(module.__dict__)
                apparmor_module.kernel_copy_bind(module.__dict__, 'stage_boot')
                self.assertEqual(module.execute(request)['phase'], 'boot-staged')
                self.assertEqual(module.execute(request)['phase'], 'prepared')

    def test_metadata_is_backed_up_before_apk_and_rollback_keeps_registered_new_release(self):
        stack, root, fs, value, _, _, inventory, commands, _ = self.fixture(include_alias=True, include_metadata=True)
        with stack:
            (fs / 'boot/System.map-6.12.100-0-virt').chmod(0o640)
            request, state = self.metadata_artifacts(value, root)
            before = state['transaction']['baseline']['packageMetadata']
            self.assertEqual(set(before), {'/boot/config-6.12.100-0-virt', '/boot/System.map-6.12.100-0-virt',
                                           '/usr/share/kernel/virt/kernel.release'})
            self.assertFalse(any('fix' in args or 'upgrade' in args for args in commands))
            for path, proof in before.items():
                backup = module.metadata_backup_path(state, path)
                self.assertEqual(module.file_proof(backup, private=True), {**proof, 'mode': 0o600})
                self.assertEqual(backup.lstat().st_nlink, 1)
                self.assertEqual(backup.lstat().st_uid, 0); self.assertEqual(backup.lstat().st_gid, 0)
            for phase in ('packages-installed', 'boot-staged', 'prepared'):
                self.assertEqual(module.execute(request)['phase'], phase)
            self.assertFalse((fs / 'boot/config-6.12.100-0-virt').exists())
            self.assertFalse((fs / 'boot/System.map-6.12.100-0-virt').exists())
            self.assertEqual(module.execute({**request, 'action': 'rollback'})['phase'], 'rolled-back')
            self.assertEqual((fs / 'boot/config-6.12.100-0-virt').read_bytes(), b'old-config')
            self.assertEqual((fs / 'boot/System.map-6.12.100-0-virt').read_bytes(), b'old-map')
            self.assertEqual(stat.S_IMODE((fs / 'boot/System.map-6.12.100-0-virt').lstat().st_mode), 0o640)
            self.assertEqual((fs / 'usr/share/kernel/virt/kernel.release').read_bytes(), b'6.12.118-0-virt\n')
            self.assertEqual((fs / 'boot/config-6.12.118-0-virt').read_bytes(), b'new-config')
            self.assertEqual((fs / 'boot/System.map-6.12.118-0-virt').read_bytes(), b'new-map')
            self.assertEqual((fs / 'boot/vmlinuz-virt').read_bytes(), b'old-kernel')
            self.assertEqual(inventory, {'linux-virt': '6.12.118-r0', 'incus': '6.20-r0'})
            self.assertFalse(any('downgrade' in args for args in commands))

    def test_metadata_none_baseline_does_not_invent_old_files_or_backup_records(self):
        stack, root, fs, value, _, _, _, _, _ = self.fixture(include_metadata=True)
        with stack:
            old_paths = module.kernel_metadata_paths('linux-virt', '6.12.100-0-virt')
            for path in old_paths.values():
                target = fs / path.lstrip('/'); self.assertTrue(target.is_relative_to(fs)); target.unlink()
            request, state = self.metadata_artifacts(value, root)
            self.assertEqual(state['transaction']['baseline']['packageMetadata'], dict.fromkeys(old_paths.values()))
            self.assertEqual(list((module.run_directory(state) / 'metadata-before').iterdir()), [])
            for phase in ('packages-installed', 'boot-staged', 'prepared'):
                self.assertEqual(module.execute(request)['phase'], phase)
            self.assertEqual(module.execute({**request, 'action': 'rollback'})['phase'], 'rolled-back')
            self.assertFalse((fs / old_paths['config'].lstrip('/')).exists())
            self.assertFalse((fs / old_paths['map'].lstrip('/')).exists())
            self.assertEqual((fs / old_paths['release'].lstrip('/')).read_bytes(), b'6.12.118-0-virt\n')

    def test_metadata_backup_interruption_resumes_original_plan_before_any_apk(self):
        stack, root, _, value, _, _, _, commands, _ = self.fixture(include_metadata=True)
        with stack:
            inspected = module.execute(value)
            request = {**value, 'action': 'prepare', 'expectedPlanHash': inspected['plan']['planHash']}
            original_copy, copied = module.copy_checked, []
            def interrupted(source, destination, proof, mode=None):
                result = original_copy(source, destination, proof, mode)
                if destination.parent.name == 'metadata-before':
                    copied.append(destination)
                    raise ValueError('HARDENING_KERNEL_STEP_TIMEOUT')
                return result
            with patch.object(module, 'copy_checked', side_effect=interrupted), self.assertRaisesRegex(ValueError, 'STEP_TIMEOUT'):
                module.execute(request)
            self.assertEqual(len(copied), 1)
            old_backup = module.file_proof(copied[0], private=True)
            self.assertFalse((root / 'kernel-maintenance.json').exists())
            self.assertFalse(any('fix' in args or 'upgrade' in args for args in commands))
            self.assertEqual(module.execute(request)['phase'], 'prepared-artifacts')
            self.assertEqual(module.file_proof(copied[0], private=True), old_backup)
            state = module.strict_json((root / 'kernel-maintenance.json').read_bytes())
            self.assertEqual(state['plan']['planHash'], inspected['plan']['planHash'])
            module.verify_package_metadata_backups(state)

    def test_metadata_backup_tampering_stops_before_package_replay(self):
        for change in ('bytes', 'mode', 'link', 'hardlink'):
            stack, root, fs, value, _, _, inventory, commands, _ = self.fixture(include_metadata=True)
            with stack, self.subTest(change=change):
                request, state = self.metadata_artifacts(value, root)
                backup = module.metadata_backup_path(state, '/boot/config-6.12.100-0-virt')
                if change == 'bytes': backup.write_bytes(b'foreign backup')
                elif change == 'mode': backup.chmod(0o644)
                elif change == 'link':
                    backup.unlink(); os.symlink(fs / 'boot/config-6.12.100-0-virt', backup)
                else: os.link(backup, backup.with_name('foreign-hardlink'))
                offset = len(commands)
                with self.assertRaises(ValueError):
                    module.execute(request)
                self.assertEqual(commands[offset:], [])
                self.assertEqual(inventory['linux-virt'], '6.12.100-r0')
                if change == 'bytes': self.assertEqual(backup.read_bytes(), b'foreign backup')
                elif change == 'link': self.assertTrue(backup.is_symlink())

    def test_metadata_apk_file_and_database_commit_orders_replay_exact_original_package(self):
        for registered_expected in (False, True):
            stack, root, fs, value, _, _, inventory, commands, put = self.fixture(include_metadata=True)
            with stack, self.subTest(registered_expected=registered_expected):
                request, state = self.metadata_artifacts(value, root)
                for path in ('boot/config-6.12.100-0-virt', 'boot/System.map-6.12.100-0-virt'):
                    target = fs / path; self.assertTrue(target.is_relative_to(fs)); target.unlink()
                put('/boot/config-6.12.118-0-virt', b'new-config')
                put('/boot/System.map-6.12.118-0-virt', b'new-map')
                put('/usr/share/kernel/virt/kernel.release', b'6.12.118-0-virt\n')
                if registered_expected:
                    inventory['linux-virt'] = '6.12.118-r0'; put('/lib/apk/db/installed', b'expected-db\n')
                self.assertEqual(module.execute(request)['phase'], 'packages-installed')
                module.verify_package_metadata(state['transaction'])
                actual = [args for args in commands if '--simulate' not in args and ('fix' in args or 'upgrade' in args)]
                self.assertEqual(len(actual), 1); self.assertEqual('fix' in actual[0], registered_expected)
                self.assertEqual(actual[0][-1], 'linux-virt'); self.assertIn('--no-network', actual[0])
                self.assertEqual(inventory['linux-virt'], '6.12.118-r0')

    def test_metadata_rollback_uses_original_inventory_after_interrupted_file_commit(self):
        for registered_expected in (False, True):
            stack, root, fs, value, _, _, inventory, commands, put = self.fixture(include_metadata=True)
            with stack, self.subTest(registered_expected=registered_expected):
                request, _ = self.metadata_artifacts(value, root)
                for path in ('boot/config-6.12.100-0-virt', 'boot/System.map-6.12.100-0-virt'):
                    target = fs / path; self.assertTrue(target.is_relative_to(fs)); target.unlink()
                put('/boot/config-6.12.118-0-virt', b'new-config')
                put('/boot/System.map-6.12.118-0-virt', b'new-map')
                put('/usr/share/kernel/virt/kernel.release', b'6.12.118-0-virt\n')
                if registered_expected:
                    inventory['linux-virt'] = '6.12.118-r0'; put('/lib/apk/db/installed', b'expected-db\n')
                offset, original_inventory = len(commands), dict(inventory)
                self.assertEqual(module.execute({**request, 'action': 'rollback'})['phase'], 'rolled-back')
                self.assertEqual(inventory, original_inventory)
                self.assertEqual(commands[offset:], [])
                self.assertEqual((fs / 'boot/config-6.12.100-0-virt').read_bytes(), b'old-config')
                self.assertEqual((fs / 'boot/System.map-6.12.100-0-virt').read_bytes(), b'old-map')
                release = b'6.12.118-0-virt\n' if registered_expected else b'6.12.100-0-virt\n'
                self.assertEqual((fs / 'usr/share/kernel/virt/kernel.release').read_bytes(), release)
                self.assertEqual((fs / 'boot/config-6.12.118-0-virt').read_bytes(), b'new-config')

    def test_metadata_pollution_refuses_rollback_before_any_boot_or_module_restore(self):
        paths = ['/boot/config-6.12.100-0-virt', '/boot/System.map-6.12.100-0-virt',
                 '/usr/share/kernel/virt/kernel.release', '/boot/config-6.12.118-0-virt']
        for path in paths:
            stack, root, fs, value, _, _, _, commands, put = self.fixture(include_metadata=True)
            with stack, self.subTest(path=path):
                request, _ = self.prepared(value)
                put(path, b'foreign administrator edit')
                old_tree = fs / 'lib/modules/6.12.100-0-virt'
                self.assertTrue(old_tree.is_relative_to(fs)); shutil.rmtree(old_tree)
                before = {name: (fs / name).read_bytes() for name in ('boot/vmlinuz-virt', 'boot/initramfs-virt', 'boot/grub/grub.cfg')}
                offset = len(commands)
                with self.assertRaisesRegex(ValueError, 'CONFIGURATION_CHANGED'):
                    module.execute({**request, 'action': 'rollback'})
                self.assertFalse(old_tree.exists(), 'unknown metadata must be rejected before old modules are rewritten')
                self.assertEqual({name: (fs / name).read_bytes() for name in before}, before)
                self.assertEqual((fs / path.lstrip('/')).read_bytes(), b'foreign administrator edit')
                self.assertEqual(commands[offset:], [])

    def test_metadata_copy_race_is_rechecked_before_publishing_the_original_journal(self):
        stack, root, fs, value, _, _, _, commands, put = self.fixture(include_metadata=True)
        with stack:
            inspected = module.execute(value)
            request = {**value, 'action': 'prepare', 'expectedPlanHash': inspected['plan']['planHash']}
            original_copy = module.copy_checked
            def race(source, destination, proof, mode=None):
                result = original_copy(source, destination, proof, mode)
                if destination.parent.name == 'before' and destination.name == 'vmlinuz-virt':
                    put('/boot/config-6.12.100-0-virt', b'foreign administrator edit')
                return result
            with patch.object(module, 'copy_checked', side_effect=race), self.assertRaisesRegex(ValueError, 'CONFIGURATION_CHANGED'):
                module.execute(request)
            self.assertFalse((root / 'kernel-maintenance.json').exists())
            self.assertEqual((fs / 'boot/config-6.12.100-0-virt').read_bytes(), b'foreign administrator edit')
            self.assertFalse(any('fix' in args or 'upgrade' in args for args in commands))

    def test_metadata_backup_and_copy_scratch_are_included_in_disk_reservation(self):
        stack, root, _, value, _, _, _, _, _ = self.fixture(include_metadata=True)
        with stack:
            request, state = self.metadata_artifacts(value, root)
            baseline, transaction = state['transaction']['baseline'], state['transaction']
            records = [*baseline['packageMetadata'].items(), *module.expected_package_metadata(transaction).items()]
            metadata_size = sum(proof['size'] for _, proof in records if proof is not None)
            boot_metadata = sum(proof['size'] for path, proof in records if path.startswith('/boot/') and proof is not None)
            expected_root = module.manifest_size(baseline['modules']) * 2 + module.manifest_size(transaction['cache']) + \
                module.manifest_size(baseline['artifacts']) * 2 + metadata_size * 2 + 64 * 1024 * 1024
            expected_boot = module.manifest_size(baseline['artifacts']) * 2 + boot_metadata * 2 + 16 * 1024 * 1024
            with patch.object(module, 'resources') as reserve:
                module.save_before(state, request)
            self.assertEqual(reserve.call_args_list[0].args, (expected_root, expected_boot))

    def test_metadata_disk_shortfall_refuses_all_backups_and_apk_on_both_filesystems(self):
        native_resources = module.resources
        old_stack, old_root, _, old_value, _, _, _, _, _ = self.fixture()
        with old_stack, patch.object(module, 'resources') as reserve:
            self.metadata_artifacts(old_value, old_root)
            old_root_budget, old_boot_budget = reserve.call_args_list[0].args
        for shortage in ('root', 'boot'):
            stack, root, fs, value, _, _, inventory, commands, _ = self.fixture(include_metadata=True)
            with stack, self.subTest(shortage=shortage):
                original_metadata = module.package_metadata_snapshot('linux-virt', '6.12.100-0-virt')
                original_boot = {name: (fs / name).read_bytes() for name in ('boot/vmlinuz-virt', 'boot/initramfs-virt', 'boot/grub/grub.cfg')}
                original_db = (fs / 'lib/apk/db/installed').read_bytes()
                inspected = module.execute(value)
                request = {**value, 'action': 'prepare', 'expectedPlanHash': inspected['plan']['planHash']}
                def available(path):
                    limit = old_boot_budget if shortage == 'boot' and path == '/boot' else \
                        old_root_budget if shortage == 'root' and path != '/boot' else 1024 * 1024 * 1024
                    return types.SimpleNamespace(f_flag=0, f_bavail=limit, f_frsize=1, f_favail=4096)
                with patch.object(module.os, 'statvfs', side_effect=available), \
                        patch.object(module, 'resources', side_effect=native_resources), \
                        patch.object(module, 'copy_checked', side_effect=AssertionError('low disk must be rejected before any backup copy')), \
                        self.assertRaisesRegex(ValueError, '^HARDENING_DISK_LOW$'):
                    module.execute(request)
                preparation = root / ('kernel-' + request['requestId'])
                self.assertFalse((preparation / 'metadata-before').exists())
                self.assertFalse((preparation / 'before').exists())
                self.assertFalse((preparation / 'old-modules').exists())
                self.assertFalse((root / 'kernel-maintenance.json').exists())
                self.assertEqual(module.package_metadata_snapshot('linux-virt', '6.12.100-0-virt'), original_metadata)
                self.assertEqual({name: (fs / name).read_bytes() for name in original_boot}, original_boot)
                self.assertEqual((fs / 'lib/apk/db/installed').read_bytes(), original_db)
                self.assertEqual(inventory, {'linux-virt': '6.12.100-r0', 'incus': '6.20-r0'})
                self.assertFalse(any('fix' in args or 'upgrade' in args for args in commands))

    def test_metadata_none_baseline_reserves_large_candidate_before_backups_and_before_apk(self):
        native_resources = module.resources
        candidate_size = 40 * 1024 * 1024
        hasher = hashlib.sha256()
        block = b'candidate-metadata' * (1024 * 1024 // len(b'candidate-metadata'))
        remaining = candidate_size
        while remaining:
            part = block[:remaining]
            hasher.update(part); remaining -= len(part)
        for phase in ('before-backup', 'before-apk'):
            for shortage in ('root', 'boot'):
                stack, root, fs, value, _, _, inventory, commands, _ = self.fixture(include_metadata=True)
                with stack, self.subTest(phase=phase, shortage=shortage):
                    for path in module.kernel_metadata_paths('linux-virt', '6.12.100-0-virt').values():
                        target = fs / path.lstrip('/'); self.assertTrue(target.is_relative_to(fs)); target.unlink()
                    original_source = module.source_transaction
                    def candidate(request, directory, previous=None):
                        plan, transaction = original_source(request, directory, previous)
                        # These are declared signed-output proofs in a fake APK
                        # fixture, not a claim of native signature acceptance.
                        for path in ('/boot/config-6.12.118-0-virt', '/boot/System.map-6.12.118-0-virt'):
                            transaction['payload'][path] = {'sha256': hasher.hexdigest(), 'size': candidate_size,
                                                            'mode': 0o644, 'uid': 0, 'gid': 0}
                        plan['planHash'] = None
                        material = {key: field for key, field in transaction.items() if key not in {'staging', 'candidateArtifacts', 'candidateModules'}}
                        plan['planHash'] = module.digest(module.encoded(material))
                        return plan, transaction
                    with patch.object(module, 'source_transaction', side_effect=candidate):
                        inspected = module.execute(value)
                        request = {**value, 'action': 'prepare', 'expectedPlanHash': inspected['plan']['planHash']}
                        if phase == 'before-apk':
                            self.assertEqual(module.execute(request)['phase'], 'prepared-artifacts')
                            state = module.strict_json((root / 'kernel-maintenance.json').read_bytes())
                            self.assertTrue(all(proof is None for proof in state['transaction']['baseline']['packageMetadata'].values()))
                        original_journal = (root / 'kernel-maintenance.json').read_bytes() if (root / 'kernel-maintenance.json').exists() else None
                        original_boot = {name: (fs / name).read_bytes() for name in ('boot/vmlinuz-virt', 'boot/initramfs-virt', 'boot/grub/grub.cfg')}
                        original_db, offset = (fs / 'lib/apk/db/installed').read_bytes(), len(commands)
                        def available(path):
                            free = 32 * 1024 * 1024 if shortage == 'boot' and path == '/boot' else \
                                (300 if phase == 'before-apk' else 128) * 1024 * 1024 if shortage == 'root' and path != '/boot' else 1024 * 1024 * 1024
                            return types.SimpleNamespace(f_flag=0, f_bavail=free // 4096, f_frsize=4096, f_favail=4096)
                        with patch.object(module.os, 'statvfs', side_effect=available), \
                                patch.object(module, 'resources', side_effect=native_resources), \
                                patch.object(module, 'copy_checked', side_effect=AssertionError('candidate shortfall must precede any backup or APK write')), \
                                self.assertRaisesRegex(ValueError, '^HARDENING_DISK_LOW$'):
                            module.execute(request)
                        if phase == 'before-backup':
                            preparation = root / ('kernel-' + request['requestId'])
                            self.assertFalse((preparation / 'metadata-before').exists())
                            self.assertFalse((preparation / 'before').exists())
                            self.assertFalse((preparation / 'old-modules').exists())
                        self.assertEqual((root / 'kernel-maintenance.json').read_bytes() if (root / 'kernel-maintenance.json').exists() else None, original_journal)
                        self.assertEqual({name: (fs / name).read_bytes() for name in original_boot}, original_boot)
                        self.assertEqual((fs / 'lib/apk/db/installed').read_bytes(), original_db)
                        self.assertEqual(inventory, {'linux-virt': '6.12.100-r0', 'incus': '6.20-r0'})
                        self.assertTrue(all(proof is None for proof in module.package_metadata_snapshot('linux-virt', '6.12.100-0-virt').values()))
                        self.assertEqual(commands[offset:], [])

    def test_metadata_interrupted_rollback_resumes_remaining_original_files(self):
        stack, root, fs, value, _, _, inventory, _, _ = self.fixture(include_metadata=True)
        with stack:
            request, _ = self.prepared(value)
            original_copy, calls = module.copy_checked, []
            def interrupted(source, destination, proof, mode=None):
                result = original_copy(source, destination, proof, mode)
                if destination == fs / 'boot/config-6.12.100-0-virt':
                    calls.append(destination)
                    raise ValueError('HARDENING_KERNEL_STEP_TIMEOUT')
                return result
            with patch.object(module, 'copy_checked', side_effect=interrupted), self.assertRaisesRegex(ValueError, 'STEP_TIMEOUT'):
                module.execute({**request, 'action': 'rollback'})
            self.assertEqual(len(calls), 1)
            self.assertEqual((fs / 'boot/config-6.12.100-0-virt').read_bytes(), b'old-config')
            self.assertEqual(module.execute({**request, 'action': 'rollback'})['phase'], 'rolled-back')
            self.assertEqual((fs / 'boot/System.map-6.12.100-0-virt').read_bytes(), b'old-map')
            self.assertEqual((fs / 'usr/share/kernel/virt/kernel.release').read_bytes(), b'6.12.118-0-virt\n')
            self.assertEqual(inventory['linux-virt'], '6.12.118-r0')

    def test_metadata_tampering_blocks_reboot_and_terminal_archive(self):
        for path in ('/boot/config-6.12.118-0-virt', '/boot/System.map-6.12.118-0-virt', '/usr/share/kernel/virt/kernel.release'):
            stack, root, fs, value, current, running, _, _, put = self.fixture(include_metadata=True)
            with stack, self.subTest(path=path):
                request, _ = self.prepared(value)
                put(path, b'foreign metadata')
                with patch.object(module.subprocess, 'Popen') as launch, self.assertRaisesRegex(ValueError, 'PAYLOAD_INCOMPLETE'):
                    module.execute({**request, 'action': 'reboot'})
                launch.assert_not_called()
            stack, root, fs, value, current, running, _, _, put = self.fixture(include_metadata=True)
            with stack, self.subTest(activated_path=path):
                self.activated(value, current, running, put)
                original_journal = (root / 'kernel-maintenance.json').read_bytes()
                put(path, b'foreign metadata')
                fresh = {**value, 'action': 'status', 'requestId': str(uuid.uuid4()), 'bootId': current[0], 'prepareHash': module.ZERO,
                         'expectedPlanHash': 'a' * 64}
                with self.assertRaisesRegex(ValueError, 'PAYLOAD_INCOMPLETE'):
                    module.execute(fresh)
                self.assertEqual((root / 'kernel-maintenance.json').read_bytes(), original_journal)
                self.assertEqual((fs / path.lstrip('/')).read_bytes(), b'foreign metadata')

    def test_metadata_rollback_reactivation_and_next_patch_keep_original_archives(self):
        stack, root, fs, value, current, running, inventory, commands, put = self.fixture(include_alias=True, include_metadata=True)
        with stack:
            original_request, _ = self.prepared(value)
            self.assertEqual(module.execute({**original_request, 'action': 'rollback'})['phase'], 'rolled-back')
            original_journal = (root / 'kernel-maintenance.json').read_bytes()
            world = b'linux-virt\nincus\nlxcfs\n'; put('/etc/apk/world', world)
            fresh = {**value, 'requestId': str(uuid.uuid4()), 'bootId': current[0], 'expectedPlanHash': None}
            offset = len(commands)
            reactivated = self.activated(fresh, current, running, put)
            actual = [args for args in commands[offset:] if '--simulate' not in args and ('fix' in args or 'upgrade' in args)]
            self.assertEqual(len(actual), 1); self.assertIn('fix', actual[0]); self.assertNotIn('upgrade', actual[0])
            self.assertTrue(reactivated['transaction']['reactivation'])
            self.assertEqual((root / ('kernel-maintenance-' + original_request['requestId'] + '.json')).read_bytes(), original_journal)
            self.assertEqual((fs / 'etc/apk/world').read_bytes(), world)
            new_journal = (root / 'kernel-maintenance.json').read_bytes()
            next_value = {**value, 'requestId': str(uuid.uuid4()), 'bootId': current[0], 'expectedPlanHash': None}
            next_request, _ = self.prepared(next_value)
            next_state = module.strict_json((root / 'kernel-maintenance.json').read_bytes())
            self.assertEqual(next_state['plan']['candidateVersion'], '6.12.119-r0')
            self.assertEqual(next_state['transaction']['baseline']['packageMetadata']['/boot/config-6.12.118-0-virt']['sha256'], module.digest(b'new-config'))
            self.assertEqual((root / ('kernel-maintenance-' + fresh['requestId'] + '.json')).read_bytes(), new_journal)
            self.assertEqual(module.execute({**next_request, 'action': 'rollback'})['phase'], 'rolled-back')
            self.assertEqual((fs / 'boot/config-6.12.118-0-virt').read_bytes(), b'new-config')
            self.assertEqual((fs / 'usr/share/kernel/virt/kernel.release').read_bytes(), b'6.12.119-0-virt\n')
            self.assertEqual(inventory['linux-virt'], '6.12.119-r0')

    def test_metadata_journal_exact_keys_and_legacy_no_metadata_hash_are_preserved(self):
        stack, root, _, value, _, _, _, _, _ = self.fixture(include_metadata=True)
        with stack:
            self.prepared(value)
            original = (root / 'kernel-maintenance.json').read_bytes()
            state = module.strict_json(original)
            def rehash(changed):
                transaction = changed['transaction']
                material = {key: field for key, field in transaction.items() if key not in {'staging', 'candidateArtifacts', 'candidateModules'}}
                material['plan'] = {**transaction['plan'], 'planHash': None}
                digest = module.digest(module.encoded(material))
                changed['plan']['planHash'] = transaction['plan']['planHash'] = digest
                changed['identity']['expectedPlanHash'] = digest
            for change in ('extra', 'missing', 'uid', 'gid', 'mode', 'type', 'release'):
                changed = copy.deepcopy(state)
                metadata = changed['transaction']['baseline']['packageMetadata']
                if change == 'extra': metadata['/etc/passwd'] = None
                elif change == 'missing': metadata.pop('/boot/config-6.12.100-0-virt')
                elif change == 'release': changed['transaction']['payload']['/usr/share/kernel/virt/kernel.release']['sha256'] = 'a' * 64
                elif change == 'type': metadata['/boot/config-6.12.100-0-virt'] = False
                else: metadata['/boot/config-6.12.100-0-virt'][change] = 1 if change in {'uid', 'gid'} else 0o777
                rehash(changed)
                with self.subTest(change=change), self.assertRaises(ValueError):
                    module.validate_journal(changed)
                self.assertEqual((root / 'kernel-maintenance.json').read_bytes(), original)
        stack, root, _, value, _, _, _, _, _ = self.fixture(include_alias=True)
        with stack:
            request, _ = self.prepared(value)
            original = (root / 'kernel-maintenance.json').read_bytes()
            state = module.strict_json(original)
            self.assertNotIn('packageMetadata', state['transaction']['baseline'])
            with patch.object(module, 'metadata_proof', side_effect=AssertionError('old journal must not read a new metadata range')):
                self.assertEqual(module.execute({**request, 'action': 'status'})['phase'], 'prepared')
                module.validate_journal(state)
                self.assertEqual((root / 'kernel-maintenance.json').read_bytes(), original)
                self.assertEqual(module.execute({**request, 'action': 'rollback'})['phase'], 'rolled-back')
            after = module.strict_json((root / 'kernel-maintenance.json').read_bytes())
            self.assertNotIn('packageMetadata', after['transaction']['baseline'])
            self.assertEqual(after['plan']['planHash'], state['plan']['planHash'])

    def test_alias_preparation_and_removed_tree_rollback_keep_link_and_original_boot_bytes(self):
        stack, root, fs, value, _current, _running, inventory, _commands, _put = self.fixture(include_alias=True)
        with stack:
            request, _receipt = self.prepared(value)
            state = module.strict_json((root / 'kernel-maintenance.json').read_bytes())
            expected = module.module_alias_metadata('linux-virt')
            self.assertEqual(state['transaction']['baseline']['modules']['vmlinuz'], expected)
            self.assertEqual(state['transaction']['candidateModules']['vmlinuz'], expected)
            backup = module.run_directory(state) / 'old-modules/vmlinuz'
            self.assertEqual(os.readlink(backup), '/boot/vmlinuz-virt')
            old_tree = fs / 'lib/modules/6.12.100-0-virt'
            self.assertTrue(old_tree.is_relative_to(fs))
            shutil.rmtree(old_tree)
            module.execute({**request, 'action': 'rollback', 'expiresAt': int(module.time.time() * 1000) + 59000})
            self.assertEqual((fs / 'boot/vmlinuz-virt').read_bytes(), b'old-kernel')
            self.assertEqual((old_tree / 'kernel/test.ko').read_bytes(), b'old-module')
            self.assertEqual(module.module_alias_proof(old_tree / 'vmlinuz', 'linux-virt'), expected)
            self.assertEqual(inventory['linux-virt'], '6.12.118-r0', 'rollback does not downgrade the installed signed package')

    def test_alias_activation_and_original_boot_fallback_model_keep_full_link_state(self):
        stack, root, fs, value, current_boot, running, _inventory, _commands, put = self.fixture(include_alias=True)
        with stack:
            state = self.activated(value, current_boot, running, put)
            module.validate_journal(state)
            self.assertEqual(state['transaction']['candidateModules']['vmlinuz'], module.module_alias_metadata('linux-virt'))
            current_boot[0] = str(uuid.uuid4());running[0] = '6.12.100-0-virt'
            put('/proc/sys/kernel/osrelease', running[0].encode())
            request = {**value, 'action': 'rollback', 'expectedPlanHash': state['plan']['planHash'],
                       'prepareHash': state['prepareHash'], 'expiresAt': int(module.time.time() * 1000) + 59000}
            module.execute(request)
            restored = module.strict_json((root / 'kernel-maintenance.json').read_bytes())
            self.assertEqual(restored['phase'], 'rolled-back')
            self.assertEqual(os.readlink(fs / 'lib/modules/6.12.100-0-virt/vmlinuz'), '/boot/vmlinuz-virt')
            self.assertEqual((fs / 'boot/vmlinuz-virt').read_bytes(), b'old-kernel')

    def test_journal_keeps_alias_mode_exception_out_of_other_proofs_and_requires_signed_payload_match(self):
        stack, root, _fs, value, _current, _running, _inventory, _commands, _put = self.fixture(include_alias=True)
        with stack:
            self.prepared(value)
            original = (root / 'kernel-maintenance.json').read_bytes()
            state = module.strict_json(original)
            module.validate_journal(state)
            def rehash(changed):
                transaction = changed['transaction']
                material = {key: field for key, field in transaction.items() if key not in {'staging', 'candidateArtifacts', 'candidateModules'}}
                material['plan'] = {**transaction['plan'], 'planHash': None}
                digest = module.digest(module.encoded(material))
                changed['plan']['planHash'] = digest;changed['transaction']['plan']['planHash'] = digest
                changed['identity']['expectedPlanHash'] = digest
            mutations = [
                lambda data: data['transaction']['candidateModules']['vmlinuz'].update(nlink=True),
                lambda data: data['transaction']['candidateModules'].update(vmlinuz=module.module_alias_metadata('linux-lts')),
                lambda data: data['transaction']['candidateArtifacts']['/boot/vmlinuz-virt'].update(mode=0o777),
                lambda data: data['transaction']['candidateModules'].update({'kernel/vmlinuz': data['transaction']['candidateModules'].pop('vmlinuz')}),
                lambda data: data['transaction']['baseline']['modules']['vmlinuz'].update(uid=1),
                lambda data: data['transaction']['payload'].pop('/lib/modules/6.12.118-0-virt/vmlinuz'),
                lambda data: data['transaction']['payload'].update({'/boot/vmlinuz-virt': module.module_alias_metadata('linux-virt')}),
                lambda data: data['transaction']['context'].update({'/etc/alias': module.module_alias_metadata('linux-virt')}),
            ]
            for index, mutate in enumerate(mutations):
                changed = copy.deepcopy(state);mutate(changed);rehash(changed)
                with self.subTest(mutation=index), self.assertRaises(ValueError):
                    module.validate_journal(changed)
                self.assertEqual((root / 'kernel-maintenance.json').read_bytes(), original)

    def saved_apparmor(self, value, phase, customers=None):
        customers = apparmor_request(value)['customers'] if customers is None else customers
        state = {'version': 1, 'phase': phase, 'identity': {'nodeId': value['nodeId'], 'requestId': str(uuid.uuid4()),
            'identityHash': value['identityHash'], 'bootId': str(uuid.uuid4()), 'architecture': value['architecture'],
            'recipe': 'alpine-apparmor-grub-v1', 'customers': customers}, 'beforeHash': 'b' * 64, 'afterHash': 'c' * 64,
            'customerBoot': [{'name': customer['name'], 'guardHash': 'f' * 64} for customer in customers],
            'runlevelBefore': False, 'bootMode': 0o600,
            'grubDefaults': {'beforeHash': 'd' * 64, 'afterHash': 'e' * 64, 'mode': 0o644}}
        state['prepareHash'] = module.digest(json.dumps([state['identity'], state['beforeHash'], state['afterHash'],
            state['runlevelBefore'], state['bootMode'], state['grubDefaults']], sort_keys=True).encode())
        if phase == 'rolled-back':
            state['rolledBackAt'] = 1
        return state

    def cross_recipe_idle(self, value, apparmor=False):
        original_open = os.open
        def only_read(path, flags, *args, **kwargs):
            self.assertFalse(flags & (os.O_WRONLY | os.O_RDWR | os.O_CREAT | os.O_TRUNC | os.O_APPEND),
                             'the cross-recipe guard opens evidence only for reading')
            return original_open(path, flags, *args, **kwargs)
        with ExitStack() as readonly:
            for name in ['boot', 'empty_remote', 'verify_terminal', 'runtime_identity', 'runtime_services',
                         'command', 'execute', 'atomic', 'sync_directory', 'current_request']:
                readonly.enter_context(patch.object(module, name, side_effect=AssertionError('read-only guard called ' + name)))
            for name in ['boot', 'empty_remote', 'command', 'execute', 'atomic', 'require_current_request', 'guest_read',
                         'runlevel_enabled', 'grub_defaults_check', 'environment', 'identity']:
                readonly.enter_context(patch.object(apparmor_module, name, side_effect=AssertionError('read-only AppArmor guard called ' + name)))
            readonly.enter_context(patch.object(module.subprocess, 'Popen', side_effect=AssertionError('read-only guard spawned a process')))
            readonly.enter_context(patch.object(module.fcntl, 'flock', side_effect=AssertionError('read-only guard acquired a second lock')))
            readonly.enter_context(patch.object(module.os, 'open', side_effect=only_read))
            return module.assert_apparmor_idle(value) if apparmor else module.assert_kernel_idle(value)

    def test_cross_recipe_guard_absence_and_every_original_nonterminal(self):
        stack, root, _, value, _, _, _, _, _ = self.fixture()
        with stack:
            caller = apparmor_request(value)
            self.assertIsNone(self.cross_recipe_idle(caller))
            inspected = module.execute(value)
            request = {**value, 'action': 'prepare', 'expectedPlanHash': inspected['plan']['planHash']}
            for phase in ['prepared-artifacts', 'packages-installed', 'boot-staged', 'prepared']:
                receipt = module.execute(request)
                self.assertEqual(receipt['phase'], phase)
                before = (root / 'kernel-maintenance.json').read_bytes()
                with self.assertRaisesRegex(ValueError, '^HARDENING_KERNEL_OTHER_MAINTENANCE$'):
                    self.cross_recipe_idle(caller)
                self.assertEqual((root / 'kernel-maintenance.json').read_bytes(), before)
            with patch.object(module.subprocess, 'Popen', return_value=object()):
                module.execute({**request, 'action': 'reboot', 'prepareHash': receipt['prepareHash']})
            before = (root / 'kernel-maintenance.json').read_bytes()
            with self.assertRaisesRegex(ValueError, '^HARDENING_KERNEL_OTHER_MAINTENANCE$'):
                self.cross_recipe_idle(caller)
            self.assertEqual((root / 'kernel-maintenance.json').read_bytes(), before)

    def test_cross_recipe_activated_guard_keeps_old_request_and_later_customer_changes(self):
        stack, root, _, value, current_boot, running, _, _, put = self.fixture()
        with stack:
            state = self.activated(value, current_boot, running, put)
            before = (root / 'kernel-maintenance.json').read_bytes()
            caller = apparmor_request(value)
            self.assertNotEqual(caller['requestId'], state['identity']['requestId'])
            self.assertNotEqual(caller['bootId'], state['identity']['bootId'])
            put('/boot/grub/grub.cfg', b'later legitimate AppArmor boot configuration\n', 0o600)
            put('/etc/apk/world', b'linux-virt\nincus\nlxcfs\n')
            current_boot[0] = str(uuid.uuid4())
            self.assertIsNone(self.cross_recipe_idle(caller))
            for delta in [{'nodeId': str(uuid.uuid4())}, {'identityHash': 'b' * 64}, {'architecture': 'aarch64'}]:
                with self.subTest(delta=delta), self.assertRaisesRegex(ValueError, '^HARDENING_KERNEL_OTHER_JOURNAL_UNKNOWN$'):
                    self.cross_recipe_idle({**caller, **delta})
            self.assertEqual((root / 'kernel-maintenance.json').read_bytes(), before)
            self.assertFalse((root / ('kernel-maintenance-' + state['identity']['requestId'] + '.json')).exists())

    def test_cross_recipe_rolled_back_guard_accepts_early_and_prepared_originals(self):
        for early in [True, False]:
            with self.subTest(early=early):
                stack, root, _, value, _, _, _, _, _ = self.fixture()
                with stack:
                    if early:
                        inspected = module.execute(value)
                        request = {**value, 'action': 'prepare', 'expectedPlanHash': inspected['plan']['planHash']}
                        self.assertEqual(module.execute(request)['phase'], 'prepared-artifacts')
                    else:
                        request, _ = self.prepared(value)
                    module.execute({**request, 'action': 'rollback'})
                    before = (root / 'kernel-maintenance.json').read_bytes()
                    state = module.strict_json(before)
                    self.assertEqual(state['prepareHash'] == module.ZERO, early)
                    self.assertIsNone(self.cross_recipe_idle(apparmor_request(value)))
                    self.assertEqual((root / 'kernel-maintenance.json').read_bytes(), before)
                    if not early:
                        state['reboot'] = {'issuedAt': 1, 'originalBootId': state['identity']['bootId']}
                        module.atomic(root / 'kernel-maintenance.json', module.encoded(state))
                        self.assertIsNone(self.cross_recipe_idle(apparmor_request(value)))

    def test_cross_recipe_activated_guard_rejects_types_tampering_and_nested_duplicates(self):
        stack, root, _, value, current_boot, running, _, _, put = self.fixture()
        with stack:
            original = self.activated(value, current_boot, running, put)
            mutations = [lambda state: state.update(version=True), lambda state: state.update(version=1.0),
                         lambda state: state.update(phase=[]), lambda state: state.update(phase='unexpected'),
                         lambda state: state.update(prepareHash=module.ZERO), lambda state: state.update(prepareHash='c' * 64),
                         lambda state: state.update(rolledBackAt=1), lambda state: state.update(reboot=None),
                         lambda state: state['reboot'].update(issuedAt=True), lambda state: state['reboot'].update(issuedAt=0),
                         lambda state: state['reboot'].update(originalBootId=str(uuid.uuid4())),
                         lambda state: state['transaction'].update(staging=None),
                         lambda state: state['transaction'].update(staging={'started': 1}),
                         lambda state: state['transaction'].update(candidateArtifacts=None),
                         lambda state: state['transaction'].update(candidateModules={}),
                         lambda state: state['transaction']['candidateArtifacts']['/boot/vmlinuz-virt'].update(uid=True),
                         lambda state: state['transaction']['candidateArtifacts']['/boot/vmlinuz-virt'].update(sha256='c' * 64)]
            for change in mutations:
                state = copy.deepcopy(original); change(state)
                module.atomic(root / 'kernel-maintenance.json', module.encoded(state))
                before = (root / 'kernel-maintenance.json').read_bytes()
                with self.assertRaisesRegex(ValueError, '^HARDENING_[A-Z_]+$'):
                    self.cross_recipe_idle(apparmor_request(value))
                self.assertEqual((root / 'kernel-maintenance.json').read_bytes(), before)
            for data in [module.encoded(original).replace(b'"version":1', b'"version":1,"version":1', 1),
                         module.encoded(original).replace(b'"uid":0', b'"uid":0,"uid":0', 1),
                         b'{"private-source":"https://private.invalid/token=never-output"}']:
                module.atomic(root / 'kernel-maintenance.json', data)
                with self.assertRaisesRegex(ValueError, '^HARDENING_[A-Z_]+$'):
                    self.cross_recipe_idle(apparmor_request(value))
                self.assertEqual((root / 'kernel-maintenance.json').read_bytes(), data)

    def test_cross_recipe_rollback_guard_rejects_false_timestamp_and_false_barrier(self):
        for early in [True, False]:
            stack, root, _, value, _, _, _, _, _ = self.fixture()
            with stack:
                if early:
                    inspected = module.execute(value)
                    request = {**value, 'action': 'prepare', 'expectedPlanHash': inspected['plan']['planHash']}
                    module.execute(request)
                else:
                    request, _ = self.prepared(value)
                module.execute({**request, 'action': 'rollback'})
                original = module.strict_json((root / 'kernel-maintenance.json').read_bytes())
                mutations = [lambda state: state.update(rolledBackAt=True), lambda state: state.update(rolledBackAt=0),
                             lambda state: state.update(rolledBackAt=None), lambda state: state.update(prepareHash='c' * 64),
                             lambda state: state.update(reboot={'issuedAt': True, 'originalBootId': state['identity']['bootId']}),
                             lambda state: state.update(reboot={'issuedAt': 1, 'originalBootId': str(uuid.uuid4())})]
                mutations += [lambda state: state.update(reboot={'issuedAt': 1, 'originalBootId': state['identity']['bootId']})] if early else \
                    [lambda state: state['transaction'].update(staging=None)]
                for change in mutations:
                    state = copy.deepcopy(original); change(state)
                    data = module.encoded(state)
                    module.atomic(root / 'kernel-maintenance.json', data)
                    with self.assertRaisesRegex(ValueError, '^HARDENING_[A-Z_]+$'):
                        self.cross_recipe_idle(apparmor_request(value))
                    self.assertEqual((root / 'kernel-maintenance.json').read_bytes(), data)

    def test_cross_recipe_guard_rejects_public_symlink_hardlink_and_oversize_journals(self):
        for kind in ['public', 'symlink', 'dangling', 'hardlink', 'oversize']:
            with self.subTest(kind=kind):
                stack, root, _, value, _, _, _, _, _ = self.fixture()
                with stack:
                    path = root / 'kernel-maintenance.json'
                    module.atomic(path, b'{}')
                    if kind == 'public':
                        path.chmod(0o644)
                    elif kind in ['symlink', 'dangling']:
                        path.unlink()
                        target = root / 'original-journal.json'
                        if kind == 'symlink':
                            module.atomic(target, b'{}')
                        path.symlink_to(target)
                    elif kind == 'hardlink':
                        os.link(path, root / 'original-journal.json')
                    else:
                        with path.open('r+b') as stream:
                            stream.seek(module.MAX_JOURNAL_BYTES); stream.write(b'x')
                    with self.assertRaisesRegex(ValueError, '^HARDENING_KERNEL_UNTRUSTED_PATH$'):
                        self.cross_recipe_idle(apparmor_request(value))
                    self.assertTrue(path.exists() or path.is_symlink())

    def test_cross_recipe_guard_cannot_treat_unreadable_journal_as_absent(self):
        stack, root, _, value, _, _, _, _, _ = self.fixture()
        with stack:
            original_lstat = Path.lstat
            for journal, apparmor in [(root / 'kernel-maintenance.json', False), (root / 'maintenance.json', True)]:
                module.atomic(journal, b'{}')
                for code in [errno.EACCES, errno.EIO]:
                    def unavailable(path):
                        if path == journal:
                            raise OSError(code, 'fixture unreadable maintenance journal')
                        return original_lstat(path)
                    with self.subTest(code=code, apparmor=apparmor), patch.object(Path, 'lstat', unavailable), \
                            self.assertRaisesRegex(ValueError, '^HARDENING_JOURNAL_CONFLICT$' if apparmor else
                                                   '^HARDENING_KERNEL_OTHER_JOURNAL_UNKNOWN$'):
                        self.cross_recipe_idle(apparmor_request(value), apparmor)
                self.assertEqual(journal.read_bytes(), b'{}')

    def test_paired_apparmor_guard_requires_callback_and_propagates_its_result(self):
        stack, root, _, value, _, _, _, _, _ = self.fixture()
        with stack:
            with patch.object(module, 'APPARMOR_JOURNAL_GUARD', None):
                self.assertIsNone(self.cross_recipe_idle(value, apparmor=True))
                module.atomic(root / 'maintenance.json', b'{}')
                with self.assertRaisesRegex(ValueError, '^HARDENING_KERNEL_OTHER_JOURNAL_UNKNOWN$'):
                    self.cross_recipe_idle(value, apparmor=True)
                self.assertEqual((root / 'maintenance.json').read_bytes(), b'{}')
                (root / 'maintenance.json').unlink()
            calls = []
            def reader(caller):
                calls.append(caller)
            with patch.object(module, 'APPARMOR_JOURNAL_GUARD', reader):
                self.assertIsNone(self.cross_recipe_idle(value, apparmor=True))
            self.assertEqual(calls, [value], 'even absence uses the paired reader when it is available')
            def refused(_caller):
                raise ValueError('HARDENING_KERNEL_OTHER_MAINTENANCE')
            with patch.object(module, 'APPARMOR_JOURNAL_GUARD', refused), \
                    self.assertRaisesRegex(ValueError, '^HARDENING_KERNEL_OTHER_MAINTENANCE$'):
                self.cross_recipe_idle(value, apparmor=True)

    def test_paired_legacy_terminal_guard_uses_original_schema_hash_and_shared_identity(self):
        stack, root, _, value, _, _, _, _, _ = self.fixture()
        with stack:
            path = root / 'maintenance.json'
            for phase in ['customers-restored', 'rolled-back']:
                state = self.saved_apparmor(value, phase)
                self.assertNotEqual(state['identity']['customers'], value['customers'], 'history can include a customer already removed')
                data = module.encoded(state)
                module.atomic(path, data)
                self.assertIsNone(self.cross_recipe_idle(value, apparmor=True))
                self.assertEqual(path.read_bytes(), data)
                for delta in [{'nodeId': str(uuid.uuid4())}, {'identityHash': 'c' * 64}, {'architecture': 'aarch64'}]:
                    with self.subTest(phase=phase, delta=delta), self.assertRaisesRegex(ValueError, '^HARDENING_KERNEL_OTHER_JOURNAL_UNKNOWN$'):
                        self.cross_recipe_idle({**value, **delta}, apparmor=True)
            original = self.saved_apparmor(value, 'customers-restored')
            mutations = [lambda state: state.update(version=True), lambda state: state.pop('customerBoot'),
                         lambda state: state.update(runlevelBefore='false'), lambda state: state.update(bootMode=True),
                         lambda state: state.update(prepareHash='c' * 64), lambda state: state['grubDefaults'].update(mode=True),
                         lambda state: state.update(grubDefaults=None)]
            for change in mutations:
                state = copy.deepcopy(original); change(state)
                if state.get('grubDefaults', {}) is None:
                    state['prepareHash'] = module.digest(json.dumps([state['identity'], state['beforeHash'], state['afterHash'],
                        state['runlevelBefore'], state['bootMode'], None], sort_keys=True).encode())
                data = module.encoded(state)
                module.atomic(path, data)
                with self.assertRaisesRegex(ValueError, '^HARDENING_JOURNAL_CONFLICT$'):
                    self.cross_recipe_idle(value, apparmor=True)
                self.assertEqual(path.read_bytes(), data)

    def test_real_control_plane_sentinels_refuse_before_any_kernel_change(self):
        stack, root, fs, value, _, _, _, commands, put = self.fixture()
        with stack:
            for sentinel in ['/opt/incudal', '/usr/local/sbin/incudal-onboarding-gateway',
                             '/etc/incudal-onboarding-gateway', '/opt/incudal-gateway', '/etc/incudal-gateway']:
                with self.subTest(sentinel=sentinel):
                    path = put(sentinel, b'fixture real control-plane sentinel\n', 0o600)
                    self.assertTrue(path.is_relative_to(fs))
                    with self.assertRaisesRegex(ValueError, '^HARDENING_CONTROL_PLANE_TARGET$'):
                        module.execute(value)
                    self.assertEqual(commands, [])
                    self.assertFalse((root / 'kernel-maintenance.json').exists())
                    path.unlink()

    def test_real_atomic_files_before_package_commit_and_bounded_phases(self):
        stack, root, fs, value, _, _, _, commands, _ = self.fixture()
        with stack:
            request, receipt = self.prepared(value)
            state = json.loads((root / 'kernel-maintenance.json').read_text())
            self.assertEqual(module.validate_journal(state)['phase'], 'prepared')
            self.assertEqual((module.before_path(state, '/boot/vmlinuz-virt')).read_bytes(), b'old-kernel')
            self.assertEqual((fs / 'boot/vmlinuz-virt').read_bytes(), b'new-kernel')
            self.assertEqual(set(receipt), {'version', 'nodeId', 'requestId', 'identityHash', 'originalBootId', 'bootId', 'architecture', 'recipe', 'prepareHash', 'phase', 'plan'})
            self.assertNotEqual(request['prepareHash'], module.ZERO)
            installing = [args for args in commands if 'upgrade' in args and '--simulate' not in args]
            self.assertEqual(len(installing), 1)
            self.assertIn('--no-network', installing[0]); self.assertIn('--no-scripts', installing[0]); self.assertIn('--no-commit-hooks', installing[0])
            self.assertEqual(installing[0].count('--no-scripts'), 1)
            self.assertEqual(installing[0].count('--no-commit-hooks'), 1)

    def test_durable_barrier_lost_launch_reply_and_original_request_single_dispatch(self):
        stack, root, _, value, current_boot, running, _, _, put = self.fixture()
        with stack:
            request, _ = self.prepared(value)
            launches = []
            def start(args, **kwargs):
                launches.append((args, kwargs))
                state = json.loads((root / 'kernel-maintenance.json').read_text())
                self.assertEqual(state['phase'], 'reboot-intent')
                self.assertIsNotNone(state['reboot'])
                raise OSError('fixture lost launch reply')
            with patch.object(module.subprocess, 'Popen', side_effect=start):
                with self.assertRaises(OSError):
                    module.execute({**request, 'action': 'reboot'})
                for _ in range(3):
                    self.assertEqual(module.execute({**request, 'action': 'reboot'})['phase'], 'reboot-intent')
                current_boot[0] = str(uuid.uuid4()); running[0] = '6.12.118-0-virt'
                put('/proc/sys/kernel/osrelease', running[0].encode())
                self.assertEqual(module.execute({**request, 'action': 'verify'})['phase'], 'activated')
                self.assertEqual(module.execute({**request, 'action': 'verify'})['phase'], 'activated')
            self.assertEqual(len(launches), 1); self.assertEqual(launches[0][0], ['/sbin/reboot']); self.assertIn('pass_fds', launches[0][1])

    def test_root_refuses_candidate_or_unknown_boot_as_rollback_authority(self):
        stack, _, _, value, current_boot, running, _, _, _ = self.fixture()
        with stack:
            request, _ = self.prepared(value)
            with patch.object(module.subprocess, 'Popen', return_value=object()):
                module.execute({**request, 'action': 'reboot'})
            with self.assertRaisesRegex(ValueError, 'ROLLBACK_BOOT_UNCONFIRMED'):
                module.execute({**request, 'action': 'rollback'})
            current_boot[0] = str(uuid.uuid4()); running[0] = '6.12.118-0-virt'
            with self.assertRaisesRegex(ValueError, 'ROLLBACK_BOOT_UNCONFIRMED'):
                module.execute({**request, 'action': 'rollback'})

    def test_before_barrier_rollback_preserves_new_package_and_restores_old_boot(self):
        stack, root, fs, value, _, _, inventory, commands, _ = self.fixture()
        with stack:
            request, _ = self.prepared(value)
            rolled = module.execute({**request, 'action': 'rollback'})
            self.assertEqual(rolled['phase'], 'rolled-back')
            self.assertEqual((fs / 'boot/vmlinuz-virt').read_bytes(), b'old-kernel')
            self.assertEqual((fs / 'boot/initramfs-virt').read_bytes(), b'old-initramfs')
            self.assertEqual(inventory['linux-virt'], '6.12.118-r0')
            self.assertTrue((fs / 'lib/modules/6.12.118-0-virt/kernel/test.ko').exists())
            self.assertFalse(any('downgrade' in args for args in commands))
            self.assertIsNone(json.loads((root / 'kernel-maintenance.json').read_text())['reboot'])

    def test_unknown_file_cache_mode_identity_or_plan_bytes_are_preserved(self):
        for change in ['boot', 'cache', 'mode', 'identity', 'plan']:
            stack, root, fs, value, _, _, _, _, put = self.fixture()
            with stack:
                request, _ = self.prepared(value)
                if change == 'boot': put('/boot/vmlinuz-virt', b'unknown admin edit')
                elif change == 'cache':
                    state = json.loads((root / 'kernel-maintenance.json').read_text())
                    cache = module.run_directory(state) / 'cache/linux-virt-6.12.118-r0.apk'; cache.write_bytes(b'unknown cache edit')
                elif change == 'mode': (fs / 'boot/vmlinuz-virt').chmod(0o666)
                elif change == 'identity': put('/etc/incudal-onboarding-id', (str(uuid.uuid4()) + '\n').encode())
                else:
                    state = json.loads((root / 'kernel-maintenance.json').read_text()); state['transaction']['installed']['incus'] = '6.21-r0'
                    (root / 'kernel-maintenance.json').write_text(json.dumps(state))
                launches = []
                with patch.object(module.subprocess, 'Popen', side_effect=lambda *_a, **_kw: launches.append(True)), self.assertRaises((ValueError, AssertionError)):
                    module.execute({**request, 'action': 'reboot'})
                self.assertEqual(launches, [])
                if change == 'boot': self.assertEqual((fs / 'boot/vmlinuz-virt').read_bytes(), b'unknown admin edit')

    def test_interrupted_original_package_file_and_db_commit_orders(self):
        for registered_expected in [False, True]:
            stack, root, fs, value, _, _, inventory, commands, put = self.fixture()
            with stack:
                inspected = module.execute(value)
                request = {**value, 'action': 'prepare', 'expectedPlanHash': inspected['plan']['planHash']}
                self.assertEqual(module.execute(request)['phase'], 'prepared-artifacts')
                if registered_expected:
                    inventory['linux-virt'] = '6.12.118-r0'; put('/lib/apk/db/installed', b'expected-db\n')
                else: put('/boot/vmlinuz-virt', b'new-kernel')
                self.assertEqual(module.execute(request)['phase'], 'packages-installed')
                self.assertEqual((fs / 'boot/vmlinuz-virt').read_bytes(), b'new-kernel')
                actual = [args for args in commands if '--simulate' not in args and ('fix' in args or 'upgrade' in args)]
                self.assertEqual(len(actual), 1); self.assertEqual('fix' in actual[0], registered_expected)
                self.assertEqual(actual[0][-1], 'linux-virt')
                action = 'fix' if registered_expected else 'upgrade'
                simulations = [args for args in commands if '--simulate' in args and action in args]
                self.assertEqual(len(simulations), 2)
                self.assertTrue(all(args[-1] == 'linux-virt' and '--no-network' in args for args in simulations))

    def test_apk3_rollback_reactivation_reinstalls_original_payload_without_new_version(self):
        stack, root, fs, value, current_boot, _, inventory, commands, put = self.fixture()
        with stack:
            original_request, _ = self.prepared(value)
            self.assertEqual(module.execute({**original_request, 'action': 'rollback'})['phase'], 'rolled-back')
            original_journal = (root / 'kernel-maintenance.json').read_bytes()
            self.assertEqual((fs / 'boot/vmlinuz-virt').read_bytes(), b'old-kernel')
            self.assertEqual(inventory['linux-virt'], '6.12.118-r0')
            world = b'linux-virt\nincus\nlxcfs\n'
            put('/etc/apk/world', world)
            fresh = {**value, 'bootId': current_boot[0], 'requestId': str(uuid.uuid4()), 'expectedPlanHash': None}
            inspected = module.execute(fresh)
            self.assertEqual(inspected['plan']['candidateVersion'], '6.12.118-r0')
            request = {**fresh, 'action': 'prepare', 'expectedPlanHash': inspected['plan']['planHash']}
            offset, phases = len(commands), []
            for _ in range(4):
                result = module.execute(request)
                phases.append(result['phase'])
            self.assertEqual(phases, ['prepared-artifacts', 'packages-installed', 'boot-staged', 'prepared'])
            actual = [args for args in commands[offset:] if '--simulate' not in args and ('fix' in args or 'upgrade' in args)]
            self.assertEqual(len(actual), 1)
            self.assertIn('fix', actual[0]); self.assertEqual(actual[0][-1], 'linux-virt')
            self.assertIn('--no-network', actual[0]); self.assertNotIn('upgrade', actual[0])
            self.assertEqual(inventory, {'linux-virt': '6.12.118-r0', 'incus': '6.20-r0'})
            self.assertEqual((fs / 'etc/apk/world').read_bytes(), world)
            self.assertEqual((fs / 'boot/vmlinuz-virt').read_bytes(), b'new-kernel')
            self.assertEqual((root / ('kernel-maintenance-' + original_request['requestId'] + '.json')).read_bytes(), original_journal)
            state = module.strict_json((root / 'kernel-maintenance.json').read_bytes())
            self.assertTrue(state['transaction']['reactivation'])
            self.assertEqual(state['transaction']['expectedInstalled']['linux-virt'], '6.12.118-r0')

    def test_prejournal_backup_interruption_resumes_exact_original_plan(self):
        stack, root, _, value, _, _, _, _, _ = self.fixture()
        with stack:
            inspected = module.execute(value)
            request = {**value, 'action': 'prepare', 'expectedPlanHash': inspected['plan']['planHash']}
            original = module.save_before
            with patch.object(module, 'save_before', side_effect=ValueError('HARDENING_KERNEL_STEP_TIMEOUT')):
                with self.assertRaises(ValueError): module.execute(request)
            self.assertFalse((root / 'kernel-maintenance.json').exists())
            self.assertEqual(module.execute(request)['phase'], 'prepared-artifacts')
            self.assertTrue((root / ('kernel-' + request['requestId']) / 'preparation.json').exists())

    def test_matching_apparmor_nonterminal_journal_blocks_kernel(self):
        stack, root, _, value, _, _, _, _, _ = self.fixture()
        with stack:
            original = self.saved_apparmor(value, 'reboot-intent', customers=[])
            module.atomic(root / 'maintenance.json', module.encoded(original))
            with self.assertRaisesRegex(ValueError, 'OTHER_MAINTENANCE'):
                module.execute(value)
            self.assertFalse((root / 'kernel-maintenance.json').exists())

    def test_terminal_status_and_next_patch_keep_original_evidence_and_current_world(self):
        stack, root, _, value, current_boot, running, inventory, _, put = self.fixture()
        with stack:
            request, _ = self.prepared(value)
            with patch.object(module.subprocess, 'Popen', return_value=object()):
                module.execute({**request, 'action': 'reboot'})
            current_boot[0] = str(uuid.uuid4()); running[0] = '6.12.118-0-virt'
            put('/proc/sys/kernel/osrelease', running[0].encode())
            module.execute({**request, 'action': 'verify'})
            before = (root / 'kernel-maintenance.json').read_bytes()
            put('/etc/apk/world', b'linux-virt\nincus\nlxcfs\n')
            fresh = {**value, 'action': 'status', 'bootId': current_boot[0], 'requestId': str(uuid.uuid4()), 'expectedPlanHash': 'd' * 64}
            self.assertEqual(module.execute(fresh)['phase'], 'absent')
            self.assertEqual((root / 'kernel-maintenance.json').read_bytes(), before, 'ordinary status neither archives nor mutates old terminal evidence')
            inspected = module.execute({**fresh, 'action': 'inspect', 'expectedPlanHash': None})
            self.assertEqual(inspected['plan']['candidateVersion'], '6.12.119-r0')
            next_request = {**fresh, 'action': 'prepare', 'expectedPlanHash': inspected['plan']['planHash']}
            for _ in range(4):
                result = module.execute(next_request)
            self.assertEqual(result['phase'], 'prepared')
            self.assertEqual(inventory['linux-virt'], '6.12.119-r0')
            archived = root / ('kernel-maintenance-' + request['requestId'] + '.json')
            self.assertEqual(archived.read_bytes(), before)

    def test_signed_outputs_cannot_be_replaced_in_a_still_discoverable_prepare_hash(self):
        stack, root, _, value, _, _, _, _, _ = self.fixture()
        with stack:
            self.prepared(value)
            state = json.loads((root / 'kernel-maintenance.json').read_text())
            state['transaction']['candidateArtifacts']['/boot/vmlinuz-virt']['sha256'] = 'c' * 64
            state['prepareHash'] = module.preparation_hash(state)
            with self.assertRaisesRegex(ValueError, 'PAYLOAD_INCOMPLETE'):
                module.validate_journal(state)

    def test_known_partial_copy_resumes_and_unknown_copy_bytes_remain(self):
        stack, root, _, _, _, _, _, _, _ = self.fixture()
        with stack:
            source = root / 'copy-source'; source.write_bytes(b'original signed payload'); source.chmod(0o600)
            target = root / 'copy-target'
            partial = root / '.kernel-copy-copy-target'; partial.write_bytes(b'original '); partial.chmod(0o600)
            module.copy_checked(source, target, module.file_proof(source))
            self.assertEqual(target.read_bytes(), source.read_bytes()); self.assertFalse(partial.exists())
            partial.write_bytes(b'unknown replacement'); partial.chmod(0o600)
            with self.assertRaisesRegex(ValueError, 'COPY_CHANGED'):
                module.copy_checked(source, target, module.file_proof(source))
            self.assertEqual(partial.read_bytes(), b'unknown replacement')

    def test_interrupted_old_module_restore_is_completed_from_original_backup(self):
        stack, _, fs, value, _, _, _, _, _ = self.fixture()
        with stack:
            request, _ = self.prepared(value)
            original = fs / 'lib/modules/6.12.100-0-virt/kernel/test.ko'
            original.unlink()
            temporary = original.parent / '.kernel-copy-test.ko'
            temporary.write_bytes(b'old-'); temporary.chmod(0o644)
            rolled = module.execute({**request, 'action': 'rollback'})
            self.assertEqual(rolled['phase'], 'rolled-back')
            self.assertEqual(original.read_bytes(), b'old-module'); self.assertFalse(temporary.exists())


@unittest.skipUnless(os.name == 'posix' and hasattr(os, 'getuid') and os.getuid() == 0,
                     'requires isolated Linux root filesystem fixtures')
class KernelCacheReplicaFilesystemTests(unittest.TestCase):
    def fixture(self):
        stack = ExitStack()
        root = Path(stack.enter_context(tempfile.TemporaryDirectory(prefix='kernel-cache-copy-unit-', dir='/var/lib')))
        root.chmod(0o700)
        shared = root / 'shared'
        shared.mkdir(mode=0o700)
        archive = shared / 'linux-virt-6.12.118-r0.apk'
        archive.write_bytes(b'unit payload; signature trust is tested separately by native APK')
        archive.chmod(0o600)
        native = shared / 'linux-virt-6.12.118-r0.d09fb3a0.apk'
        stack.enter_context(patch.object(module, 'ROOT', root))
        return stack, root, archive, native, base_request()

    def stage(self, root, archive, native):
        directory = root / ('kernel-cache-copy-' + module.file_proof(archive)['sha256'])
        directory.mkdir(mode=0o700)
        return directory, directory / native.name, directory / ('.kernel-copy-' + native.name)

    def put(self, path, data, mode=0o600):
        path.write_bytes(data)
        path.chmod(mode)
        return module.file_proof(path)

    def test_missing_native_replica_is_atomically_published_and_valid_one_is_reused(self):
        for present in (False, True):
            with self.subTest(present=present):
                stack, root, archive, native, value = self.fixture()
                with stack:
                    before = module.file_proof(archive, private=True)
                    if present:
                        self.put(native, archive.read_bytes())
                    with patch.object(module, 'copy_checked', wraps=module.copy_checked) as copies:
                        module.kernel_cache_replica(archive, native, value)
                    self.assertEqual(copies.call_count, 0 if present else 1)
                    self.assertEqual(module.file_proof(archive, private=True), before)
                    self.assertEqual(module.file_proof(native, private=True), before)
                    self.assertEqual({path.name for path in root.iterdir()}, {'shared'})

    def test_valid_interrupted_prefix_is_completed_from_the_same_full_source(self):
        stack, root, archive, native, value = self.fixture()
        with stack:
            before = module.file_proof(archive, private=True)
            directory, _, scratch = self.stage(root, archive, native)
            self.put(scratch, archive.read_bytes()[:13])
            module.kernel_cache_replica(archive, native, value)
            self.assertEqual(module.file_proof(native, private=True), before)
            self.assertEqual(module.file_proof(archive, private=True), before)
            self.assertFalse(directory.exists())
            self.assertFalse((root / 'kernel-cache-evidence').exists())

    def test_unknown_scratch_bytes_are_preserved_then_same_signed_source_is_retried_once(self):
        stack, root, archive, native, value = self.fixture()
        with stack:
            before = module.file_proof(archive, private=True)
            directory, _, scratch = self.stage(root, archive, native)
            bad = b'not a prefix of the authenticated source'
            rejected = self.put(scratch, bad)
            with patch.object(module, 'copy_checked', wraps=module.copy_checked) as copies:
                module.kernel_cache_replica(archive, native, value)
            self.assertEqual(copies.call_count, 2)
            evidence = list((root / 'kernel-cache-evidence').iterdir())
            self.assertEqual(len(evidence), 1)
            self.assertEqual(evidence[0].read_bytes(), bad)
            self.assertEqual(module.file_proof(evidence[0], private=True), rejected)
            self.assertEqual(module.file_proof(native, private=True), before)
            self.assertEqual(module.file_proof(archive, private=True), before)
            self.assertFalse(directory.exists())

    def test_staged_and_shared_corrupt_replicas_are_preserved_before_replacing_them(self):
        stack, root, archive, native, value = self.fixture()
        with stack:
            before = module.file_proof(archive, private=True)
            directory, staged, _ = self.stage(root, archive, native)
            proofs = [self.put(staged, b'bad private staged replica'), self.put(native, b'bad shared native replica')]
            module.kernel_cache_replica(archive, native, value)
            evidence = list((root / 'kernel-cache-evidence').iterdir())
            self.assertEqual(sorted(module.file_proof(path, private=True)['sha256'] for path in evidence),
                             sorted(proof['sha256'] for proof in proofs))
            self.assertEqual(module.file_proof(native, private=True), before)
            self.assertEqual(module.file_proof(archive, private=True), before)
            self.assertFalse(directory.exists())

    def test_unknown_staging_files_fail_without_deleting_or_overwriting_any_of_them(self):
        stack, root, archive, native, value = self.fixture()
        with stack:
            before = module.file_proof(archive, private=True)
            _, _, scratch = self.stage(root, archive, native)
            unknown = scratch.parent / 'unrelated'
            unknown_proof = self.put(unknown, b'keep this evidence')
            prefix = self.put(scratch, archive.read_bytes()[:5])
            with self.assertRaisesRegex(ValueError, '^HARDENING_KERNEL_CACHE_UNKNOWN$'):
                module.kernel_cache_replica(archive, native, value)
            self.assertFalse(native.exists())
            self.assertEqual(module.file_proof(unknown, private=True), unknown_proof)
            self.assertEqual(module.file_proof(scratch, private=True), prefix)
            self.assertEqual(module.file_proof(archive, private=True), before)

    def test_links_and_nonprivate_scratch_do_not_become_repair_authority(self):
        for name in ('native', 'staged', 'scratch', 'hardlink', 'mode'):
            with self.subTest(name=name):
                stack, root, archive, native, value = self.fixture()
                with stack:
                    before = module.file_proof(archive, private=True)
                    _, staged, scratch = self.stage(root, archive, native)
                    other = root / 'other'
                    other_proof = self.put(other, b'keep this unrelated file')
                    target = {'native': native, 'staged': staged, 'scratch': scratch,
                              'hardlink': native, 'mode': scratch}[name]
                    if name == 'hardlink':
                        os.link(other, target)
                    elif name == 'mode':
                        self.put(target, archive.read_bytes()[:5], 0o640)
                    else:
                        os.symlink(other, target)
                    with self.assertRaisesRegex(ValueError, '^HARDENING_KERNEL_UNTRUSTED_PATH$'):
                        module.kernel_cache_replica(archive, native, value)
                    self.assertEqual(module.file_proof(archive, private=True), before)
                    self.assertEqual(other.read_bytes(), b'keep this unrelated file')
                    self.assertTrue(target.exists())
                    if name != 'hardlink':
                        self.assertEqual(module.file_proof(other, private=True), other_proof)

    def test_expired_request_keeps_complete_staging_for_a_same_source_continuation(self):
        stack, root, archive, native, value = self.fixture()
        with stack:
            before = module.file_proof(archive, private=True)
            with self.assertRaisesRegex(ValueError, '^HARDENING_REQUEST_EXPIRED$'):
                module.kernel_cache_replica(archive, native, {**value, 'expiresAt': 1})
            self.assertFalse(native.exists())
            stage = root / ('kernel-cache-copy-' + before['sha256']) / native.name
            self.assertEqual(module.file_proof(stage, private=True), before)
            module.kernel_cache_replica(archive, native, value)
            self.assertEqual(module.file_proof(native, private=True), before)
            self.assertEqual(module.file_proof(archive, private=True), before)


@unittest.skipUnless(os.name == 'posix' and hasattr(os, 'getuid') and os.getuid() == 0,
                     'requires isolated Linux root module-backup fixtures')
class KernelModuleBackupDirectoryFilesystemTests(unittest.TestCase):
    def fixture(self):
        stack = ExitStack()
        root = Path(stack.enter_context(tempfile.TemporaryDirectory(prefix='kernel-module-backup-unit-', dir='/var/lib')))
        root.chmod(0o700)
        source, target = root / 'source', root / 'private-backup'
        source.mkdir(mode=0o700)
        (source / 'kernel').mkdir(mode=0o755); (source / 'kernel').chmod(0o755)
        (source / 'kernel/drivers').mkdir(mode=0o750); (source / 'kernel/drivers').chmod(0o750)
        for name, body in [('kernel/original.ko', b'original root-owned module'),
                           ('kernel/drivers/other.ko', b'original second module')]:
            path = source / name
            path.write_bytes(body); path.chmod(0o644)
        manifest = module.module_manifest(source, flavor='linux-virt')
        if not hasattr(self, '_source_stats'): self._source_stats = {}
        self._source_stats[source] = self.source_stats(source)
        return stack, root, source, target, manifest

    def source_stats(self, source):
        result = {}
        for path in [source, *source.rglob('*')]:
            info = path.lstat()
            result[str(path.relative_to(source))] = (info.st_dev, info.st_ino, info.st_mode, info.st_uid, info.st_gid,
                                                     info.st_mtime_ns, info.st_ctime_ns)
        return result

    def assert_source_preserved(self, source, manifest):
        self.assertEqual(module.module_manifest(source, flavor='linux-virt'), manifest)
        self.assertEqual(self.source_stats(source), self._source_stats[source])

    def test_new_backup_directories_preserve_original_modes_with_restrictive_umask(self):
        stack, _, source, target, manifest = self.fixture()
        with stack:
            previous = os.umask(0o077)
            try: module.copy_modules(source, target, manifest, flavor='linux-virt')
            finally: os.umask(previous)
            self.assertEqual(module.module_manifest(target, flavor='linux-virt'), manifest)
            self.assertEqual(stat.S_IMODE(target.stat().st_mode), 0o700)
            self.assert_source_preserved(source, manifest)

    def test_known_umask077_partial_directories_and_original_file_prefix_resume(self):
        stack, _, source, target, manifest = self.fixture()
        with stack:
            target.mkdir(mode=0o700)
            (target / 'kernel').mkdir(mode=0o700)
            (target / 'kernel/drivers').mkdir(mode=0o700)
            complete = target / 'kernel/original.ko'
            complete.write_bytes((source / 'kernel/original.ko').read_bytes()); complete.chmod(0o644)
            complete_before = complete.stat()
            partial = target / 'kernel/drivers/.kernel-copy-other.ko'
            partial.write_bytes((source / 'kernel/drivers/other.ko').read_bytes()[:9]); partial.chmod(0o644)
            previous = os.umask(0o077)
            try: module.copy_modules(source, target, manifest, flavor='linux-virt')
            finally: os.umask(previous)
            self.assertEqual(module.module_manifest(target, flavor='linux-virt'), manifest)
            self.assertEqual((complete.stat().st_ino, complete.stat().st_mtime_ns, complete.stat().st_ctime_ns),
                             (complete_before.st_ino, complete_before.st_mtime_ns, complete_before.st_ctime_ns))
            self.assertFalse(partial.exists())
            self.assertEqual(stat.S_IMODE(target.stat().st_mode), 0o700)
            self.assert_source_preserved(source, manifest)

    def test_unknown_existing_directory_mode_is_refused_without_repairing_it(self):
        stack, _, source, target, manifest = self.fixture()
        with stack:
            target.mkdir(mode=0o700)
            child = target / 'kernel'; child.mkdir(mode=0o710); child.chmod(0o710)
            before = child.stat()
            with self.assertRaisesRegex(ValueError, '^HARDENING_KERNEL_BACKUP_CHANGED$'):
                module.copy_modules(source, target, manifest, flavor='linux-virt')
            after = child.stat()
            self.assertEqual((after.st_ino, after.st_mode, after.st_mtime_ns, after.st_ctime_ns),
                             (before.st_ino, before.st_mode, before.st_mtime_ns, before.st_ctime_ns))
            self.assert_source_preserved(source, manifest)

    def test_links_and_unknown_backup_entries_remain_preserved_and_refused(self):
        for kind in ('directory-link', 'unknown-file'):
            with self.subTest(kind=kind):
                stack, root, source, target, manifest = self.fixture()
                with stack:
                    target.mkdir(mode=0o700)
                    if kind == 'directory-link':
                        other = root / 'unrelated'; other.mkdir(mode=0o700)
                        os.symlink(other, target / 'kernel')
                        before = other.stat()
                        with self.assertRaisesRegex(ValueError, '^HARDENING_KERNEL_UNTRUSTED_PATH$'):
                            module.copy_modules(source, target, manifest, flavor='linux-virt')
                        after = other.stat()
                        self.assertEqual((after.st_ino, after.st_mode, after.st_ctime_ns),
                                         (before.st_ino, before.st_mode, before.st_ctime_ns))
                        self.assertEqual(os.readlink(target / 'kernel'), str(other))
                    else:
                        other = target / 'unknown'; other.write_bytes(b'preserve unknown bytes'); other.chmod(0o600)
                        proof = module.file_proof(other, private=True)
                        with self.assertRaisesRegex(ValueError, '^HARDENING_KERNEL_MODULES_CHANGED$'):
                            module.copy_modules(source, target, manifest, flavor='linux-virt')
                        self.assertEqual(module.file_proof(other, private=True), proof)
                    self.assert_source_preserved(source, manifest)

    def test_replaced_directory_fd_is_refused_before_changing_new_inode_permissions(self):
        stack, root, source, target, manifest = self.fixture()
        with stack:
            target.mkdir(mode=0o700)
            child = target / 'kernel'; child.mkdir(mode=0o700)
            real_open, swapped = os.open, [False]
            def open_directory(path, flags, *args, **kwargs):
                if Path(path) == child and flags & os.O_DIRECTORY and not swapped[0]:
                    swapped[0] = True
                    os.rename(child, root / 'original-private-directory')
                    child.mkdir(mode=0o700)
                return real_open(path, flags, *args, **kwargs)
            with patch.object(module.os, 'open', side_effect=open_directory), \
                    self.assertRaisesRegex(ValueError, '^HARDENING_KERNEL_BACKUP_CHANGED$'):
                module.copy_modules(source, target, manifest, flavor='linux-virt')
            self.assertTrue(swapped[0]); self.assertEqual(stat.S_IMODE(child.stat().st_mode), 0o700)
            self.assertEqual(stat.S_IMODE((root / 'original-private-directory').stat().st_mode), 0o700)
            self.assert_source_preserved(source, manifest)

    def test_complete_original_backup_is_reused_without_rechmod_or_inode_replacement(self):
        stack, _, source, target, manifest = self.fixture()
        with stack:
            module.copy_modules(source, target, manifest, flavor='linux-virt')
            paths = [target / name for name, proof in manifest.items() if proof.get('directory') is True]
            before = {path: (path.stat().st_ino, path.stat().st_mtime_ns, path.stat().st_ctime_ns) for path in paths}
            with patch.object(module.os, 'fchmod', wraps=os.fchmod) as chmod:
                module.copy_modules(source, target, manifest, flavor='linux-virt')
            self.assertEqual(chmod.call_count, 0)
            self.assertEqual({path: (path.stat().st_ino, path.stat().st_mtime_ns, path.stat().st_ctime_ns) for path in paths}, before)
            self.assert_source_preserved(source, manifest)

    def test_nonroot_directory_owner_is_not_changed_or_accepted(self):
        stack, _, source, target, manifest = self.fixture()
        with stack:
            target.mkdir(mode=0o700)
            child = target / 'kernel'; child.mkdir(mode=0o700)
            os.chown(child, 65534, 65534)
            with self.assertRaisesRegex(ValueError, '^HARDENING_KERNEL_UNTRUSTED_PATH$'):
                module.copy_modules(source, target, manifest, flavor='linux-virt')
            self.assertEqual((child.stat().st_uid, child.stat().st_gid, stat.S_IMODE(child.stat().st_mode)),
                             (65534, 65534, 0o700))
            self.assert_source_preserved(source, manifest)


@unittest.skipUnless(os.name == 'posix' and hasattr(os, 'getuid') and os.getuid() == 0,
                     'requires isolated Linux root rollback-directory fixtures')
class KernelModuleRestoreDirectoryFilesystemTests(unittest.TestCase):
    def fixture(self):
        stack = ExitStack()
        root = Path(stack.enter_context(tempfile.TemporaryDirectory(prefix='kernel-module-restore-unit-', dir='/var/lib')))
        root.chmod(0o700)
        run = root / 'run'; run.mkdir(mode=0o700)
        backup = run / 'old-modules'; backup.mkdir(mode=0o700)
        (backup / 'kernel').mkdir(mode=0o755); (backup / 'kernel').chmod(0o755)
        (backup / 'kernel/drivers').mkdir(mode=0o750); (backup / 'kernel/drivers').chmod(0o750)
        for name, body in [('kernel/original.ko', b'original module backup'),
                           ('kernel/drivers/other.ko', b'original nested module backup')]:
            path = backup / name; path.write_bytes(body); path.chmod(0o644)
        manifest = module.module_manifest(backup, flavor='linux-virt')
        state = {'transaction': {'baseline': {'modules': manifest}},
                 'plan': {'flavor': 'linux-virt', 'runningRelease': '6.12.100-0-virt'}}
        original_parent = root / 'fake-lib-modules'; original_parent.mkdir(mode=0o755)
        original = original_parent / state['plan']['runningRelease']
        original_path = Path
        def mapped(value): return original_parent if str(value) == '/lib/modules' else original_path(value)
        stack.enter_context(patch.object(module, 'Path', side_effect=mapped))
        stack.enter_context(patch.object(module, 'run_directory', return_value=run))
        before = KernelModuleBackupDirectoryFilesystemTests.source_stats(self, backup)
        return stack, root, state, backup, original, manifest, before

    def assert_backup_preserved(self, backup, manifest, before):
        self.assertEqual(module.module_manifest(backup, flavor='linux-virt'), manifest)
        self.assertEqual(KernelModuleBackupDirectoryFilesystemTests.source_stats(self, backup), before)

    def test_new_original_rollback_directories_preserve_modes_under_umask077(self):
        stack, _, state, backup, original, manifest, before = self.fixture()
        with stack:
            saved_state = copy.deepcopy(state)
            previous = os.umask(0o077)
            try: module.restore_module_tree(state)
            finally: os.umask(previous)
            self.assertEqual(module.module_manifest(original, flavor='linux-virt'), manifest)
            self.assertEqual(stat.S_IMODE(original.stat().st_mode), 0o755)
            self.assertEqual(state, saved_state)
            self.assert_backup_preserved(backup, manifest, before)

    def test_original_rollback_resumes_known077_directories_and_authenticated_file_prefix(self):
        stack, _, state, backup, original, manifest, before = self.fixture()
        with stack:
            original.mkdir(mode=0o700)
            (original / 'kernel').mkdir(mode=0o700)
            (original / 'kernel/drivers').mkdir(mode=0o700)
            ready = original / 'kernel/original.ko'
            ready.write_bytes((backup / 'kernel/original.ko').read_bytes()); ready.chmod(0o644)
            ready_before = ready.stat()
            partial = original / 'kernel/drivers/.kernel-copy-other.ko'
            partial.write_bytes((backup / 'kernel/drivers/other.ko').read_bytes()[:11]); partial.chmod(0o644)
            previous = os.umask(0o077)
            try: module.restore_module_tree(state)
            finally: os.umask(previous)
            self.assertEqual(module.module_manifest(original, flavor='linux-virt'), manifest)
            self.assertEqual(stat.S_IMODE(original.stat().st_mode), 0o755)
            self.assertEqual((ready.stat().st_ino, ready.stat().st_mtime_ns, ready.stat().st_ctime_ns),
                             (ready_before.st_ino, ready_before.st_mtime_ns, ready_before.st_ctime_ns))
            self.assertFalse(partial.exists())
            self.assert_backup_preserved(backup, manifest, before)

    def test_unknown_original_directory_modes_are_rejected_without_mutation(self):
        for which in ('root', 'child'):
            with self.subTest(which=which):
                stack, _, state, backup, original, manifest, before = self.fixture()
                with stack:
                    original.mkdir(mode=0o710 if which == 'root' else 0o755)
                    original.chmod(0o710 if which == 'root' else 0o755)
                    if which == 'child':
                        (original / 'kernel').mkdir(mode=0o710); (original / 'kernel').chmod(0o710)
                    live_before = KernelModuleBackupDirectoryFilesystemTests.source_stats(self, original)
                    with self.assertRaisesRegex(ValueError, '^HARDENING_KERNEL_MODULES_CHANGED$'):
                        module.restore_module_tree(state)
                    self.assertEqual(KernelModuleBackupDirectoryFilesystemTests.source_stats(self, original), live_before)
                    self.assert_backup_preserved(backup, manifest, before)

    def test_unknown_original_owner_link_and_content_are_not_repaired_or_deleted(self):
        for kind in ('owner', 'link', 'content'):
            with self.subTest(kind=kind):
                stack, root, state, backup, original, manifest, before = self.fixture()
                with stack:
                    original.mkdir(mode=0o755)
                    if kind == 'link':
                        other = root / 'unrelated'; other.mkdir(mode=0o700)
                        os.symlink(other, original / 'kernel')
                    else:
                        (original / 'kernel').mkdir(mode=0o700)
                        if kind == 'owner': os.chown(original / 'kernel', 65534, 65534)
                        else:
                            other = original / 'unknown'; other.write_bytes(b'preserve these unknown live bytes'); other.chmod(0o600)
                    live_before = KernelModuleBackupDirectoryFilesystemTests.source_stats(self, original)
                    code = 'HARDENING_KERNEL_MODULES_CHANGED' if kind == 'content' else 'HARDENING_KERNEL_UNTRUSTED_PATH'
                    with self.assertRaisesRegex(ValueError, '^' + code + '$'):
                        module.restore_module_tree(state)
                    self.assertEqual(KernelModuleBackupDirectoryFilesystemTests.source_stats(self, original), live_before)
                    self.assert_backup_preserved(backup, manifest, before)

    def test_original_destination_fd_replacement_is_refused_before_chmod(self):
        stack, root, state, backup, original, manifest, before = self.fixture()
        with stack:
            original.mkdir(mode=0o755)
            child = original / 'kernel'; child.mkdir(mode=0o700)
            real_open, swapped = os.open, [False]
            def open_directory(path, flags, *args, **kwargs):
                if Path(path) == child and flags & os.O_DIRECTORY and not swapped[0]:
                    swapped[0] = True; os.rename(child, root / 'interrupted-original-directory'); child.mkdir(mode=0o700)
                return real_open(path, flags, *args, **kwargs)
            with patch.object(module.os, 'open', side_effect=open_directory), \
                    self.assertRaisesRegex(ValueError, '^HARDENING_KERNEL_BACKUP_CHANGED$'):
                module.restore_module_tree(state)
            self.assertTrue(swapped[0]); self.assertEqual(stat.S_IMODE(child.stat().st_mode), 0o700)
            self.assertEqual(stat.S_IMODE((root / 'interrupted-original-directory').stat().st_mode), 0o700)
            self.assert_backup_preserved(backup, manifest, before)

    def test_complete_original_rollback_is_idempotent_without_rechmod(self):
        stack, _, state, backup, original, manifest, before = self.fixture()
        with stack:
            module.restore_module_tree(state)
            live_before = KernelModuleBackupDirectoryFilesystemTests.source_stats(self, original)
            with patch.object(module.os, 'fchmod', wraps=os.fchmod) as chmod:
                module.restore_module_tree(state)
            self.assertEqual(chmod.call_count, 0)
            self.assertEqual(KernelModuleBackupDirectoryFilesystemTests.source_stats(self, original), live_before)
            self.assert_backup_preserved(backup, manifest, before)


@unittest.skipUnless(os.name == 'posix' and hasattr(os, 'getuid') and os.getuid() == 0,
                     'requires isolated Linux root device-tree fixtures')
class KernelDeviceTreeFilesystemTests(unittest.TestCase):
    def fixture(self, present=True):
        return KernelFilesystemTests.fixture(self, include_alias=True, include_metadata=True, include_dtbs=True, dtbs_present=present)

    def prepared(self, value):
        return KernelFilesystemTests.prepared(self, value)

    def artifacts(self, value, root):
        return KernelFilesystemTests.metadata_artifacts(self, value, root)

    def state(self, root):
        return module.strict_json((root / 'kernel-maintenance.json').read_bytes())

    def stats(self, root):
        result = {}
        if not root.exists() and not root.is_symlink(): return result
        for path in [root, *root.rglob('*')]:
            value = path.lstat()
            row = [value.st_ino, value.st_mode, value.st_uid, value.st_gid, value.st_nlink, value.st_mtime_ns, value.st_ctime_ns]
            if stat.S_ISREG(value.st_mode): row.append(module.digest(path.read_bytes()))
            elif stat.S_ISLNK(value.st_mode): row.append(os.readlink(path))
            result[str(path.relative_to(root))] = row
        return result

    def test_full_prepare_and_rollback_restore_the_original_or_absent_tree(self):
        for present in [True, False]:
            with self.subTest(present=present):
                stack, root, fs, value, _, _, inventory, _, _ = self.fixture(present)
                with stack:
                    before = module.dtb_tree('linux-virt')
                    request, receipt = self.prepared(value)
                    state = self.state(root)
                    self.assertEqual(receipt['phase'], 'prepared'); module.validate_journal(state)
                    self.assertEqual(state['transaction']['baseline']['deviceTree'], before)
                    self.assertEqual(module.dtb_tree('linux-virt'), module.expected_dtb_tree(state['transaction']))
                    module.verify_dtb_backups(state)
                    self.assertEqual(module.execute({**request, 'action': 'rollback'})['phase'], 'rolled-back')
                    self.assertEqual(module.dtb_tree('linux-virt'), before)
                    self.assertEqual(inventory['linux-virt'], '6.12.118-r0')
                    saved = self.stats(fs / 'boot/dtbs-virt')
                    self.assertEqual(module.execute({**request, 'action': 'rollback'})['phase'], 'rolled-back')
                    self.assertEqual(self.stats(fs / 'boot/dtbs-virt'), saved)

    def test_prepared_and_activated_validation_refuse_tampering_before_reboot_or_archive(self):
        for phase in ['prepared', 'activated']:
            with self.subTest(phase=phase):
                stack, root, fs, value, current_boot, running, _, _, put = self.fixture()
                with stack:
                    request, _ = self.prepared(value)
                    if phase == 'activated':
                        with patch.object(module.subprocess, 'Popen', return_value=object()): module.execute({**request, 'action': 'reboot'})
                        current_boot[0] = str(uuid.uuid4()); running[0] = '6.12.118-0-virt'
                        put('/proc/sys/kernel/osrelease', running[0].encode())
                        activated_receipt = module.execute({**request, 'action': 'verify'})
                        self.assertEqual(activated_receipt['phase'], 'activated')
                    put('/boot/dtbs-virt/vendor/board.dtb', b'unknown-admin-bytes')
                    old_journal, old_tree = (root / 'kernel-maintenance.json').read_bytes(), self.stats(fs / 'boot/dtbs-virt')
                    if phase == 'activated':
                        self.assertEqual(module.execute({**request, 'action': 'status'}), activated_receipt)
                        self.assertEqual((root / 'kernel-maintenance.json').read_bytes(), old_journal)
                        self.assertEqual(self.stats(fs / 'boot/dtbs-virt'), old_tree)
                    with patch.object(module.subprocess, 'Popen', side_effect=AssertionError('tampered tree cannot reboot')), \
                            self.assertRaisesRegex(ValueError, '^HARDENING_KERNEL_BOOT_FILES_CHANGED$'):
                        if phase == 'prepared':
                            module.execute({**request, 'action': 'reboot'})
                        else:
                            module.archive_terminal(self.state(root), request)
                    self.assertEqual((root / 'kernel-maintenance.json').read_bytes(), old_journal)
                    self.assertEqual(self.stats(fs / 'boot/dtbs-virt'), old_tree)
                    self.assertFalse((root / ('kernel-maintenance-' + request['requestId'] + '.json')).exists())

    def test_unknown_live_modes_owners_links_content_and_members_block_apk_without_mutation(self):
        for change in ['mode', 'owner', 'group', 'link', 'content', 'extra']:
            with self.subTest(change=change):
                stack, root, fs, value, _, _, _, commands, put = self.fixture()
                with stack:
                    request, _ = self.artifacts(value, root)
                    path = fs / 'boot/dtbs-virt/vendor/board.dtb'
                    if change == 'mode': (fs / 'boot/dtbs-virt/vendor').chmod(0o710)
                    elif change == 'owner': os.chown(path, 65534, 65534)
                    elif change == 'group': os.chown(fs / 'boot/dtbs-virt/vendor', 0, 65534)
                    elif change == 'link': path.unlink(); path.symlink_to('/unrelated-fixture')
                    elif change == 'content': put('/boot/dtbs-virt/vendor/board.dtb', b'unknown')
                    else: put('/boot/dtbs-virt/vendor/unknown.dtb', b'preserve-unknown')
                    journal, tree, previous_commands = (root / 'kernel-maintenance.json').read_bytes(), self.stats(fs / 'boot/dtbs-virt'), list(commands)
                    with self.assertRaises(ValueError): module.execute(request)
                    self.assertEqual((root / 'kernel-maintenance.json').read_bytes(), journal)
                    self.assertEqual(self.stats(fs / 'boot/dtbs-virt'), tree)
                    self.assertEqual(commands, previous_commands)

    def test_known_backup_prefix_and_umask_resume_but_unknown_prefix_is_preserved(self):
        for valid in [True, False]:
            with self.subTest(valid=valid):
                stack, root, fs, value, _, _, _, _, _ = self.fixture()
                with stack:
                    request, state = self.artifacts(value, root)
                    backup = module.run_directory(state) / 'dtbs-before'
                    source, destination = fs / 'boot/dtbs-virt/vendor/board.dtb', backup / 'vendor/board.dtb'
                    destination.unlink(); partial = backup / 'vendor/.kernel-copy-board.dtb'
                    partial.write_bytes(source.read_bytes()[:5] if valid else b'wrong'); partial.chmod(0o644)
                    (backup / 'vendor').chmod(0o700)
                    live, saved = self.stats(fs / 'boot/dtbs-virt'), self.stats(backup)
                    prior = os.umask(0o077)
                    try:
                        if valid: module.save_dtb_before(state, request)
                        else:
                            with self.assertRaisesRegex(ValueError, '^HARDENING_KERNEL_COPY_CHANGED$'): module.save_dtb_before(state, request)
                    finally: os.umask(prior)
                    self.assertEqual(self.stats(fs / 'boot/dtbs-virt'), live)
                    if valid:
                        module.verify_dtb_backups(state); self.assertFalse(partial.exists())
                        self.assertEqual(stat.S_IMODE((backup / 'vendor').stat().st_mode), 0o755)
                    else: self.assertEqual(self.stats(backup), saved)

    def test_interrupted_rollback_resumes_the_exact_old_prefix_with_original_modes(self):
        stack, root, fs, value, _, _, _, _, _ = self.fixture()
        with stack:
            request, _ = self.prepared(value); state = self.state(root)
            backup = module.run_directory(state) / 'dtbs-before'; saved = self.stats(backup)
            original_copy, interrupted = module.copy_checked, [False]
            target = fs / 'boot/dtbs-virt/vendor/board.dtb'
            def copy(source, destination, wanted, **options):
                if destination == target and source == backup / 'vendor/board.dtb' and not interrupted[0]:
                    interrupted[0] = True
                    temporary = target.parent / '.kernel-copy-board.dtb'
                    temporary.write_bytes(source.read_bytes()[:5]); temporary.chmod(wanted['mode'])
                    raise OSError('private fixture interruption')
                return original_copy(source, destination, wanted, **options)
            with patch.object(module, 'copy_checked', side_effect=copy), self.assertRaises(OSError): module.execute({**request, 'action': 'rollback'})
            (fs / 'boot/dtbs-virt').chmod(0o700); (fs / 'boot/dtbs-virt/vendor').chmod(0o700)
            prior = os.umask(0o077)
            try: self.assertEqual(module.execute({**request, 'action': 'rollback'})['phase'], 'rolled-back')
            finally: os.umask(prior)
            self.assertEqual(module.dtb_tree('linux-virt'), state['transaction']['baseline']['deviceTree'])
            self.assertEqual(self.stats(backup), saved)
            self.assertFalse((target.parent / '.kernel-copy-board.dtb').exists())

    def test_absent_original_tree_cleanup_resumes_after_partial_deletion(self):
        stack, root, fs, value, _, _, _, _, _ = self.fixture(False)
        with stack:
            request, _ = self.prepared(value); original_unlink = type(root).unlink
            target = fs / 'boot/dtbs-virt/vendor/new.dtb'; interrupted = [False]
            def unlink(path, *args, **kwargs):
                if path == target and not interrupted[0]: interrupted[0] = True; raise OSError('private deletion interruption')
                return original_unlink(path, *args, **kwargs)
            with patch.object(type(root), 'unlink', new=unlink), self.assertRaises(OSError): module.execute({**request, 'action': 'rollback'})
            self.assertTrue(interrupted[0])
            self.assertEqual(module.execute({**request, 'action': 'rollback'})['phase'], 'rolled-back')
            self.assertFalse((fs / 'boot/dtbs-virt').exists())

    def test_dtb_space_refusal_precedes_backup_and_package_write(self):
        stack, root, fs, value, _, _, _, commands, _ = self.fixture()
        with stack:
            inspection = module.execute(value); live = self.stats(fs / 'boot/dtbs-virt')
            request = {**value, 'action': 'prepare', 'expectedPlanHash': inspection['plan']['planHash']}
            budgets = []
            def refuse(*args): budgets.append(args); raise ValueError('HARDENING_KERNEL_DISK_LOW')
            with patch.object(module, 'resources', side_effect=refuse), self.assertRaisesRegex(ValueError, '^HARDENING_KERNEL_DISK_LOW$'): module.execute(request)
            self.assertTrue(budgets); self.assertGreater(budgets[0][0], 64 * 1024**2)
            self.assertEqual(self.stats(fs / 'boot/dtbs-virt'), live)
            self.assertFalse(list(root.rglob('dtbs-before')))
            self.assertFalse(any('upgrade' in args and '--simulate' not in args for args in commands))

    def test_old_journal_without_device_tree_cannot_infer_or_overwrite_an_existing_tree(self):
        stack, root, fs, value, _, _, _, commands, put = KernelFilesystemTests.fixture(self)
        with stack:
            request, _ = self.prepared(value); state = self.state(root)
            self.assertNotIn('deviceTree', module.validate_journal(copy.deepcopy(state))['transaction']['baseline'])
            put('/boot/dtbs-virt/vendor/unrecorded.dtb', b'preserve-unrecorded-original')
            journal, tree, previous_commands = (root / 'kernel-maintenance.json').read_bytes(), self.stats(fs / 'boot/dtbs-virt'), list(commands)
            for action in ['prepare', 'rollback', 'reboot']:
                with self.subTest(action=action), patch.object(module.subprocess, 'Popen', side_effect=AssertionError('legacy tree cannot reboot')), \
                        self.assertRaisesRegex(ValueError, '^HARDENING_KERNEL_BOOT_FILES_CHANGED$'): module.execute({**request, 'action': action})
                self.assertEqual((root / 'kernel-maintenance.json').read_bytes(), journal)
                self.assertEqual(self.stats(fs / 'boot/dtbs-virt'), tree); self.assertEqual(commands, previous_commands)

    def test_original_directory_to_candidate_file_conflict_refuses_source_plan_without_touching_tree(self):
        stack, root, fs, value, _, _, _, _, put = self.fixture()
        with stack:
            target = fs / 'boot/dtbs-virt/vendor/board.dtb'; target.unlink(); target.mkdir(mode=0o755)
            put('/boot/dtbs-virt/vendor/board.dtb/original.dtb', b'original-nested-tree')
            before = self.stats(fs / 'boot/dtbs-virt')
            with self.assertRaisesRegex(ValueError, '^HARDENING_KERNEL_BOOT_LAYOUT_UNSUPPORTED$'):
                module.source_transaction(value, root / 'kind-conflict-plan')
            self.assertEqual(self.stats(fs / 'boot/dtbs-virt'), before)
            self.assertFalse(list(root.rglob('dtbs-before')))

    def test_direct_completed_restore_is_idempotent_without_file_or_mode_changes(self):
        stack, root, fs, value, _, _, _, _, _ = self.fixture()
        with stack:
            request, _ = self.prepared(value)
            module.execute({**request, 'action': 'rollback'}); state = self.state(root)
            before = self.stats(fs / 'boot/dtbs-virt')
            with patch.object(module.os, 'fchmod', wraps=os.fchmod) as chmod: module.restore_dtb(state, request)
            self.assertEqual(chmod.call_count, 0); self.assertEqual(self.stats(fs / 'boot/dtbs-virt'), before)


class KernelSourcePrefixTests(unittest.TestCase):
    @contextlib.contextmanager
    def fixture(self):
        with KernelFreshCacheProofTests().fixture() as fs, ExitStack() as stack:
            original_planner = module.signed_planning_cache
            stack.enter_context(patch.object(module, 'ROOT', fs.root))
            flow = types.SimpleNamespace(fs=fs, clock=500.0, before={'linux-virt': '6.12.100-r0'},
                context={'original': 'context'}, baseline={'bootloader': 'grub'},
                repositories=b'https://dl-cdn.alpinelinux.org/alpine/v3.22/main\n', calls=[])
            flow.original_planner = original_planner
            stack.enter_context(patch.object(module.time, 'time', side_effect=lambda: flow.clock))
            flow.value = base_request()
            flow.shared = fs.root/'kernel-planning-cache-3.22-linux-virt-x86_64'; flow.shared.mkdir()
            flow.path = fs.root/'kernel-source-prefix-3.22-linux-virt-x86_64.json'
            flow.names = ('APKINDEX.abc123.tar.gz', 'linux-virt-6.12.118-r0.apk', 'linux-virt-6.12.118-r0.12345678.apk')
            def planning(value, directory, branch, flavor, before, base, **options):
                self.assertEqual((branch, flavor, before), ('3.22', 'linux-virt', flow.before))
                self.assertEqual(options, {'verify_payload': False, 'receipts': fs.copied, 'source_only': True})
                self.assertEqual(set(fs.copied), {''}); self.assertEqual(list(fs.cache.iterdir()), [])
                flow.calls.append('signed-source')
                for name in flow.names:
                    (flow.shared/name).write_bytes(b'synthetic index' if name.endswith('.tar.gz') else b'synthetic archive; no signature trust claimed')
                proofs = {name: fs.proof(flow.shared/name, private=True) for name in flow.names}
                return '6.12.118-r0', flow.names[-1], proofs[flow.names[-1]]['size'], proofs
            flow.planning = stack.enter_context(patch.object(module, 'signed_planning_cache', side_effect=planning))
            stack.enter_context(patch.object(module, 'installed_packages', side_effect=lambda *args: dict(flow.before)))
            stack.enter_context(patch.object(module, 'package_context', side_effect=lambda: dict(flow.context)))
            flow.payload = stack.enter_context(patch.object(module, 'kernel_payload'))
            flow.command = stack.enter_context(patch.object(module, 'command'))
            flow.journal = stack.enter_context(patch.object(module, 'save_journal'))
            def fresh():
                return {**flow.value, 'requestId': str(uuid.uuid4()), 'expiresAt': int(flow.clock*1000)+59000}
            def invoke(value=None):
                return module.kernel_prefix_sources(flow.value if value is None else value, fs.root, '3.22', 'linux-virt',
                    flow.before, [], flow.context, flow.baseline, flow.repositories, fs.copied)
            flow.fresh, flow.invoke = fresh, invoke
            yield flow

    def prepare_source(self, flow):
        with self.assertRaisesRegex(ValueError, '^HARDENING_KERNEL_SOURCE_PREPARED$'): flow.invoke()
        return flow.path.read_bytes()

    def baseline_namespace(self, flow):
        kernel=dict(module.__dict__)
        kernel.update(test_before=dict(flow.before),test_baseline=dict(flow.baseline),baseline_calls=[])
        exec(compile("def boot_baseline(flavor,running):\n"
                     " baseline_calls.append((flavor,running));return dict(test_baseline)\n"
                     "def source_transaction(value):\n"
                     " branch='3.22';before=dict(test_before)\n"
                     " baseline=boot_baseline('linux-virt','6.12.100-0-virt')\n"
                     " if boot_baseline('linux-virt','6.12.100-0-virt')!=baseline:fail('HARDENING_KERNEL_SOURCE_CHANGED')\n"
                     " return baseline\n",'bound-source-baseline-test','exec'),kernel)
        payload_node = next(n for n in ast.parse(Path(module.__file__).read_bytes()).body
            if isinstance(n, ast.FunctionDef) and n.name == 'kernel_payload')
        exec(compile(ast.Module(body=[payload_node], type_ignores=[]), module.__file__, 'exec'), kernel)
        apparmor_module.kernel_prefix_bind(kernel)
        return kernel

    def test_cached_initial_baseline_still_performs_original_final_complete_read(self):
        with self.fixture()as flow:
            self.prepare_source(flow);kernel=self.baseline_namespace(flow)
            result=kernel['source_transaction'](flow.fresh())
            self.assertEqual(result,flow.baseline);self.assertEqual(len(kernel['baseline_calls']),1)
            kernel['baseline_calls'].clear();kernel['test_baseline']={'bootloader':'changed'}
            with self.assertRaisesRegex(ValueError,'SOURCE_CHANGED'):kernel['source_transaction'](flow.fresh())
            self.assertEqual(len(kernel['baseline_calls']),1)

    def test_prepare_reuses_initial_data_only_with_a_plan_hash_and_keeps_full_final_read(self):
        for action, plan_hash, count in [('prepare', 'a'*64, 1), ('prepare', None, 2),
                ('prepare', 'invalid', 2), ('rollback', 'a'*64, 2), ('status', 'a'*64, 2)]:
            with self.subTest(action=action, plan_hash=plan_hash), self.fixture()as flow:
                self.prepare_source(flow);kernel=self.baseline_namespace(flow);value=flow.fresh()
                value.update(action=action,expectedPlanHash=plan_hash)
                self.assertEqual(kernel['source_transaction'](value),flow.baseline)
                self.assertEqual(len(kernel['baseline_calls']),count)
                kernel['baseline_calls'].clear();kernel['test_baseline']={'bootloader':'changed'}
                if count==1:
                    with self.assertRaisesRegex(ValueError,'SOURCE_CHANGED'):kernel['source_transaction'](value)
                    self.assertEqual(len(kernel['baseline_calls']),1)

    def test_missing_or_incompatible_baseline_evidence_keeps_both_original_reads(self):
        for change in ('missing','old-request','different-boot','expired','reactivation'):
            with self.subTest(change=change),self.fixture()as flow:
                self.prepare_source(flow);kernel=self.baseline_namespace(flow);value=flow.fresh()
                if change=='missing':next(flow.fs.root.glob('kernel-source-baseline-*.json')).unlink()
                elif change=='old-request':value=dict(flow.value)
                elif change=='different-boot':value['bootId']=str(uuid.uuid4())
                elif change=='expired':flow.clock+=301;value=flow.fresh()
                else:kernel['test_before']['linux-virt']='6.12.118-r0'
                self.assertEqual(kernel['source_transaction'](value),flow.baseline)
                self.assertEqual(len(kernel['baseline_calls']),2)

    def test_tampered_cached_baseline_is_refused_without_repair_or_action(self):
        with self.fixture()as flow:
            self.prepare_source(flow);path=next(flow.fs.root.glob('kernel-source-baseline-*.json'))
            path.write_bytes(b'{"bootloader":"tampered"}');raw=path.read_bytes();kernel=self.baseline_namespace(flow)
            with self.assertRaisesRegex(ValueError,'CACHE_CHANGED'):kernel['source_transaction'](flow.fresh())
            self.assertEqual(path.read_bytes(),raw);self.assertEqual(kernel['baseline_calls'],[])
            flow.command.assert_not_called();flow.journal.assert_not_called()

    def test_unbound_caller_cannot_use_baseline_data_or_skip_current_checks(self):
        with self.fixture()as flow:
            self.prepare_source(flow);kernel=self.baseline_namespace(flow)
            self.assertEqual(kernel['boot_baseline']('linux-virt','6.12.100-0-virt'),flow.baseline)
            self.assertEqual(len(kernel['baseline_calls']),1)
            foreign=dict(kernel)
            exec("def source_transaction(value):\n return boot_baseline('linux-virt','6.12.100-0-virt')\n",foreign)
            self.assertEqual(foreign['source_transaction'](flow.fresh()),flow.baseline)
            self.assertEqual(len(kernel['baseline_calls']),2)

    def test_source_only_publishes_evidence_without_payload_copy_or_journal(self):
        with self.fixture() as flow:
            original = dict(flow.value); self.prepare_source(flow)
            self.assertEqual(flow.value, original); self.assertEqual(list(flow.fs.cache.iterdir()), [])
            self.assertEqual(set(flow.fs.copied), {''}); self.assertEqual(flow.planning.call_count, 1)
            row = module.kernel_prefix_record(flow.path)
            self.assertEqual(row['sourceRequestId'], original['requestId'])
            self.assertEqual(row['expiresAt']-row['createdAt'], 300000)
            flow.payload.assert_not_called(); flow.command.assert_not_called(); flow.journal.assert_not_called()

    def test_new_request_reuses_full_source_and_preserves_checked_copy_reads(self):
        with self.fixture() as flow:
            stored = self.prepare_source(flow); reads = len(flow.fs.reads); value = flow.fresh()
            self.assertEqual(flow.invoke(value), '6.12.118-r0')
            self.assertEqual(flow.planning.call_count, 1); self.assertEqual(flow.path.read_bytes(), stored)
            self.assertEqual(set(flow.fs.copied), {''} | set(flow.names))
            recent = flow.fs.reads[reads:]
            for name in flow.names:
                self.assertEqual((flow.fs.cache/name).read_bytes(), (flow.shared/name).read_bytes())
                self.assertEqual(recent.count(flow.shared/name), 3, 'full shared validation, copied-byte verification and fresh final source SHA remain')
                self.assertEqual(recent.count(flow.fs.cache/('.kernel-copy-'+name)), 1)
            flow.payload.assert_not_called(); flow.command.assert_not_called(); flow.journal.assert_not_called()

    def test_original_source_request_cannot_be_renewed_into_full_planning(self):
        with self.fixture() as flow:
            stored = self.prepare_source(flow)
            with self.assertRaisesRegex(ValueError, '^HARDENING_KERNEL_SOURCE_CHANGED$'):
                flow.invoke({**flow.value, 'expiresAt': flow.value['expiresAt']+1})
            self.assertEqual(flow.path.read_bytes(), stored); self.assertEqual(set(flow.fs.copied), {''})

    def test_context_package_boot_or_repository_drift_refuses_before_copy(self):
        for changed in ('context', 'before', 'baseline', 'repositories'):
            with self.subTest(changed=changed), self.fixture() as flow:
                stored = self.prepare_source(flow)
                if changed == 'repositories': flow.repositories += b'unreviewed\n'
                else: getattr(flow, changed)['drift'] = 'changed'
                with self.assertRaisesRegex(ValueError, '^HARDENING_KERNEL_SOURCE_CHANGED$'): flow.invoke(flow.fresh())
                self.assertEqual(flow.path.read_bytes(), stored); self.assertEqual(set(flow.fs.copied), {''})

    def test_each_complete_source_file_is_rehashed_before_copy(self):
        for name in ('APKINDEX.abc123.tar.gz', 'linux-virt-6.12.118-r0.apk', 'linux-virt-6.12.118-r0.12345678.apk'):
            with self.subTest(name=name), self.fixture() as flow:
                self.prepare_source(flow); file = flow.shared/name; file.write_bytes(b'x'*file.stat().st_size)
                with self.assertRaisesRegex(ValueError, '^HARDENING_KERNEL_CACHE_CHANGED$'): flow.invoke(flow.fresh())
                self.assertEqual(set(flow.fs.copied), {''}); self.assertEqual(flow.planning.call_count, 1)

    def test_malformed_or_extended_source_evidence_has_no_fetch_or_overwrite(self):
        for case in ('extra', 'duplicate', 'architecture', 'branch', 'path', 'version', 'expiry', 'owner', 'size'):
            with self.subTest(case=case), self.fixture() as flow:
                self.prepare_source(flow); row = json.loads(flow.path.read_bytes())
                if case == 'extra': row['unreviewed'] = True
                elif case == 'architecture': row['binding']['architecture'] = []
                elif case == 'branch': row['branch'] = []
                elif case == 'path': row['nativeName'] = '../unreviewed.apk'
                elif case == 'version': row['version'] = True
                elif case == 'expiry': row['expiresAt'] += 1
                elif case == 'owner': row['cache'][flow.names[0]]['uid'] = 65534
                elif case == 'size': row['cache'][flow.names[0]]['size'] = True
                raw = module.encoded(row)
                if case == 'duplicate': raw = raw.replace(b'{', b'{"version":1,', 1)
                flow.path.write_bytes(raw)
                with self.assertRaises(ValueError): flow.invoke(flow.fresh())
                self.assertEqual(flow.path.read_bytes(), raw); self.assertEqual(flow.planning.call_count, 1)
                self.assertEqual(set(flow.fs.copied), {''})

    def test_source_freshness_and_clock_do_not_renew_an_existing_cache(self):
        for clock in (499.0, float('nan'), float('inf')):
            with self.subTest(clock=clock), self.fixture() as flow:
                stored = self.prepare_source(flow); flow.clock = clock
                with self.assertRaises(ValueError): module.kernel_prefix_record(flow.path)
                self.assertEqual(flow.path.read_bytes(), stored)
        with self.fixture() as flow:
            stored = self.prepare_source(flow); flow.clock = 801.0
            self.assertIsNone(module.kernel_prefix_record(flow.path)); self.assertEqual(flow.path.read_bytes(), stored)
            with self.assertRaisesRegex(ValueError, '^HARDENING_KERNEL_SOURCE_PREPARED$'): flow.invoke(flow.fresh())
            self.assertEqual(flow.planning.call_count, 2)
            self.assertEqual(module.kernel_prefix_record(flow.path)['createdAt'], 801000)

    def test_legacy_prepare_without_prefix_uses_original_full_planning(self):
        with self.fixture() as flow, patch.object(module, 'signed_planning_cache', return_value='6.12.118-r0') as original:
            value = {**flow.value, 'action': 'prepare', 'expectedPlanHash': 'a'*64}
            self.assertEqual(flow.invoke(value), '6.12.118-r0')
            original.assert_called_once_with(value, flow.fs.root, '3.22', 'linux-virt', flow.before, [],
                                            verify_payload=False, receipts=flow.fs.copied)
            self.assertFalse(flow.path.exists())

    def test_invalid_source_only_result_cannot_publish_evidence(self):
        for result in ('6.12.118-r0', (), (True, False, 0, {})):
            with self.subTest(result=result), self.fixture() as flow:
                flow.planning.side_effect = None; flow.planning.return_value = result
                with self.assertRaises(ValueError): flow.invoke()
                self.assertFalse(flow.path.exists()); self.assertEqual(set(flow.fs.copied), {''})

    def test_real_source_planner_retains_both_locators_and_skips_only_transaction_copy(self):
        for source_only in (False, True):
            with self.subTest(source_only=source_only), self.fixture() as flow, ExitStack() as stack:
                body=b'candidate source fixture';locators=[]; original_locator=module.kernel_cache_locator
                def locator(*args): locators.append(args); return original_locator(*args)
                def command(args, **options):
                    if args[-1]=='update':
                        (flow.shared/'APKINDEX.abc123.tar.gz').write_bytes(mock_apkindex(mock_apkindex_record('linux-virt',size=len(body))));return b''
                    if 'policy'in args:
                        return b'linux-virt policy:\n  6.12.100-r0:\n    /lib/apk/db/installed\n  6.12.118-r0:\n    https://dl-cdn.alpinelinux.org/alpine/v3.22/main\n'
                    if '--simulate'in args:return b'Upgrading linux-virt (6.12.100-r0 -> 6.12.118-r0)\n'
                    if 'fetch'in args:(flow.shared/'linux-virt-6.12.118-r0.apk').write_bytes(body);return b''
                    if '--no-network'in args and'verify'in args:return b''
                    self.fail('source planning cannot run another command')
                flow.command.side_effect=command
                stack.enter_context(patch.object(module,'trusted_program',return_value={'path':'/sbin/apk'}))
                stack.enter_context(patch.object(module,'resources'))
                stack.enter_context(patch.object(module,'kernel_cache_locator',side_effect=locator))
                result=flow.original_planner(flow.value,flow.fs.root,'3.22','linux-virt',flow.before,
                    module.package_base(flow.fs.root),verify_payload=False,receipts=flow.fs.copied,source_only=source_only)
                self.assertEqual(len(locators),2);flow.payload.assert_not_called();flow.journal.assert_not_called()
                if source_only:
                    self.assertEqual(type(result),tuple);self.assertEqual(len(result),4)
                    self.assertEqual(result[:3],('6.12.118-r0','linux-virt-6.12.118-r0.d09fb3a0.apk',len(body)))
                    self.assertEqual(set(result[3]),{'APKINDEX.abc123.tar.gz','linux-virt-6.12.118-r0.apk',result[1]})
                    self.assertEqual(list(flow.fs.cache.iterdir()),[]);self.assertEqual(set(flow.fs.copied),{''})
                else:
                    self.assertEqual(result,'6.12.118-r0');self.assertEqual(len(flow.fs.copied),4)

    def warm_transaction(self, refusal=None):
        with self.fixture()as flow,ExitStack()as stack:
            stored=self.prepare_source(flow);value=flow.fresh();target=flow.fs.root/'transaction';steps=[]
            original_read=module.read;original_manifest=module.cache_manifest
            def read(path,**options):
                if Path(path).as_posix()=='/etc/alpine-release':return b'3.22.0\n'
                if Path(path).as_posix()=='/etc/apk/repositories':return flow.repositories
                return original_read(path,**options)
            def command(args,**options):
                if 'verify'in args:
                    steps.append('verify')
                    if refusal=='signature':module.fail('HARDENING_KERNEL_PREPARE_FAILED')
                    return b''
                self.assertIn('--no-network',args);self.assertIn('--simulate',args);steps.append('simulate')
                if refusal=='second-simulate'and steps.count('simulate')==2:
                    return b'Upgrading linux-virt (6.12.100-r0 -> 6.12.119-r0)\n'
                return b'Upgrading linux-virt (6.12.100-r0 -> 6.12.118-r0)\n'
            def payload(*args):
                steps.append('payload')
                if refusal=='payload':module.fail('HARDENING_KERNEL_PACKAGE_FORMAT_UNSUPPORTED')
                return {}
            flow.command.side_effect=command;flow.payload.side_effect=payload
            stack.enter_context(patch.object(module,'read',side_effect=read))
            stack.enter_context(patch.object(module,'boot_baseline',return_value=flow.baseline))
            stack.enter_context(patch.object(module,'trusted_program',return_value={'path':'/sbin/apk'}))
            stack.enter_context(patch.object(module,'expected_dtb_tree'))
            manifest=stack.enter_context(patch.object(module,'cache_manifest',wraps=original_manifest))
            stack.enter_context(patch.object(module.os,'uname',return_value=types.SimpleNamespace(release='6.12.100-0-virt',machine='x86_64'),create=True))
            if refusal:
                with self.assertRaises(ValueError):module.source_transaction(value,target)
            else:
                plan,transaction=module.source_transaction(value,target)
                self.assertEqual(plan['status'],'available');self.assertEqual(plan['candidateVersion'],'6.12.118-r0')
                self.assertEqual(set(transaction['cache']),set(flow.names))
                manifest.assert_called_once_with(target/'cache')
            self.assertEqual(flow.path.read_bytes(),stored);self.assertEqual(flow.planning.call_count,1)
            flow.journal.assert_not_called();self.assertEqual(value['expiresAt'],flow.value['expiresAt'])
            return steps

    def test_warm_transaction_keeps_native_verify_complete_payload_both_simulations_and_final_sha(self):
        self.assertEqual(self.warm_transaction(),['verify','payload','simulate','simulate'])

    def test_warm_transaction_signature_payload_or_second_simulation_failure_keeps_journal_closed(self):
        self.assertEqual(self.warm_transaction('signature'),['verify'])
        self.assertEqual(self.warm_transaction('payload'),['verify','payload'])
        self.assertEqual(self.warm_transaction('second-simulate'),['verify','payload','simulate','simulate'])

class KernelFetchSourceSelectionTests(unittest.TestCase):
    def setUp(self):
        self.value = {**base_request(), 'architecture': 'x86_64'}
        self.branch, self.candidate = '3.24', '6.18.66-r0'
        self.repositories = b'https://dl-cdn.alpinelinux.org/alpine/v3.24/main\nhttps://dl-cdn.alpinelinux.org/alpine/v3.24/community\n'
        self.main = self.repositories.decode().splitlines()[0]
        self.args = ['/original/apk', '--cache-dir', '/owned/cache', '--repositories-file', '/owned/repositories', '--timeout', '8', 'fetch', '--output', '/owned/cache', 'linux-virt']
        self.kernel = dict(module.__dict__)
        self.kernel['read'] = lambda *args, **kwargs: self.repositories
        self.kernel['official_repositories'] = lambda _: self.repositories
        self.kernel['current_request'] = lambda _: None
        self.policy = ('linux-virt policy:\n  ' + self.candidate + ':\n    ' + self.main + '\n  6.18.58-r0:\n    lib/apk/db/installed\n').encode()

    def selected(self, args=None, policy=None, candidate=None):
        return apparmor_module.kernel_fetch_args(self.kernel, self.args if args is None else args, self.branch,
            self.candidate if candidate is None else candidate, self.policy if policy is None else policy, self.value)

    def test_confirmed_main_origin_keeps_supported_name_query_and_other_options(self):
        original = list(self.args)
        for origin in (self.main, self.main + '/x86_64', self.main + '/x86_64/APKINDEX.tar.gz'):
            with self.subTest(origin=origin):
                result = self.selected(policy=self.policy.replace(self.main.encode(), origin.encode()))
                expected = list(self.args)
                expected[4] = '/dev/null'
                expected[-4:-4] = ['--repository', self.main]
                self.assertEqual(result, expected)
                self.assertEqual(self.args, original)

    def test_community_candidate_keeps_original_repositories_and_name_query(self):
        result = self.selected(policy=self.policy.replace(self.main.encode(), (self.main[:-4] + 'community').encode()))
        self.assertEqual(result, self.args)
        self.assertNotIn('--repository', result)

    def test_changed_candidate_unknown_origin_and_invalid_flavor_are_refused(self):
        for args, policy, candidate in [(self.args, self.policy, '6.18.65-r0'),
                (self.args, self.policy.replace(self.main.encode(), b'https://unknown.example/main'), self.candidate),
                (self.args[:-1] + ['busybox'], self.policy, self.candidate),
                (self.args, self.policy, '6.18.66-r0;command')]:
            with self.subTest(candidate=candidate):
                with self.assertRaises(ValueError): self.selected(args, policy, candidate)

    def test_repository_drift_unreadable_input_and_expired_request_are_refused(self):
        for replacement in (b'foreign repository\n', self.repositories.replace(b'https:', b'http:')):
            self.kernel['read'] = lambda *args, replacement=replacement, **kwargs: replacement
            with self.assertRaises(ValueError): self.selected()
        self.kernel['read'] = lambda *args, **kwargs: self.repositories
        def unreadable(*args, **kwargs): raise PermissionError('private fixture')
        self.kernel['read'] = unreadable
        with self.assertRaises(PermissionError): self.selected()
        self.kernel['read'] = lambda *args, **kwargs: self.repositories
        self.kernel['current_request'] = lambda _: module.fail('HARDENING_REQUEST_EXPIRED')
        with self.assertRaisesRegex(ValueError, '^HARDENING_REQUEST_EXPIRED$'): self.selected()

    def test_malformed_or_duplicate_source_options_are_refused(self):
        for args in [[], 'not argv', self.args + ['--repositories-file'],
                self.args[:-4] + ['--repository', self.main] + self.args[-4:], self.args[:-4] + ['upgrade', *self.args[-3:]],
                [None, *self.args[1:]]]:
            with self.subTest(type=type(args).__name__):
                with self.assertRaises(ValueError): self.selected(args=args)

    def test_original_paired_bind_installs_the_source_selector(self):
        fresh = types.ModuleType('fetch_source_binding_control')
        fresh.__file__ = str(source)
        exec(compile(source.read_bytes(), str(source), 'exec'), fresh.__dict__)
        self.assertIsNone(fresh.FETCH)
        apparmor_module.kernel_prefix_bind(fresh.__dict__)
        fresh.read, fresh.current_request = self.kernel['read'], self.kernel['current_request']
        fresh.official_repositories = self.kernel['official_repositories']
        self.assertEqual(fresh.FETCH(self.args, self.branch, self.candidate, self.policy, self.value), self.selected())

    def test_selector_uses_only_existing_kernel_methods_and_fields(self):
        node = next(n for n in ast.parse(apparmor_source.read_bytes()).body if isinstance(n, ast.FunctionDef) and n.name == 'kernel_fetch_args')
        names = {n.slice.value for n in ast.walk(node) if isinstance(n, ast.Subscript) and isinstance(n.value, ast.Name)
            and n.value.id == 'kernel' and isinstance(n.slice, ast.Constant) and isinstance(n.slice.value, str)}
        self.assertTrue(names)
        for name in names:
            with self.subTest(name=name): self.assertIn(name, module.__dict__)


class KernelNativeInspectionRetryTests(unittest.TestCase):
    def setUp(self):
        raw = Path(__file__).with_name('test-host-kernel-boot-native.sh').read_text()
        body = raw.split("<<'PY'\n", 1)[1].rsplit('\nPY', 1)[0]
        node = next(n for n in ast.parse(body).body if isinstance(n, ast.FunctionDef) and n.name == 'inspect_native_source')
        self.wire = {**base_request(), 'action': 'inspect', 'expectedPlanHash': None}
        self.calls, self.output = [], io.StringIO()
        self.subject = types.SimpleNamespace(execute=self.execute, fail=module.fail)
        namespace = {'module': self.subject, 'time': types.SimpleNamespace(time=lambda: 123),
                     'json': json, 'sys': types.SimpleNamespace(stderr=self.output), 're': re, 'uuid': uuid}
        self.namespace = namespace
        exec(compile(ast.Module(body=[node], type_ignores=[]), 'native-inspection-retry', 'exec'), namespace)
        self.inspect = namespace['inspect_native_source']
        self.responses = []

    def execute(self, wire):
        self.calls.append(copy.deepcopy(wire))
        response = self.responses[min(len(self.calls) - 1, len(self.responses) - 1)]
        if isinstance(response, BaseException): raise response
        return copy.deepcopy(response)

    def blocked(self, reason):
        return {'phase': 'inspected', 'plan': {'status': 'blocked', 'reason': reason}}

    def test_later_source_inspection_recovers_timeout_with_original_input_and_bounds(self):
        original = copy.deepcopy(self.wire)
        available = {'phase': 'inspected', 'plan': {'status': 'available', 'candidateVersion': '6.12.118-r0'}}
        for reason in ['HARDENING_KERNEL_STEP_TIMEOUT', 'HARDENING_REQUEST_EXPIRED']:
            self.calls.clear(); self.output.seek(0); self.output.truncate()
            self.responses = [self.blocked(reason), self.blocked('HARDENING_KERNEL_SOURCE_PREPARED'), available]
            result, step, selected = self.inspect(self.wire)
            self.assertEqual((result, step), (available, 1))
            self.assertEqual(len(self.calls), 3); self.assertEqual(self.wire, original)
            self.assertEqual(len({call['requestId'] for call in self.calls}), 3)
            self.assertEqual(selected, self.calls[-1], 'prepare must bind the accepted inspection request')
            for call in self.calls:
                self.assertEqual({key: value for key, value in call.items() if key != 'requestId'},
                                 {key: value for key, value in {**original, 'expiresAt': 123000 + 59000}.items() if key != 'requestId'})
            self.assertEqual(self.calls[0]['requestId'], original['requestId'])
            self.assertEqual(self.output.getvalue().count('E04_NATIVE_INSPECTION_RETRY '), 1)

    def test_persistent_timeout_exits_after_six_calls_with_original_reason(self):
        self.responses = [self.blocked('HARDENING_KERNEL_STEP_TIMEOUT')]
        with self.assertRaisesRegex(ValueError, '^HARDENING_KERNEL_STEP_TIMEOUT$'):
            self.inspect(self.wire)
        self.assertEqual(len(self.calls), 6)
        self.assertEqual(self.output.getvalue().count('E04_NATIVE_INSPECTION_RETRY '), 5)

    def test_source_prepared_can_only_be_consumed_once(self):
        self.responses = [self.blocked('HARDENING_KERNEL_SOURCE_PREPARED')]
        with self.assertRaisesRegex(ValueError, '^HARDENING_KERNEL_SOURCE_PREPARED$'):
            self.inspect(self.wire)
        self.assertEqual(len(self.calls), 2); self.assertEqual(self.output.getvalue(), '')

    def test_retry_obeys_actual_source_cache_request_replay_guard(self):
        with KernelSourcePrefixTests().fixture() as flow:
            self.namespace['time'] = module.time
            def execute(current):
                self.calls.append(copy.deepcopy(current))
                try: candidate = flow.invoke(current)
                except ValueError as error:
                    return self.blocked(str(error))
                return {'phase': 'inspected', 'plan': {'status': 'available', 'candidateVersion': candidate}}
            self.subject.execute = execute
            before = copy.deepcopy(flow.value)
            result, step, selected = self.inspect(flow.value)
            self.assertEqual(result['plan']['candidateVersion'], '6.12.118-r0')
            self.assertEqual(step, 1); self.assertEqual(len(self.calls), 2)
            self.assertNotEqual(self.calls[0]['requestId'], self.calls[1]['requestId'])
            self.assertEqual(selected, self.calls[1]); self.assertEqual(flow.value, before)
            source = module.strict_json(flow.path.read_bytes())
            self.assertEqual(source['sourceRequestId'], self.calls[0]['requestId'])
            self.assertFalse((flow.fs.root / 'kernel-maintenance.json').exists())
            self.assertEqual(flow.calls, ['signed-source'])

    def test_security_or_plan_refusals_and_direct_exceptions_never_retry(self):
        for reason in ['HARDENING_IDENTITY_CHANGED', 'HARDENING_KERNEL_PACKAGE_PLAN_CHANGED',
                       'HARDENING_KERNEL_PACKAGE_SOURCE_UNKNOWN', 'HARDENING_KERNEL_CACHE_CHANGED']:
            self.calls.clear(); self.responses = [self.blocked(reason)]
            with self.assertRaisesRegex(ValueError, '^' + reason + '$'): self.inspect(self.wire)
            self.assertEqual(len(self.calls), 1)
        original = ValueError('HARDENING_REQUEST_EXPIRED')
        self.calls.clear(); self.responses = [original]
        with self.assertRaises(ValueError) as error: self.inspect(self.wire)
        self.assertIs(error.exception, original); self.assertEqual(len(self.calls), 1)
        self.assertEqual(self.output.getvalue(), '')


class KernelNativePreparationResumeTests(unittest.TestCase):
    def setUp(self):
        raw = Path(__file__).with_name('test-host-kernel-boot-native.sh').read_text()
        body = raw.split("<<'PY'\n", 1)[1].rsplit('\nPY', 1)[0]
        node = next(n for n in ast.parse(body).body if isinstance(n, ast.FunctionDef) and n.name == 'owned_preparation_retry')
        self.wire = {**base_request(), 'action': 'prepare', 'expectedPlanHash': 'a'*64}
        self.saved = {'phase': 'prepared-artifacts', 'prepareHash': module.ZERO,
            'identity': module.identity_fields(self.wire), 'plan': {'planHash': self.wire['expectedPlanHash']}}
        self.prior = None
        self.subject = types.SimpleNamespace(ROOT=Path('/owned-test-root'), ZERO=module.ZERO,
            MAX_JOURNAL_BYTES=module.MAX_JOURNAL_BYTES, identity_fields=module.identity_fields,
            journal_present=lambda path: path.name == 'preparation.json' or self.prior is not None,
            read=lambda path, **kwargs: b'prepared' if path.name == 'preparation.json' else b'journal',
            strict_json=lambda raw: raw,
            validate_journal=lambda raw: copy.deepcopy(self.saved if raw == b'prepared' else self.prior))
        self.helper_node = node
        namespace = {'module': self.subject}
        exec(compile(ast.Module(body=[node], type_ignores=[]), 'original-native-preparation-helper', 'exec'), namespace)
        self.retry = namespace['owned_preparation_retry']
        self.error = ValueError('HARDENING_REQUEST_EXPIRED')

    def test_owned_preparation_can_resume_without_faking_a_receipt(self):
        before = copy.deepcopy(self.wire), copy.deepcopy(self.saved)
        self.assertTrue(self.retry(self.wire, self.error))
        self.assertEqual((self.wire, self.saved), before)
        self.assertEqual(self.error.args, ('HARDENING_REQUEST_EXPIRED',))

    def test_unknown_failures_and_foreign_exception_types_do_not_read_files(self):
        self.subject.journal_present = lambda _: self.fail('must refuse before filesystem access')
        class ForeignError(ValueError): pass
        for error in [ValueError('HARDENING_KERNEL_CACHE_CHANGED'), ValueError('HARDENING_REQUEST_EXPIRED', 'extra'),
                RuntimeError('HARDENING_REQUEST_EXPIRED'), ForeignError('HARDENING_REQUEST_EXPIRED')]:
            with self.subTest(type=type(error).__name__): self.assertFalse(self.retry(self.wire, error))

    def test_missing_unreadable_or_invalid_preparation_never_authorizes_retry(self):
        self.subject.journal_present = lambda _: False
        self.assertFalse(self.retry(self.wire, self.error))
        self.subject.journal_present = lambda _: True
        for name in ('read', 'strict_json', 'validate_journal'):
            with self.subTest(name=name), patch.object(self.subject, name, side_effect=PermissionError('PRIVATE_DATA')):
                self.assertFalse(self.retry(self.wire, self.error))

    def test_changed_request_plan_identity_or_phase_is_rejected(self):
        variants = [{'phase': 'prepared'}, {'prepareHash': 'b'*64}, {'plan': {'planHash': 'c'*64}},
            {'identity': {**self.saved['identity'], 'requestId': str(uuid.uuid4())}},
            {'identity': {**self.saved['identity'], 'bootId': str(uuid.uuid4())}}]
        for delta in variants:
            with self.subTest(fields=list(delta)):
                self.subject.validate_journal = lambda raw, delta=delta: {**self.saved, **delta}
                self.assertFalse(self.retry(self.wire, self.error))

    def test_only_a_different_matching_terminal_journal_can_remain(self):
        prior = {'phase': 'rolled-back', 'identity': {**self.saved['identity'], 'requestId': str(uuid.uuid4())}}
        self.prior = prior
        self.assertTrue(self.retry(self.wire, self.error))
        for journal in [{**prior, 'phase': 'prepared-artifacts'},
                {**prior, 'identity': self.saved['identity']},
                {**prior, 'identity': {**prior['identity'], 'identityHash': 'c'*64}}]:
            with self.subTest(phase=journal['phase']):
                self.prior = journal
                self.assertFalse(self.retry(self.wire, self.error))

    def test_expiry_can_resume_the_same_owned_current_preparation(self):
        for phase in ('prepared-artifacts', 'packages-installed', 'boot-staged', 'prepared'):
            with self.subTest(phase=phase):
                self.prior = {**copy.deepcopy(self.saved), 'phase': phase, 'prepareHash': 'b'*64}
                before = copy.deepcopy((self.wire, self.saved, self.prior))
                self.assertTrue(self.retry(self.wire, self.error))
                self.assertEqual((self.wire, self.saved, self.prior), before)

    def test_current_preparation_identity_plan_phase_and_unknown_hash_remain_bound(self):
        current = {**copy.deepcopy(self.saved), 'phase': 'packages-installed'}
        for change in [{'phase': 'activated'}, {'phase': 'unknown'},
                       {'plan': {'planHash': 'c'*64}},
                       {'identity': {**current['identity'], 'bootId': str(uuid.uuid4())}},
                       {'identity': {**current['identity'], 'identityHash': 'c'*64}},
                       {'identity': {**current['identity'], 'requestId': str(uuid.uuid4())}}]:
            with self.subTest(change=change):
                self.prior = {**current, **change}
                self.assertFalse(self.retry(self.wire, self.error))
        self.prior = current
        self.assertFalse(self.retry({**self.wire, 'prepareHash': 'c'*64}, self.error))

    def test_helper_uses_only_existing_product_module_readers(self):
        referenced = {node.attr for node in ast.walk(self.helper_node) if isinstance(node, ast.Attribute)
            and isinstance(node.value, ast.Name) and node.value.id == 'module'}
        self.assertTrue(referenced)
        for name in referenced:
            with self.subTest(name=name): self.assertTrue(hasattr(module, name))

    def test_native_loop_retains_each_expiry_and_never_exceeds_six_owned_calls(self):
        raw = Path(__file__).with_name('test-host-kernel-boot-native.sh').read_text()
        tree = ast.parse(raw.split("<<'PY'\n", 1)[1].rsplit('\nPY', 1)[0])
        loop = next(n for n in ast.walk(tree) if isinstance(n, ast.For) and isinstance(n.iter, ast.Call)
            and isinstance(n.target, ast.Name) and n.target.id == '_'
            and isinstance(n.iter.func, ast.Name) and n.iter.func.id == 'range' and len(n.iter.args) == 1
            and isinstance(n.iter.args[0], ast.Constant) and n.iter.args[0].value == 6)
        code = compile(ast.Module(body=[loop], type_ignores=[]), 'original-native-preparation-loop', 'exec')
        for repeated in (False, True):
            with self.subTest(repeated=repeated):
                calls = []
                def execute(wire):
                    calls.append(copy.deepcopy(wire))
                    if len(calls) == 1 or repeated: raise self.error
                    return {'phase': 'prepared', 'prepareHash': 'b'*64}
                subject = types.SimpleNamespace(execute=execute, atomic=lambda *args: None, encoded=lambda value: b'{}')
                state = {'wire': copy.deepcopy(self.wire), 'receipt': {'phase': 'inspected'}}
                stderr = io.StringIO()
                namespace = {'module': subject, 'state': state,
                    'owned_preparation_retry': lambda wire, error: True, 'time': types.SimpleNamespace(time=lambda: 123),
                    'json': json, 'sys': types.SimpleNamespace(stderr=stderr), 'state_path': Path('/not-written')}
                if repeated:
                    with self.assertRaises(ValueError) as raised: exec(code, namespace)
                    self.assertIs(raised.exception, self.error)
                    self.assertEqual(state['receipt']['phase'], 'inspected')
                else:
                    exec(code, namespace)
                    self.assertEqual(state['receipt']['phase'], 'prepared')
                self.assertEqual(len(calls), 6 if repeated else 2)
                self.assertEqual(calls[0]['requestId'], calls[1]['requestId'])
                self.assertEqual(calls[0]['expectedPlanHash'], calls[1]['expectedPlanHash'])
                self.assertEqual(calls[0]['expiresAt'], 123000+59000)
                self.assertEqual(stderr.getvalue().count('E04_NATIVE_PREPARATION_RESUME '), 5 if repeated else 1)


class KernelNativeRollbackResumeTests(unittest.TestCase):
    def setUp(self):
        raw = Path(__file__).with_name('test-host-kernel-boot-native.sh').read_text()
        tree = ast.parse(raw.split("<<'PY'\n", 1)[1].rsplit('\nPY', 1)[0])
        nodes = [n for n in tree.body if isinstance(n, ast.FunctionDef)
                 and n.name in {'owned_rollback_retry', 'execute_owned_rollback'}]
        self.wire = {**base_request(), 'action': 'rollback', 'expectedPlanHash': 'a'*64, 'prepareHash': 'b'*64}
        self.saved = {'phase': 'prepared', 'prepareHash': 'b'*64,
                      'identity': module.identity_fields(self.wire), 'plan': {'planHash': 'a'*64}}
        self.subject = types.SimpleNamespace(ROOT=Path('/owned-test-root'), ZERO=module.ZERO,
            MAX_JOURNAL_BYTES=module.MAX_JOURNAL_BYTES, identity_fields=module.identity_fields,
            journal_present=lambda _: True, read=lambda *args, **kwargs: b'journal',
            strict_json=lambda raw: raw, validate_journal=lambda _: copy.deepcopy(self.saved))
        self.log = io.StringIO()
        self.namespace = {'module': self.subject, 'time': types.SimpleNamespace(time=lambda: 123),
                          'json': json, 'sys': types.SimpleNamespace(stderr=self.log)}
        exec(compile(ast.Module(body=nodes, type_ignores=[]), 'actual-native-rollback-resume', 'exec'), self.namespace)
        self.retry = self.namespace['owned_rollback_retry']
        self.execute = self.namespace['execute_owned_rollback']
        self.error = ValueError('HARDENING_REQUEST_EXPIRED')

    def test_same_owned_rollback_preserves_request_plan_and_preparation(self):
        before = copy.deepcopy((self.wire, self.saved))
        self.assertTrue(self.retry(self.wire, self.error))
        self.assertEqual((self.wire, self.saved), before)

    def test_other_errors_never_read_or_retry_the_journal(self):
        self.subject.journal_present = lambda _: self.fail('unexpected journal read')
        class ForeignError(ValueError): pass
        for error in [ValueError('HARDENING_IDENTITY_CHANGED'), RuntimeError('HARDENING_REQUEST_EXPIRED'),
                      ValueError('HARDENING_REQUEST_EXPIRED', 'extra'), ForeignError('HARDENING_REQUEST_EXPIRED')]:
            with self.subTest(error=type(error).__name__): self.assertFalse(self.retry(self.wire, error))

    def test_changed_identity_plan_phase_or_prepare_hash_is_refused(self):
        for change in [{'phase': 'unknown'}, {'prepareHash': module.ZERO}, {'prepareHash': 'c'*64},
                       {'plan': {'planHash': 'c'*64}},
                       {'identity': {**self.saved['identity'], 'requestId': str(uuid.uuid4())}},
                       {'identity': {**self.saved['identity'], 'bootId': str(uuid.uuid4())}}]:
            with self.subTest(change=change):
                self.subject.validate_journal = lambda _, change=change: {**self.saved, **change}
                self.assertFalse(self.retry(self.wire, self.error))

    def test_unreadable_missing_or_wrong_action_never_grants_retry(self):
        self.subject.journal_present = lambda _: False
        self.assertFalse(self.retry(self.wire, self.error))
        self.subject.journal_present = lambda _: True
        for name in ['read', 'strict_json', 'validate_journal']:
            with patch.object(self.subject, name, side_effect=PermissionError('fixture')):
                self.assertFalse(self.retry(self.wire, self.error))
        self.assertFalse(self.retry({**self.wire, 'action': 'prepare'}, self.error))
        self.assertFalse(self.retry({**self.wire, 'prepareHash': module.ZERO}, self.error))

    def test_natural_retry_and_exhaustion_keep_the_original_limit_and_error(self):
        for repeated in [False, True]:
            with self.subTest(repeated=repeated):
                calls = []
                self.log.seek(0); self.log.truncate()
                def execute(wire):
                    calls.append(copy.deepcopy(wire))
                    if repeated or len(calls) == 1: raise self.error
                    return {'phase': 'rolled-back'}
                self.subject.execute = execute
                if repeated:
                    with self.assertRaises(ValueError) as caught: self.execute(self.wire)
                    self.assertIs(caught.exception, self.error)
                else:
                    self.assertEqual(self.execute(self.wire), {'phase': 'rolled-back'})
                self.assertEqual(len(calls), 6 if repeated else 2)
                self.assertTrue(all(row == {**self.wire, 'expiresAt': 123000+59000} for row in calls))
                self.assertEqual(self.log.getvalue().count('E04_NATIVE_ROLLBACK_RESUME '), 5 if repeated else 1)


class KernelPayloadDataCacheTests(unittest.TestCase):
    """Actual gzip payload and MAC tampering controls; no APK signature claim."""
    @contextlib.contextmanager
    def fixture(self, actual_permissions=False):
        data, expected = KernelStreamAndClockTests().package(small_members=1)
        directory = '/root' if actual_permissions else None
        with tempfile.TemporaryDirectory(prefix='kernel-payload-data-', dir=directory) as name, ExitStack() as stack:
            root = Path(name); path = root/'fixture.apk'; path.write_bytes(data); path.chmod(0o600)
            original = module.kernel_payload
            original_open = tarfile.open
            stack.enter_context(patch.object(module, 'ROOT', root))
            stack.enter_context(patch.object(module, 'LOCK_FD', 7))
            stack.enter_context(patch.object(module, 'kernel_payload', original))
            stack.enter_context(patch.object(module.os, 'uname', return_value=types.SimpleNamespace(machine='x86_64'), create=True))
            stack.enter_context(patch.object(module.os, 'O_NOFOLLOW', getattr(os, 'O_NOFOLLOW', 0), create=True))
            if not actual_permissions:
                def proof(file, private=False, limit=module.MAX_TREE_BYTES):
                    body = Path(file).read_bytes()
                    if len(body)>limit: module.fail('HARDENING_KERNEL_UNTRUSTED_PATH')
                    return {'sha256':hashlib.sha256(body).hexdigest(),'size':len(body),'mode':0o600,'uid':0,'gid':0}
                def atomic(file, body, **unused):
                    Path(file).write_bytes(body); Path(file).chmod(0o600)
                stack.enter_context(patch.object(module, 'file_proof', side_effect=proof))
                stack.enter_context(patch.object(module, 'atomic', side_effect=atomic))
            opened = stack.enter_context(patch.object(module.tarfile, 'open', wraps=original_open))
            apparmor_module.kernel_payload_cache_bind(module.__dict__)
            yield root, path, expected, opened

    def parse(self, path):
        return module.kernel_payload(path, 'linux-virt', '6.12.118-r0')

    def memo(self, root):
        rows=list(root.glob('kernel-payload-data-*.json'));self.assertEqual(len(rows),1);return rows[0]

    def test_same_complete_archive_uses_authenticated_data_and_keeps_all_hashes(self):
        with self.fixture() as (root,path,expected,opened):
            self.assertEqual(self.parse(path),expected);self.assertEqual(opened.call_count,1)
            memo=self.memo(root);before=memo.read_bytes();key=(root/'kernel-payload-data.key').read_bytes()
            self.assertEqual(self.parse(path),expected);self.assertEqual(opened.call_count,1)
            self.assertEqual(memo.read_bytes(),before);self.assertEqual((root/'kernel-payload-data.key').read_bytes(),key)
            self.assertEqual({f.name for f in root.iterdir()},{path.name,memo.name,'kernel-payload-data.key'})
            with patch.object(module,'LOCK_FD',None):self.assertEqual(self.parse(path),expected)
            self.assertEqual(opened.call_count,2)

    def test_bad_cached_body_or_mac_is_rejected_without_replacing_original_data(self):
        for mutation in ('payload','mac','context','extra','duplicate'):
            with self.subTest(mutation=mutation),self.fixture() as (root,path,expected,opened):
                self.parse(path);memo=self.memo(root);row=json.loads(memo.read_bytes())
                if mutation=='payload':row['payload']['/boot/vmlinuz-virt']['sha256']='0'*64
                elif mutation=='mac':row['mac']='0'*64
                elif mutation=='context':row['context']['architecture']='aarch64'
                elif mutation=='extra':row['unexpected']=True
                bad=module.encoded(row)
                if mutation=='duplicate':bad=bad[:-1]+b',"mac":"'+row['mac'].encode()+b'"}'
                memo.write_bytes(bad)
                with self.assertRaises(ValueError):self.parse(path)
                self.assertEqual(opened.call_count,1);self.assertEqual(memo.read_bytes(),bad)

    def test_missing_wrong_or_truncated_key_never_regenerates_a_trusted_memo(self):
        for mutation in ('missing','wrong','short','long'):
            with self.subTest(mutation=mutation),self.fixture() as (root,path,expected,opened):
                self.parse(path);memo=self.memo(root);before=memo.read_bytes();key=root/'kernel-payload-data.key'
                if mutation=='missing':key.unlink()
                else:key.write_bytes(b'x'*(31 if mutation=='short' else 33 if mutation=='long' else 32))
                with self.assertRaises(ValueError):self.parse(path)
                self.assertEqual(opened.call_count,1);self.assertEqual(memo.read_bytes(),before)
                if mutation=='missing':self.assertFalse(key.exists())

    def test_changed_archive_crc_and_smaller_policy_cannot_reuse_old_data(self):
        with self.fixture() as (root,path,expected,opened):
            self.parse(path);memo=self.memo(root);before=memo.read_bytes();key=(root/'kernel-payload-data.key').read_bytes()
            body=bytearray(path.read_bytes());body[-8]^=1;path.write_bytes(body)
            with self.assertRaises((ValueError,OSError,EOFError,tarfile.TarError)):self.parse(path)
            self.assertEqual(memo.read_bytes(),before);self.assertEqual((root/'kernel-payload-data.key').read_bytes(),key)
        with self.fixture() as (root,path,expected,opened):
            self.parse(path);memo=self.memo(root);before=memo.read_bytes()
            with patch.object(module,'MAX_TREE_FILES',3),self.assertRaisesRegex(ValueError,'HARDENING_KERNEL_DISK_LOW'):self.parse(path)
            self.assertEqual(memo.read_bytes(),before)

    def test_changed_compiled_parser_is_read_again_and_preserves_old_data(self):
        with self.fixture() as (root,path,expected,opened):
            self.parse(path);memo=self.memo(root);before=memo.read_bytes()
            source=Path(module.__file__).read_text();node=next(n for n in ast.parse(source).body if isinstance(n,ast.FunctionDef) and n.name=='kernel_payload')
            node.body[0].value=ast.Constant('different compiled parser fingerprint; same complete checks')
            exec(compile(ast.fix_missing_locations(ast.Module(body=[node],type_ignores=[])),module.__file__,'exec'),module.__dict__)
            apparmor_module.kernel_payload_cache_bind(module.__dict__)
            self.assertEqual(self.parse(path),expected);self.assertEqual(opened.call_count,2)
            self.assertEqual(memo.read_bytes(),before);self.assertEqual(len(list(root.glob('kernel-payload-data-*.json'))),2)

    def test_missing_key_with_another_cache_context_cannot_be_silently_recreated(self):
        with self.fixture() as (root,path,expected,opened):
            self.parse(path);memo=self.memo(root);before=memo.read_bytes();key=root/'kernel-payload-data.key';key.unlink()
            with patch.object(module,'MAX_TREE_FILES',module.MAX_TREE_FILES+1),self.assertRaises(ValueError):self.parse(path)
            self.assertFalse(key.exists());self.assertEqual(memo.read_bytes(),before)

    @unittest.skipUnless(sys.platform=='linux' and getattr(os,'geteuid',lambda:1)()==0,'requires actual Linux root file ownership')
    def test_actual_private_permissions_links_and_key_owner_are_enforced(self):
        with self.fixture(actual_permissions=True) as (root,path,expected,opened):
            self.assertEqual(self.parse(path),expected);self.assertEqual(self.parse(path),expected)
            memo=self.memo(root);key=root/'kernel-payload-data.key';before=key.read_bytes()
            key.chmod(0o640)
            with self.assertRaises(ValueError):self.parse(path)
            key.chmod(0o600);key.unlink();key.symlink_to(path)
            with self.assertRaises(ValueError):self.parse(path)
            self.assertEqual(memo.lstat().st_uid,0);self.assertEqual(memo.lstat().st_mode&0o777,0o600)
            self.assertEqual(len(before),32);self.assertTrue(key.is_symlink())


class KernelRestoreBindingTests(unittest.TestCase):
    def test_foreign_function_namespace_is_not_replaced(self):
        foreign={};exec('def restore_module_tree(state):return state',foreign)
        original=foreign['restore_module_tree'];namespace={'restore_module_tree':original,'module_manifest':lambda *a,**k:None}
        apparmor_module.kernel_restore_bind(namespace)
        self.assertIs(namespace['restore_module_tree'],original)


class KernelCopyBindingTests(unittest.TestCase):
    def test_manifest_fallback_retains_the_fresh_reader_and_restores_both_namespaces(self):
        calls=[];scope={'sys':types.SimpleNamespace(platform='linux'),'calls':calls}
        exec("def stage_boot(path):\n return module_manifest(path)\ndef module_manifest(path):\n return file_proof(path)\n",scope)
        original_stage=scope['stage_boot'];original_manifest=scope['module_manifest'];original_proof=lambda *a,**kw:'slow-original'
        scope['file_proof']=original_proof
        fake=types.SimpleNamespace(RLIMIT_NOFILE=7,getrlimit=lambda _:(1024,1024))
        def fresh(*args,**kwargs):calls.append('fresh-current-proof');return 'complete-current-hash'
        with patch.dict(sys.modules,{'resource':fake}),patch.object(apparmor_module,'kernel_copy_file_reader',return_value=(fresh,lambda:calls.append('closed'))):
            apparmor_module.kernel_copy_bind(scope,'stage_boot')
            self.assertEqual(scope['stage_boot']('original-path'),'complete-current-hash')
        self.assertEqual(calls,['closed','fresh-current-proof','closed'])
        self.assertIs(scope['file_proof'],original_proof);self.assertIs(scope['module_manifest'],original_manifest)
        self.assertIsNot(scope['stage_boot'],original_stage)

    def test_foreign_copy_namespace_is_never_replaced(self):
        foreign={};exec('def copy_modules(*a,**kw):return 1',foreign)
        original=foreign['copy_modules'];scope={'copy_modules':original,'file_proof':object(),'module_manifest':object()}
        apparmor_module.kernel_copy_bind(scope)
        self.assertIs(scope['copy_modules'],original)

    def test_original_proof_and_manifest_are_restored_when_copy_fails(self):
        calls=[];original=ValueError('original-copy-failure')
        scope={'sys':types.SimpleNamespace(platform='linux'),'failure':original,'calls':calls}
        exec("def copy_modules(*a,**kw):\n calls.append(module_manifest('source'))\n raise failure",scope)
        copy=scope['copy_modules'];proof=lambda *a,**kw:'original-proof';manifest=lambda *a,**kw:'original-manifest'
        scope.update(file_proof=proof,module_manifest=manifest)
        fake=types.SimpleNamespace(RLIMIT_NOFILE=7,getrlimit=lambda _: (1024,1024))
        with patch.dict(sys.modules,{'resource':fake}),patch.object(apparmor_module,'kernel_copy_file_reader',return_value=(lambda *a,**kw:'new-proof',lambda:calls.append('closed'))):
            apparmor_module.kernel_copy_bind(scope)
            with self.assertRaises(ValueError)as caught:scope['copy_modules']('source','target',{})
        self.assertIs(caught.exception,original);self.assertIs(scope['file_proof'],proof);self.assertIs(scope['module_manifest'],manifest)
        self.assertIsNot(scope['copy_modules'],copy);self.assertEqual(calls,['closed','original-manifest','closed'])

    def test_low_descriptor_limit_uses_the_original_copy_without_reader(self):
        scope={'sys':types.SimpleNamespace(platform='linux')}
        exec('def copy_modules(*a,**kw):return (a,kw)',scope)
        proof,manifest=object(),object();scope.update(file_proof=proof,module_manifest=manifest)
        fake=types.SimpleNamespace(RLIMIT_NOFILE=7,getrlimit=lambda _: (256,256))
        with patch.dict(sys.modules,{'resource':fake}),patch.object(apparmor_module,'kernel_copy_file_reader',side_effect=AssertionError('unexpected descriptor reader')):
            apparmor_module.kernel_copy_bind(scope)
            self.assertEqual(scope['copy_modules']('source',value=3),(('source',),{'value':3}))
        self.assertIs(scope['file_proof'],proof);self.assertIs(scope['module_manifest'],manifest)

    def test_staging_reader_preserves_original_failure_and_restores_all_readers(self):
        calls = []; failure = ValueError('original-stage-failure')
        scope = {'sys': types.SimpleNamespace(platform='linux'), 'failure': failure, 'calls': calls}
        exec("def stage_boot(state,request):\n calls.append((state,request,file_proof('original-module')))\n raise failure", scope)
        original = scope['stage_boot']; proof = object(); manifest = object()
        scope.update(file_proof=proof, module_manifest=manifest)
        fake = types.SimpleNamespace(RLIMIT_NOFILE=7, getrlimit=lambda _: (1024, 1024))
        with patch.dict(sys.modules, {'resource': fake}), patch.object(apparmor_module, 'kernel_copy_file_reader',
                return_value=(lambda *a, **kw: 'current-complete-proof', lambda: calls.append('closed'))):
            apparmor_module.kernel_copy_bind(scope, 'stage_boot')
            state, request = object(), object()
            with self.assertRaises(ValueError) as caught: scope['stage_boot'](state, request)
        self.assertIs(caught.exception, failure); self.assertIsNot(scope['stage_boot'], original)
        self.assertEqual(calls, [(state, request, 'current-complete-proof'), 'closed'])
        self.assertIs(scope['file_proof'], proof); self.assertIs(scope['module_manifest'], manifest)

    def test_staging_low_descriptor_fallback_keeps_original_arguments_and_checks(self):
        scope = {'sys': types.SimpleNamespace(platform='linux')}
        exec('def stage_boot(*a,**kw):return (a,kw)', scope)
        proof, manifest = object(), object(); scope.update(file_proof=proof, module_manifest=manifest)
        fake = types.SimpleNamespace(RLIMIT_NOFILE=7, getrlimit=lambda _: (256, 256))
        with patch.dict(sys.modules, {'resource': fake}), patch.object(apparmor_module, 'kernel_copy_file_reader',
                side_effect=AssertionError('unexpected descriptor reader')):
            apparmor_module.kernel_copy_bind(scope, 'stage_boot')
            self.assertEqual(scope['stage_boot']('original', expected='unchanged'), (('original',), {'expected': 'unchanged'}))
        self.assertIs(scope['file_proof'], proof); self.assertIs(scope['module_manifest'], manifest)


@unittest.skipUnless(sys.platform=='linux' and getattr(os,'geteuid',lambda:1)()==0,'requires real Linux root module file descriptors')
class KernelCopyDescriptorFilesystemTests(KernelModuleBackupDirectoryFilesystemTests):
    def fixture(self):
        result=super().fixture();stack=result[0]
        for name in ('copy_modules','file_proof','module_manifest'):stack.enter_context(patch.object(module,name,getattr(module,name)))
        apparmor_module.kernel_manifest_bind(module.__dict__)
        apparmor_module.kernel_copy_bind(module.__dict__)
        return result

    def test_private_apk_reuses_only_same_current_descriptor_and_rehashes_changed_bytes(self):
        stack,root,source,target,manifest=self.fixture()
        with stack:
            path=source/'original.apk';path.write_bytes(b'original private package');path.chmod(0o600)
            reader,close=apparmor_module.kernel_copy_file_reader(module.__dict__,module.file_proof)
            reading=os.read;reads=[]
            def observed(fd,size):
                result=reading(fd,size)
                if os.fstat(fd).st_ino==path.stat().st_ino:reads.append(len(result))
                return result
            try:
                with patch.object(module.os,'read',side_effect=observed):
                    first=reader(path,private=True);initial_reads=len(reads)
                    self.assertGreater(initial_reads,0)
                    self.assertEqual(reader(path,private=True),first);self.assertEqual(len(reads),initial_reads)
                    before=path.stat();path.write_bytes(b'x'*before.st_size);os.utime(path,ns=(before.st_atime_ns,before.st_mtime_ns))
                    changed=reader(path,private=True)
                    self.assertGreater(len(reads),initial_reads);self.assertNotEqual(changed,first)
                    self.assertEqual(changed,module.file_proof(path,private=True))
            finally:close()

    def test_directory_cache_remains_bounded_without_permanent_slow_fallback(self):
        stack,root,source,target,manifest=self.fixture()
        with stack:
            paths=[]
            for index in range(300):
                directory=source/('branch-'+str(index));directory.mkdir(mode=0o755)
                path=directory/'original.ko';path.write_bytes(b'original-module');path.chmod(0o644);paths.append(path)
            fallbacks=[];original=module.file_proof
            def fallback(*args,**kwargs):
                fallbacks.append(args[0]);return original(*args,**kwargs)
            before=len(os.listdir('/proc/self/fd'))
            reader,close=apparmor_module.kernel_copy_file_reader(module.__dict__,fallback)
            try:
                for path in paths:
                    self.assertEqual(reader(path),original(path))
                    self.assertLessEqual(len(os.listdir('/proc/self/fd')),before+257)
                self.assertEqual(fallbacks,[],'exhausting old cached branches must not force every later read through the slow path')
                old=paths[0].stat();paths[0].write_bytes(b'changed-module');os.utime(paths[0],ns=(old.st_atime_ns,old.st_mtime_ns))
                self.assertEqual(reader(paths[0]),original(paths[0]))
                paths[0].parent.chmod(0o777)
                with patch.object(apparmor_module,'kernel_fd_file',side_effect=AssertionError('untrusted ancestor cannot read data')):
                    with self.assertRaisesRegex(ValueError,'HARDENING_KERNEL_UNTRUSTED_PATH'):reader(paths[0])
            finally:
                paths[0].parent.chmod(0o755);close()
            self.assertEqual(len(os.listdir('/proc/self/fd')),before)

    def test_every_read_hashes_actual_bytes_even_when_mtime_is_restored(self):
        stack,root,source,target,manifest=self.fixture()
        with stack:
            path=source/'kernel/original.ko';info=path.stat();original=module.file_proof
            reader,close=apparmor_module.kernel_copy_file_reader(module.__dict__,original)
            before=len(os.listdir('/proc/self/fd'))
            try:
                self.assertEqual(reader(path),original(path));path.write_bytes(b'x'*info.st_size)
                os.utime(path,ns=(info.st_atime_ns,info.st_mtime_ns))
                current=reader(path);self.assertEqual(current,original(path));self.assertNotEqual(current,manifest['kernel/original.ko'])
            finally:close()
            self.assertEqual(len(os.listdir('/proc/self/fd')),before)

    def test_complete_copy_rejects_changed_bytes_even_when_timestamps_have_not_advanced(self):
        stack,root,source,target,manifest=self.fixture()
        with stack:
            path=source/'kernel/original.ko';before=path.stat();read=os.read;fstat=os.fstat;named=os.stat;changed=[]
            def coarse(info):
                if info.st_ino!=before.st_ino:return info
                values={name:getattr(info,name)for name in dir(info)if name.startswith('st_')}
                values['st_ctime_ns']=before.st_ctime_ns
                return types.SimpleNamespace(**values)
            def mutate(fd,size):
                data=read(fd,size)
                if data and not changed and fstat(fd).st_ino==before.st_ino:
                    path.write_bytes(b'x'*before.st_size);os.utime(path,ns=(before.st_atime_ns,before.st_mtime_ns));changed.append(True)
                return data
            with patch.object(module.os,'read',side_effect=mutate),patch.object(module.os,'fstat',side_effect=lambda fd:coarse(fstat(fd))),patch.object(module.os,'stat',side_effect=lambda *a,**k:coarse(named(*a,**k))):
                with self.assertRaises(ValueError):module.copy_modules(source,target,manifest,flavor='linux-virt')
            self.assertTrue(changed);self.assertFalse((target/'kernel/original.ko').exists())

    def test_cached_ancestor_owner_or_mode_is_checked_before_opening_file_data(self):
        for change in ('owner','writable'):
            stack,root,source,target,manifest=self.fixture()
            with stack:
                parent=source/'kernel';path=parent/'original.ko';info=parent.stat()
                reader,close=apparmor_module.kernel_copy_file_reader(module.__dict__,module.file_proof)
                try:
                    self.assertEqual(reader(path),module.file_proof(path))
                    if change=='owner':os.chown(parent,65534,info.st_gid)
                    else:parent.chmod(0o777)
                    with patch.object(apparmor_module,'kernel_fd_file',side_effect=AssertionError('untrusted ancestor cannot open file data')):
                        with self.assertRaisesRegex(ValueError,'HARDENING_KERNEL_UNTRUSTED_PATH'):reader(path)
                finally:
                    os.chown(parent,info.st_uid,info.st_gid);parent.chmod(stat.S_IMODE(info.st_mode));close()

    def test_copy_restores_namespaces_and_closes_descriptors_on_success_and_rejection(self):
        stack,root,source,target,manifest=self.fixture()
        with stack:
            proof,manifest_reader=module.file_proof,module.module_manifest;before=len(os.listdir('/proc/self/fd'))
            module.copy_modules(source,target,manifest,flavor='linux-virt')
            self.assertIs(module.file_proof,proof);self.assertIs(module.module_manifest,manifest_reader)
            self.assertEqual(len(os.listdir('/proc/self/fd')),before)
            path=target/'kernel/original.ko';info=path.stat();path.write_bytes(b'x'*info.st_size)
            os.utime(path,ns=(info.st_atime_ns,info.st_mtime_ns))
            with self.assertRaisesRegex(ValueError,'HARDENING_KERNEL_BACKUP_CHANGED'):module.copy_modules(source,target,manifest,flavor='linux-virt')
            self.assertEqual(path.read_bytes(),b'x'*info.st_size)
            self.assertIs(module.file_proof,proof);self.assertIs(module.module_manifest,manifest_reader)
            self.assertEqual(len(os.listdir('/proc/self/fd')),before);self.assert_source_preserved(source,manifest)

    def test_replaced_ancestor_during_a_read_is_rejected(self):
        stack,root,source,target,manifest=self.fixture()
        with stack:
            path=source/'kernel/original.ko';reader,close=apparmor_module.kernel_copy_file_reader(module.__dict__,module.file_proof)
            original_read=os.read;swapped=[False]
            def read(fd,limit):
                block=original_read(fd,limit)
                if block and not swapped[0]:
                    swapped[0]=True;os.rename(source/'kernel',root/'original-kernel');(source/'kernel').mkdir(mode=0o755)
                return block
            try:
                with patch.object(module.os,'read',side_effect=read),self.assertRaisesRegex(ValueError,'HARDENING_KERNEL_SOURCE_CHANGED'):reader(path)
            finally:close()
            self.assertTrue(swapped[0]);self.assertEqual((root/'original-kernel/original.ko').read_bytes(),b'original root-owned module')

    def test_directory_cache_is_bounded_and_fallback_still_hashes_full_files(self):
        stack,root,source,target,manifest=self.fixture()
        with stack:
            reader,close=apparmor_module.kernel_copy_file_reader(module.__dict__,module.file_proof)
            before=len(os.listdir('/proc/self/fd'))
            try:
                for number in range(260):
                    folder=source/('directory-'+str(number));folder.mkdir(mode=0o700)
                    path=folder/'module.ko';path.write_bytes(b'actual complete module bytes');path.chmod(0o600)
                    self.assertEqual(reader(path),module.file_proof(path))
                    self.assertLessEqual(len(os.listdir('/proc/self/fd'))-before,256)
            finally:close()
            self.assertEqual(len(os.listdir('/proc/self/fd')),before)


@unittest.skipUnless(sys.platform=='linux' and getattr(os,'geteuid',lambda:1)()==0,'requires real Linux root original module trees')
class KernelRestoreShortcutFilesystemTests(KernelModuleRestoreDirectoryFilesystemTests):
    def fixture(self):
        result=super().fixture();stack=result[0]
        stack.enter_context(patch.object(module,'restore_module_tree',module.restore_module_tree))
        stack.enter_context(patch.object(module,'module_manifest',module.module_manifest))
        apparmor_module.kernel_manifest_bind(module.__dict__)
        apparmor_module.kernel_restore_bind(module.__dict__)
        return result

    def test_complete_full_hash_match_skips_duplicate_file_walk_and_preserves_all_originals(self):
        stack,root,state,backup,original,manifest,before=self.fixture()
        with stack:
            module.restore_module_tree(state)
            live=KernelModuleBackupDirectoryFilesystemTests.source_stats(self,original)
            with patch.object(module,'module_destination_directory',side_effect=AssertionError('unexpected repair')):
                module.restore_module_tree(state)
            self.assertEqual(KernelModuleBackupDirectoryFilesystemTests.source_stats(self,original),live)
            self.assert_backup_preserved(backup,manifest,before)

    def test_backup_or_live_content_change_with_restored_mtime_is_never_shortcut(self):
        for location in ('backup','original'):
            with self.subTest(location=location):
                stack,root,state,backup,original,manifest,before=self.fixture()
                with stack:
                    module.restore_module_tree(state)
                    path=(backup if location=='backup'else original)/'kernel/original.ko';info=path.stat()
                    path.write_bytes(b'x'*info.st_size);os.utime(path,ns=(info.st_atime_ns,info.st_mtime_ns))
                    with self.assertRaises(ValueError):module.restore_module_tree(state)
                    self.assertEqual(path.read_bytes(),b'x'*info.st_size)


@unittest.skipUnless(Path(__file__).with_name('host-kernel-lab-guest.sh').is_file(),'native readiness checked from repository guest source')
class KernelNativeHostIdleTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        text=Path(__file__).with_name('host-kernel-lab-guest.sh').read_text()
        start='host_idle() {\n    python3 -I -B - "$root/host-kernel-maintenance.py" <<\'PY\'\n'
        cls.program=text.split(start,1)[1].split('\nPY\n}',1)[0]
        cls.guest=text

    def readiness(self,inventory,operations):
        def local(path,*args):return inventory if '/instances?' in path else operations
        loader=types.SimpleNamespace(exec_module=lambda target:setattr(target,'empty_remote',module.empty_remote))
        spec=types.SimpleNamespace(loader=loader)
        with patch.object(module,'local_incus',side_effect=local),patch.object(sys,'argv',['native-idle','original-kernel-template.py']),\
                patch.object(importlib.util,'spec_from_file_location',return_value=spec),\
                patch.object(importlib.util,'module_from_spec',return_value=types.SimpleNamespace()):
            try:exec(compile(self.program,'native-host-idle','exec'),{})
            except SystemExit as result:return result.code
        return 0

    def test_actual_product_gate_keeps_terminal_operations_ready(self):
        for value in ({},{'success':[{'status':'Success'}]},{'failure':[{'status':'Failure'}]},{'cancelled':[{'status':'Cancelled'}]}):
            with self.subTest(value=value):self.assertEqual(self.readiness([],value),0)

    def test_busy_or_malformed_operations_never_become_ready(self):
        for value in ({'running':[{'status':'Running'}]},{'pending':[{'status':'Pending'}]},{'pending':'unknown'},
                      {'success':[{'status':['Success']}]},{'success':[{'status':True}]}):
            with self.subTest(value=value):self.assertEqual(self.readiness([],value),1)

    def test_customer_inventory_aborts_readiness_before_operations(self):
        self.assertEqual(self.readiness([{'name':'existing','status':'Stopped'}],{}),2)

    def test_unknown_product_errors_abort_readiness(self):
        with patch.object(module,'empty_remote',side_effect=ValueError('HARDENING_KERNEL_INCUS_UNREADY')):
            self.assertEqual(self.readiness([],{}),2)

    def test_post_boot_rollback_keeps_readiness_before_and_after_product_action(self):
        branch=self.guest.split('    post-rollback)\n',1)[1].split('        ;;',1)[0]
        self.assertIn('host_ready; phase rollback; host_ready;',branch)
        self.assertIn('for round in $(seq 1 45)',self.guest)
        self.assertIn('sleep 2',self.guest)
        self.assertIn('[[ $idle_code == 0 || $idle_code == 1 ]] || return "$idle_code"',self.guest)


class KernelFdManifestFallbackTests(unittest.TestCase):
    def test_nonlinux_binding_keeps_the_original_call_without_directory_fd_operations(self):
        namespace=dict(module.__dict__)
        exec("def module_manifest(path,require_modules=True,flavor=None):\n return (path,require_modules,flavor)\n",namespace)
        namespace['sys']=types.SimpleNamespace(platform='win32')
        apparmor_module.kernel_manifest_bind(namespace)
        marker=object();self.assertEqual(namespace['module_manifest'](marker,False,'linux-lts'),(marker,False,'linux-lts'))

    def test_actual_staging_call_preserves_verified_proofs_after_transport_binding(self):
        program = ast.parse(Path(module.__file__).read_text(encoding='utf8'))
        stage = next(node for node in program.body if isinstance(node, ast.FunctionDef) and node.name == 'stage_boot')
        calls = [node.value for node in ast.walk(stage) if isinstance(node, ast.Assign) and any(
            isinstance(target, ast.Subscript) and isinstance(target.value, ast.Name) and target.value.id == 'transaction' and
            isinstance(target.slice, ast.Constant) and target.slice.value == 'candidateModules' for target in node.targets)]
        self.assertEqual(len(calls), 1)
        call = calls[0]; self.assertIsInstance(call.func, ast.Name)
        self.assertEqual(call.func.id, 'module_manifest')
        namespace = dict(module.__dict__)
        exec("def module_manifest(path,require_modules=True,flavor=None,verified=None):\n return (path,require_modules,flavor,verified)\n", namespace)
        namespace['sys'] = types.SimpleNamespace(platform='win32')
        namespace.update(release='6.18.67-0-virt', state={'plan': {'flavor': 'linux-virt'}}, verified={'same-call': True})
        apparmor_module.kernel_manifest_bind(namespace)
        result = eval(compile(ast.fix_missing_locations(ast.Expression(body=call)), 'actual-staging-call', 'eval'), namespace)
        self.assertEqual(result[1:3], (True, 'linux-virt'))
        self.assertIsNone(result[3])
        self.assertEqual(namespace['module_manifest']('original', False, 'linux-lts'), ('original', False, 'linux-lts', None))

    def test_actual_staging_dispatches_to_complete_fd_manifest_after_linux_binding(self):
        program = ast.parse(Path(module.__file__).read_text(encoding='utf8'))
        stage = next(node for node in program.body if isinstance(node, ast.FunctionDef) and node.name == 'stage_boot')
        call = next(node.value for node in ast.walk(stage) if isinstance(node, ast.Assign) and any(
            isinstance(target, ast.Subscript) and isinstance(target.value, ast.Name) and target.value.id == 'transaction' and
            isinstance(target.slice, ast.Constant) and target.slice.value == 'candidateModules' for target in node.targets))
        namespace = dict(module.__dict__)
        exec("def module_manifest(path,require_modules=True,flavor=None):\n raise AssertionError('staging bypassed complete FD manifest')\n", namespace)
        namespace['sys'] = types.SimpleNamespace(platform='linux')
        namespace.update(release='6.18.67-0-virt', state={'plan': {'flavor': 'linux-virt'}}, verified={'stale-proof': True})
        fake = types.SimpleNamespace(RLIMIT_NOFILE=7, getrlimit=lambda _: (1024, 1024))
        marker = object()
        with patch.dict(sys.modules, {'resource': fake}), patch.object(apparmor_module, 'kernel_fd_manifest', return_value=marker) as scan:
            apparmor_module.kernel_manifest_bind(namespace)
            result = eval(compile(ast.fix_missing_locations(ast.Expression(body=call)), 'actual-linux-staging-call', 'eval'), namespace)
        self.assertIs(result, marker)
        scan.assert_called_once_with(namespace, Path('/lib/modules') / '6.18.67-0-virt', True, 'linux-virt')


@unittest.skipUnless(sys.platform=='linux' and getattr(os,'geteuid',lambda:1)()==0,'requires actual Linux root manifest fallback')
class KernelManifestCopyFallbackTests(unittest.TestCase):
    @contextlib.contextmanager
    def fixture(self):
        with tempfile.TemporaryDirectory(prefix='kernel-copy-fallback-',dir='/root')as name,ExitStack()as stack:
            root=Path(name);root.chmod(0o700);tree=root/'modules';tree.mkdir(mode=0o755)
            for number in range(270):
                directory=tree/('part-'+str(number));directory.mkdir(mode=0o755)
                path=directory/'module.ko';path.write_bytes(('current-module-'+str(number)).encode());path.chmod(0o644)
            baseline=module.module_manifest(tree,flavor='linux-virt')
            scope=dict(module.__dict__)
            exec("def stage_boot(path):\n return module_manifest(path,flavor='linux-virt')\n",scope)
            scope['module_manifest']=types.FunctionType(module.module_manifest.__code__,scope,
                argdefs=module.module_manifest.__defaults__)
            original=scope['file_proof'];fallback=[];native=apparmor_module.kernel_fd_manifest
            def scan(*args,**kwargs):
                result=native(*args,**kwargs);fallback.append(result is None);return result
            stack.enter_context(patch.object(apparmor_module,'kernel_fd_manifest',side_effect=scan))
            reading=stack.enter_context(patch.object(module,'file_proof',wraps=original));scope['file_proof']=reading
            apparmor_module.kernel_manifest_bind(scope);manifest=scope['module_manifest']
            apparmor_module.kernel_copy_bind(scope,'stage_boot')
            yield root,tree,baseline,scope,reading,fallback,manifest

    def test_large_tree_fallback_still_hashes_all_bytes_through_bounded_fresh_descriptors(self):
        descriptors=len(os.listdir('/proc/self/fd'))
        with self.fixture()as(root,tree,baseline,scope,reading,fallback,manifest):
            self.assertEqual(scope['stage_boot'](tree),baseline)
            self.assertEqual(fallback,[True]);self.assertEqual(reading.call_count,0)
            self.assertIs(scope['file_proof'],reading);self.assertIs(scope['module_manifest'],manifest)
        self.assertEqual(len(os.listdir('/proc/self/fd')),descriptors)

    def test_fallback_rejects_same_size_changes_with_restored_mtime_and_closes_all_fds(self):
        descriptors=len(os.listdir('/proc/self/fd'))
        with self.fixture()as(root,tree,baseline,scope,reading,fallback,manifest):
            native=apparmor_module.kernel_fd_file;changed=[]
            def racing(k,parent,name,info,*args,**kwargs):
                if fallback and name=='module.ko' and not changed:
                    target=Path(os.readlink('/proc/self/fd/'+str(parent)))/name
                    target.write_bytes(b'x'*info.st_size);os.utime(target,ns=(info.st_atime_ns,info.st_mtime_ns));changed.append(True)
                return native(k,parent,name,info,*args,**kwargs)
            with patch.object(apparmor_module,'kernel_fd_file',side_effect=racing),\
                    self.assertRaisesRegex(ValueError,'^HARDENING_KERNEL_SOURCE_CHANGED$'):
                scope['stage_boot'](tree)
            self.assertEqual(fallback,[True]);self.assertEqual(changed,[True])
            self.assertIs(scope['file_proof'],reading);self.assertIs(scope['module_manifest'],manifest)
        self.assertEqual(len(os.listdir('/proc/self/fd')),descriptors)

    def preverified(self, scope, mutate=lambda path: None):
        scope['mutate']=mutate
        exec("def stage_boot(path):\n for child in sorted(path.rglob('module.ko')):file_proof(child,limit=64*1024*1024)\n mutate(path)\n return module_manifest(path,flavor='linux-virt')\n",scope)
        apparmor_module.kernel_copy_bind(scope,'stage_boot')

    def test_current_full_proofs_reuse_only_matching_inodes_with_no_global_residue(self):
        with self.fixture()as(root,tree,baseline,scope,reading,fallback,manifest):
            self.preverified(scope)
            native=apparmor_module.kernel_fd_file;reads=[]
            def complete(*args,**kwargs):reads.append(args[2]);return native(*args,**kwargs)
            with patch.object(apparmor_module,'kernel_fd_file',side_effect=complete):
                self.assertEqual(scope['stage_boot'](tree),baseline)
            self.assertEqual(fallback,[True]);self.assertEqual(len(reads),270)
            self.assertNotIn('_kernelProofs',scope)

    def test_current_proof_reuse_rechecks_changed_bytes_mode_and_same_byte_replacement(self):
        for change in ('bytes','mode','replacement'):
            with self.subTest(change=change),self.fixture()as(root,tree,baseline,scope,reading,fallback,manifest):
                def mutate(tree):
                    path=tree/'part-0/module.ko';info=path.stat()
                    if change=='bytes':path.write_bytes(b'x'*info.st_size);os.utime(path,ns=(info.st_atime_ns,info.st_mtime_ns))
                    elif change=='mode':path.chmod(0o600)
                    else:
                        replacement=path.with_name('replacement');replacement.write_bytes(path.read_bytes());replacement.chmod(0o644);os.replace(replacement,path)
                self.preverified(scope,mutate);native=apparmor_module.kernel_fd_file;reads=[]
                def complete(*args,**kwargs):reads.append(args[2]);return native(*args,**kwargs)
                with patch.object(apparmor_module,'kernel_fd_file',side_effect=complete):actual=scope['stage_boot'](tree)
                self.assertEqual(len(reads),271);self.assertNotIn('_kernelProofs',scope)
                if change=='replacement':self.assertEqual(actual,baseline)
                else:self.assertNotEqual(actual['part-0/module.ko'],baseline['part-0/module.ko'])

    def test_new_unknown_file_is_fully_read_and_current_proofs_never_cross_calls(self):
        with self.fixture()as(root,tree,baseline,scope,reading,fallback,manifest):
            def mutate(tree):
                path=tree/'part-0/unknown.ko';path.write_bytes(b'unrecognized current file');path.chmod(0o644)
            self.preverified(scope,mutate);actual=scope['stage_boot'](tree)
            self.assertEqual(actual['part-0/unknown.ko']['sha256'],module.digest(b'unrecognized current file'))
            self.assertNotIn('_kernelProofs',scope)
            path=tree/'part-0/module.ko';path.write_bytes(b'later modified current bytes')
            second=scope['module_manifest'](tree,flavor='linux-virt')
            self.assertEqual(second['part-0/module.ko']['sha256'],module.digest(b'later modified current bytes'))


@unittest.skipUnless(sys.platform=='linux' and getattr(os,'geteuid',lambda:1)()==0,'requires actual Linux root directory FDs')
class KernelFdManifestTests(unittest.TestCase):
    @contextlib.contextmanager
    def fixture(self):
        with tempfile.TemporaryDirectory(prefix='kernel-fd-tree-',dir='/var/lib')as name:
            root=Path(name);root.chmod(0o700);tree=root/'tree';tree.mkdir(mode=0o755)
            (tree/'kernel').mkdir(mode=0o755)
            (tree/'kernel/original.ko').write_bytes(b'original module bytes'*67)
            (tree/'kernel/second.ko').write_bytes(b'second module bytes'*41)
            (tree/'vmlinuz').symlink_to('/boot/vmlinuz-virt')
            yield root,tree

    def scan(self,tree,require_modules=True):
        return apparmor_module.kernel_fd_manifest(module.__dict__,tree,require_modules,'linux-virt')

    def test_same_full_hash_modes_aliases_and_no_descriptor_leak(self):
        with self.fixture()as(root,tree):
            before=len(os.listdir('/proc/self/fd'));expected=module.module_manifest(tree,flavor='linux-virt')
            self.assertEqual(self.scan(tree),expected)
            self.assertEqual(self.scan(tree),expected)
            self.assertEqual(len(os.listdir('/proc/self/fd')),before)
            self.assertEqual(os.readlink(tree/'vmlinuz'),'/boot/vmlinuz-virt')

    def test_content_change_with_restored_mtime_is_rejected(self):
        with self.fixture()as(root,tree):
            target=tree/'kernel/original.ko';before=target.stat();read=os.read;changed=[]
            def mutate(fd,size):
                data=read(fd,size)
                if data and not changed and os.fstat(fd).st_ino==before.st_ino:
                    # Some native kernels expose coarse filesystem timestamps.
                    # This case checks changed metadata; the complete-copy
                    # case separately requires full hashes with unchanged time.
                    time.sleep(.02)
                    target.write_bytes(b'x'*before.st_size);os.utime(target,ns=(before.st_atime_ns,before.st_mtime_ns));changed.append(True)
                    self.assertNotEqual(target.stat().st_ctime_ns,before.st_ctime_ns)
                return data
            descriptors=len(os.listdir('/proc/self/fd'))
            with patch.object(module.os,'read',side_effect=mutate),self.assertRaises(ValueError):self.scan(tree)
            self.assertTrue(changed);self.assertEqual(len(os.listdir('/proc/self/fd')),descriptors)

    def test_parent_name_replacement_is_rejected_after_held_tree_read(self):
        with self.fixture()as(root,tree):
            target=tree/'kernel';inode=target.stat().st_ino;scan=os.scandir;changed=[]
            def replace(fd):
                if type(fd)is int and not changed and os.fstat(fd).st_ino==inode:
                    target.rename(root/'retained-original');target.mkdir(mode=0o755);(target/'evil.ko').write_bytes(b'other bytes');changed.append(True)
                return scan(fd)
            descriptors=len(os.listdir('/proc/self/fd'))
            with patch.object(module.os,'scandir',side_effect=replace),self.assertRaises(ValueError):self.scan(tree)
            self.assertTrue(changed);self.assertEqual(len(os.listdir('/proc/self/fd')),descriptors)

    def test_links_permissions_foreign_owner_and_original_capacity_limits_are_rejected(self):
        for damage in ('symlink','hardlink','writable','owner','bytes','entries'):
            with self.subTest(damage=damage),self.fixture()as(root,tree),ExitStack()as stack:
                target=tree/'kernel/original.ko'
                if damage=='symlink':target.unlink();target.symlink_to('/etc/passwd')
                elif damage=='hardlink':os.link(target,root/'retained-hardlink')
                elif damage=='writable':target.chmod(0o666)
                elif damage=='owner':os.chown(target,65534,65534)
                elif damage=='bytes':stack.enter_context(patch.object(module,'MAX_TREE_BYTES',1))
                else:stack.enter_context(patch.object(module,'MAX_TREE_FILES',1))
                with self.assertRaises(ValueError):self.scan(tree)

    def test_large_directory_graph_closes_fds_and_uses_original_reader(self):
        with self.fixture()as(root,tree):
            for i in range(260):(tree/('dir-'+str(i))).mkdir(mode=0o755)
            expected=module.module_manifest(tree,flavor='linux-virt');descriptors=len(os.listdir('/proc/self/fd'))
            self.assertIsNone(self.scan(tree));self.assertEqual(len(os.listdir('/proc/self/fd')),descriptors)
            with patch.object(module,'module_manifest',module.module_manifest):
                apparmor_module.kernel_manifest_bind(module.__dict__)
                self.assertEqual(module.module_manifest(tree,flavor='linux-virt'),expected)
            self.assertEqual(len(os.listdir('/proc/self/fd')),descriptors)


@unittest.skipUnless(os.name == 'posix' and hasattr(os, 'getuid') and os.getuid() == 0,
                     'requires isolated Linux root inode/content fixtures')
class KernelModuleProofReuseTests(unittest.TestCase):
    def fixture(self):
        directory = tempfile.TemporaryDirectory(prefix='incudal-module-reuse-', dir='/root')
        self.addCleanup(directory.cleanup)
        root = Path(directory.name); root.chmod(0o700)
        path = root / 'module.ko'; path.write_bytes(b'original-module'); path.chmod(0o600)
        proof = module.file_proof(path)
        return root, path, proof, {str(path): (dict(proof), module.module_alias_identity(path.lstat()))}

    def test_same_inode_facts_reuse_only_the_already_verified_current_content(self):
        root, path, proof, verified = self.fixture()
        with patch.object(module, 'file_proof', wraps=module.file_proof) as reading:
            self.assertEqual(module.module_manifest(root, verified=verified)['module.ko'], proof)
            self.assertEqual(reading.call_count, 0)
        with patch.object(module, 'file_proof', wraps=module.file_proof) as reading:
            self.assertEqual(module.module_manifest(root)['module.ko'], proof)
            self.assertEqual(reading.call_count, 1)

    def test_changed_bytes_even_with_restored_mtime_are_read_again_and_rejected_by_signed_gate(self):
        root, path, proof, verified = self.fixture(); before = path.stat()
        path.write_bytes(b'modified-module'); os.utime(path, ns=(before.st_atime_ns, before.st_mtime_ns))
        with patch.object(module, 'file_proof', wraps=module.file_proof) as reading:
            current = module.module_manifest(root, verified=verified)
            self.assertEqual(reading.call_count, 1); self.assertNotEqual(current['module.ko']['sha256'], proof['sha256'])
        config = '/boot/grub/grub.cfg'; release = '6.18.67-0-virt'
        transaction = {'candidateArtifacts': {config: dict(proof)}, 'candidateModules': current,
                       'baseline': {'config': config, 'artifacts': {config: dict(proof)}},
                       'plan': {'candidateRelease': release, 'flavor': 'linux-virt'},
                       'payload': {'/lib/modules/' + release + '/module.ko': dict(proof)}}
        with patch.object(module, 'expected_dtb_tree', return_value=None), \
                self.assertRaisesRegex(ValueError, '^HARDENING_KERNEL_PACKAGE_PAYLOAD_INCOMPLETE$'):
            module.signed_output_metadata(transaction)

    def test_mode_or_inode_changes_require_new_content_proof(self):
        for kind in ('mode', 'replacement'):
            with self.subTest(kind=kind):
                root, path, proof, verified = self.fixture()
                if kind == 'mode': path.chmod(0o640)
                else:
                    replacement = root / 'replacement'; replacement.write_bytes(path.read_bytes()); replacement.chmod(0o600)
                    os.replace(replacement, path)
                with patch.object(module, 'file_proof', wraps=module.file_proof) as reading:
                    current = module.module_manifest(root, verified=verified)
                    self.assertEqual(reading.call_count, 1)
                    if kind == 'mode': self.assertNotEqual(current['module.ko'], proof)
                    else: self.assertEqual(current['module.ko'], proof)

    def test_cached_content_cannot_bypass_link_owner_or_parent_protection(self):
        for kind in ('symlink', 'hardlink', 'owner', 'parent'):
            with self.subTest(kind=kind):
                root, path, proof, verified = self.fixture()
                if kind == 'symlink': path.unlink(); path.symlink_to('/etc/hostname')
                elif kind == 'hardlink': os.link(path, root / 'another.ko')
                elif kind == 'owner': os.chown(path, 65534, 0)
                else: root.chmod(0o777)
                with self.assertRaisesRegex(ValueError, '^HARDENING_KERNEL_UNTRUSTED_PATH$'):
                    module.module_manifest(root, verified=verified)

if __name__ == '__main__':
    unittest.main()
