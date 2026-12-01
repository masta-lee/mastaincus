"""Portable controls for the test-only native entry; no services or DB access."""
import ast
import builtins
import copy
import dis
import importlib.util
import json
from pathlib import Path
from types import SimpleNamespace, CodeType
import sys
import unittest
from unittest.mock import patch

spec = importlib.util.spec_from_file_location('e03_worker_controls_subject',
    Path(__file__).with_name('test-runtime-automatic-worker.py'))
worker = importlib.util.module_from_spec(spec)
spec.loader.exec_module(worker)


class SourceBindingTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.source = Path(__file__).with_name('system-security-inventory.py')
        if not cls.source.is_file():
            cls.source = Path(__file__).resolve().parents[2] / 'scripts/system-security-inventory.py'
        cls.actual_raw = cls.source.read_bytes()
        _, gate = worker.source_tree(cls.actual_raw)
        cls.raw = (cls.actual_raw.replace((worker.FLAG + '=True').encode(), (worker.FLAG + '=False').encode(), 1)
                   if gate else cls.actual_raw)

    def test_closed_source_only_changes_the_compiled_boolean_and_preserves_all_functions(self):
        code, gate, _ = worker.derive_code(self.raw)
        self.assertIs(gate, False)
        instructions = list(dis.get_instructions(code))
        stores = [i for i, instruction in enumerate(instructions)
                  if instruction.opname == 'STORE_NAME' and instruction.argval == worker.FLAG]
        self.assertEqual(len(stores), 1)
        self.assertIs(instructions[stores[0] - 1].argval, True)
        before = compile(self.raw, str(worker.SOURCE), 'exec')
        functions = lambda c: {value.co_name: value for value in c.co_consts if type(value) is CodeType}
        self.assertEqual(functions(before), functions(code))
        self.assertEqual(self.source.read_bytes(), self.actual_raw)

    def test_final_enabled_source_is_accepted_without_a_test_boolean_override(self):
        true_raw = self.raw.replace((worker.FLAG + '=False').encode(), (worker.FLAG + '=True').encode(), 1)
        code, gate, _ = worker.derive_code(true_raw)
        self.assertIs(gate, True)
        self.assertEqual(code, compile(true_raw, str(worker.SOURCE), 'exec'))

    def test_any_nonconstant_source_change_or_nonboolean_constant_is_refused(self):
        variants = [self.raw + b'\n', self.raw[:-1], bytes([self.raw[0] ^ 1]) + self.raw[1:],
            self.raw.replace((worker.FLAG + '=False').encode(), (worker.FLAG + '=1').encode(), 1),
            self.raw.replace((worker.FLAG + '=False').encode(), (worker.FLAG + '=None').encode(), 1),
            self.raw + (worker.FLAG + '=False\n').encode(), 'PRIVATE_SOURCE', None]
        for i, value in enumerate(variants):
            with self.subTest(case=i), self.assertRaisesRegex(ValueError, '^E03_AUTOMATIC_SOURCE_UNREVIEWED$'):
                worker.derive_code(value)

    def test_native_adapter_binds_the_actual_reviewed_worker_before_setup(self):
        spec = importlib.util.spec_from_file_location('current_worker_binding_adapter',
            Path(__file__).with_name('test-runtime-automatic-adapter.py'))
        adapter = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(adapter)
        raw = Path(__file__).with_name('test-runtime-automatic-worker.py').read_bytes()
        self.assertEqual(adapter.WORKER_SHA256, worker.hashlib.sha256(raw).hexdigest())
        self.assertEqual(adapter.worker.BASE_SHA256, worker.BASE_SHA256)
        self.assertEqual(adapter.worker.BASE_BYTES, worker.BASE_BYTES)
        for changed in (raw + b'\n', bytes([raw[0] ^ 1]) + raw[1:]):
            with self.subTest(bytes=len(changed)):
                self.assertNotEqual(adapter.WORKER_SHA256, worker.hashlib.sha256(changed).hexdigest())


class ScopeControls(unittest.TestCase):
    def test_public_codes_require_the_exact_authenticated_product_source(self):
        path = Path(__file__).with_name('system-security-inventory.py')
        raw = path.read_bytes()
        with patch.object(worker, 'read_root_file', return_value=raw):
            codes, _ = worker.public_metadata()
            self.assertIn('SYSTEM_SECURITY_ROOT_REQUIRED', codes)
        changed = raw.replace(b'SYSTEM_SECURITY_ROOT_REQUIRED', b'SYSTEM_SECURITY_PRIVATE_CREDENTIAL', 1)
        with patch.object(worker, 'read_root_file', return_value=changed):
            codes, _ = worker.public_metadata()
            self.assertNotIn('SYSTEM_SECURITY_PRIVATE_CREDENTIAL', codes)
            self.assertNotIn('SYSTEM_SECURITY_ROOT_REQUIRED', codes)

    def test_public_diagnostic_omits_all_raw_values_and_stays_below_four_kib(self):
        import io
        error_type = type('PRIVATE_CREDENTIAL_CLASS', (Exception,), {'__str__': lambda self: (_ for _ in ()).throw(AssertionError('must never stringify'))})
        error = error_type('SYSTEM_SECURITY_PRIVATE_CREDENTIAL')
        output = io.StringIO()
        context = {'unitBefore': {'MainPID': 'PRIVATE_PID', 'ActiveState': 'PRIVATE_STATE', 'Environment': 'PRIVATE_ENV'},
            'unitLatest': {'MainPID': '12', 'ExecMainStatus': '1', 'Result': 'exit-code'},
            'workerFailure': {'reason': 'E03_PRIVATE_CREDENTIAL', 'exceptionClass': 'PRIVATE_CLASS',
                'source': {'role': 'worker', 'function': 'PRIVATE_FUNCTION', 'line': 1}, 'argv': ['PRIVATE_ARG']},
            'lastSource': {'role': 'inventory', 'function': 'PRIVATE_FUNCTION', 'line': 1}, 'env': 'PRIVATE_ENV'}
        with patch.object(worker.sys, 'stdout', output):
            self.assertTrue(worker.emit_failure(error, 'PRIVATE_PHASE', {}, context))
        text = output.getvalue()
        self.assertNotIn('PRIVATE', text)
        self.assertLessEqual(len(text.encode()), 4096)
        value = json.loads(text.split(' ', 1)[1])
        self.assertEqual(value['exceptionClass'], 'Exception')
        self.assertEqual(value['phase'], 'unknown')
        self.assertNotIn('MainPID', value['unitBefore'])
        self.assertEqual(value['unitLatest']['MainPID'], '12')

    def test_public_source_uses_the_actual_registered_code_and_globals(self):
        try:
            worker.check(False, 'E03_AUTOMATIC_SCOPE_INVALID')
        except ValueError as error:
            value = worker.public_failure(error, 'worker', {'worker': vars(worker)})
        self.assertEqual(value['source']['role'], 'worker')
        self.assertEqual(value['source']['function'], 'check')
        self.assertGreater(value['source']['line'], 0)
        self.assertEqual(value['reason'], 'E03_AUTOMATIC_SCOPE_INVALID')

    def test_equal_code_or_forged_module_filename_cannot_authorize_a_source(self):
        from types import FunctionType
        original = worker.check.__code__
        copied = original.replace()
        self.assertEqual(copied, original)
        self.assertIsNot(copied, original)
        foreign = FunctionType(copied, vars(worker))
        try:
            foreign(False, 'E03_AUTOMATIC_SCOPE_INVALID')
        except ValueError as error:
            value = worker.public_failure(error, 'worker', {'worker': vars(worker)})
        self.assertIsNone(value['source'])
        fake_module = compile('raise ValueError("PRIVATE_MODULE_ERROR")', original.co_filename, 'exec')
        try:
            exec(fake_module, vars(worker))
        except ValueError as error:
            value = worker.public_failure(error, 'worker', {'worker': vars(worker)})
        self.assertIsNone(value['source'])
        self.assertNotIn('PRIVATE', json.dumps(value))

    def test_diagnostic_failure_never_changes_the_original_exception_or_exit(self):
        import io
        original = ValueError('E03_AUTOMATIC_SCOPE_INVALID')
        output = io.StringIO()
        with patch.object(worker, 'public_metadata', side_effect=OSError('PRIVATE_DIAGNOSTIC_FAILURE')), \
             patch.object(worker.sys, 'stdout', output):
            self.assertFalse(worker.emit_failure(original, 'worker', {'worker': vars(worker)}))
        self.assertEqual(original.args, ('E03_AUTOMATIC_SCOPE_INVALID',))
        self.assertEqual(output.getvalue(), '')

    def test_adapter_missing_diagnostics_preserves_existing_state_without_service_queries(self):
        from unittest.mock import Mock
        spec = importlib.util.spec_from_file_location('diagnostic_adapter_subject',
            Path(__file__).with_name('test-runtime-automatic-adapter.py'))
        adapter = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(adapter)
        fixture = adapter.AutomaticNativeFixture.__new__(adapter.AutomaticNativeFixture)
        fixture.root = Path('/tmp/incudal-runtime-library-native-abcdefgh')
        fixture.module = SimpleNamespace(command=Mock())
        state = {'phase': 'local', 'unitBefore': {'MainPID': '0'}, 'unitLatest': {'MainPID': '12'}}
        with patch.object(adapter, 'LAST_DIAGNOSTIC', state), \
             patch.object(adapter.worker, 'read_root_file', side_effect=OSError('PRIVATE_DIAGNOSTIC_FAILURE')):
            value = fixture.failure_snapshot()
        self.assertFalse(value['diagnosticComplete'])
        self.assertEqual(value['unitLatest']['MainPID'], '12')
        fixture.module.command.assert_not_called()

    def scope(self):
        return {'version': 1, 'fixtureRoot': '/tmp/incudal-runtime-library-native-abcdefgh',
            'bootId': '22222222-2222-4222-8222-222222222222', 'machineSha256': 'b' * 64,
            'sourceSha256': worker.BASE_SHA256, 'sourceGate': False, 'workerSha256': 'c' * 64,
            'unitSha256': 'd' * 64, 'overrideSha256': 'e' * 64, 'expiresAt': 2000}

    def validate(self, scope, path=None):
        return worker.validate_scope(scope,
            path or Path('/tmp/incudal-runtime-library-native-abcdefgh/maintain-scope.json'),
            1000, '22222222-2222-4222-8222-222222222222', 'b' * 64)

    def test_valid_scope_and_override_keep_the_exact_original_maintain_entry(self):
        scope = self.scope()
        self.assertEqual(self.validate(scope), Path(scope['fixtureRoot']))
        body = worker.override_bytes(scope).decode()
        self.assertIn('/usr/bin/python3 -I -B ' + scope['fixtureRoot'] + '/worker.py --scope ', body)
        self.assertNotIn(worker.FLAG, body)
        self.assertNotIn('TimeoutStartSec', body)
        self.assertNotIn('OnBootSec', body)
        self.assertNotIn('GITHUB_TOKEN', body)

    def test_extra_secret_fields_and_unknown_types_never_authorize_a_scope(self):
        cases = [{'password': 'PRIVATE_VALUE'}, {'version': True}, {'version': 2},
                 {'expiresAt': True}, {'expiresAt': 1000}, {'expiresAt': 3701},
                 {'sourceGate': 1}, {'sourceGate': 'true'}, {'sourceGate': None},
                 {'sourceSha256': 'PRIVATE_SHA'}, {'bootId': None}, {'bootId': 'PRIVATE_BOOT'},
                 {'machineSha256': 'PRIVATE_MACHINE'},
                 {'fixtureRoot': '/tmp/incudal-runtime-library-native-abcdefgh/../private'},
                 {'fixtureRoot': '/opt/incudal'}, {'fixtureRoot': '/tmp/PRIVATE_ARGUMENT\n'}]
        for i, change in enumerate(cases):
            scope = self.scope(); scope.update(change)
            with self.subTest(case=i), self.assertRaises(ValueError) as caught:
                self.validate(scope)
            self.assertNotIn('PRIVATE', str(caught.exception))

    def test_foreign_or_alias_scope_path_is_refused(self):
        for path in [Path('/private/maintain-scope.json'),
                     Path('/tmp/incudal-runtime-library-native-abcdefgh/other.json'),
                     Path('/tmp/incudal-runtime-library-native-abcdefgh/../abcdefgh/maintain-scope.json')]:
            with self.subTest(path=str(path)), self.assertRaisesRegex(ValueError, '^E03_AUTOMATIC_SCOPE_INVALID$'):
                self.validate(self.scope(), path)

    def test_untrusted_directory_or_file_is_rejected_before_open(self):
        for info in [SimpleNamespace(st_mode=0o120777, st_uid=0, st_nlink=1, st_size=5),
                     SimpleNamespace(st_mode=0o100666, st_uid=0, st_nlink=1, st_size=5),
                     SimpleNamespace(st_mode=0o100600, st_uid=1000, st_nlink=1, st_size=5),
                     SimpleNamespace(st_mode=0o100600, st_uid=0, st_nlink=2, st_size=5)]:
            with patch.object(Path, 'lstat', return_value=info), \
                 patch.object(worker.os, 'open', side_effect=AssertionError('Must refuse before opening')), \
                 self.assertRaises(ValueError):
                worker.read_root_file(Path('/private/untrusted'), 10, private=True)


class EntryAndObservationControls(unittest.TestCase):
    SOURCE = '''
import sys, builtins
def recover_runtime_maintenance(): return None
def install_runtime_patches(): return None
def activate_runtime_libraries(): return None
def apply_patches(automatic=False):
    recover_runtime_maintenance()
    activate_runtime_libraries()
    return None
def maintain_system_packages(): return apply_patches(automatic=True)
if __name__ == '__main__':
    builtins._e03_test_argv = tuple(sys.argv)
    maintain_system_packages()
    if builtins._e03_test_error is not None: raise builtins._e03_test_error
    raise SystemExit(builtins._e03_test_exit)
'''

    def prepared(self):
        return compile(self.SOURCE, str(worker.SOURCE), 'exec'), False, ast.parse(self.SOURCE)

    def test_entry_uses_real_main_and_maintain_argv_and_restores_process_state(self):
        original_argv = sys.argv
        with patch.object(worker, 'derive_code', return_value=self.prepared()), \
             patch.object(builtins, '_e03_test_argv', None, create=True), \
             patch.object(builtins, '_e03_test_error', None, create=True), \
             patch.object(builtins, '_e03_test_exit', 0, create=True):
            report = worker.execute_maintain(b'test-only')
            self.assertEqual(builtins._e03_test_argv, (str(worker.SOURCE), '--maintain'))
        self.assertEqual(report['productExit'], 0)
        self.assertEqual(report['observation']['applyAutomatic'], [True])
        self.assertEqual(report['observation']['calls']['activate_runtime_libraries'], 1)
        self.assertEqual(report['observation']['calls']['install_runtime_patches'], 0)
        self.assertIs(report['derivedOnlyConstant'], True)
        self.assertIs(sys.argv, original_argv)
        self.assertIsNone(sys.getprofile())

    def test_expected_product_failure_is_not_relabelled_as_success(self):
        with patch.object(worker, 'derive_code', return_value=self.prepared()), \
             patch.object(builtins, '_e03_test_argv', None, create=True), \
             patch.object(builtins, '_e03_test_error', None, create=True), \
             patch.object(builtins, '_e03_test_exit', 1, create=True):
            self.assertEqual(worker.execute_maintain(b'test-only')['productExit'], 1)

    def test_original_exception_and_trace_survive_without_argv_or_profile_leaks(self):
        error = ValueError('PRIVATE_ORIGINAL_ERROR')
        original_argv = sys.argv
        with patch.object(worker, 'derive_code', return_value=self.prepared()), \
             patch.object(builtins, '_e03_test_argv', None, create=True), \
             patch.object(builtins, '_e03_test_error', error, create=True), \
             patch.object(builtins, '_e03_test_exit', 0, create=True), self.assertRaises(ValueError) as caught:
            worker.execute_maintain(b'test-only')
        self.assertIs(caught.exception, error)
        self.assertIs(sys.argv, original_argv)
        self.assertIsNone(sys.getprofile())

    def test_same_filename_and_equal_code_value_are_not_the_registered_code_identity(self):
        code, _, tree = self.prepared()
        profile, report = worker.observe_calls(code, tree)
        other, _, _ = self.prepared()
        foreign = next(value for value in other.co_consts if type(value) is CodeType and value.co_name == 'apply_patches')
        original = next(value for value in code.co_consts if type(value) is CodeType and value.co_name == 'apply_patches')
        self.assertEqual(foreign, original)
        self.assertIsNot(foreign, original)
        profile(SimpleNamespace(f_code=foreign, f_locals={'automatic': True}), 'call', None)
        self.assertEqual(report['calls']['apply_patches'], 0)

    def test_nonboolean_local_is_omitted_and_never_coerced_to_true(self):
        code, _, tree = self.prepared()
        profile, report = worker.observe_calls(code, tree)
        target = next(value for value in code.co_consts if type(value) is CodeType and value.co_name == 'apply_patches')
        profile(SimpleNamespace(f_code=target, f_lineno=target.co_firstlineno, f_locals={'automatic': 'PRIVATE_TRUE'}), 'call', None)
        self.assertFalse(report['complete'])
        self.assertEqual(report['applyAutomatic'], [])

    def test_observation_failure_is_bounded_and_does_not_throw_into_the_product(self):
        code, _, tree = self.prepared()
        profile, report = worker.observe_calls(code, tree)
        class Broken(dict):
            def __getitem__(self, key): raise OSError('PRIVATE_OBSERVER_ERROR')
        report['calls'] = Broken()
        target = next(value for value in code.co_consts if type(value) is CodeType and value.co_name == 'apply_patches')
        profile(SimpleNamespace(f_code=target, f_lineno=target.co_firstlineno, f_locals={'automatic': True}), 'call', None)
        self.assertFalse(report['complete'])

    def test_excess_events_are_reported_as_incomplete_without_unbounded_lists(self):
        code, _, tree = self.prepared()
        profile, report = worker.observe_calls(code, tree)
        target = next(value for value in code.co_consts if type(value) is CodeType and value.co_name == 'apply_patches')
        frame = SimpleNamespace(f_code=target, f_lineno=target.co_firstlineno, f_locals={'automatic': True})
        for _ in range(1000): profile(frame, 'call', None)
        self.assertFalse(report['complete'])
        self.assertLessEqual(len(report['applyAutomatic']), 64)

    def test_existing_profiler_is_preserved_and_refused_before_execution(self):
        original = lambda *_: None
        with patch.object(worker, 'derive_code', return_value=self.prepared()), \
             patch.object(worker.sys, 'getprofile', return_value=original), \
             self.assertRaisesRegex(ValueError, '^E03_AUTOMATIC_PROFILE_ALREADY_ACTIVE$'):
            worker.execute_maintain(b'test-only')


class NativeSchedulingControls(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        spec = importlib.util.spec_from_file_location('e03_scheduling_adapter',
            Path(__file__).with_name('test-runtime-automatic-adapter.py'))
        cls.adapter = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(cls.adapter)

    def state(self, pid='0', active='inactive', result='success'):
        return {'MainPID': pid, 'ExecMainPID': '10630', 'ExecMainStartTimestampMonotonic': '100',
                'ActiveState': active, 'Result': result, 'ExecMainStatus': '0' if result == 'success' else '1'}

    def test_initial_running_worker_exits_naturally_without_any_stop_or_launch(self):
        from unittest.mock import Mock
        module = SimpleNamespace(command=Mock())
        first, last = self.state('10630', 'active'), self.state()
        with patch.object(self.adapter, 'worker_state', side_effect=[first, last]), \
             patch.object(self.adapter.time, 'monotonic', side_effect=[0, .5]), \
             patch.object(self.adapter.time, 'sleep') as sleep:
            receipt = self.adapter.wait_worker_idle(module, 1)
        self.assertEqual(receipt, {'unitBefore': first, 'unitAfter': last})
        module.command.assert_not_called(); sleep.assert_called_once_with(.5)

    def test_zero_pid_while_activating_is_not_a_completed_worker(self):
        from unittest.mock import Mock
        module = SimpleNamespace(command=Mock())
        with patch.object(self.adapter, 'worker_state', return_value=self.state('0', 'activating')), \
             patch.object(self.adapter.time, 'monotonic', side_effect=[0, 1]), \
             patch.object(self.adapter.time, 'sleep'), \
             self.assertRaisesRegex(ValueError, '^E03_AUTOMATIC_NATIVE_UNIT_NOT_COMPLETE$'):
            self.adapter.wait_worker_idle(module, 1)
        module.command.assert_not_called()

    def test_failed_natural_exit_is_retained_as_failed(self):
        state = self.state('0', 'failed', 'exit-code')
        with patch.object(self.adapter, 'worker_state', return_value=state), \
             patch.object(self.adapter.time, 'monotonic', return_value=0):
            self.assertEqual(self.adapter.wait_worker_idle(None, 1)['unitAfter'], state)

    def test_real_due_deadline_is_waited_without_rewriting_failed_receipt(self):
        from unittest.mock import Mock
        value = {'checkedAt': '2026-11-30T00:00:00Z', 'patchState': 'failed',
                 'error': 'SYSTEM_SECURITY_PLAN_REJECTED', 'nextPatchCheckAt': '2026-11-30T00:05:00Z'}
        body = json.dumps(value).encode(); module = SimpleNamespace(security_patch_check_due=Mock(side_effect=[False, True]))
        with patch.object(self.adapter.worker, 'read_root_file', return_value=body), \
             patch.object(self.adapter.time, 'monotonic', side_effect=[0, 0, .5, .5]), \
             patch.object(self.adapter.time, 'sleep') as sleep:
            self.assertEqual(self.adapter.wait_check_due(module, Path('/private/status.json'), 1), .5)
        sleep.assert_called_once_with(.5)
        self.assertEqual(module.security_patch_check_due.call_args_list[0].args, (value,))
        self.assertEqual(json.loads(body), value)

    def test_due_wait_cannot_restart_or_extend_the_existing_phase_deadline(self):
        from unittest.mock import Mock
        module = SimpleNamespace(security_patch_check_due=Mock(return_value=False))
        with patch.object(self.adapter.worker, 'read_root_file', return_value=b'{}'), \
             patch.object(self.adapter.time, 'monotonic', side_effect=[0, 0, 1]), \
             patch.object(self.adapter.time, 'sleep'), \
             self.assertRaisesRegex(ValueError, '^E03_AUTOMATIC_NATIVE_CHECK_NOT_DUE$'):
            self.adapter.wait_check_due(module, Path('/private/status.json'), 1)

    def test_existing_failed_receipt_is_not_replaced_by_fixture_inventory(self):
        from unittest.mock import Mock
        module = SimpleNamespace(protected_hash=Mock(return_value='original-sha'), inventory=Mock(), persist=Mock())
        self.adapter.ensure_status(module, Path('/private/status.json'))
        module.protected_hash.assert_called_once_with(Path('/private/status.json'), private=True)
        module.inventory.assert_not_called(); module.persist.assert_not_called()

    def test_only_absent_status_uses_original_inventory_and_rechecks_private_file(self):
        from unittest.mock import Mock
        value = {'version': 1, 'packages': {'libc6': '2.39'}}
        module = SimpleNamespace(protected_hash=Mock(side_effect=[FileNotFoundError(), 'new-sha']),
                                 inventory=Mock(return_value=value), persist=Mock())
        with patch.object(Path, 'is_symlink', return_value=False), patch.object(Path, 'exists', return_value=False):
            self.adapter.ensure_status(module, Path('/private/status.json'))
        module.inventory.assert_called_once_with(all_loaded_code=True)
        module.persist.assert_called_once_with(value)
        self.assertEqual(module.protected_hash.call_count, 2)
        for alias, raced in [(True, False), (False, True)]:
            module.protected_hash.reset_mock(side_effect=True); module.protected_hash.side_effect = FileNotFoundError()
            module.inventory.reset_mock(); module.persist.reset_mock()
            with patch.object(Path, 'is_symlink', return_value=alias), patch.object(Path, 'exists', return_value=raced), \
                 self.assertRaises(FileNotFoundError):
                self.adapter.ensure_status(module, Path('/private/status.json'))
            module.inventory.assert_not_called(); module.persist.assert_not_called()


if __name__ == '__main__':
    unittest.main()
