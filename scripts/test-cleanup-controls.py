"""Execute the candidate's actual cleanup AST without native operations."""
import ast
import json
from pathlib import Path
import sys
import traceback
import unittest
from types import SimpleNamespace
from unittest.mock import MagicMock, Mock


class CleanupTests(unittest.TestCase):
    def probe(self, primary):
        path = Path(__file__).with_name('test-runtime-library-activation.cleaned-candidate.py')
        if not path.is_file():
            path = Path(__file__).with_name('test-runtime-library-activation.py')
        tree = ast.parse(path.read_bytes())
        helper = next(node for node in tree.body if isinstance(node, ast.FunctionDef) and node.name == 'cleanup_step')
        final = next(node.finalbody for node in tree.body if isinstance(node, ast.Try) and node.finalbody)
        source = ('def probe(primary):\n    try:\n        if primary is not None: raise primary\n    finally:\n' +
                  ''.join('        ' + line + '\n' for node in final for line in ast.unparse(node).splitlines()))
        root = MagicMock()
        root.__truediv__.return_value.write_text.return_value = 1
        automatic = Mock()
        automatic.close.side_effect = OSError('PRIVATE_CLEANUP_ERROR')
        module = Mock()
        adapter = Mock()
        result = {'success': True}
        namespace = {'sys': sys, 'json': json, 'traceback': traceback, 'root': root,
            'automatic': automatic, 'module': module, 'adapter_module': adapter,
            'result': result, 'shared_created': True, 'shared_database': 'test-only',
            'lock': None, 'restore_timer': True}
        exec(compile(ast.Module(body=[helper], type_ignores=[]), str(path), 'exec'), namespace)
        exec(compile(source, 'test-only-cleanup-envelope', 'exec'), namespace)
        return namespace['probe'], result, module, adapter

    def test_cleanup_failure_keeps_the_original_exception_and_records_both(self):
        primary = ValueError('PRIVATE_PRIMARY_ERROR')
        probe, result, module, adapter = self.probe(primary)
        with self.assertRaises(ValueError) as caught:
            probe(primary)
        self.assertIs(caught.exception, primary)
        self.assertFalse(result['success'])
        self.assertEqual(result['cleanupFailures'], ['automatic'])
        module.command.assert_not_called()
        module.recover_runtime_maintenance.assert_not_called()
        adapter.create_file.assert_called_once()

    def test_cleanup_failure_after_success_still_fails_and_preserves_private_diagnostic(self):
        probe, result, module, adapter = self.probe(None)
        with self.assertRaisesRegex(SystemExit, '^NATIVE_AUTOMATIC_CLEANUP_FAILED;'):
            probe(None)
        self.assertFalse(result['success'])
        self.assertEqual(result['cleanupFailures'], ['automatic'])
        module.command.assert_not_called()
        adapter.create_file.assert_called_once()


class PlatformLockReacquisitionTests(unittest.TestCase):
    def subject(self):
        path = Path(__file__).with_name('test-runtime-library-activation.py')
        tree = ast.parse(path.read_bytes())
        nodes = [node for node in tree.body if isinstance(node, ast.FunctionDef)
                 and node.name in ('reacquire_platform_operation_lock', 'automatic_round')]
        self.assertEqual(len(nodes), 2)
        namespace = {'sys': sys, 'lock': 11, 'current_phase': None,
            'module': SimpleNamespace(open_platform_operation_lock=Mock(return_value=12)),
            'fcntl': SimpleNamespace(flock=Mock(), LOCK_EX=2, LOCK_NB=4),
            'time': SimpleNamespace(monotonic=Mock(return_value=100.0), sleep=Mock()),
            'os': SimpleNamespace(close=Mock()), 'automatic': SimpleNamespace(run=Mock(return_value='completed'), set_due=Mock()),
            'emit_control_failure': Mock()}
        exec(compile(ast.Module(body=nodes, type_ignores=[]), str(path), 'exec'), namespace)
        return namespace

    def test_transient_contention_waits_for_original_lock_and_preserves_phase_budget(self):
        subject = self.subject()
        subject['fcntl'].flock.side_effect = [BlockingIOError(), None]
        self.assertEqual(subject['automatic_round']('hold'), 'completed')
        subject['automatic'].run.assert_called_once_with('hold', natural=False, expected_exit=0, deadline=1000.0)
        subject['module'].open_platform_operation_lock.assert_called_once_with()
        subject['time'].sleep.assert_called_once_with(.1)
        self.assertEqual(subject['lock'], 12)
        self.assertEqual(subject['fcntl'].flock.call_args_list[0], subject['fcntl'].flock.call_args_list[1])
        subject['os'].close.assert_called_once_with(11)

    def test_immediate_acquisition_does_not_wait(self):
        subject = self.subject()
        self.assertEqual(subject['reacquire_platform_operation_lock'](101.0), 12)
        subject['time'].sleep.assert_not_called()
        subject['os'].close.assert_not_called()

    def test_persistent_contention_stops_at_same_deadline_and_closes_own_fd(self):
        subject = self.subject()
        error = BlockingIOError('fixture contention')
        subject['fcntl'].flock.side_effect = error
        with self.assertRaises(BlockingIOError) as caught:
            subject['reacquire_platform_operation_lock'](100.0)
        self.assertIs(caught.exception, error)
        subject['time'].sleep.assert_not_called()
        subject['os'].close.assert_called_once_with(12)

    def test_other_lock_errors_are_not_retried(self):
        subject = self.subject()
        subject['fcntl'].flock.side_effect = PermissionError('fixture access')
        with self.assertRaises(PermissionError):
            subject['reacquire_platform_operation_lock'](1000.0)
        subject['time'].sleep.assert_not_called()
        subject['os'].close.assert_called_once_with(12)

    def test_secondary_reacquisition_error_preserves_original_worker_failure(self):
        subject = self.subject()
        primary = ValueError('original worker rejection')
        subject['automatic'].run.side_effect = primary
        subject['fcntl'].flock.side_effect = PermissionError('fixture access')
        with self.assertRaises(ValueError) as caught:
            subject['automatic_round']('bad-receipt', expected_exit=1)
        self.assertIs(caught.exception, primary)
        self.assertIsNone(subject['lock'])
        subject['emit_control_failure'].assert_called_once()


if __name__ == '__main__':
    unittest.main()
