"""Execute the candidate's actual cleanup AST without native operations."""
import ast
import json
from pathlib import Path
import sys
import traceback
import unittest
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


if __name__ == '__main__':
    unittest.main()
