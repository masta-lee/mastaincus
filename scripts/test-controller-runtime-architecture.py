"""Pure ARM draft contracts; no QEMU, package download, service or DB actions."""
import ast
import hashlib
import importlib.util
import io
import json
from pathlib import Path
import unittest
from unittest.mock import MagicMock, Mock, patch

BASE = Path(__file__).parent
ORIGINAL_AMD_ARGS_SHA256 = '2c1035d0530aa2ef9e8deb032a29825003069f18e518af9068b5807dd1a59c5a'
ORIGINAL_FUNCTION_AST_SHA256 = {'observe': '7801e03345a6ed6d9796d7db0877d3697dafc5a5b6109bff03961237b295a351', 'run': '3d8696508092b40eae3c4ae345455fe9295a67204f4718b485a0e8a32a9202ec', 'guest': '42039853363c198ce0408044b297d3b8fe01c2dd6f152e91b77aea5e98995bf6', 'cut': '5d5c12ffc4991d872541b3454fb58e3e14eeacc8cb02c28761cb5b4bc7df22cf', 'install': '2d013c65e3fe3c1609f7076f95a550e1bdac16a1afce65c12988eaf5eb546012', 'runtime': 'b8e8bee8281268489a9e8ba762eb8f3e1f9a675c7d4368957845074799862711', 'wait_original_database_start': '9546b3dd1f8abf1c3cff9d2a54e9469267a69cff5012db2e135faa8f430ebefc'}
spec = importlib.util.spec_from_file_location('arm_controller_draft', BASE / 'controller-runtime-lab.py')
lab = importlib.util.module_from_spec(spec)
spec.loader.exec_module(lab)


class ArmArchitectureControls(unittest.TestCase):
    def test_legacy_amd_defaults_keep_original_profile(self):
        self.assertEqual(lab.scope_architecture({}), 'amd64')
        profile = lab.controller_test_profile('amd64', 'amd64-kvm')
        self.assertEqual(profile['bytes'], 341180416)
        self.assertEqual(profile['sha256'], lab.IMAGE_SHA)
        self.assertEqual(profile['url'], lab.IMAGE_URL)
        self.assertEqual(profile['serial'], '/dev/ttyS0')

    def test_arm_uses_the_exact_fully_hashed_official_image(self):
        pin = json.loads((BASE / 'fixtures/controller-runtime/arm64-image-pin.json').read_text())
        profile = lab.controller_test_profile('arm64', 'arm64-tcg')
        self.assertEqual((profile['url'], profile['bytes'], profile['sha256']),
                         (pin['imageUrl'], pin['bytes'], pin['sha256']))
        self.assertTrue(pin['officialSha512Matched'])
        self.assertFalse(pin['imageBytesSaved'])

    def test_arm_requires_explicit_tcg_scope_and_unknown_modes_are_refused(self):
        for scope in [{'architecture': 'arm64'}, {'architecture': 'arm64', 'testMode': 'arm64-kvm'},
                      {'architecture': True}, {'architecture': 'PRIVATE_ARCH', 'testMode': 'PRIVATE_MODE'},
                      {'architecture': 'amd64', 'testMode': 'arm64-tcg'}]:
            with self.subTest(scope=scope), self.assertRaisesRegex(ValueError, '^UNREVIEWED_CONTROLLER_TEST_MODE$'):
                lab.scope_architecture(scope)
        self.assertEqual(lab.scope_architecture({'architecture': 'arm64', 'testMode': 'arm64-tcg'}), 'arm64')

    def test_arm_qemu_is_explicit_same_arch_tcg_with_original_resources_and_uuid(self):
        identity = 'a' * 32
        with patch.object(lab, 'arm_firmware', return_value=(Path('/vendor/CODE.fd'), Path('/private/VARS.fd'))):
            args = lab.arm_qemu_platform(Path('/private/lab'), identity)
        self.assertEqual(args[0], 'qemu-system-aarch64')
        self.assertEqual(args[args.index('-accel') + 1], 'tcg,thread=multi')
        self.assertEqual(args[args.index('-cpu') + 1], 'max,pauth=off')
        self.assertEqual(args[args.index('-machine') + 1], 'virt,gic-version=3')
        self.assertEqual(args[args.index('-m') + 1], '3072')
        self.assertEqual(args[args.index('-smp') + 1], '2')
        self.assertEqual(args[args.index('-uuid') + 1], 'aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa')
        self.assertEqual(args[args.index('-smbios') + 1], 'type=1,uuid=aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa')
        self.assertIn('if=pflash,format=raw,readonly=on,file=' + str(Path('/vendor/CODE.fd')), args)
        self.assertIn('if=pflash,format=raw,file=' + str(Path('/private/VARS.fd')), args)

    def test_invalid_vm_identity_is_rejected_before_firmware_access(self):
        for identity in ('PRIVATE_VM_ID', 'a' * 31, 'A' * 32, '../foreign'):
            with patch.object(lab, 'arm_firmware') as firmware, self.assertRaises(ValueError):
                lab.arm_qemu_platform(Path('/private/lab'), identity)
            firmware.assert_not_called()

    def test_events_use_only_the_architecture_bound_serial(self):
        for architecture, mode, expected in [('arm64', 'arm64-tcg', '/dev/ttyAMA0'),
                                             ('amd64', 'amd64-kvm', '/dev/ttyS0')]:
            sink = io.BytesIO()
            opened = MagicMock()
            opened.return_value.__enter__ = Mock(return_value=sink)
            opened.return_value.__exit__ = Mock(return_value=False)
            with patch('builtins.open', opened):
                lab.guest_event({'challenge': 'test-only', 'architecture': architecture, 'testMode': mode},
                                'install', 'begin')
            opened.assert_called_once_with(expected, 'wb', buffering=0)

    def test_unknown_architecture_never_opens_an_arbitrary_serial_path(self):
        with patch('builtins.open') as opened, self.assertRaises(ValueError):
            lab.guest_event({'challenge': 'test-only', 'architecture': '/private/serial'}, 'install', 'begin')
        opened.assert_not_called()

    def test_old_amd_qemu_assignment_is_bytecode_independent_ast_identical(self):
        tree = ast.parse((BASE / 'controller-runtime-lab.py').read_bytes())
        host = next(node for node in tree.body if isinstance(node, ast.FunctionDef) and node.name == 'host')
        assignment = next(node for node in host.body if isinstance(node, ast.Assign)
                          and isinstance(node.targets[0], ast.Name) and node.targets[0].id == 'args')
        self.assertEqual(hashlib.sha256(ast.dump(assignment, include_attributes=False).encode()).hexdigest(),
                         ORIGINAL_AMD_ARGS_SHA256)

    def test_original_eight_stages_and_all_execution_observation_limits_are_unchanged(self):
        tree = ast.parse((BASE / 'controller-runtime-lab.py').read_bytes())
        functions = {node.name: node for node in tree.body if isinstance(node, ast.FunctionDef)}
        for name, expected in ORIGINAL_FUNCTION_AST_SHA256.items():
            self.assertEqual(hashlib.sha256(ast.dump(functions[name], include_attributes=False).encode()).hexdigest(),
                             expected, name)
        self.assertEqual(lab.PHASES, ('install', 'candidate', 'installed', 'reboot', 'database', 'client', 'recovery', 'complete'))

    def test_shell_binds_artifact_and_signature_to_architecture_without_a_kvm_fallback(self):
        shell = (BASE / 'controller-runtime-lab.sh').read_text()
        self.assertIn('amd64:amd64-kvm|arm64:arm64-tcg', shell)
        self.assertIn('package="incudal-$version-linux-$architecture.tar.gz"', shell)
        self.assertIn('verifyPanelDigest(version, architecture, sha', shell)
        self.assertIn("architecture.toUpperCase() + ' tar SHA256'", shell)
        self.assertIn('"$CANDIDATE_COMMIT" "$package" "$architecture" "$test_mode"', shell)
        self.assertNotIn('if [[ -c /dev/kvm ]]', shell)

    def test_workflow_explicitly_selects_arm_tcg_and_preserves_the_original_total_budget(self):
        workflow = (BASE.parent / '.github/workflows/controller-runtime-debian.yml').read_text()
        self.assertIn('options: [amd64, arm64]', workflow)
        self.assertIn("'arm64-tcg' || 'amd64-kvm'", workflow)
        self.assertIn('qemu-system-arm qemu-efi-aarch64', workflow)
        self.assertIn('timeout-minutes: 110', workflow)
        self.assertIn('"$CONTROLLER_RUNTIME_TEST_MODE" == arm64-tcg', workflow)
        self.assertNotIn('if [[ -c /dev/kvm ]]', workflow)


if __name__ == '__main__':
    unittest.main()
