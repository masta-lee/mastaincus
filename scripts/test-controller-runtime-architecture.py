"""Pure ARM draft contracts; no QEMU, package download, service or DB actions."""
import ast
import hashlib
import importlib.util
import io
import json
from pathlib import Path
import sys
import unittest
from unittest.mock import MagicMock, Mock, patch

BASE = Path(__file__).parent
ORIGINAL_AMD_ARGS_SHA256 = '0b3e7e1e97ee0d5090fcda457257712f9aa40e4d77879a23538f6eba6b6727ed'
ORIGINAL_FUNCTION_AST_SHA256 = {'observe': '4f6774d7006dbdd47c8324e2577d25245c84af77f91ef0fba6ce9a55c09d7168', 'run': '2212d81ae1766ad6142a9129a921454ea5250cae4cdae5126a7f2c0a028d1c73', 'guest': '39c47a55ea3479b4053c82b4dc48558d69c15a180c280157bc358467d4bf953a', 'cut': '6c0de4ae6f8616ff4d2b9549a98925b4e11463be5a0f4e0c3a1d36dfd02b9fad', 'install': 'b2033059b4d3fad478075432180459c6178cecd77fec9cf4a54f028dab1e3146', 'runtime': 'cc7faab4d27d5ad250d87da4be196d67d5f72e2599d402b4e784f7ed79cc3f72', 'wait_original_database_start': 'bb9473f52325f7cd5b3d9b0342f7101141fcb128cae5253c36e7418c00fcae4b'}
spec = importlib.util.spec_from_file_location('arm_controller_draft', BASE / 'controller-runtime-lab.py')
lab = importlib.util.module_from_spec(spec)
spec.loader.exec_module(lab)

def stable_ast_dump(node):
    # Python 3.13+ can omit empty fields by default. Keep the legacy dump
    # layout so the frozen original AST has the same digest on both runtimes.
    options = {'show_empty': True} if sys.version_info >= (3, 13) else {}
    return ast.dump(node, include_attributes=False, **options)


class ArmArchitectureControls(unittest.TestCase):
    def test_os_failure_diagnostic_emits_only_errno_fixed_program_and_trusted_code(self):
        spec = importlib.util.spec_from_file_location('backup_os_contract', BASE / 'fixtures/backup-isolation/native-ack-netns.py')
        native = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(native)
        for filename, expected in [('/usr/bin/ip', 'ip'), ('/usr/sbin/nft', 'nft'),
                                   ('/usr/sbin/conntrack', 'conntrack'), ('/usr/sbin/ip', None),
                                   ('PRIVATE_PATH_TOKEN', None)]:
            error = OSError(40, 'PRIVATE_MESSAGE_TOKEN', filename)
            self.assertEqual(native.os_error_evidence(error),
                {'errno': 40, 'program': expected, 'sourceLocations': []})
            self.assertNotIn('PRIVATE', json.dumps(native.os_error_evidence(error)))
        self.assertIsNone(native.os_error_evidence(ValueError('PRIVATE_MESSAGE_TOKEN')))
        error = OSError('PRIVATE_MESSAGE_TOKEN')
        self.assertIsNone(native.os_error_evidence(error)['errno'])

    def test_native_ack_canonical_binaries_symbolic_nft_table_and_parent_digests(self):
        path = BASE / 'fixtures/backup-isolation/native-ack-netns.py'
        spec = importlib.util.spec_from_file_location('backup_table_contract', path)
        native = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(native)
        self.assertEqual(native.BINARIES, {'ip': '/usr/bin/ip', 'nft': '/usr/sbin/nft', 'conntrack': '/usr/sbin/conntrack'})
        self.assertEqual(native.SUPPORTED_META[0]['release_name'], 'Old Doc Yak #3')
        source_text = path.read_text(encoding='utf-8')
        self.assertNotIn('-nn', source_text)
        self.assertNotIn("'-j', '-e', '-a', '-f', '-'", source_text)
        def build_table(ct_set, op='in', fence_right='established'):
            return {'nftables': [
                {'metainfo': native.SUPPORTED_META[0]},
                {'table': {'family': 'inet', 'name': 'b1_ack_scope', 'handle': 1}},
                {'chain': {'family': 'inet', 'table': 'b1_ack_scope', 'name': 'track', 'handle': 2, 'type': 'filter', 'hook': 'output', 'prio': -190, 'policy': 'accept'}},
                {'chain': {'family': 'inet', 'table': 'b1_ack_scope', 'name': 'fence', 'handle': 3, 'type': 'filter', 'hook': 'output', 'prio': -150, 'policy': 'accept'}},
                {'rule': {'family': 'inet', 'table': 'b1_ack_scope', 'chain': 'track', 'handle': 4, 'expr': [
                    {'match': {'op': '==', 'left': {'payload': {'protocol': 'ip', 'field': 'daddr'}}, 'right': '127.0.0.1'}},
                    {'match': {'op': '==', 'left': {'payload': {'protocol': 'tcp', 'field': 'sport'}}, 'right': 40001}},
                    {'match': {'op': '==', 'left': {'payload': {'protocol': 'tcp', 'field': 'dport'}}, 'right': 40002}},
                    {'match': {'op': op, 'left': {'ct': {'key': 'state'}}, 'right': ct_set}},
                    {'counter': {'packets': 1, 'bytes': 60}},
                ]}},
                {'rule': {'family': 'inet', 'table': 'b1_ack_scope', 'chain': 'fence', 'handle': 5, 'expr': [
                    {'match': {'op': '==', 'left': {'payload': {'protocol': 'ip', 'field': 'daddr'}}, 'right': '127.0.0.1'}},
                    {'match': {'op': '==', 'left': {'payload': {'protocol': 'tcp', 'field': 'sport'}}, 'right': 40001}},
                    {'match': {'op': '==', 'left': {'payload': {'protocol': 'tcp', 'field': 'dport'}}, 'right': 40002}},
                    {'match': {'op': op, 'left': {'ct': {'key': 'state'}}, 'right': fence_right}},
                    {'counter': {'packets': 0, 'bytes': 0}},
                    {'drop': None},
                ]}},
            ]}
        for ct_set, op in (({'set': ['new', 'established']}, 'in'), ({'set': ['established', 'new']}, '==')):
            identity, counters, handles = native.validate_table(build_table(ct_set, op), 'b1_ack_scope', 40001, 40002, True)
            self.assertEqual(identity['table'], 1)
            self.assertEqual(handles['fence'], 5)
            self.assertEqual(counters['track']['packets'], 1)
        for bad_set, bad_fence in (({'set': [8, 2]}, 'established'), ({'set': ['new', 'established']}, 2)):
            with self.assertRaisesRegex(ValueError, '^B1_ACK_NS_NFT_CT_CHANGED$'):
                native.validate_table(build_table(bad_set, 'in', bad_fence), 'b1_ack_scope', 40001, 40002, True)
        addr_a = json.dumps([{'ifname': 'eth0', 'addr_info': [{'family': 'inet', 'local': '10.1.0.4', 'prefixlen': 16, 'valid_life_time': 3598, 'preferred_life_time': 3598}]}]).encode()
        addr_b = json.dumps([{'ifname': 'eth0', 'addr_info': [{'family': 'inet', 'local': '10.1.0.4', 'prefixlen': 16, 'valid_life_time': 3595, 'preferred_life_time': 3595}]}]).encode()
        addr_changed_ip = json.dumps([{'ifname': 'eth0', 'addr_info': [{'family': 'inet', 'local': '10.1.0.5', 'prefixlen': 16, 'valid_life_time': 3595, 'preferred_life_time': 3595}]}]).encode()
        addr_expired = json.dumps([{'ifname': 'eth0', 'addr_info': [{'family': 'inet', 'local': '10.1.0.4', 'prefixlen': 16, 'valid_life_time': 0, 'preferred_life_time': 0}]}]).encode()
        self.assertEqual(native.addresses_definition_digest(addr_a), native.addresses_definition_digest(addr_b))
        self.assertNotEqual(native.addresses_definition_digest(addr_a), native.addresses_definition_digest(addr_changed_ip))
        self.assertNotEqual(native.addresses_definition_digest(addr_a), native.addresses_definition_digest(addr_expired))
        route_a = json.dumps([{'dst': 'default', 'gateway': '10.1.0.1', 'dev': 'eth0', 'expires': 1798}]).encode()
        route_b = json.dumps([{'dst': 'default', 'gateway': '10.1.0.1', 'dev': 'eth0', 'expires': 1795}]).encode()
        route_c = json.dumps([{'dst': 'default', 'gateway': '10.1.0.2', 'dev': 'eth0', 'expires': 1795}]).encode()
        self.assertEqual(native.routes_definition_digest(route_a), native.routes_definition_digest(route_b))
        self.assertNotEqual(native.routes_definition_digest(route_a), native.routes_definition_digest(route_c))
        self.assertEqual(native.child_safe_code(b'{"phase":"owned-new-netns"}\n{"passed":false,"code":"B1_ACK_NS_NFT_CT_CHANGED"}\n'), 'B1_ACK_NS_NFT_CT_CHANGED')
        self.assertIsNone(native.child_safe_code(b'{"passed":false,"code":"PRIVATE_SECRET_VALUE"}\n'))

    def test_counter_requires_a_loaded_module_or_the_reviewed_linux_seven_core(self):
        spec = importlib.util.spec_from_file_location('backup_counter_contract', BASE / 'fixtures/backup-isolation/native-ack-netns.py')
        native = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(native)
        for release, counter, core, expected in [
            ('6.12.118', True, True, True), ('6.12.118', False, True, False),
            ('7.0.0-1020-azure', False, True, True), ('7.0.0-1020-azure', False, False, False),
            ('7.1.0', False, True, False), ('7.0.PRIVATE', False, True, False),
        ]:
            def loaded(path):
                return counter if path.as_posix() == '/sys/module/nft_counter' else core if path.as_posix() == '/sys/module/nf_tables' else False
            with self.subTest(release=release, counter=counter, core=core), patch.object(native.os, 'uname', return_value=Mock(release=release), create=True), patch.object(native.Path, 'is_dir', loaded):
                self.assertIs(native.counter_module_ready(), expected)

    def test_disposable_backup_isolation_keeps_the_reviewed_executable_sources(self):
        directory = BASE / 'fixtures/backup-isolation'
        expected = {
            'native-ack-netns.py': '67930ea126bf126fc2373a75693840d7f81d4dedfc2060988c1da121510bb05f',
            'test-real-posix-lifecycle.py': '8a5650181762670a0c95930f7ae756da999d2c760c865048012e31bd9fdf60d0',
        }
        for name, digest in expected.items():
            self.assertEqual(hashlib.sha256((directory / name).read_bytes()).hexdigest(), digest)
        source = (BASE / 'test-backup-isolation-ci.sh').read_text()
        for boundary in ('github-hosted', 'refs/heads/main', '/home/runner/work/_temp',
                         'git rev-parse HEAD', '-z ${GH_TOKEN:-}', '-z ${GITHUB_TOKEN:-}'):
            self.assertIn(boundary, source)
        self.assertIn('test-real-posix-lifecycle.py"', source)
        self.assertIn('--run "$scope" "$native_sha"', source)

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
        self.assertEqual(hashlib.sha256(stable_ast_dump(assignment).encode()).hexdigest(),
                         ORIGINAL_AMD_ARGS_SHA256)

    def test_original_eight_stages_and_all_execution_observation_limits_are_unchanged(self):
        tree = ast.parse((BASE / 'controller-runtime-lab.py').read_bytes())
        functions = {node.name: node for node in tree.body if isinstance(node, ast.FunctionDef)}
        for name, expected in ORIGINAL_FUNCTION_AST_SHA256.items():
            function = functions[name]
            if name == 'runtime':
                # The signed candidate now enables the natively reviewed
                # release constant; preserve the rest of the original body.
                enabled = ast.parse("need(module.AUTOMATIC_RUNTIME_MAINTENANCE_ENABLED is True, 'AUTOMATIC_RUNTIME_GATE_CHANGED')").body[0]
                positions = [index for index, item in enumerate(function.body)
                             if ast.dump(item, include_attributes=False) == ast.dump(enabled, include_attributes=False)]
                self.assertEqual(len(positions), 1)
                function.body[positions[0]] = ast.parse("need(module.AUTOMATIC_RUNTIME_MAINTENANCE_ENABLED is False, 'AUTOMATIC_RUNTIME_GATE_CHANGED')").body[0]
            if name == 'guest':
                # Accept only the reviewed test-unit ordering before the original
                # policy is captured; every original action and limit stays pinned.
                wanted = ast.dump(ast.parse("root = install(scope)").body[0], include_attributes=False)
                blocks = [node.body for node in ast.walk(function) if isinstance(node, ast.If)
                          and any(ast.dump(item, include_attributes=False) == wanted for item in node.body)]
                self.assertEqual(len(blocks), 1)
                block = blocks[0]
                position = next(index for index, item in enumerate(block)
                                if ast.dump(item, include_attributes=False) == wanted)
                additions = ast.parse("prepare_reboot_backend_order()\nrun(['systemctl', 'daemon-reload'], 20)").body
                self.assertEqual([ast.dump(item, include_attributes=False) for item in block[position + 1:position + 3]],
                                 [ast.dump(item, include_attributes=False) for item in additions])
                del block[position + 1:position + 3]
            self.assertEqual(hashlib.sha256(stable_ast_dump(function).encode()).hexdigest(),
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
