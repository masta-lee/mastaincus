"""Check the disposable controller's native contracts and private diagnostics."""

import copy
import ast
from contextlib import ExitStack, nullcontext
import hashlib
import importlib.util
import json
import os
import stat
from pathlib import Path
from types import ModuleType, SimpleNamespace
import textwrap
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch


spec = importlib.util.spec_from_file_location(
    'controller_runtime_lab', Path(__file__).with_name('controller-runtime-lab.py'))
lab = importlib.util.module_from_spec(spec)
spec.loader.exec_module(lab)

if sys.platform == 'win32':
    sys.modules.setdefault('fcntl', SimpleNamespace())
spec = importlib.util.spec_from_file_location(
    'controller_runtime_transaction', Path(__file__).with_name('controller-runtime-transaction.py'))
transaction = importlib.util.module_from_spec(spec)
spec.loader.exec_module(transaction)
spec = importlib.util.spec_from_file_location(
    'controller_runtime_inventory', Path(__file__).with_name('system-security-inventory.py'))
inventory = importlib.util.module_from_spec(spec)
spec.loader.exec_module(inventory)


class OwnedDatabaseFaultStopTests(unittest.TestCase):
    def setUp(self):
        self.original = {'pid': 100, 'active': 'active', 'result': 'success',
                         'invocationId': 'a'*32, 'mainPID': 100, 'startedUsec': 500}
        self.database = {'major': 16, 'unit': 'postgresql@16-main.service', 'sharedReadOnly': False}
        self.clock = SimpleNamespace(now=0)
        self.clock.monotonic = lambda: self.clock.now
        self.clock.sleep = lambda seconds: setattr(self.clock, 'now', self.clock.now + seconds)
        self.calls, self.validated = [], []

    def runner(self, rows, deadline=1):
        def command(argv, seconds):
            self.calls.append((argv, seconds))
            row = rows[min(len(self.calls)-1, len(rows)-1)]
            if isinstance(row, str):
                return row
            names = {'pid': 'MainPID', 'active': 'ActiveState', 'result': 'Result',
                     'invocationId': 'InvocationID', 'mainPID': 'ExecMainPID',
                     'startedUsec': 'ExecMainStartTimestampMonotonic'}
            return '\n'.join(names[key] + '=' + str(value) for key, value in row.items())
        def stable(database, proof):
            self.validated.append(copy.deepcopy(proof))
            return inventory.runtime_boot_database_execution(database, proof)
        subject = SimpleNamespace(command=command, runtime_boot_database_execution=stable)
        with patch.object(transaction, 'time', self.clock):
            return transaction.wait_faulted_database_stop(subject, self.database, self.original, deadline)

    def test_owned_kill_can_pass_through_deactivation_before_stable_confirmation(self):
        before = copy.deepcopy(self.original)
        pending = {**before, 'pid': 0, 'active': 'deactivating', 'result': 'signal'}
        ended = {**pending, 'active': 'failed'}
        result = self.runner([before, pending, ended])
        self.assertEqual(result['states'], ['active', 'deactivating', 'failed'])
        self.assertEqual(result['execution'], ended)
        self.assertEqual(self.validated, [ended])
        self.assertEqual(self.original, before)
        self.assertTrue(all(argv[:3] == ['systemctl', 'show', self.database['unit']] for argv, _ in self.calls))
        self.assertEqual(result['serviceActions'], 0)

    def test_only_terminal_absence_may_clear_the_original_execution_fields(self):
        ended = {**self.original, 'pid': 0, 'mainPID': 0, 'startedUsec': 0,
                 'invocationId': '0'*32, 'active': 'inactive', 'result': 'signal'}
        self.assertEqual(self.runner([ended])['execution'], ended)

    def test_restarts_changed_birth_or_foreign_pid_are_refused(self):
        for change in [{'active': 'activating'}, {'pid': 101}, {'mainPID': 101},
                       {'startedUsec': 501}, {'invocationId': 'b'*32},
                       {'active': 'deactivating', 'invocationId': '0'*32}]:
            with self.subTest(change=change):
                self.calls.clear()
                with self.assertRaisesRegex(ValueError, 'PG_FAULT_PROCESS_CHANGED'):
                    self.runner([{**self.original, **change}])

    def test_duplicate_fields_and_non_native_values_are_refused(self):
        for row in ['MainPID=0\nMainPID=0\n',
                    {**self.original, 'pid': -1},
                    {**self.original, 'invocationId': 'not-an-invocation'},
                    {**self.original, 'result': 'unknown-result'}]:
            with self.subTest(row=row):
                self.calls.clear()
                with self.assertRaisesRegex(ValueError, 'PG_FAULT_NATIVE_STATE_INVALID'):
                    self.runner([row])

    def test_success_is_not_a_confirmed_failure(self):
        with self.assertRaisesRegex(ValueError, 'PG_FAULT_UNCONFIRMED'):
            self.runner([{**self.original, 'pid': 0, 'active': 'inactive'}])

    def test_wait_uses_the_original_deadline_and_does_not_retry_forever(self):
        with self.assertRaisesRegex(ValueError, 'PG_FAULT_UNCONFIRMED'):
            self.runner([self.original])
        self.assertEqual(len(self.calls), 4)
        self.assertEqual(self.clock.now, 1)
        self.assertEqual([seconds for _, seconds in self.calls], [1, .75, .5, .25])
        self.assertEqual(self.validated, [])

    def test_product_execution_validator_keeps_rejecting_transitional_state(self):
        with self.assertRaisesRegex(ValueError, 'SYSTEM_SECURITY_DATABASE_PROCESS_CHANGED'):
            inventory.runtime_boot_database_execution(self.database, {**self.original, 'active': 'deactivating'})


class NetworkProfileTests(unittest.TestCase):
    def setUp(self):
        self.scope = {'id': 'abcdef' + '0' * 26}
        self.links = [{'ifindex': 2, 'ifname': 'r6net0', 'address': '02:00:66:ab:cd:ef'}]
        # IPv4 address output omits the MAC. It is obtained from link output.
        self.addresses = [{'ifindex': 2, 'ifname': 'r6net0', 'addr_info': [
            {'family': 'inet', 'local': '10.0.2.15', 'prefixlen': 24}]}]
        self.routes = [{'dev': 'r6net0', 'gateway': '10.0.2.2'}]
        self.networkd = 'LoadState=loaded\nActiveState=inactive\nMainPID=0\nDropInPaths=\n'
        self.commands = []

    def native_run(self, args, timeout, **kwargs):
        self.commands.append(args)
        self.assertEqual(timeout, 15)
        if args == ['systemctl', 'is-active', '--quiet', 'runtime-lab-network.service']:
            return SimpleNamespace(stdout='')
        if args[:3] == ['systemctl', 'show', 'systemd-networkd.service']:
            return SimpleNamespace(stdout=self.networkd)
        if args == ['ip', '-j', 'link', 'show']:
            value = self.links
        elif args == ['ip', '-j', '-4', 'addr', 'show', 'dev', 'r6net0']:
            value = self.addresses
        elif args == ['ip', '-j', '-4', 'route', 'show', 'default']:
            value = self.routes
        else:
            self.fail('Unexpected native network query: ' + repr(args))
        return SimpleNamespace(stdout=json.dumps(value))

    def check(self):
        with patch.object(lab, 'run', side_effect=self.native_run):
            lab.check_network_profile(self.scope)

    def test_ipv4_without_mac_uses_the_same_native_link(self):
        self.check()
        self.assertEqual(self.commands[-3:], [
            ['ip', '-j', 'link', 'show'],
            ['ip', '-j', '-4', 'addr', 'show', 'dev', 'r6net0'],
            ['ip', '-j', '-4', 'route', 'show', 'default']])

    def test_missing_duplicate_or_invalid_mac_link_is_rejected(self):
        original = copy.deepcopy(self.links)
        for links in [[], original * 2, [{**original[0], 'address': '02:00:66:00:00:00'}],
                      [{**original[0], 'ifindex': True}]]:
            with self.subTest(links=links):
                self.links = links
                with self.assertRaisesRegex(ValueError, 'LAB_STATIC_LINK_CHANGED'):
                    self.check()

    def test_address_must_belong_to_the_selected_link(self):
        original = copy.deepcopy(self.addresses[0])
        for address in [{**original, 'ifindex': 3}, {**original, 'ifname': 'another0'},
                        {**original, 'addr_info': [{'family': 'inet6', 'local': '10.0.2.15', 'prefixlen': 24}]},
                        {**original, 'addr_info': [{'family': 'inet', 'local': '10.0.2.15', 'prefixlen': 32}]}]:
            with self.subTest(address=address):
                self.addresses = [address]
                with self.assertRaisesRegex(ValueError, 'LAB_STATIC_ADDRESS_CHANGED'):
                    self.check()

    def test_route_requires_the_selected_link_and_gateway(self):
        for routes in [[], self.routes * 2, [{'dev': 'another0', 'gateway': '10.0.2.2'}],
                       [{'dev': 'r6net0', 'gateway': '10.0.2.1'}]]:
            with self.subTest(routes=routes):
                self.routes = routes
                with self.assertRaisesRegex(ValueError, 'LAB_STATIC_ROUTE_CHANGED'):
                    self.check()

    def test_running_or_overridden_networkd_is_rejected(self):
        for state, code in [
            ('LoadState=loaded\nActiveState=active\nMainPID=42\nDropInPaths=\n', 'LAB_NETWORKD_RUNNING'),
            ('LoadState=loaded\nActiveState=inactive\nMainPID=0\nDropInPaths=/changed\n', 'LAB_NETWORKD_DROPIN_PRESENT')]:
            with self.subTest(state=state):
                self.networkd = state
                with self.assertRaisesRegex(ValueError, code):
                    self.check()


class OriginalDatabaseReadinessTests(unittest.TestCase):
    def setUp(self):
        self.original_boot = '00000000-0000-0000-0000-000000000001'
        self.boot = '00000000-0000-0000-0000-000000000002'
        self.machine = 'b' * 64
        self.identity = {'id': 'a' * 32, 'machine': self.machine, 'boot': self.boot}
        self.before = {'identity': {**self.identity, 'boot': self.original_boot},
                       'database': {'major': 16, 'unit': 'postgresql@16-main.service', 'unitHash': 'c' * 64}}
        self.cut = {'database': copy.deepcopy(self.before['database']),
                    'systemdPolicy': {'bootId': self.original_boot}}
        self.unit = {
            'Id': 'postgresql@16-main.service', 'LoadState': 'loaded', 'ActiveState': 'active',
            'SubState': 'running', 'Result': 'success', 'MainPID': '42', 'ExecMainPID': '42',
            'InvocationID': 'd' * 32, 'ExecMainStartTimestampMonotonic': '100',
            'FragmentPath': '/usr/lib/systemd/system/postgresql@.service', 'DropInPaths': '', 'Job': '',
            'ExecStart': '{ path=/usr/bin/pg_ctlcluster ; argv[]=/usr/bin/pg_ctlcluster --skip-systemctl-redirect 16-main start ; }',
            'ExecStop': '{ path=/usr/bin/pg_ctlcluster ; argv[]=/usr/bin/pg_ctlcluster --skip-systemctl-redirect -m fast 16-main stop ; }',
        }
        self.snapshots = [dict(self.unit)]
        self.job_outputs = None
        self.unit_index = self.job_index = 0
        self.clock = 0.0
        self.command_seconds = .01
        self.commands, self.states = [], []
        self.command_hook = None
        self.module = SimpleNamespace(command=Mock(side_effect=self.native),
                                      protected_hash=Mock(return_value='c' * 64),
                                      database_runtime_proof=Mock(side_effect=AssertionError('No SQL while waiting')))

    def starting(self, job='7', **changes):
        return {**self.unit, 'ActiveState': 'activating', 'SubState': 'start', 'Job': job, **changes}

    def native(self, args, timeout):
        self.assertGreater(timeout, 0)
        self.assertLessEqual(timeout, 20)
        self.commands.append((list(args), timeout))
        self.clock += self.command_seconds
        if self.command_hook:
            self.command_hook()
        if args[:3] == ['systemctl', 'show', self.unit['Id']]:
            self.assertIn('--all', args)
            self.current = self.snapshots[min(self.unit_index, len(self.snapshots) - 1)]
            self.unit_index += 1
            return '\n'.join(key + '=' + value for key, value in self.current.items())
        self.assertEqual(args, ['systemctl', 'list-jobs', '--no-legend', '--plain', '--full',
                                '--no-pager', self.unit['Id']])
        if self.job_outputs is not None:
            value = self.job_outputs[min(self.job_index, len(self.job_outputs) - 1)]
            self.job_index += 1
            return value
        state = 'waiting' if self.current['ActiveState'] == 'inactive' else 'running'
        return self.current['Job'] + ' ' + self.unit['Id'] + ' start ' + state

    def wait(self):
        with patch.object(lab, 'BOOT_ID', SimpleNamespace(read_text=lambda: self.boot)), \
                patch.object(lab, 'digest', side_effect=lambda path: self.machine), \
                patch.object(lab.time, 'monotonic', side_effect=lambda: self.clock), \
                patch.object(lab.time, 'sleep', side_effect=lambda seconds: setattr(self, 'clock', self.clock + seconds)):
            return lab.wait_original_database_start(self.module, self.before, self.cut, self.identity,
                                                    report=self.states.append)

    def assert_no_actions(self):
        self.assertTrue(all(args[:2] in (['systemctl', 'show'], ['systemctl', 'list-jobs'])
                            for args, timeout in self.commands))
        self.module.database_runtime_proof.assert_not_called()

    def test_already_ready_native_empty_job_is_confirmed_twice_without_sql_or_actions(self):
        ready = self.wait()
        self.assertEqual((ready['pid'], ready['job'], ready['states']), (42, None, ['active']))
        self.assertEqual(ready['queries'], 2)
        self.assertEqual((ready['windowSeconds'], ready['serviceActions'], ready['readOnly']), (20, 0, True))
        self.assert_no_actions()

    def test_original_start_job_becomes_active_without_another_start(self):
        self.snapshots = [self.starting(), dict(self.unit)]
        ready = self.wait()
        self.assertEqual((ready['job'], ready['jobVerifiedWhilePresent']), (7, True))
        self.assertEqual(ready['states'], ['activating', 'active'])
        self.assertEqual(self.states, ready['states'])
        self.assert_no_actions()

    def test_original_queued_start_can_wait_then_adopt_only_its_first_nonzero_pid(self):
        pending = self.starting(ActiveState='inactive', SubState='dead', MainPID='0', ExecMainPID='0',
                                ExecMainStartTimestampMonotonic='0', InvocationID='')
        self.snapshots = [pending, self.starting(), dict(self.unit)]
        ready = self.wait()
        self.assertEqual(ready['states'], ['inactive', 'activating', 'active'])
        self.assertEqual(ready['pid'], 42)
        self.assert_no_actions()

    def test_job_completion_between_native_queries_requires_ready_same_unit(self):
        self.snapshots = [self.starting(), dict(self.unit)]
        self.job_outputs = ['']
        ready = self.wait()
        self.assertEqual((ready['job'], ready['jobVerifiedWhilePresent']), (7, False))
        self.assert_no_actions()

    def test_lost_job_without_ready_unit_is_refused(self):
        for snapshots, outputs in [([self.starting(), self.starting(job='')], None),
                                   ([self.starting()], [''])]:
            with self.subTest(outputs=outputs):
                self.snapshots, self.job_outputs = snapshots, outputs
                self.unit_index = self.job_index = 0
                with self.assertRaisesRegex(ValueError, 'ORIGINAL_PG_JOB_LOST'):
                    self.wait()
                self.assert_no_actions()

    def test_changed_or_unreviewed_job_never_becomes_a_new_permission(self):
        cases = [([self.starting(), self.starting(job='8')], None),
                 ([self.starting()], ['8 postgresql@16-main.service start running']),
                 ([self.starting()], ['7 another.service start running']),
                 ([self.starting()], ['7 postgresql@16-main.service restart running']),
                 ([self.starting()], ['7 postgresql@16-main.service start failed']),
                 ([self.starting()], ['7 postgresql@16-main.service start running\n7 postgresql@16-main.service start running'])]
        for snapshots, output in cases:
            with self.subTest(output=output):
                self.snapshots, self.job_outputs = snapshots, output
                self.unit_index = self.job_index = 0
                with self.assertRaisesRegex(ValueError, 'ORIGINAL_PG_JOB_CHANGED'):
                    self.wait()
                self.assert_no_actions()

    def test_failed_inactive_or_nonstarting_states_are_not_repaired_by_the_fixture(self):
        for state, substate, result in [('failed', 'failed', 'exit-code'), ('active', 'running', 'signal'),
                                        ('inactive', 'dead', 'success'), ('reloading', 'reload', 'success')]:
            with self.subTest(state=state, result=result):
                self.snapshots = [{**self.unit, 'ActiveState': state, 'SubState': substate, 'Result': result}]
                self.unit_index = 0
                with self.assertRaisesRegex(ValueError, 'ORIGINAL_PG_START_FAILED|ORIGINAL_PG_JOB_LOST|ORIGINAL_PG_STATE_CHANGED'):
                    self.wait()
                self.assert_no_actions()

    def test_original_unit_definition_and_loaded_commands_must_match(self):
        for changes in [{'Id': 'postgresql@17-main.service'}, {'LoadState': 'not-found'},
                        {'FragmentPath': '/private/another.service'}, {'DropInPaths': '/private/override.conf'},
                        {'ExecStart': self.unit['ExecStart'] + self.unit['ExecStart']},
                        {'ExecStop': self.unit['ExecStop'].replace('-m fast', '-m immediate')}]:
            with self.subTest(changes=changes):
                self.snapshots = [self.starting(), {**self.unit, **changes}]
                self.unit_index = 0
                with self.assertRaisesRegex(ValueError, 'ORIGINAL_PG_UNIT_CHANGED|ORIGINAL_PG_COMMAND_CHANGED'):
                    self.wait()
                self.assert_no_actions()
        self.snapshots, self.unit_index = [dict(self.unit)], 0
        self.module.protected_hash.return_value = 'e' * 64
        with self.assertRaisesRegex(ValueError, 'ORIGINAL_PG_UNIT_CHANGED'):
            self.wait()

    def test_pid_invocation_or_start_time_change_during_original_job_is_refused(self):
        for changes in [{'MainPID': '43', 'ExecMainPID': '43'}, {'MainPID': '0'},
                        {'ExecMainStartTimestampMonotonic': '101'}, {'InvocationID': 'e' * 32},
                        {'ExecMainPID': '1'}, {'MainPID': '-42'}]:
            with self.subTest(changes=changes):
                self.snapshots = [self.starting(), {**self.unit, **changes}]
                self.unit_index = 0
                with self.assertRaisesRegex(ValueError, 'ORIGINAL_PG_PROCESS_CHANGED|ORIGINAL_PG_INVOCATION_CHANGED'):
                    self.wait()
                self.assert_no_actions()

    def test_ready_unit_is_rechecked_for_pid_or_job_change(self):
        for changes in [{'MainPID': '43', 'ExecMainPID': '43'}, {'Job': '8'}]:
            with self.subTest(changes=changes):
                self.snapshots = [dict(self.unit), {**self.unit, **changes}]
                self.unit_index = 0
                with self.assertRaisesRegex(ValueError, 'ORIGINAL_PG_PROCESS_CHANGED|ORIGINAL_PG_JOB_CHANGED'):
                    self.wait()

    def test_boot_or_machine_changes_abort_without_commands_on_another_identity(self):
        for field in ('boot', 'machine'):
            with self.subTest(field=field):
                self.unit_index = 0
                self.boot, self.machine = self.identity['boot'], self.identity['machine']
                self.command_hook = lambda: setattr(self, field, 'f' * 64 if field == 'machine' else self.original_boot)
                with self.assertRaisesRegex(ValueError, 'ORIGINAL_PG_BOOT_CHANGED|ORIGINAL_PG_MACHINE_CHANGED'):
                    self.wait()
                self.assert_no_actions()

    def test_changed_original_proof_is_refused_before_native_queries(self):
        original = copy.deepcopy(self.before)
        for changes in [{'major': True}, {'major': 17}, {'unit': 'postgresql@16-other.service'},
                        {'unitHash': 'not-a-hash'}, {'sharedReadOnly': True}]:
            with self.subTest(changes=changes):
                self.before = copy.deepcopy(original)
                self.before['database'].update(changes)
                with self.assertRaisesRegex(ValueError, 'ORIGINAL_PG_PROOF_CHANGED'):
                    self.wait()
                self.assertFalse(self.commands)

    def test_original_twenty_second_window_is_not_reset_by_polling(self):
        self.snapshots = [self.starting()]
        with self.assertRaisesRegex(ValueError, 'ORIGINAL_PG_START_NOT_READY'):
            self.wait()
        self.assertLessEqual(self.clock, 20.01)
        self.assertTrue(all(0 < timeout <= 20 for args, timeout in self.commands))
        self.assert_no_actions()

    def test_command_at_deadline_and_native_error_never_become_ready(self):
        self.command_seconds = 20
        with self.assertRaisesRegex(ValueError, 'ORIGINAL_PG_START_NOT_READY'):
            self.wait()
        self.command_seconds = .01
        self.clock = 0
        self.module.command.side_effect = ValueError('SYSTEM_SECURITY_PACKAGE_QUERY_FAILED')
        with self.assertRaisesRegex(ValueError, 'SYSTEM_SECURITY_PACKAGE_QUERY_FAILED'):
            self.wait()
        self.assertEqual(self.unit_index, 1)
        self.assert_no_actions()


class VendorBeforeTests(unittest.TestCase):
    def setUp(self):
        self.paths = {'nodejs': '/usr/bin/node',
                      'postgresql-16': '/usr/lib/postgresql/16/bin/postgres',
                      'postgresql-client-16': '/usr/lib/postgresql/16/bin/psql'}
        self.programs = {name: {'type': 'file', 'uid': 0, 'gid': 0, 'mode': 0o755,
                               'size': 126891984 if name == 'nodejs' else 1000,
                               'sha256': hashlib.sha256(name.encode()).hexdigest()}
                         for name in self.paths}
        self.installed = {'libc6': '2.41-12+deb13u4', 'libc-bin': '2.41-12+deb13u4'}
        self.baseline = {name + ':amd64': version for name, version in self.installed.items()}
        self.baseline.update({name + ':amd64': 'installed' for name in self.paths})
        self.changes = ['libc6=2.41-12+deb13u5', 'libc-bin=2.41-12+deb13u5']
        self.archive_files = copy.deepcopy(self.programs)
        self.manifest = Mock(side_effect=lambda raw, layout: {
            self.paths[raw.decode()]: self.archive_files[raw.decode()]
        } if raw.decode() in self.archive_files else {})
        self.current = Mock(side_effect=lambda path, limit: self.programs[
            next(name for name, expected in self.paths.items() if path == expected)])
        self.small_reader = Mock(side_effect=AssertionError('Small-file reader cannot inspect Node'))
        self.module = SimpleNamespace(
            runtime_path_present=Mock(return_value=False),
            verify_runtime_integrity=Mock(), verify_runtime_health=Mock(),
            backend_runtime_proof=Mock(return_value={'app': '/opt/incudal'}),
            database_runtime_proof=Mock(return_value={'major': 16}),
            verify_runtime_financial_integrity=Mock(),
            debian_installed_packages=Mock(return_value=self.baseline),
            inventory=Mock(return_value={'packages': self.installed}),
            libc_security_series=inventory.libc_security_series,
            command=Mock(return_value=''), patch_plan=Mock(return_value=self.changes),
            RUNTIME_DEBIAN_BASE_LIBRARIES=inventory.RUNTIME_DEBIAN_BASE_LIBRARIES,
            validate_runtime_libc_plan=Mock(),
            prepare_runtime_systemd_policy=Mock(return_value={
                'qualification': {'manager': {'pid': 1}, 'journald': {'pid': 2}}, 'programs': {}}),
            acquire_runtime_debian_archive=Mock(side_effect=lambda name, version, architecture, **kw:
                                                 ({'package': name}, name.encode(), {})),
            runtime_payload_layout=Mock(return_value={}),
            runtime_archive_payload=self.manifest, runtime_archive_programs=self.small_reader,
            validate_runtime_payload_record=inventory.validate_runtime_payload_record,
            runtime_payload_regular=self.current)

    def prepare(self):
        with patch.object(transaction, 'JOURNAL', SimpleNamespace(exists=lambda: False)):
            return transaction.prepare(self.module, {'boot': 'original'})

    def test_all_three_vendors_use_full_manifest_and_matching_regular_files(self):
        before = self.prepare()
        self.assertEqual(before['vendors'], {name: row['sha256'] for name, row in self.programs.items()})
        self.assertEqual(self.manifest.call_count, 3)
        self.module.runtime_payload_layout.assert_called_once_with()
        self.small_reader.assert_not_called()
        self.assertTrue(all(call.args[1] == 128 * 1024**2 for call in self.current.call_args_list))
        self.assertTrue(all(call.kwargs == {'role': 'before'} for call in
                            self.module.acquire_runtime_debian_archive.call_args_list))

    def test_absent_nonregular_unowned_or_noncanonical_mode_is_rejected_before_read(self):
        original = copy.deepcopy(self.programs['nodejs'])
        variants = [None, {**original, 'type': 'directory'}, {**original, 'type': 'symlink'},
                    {**original, 'uid': 1}, {**original, 'gid': 1},
                    {**original, 'mode': 0o644}, {**original, 'mode': 0o777},
                    {**original, 'size': 128 * 1024**2 + 1},
                    {**original, 'sha256': 'not-authenticated'}]
        for row in variants:
            with self.subTest(row=row):
                self.archive_files['nodejs'] = row
                with self.assertRaisesRegex(ValueError, 'VENDOR_BEFORE_UNREVIEWED|PAYLOAD_UNCONFIRMED'):
                    self.prepare()
                self.current.assert_not_called()
        del self.archive_files['nodejs']
        with self.assertRaisesRegex(ValueError, 'VENDOR_BEFORE_UNREVIEWED'):
            self.prepare()
        self.current.assert_not_called()

    def test_running_file_must_match_archive_content_and_all_metadata(self):
        original = copy.deepcopy(self.programs['nodejs'])
        for field, value in [('type', 'symlink'), ('sha256', '0' * 64), ('size', 1001),
                             ('mode', 0o644), ('uid', 1), ('gid', 1)]:
            with self.subTest(field=field):
                self.programs['nodejs'] = {**original, field: value}
                with self.assertRaisesRegex(ValueError, 'VENDOR_BEFORE_MISMATCH'):
                    self.prepare()

    def test_archive_refusal_propagates_before_the_running_file_is_read(self):
        self.manifest.side_effect = ValueError('SYSTEM_SECURITY_ARCHIVE_UNREVIEWED')
        with self.assertRaisesRegex(ValueError, 'SYSTEM_SECURITY_ARCHIVE_UNREVIEWED'):
            self.prepare()
        self.current.assert_not_called()
        self.small_reader.assert_not_called()


class FailureReasonTests(unittest.TestCase):
    @staticmethod
    def product_error(source, values=None, filename='system-security-inventory.py'):
        namespace = dict(values or {})
        exec(compile(textwrap.dedent(source), filename, 'exec'), namespace)
        try:
            namespace['probe']()
        except Exception as error:
            return error
        raise AssertionError('Expected a checked refusal')

    def test_archive_diagnosis_exports_only_checked_lines_and_bounded_facts(self):
        raw = b'!<arch>\npublic fixture'
        error = self.product_error('''
            def probe():
                data = payload
                part = 'data'
                limit = 128 * 1024**2
                archive = b'bounded decoded bytes'
                wanted = ['usr/bin/node', 'PRIVATE_PACKAGE_NAME']
                path = '/private/DO_NOT_EMIT'
                argv = ['DO_NOT_EMIT_COMMAND']
                environment = {'token': 'DO_NOT_EMIT_TOKEN'}
                raise ValueError('SYSTEM_SECURITY_ARCHIVE_UNREVIEWED')
        ''', {'payload': raw})
        reason = lab.failure_reason(error)
        self.assertIn('_H' + hashlib.sha256(raw).hexdigest().upper(), reason)
        self.assertIn('_DATA_LIMIT134217728_BYTES21_NODEJS', reason)
        self.assertRegex(reason, r'^SYSTEM_SECURITY_ARCHIVE_UNREVIEWED_L[0-9]+_')
        self.assertRegex(reason, r'^[A-Z][A-Z0-9_]{1,199}$')
        self.assertNotIn('PRIVATE_PACKAGE_NAME', reason)
        self.assertNotIn('DO_NOT_EMIT', reason)

    def test_suppressed_native_context_keeps_the_actual_refusal_line(self):
        error = self.product_error('''
            def probe():
                def decode():
                    raise ValueError('SYSTEM_SECURITY_ARCHIVE_UNREVIEWED')
                try:
                    decode()
                except ValueError:
                    raise ValueError('SYSTEM_SECURITY_ARCHIVE_UNREVIEWED') from None
        ''')
        self.assertTrue(error.__suppress_context__)
        inner = error.__context__.__traceback__
        while inner.tb_next:
            inner = inner.tb_next
        self.assertIn('_L' + str(inner.tb_lineno) + '_FROM', lab.failure_reason(error))

    def test_unreviewed_sizes_and_names_do_not_reach_the_event(self):
        error = self.product_error('''
            def probe():
                data = b'not an ar archive'
                part = 'PRIVATE_PART_NAME'
                limit = 10**300
                archive = 'PRIVATE_ARCHIVE'
                names = ['PRIVATE_PROGRAM_NAME']
                raise ValueError('SYSTEM_SECURITY_ARCHIVE_UNREVIEWED')
        ''')
        reason = lab.failure_reason(error)
        self.assertRegex(reason, r'^SYSTEM_SECURITY_ARCHIVE_UNREVIEWED_L[0-9]+$')
        self.assertNotIn('PRIVATE', reason)

    def test_context_cycle_is_bounded_and_no_foreign_frame_is_exported(self):
        error = self.product_error('''
            def probe():
                raise ValueError('SYSTEM_SECURITY_ARCHIVE_UNREVIEWED')
        ''')
        error.__context__ = error
        self.assertRegex(lab.failure_reason(error),
                         r'^SYSTEM_SECURITY_ARCHIVE_UNREVIEWED_L[0-9]+$')
        foreign = self.product_error('''
            def probe():
                path = '/private/DO_NOT_EMIT'
                raise ValueError('SYSTEM_SECURITY_ARCHIVE_UNREVIEWED')
        ''', filename='foreign-file.py')
        self.assertEqual(lab.failure_reason(foreign), 'SYSTEM_SECURITY_ARCHIVE_UNREVIEWED')

    def test_unknown_exception_text_is_not_exported(self):
        self.assertEqual(lab.failure_reason(ValueError('/private/DO_NOT_EMIT')), 'VALUEERROR')
        self.assertEqual(lab.failure_reason(ValueError('PUBLIC_REFUSAL')), 'PUBLIC_REFUSAL')

    def test_query_failures_distinguish_native_exit_timeout_and_output_limit(self):
        for kind, status in [('exit', 7), ('timeout', -15), ('output_limit', 0)]:
            with self.subTest(kind=kind):
                diagnostic = {'program': 'dpkg-query', 'exit': status, 'failureKind': kind,
                              'stdoutBytes': 37, 'stderrBytes': 21,
                              'arguments': ['PRIVATE_ARGUMENT'], 'stdoutPrefixBase64': 'PRIVATE_OUTPUT',
                              'stderrPrefixBase64': 'PRIVATE_ERROR', 'environment': 'PRIVATE_ENV'}
                error = self.product_error('''
                    def probe():
                        process = child
                        raise ValueError('SYSTEM_SECURITY_PACKAGE_QUERY_FAILED')
                ''', {'child': SimpleNamespace(native_query_diagnostic=diagnostic)})
                reason = lab.failure_reason(error)
                self.assertIn('_DPKG_QUERY_' + kind.upper() + '_EXIT', reason)
                self.assertTrue(reason.endswith('_OUT37_ERR21'))
                self.assertRegex(reason, r'^[A-Z][A-Z0-9_]{1,199}$')
                self.assertNotIn('PRIVATE', reason)

    def test_query_diagnostics_reject_unknown_names_and_unbounded_metadata(self):
        diagnostic = {'program': 'PRIVATE_PROGRAM', 'failureKind': 'PRIVATE_KIND',
                      'exit': True, 'stdoutBytes': 10**300, 'stderrBytes': -1}
        error = self.product_error('''
            def probe():
                process = child
                raise ValueError('SYSTEM_SECURITY_PACKAGE_QUERY_FAILED')
        ''', {'child': SimpleNamespace(native_query_diagnostic=diagnostic)})
        self.assertRegex(lab.failure_reason(error), r'^SYSTEM_SECURITY_PACKAGE_QUERY_FAILED_L[0-9]+$')

    def test_systemctl_failure_exports_fixed_program_and_counts_without_raw_state_or_arguments(self):
        diagnostic = {'program': 'systemctl', 'failureKind': 'exit', 'exit': 3,
                      'stdoutBytes': 11, 'stderrBytes': 0,
                      'arguments': ['is-active', 'PRIVATE_UNIT'],
                      'stdoutPrefixBase64': __import__('base64').b64encode(b'activating\n').decode()}
        error = self.product_error('''
            def probe():
                process = child
                raise ValueError('SYSTEM_SECURITY_PACKAGE_QUERY_FAILED')
        ''', {'child': SimpleNamespace(native_query_diagnostic=diagnostic)})
        reason = lab.failure_reason(error)
        self.assertIn('_SYSTEMCTL_EXIT_EXIT3_OUT11_ERR0', reason)
        self.assertRegex(reason, r'^[A-Z][A-Z0-9_]{1,199}$')
        self.assertNotIn('PRIVATE', reason)
        self.assertNotIn('activating', reason)
        self.assertNotIn(diagnostic['stdoutPrefixBase64'], reason)

    def test_database_and_other_checked_refusals_keep_the_exact_product_line(self):
        for code in ['SYSTEM_SECURITY_DATABASE_CLUSTER_UNREVIEWED',
                     'SYSTEM_SECURITY_DATABASE_CONFIGURATION_CHANGED']:
            error = self.product_error('''
                def probe():
                    clusters = [{'password': 'PRIVATE_VALUE'}]
                    value = {'connection': 'PRIVATE_CONNECTION'}
                    argv = ['PRIVATE_COMMAND']
                    raise ValueError(code)
            ''', {'code': code})
            self.assertRegex(lab.failure_reason(error), '^' + code + r'_L[0-9]+$')
            self.assertNotIn('PRIVATE', lab.failure_reason(error))

    def test_generic_checked_refusals_do_not_invent_a_foreign_product_location(self):
        code = 'SYSTEM_SECURITY_DATABASE_CLUSTER_UNREVIEWED'
        error = self.product_error('''
            def probe():
                raise ValueError(code)
        ''', {'code': code}, filename='foreign-file.py')
        self.assertEqual(lab.failure_reason(error), code)


class BackendDrainDiagnosticTests(unittest.TestCase):
    CODE = 'SYSTEM_SECURITY_BACKEND_DRAIN_UNCONFIRMED'

    def setUp(self):
        original_sources, original_drain = dict(lab.FAILURE_SOURCES), lab.BACKEND_DRAIN_SOURCE
        self.addCleanup(lambda: (lab.FAILURE_SOURCES.clear(), lab.FAILURE_SOURCES.update(original_sources),
                                setattr(lab, 'BACKEND_DRAIN_SOURCE', original_drain)))
        self.product = Path(__file__).with_name('system-security-inventory.py')
        self.assertTrue(lab.register_failure_source(self.product, 'P'))
        self.assertTrue(lab.register_backend_drain_source(inventory, self.product))

    def product_error(self, current=True, after=None, predicate=None):
        """Reach the original product rejection without file or service actions."""
        boot = '22222222-2222-4222-8222-222222222222'
        policy = {'bootId': '11111111-1111-4111-8111-111111111111', 'token': 'a' * 32}
        backend = {'pid': 123, 'start': '456', 'app': '/opt/incudal', 'environmentHash': 'e' * 64,
                   'codeHash': 'c' * 64, 'serviceHash': 's' * 64, 'unitHashes': {}}
        journal = {'systemdPolicy': policy, 'backend': backend, 'systemdBootPolicies': [{'bootId': boot}]}
        before = {'MainPID': '123' if current else '0', 'ActiveState': 'active' if current else 'inactive',
                  'Result': 'success'}
        after = after or {'MainPID': '0' if current else '9', 'ActiveState': 'failed', 'Result': 'exit-code'}
        states = [before, after]
        calls = []

        def command(args, timeout):
            calls.append((args, timeout))
            if args == ['systemctl', 'stop', 'incudal-backend.service']:
                return ''
            self.assertEqual(args, ['systemctl', 'show', 'incudal-backend.service',
                                   '--property=MainPID,ActiveState,Result'])
            return '\n'.join(key + '=' + value for key, value in states.pop(0).items())

        patches = {
            'validated_runtime_package_plan': ({'libc6:amd64': '1'}, {'libc6:amd64': '2'}, {}, ['libc6']),
            'debian_package_states': {'libc6:amd64': {'version': '2', 'status': 'installed'}},
            'verify_runtime_systemd_package_authority': None,
            'verify_runtime_payload': {'unchanged': False, 'complete': False},
            'runtime_systemd_policy_lineage': [policy], 'runtime_systemd_policy_history': {'actions': []},
            'verify_runtime_original_dumps': None, 'preserve_runtime_past_boot_dumps': None,
            'backend_runtime_proof': backend if current else None, 'verify_runtime_node_authority': None,
            'runtime_boot_backup_database': None, 'runtime_boot_shared_database': None,
            'prepare_runtime_systemd_boot_policy': {**policy, 'bootId': boot},
            'write_runtime_maintenance': None, 'runtime_boot_dump_materials': [],
            'runtime_boot_service_recovery': None, 'runtime_psql_boot_confirmation': None,
            'runtime_boot_launch_for_backend': None,
        }
        with ExitStack() as stack:
            stack.enter_context(patch.object(inventory.pathlib, 'Path',
                                             return_value=SimpleNamespace(read_text=lambda: boot)))
            for name, value in patches.items():
                stack.enter_context(patch.object(inventory, name, return_value=value))
            stack.enter_context(patch.object(inventory, 'command', side_effect=command))
            if predicate is not None:
                stack.enter_context(patch.object(inventory, 'runtime_boot_drain_confirmed', side_effect=predicate))
            try:
                inventory.prepare_runtime_boot_recovery(journal)
            except ValueError as error:
                self.assertEqual(str(error), self.CODE)
                self.assertNotIn('databaseServiceRecoveryLaunches', journal['bootRecoveries'][boot])
                return error, calls
        self.fail('The original unconfirmed drain must refuse before any PG launch')

    def test_original_rejection_exports_fixed_state_and_preserves_service_actions(self):
        error, calls = self.product_error()
        trace = error.__traceback__
        while trace.tb_next:
            trace = trace.tb_next
        self.assertIs(trace.tb_frame.f_code, inventory.prepare_runtime_boot_recovery.__code__)
        reason = lab.failure_reason(error)
        self.assertTrue(reason.endswith('_PID0_ASFAILED_RSEXIT_CODE_C1_S1_PHSTOPPING_BACKEND_RQ1'))
        self.assertIn('_L' + str(trace.tb_lineno), reason)
        self.assertRegex(reason, r'^[A-Z][A-Z0-9_]{1,199}$')
        self.assertEqual(calls, [(['systemctl', 'show', 'incudal-backend.service',
                                '--property=MainPID,ActiveState,Result'], 20),
                               (['systemctl', 'stop', 'incudal-backend.service'], 36 * 60),
                               (['systemctl', 'show', 'incudal-backend.service',
                                '--property=MainPID,ActiveState,Result'], 20)])

    def test_no_current_backend_and_absent_stop_request_are_boolean_observations(self):
        error, calls = self.product_error(current=False)
        self.assertTrue(lab.failure_reason(error).endswith('_PID9_ASFAILED_RSEXIT_CODE_C0_S0_PHPREPARED_RQ0'))
        self.assertEqual(len(calls), 2)
        self.assertFalse(any(args[:2] == ['systemctl', 'stop'] for args, _ in calls))

    def test_longest_reviewed_fields_remain_bounded_without_accessing_other_values(self):
        reason = lab.backend_drain_state_reason(self.CODE + '_L9999999_FROM9999999',
            {'MainPID': '2147483647', 'ActiveState': 'deactivating', 'Result': 'start-limit-hit'},
            {'secret': 'PRIVATE_CURRENT'}, False,
            {'phase': 'stopping-database', 'stopRequested': False, 'token': 'PRIVATE_TOKEN',
             'unrelatedJournal': {'password': 'PRIVATE_PASSWORD'}})
        self.assertTrue(reason.endswith('_PID2147483647_ASDEACTIVATING_RSSTART_LIMIT_HIT_C1_S0_PHSTOPPING_DATABASE_RQ0'))
        self.assertRegex(reason, r'^[A-Z][A-Z0-9_]{1,199}$')
        self.assertNotIn('PRIVATE', reason)

    def test_unknown_types_values_and_extra_state_fields_are_not_emitted(self):
        defaults = ({'MainPID': '0', 'ActiveState': 'failed', 'Result': 'exit-code'}, None, True,
                    {'phase': 'stopping-backend', 'stopRequested': True})
        cases = []
        for value in (True, 0, '', '-1', '01', '2147483648', '9' * 100, '\u0661', 'PRIVATE_PID'):
            state = dict(defaults[0]); state['MainPID'] = value; cases.append((state, *defaults[1:]))
        for key, value in (('ActiveState', 'PRIVATE_STATE'), ('ActiveState', True),
                           ('Result', 'PRIVATE_RESULT'), ('Result', 1)):
            state = dict(defaults[0]); state[key] = value; cases.append((state, *defaults[1:]))
        cases.extend([(None, *defaults[1:]), ({**defaults[0], 'secret': 'PRIVATE_STATE'}, *defaults[1:]),
                      (defaults[0], object(), *defaults[2:]), (defaults[0], None, 1, defaults[3]),
                      (defaults[0], None, True, None),
                      (defaults[0], None, True, {**defaults[3], 'phase': 'PRIVATE_PHASE'}),
                      (defaults[0], None, True, {**defaults[3], 'stopRequested': 'PRIVATE_REQUEST'}),
                      (defaults[0], None, True, {**defaults[3], 'stopRequested': 1})])
        for i, values in enumerate(cases):
            with self.subTest(case=i):
                self.assertEqual(lab.backend_drain_state_reason(self.CODE, *values), self.CODE)

    def test_dictionary_and_string_subclasses_cannot_execute_diagnostic_accessors(self):
        class UnreviewedDict(dict):
            def get(self, *_): raise AssertionError('PRIVATE_ACCESSOR_MUST_NOT_RUN')
        class UnreviewedString(str):
            def upper(self): raise AssertionError('PRIVATE_STRING_MUST_NOT_RUN')
        state = {'MainPID': '0', 'ActiveState': 'failed', 'Result': 'exit-code'}
        recovery = {'phase': 'stopping-backend', 'stopRequested': True}
        for values in [(UnreviewedDict(state), None, True, recovery),
                       (state, UnreviewedDict(), True, recovery),
                       (state, None, True, UnreviewedDict(recovery)),
                       ({**state, 'ActiveState': UnreviewedString('failed')}, None, True, recovery)]:
            self.assertEqual(lab.backend_drain_state_reason(self.CODE, *values), self.CODE)

    def test_an_overlong_existing_reason_is_preserved_without_appending_fields(self):
        reason = 'A' * 199
        self.assertEqual(lab.backend_drain_state_reason(reason,
            {'MainPID': '0', 'ActiveState': 'failed', 'Result': 'exit-code'}, None, True,
            {'phase': 'stopping-backend', 'stopRequested': True}), reason)

    def test_same_filename_and_function_name_cannot_forge_the_original_code_object(self):
        namespace = {}
        exec(compile("def prepare_runtime_boot_recovery():\n"
                     "    state = {'MainPID': '0', 'ActiveState': 'failed', 'Result': 'exit-code'}\n"
                     "    current, stop_issued = None, True\n"
                     "    recovery = {'phase': 'stopping-backend', 'stopRequested': True}\n"
                     "    raise ValueError('" + self.CODE + "')\n", str(self.product), 'exec'), namespace)
        try:
            namespace['prepare_runtime_boot_recovery']()
        except ValueError as error:
            self.assertNotIn('_PID', lab.failure_reason(error))
        else:
            self.fail('Expected the foreign fixed-code refusal')

    def test_a_foreign_innermost_origin_cannot_use_the_real_outer_product_frame(self):
        def foreign(*_, **__):
            raise ValueError(self.CODE)
        error, _ = self.product_error(predicate=foreign)
        self.assertNotIn('_PID', lab.failure_reason(error))

    def test_truncated_trace_does_not_authorize_an_unseen_origin(self):
        error, _ = self.product_error()
        def outer(depth):
            if depth:
                return outer(depth - 1)
            raise error
        try:
            outer(70)
        except ValueError as caught:
            self.assertNotIn('_PID', lab.failure_reason(caught))
        else:
            self.fail('Expected the original refusal')

    def test_missing_binding_wrong_exception_type_and_wrong_code_do_not_export_state(self):
        error, _ = self.product_error()
        with patch.object(lab, 'BACKEND_DRAIN_SOURCE', None):
            self.assertNotIn('_PID', lab.failure_reason(error))
        class ForeignError(ValueError): pass
        foreign = ForeignError(self.CODE).with_traceback(error.__traceback__)
        self.assertNotIn('_PID', lab.failure_reason(foreign))
        error.args = ('SYSTEM_SECURITY_DATABASE_PROCESS_CHANGED',)
        self.assertNotIn('_PID', lab.failure_reason(error))

    def test_registration_requires_registered_product_filename_and_module_globals(self):
        foreign = ModuleType('foreign_product')
        foreign.__file__ = str(self.product)
        foreign.prepare_runtime_boot_recovery = inventory.prepare_runtime_boot_recovery
        for module, path in [(SimpleNamespace(prepare_runtime_boot_recovery=inventory.prepare_runtime_boot_recovery), self.product),
                             (foreign, self.product),
                             (inventory, Path('/private/system-security-inventory.py'))]:
            with self.subTest(path=str(path)):
                self.assertFalse(lab.register_backend_drain_source(module, path))
                self.assertIsNone(lab.BACKEND_DRAIN_SOURCE)
        with patch.object(inventory, '__file__', '/private/foreign.py'):
            self.assertFalse(lab.register_backend_drain_source(inventory, self.product))
        lab.FAILURE_SOURCES.clear()
        self.assertFalse(lab.register_backend_drain_source(inventory, self.product))

    def test_failed_optional_registration_clears_stale_binding_without_replacing_refusal(self):
        error, _ = self.product_error()
        trace = error.__traceback__
        with patch.object(lab, 'FAILURE_SOURCES', Mock(get=Mock(side_effect=OSError('PRIVATE_REGISTRATION_ERROR')))):
            self.assertFalse(lab.register_backend_drain_source(inventory, self.product))
        self.assertIsNone(lab.BACKEND_DRAIN_SOURCE)
        self.assertNotIn('_PID', lab.failure_reason(error))
        self.assertIs(error.__traceback__, trace)
        self.assertEqual(str(error), self.CODE)

    def test_diagnostic_and_publication_failures_preserve_original_exception_and_trace(self):
        error, calls = self.product_error()
        trace = error.__traceback__
        with (patch.object(lab, 'backend_drain_state_reason', side_effect=OSError('PRIVATE_DIAGNOSTIC_ERROR')),
              patch.object(lab, 'capture_guest_failure', side_effect=OSError('PRIVATE_TRACE_ERROR')),
              patch.object(lab, 'guest_event', side_effect=OSError('PRIVATE_SERIAL_ERROR'))):
            reason = lab.failure_reason(error)
            self.assertNotIn('_PID', reason)
            lab.report_guest_failure({'challenge': 'test-only'}, 'database', error)
        self.assertIs(error.__traceback__, trace)
        self.assertEqual(str(error), self.CODE)
        self.assertEqual(len(calls), 3)


class SnapshotTimingDiagnosticTests(unittest.TestCase):
    def setUp(self):
        import lzma
        self.raw = lzma.compress(b'Package: other\nVersion: 1\nArchitecture: arm64\n\n')
        self.functions = {name: getattr(inventory, name) for name in
            ('snapshot_read', 'snapshot_release_fields', 'snapshot_package_record')}
        old_sources = dict(lab.FAILURE_SOURCES)
        old_budget, old_timings = lab.SNAPSHOT_BUDGET_SOURCE, lab.SNAPSHOT_STAGE_TIMINGS
        def restore():
            for name, function in self.functions.items():
                setattr(inventory, name, function)
            lab.FAILURE_SOURCES.clear(); lab.FAILURE_SOURCES.update(old_sources)
            lab.SNAPSHOT_BUDGET_SOURCE, lab.SNAPSHOT_STAGE_TIMINGS = old_budget, old_timings
        self.addCleanup(restore)
        self.product = Path(__file__).with_name('system-security-inventory.py')
        self.assertTrue(lab.register_failure_source(self.product, 'P'))
        self.assertTrue(lab.register_snapshot_budget_source(inventory, self.product))

    def test_real_parser_result_and_original_function_binding_are_preserved(self):
        self.assertTrue(lab.capture_snapshot_timings(inventory))
        self.assertIsNone(inventory.snapshot_package_record(self.raw, {}, 'libc6', '1', 'arm64'))
        source, rows = lab.SNAPSHOT_STAGE_TIMINGS
        self.assertIs(source, lab.SNAPSHOT_BUDGET_SOURCE)
        self.assertEqual(len(rows), 1); self.assertEqual(rows[0]['stage'], 'parser')
        self.assertEqual(set(rows[0]), {'stage', 'wallMs', 'cpuMs'})
        self.assertRegex(lab.snapshot_timing_reason('SYSTEM_SECURITY_BEFORE_SOURCE_UNAVAILABLE'),
                         r'_NWMS0_GWMS0_PWMS[0-9]+_PCMS[0-9]+$')

    def test_original_request_refusal_occurs_before_any_network_access(self):
        import urllib.request
        self.assertTrue(lab.capture_snapshot_timings(inventory))
        budget = {'requests': 12, 'started': lab.time.monotonic()}
        with patch.object(urllib.request, 'build_opener') as opener:
            with self.assertRaisesRegex(ValueError, '^SYSTEM_SECURITY_BEFORE_SOURCE_UNAVAILABLE$'):
                inventory.snapshot_read('/mr/fixed-test', 1, budget)
        opener.assert_not_called(); self.assertEqual(budget['requests'], 12)
        self.assertEqual(lab.SNAPSHOT_STAGE_TIMINGS[1][0]['stage'], 'network')

    def test_failed_optional_cpu_clock_cannot_replace_the_real_result_or_refusal(self):
        self.assertTrue(lab.capture_snapshot_timings(inventory))
        with patch.object(lab.time, 'process_time', side_effect=OSError('PRIVATE_CLOCK_ERROR')):
            self.assertIsNone(inventory.snapshot_package_record(self.raw, {}, 'libc6', '1', 'arm64'))
            with self.assertRaisesRegex(ValueError, '^SYSTEM_SECURITY_BEFORE_SOURCE_UNAVAILABLE$'):
                inventory.snapshot_read('/mr/fixed-test', 1, {'requests': 12, 'started': 0})
        self.assertEqual(lab.SNAPSHOT_STAGE_TIMINGS[1], [])

    def test_nonfinite_or_backwards_observation_never_creates_public_numbers(self):
        self.assertTrue(lab.capture_snapshot_timings(inventory))
        for values in ([float('nan'), float('nan')], [10, 9]):
            with patch.object(lab.time, 'monotonic', side_effect=values):
                self.assertIsNone(inventory.snapshot_package_record(self.raw, {}, 'libc6', '1', 'arm64'))
        self.assertEqual(lab.SNAPSHOT_STAGE_TIMINGS[1], [])

    def test_unregistered_or_foreign_function_cannot_enable_partial_observation(self):
        with patch.object(lab, 'SNAPSHOT_BUDGET_SOURCE', None):
            self.assertFalse(lab.capture_snapshot_timings(inventory))
        with patch.object(inventory, 'snapshot_package_record', lambda *_: None):
            self.assertFalse(lab.capture_snapshot_timings(inventory))
        self.assertIs(inventory.snapshot_read, self.functions['snapshot_read'])
        self.assertIs(inventory.snapshot_release_fields, self.functions['snapshot_release_fields'])

    def test_observation_count_is_bounded_and_never_retries_a_product_call(self):
        self.assertTrue(lab.capture_snapshot_timings(inventory))
        for _ in range(100):
            self.assertIsNone(inventory.snapshot_package_record(self.raw, {}, 'libc6', '1', 'arm64'))
        self.assertEqual(len(lab.SNAPSHOT_STAGE_TIMINGS[1]), 96)

    def test_unknown_fields_values_or_stale_binding_cannot_export_data(self):
        reason = 'SYSTEM_SECURITY_BEFORE_SOURCE_UNAVAILABLE'
        source = lab.SNAPSHOT_BUDGET_SOURCE
        for row in ({'stage': 'PRIVATE_TOKEN', 'wallMs': 1, 'cpuMs': 1},
                    {'stage': 'parser', 'wallMs': True, 'cpuMs': 1},
                    {'stage': 'parser', 'wallMs': -1, 'cpuMs': 1},
                    {'stage': 'parser', 'wallMs': 1, 'cpuMs': 1, 'private': 'PRIVATE_TOKEN'}):
            lab.SNAPSHOT_STAGE_TIMINGS = source, [row]
            self.assertEqual(lab.snapshot_timing_reason(reason), reason)
        lab.SNAPSHOT_STAGE_TIMINGS = None, [{'stage': 'parser', 'wallMs': 1, 'cpuMs': 1}]
        self.assertEqual(lab.snapshot_timing_reason(reason), reason)


class BackendExitDiagnosticTests(unittest.TestCase):
    def test_native_loader_database_and_unknown_causes_publish_only_fixed_labels(self):
        state = {'ExecMainCode': '1', 'ExecMainStatus': '1', 'PRIVATE': 'PRIVATE_TOKEN'}
        for messages, cause in ((['error while loading shared libraries: PRIVATE_TOKEN'], 'NATIVE_LOADER'),
                                (["version GLIBC_2.41 not found: PRIVATE_TOKEN"], 'NATIVE_VERSION'),
                                (['P1001 PRIVATE_TOKEN'], 'DATABASE_CONNECT'),
                                (['PRIVATE_TOKEN'], 'UNKNOWN')):
            self.assertEqual(lab.backend_exit_diagnostic(state, messages),
                             {'code': 1, 'status': 1, 'cause': cause})

    def test_malformed_unbounded_or_custom_values_are_rejected_without_export(self):
        class ForeignString(str): pass
        state = {'ExecMainCode': '1', 'ExecMainStatus': '1'}
        for values in ({**state, 'ExecMainCode': '256'}, {**state, 'ExecMainStatus': '-1'},
                       {**state, 'ExecMainCode': ForeignString('1')}):
            self.assertIsNone(lab.backend_exit_diagnostic(values, []))
        for messages in (['x'] * 33, ['x' * 8193], [ForeignString('P1001')], [None]):
            self.assertIsNone(lab.backend_exit_diagnostic(state, messages))

    def test_unraised_foreign_exception_or_missing_guest_never_queries_services(self):
        with patch.object(inventory, 'command') as command:
            self.assertIsNone(lab.capture_backend_exit(ValueError('SYSTEM_SECURITY_BACKEND_DRAIN_UNCONFIRMED')))
            self.assertIsNone(lab.capture_backend_exit(ValueError('PRIVATE_TOKEN')))
        command.assert_not_called()


class SnapshotBudgetDiagnosticTests(unittest.TestCase):
    CODE = 'SYSTEM_SECURITY_BEFORE_SOURCE_UNAVAILABLE'

    def setUp(self):
        original_sources, original_budget = dict(lab.FAILURE_SOURCES), lab.SNAPSHOT_BUDGET_SOURCE
        self.addCleanup(lambda: (lab.FAILURE_SOURCES.clear(), lab.FAILURE_SOURCES.update(original_sources),
                                setattr(lab, 'SNAPSHOT_BUDGET_SOURCE', original_budget)))
        self.product = Path(__file__).with_name('system-security-inventory.py')
        self.assertTrue(lab.register_failure_source(self.product, 'P'))
        self.clock = self.enterContext(patch.object(inventory.time, 'monotonic', return_value=100.25))
        self.assertTrue(lab.register_snapshot_budget_source(inventory, self.product))

    def product_error(self, budget):
        import urllib.request
        with patch.object(urllib.request, 'build_opener') as opener:
            try:
                inventory.snapshot_read('/mr/PRIVATE_URL_AND_HEADERS', 1, budget,
                                        signed_index_sha256=object())
            except ValueError as error:
                self.assertEqual(str(error), self.CODE)
                opener.assert_not_called()
                return error
        self.fail('The original 12 request / 20 second gate must reject before network access')

    def test_original_request_and_time_refusals_publish_only_fixed_numeric_budget(self):
        for budget, suffix in [({'requests': 12, 'started': 100.0}, '_REQ12_ELMS250'),
                               ({'requests': 3, 'started': 80.0}, '_REQ3_ELMS20250')]:
            with self.subTest(budget=budget):
                before = dict(budget)
                error = self.product_error(budget)
                reason = lab.failure_reason(error)
                self.assertTrue(reason.endswith(suffix), reason)
                self.assertRegex(reason, r'^[A-Z][A-Z0-9_]{1,199}$')
                self.assertNotIn('PRIVATE', reason)
                self.assertEqual(budget, before)

    def test_unknown_budget_types_extra_fields_and_nonfinite_values_are_not_read(self):
        class ForeignDict(dict):
            def get(self, *_): raise AssertionError('PRIVATE_ACCESSOR_MUST_NOT_RUN')
        class ForeignFloat(float):
            def __sub__(self, *_): raise AssertionError('PRIVATE_OPERATOR_MUST_NOT_RUN')
        cases = [None, ForeignDict(requests=12, started=80.0), {'requests': 12, 'started': 80.0, 'url': 'PRIVATE_URL'},
                 {'requests': True, 'started': 80.0}, {'requests': 13, 'started': 80.0},
                 {'requests': 'PRIVATE_COUNT', 'started': 80.0}]
        cases += [{'requests': 12, 'started': value} for value in [True, -1, float('nan'), float('inf'),
                    10**1000, 'PRIVATE_STARTED', ForeignFloat(80)]]
        for value in cases:
            with self.subTest(value=type(value).__name__):
                clock = Mock(return_value=100.25)
                self.assertEqual(lab.snapshot_budget_state_reason(self.CODE, value, clock), self.CODE)
                clock.assert_not_called()
        for now in [True, 'PRIVATE_NOW', float('nan'), float('inf'), 10**1000, 79.0, 3700.1]:
            self.assertEqual(lab.snapshot_budget_state_reason(self.CODE, {'requests': 12, 'started': 80.0},
                Mock(return_value=now)), self.CODE)
        self.assertEqual(lab.snapshot_budget_state_reason('A' * 199, {'requests': 12, 'started': 80.0}, self.clock), 'A' * 199)

    def test_same_code_value_filename_or_real_spend_without_real_outer_frame_are_refused(self):
        from types import FunctionType
        copied = inventory.snapshot_read.__code__.replace()
        self.assertEqual(copied, inventory.snapshot_read.__code__)
        self.assertIsNot(copied, inventory.snapshot_read.__code__)
        reader = FunctionType(copied, inventory.__dict__, argdefs=inventory.snapshot_read.__defaults__)
        try:
            reader('/mr/PRIVATE_FOREIGN', 1, {'requests': 12, 'started': 80.0})
        except ValueError as error:
            self.assertNotIn('_REQ', lab.failure_reason(error))
        spend = lab.SNAPSHOT_BUDGET_SOURCE[1]
        cell = (lambda budget: lambda: budget)({'requests': 12, 'started': 80.0}).__closure__[0]
        foreign = FunctionType(spend, inventory.__dict__, closure=(cell,))
        try:
            foreign()
        except ValueError as error:
            self.assertNotIn('_REQ', lab.failure_reason(error))

    def test_registration_requires_9e_source_function_module_globals_and_real_closure(self):
        foreign = ModuleType('foreign_snapshot')
        foreign.__file__ = str(self.product)
        foreign.snapshot_read = inventory.snapshot_read
        foreign.time = inventory.time
        self.assertFalse(lab.register_snapshot_budget_source(foreign, self.product))
        self.assertIsNone(lab.SNAPSHOT_BUDGET_SOURCE)
        self.assertFalse(lab.register_snapshot_budget_source(inventory, Path('/private/system-security-inventory.py')))
        with patch.object(inventory, '__file__', '/private/foreign.py'):
            self.assertFalse(lab.register_snapshot_budget_source(inventory, self.product))
        lab.FAILURE_SOURCES[str(self.product)]['sourceSha256'] = '0' * 64
        self.assertFalse(lab.register_snapshot_budget_source(inventory, self.product))

    def test_stale_or_missing_binding_changed_clock_and_wrong_exception_do_not_publish(self):
        error = self.product_error({'requests': 12, 'started': 80.0})
        with patch.object(lab, 'SNAPSHOT_BUDGET_SOURCE', None):
            self.assertNotIn('_REQ', lab.failure_reason(error))
        with patch.object(inventory.time, 'monotonic', Mock(return_value=200.0)):
            self.assertNotIn('_REQ', lab.failure_reason(error))
        class ForeignError(ValueError): pass
        other = ForeignError(self.CODE).with_traceback(error.__traceback__)
        self.assertNotIn('_REQ', lab.failure_reason(other))
        error.args = ('SYSTEM_SECURITY_BEFORE_SOURCE_REJECTED',)
        self.assertNotIn('_REQ', lab.failure_reason(error))

    def test_truncated_trace_never_uses_an_unseen_inner_budget(self):
        error = self.product_error({'requests': 12, 'started': 80.0})
        def outer(depth):
            if depth:
                return outer(depth - 1)
            raise error
        try:
            outer(70)
        except ValueError as caught:
            self.assertNotIn('_REQ', lab.failure_reason(caught))

    def test_optional_diagnostic_and_publication_errors_preserve_original_refusal(self):
        budget = {'requests': 12, 'started': 80.0}
        error = self.product_error(budget)
        trace = error.__traceback__
        with (patch.object(lab, 'snapshot_budget_state_reason', side_effect=OSError('PRIVATE_DIAGNOSTIC')),
              patch.object(lab, 'capture_guest_failure', side_effect=OSError('PRIVATE_WRITE')),
              patch.object(lab, 'guest_event', side_effect=OSError('PRIVATE_EVENT'))):
            self.assertNotIn('_REQ', lab.failure_reason(error))
            lab.report_guest_failure({'challenge': 'test-only'}, 'candidate', error)
        self.assertIs(error.__traceback__, trace)
        self.assertEqual(error.args, (self.CODE,))
        self.assertEqual(budget, {'requests': 12, 'started': 80.0})

    def test_existing_native_diagnostic_hook_registers_budget_without_new_commands(self):
        command, popen = Mock(), Mock()
        functions = {name: getattr(inventory, name) for name in
                     ('snapshot_read', 'snapshot_release_fields', 'snapshot_package_record')}
        with ExitStack() as stack:
            for name, function in functions.items():
                stack.enter_context(patch.object(inventory, name, function))
            stack.enter_context(patch.object(lab, 'SNAPSHOT_STAGE_TIMINGS', None))
            stack.enter_context(patch.object(inventory, 'command', command))
            stack.enter_context(patch.object(inventory.subprocess, 'Popen', popen))
            lab.capture_native_query_diagnostics(inventory, Path('/private/not-written'))
            self.assertIs(lab.SNAPSHOT_BUDGET_SOURCE[0], functions['snapshot_read'].__code__)
            self.assertIs(lab.SNAPSHOT_STAGE_TIMINGS[0], lab.SNAPSHOT_BUDGET_SOURCE)
            self.assertIsNot(inventory.snapshot_read, functions['snapshot_read'])
            command.assert_not_called()
            popen.assert_not_called()
        with patch.object(lab, 'register_snapshot_budget_source', side_effect=OSError('PRIVATE_REGISTRATION')):
            fake = SimpleNamespace(command=Mock(), subprocess=SimpleNamespace(Popen=Mock()))
            lab.capture_native_query_diagnostics(fake, Path('/private/not-written'))
            self.assertIsNone(lab.SNAPSHOT_BUDGET_SOURCE)


class KeyErrorDiagnosticTests(unittest.TestCase):
    def setUp(self):
        self.original = dict(lab.FAILURE_SOURCES)
        lab.FAILURE_SOURCES.clear()
        self.addCleanup(lambda: (lab.FAILURE_SOURCES.clear(), lab.FAILURE_SOURCES.update(self.original)))
        self.product = Path(__file__).with_name('system-security-inventory.py')
        self.transaction = Path(__file__).with_name('controller-runtime-transaction.py')
        self.assertTrue(lab.register_failure_source(self.product, 'P'))
        self.assertTrue(lab.register_failure_source(self.transaction, 'T'))

    def test_fixed_local_source_dot_segments_keep_the_original_trace_filename(self):
        alias = self.product.parent / '..' / self.product.parent.name / self.product.name
        self.assertTrue(lab.register_failure_source(alias, 'P'))
        self.assertIn(str(alias), lab.FAILURE_SOURCES)
        reason = lab.failure_reason(self.error('fileHashes', filename=str(alias)))
        self.assertRegex(reason, r'^KEYERROR_K_FILEHASHES_PL2_FDATABASE_RUNTIME_PROOF(?:_.*)?$')
        self.assertNotIn(str(alias), reason)

    def test_foreign_fixed_basename_is_rejected_before_open(self):
        with tempfile.TemporaryDirectory() as temporary:
            foreign = Path(temporary) / self.product.name
            with patch.object(lab.Path, 'open', side_effect=AssertionError('Foreign source must not be read')):
                self.assertFalse(lab.register_failure_source(foreign, 'P'))
            self.assertNotIn(str(foreign), lab.FAILURE_SOURCES)

    def test_fixed_source_symlink_is_rejected_before_open(self):
        with patch.object(lab.Path, 'is_symlink', return_value=True), \
             patch.object(lab.Path, 'open', side_effect=AssertionError('Symlink source must not be read')):
            self.assertFalse(lab.register_failure_source(self.product, 'P'))

    def error(self, key, filename=None, function='database_runtime_proof'):
        values = {'key': key}
        filename = filename or str(self.product)
        exec(compile('def '+function+'():\n    return {}[key]\n', filename, 'exec'), values)
        try: values[function]()
        except KeyError as error:return error
        self.fail('Expected KeyError')

    def test_only_reviewed_literal_field_name_and_product_function_are_public(self):
        error = self.error('fileHashes')
        reason = lab.failure_reason(error)
        self.assertRegex(reason, r'^KEYERROR_K_FILEHASHES_PL2_FDATABASE_RUNTIME_PROOF(?:_.*)?$')
        self.assertNotIn(str(self.product), reason)
        self.assertRegex(reason, r'^[A-Z][A-Z0-9_]{1,199}$')

    def test_secret_dynamic_integer_or_unknown_keys_are_redacted(self):
        for key in ['PRIVATE_VALUE_MUST_NOT_BE_EXPORTED', '/private/path', 42, True]:
            with self.subTest(type=type(key).__name__):
                reason = lab.failure_reason(self.error(key))
                self.assertIn('KEYERROR_UNREVIEWED_KEY', reason)
                self.assertNotIn('PRIVATE_VALUE', reason)
                self.assertNotIn('/private', reason)

    def test_foreign_file_or_function_is_not_authority_to_export_a_key(self):
        for filename, function in [('foreign-file.py','database_runtime_proof'),
                                   (str(self.product),'unreviewed_function')]:
            with self.subTest(function=function):
                reason = lab.failure_reason(self.error('fileHashes', filename, function))
                self.assertEqual(reason, 'KEYERROR_UNREVIEWED_KEY')

    def test_truncated_trace_does_not_authorize_the_key_at_an_unseen_origin(self):
        values = {'key': 'fileHashes'}
        source = ('def database_runtime_proof(depth):\n'
                  '    if depth:\n'
                  '        return database_runtime_proof(depth - 1)\n'
                  '    return {}[key]\n')
        exec(compile(source, str(self.product), 'exec'), values)
        try:
            values['database_runtime_proof'](70)
        except KeyError as error:
            context = lab.keyerror_context(error)
            self.assertIsNone(context['key'])
            self.assertLessEqual(len(context['locations']), 64)
            self.assertIn('KEYERROR_UNREVIEWED_KEY', lab.failure_reason(error))
        else:
            self.fail('Expected KeyError')

    def test_unreviewed_registration_is_denied_without_reopening_a_file(self):
        with patch.object(lab.Path, 'open', side_effect=AssertionError('Foreign source must not be read')):
            self.assertFalse(lab.register_failure_source(Path('/private/foreign.py'), 'P'))

    def test_failed_serial_or_trace_publication_cannot_replace_original_exception(self):
        error = self.error('fileHashes')
        try:
            raise error
        except KeyError as original:
            with (patch.object(lab, 'capture_guest_failure', side_effect=OSError('PRIVATE_DIAGNOSTIC_WRITE')),
                  patch.object(lab, 'guest_event', side_effect=OSError('PRIVATE_SERIAL_ERROR'))):
                lab.report_guest_failure({'challenge':'test-only'}, 'database', original)
            self.assertIs(original, error)

    @unittest.skipUnless(sys.platform=='linux' and os.geteuid()==0, 'root-only private POSIX traceback publication')
    def test_complete_trace_is_root_private_and_only_reason_is_public(self):
        error = self.error('PRIVATE_VALUE_MUST_NOT_BE_EXPORTED')
        with tempfile.TemporaryDirectory() as temporary, patch.object(lab,'GUEST',Path(temporary)):
            Path(temporary).chmod(0o700)
            lab.capture_guest_failure(error,'database')
            path, = Path(temporary).glob('failure-database-*.private.log')
            self.assertEqual(path.stat().st_mode&0o777,0o600)
            self.assertIn('PRIVATE_VALUE_MUST_NOT_BE_EXPORTED',path.read_text())
            self.assertNotIn('PRIVATE_VALUE',lab.failure_reason(error))


class PreparedLookupProgressTests(unittest.TestCase):
    def setUp(self):
        import hmac
        self.key=b'test-only-cache-key-not-a-secret!'
        self.scope={'kind':'debian-before-lookup','archive':'debian','snapshotTime':'20261103T045527Z','indexSha256':'a'*64,
                    'package':'libc6','version':'2.41-12+deb13u4','architecture':'arm64','sourceSha256':'f'*64}
        self.body={'version':1,'scope':self.scope,'result':None}
        encoded=json.dumps(self.body,sort_keys=True,separators=(',',':')).encode()
        self.row={**self.body,'mac':hmac.new(self.key,b'PayIncus-before-lookup-v1\n'+encoded,hashlib.sha256).hexdigest()}
        self.path=SimpleNamespace(name=hashlib.sha256(json.dumps(self.scope,sort_keys=True,separators=(',',':')).encode()).hexdigest()+'.json')
        self.directory=SimpleNamespace(iterdir=lambda:[self.path])
        self.module=SimpleNamespace(runtime_path_present=lambda _:True,before_lookup_cache=lambda _:(self.directory,self.key,1),
            before_lookup_source=lambda:'f'*64,runtime_payload_regular=lambda *args,**kwargs:
                {'mode':0o600,'content':json.dumps(self.row).encode()})

    def test_only_a_valid_bound_mac_memo_is_progress(self):
        self.assertEqual(transaction.prepared_lookup_ids(self.module),frozenset({self.path.name}))
        self.module.before_lookup_source=lambda:'b'*64
        self.assertEqual(transaction.prepared_lookup_ids(self.module),frozenset())

    def test_copied_tampered_or_duplicate_evidence_never_permits_retry(self):
        for damage in ('name','mac','scope','duplicate'):
            self.setUp()
            if damage=='name':self.path.name='0'*64+'.json'
            elif damage=='mac':self.row['mac']='0'*64
            elif damage=='scope':self.scope['unknown']='PRIVATE_TOKEN'
            else:
                raw=json.dumps(self.row).encode().replace(b'"version": 1',b'"version": 1, "version": 1',1)
                self.module.runtime_payload_regular=lambda *args,**kwargs:{'mode':0o600,'content':raw}
            with self.subTest(damage=damage),self.assertRaises(ValueError):transaction.prepared_lookup_ids(self.module)


class AuthenticatedSourceResumeTests(unittest.TestCase):
    def setUp(self):
        self.boot='00000000-0000-0000-0000-000000000001';self.ids=set();self.events=[];self.calls=0
        self.backend={'app':'/opt/incudal','pid':42,'start':'100'};self.database={'pid':43,'start':'200'}
        self.baseline={'libc6:arm64':'2.41-12+deb13u4'}
        self.module=SimpleNamespace(runtime_path_present=Mock(return_value=False),verify_runtime_integrity=Mock(),
            verify_runtime_health=Mock(),backend_runtime_proof=Mock(side_effect=lambda:dict(self.backend)),
            database_runtime_proof=Mock(side_effect=lambda:dict(self.database)),verify_runtime_database_configuration=Mock(),
            debian_installed_packages=Mock(side_effect=lambda:dict(self.baseline)),verify_runtime_financial_integrity=Mock())
        self.enterContext(patch.object(transaction,'prepared_lookup_ids',side_effect=lambda _:frozenset(self.ids)))
        self.enterContext(patch.object(transaction,'Path',return_value=SimpleNamespace(read_text=lambda:self.boot)))

    def operation(self):
        self.calls+=1
        if self.calls<3:
            self.ids.add(str(self.calls));raise ValueError('SYSTEM_SECURITY_BEFORE_SOURCE_UNAVAILABLE')
        return 'complete-original-preparation'

    def invoke(self,operation=None):
        return transaction.prepare_authenticated_source(self.module,operation or self.operation,self.backend,
            self.database,self.baseline,{'boot':'00000000-0000-0000-0000-000000000001'},self.events)

    def test_two_data_completions_allow_only_three_fresh_authorized_preparations(self):
        self.assertEqual(self.invoke(),'complete-original-preparation');self.assertEqual(self.calls,3)
        self.assertEqual(len(self.events),2);self.assertTrue(all(event['readOnly'] for event in self.events))
        for method in ('verify_runtime_integrity','verify_runtime_health','backend_runtime_proof',
                       'database_runtime_proof','debian_installed_packages','verify_runtime_financial_integrity'):
            self.assertEqual(getattr(self.module,method).call_count,2)

    def test_no_new_authenticated_data_never_retries_an_original_timeout(self):
        original=ValueError('SYSTEM_SECURITY_BEFORE_SOURCE_UNAVAILABLE');operation=Mock(side_effect=original)
        with self.assertRaises(ValueError)as caught:self.invoke(operation)
        self.assertIs(caught.exception,original);self.assertEqual(operation.call_count,1);self.assertEqual(self.events,[])

    def test_original_source_refusal_and_failed_third_attempt_are_preserved(self):
        original=ValueError('SYSTEM_SECURITY_BEFORE_SOURCE_REJECTED');operation=Mock(side_effect=original)
        with self.assertRaises(ValueError)as caught:self.invoke(operation)
        self.assertIs(caught.exception,original);self.assertEqual(operation.call_count,1)
        original=ValueError('SYSTEM_SECURITY_BEFORE_SOURCE_UNAVAILABLE')
        def unavailable():
            self.calls+=1;self.ids.add(str(self.calls));raise original
        with self.assertRaises(ValueError)as caught:self.invoke(unavailable)
        self.assertIs(caught.exception,original);self.assertEqual(self.calls,3)

    def test_changed_boot_backend_database_packages_or_new_journal_prevents_retry(self):
        for change in ('boot','backend','database','packages','journal'):
            self.setUp()
            def changed():
                self.calls+=1;self.ids.add('new-memo')
                if change=='boot':self.boot='00000000-0000-0000-0000-000000000002'
                if change=='backend':self.module.backend_runtime_proof.side_effect=lambda:{'pid':99}
                if change=='database':self.module.database_runtime_proof.side_effect=lambda:{'pid':99}
                if change=='packages':self.module.debian_installed_packages.side_effect=lambda:{'other':'1'}
                if change=='journal':self.module.runtime_path_present.return_value=True
                raise ValueError('SYSTEM_SECURITY_BEFORE_SOURCE_UNAVAILABLE')
            with self.subTest(change=change),self.assertRaises(ValueError):self.invoke(changed)
            self.assertEqual(self.calls,1);self.assertEqual(self.events,[])


class OriginalBackendReadinessTests(unittest.TestCase):
    def setUp(self):
        self.identity={'boot':'00000000-0000-0000-0000-000000000002'}
        self.backend={'pid':42,'start':'100','app':'/opt/incudal','environmentHash':'a'*64,
                      'codeHash':'b'*64,'serviceHash':'c'*64,'unitHashes':{'unit':'d'*64}}
        self.before={'backend':dict(self.backend),'database':{'major':16}}
        self.elapsed=100.0;self.pending=0;self.shared=0;self.commands=[]
        self.raw='MainPID=42\nActiveState=active\nResult=success'
        def command(args,timeout,**kwargs):
            self.commands.append((args,timeout));self.assertGreater(timeout,0);self.assertLessEqual(timeout,20)
            self.assertEqual(args,['systemctl','show','incudal-backend.service','--property=MainPID,ActiveState,Result'])
            if self.pending:
                self.pending-=1;return 'MainPID=0\nActiveState=activating\nResult=success'
            return self.raw
        def database():
            if self.shared:
                self.shared-=1;raise ValueError('SYSTEM_SECURITY_DATABASE_SHARED_OR_REPLICATED')
            return {'major':16}
        self.module=SimpleNamespace(command=command,backend_runtime_proof=Mock(side_effect=lambda:dict(self.backend)),
            database_runtime_proof=Mock(side_effect=database),verify_runtime_database_configuration=Mock())
        self.original=command

    def invoke(self):
        def sleep(value):self.elapsed+=value
        with patch.object(transaction,'Path',return_value=SimpleNamespace(read_text=lambda:self.identity['boot'])),\
             patch.object(transaction.time,'monotonic',side_effect=lambda:self.elapsed),patch.object(transaction.time,'sleep',side_effect=sleep):
            return transaction.wait_original_backend_start(self.module,self.before,self.identity)

    def test_original_startup_and_transient_shared_connection_are_observed_without_service_actions(self):
        self.pending=1;self.shared=1
        result=self.invoke()
        self.assertEqual(result['states'],['activating','active']);self.assertEqual(result['windowSeconds'],20)
        self.assertTrue(result['readOnly']);self.assertEqual(result['serviceActions'],0)
        self.assertIs(self.module.command,self.original);self.assertGreater(len(self.commands),3)
        self.module.verify_runtime_database_configuration.assert_called_once_with({'major':16},self.before['database'])

    def test_failed_or_changed_backend_never_reaches_database_or_fault_actions(self):
        for raw in ['MainPID=0\nActiveState=failed\nResult=exit-code',
                    'MainPID=0\nActiveState=inactive\nResult=exit-code',
                    'MainPID=42\nActiveState=active\nResult=success\nResult=success']:
            self.raw=raw
            with self.assertRaises(ValueError):self.invoke()
            self.module.database_runtime_proof.assert_not_called();self.assertIs(self.module.command,self.original)
        self.raw='MainPID=42\nActiveState=active\nResult=success';self.backend['codeHash']='e'*64
        with self.assertRaisesRegex(ValueError,'CONFIGURATION_CHANGED'):self.invoke()
        self.module.database_runtime_proof.assert_not_called()

    def test_permanent_sharing_is_rejected_after_a_bounded_read_only_wait(self):
        self.shared=100
        with self.assertRaisesRegex(ValueError,'SYSTEM_SECURITY_DATABASE_SHARED_OR_REPLICATED'):self.invoke()
        self.assertLessEqual(len(self.commands),128);self.assertLessEqual(self.elapsed-100,20)
        self.assertIs(self.module.command,self.original)

    def test_late_success_backwards_and_nonfinite_clock_never_qualify(self):
        def late():self.elapsed=120.0;return {'major':16}
        self.module.database_runtime_proof.side_effect=late
        with self.assertRaisesRegex(ValueError,'START_NOT_READY'):self.invoke()
        self.assertIs(self.module.command,self.original)
        for sequence in ([100.0,99.0],[100.0,float('nan')]):
            with patch.object(transaction.time,'monotonic',side_effect=sequence),\
                 patch.object(transaction,'Path',return_value=SimpleNamespace(read_text=lambda:self.identity['boot'])),\
                 self.assertRaisesRegex(ValueError,'CLOCK_CHANGED'):
                transaction.wait_original_backend_start(self.module,self.before,self.identity)
            self.assertIs(self.module.command,self.original)

    def test_real_product_query_failure_is_preserved_and_command_always_restored(self):
        original=ValueError('SYSTEM_SECURITY_DATABASE_CLIENT_UNCONFIRMED')
        self.module.database_runtime_proof.side_effect=original
        with self.assertRaises(ValueError)as caught:self.invoke()
        self.assertIs(caught.exception,original);self.assertIs(self.module.command,self.original)


class OriginalBackendBootOrderingTests(unittest.TestCase):
    def test_test_ordering_is_prepared_before_original_policy_capture(self):
        body=Path(lab.__file__).read_text()
        guest=next(node for node in ast.parse(body).body if isinstance(node,ast.FunctionDef)and node.name=='guest')
        text='\n'.join(body.splitlines()[guest.lineno-1:guest.end_lineno])
        installed=text.index('root = install(scope)');ordered=text.index('prepare_reboot_backend_order()')
        reloaded=text.index("run(['systemctl', 'daemon-reload'], 20)");captured=text.index('before = tx.prepare(module, identity)')
        self.assertLess(installed,ordered);self.assertLess(ordered,reloaded);self.assertLess(reloaded,captured)
        self.assertEqual(text.count('prepare_reboot_backend_order()'),1)
        original=Path(lab.__file__).with_name('controller-runtime-transaction.py').read_text()
        self.assertIn('deadline=started+20;queries=0;',original)


@unittest.skipUnless(sys.platform=='linux' and getattr(os,'geteuid',lambda:1)()==0,'requires root private systemd ordering fixtures')
class OriginalBackendBootOrderingFilesystemTests(unittest.TestCase):
    def fixture(self):
        stack=ExitStack();root=Path(stack.enter_context(tempfile.TemporaryDirectory(prefix='backend-boot-order-',dir='/var/lib')))
        root.chmod(0o700);folder=root/'runtime-lab.service.d';original=Path
        def mapped(value):return folder if str(value)=='/etc/systemd/system/runtime-lab.service.d'else original(value)
        stack.enter_context(patch.object(lab,'Path',side_effect=mapped))
        return stack,root,folder

    def test_exact_ordering_file_permissions_and_no_backend_actions(self):
        stack,root,folder=self.fixture()
        with stack,patch.object(lab,'run',side_effect=AssertionError('filesystem preparation cannot run services')):
            result=lab.prepare_reboot_backend_order();path=folder/'20-after-original-backend.conf'
            self.assertEqual(path.read_bytes(),b'[Unit]\nAfter=incudal-backend.service\n')
            self.assertEqual(stat.S_IMODE(folder.stat().st_mode),0o755);self.assertEqual(stat.S_IMODE(path.stat().st_mode),0o644)
            self.assertEqual(result,{'testUnitOnly':True,'existingBackendStartOrdered':True,'backendServiceActions':0})

    def test_existing_or_linked_test_ordering_is_not_overwritten(self):
        for kind in ('existing','link'):
            stack,root,folder=self.fixture()
            with stack:
                other=root/'other';other.mkdir(mode=0o700);marker=other/'marker';marker.write_bytes(b'original preserved')
                if kind=='link':folder.symlink_to(other,target_is_directory=True)
                else:folder.mkdir(mode=0o700);(folder/'marker').write_bytes(b'original test policy')
                with self.assertRaisesRegex(ValueError,'LAB_BACKEND_ORDER_ALREADY_EXISTS'):lab.prepare_reboot_backend_order()
                self.assertEqual(marker.read_bytes(),b'original preserved')
                if kind=='existing':self.assertEqual((folder/'marker').read_bytes(),b'original test policy')

    def test_writable_parent_is_rejected_before_any_ordering_write(self):
        stack,root,folder=self.fixture()
        with stack:
            root.chmod(0o777)
            try:
                with self.assertRaisesRegex(ValueError,'LAB_BACKEND_ORDER_PARENT_UNTRUSTED'):lab.prepare_reboot_backend_order()
                self.assertFalse(folder.exists())
            finally:root.chmod(0o700)

    def test_foreign_parent_owner_is_rejected_before_any_ordering_write(self):
        stack,root,folder=self.fixture()
        with stack:
            os.chown(root,65534,65534)
            try:
                with self.assertRaisesRegex(ValueError,'LAB_BACKEND_ORDER_PARENT_UNTRUSTED'):lab.prepare_reboot_backend_order()
                self.assertFalse(folder.exists())
            finally:os.chown(root,0,0)


class OriginalBackendWaitDiagnosticTests(unittest.TestCase):
    def setUp(self):
        self.reason='ORIGINAL_BACKEND_START_NOT_READY'
        self.state={'MainPID':'42','ActiveState':'active','Result':'success'}

    def test_fixed_state_query_count_and_elapsed_are_reported(self):
        value=lab.backend_wait_state_reason(self.reason,self.state,7,100.0,120.234,False)
        self.assertEqual(value,self.reason+'_ASACTIVE_PID42_Q7_MS20234_SH0')
        self.assertLessEqual(len(value),199)

    def test_hostile_states_counts_clocks_and_private_fields_are_not_exported(self):
        cases=[({**self.state,'password':'PRIVATE_MARKER'},7,100,120,False),
               ({**self.state,'MainPID':'PRIVATE_MARKER'},7,100,120,False),
               ({**self.state,'ActiveState':['active']},7,100,120,False),
               (self.state,True,100,120,False),(self.state,129,100,120,False),
               (self.state,7,100,float('nan'),False),(self.state,7,100,99,False),
               (self.state,7,100,161,False),(self.state,7,100,120,'PRIVATE_MARKER')]
        for args in cases:
            with self.subTest(args=args):self.assertEqual(lab.backend_wait_state_reason(self.reason,*args),self.reason)

    def test_actual_original_wait_trace_preserves_the_error_and_only_adds_fixed_diagnostics(self):
        fixture=OriginalBackendReadinessTests('test_original_startup_and_transient_shared_connection_are_observed_without_service_actions')
        fixture.setUp();fixture.pending=200
        source={transaction.__file__:{'label':'T'}}
        with patch.dict(lab.FAILURE_SOURCES,source):
            try:fixture.invoke()
            except ValueError as error:
                self.assertEqual(error.args,(self.reason,));value=lab.failure_reason(error)
            else:self.fail('original deadline must reject')
        self.assertIs(fixture.module.command,fixture.original)
        self.assertRegex(value,'^ORIGINAL_BACKEND_START_NOT_READY_ASACTIVATING_PID0_Q[0-9]+_MS20000_SH0$')

    def test_unregistered_or_unrelated_trace_never_exports_fields(self):
        fixture=OriginalBackendReadinessTests('test_original_startup_and_transient_shared_connection_are_observed_without_service_actions')
        fixture.setUp();fixture.pending=200
        with patch.dict(lab.FAILURE_SOURCES,{},clear=True):
            try:fixture.invoke()
            except ValueError as error:self.assertEqual(lab.failure_reason(error),self.reason)
            else:self.fail('original deadline must reject')
        self.assertEqual(lab.failure_reason(ValueError(self.reason)),self.reason)

    def test_failed_unit_reports_only_its_fixed_result_without_additional_queries(self):
        reason='ORIGINAL_BACKEND_START_FAILED'
        for result in ('exit-code','signal','start-limit-hit'):
            state={'MainPID':'0','ActiveState':'failed','Result':result}
            value=lab.backend_wait_state_reason(reason,state,1,100.0,100.25,False)
            self.assertEqual(value,reason+'_ASFAILED_R'+result.upper().replace('-','_')+'_PID0_Q1_MS250_SH0')
        for state in ({**self.state,'Result':'PRIVATE_RESULT'},
                      {**self.state,'ActiveState':'PRIVATE_STATE'},
                      {**self.state,'Result':'start-limit-hit','secret':'PRIVATE_MARKER'}):
            self.assertEqual(lab.backend_wait_state_reason(reason,state,1,100,100.25,False),reason)

    def test_actual_original_failed_unit_retains_refusal_and_exports_bound_state_only(self):
        fixture=OriginalBackendReadinessTests('test_original_startup_and_transient_shared_connection_are_observed_without_service_actions')
        fixture.setUp()
        def failed_command(args,timeout):
            fixture.commands.append((list(args),timeout))
            return 'MainPID=0\nActiveState=failed\nResult=start-limit-hit\n'
        fixture.original=failed_command;fixture.module.command=failed_command
        try:
            with patch.dict(lab.FAILURE_SOURCES,{transaction.__file__:{'label':'T'}}):
                try:fixture.invoke()
                except ValueError as error:
                    self.assertEqual(error.args,('ORIGINAL_BACKEND_START_FAILED',))
                    value=lab.failure_reason(error)
                else:self.fail('original failed unit must reject')
            self.assertRegex(value,r'^ORIGINAL_BACKEND_START_FAILED_ASFAILED_RSTART_LIMIT_HIT_PID0_Q1_MS[0-9]+_SH0$')
            self.assertEqual(len(fixture.commands),1)
            self.assertEqual(fixture.commands[0][0],['systemctl','show','incudal-backend.service','--property=MainPID,ActiveState,Result'])
            self.assertIs(fixture.module.command,failed_command)
        finally:fixture.doCleanups()


class FaultCheckpointTests(unittest.TestCase):
    def setUp(self):
        self.enterContext(patch.object(transaction,'wait_original_backend_start',return_value={'readOnly':True,'serviceActions':0}))
        self.boot='00000000-0000-0000-0000-000000000002'
        self.before={'backend':{'app':'/opt/incudal'},'vendors':{'postgresql-client-16':'a'*64}}
        self.cut={'systemdPolicy':{'bootId':'00000000-0000-0000-0000-000000000001'},
                  'database':{'unit':'postgresql@16-main.service'}}
        self.journal=copy.deepcopy(self.cut)
        self.identity={'id':'b'*32,'boot':self.boot}
        self.killed=False
        self.events,self.saved,self.commands=[],[],[]
        self.restored=False
        self.client=SimpleNamespace(with_name=lambda name:self.retained,rename=Mock(),exists=lambda:self.restored)
        self.retained=SimpleNamespace(exists=lambda:False,rename=Mock())
        self.native={'pid':42,'start':'100'}
        self.active_execution={'pid':42,'active':'active','result':'success',
            'invocationId':'1'*32,'mainPID':42,'startedUsec':100}
        self.stopped_execution={'pid':0,'active':'failed','result':'signal',
            'invocationId':'1'*32,'mainPID':42,'startedUsec':100}
        self.launch={'state':'started','database':None,'native':{'pid':43,'start':'200'}}
        self.sql=Mock(return_value=dict(self.native))
        self.module=SimpleNamespace(verify_runtime_original_dumps=Mock(),
            verify_runtime_financial_integrity=Mock(),database_runtime_proof=self.sql,
            verify_runtime_database_configuration=Mock(),
            runtime_boot_database_execution=Mock(side_effect=lambda database,proof=None:
                dict(proof) if proof is not None else (dict(self.stopped_execution) if self.killed else dict(self.active_execution))),
            runtime_boot_database_native=Mock(return_value=dict(self.native)),
            runtime_payload_regular=Mock(return_value={'type':'file','sha256':'a'*64,'size':2048,'mode':0o755,'uid':0,'gid':0}),
            command=Mock(side_effect=self.command),recover_runtime_maintenance=Mock(side_effect=self.recover))

    def show_execution(self,execution):
        names={'pid':'MainPID','active':'ActiveState','result':'Result',
            'invocationId':'InvocationID','mainPID':'ExecMainPID','startedUsec':'ExecMainStartTimestampMonotonic'}
        return '\n'.join(names[key]+'='+str(value) for key,value in execution.items())

    def command(self,args,timeout):
        self.commands.append((args,timeout))
        if args[:2]==['systemctl','kill']:
            self.killed=True
            return ''
        if args[:3]==['systemctl','show','postgresql@16-main.service']:
            return self.show_execution(self.stopped_execution if self.killed else self.active_execution)
        raise AssertionError(args)

    def recover(self,path):
        self.journal['bootRecoveries']={self.boot:{'databaseServiceRecoveryLaunches':[self.launch],
            'databaseServiceRecovery':{'launchHash':'c'*64},'dumpPending':False,'psqlBootRecovery':{'confirmation':{}}}}
        self.journal['psqlRepairs']={self.boot:{'state':'published','binding':'d'*64}}
        self.restored=True
        self.module.database_runtime_proof()

    def save(self,path,value):
        self.saved.append((path.name,copy.deepcopy(value)))

    def invoke(self,saved=None,report=None):
        with (patch.object(transaction,'read',side_effect=lambda path:self.journal),
              patch.object(transaction,'Path',return_value=self.client),
              patch.object(transaction,'lane',return_value=nullcontext())):
            return transaction.fault(self.module,self.before,self.cut,self.identity,saved or self.save,
                                     report=report or (lambda step,position:self.events.append((step,position))))

    def test_complete_fault_keeps_exact_command_deadline_and_method_restoration(self):
        result=self.invoke()
        self.assertEqual(result,(self.client,self.retained))
        self.assertEqual(len(self.commands),2)
        self.assertEqual(self.commands[0],(['systemctl','kill','--kill-whom=main','--signal=SIGKILL','postgresql@16-main.service'],8))
        self.assertEqual(self.commands[1][0],['systemctl','show','postgresql@16-main.service',
            '--property=MainPID,ActiveState,Result,InvocationID,ExecMainPID,ExecMainStartTimestampMonotonic'])
        self.assertTrue(0<self.commands[1][1]<=20)
        self.module.recover_runtime_maintenance.assert_called_once_with(transaction.JOURNAL)
        self.assertIs(self.module.database_runtime_proof,self.sql)
        self.assertEqual(self.events,[(step,position) for step in transaction.FAULT_STEPS for position in ('before','after')])
        self.assertIn('fault-pg-stop-observation.private.json',[name for name,_ in self.saved])
        self.assertTrue(all(set(value)=={'version','sequence','events'} for name,value in self.saved if name.startswith('fault-progress-')))

    def test_unqualified_backend_never_injects_a_fault_or_writes_a_recovery_receipt(self):
        original=ValueError('ORIGINAL_BACKEND_START_FAILED')
        with patch.object(transaction,'wait_original_backend_start',side_effect=original),self.assertRaises(ValueError)as caught:
            self.invoke()
        self.assertIs(caught.exception,original);self.assertEqual(self.commands,[]);self.assertEqual(self.saved,[])

    def test_kill_confirmation_keeps_original_twenty_seconds_and_quarter_second_poll(self):
        self.stopped_execution = dict(self.active_execution)
        clock = SimpleNamespace(monotonic=Mock(side_effect=[100.0, 100.0, 119.999, 120.0]), sleep=Mock())
        with patch.object(transaction, 'time', clock), self.assertRaisesRegex(ValueError, '^PG_FAULT_UNCONFIRMED$'):
            self.invoke()
        self.assertEqual(clock.monotonic.call_count, 4)
        self.assertEqual([call.args for call in clock.sleep.call_args_list], [(0.25,), (120.0 - 119.999,)])
        self.assertEqual(self.commands[0], (['systemctl', 'kill', '--kill-whom=main', '--signal=SIGKILL',
                                             'postgresql@16-main.service'], 8))
        self.assertEqual([args for args, _ in self.commands[1:]], [
            ['systemctl', 'show', 'postgresql@16-main.service',
             '--property=MainPID,ActiveState,Result,InvocationID,ExecMainPID,ExecMainStartTimestampMonotonic']] * 2)
        self.assertEqual([timeout for _, timeout in self.commands[1:]], [20.0, 120.0 - 119.999])
        self.assertEqual(self.module.runtime_boot_database_execution.call_count, 2)
        self.client.rename.assert_not_called()
        self.module.recover_runtime_maintenance.assert_not_called()
        self.assertEqual(self.events[-1], ('kill', 'before'))

    def test_original_keyerror_at_each_checked_stage_is_not_replaced(self):
        for step, function in [('dumps','verify_runtime_original_dumps'),
                               ('configuration','database_runtime_proof'),
                               ('native','runtime_boot_database_native'),('kill','command'),
                               ('recover','recover_runtime_maintenance')]:
            self.setUp()
            error=KeyError('fileHashes')
            getattr(self.module,function).side_effect=error
            with self.subTest(step=step):
                with self.assertRaises(KeyError) as caught:self.invoke()
                self.assertIs(caught.exception,error)
                self.assertEqual(self.events[-1],(step,'before'))
                self.assertIs(self.module.database_runtime_proof,self.sql)

    def test_failed_progress_writer_and_serial_do_not_change_existing_fault(self):
        def saved(path,value):
            if path.name.startswith('fault-progress-') or path.name=='fault-pg-stop-observation.private.json':
                raise OSError('PRIVATE_PROGRESS_ERROR')
            self.save(path,value)
        result=self.invoke(saved=saved,report=Mock(side_effect=OSError('PRIVATE_SERIAL_ERROR')))
        self.assertEqual(result,(self.client,self.retained))
        self.assertEqual(len(self.commands),2)
        self.assertEqual([name for name,value in self.saved],['backend-readiness.private.json','injected-client.json'])

    def test_missing_actual_recovery_row_remains_keyerror_with_last_fixed_checkpoint(self):
        def no_receipt(path):self.restored=True
        self.module.recover_runtime_maintenance.side_effect=no_receipt
        with self.assertRaises(KeyError) as caught:self.invoke()
        self.assertEqual(caught.exception.args,('bootRecoveries',))
        self.assertEqual(self.events[-1],('recovery-receipt','before'))
        self.assertIs(self.module.database_runtime_proof,self.sql)

    def test_product_client_refusal_is_not_hidden_by_fixture_repair(self):
        error=ValueError('SYSTEM_SECURITY_DATABASE_CLIENT_UNCONFIRMED')
        self.module.recover_runtime_maintenance.side_effect=error
        with self.assertRaises(ValueError)as caught:self.invoke()
        self.assertIs(caught.exception,error)
        self.assertFalse(self.restored);self.retained.rename.assert_not_called()
        self.assertEqual(self.events[-1],('recover','before'))
        self.assertIs(self.module.database_runtime_proof,self.sql)

    def test_restore_client_only_verifies_product_published_bytes(self):
        proof=self.module.runtime_payload_regular.return_value
        self.restored=True
        record={'path':str(self.retained),'client':proof,'automaticPsqlRepair':True}
        with patch.object(transaction,'read',return_value=record):
            transaction.restore_client(self.module,self.before,self.client,self.retained)
        self.retained.rename.assert_not_called();self.client.rename.assert_not_called()


class DiagnosticFailurePreservationTests(unittest.TestCase):
    def test_native_classification_write_or_chmod_failure_preserves_original_exception(self):
        for failure in ('classification', 'write', 'chmod'):
            with self.subTest(failure=failure):
                error = KeyError('fileHashes')
                process = SimpleNamespace(poll=Mock(return_value=7), wait=Mock(return_value=7), returncode=7)
                native_subprocess = SimpleNamespace(Popen=Mock(return_value=process))
                original_popen = native_subprocess.Popen
                calls = []

                def command(args, timeout=90, *, preserve_whitespace=False):
                    calls.append((args, timeout, preserve_whitespace))
                    child = native_subprocess.Popen(args)
                    child.native_query_diagnostic = {'stdoutBytes': 0, 'stderrBytes': 0, 'exit': 7}
                    if failure == 'classification':
                        child.native_query_diagnostic['stdoutBytes'] = object()
                    raise error

                module = SimpleNamespace(command=command, subprocess=native_subprocess)
                lab.capture_native_query_diagnostics(module, Path('/private/test-only'))
                with (patch.object(lab, 'save', side_effect=OSError('PRIVATE_WRITE') if failure == 'write' else None),
                      patch.object(Path, 'chmod', side_effect=OSError('PRIVATE_MODE')),
                      self.assertRaises(KeyError) as caught):
                    module.command(['test-only-query'], 8, preserve_whitespace=True)
                self.assertIs(caught.exception, error)
                self.assertEqual(calls, [(['test-only-query'], 8, True)])
                self.assertIs(native_subprocess.Popen, original_popen)

    def test_cut_trace_and_receipt_failures_preserve_original_exception(self):
        error = KeyError('fileHashes')
        tx = SimpleNamespace(read=Mock(return_value={'root': '/opt/incudal'}),
                             install_cut=Mock(side_effect=error))
        spec = SimpleNamespace(loader=SimpleNamespace(exec_module=Mock()))
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            (directory / 'scope.json').write_text('{}')
            with (patch.object(lab, 'GUEST', directory), patch.object(lab, 'guest_scope'),
                  patch.object(lab, 'register_failure_source'), patch.object(lab, 'runtime'),
                  patch.object(importlib.util, 'spec_from_file_location', return_value=spec),
                  patch.object(importlib.util, 'module_from_spec', return_value=tx),
                  patch.object(lab, 'capture_guest_failure', side_effect=OSError('PRIVATE_TRACE')),
                  patch.object(lab, 'save', side_effect=OSError('PRIVATE_WRITE')),
                  self.assertRaises(KeyError) as caught):
                lab.cut()
            self.assertIs(caught.exception, error)
            tx.install_cut.assert_called_once()


@unittest.skipUnless(sys.platform == 'linux', 'actual POSIX subprocess groups and native pread')
class NativeQueryDiagnosticsTests(unittest.TestCase):
    def invoke(self, source, timeout=3, preserve_whitespace=False):
        original_command, original_popen = inventory.command, inventory.subprocess.Popen
        try:
            with tempfile.TemporaryDirectory(prefix='native-query-diagnostics-') as temporary:
                directory = Path(temporary)
                directory.chmod(0o700)
                lab.capture_native_query_diagnostics(inventory, directory)
                error, result = None, None
                try:
                    result = inventory.command([sys.executable, '-c', source], timeout,
                                               preserve_whitespace=preserve_whitespace)
                except ValueError as caught:
                    error = caught
                self.assertIs(inventory.subprocess.Popen, original_popen)
                path = directory / 'native-query-failure.json'
                if error is None:
                    self.assertFalse(path.exists())
                    return result
                self.assertEqual(path.stat().st_mode & 0o777, 0o600)
                diagnostic = json.loads(path.read_bytes())
                self.assertLessEqual(len(__import__('base64').b64decode(diagnostic['stdoutPrefixBase64'])), 8192)
                self.assertLessEqual(len(__import__('base64').b64decode(diagnostic['stderrPrefixBase64'])), 8192)
                self.assertNotIn(source, lab.failure_reason(error))
                self.assertEqual(str(error), 'SYSTEM_SECURITY_PACKAGE_QUERY_FAILED')
                return diagnostic
        finally:
            inventory.command = original_command
            inventory.subprocess.Popen = original_popen

    def test_success_preserves_output_contract_without_failure_evidence(self):
        source = 'import sys; sys.stdout.write(" leading\\n"); sys.stderr.write("private diagnostic")'
        self.assertEqual(self.invoke(source), 'leading')
        self.assertEqual(self.invoke(source, preserve_whitespace=True), ' leading\n')

    def test_native_nonzero_exit_keeps_bounded_private_streams(self):
        diagnostic = self.invoke('import sys; sys.stdout.write("private output"); sys.stderr.write("private error"); sys.exit(7)')
        self.assertEqual(diagnostic['failureKind'], 'exit')
        self.assertEqual(diagnostic['exit'], 7)
        self.assertEqual((diagnostic['stdoutBytes'], diagnostic['stderrBytes']), (14, 13))

    def test_native_deadline_retains_the_original_budget_and_exit(self):
        diagnostic = self.invoke('import time; time.sleep(10)', timeout=0.05)
        self.assertEqual(diagnostic['failureKind'], 'timeout')
        self.assertEqual(diagnostic['windowSeconds'], 0.05)
        self.assertLess(diagnostic['exit'], 0)

    def test_native_output_limit_is_distinct_even_if_child_exits_zero(self):
        diagnostic = self.invoke('import sys; sys.stdout.write("x" * (2 * 1024 * 1024 + 1))')
        self.assertEqual(diagnostic['failureKind'], 'output_limit')
        self.assertGreater(diagnostic['stdoutBytes'] + diagnostic['stderrBytes'], 2 * 1024 * 1024)



# Reuse the registered lab suite for the source-bound automatic entry controls.
automatic_controls_spec = importlib.util.spec_from_file_location(
    'e03_automatic_controls', Path(__file__).with_name('test-automatic-worker-controls.py'))
automatic_controls = importlib.util.module_from_spec(automatic_controls_spec)
automatic_controls_spec.loader.exec_module(automatic_controls)
SourceBindingTests = automatic_controls.SourceBindingTests
ScopeControls = automatic_controls.ScopeControls
EntryAndObservationControls = automatic_controls.EntryAndObservationControls
NativeSchedulingControls = automatic_controls.NativeSchedulingControls


cleanup_controls_spec = importlib.util.spec_from_file_location(
    'e03_cleanup_controls', Path(__file__).with_name('test-cleanup-controls.py'))
cleanup_controls = importlib.util.module_from_spec(cleanup_controls_spec)
cleanup_controls_spec.loader.exec_module(cleanup_controls)
CleanupTests = cleanup_controls.CleanupTests

architecture_controls_spec = importlib.util.spec_from_file_location(
    'controller_architecture_controls', Path(__file__).with_name('test-controller-runtime-architecture.py'))
architecture_controls = importlib.util.module_from_spec(architecture_controls_spec)
architecture_controls_spec.loader.exec_module(architecture_controls)
ArmArchitectureControls = architecture_controls.ArmArchitectureControls

if __name__ == '__main__':
    unittest.main()
