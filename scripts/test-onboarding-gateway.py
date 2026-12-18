#!/usr/bin/env python3
import importlib.util
import ipaddress
import json
import pathlib
import tempfile
import io
import base64
import contextlib
import hashlib
import os
import sys
import types
import struct
import unittest
from unittest import mock

if os.name=='nt':
    sys.modules.setdefault('fcntl',types.SimpleNamespace(LOCK_SH=1,LOCK_EX=2,LOCK_NB=4,LOCK_UN=8,flock=lambda *_:None))

spec = importlib.util.spec_from_file_location("gateway", pathlib.Path(__file__).with_name("onboarding-gateway.py"))
gateway = importlib.util.module_from_spec(spec)
spec.loader.exec_module(gateway)


class PeerStatusTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory(prefix='incudal-peer-status-')
        self.addCleanup(directory.cleanup)
        self.state = pathlib.Path(directory.name)
        patch = mock.patch.object(gateway, 'STATE', self.state)
        patch.start(); self.addCleanup(patch.stop)
        self.job = '11111111-1111-4111-8111-111111111111'
        (self.state / (self.job + '.json')).write_text(json.dumps({'managementIp':'10.253.240.3','nodePublicKey':'new-peer'}))
        self.control = ipaddress.ip_interface('10.253.240.1/24')
        self.endpoint = '8.8.4.4:40000'
        self.allowed = '10.253.240.3/32'
        patch = mock.patch.object(gateway, 'run', side_effect=self.run_command)
        self.runner = patch.start(); self.addCleanup(patch.stop)

    def run_command(self, *args):
        self.assertEqual(args[:3], ('wg','show','incudal-mgmt'))
        return {'endpoints':'new-peer\t'+self.endpoint+'\nforeign-peer\t1.1.1.1:40000',
                'latest-handshakes':'new-peer\t1000', 'allowed-ips':'new-peer\t'+self.allowed}[args[-1]]

    def test_public_endpoint_reports_original_port_and_registered_identity(self):
        with mock.patch.object(gateway.time, 'time', return_value=1100):
            self.assertEqual(gateway.peer_status(self.control), [{'nodeId':self.job,'managementIp':'10.253.240.3','publicIp':'8.8.4.4','lastHandshakeAt':1000,'listenPort':40000}])
        self.assertFalse(any(call.args[-1]=='dump' for call in self.runner.call_args_list))

    def test_missing_or_invalid_endpoint_never_guesses_port(self):
        for endpoint in ['(none)','8.8.4.4:0','8.8.4.4:65536','8.8.4.4:invalid','10.0.0.1:40000','127.0.0.1:22','[::1]:40000']:
            with self.subTest(endpoint=endpoint):
                self.endpoint=endpoint
                peer=gateway.peer_status(self.control)[0]
                self.assertIsNone(peer['publicIp']); self.assertIsNone(peer['listenPort'])

    def test_foreign_route_never_reports_endpoint(self):
        self.allowed='10.253.240.99/32'
        self.assertEqual(gateway.peer_status(self.control), [])


class RegisteredSshScanTests(unittest.TestCase):
    def line(self, algorithm, payload):
        return b'10.253.240.2 ' + algorithm.encode() + b' ' + base64.b64encode(payload) + b'\n'

    def pin(self, payload):
        return 'SHA256:' + base64.b64encode(hashlib.sha256(payload).digest()).decode().rstrip('=')

    def test_stops_after_the_exact_original_key_without_parallel_algorithm_probes(self):
        original = self.line('ssh-ed25519', b'original-host-key')
        with mock.patch.object(gateway.subprocess, 'run', return_value=types.SimpleNamespace(stdout=original)) as execute:
            known = gateway.scan_registered_host(ipaddress.ip_address('10.253.240.2'), 22, self.pin(b'original-host-key'))
        self.assertEqual(known, [original.decode().strip()])
        self.assertEqual(execute.call_count, 1)
        self.assertEqual(execute.call_args.args[0][-2:], ['ed25519', '10.253.240.2'])
        self.assertLessEqual(execute.call_args.kwargs['timeout'], 6)

    def test_can_find_original_rsa_identity_without_accepting_an_unrelated_ed25519_key(self):
        reports = [self.line('ssh-ed25519', b'other-algorithm'), self.line('ssh-rsa', b'original-rsa')]
        with mock.patch.object(gateway.subprocess, 'run', side_effect=[types.SimpleNamespace(stdout=r) for r in reports]) as execute:
            known = gateway.scan_registered_host('10.253.240.2', 2222, self.pin(b'original-rsa'))
        self.assertEqual(known, [reports[1].decode().strip()]); self.assertEqual(execute.call_count, 2)

    def test_partial_nonmatching_reply_is_unconfirmed_and_never_grants_remote_authority(self):
        replies = [b'', self.line('ssh-rsa', b'other-algorithm'), b'']
        with mock.patch.object(gateway.subprocess, 'run', side_effect=[types.SimpleNamespace(stdout=r) for r in replies]) as execute:
            with self.assertRaises(gateway.GatewayOperationError) as caught:
                gateway.scan_registered_host('10.253.240.2', 22, self.pin(b'original-ed25519'))
        self.assertEqual(caught.exception.code, 'GATEWAY_DNS_HOST_IDENTITY_UNCONFIRMED')
        self.assertEqual(execute.call_count, 3)
        self.assertTrue(all(call.args[0][0] == 'ssh-keyscan' for call in execute.call_args_list))

    def test_complete_changed_identity_is_refused_without_any_ssh_command(self):
        reports = [self.line(a, ('changed-' + a).encode()) for a in ['ssh-ed25519', 'ssh-rsa', 'ecdsa-sha2-nistp256']]
        with mock.patch.object(gateway.subprocess, 'run', side_effect=[types.SimpleNamespace(stdout=r) for r in reports]) as execute:
            with self.assertRaises(gateway.GatewayOperationError) as caught:
                gateway.scan_registered_host('10.253.240.2', 22, self.pin(b'original-key'))
        self.assertEqual(caught.exception.code, 'GATEWAY_DNS_HOST_IDENTITY_CHANGED')
        self.assertEqual(execute.call_count, 3)
        self.assertTrue(all(call.args[0][0] == 'ssh-keyscan' for call in execute.call_args_list))

    def test_duplicate_exact_key_is_safe_and_malformed_reply_cannot_replace_it(self):
        line = self.line('ssh-ed25519', b'original-key')
        known = gateway.verified_host_scan(types.SimpleNamespace(stdout=line + line + b'10.253.240.2 ssh-rsa %invalid%\n'), self.pin(b'original-key'))
        self.assertEqual(known, [line.decode().strip()])
        with self.assertRaises(gateway.GatewayOperationError) as caught:
            gateway.verified_host_scan(types.SimpleNamespace(stdout=b'10.253.240.2 ssh-rsa %invalid%\n'), self.pin(b'original-key'))
        self.assertEqual(caught.exception.code, 'GATEWAY_DNS_HOST_IDENTITY_UNCONFIRMED')

    def test_missing_and_timed_out_scans_remain_bounded_retryable_failures(self):
        for timeout in [False, True]:
            with self.subTest(timeout=timeout), mock.patch.object(gateway.subprocess, 'run',
                    side_effect=gateway.subprocess.TimeoutExpired('ssh-keyscan', 6) if timeout else None,
                    return_value=types.SimpleNamespace(stdout=b'')) as execute:
                with self.assertRaises(gateway.GatewayOperationError) as caught:
                    gateway.scan_registered_host('10.253.240.2', 22, self.pin(b'original-key'))
            self.assertEqual(caught.exception.code, 'SSH_COMMAND_TIMEOUT' if timeout else 'GATEWAY_DNS_HOST_UNREACHABLE')
            self.assertEqual(execute.call_count, 3)


class MaintenanceCapabilityTests(unittest.TestCase):
    def test_complete_protected_pair_advertises_full_source_hashes(self):
        sources = {'host-security-maintenance.py': b'# apparmor module\n',
                   'host-kernel-maintenance.py': b'# kernel module\n' + b'x' * 105000 + b'\n# final byte\n'}
        def read(path, limit, complete=False):
            self.assertEqual(path.parent, gateway.DNS_TOOLS)
            self.assertEqual(limit, gateway.MAINTENANCE_MODULE_LIMITS[path.name])
            self.assertTrue(complete)
            return sources[path.name]
        with mock.patch.object(gateway, 'read_protected_state', side_effect=read) as reader:
            self.assertEqual(gateway.maintenance_capability(), {'maintenanceProtocolVersion': 2,
                'maintenanceModuleHashes': {name: hashlib.sha256(raw).hexdigest() for name, raw in sources.items()}})
            self.assertEqual(reader.call_count, 2)

    def test_missing_unsafe_partial_or_empty_pair_never_advertises_support(self):
        for position in [0, 1]:
            for failure in [FileNotFoundError(), PermissionError(), ValueError('unsafe descriptor')]:
                reads = [b'# first module\n', b'# second module\n']; reads[position] = failure
                with self.subTest(position=position, failure=type(failure).__name__), \
                     mock.patch.object(gateway, 'read_protected_state', side_effect=reads):
                    self.assertEqual(gateway.maintenance_capability(), {})
            reads = [b'# first module\n', b'# second module\n']; reads[position] = b''
            with mock.patch.object(gateway, 'read_protected_state', side_effect=reads):
                self.assertEqual(gateway.maintenance_capability(), {})

    def test_unsafe_open_descriptor_cannot_create_capability(self):
        safe = types.SimpleNamespace(st_uid=0, st_mode=0o100644, st_nlink=1, st_size=4)
        for delta in [{'st_uid': 1000}, {'st_mode': 0o100666}, {'st_nlink': 2}, {'st_mode': 0o010644}, {'st_size': 131073}]:
            changed = types.SimpleNamespace(**{**vars(safe), **delta})
            with self.subTest(delta=delta), mock.patch.object(pathlib.Path, 'lstat', return_value=safe), \
                 mock.patch.object(gateway.os, 'open', return_value=19), mock.patch.object(gateway.os, 'fstat', return_value=changed), \
                 mock.patch.object(gateway.os, 'close'), mock.patch.object(gateway.os, 'read') as read, \
                 mock.patch.object(gateway.os, 'O_NOFOLLOW', 0, create=True), mock.patch.object(gateway.os, 'O_NONBLOCK', 0, create=True):
                self.assertEqual(gateway.maintenance_capability(), {})
                read.assert_not_called()

    def test_full_descriptor_read_never_hashes_a_short_fragment(self):
        safe = types.SimpleNamespace(st_uid=0, st_mode=0o100644, st_nlink=1, st_size=9)
        for chunks, expected in [([b'first', b'last', b'', b'first', b'last', b''], {
                'maintenanceProtocolVersion': 2, 'maintenanceModuleHashes': {
                    name: hashlib.sha256(b'firstlast').hexdigest() for name in gateway.MAINTENANCE_MODULE_LIMITS}}),
                ([b'first', b''], {})]:
            with mock.patch.object(pathlib.Path, 'lstat', return_value=safe), \
                 mock.patch.object(gateway.os, 'open', return_value=19), mock.patch.object(gateway.os, 'fstat', return_value=safe), \
                 mock.patch.object(gateway.os, 'close'), mock.patch.object(gateway.os, 'read', side_effect=chunks), \
                 mock.patch.object(gateway.os, 'O_NOFOLLOW', 0, create=True), mock.patch.object(gateway.os, 'O_NONBLOCK', 0, create=True):
                self.assertEqual(gateway.maintenance_capability(), expected)

    def test_missing_pair_preserves_actual_legacy_status_and_identity(self):
        info = types.SimpleNamespace(st_uid=0, st_mode=0o40700, st_nlink=1, st_size=0)
        lock_info = types.SimpleNamespace(st_uid=0, st_mode=0o100600, st_nlink=1, st_size=0)
        lock = mock.MagicMock(); lock.__enter__.return_value = lock; lock.fileno.return_value = 19
        public = 'ssh-ed25519 ' + base64.b64encode(b'public-fixture').decode()
        def run(*args):
            if args[0] == 'ip': return json.dumps([{'addr_info': [{'family': 'inet', 'local': '10.253.240.1', 'prefixlen': 20}]}])
            self.assertEqual(args, ('wg', 'show', gateway.INTERFACE, 'public-key'))
            return base64.b64encode(bytes([8]) * 32).decode()
        for failure in [FileNotFoundError(), ValueError('unsafe module')]:
            output = io.StringIO()
            with mock.patch.dict(gateway.os.environ, {'SSH_ORIGINAL_COMMAND': 'status'}), \
                 mock.patch.object(pathlib.Path, 'mkdir'), mock.patch.object(pathlib.Path, 'lstat', return_value=info), \
                 mock.patch.object(pathlib.Path, 'read_text', return_value=public), mock.patch.object(gateway.os, 'open', return_value=19), \
                 mock.patch.object(gateway.os, 'fdopen', return_value=lock), mock.patch.object(gateway.os, 'fstat', return_value=lock_info), \
                 mock.patch.object(gateway.fcntl, 'flock'), mock.patch.object(gateway, 'run', side_effect=run), \
                 mock.patch.object(gateway, 'read_protected_state', side_effect=failure), mock.patch.object(gateway.sys, 'stdout', output), \
                 mock.patch.object(gateway.os, 'O_NOFOLLOW', 0, create=True), mock.patch.object(gateway.os, 'O_NONBLOCK', 0, create=True):
                gateway.main()
            result = json.loads(output.getvalue())
            self.assertEqual(result['dnsProtocolVersion'], 2)
            self.assertEqual(result['controlIp'], '10.253.240.1')
            self.assertEqual(result['network'], '10.253.240.0/20')
            self.assertEqual(result['managementSshPublicKey'], public)
            self.assertNotIn('maintenanceProtocolVersion', result)
            self.assertNotIn('maintenanceModuleHashes', result)

    def test_maintenance_execution_completes_fragmented_kernel_or_refuses_before_probe(self):
        job = '00000000-0000-4000-8000-000000000001'
        peer = base64.b64encode(bytes([2]) * 32).decode()
        request = {'managementIp': '10.253.240.3', 'sshPort': 22,
                   'sshFingerprint': 'SHA256:' + 'a' * 43, 'nodePublicKey': peer,
                   'operation': {'action': 'inspect', 'nodeId': job, 'requestId': job,
                                 'identityHash': 'a' * 64, 'bootId': job, 'prepareHash': '0' * 64,
                                 'recipe': 'alpine-kernel-patch-v1', 'architecture': 'x86_64',
                                 'expiresAt': 130000, 'customers': [], 'expectedPlanHash': None}}
        original_reader = gateway.read_protected_state
        safe = types.SimpleNamespace(st_uid=0, st_mode=0o100644, st_nlink=1, st_size=9)
        for chunks, complete in [([b'first', b'last', b''], True), ([b'first', b''], False)]:
            content = []
            def read(path, limit, complete=False):
                if path == gateway.STATE / (job + '.json'):
                    return json.dumps({'managementIp': request['managementIp'], 'nodePublicKey': peer}).encode()
                if path.name == 'host-security-maintenance.py':
                    self.assertTrue(complete)
                    return b'# fixed apparmor module\n'
                self.assertEqual(path, gateway.DNS_TOOLS / 'host-kernel-maintenance.py')
                self.assertEqual(limit, 128 * 1024)
                self.assertTrue(complete)
                raw = original_reader(path, limit, complete=complete)
                content.append(raw)
                return raw
            stdin = types.SimpleNamespace(stdin=types.SimpleNamespace(buffer=io.BytesIO(json.dumps(request).encode())))
            with self.subTest(complete=complete), mock.patch.object(gateway, 'sys', stdin), \
                 mock.patch.object(gateway.time, 'time', return_value=100), \
                 mock.patch.object(gateway, 'run', return_value=peer + '\t10.253.240.3/32'), \
                 mock.patch.object(gateway, 'read_protected_state', side_effect=read), \
                 mock.patch.object(pathlib.Path, 'lstat', return_value=safe), \
                 mock.patch.object(gateway.os, 'open', return_value=19), \
                 mock.patch.object(gateway.os, 'fstat', return_value=safe), \
                 mock.patch.object(gateway.os, 'read', side_effect=chunks), \
                 mock.patch.object(gateway.os, 'close'), \
                 mock.patch.object(gateway.os, 'O_NOFOLLOW', 0, create=True), \
                 mock.patch.object(gateway.os, 'O_NONBLOCK', 0, create=True), \
                 mock.patch.object(gateway.subprocess, 'run', side_effect=RuntimeError('fixture probe boundary')) as probe:
                if complete:
                    with self.assertRaisesRegex(RuntimeError, '^fixture probe boundary$'):
                        gateway.maintain_host(job, ipaddress.IPv4Interface('10.253.240.1/20'))
                    self.assertEqual(content, [b'firstlast'])
                    self.assertEqual(probe.call_count, 1)
                    self.assertEqual(probe.call_args.args[0][0], 'ssh-keyscan')
                else:
                    with self.assertRaisesRegex(ValueError, '^invalid recovery state$'):
                        gateway.maintain_host(job, ipaddress.IPv4Interface('10.253.240.1/20'))
                    self.assertEqual(content, [])
                    probe.assert_not_called()


    @contextlib.contextmanager
    def maintenance_error_reply(self, error):
        job = '00000000-0000-4000-8000-000000000001'
        peer = base64.b64encode(bytes([2]) * 32).decode()
        request = {'managementIp': '10.253.240.3', 'sshPort': 22,
                   'sshFingerprint': 'SHA256:' + 'a' * 43, 'nodePublicKey': peer,
                   'operation': {'action': 'inspect', 'nodeId': job, 'requestId': job,
                                 'identityHash': 'a' * 64, 'bootId': job, 'prepareHash': '0' * 64,
                                 'recipe': 'alpine-kernel-patch-v1', 'architecture': 'x86_64',
                                 'expiresAt': 130000, 'customers': [], 'expectedPlanHash': None}}
        def read(path, limit, complete=False):
            if path == gateway.STATE / (job + '.json'):
                return json.dumps({'managementIp': request['managementIp'], 'nodePublicKey': peer}).encode()
            self.assertTrue(complete)
            self.assertIn(path.name, gateway.MAINTENANCE_MODULE_LIMITS)
            return b'# fixed packaged module\n'
        def run(args, **kwargs):
            if args[0] == 'ssh-keyscan':
                return types.SimpleNamespace(returncode=0, stdout=b'fixture host scan', stderr=b'')
            self.assertEqual(args[0], 'ssh')
            self.assertIn('StrictHostKeyChecking=yes', args)
            self.assertEqual(args[-1], 'python3 -I -B -')
            self.assertEqual(kwargs['timeout'], 55)
            self.assertIn(b'kernel_scope', kwargs['input'])
            return types.SimpleNamespace(returncode=1, stdout=json.dumps({'error': error}).encode(), stderr=b'')
        with tempfile.TemporaryDirectory() as directory, \
             mock.patch.object(gateway.tempfile, 'TemporaryDirectory', return_value=contextlib.nullcontext(directory)), \
             mock.patch.object(gateway.sys, 'stdin', types.SimpleNamespace(buffer=io.BytesIO(json.dumps(request).encode()))), \
             mock.patch.object(gateway.time, 'time', return_value=100), \
             mock.patch.object(gateway, 'run', return_value=peer + '\t10.253.240.3/32'), \
             mock.patch.object(gateway, 'read_protected_state', side_effect=read), \
             mock.patch.object(gateway, 'verified_host_scan', return_value=['fixture known host']), \
             mock.patch.object(gateway.subprocess, 'run', side_effect=run) as execute:
            yield lambda: gateway.maintain_host(job, ipaddress.IPv4Interface('10.253.240.1/20')), execute

    def test_authenticated_kernel_backup_and_boot_failures_retain_specific_fixed_codes(self):
        for reason in ['HARDENING_KERNEL_BACKUP_CHANGED', 'HARDENING_KERNEL_BOOT_FILES_CHANGED',
                       'HARDENING_KERNEL_COPY_CHANGED', 'HARDENING_KERNEL_PACKAGE_INVENTORY_UNKNOWN']:
            with self.subTest(reason=reason), self.maintenance_error_reply(reason) as (call, execute):
                with self.assertRaises(gateway.GatewayOperationError) as caught:
                    call()
                self.assertEqual(caught.exception.code, reason)
                self.assertEqual(execute.call_count, 2)

    def test_unknown_or_raw_diagnostics_never_leave_the_maintenance_gateway(self):
        for reason in ['HARDENING_NOT_REVIEWED', 'HARDENING_KERNEL_BACKUP_CHANGED\nuntrusted suffix',
                       'untrusted diagnostic', None, False, ['HARDENING_KERNEL_BACKUP_CHANGED']]:
            with self.subTest(reason=reason), self.maintenance_error_reply(reason) as (call, execute):
                with self.assertRaises(gateway.GatewayOperationError) as caught:
                    call()
                self.assertEqual(caught.exception.code, 'HARDENING_REMOTE_RESULT_UNKNOWN')
                self.assertEqual(execute.call_count, 2)


class RecoveryRouteTests(unittest.TestCase):
    """Exercise the real restricted operation; OS boundaries are adapters here."""
    def setUp(self):
        self.job = '11111111-1111-4111-8111-111111111111'
        self.key = base64.b64encode(bytes([7])*32).decode()
        self.public = base64.b64encode(bytes([8])*32).decode()
        self.control = ipaddress.ip_interface('10.253.240.1/20')
        self.block = '# incudal-onboarding '+self.job+'\n[Peer]\nPublicKey = '+self.key+'\nAllowedIPs = 10.253.240.2/32\n'
        self.config = ('[Interface]\nAddress = 10.253.240.1/20\n\n'+self.block).encode()
        self.reservation = json.dumps({'nodePublicKey':self.key,'managementIp':'10.253.240.2'}).encode()
        self.live = {}; self.commands = []; self.now = 1000; self.reads = 0
        def read(path, limit):
            self.reads += 1
            return self.config if path == gateway.CONFIG else self.reservation
        def run(*args):
            self.commands.append(args)
            if args[-1] == 'public-key': return self.public
            if args[-1] == 'allowed-ips': return '\n'.join(key+'\t'+value for key,value in self.live.items())
            self.assertEqual(args,('wg','set',gateway.INTERFACE,'peer',self.key,'allowed-ips','10.253.240.2/32'))
            self.live[self.key] = '10.253.240.2/32'
            return ''
        self.reader = mock.patch.object(gateway,'read_protected_state',side_effect=read).start()
        self.runner = mock.patch.object(gateway,'run',side_effect=run).start()
        mock.patch.object(gateway.time,'time',side_effect=lambda:self.now).start()
        self.addCleanup(mock.patch.stopall)

    def request(self, **changes):
        return {'nodePublicKey':self.key,'managementIp':'10.253.240.2','gatewayPublicKey':self.public,
                'configHash':hashlib.sha256(self.config).hexdigest(),'expiresAt':1025000,**changes}

    def restore(self, request=None):
        with mock.patch.object(gateway.sys,'stdin',type('Input',(),{'buffer':io.BytesIO(json.dumps(request or self.request()).encode())})()):
            return gateway.restore_saved_peer(self.job,self.control,self.public)

    def writes(self): return [call for call in self.commands if call[1] == 'set']

    def test_missing_runtime_route_and_lost_receipt_are_idempotent(self):
        original = self.config, self.reservation
        self.assertTrue(self.restore()['runtimeRouteRestored'])
        self.assertTrue(self.restore()['runtimeRouteRestored'])
        self.assertEqual(len(self.writes()),1)
        self.assertEqual((self.config,self.reservation),original)

    def test_recovery_state_reports_missing_and_live_without_writing(self):
        with mock.patch.object(pathlib.Path,'glob',return_value=[gateway.STATE/(self.job+'.json')]):
            missing=gateway.read_recovery_state(self.control)
            self.assertFalse(missing['peers'][0]['enabled'])
            self.live[self.key]='10.253.240.2/32'
            present=gateway.read_recovery_state(self.control)
            self.assertTrue(present['peers'][0]['enabled'])
            self.assertNotEqual(missing['runtimeHash'],present['runtimeHash'])
            self.assertEqual(missing['configHash'],present['configHash'])
            self.assertEqual(self.writes(),[])

    def test_recovery_state_rejects_foreign_changed_or_duplicate_live_routes(self):
        with mock.patch.object(pathlib.Path,'glob',return_value=[gateway.STATE/(self.job+'.json')]):
            for live in [{'unknown':'10.253.240.3/32'},{self.key:'10.253.240.3/32'},
                         {self.key:'10.253.240.2/32,fd00::1/128'}]:
                self.live=live
                with self.assertRaises(gateway.GatewayOperationError):gateway.read_recovery_state(self.control)
            with mock.patch.object(gateway,'run',return_value=(self.key+'\t10.253.240.2/32\n')*2):
                with self.assertRaisesRegex(ValueError,'duplicate live peer'):gateway.read_recovery_state(self.control)
            self.assertEqual(self.writes(),[])

    def test_recovery_state_rejects_conflicting_reservations(self):
        with mock.patch.object(pathlib.Path,'glob',return_value=[gateway.STATE/(self.job+'.json')]):
            for address in ['10.253.240.0','10.253.240.1','10.253.255.255','192.0.2.1']:
                self.reservation=json.dumps({'managementIp':address,'nodePublicKey':self.key}).encode()
                with self.assertRaises(gateway.GatewayOperationError):gateway.read_recovery_state(self.control)
            self.reservation=json.dumps({'managementIp':'10.253.240.2','nodePublicKey':self.key,'extra':1}).encode()
            with self.assertRaisesRegex(ValueError,'invalid reservation'):gateway.read_recovery_state(self.control)

    def test_changed_or_expired_requests_do_not_write(self):
        for changes in [{'configHash':'a'*64},{'gatewayPublicKey':'b'*44},{'nodePublicKey':'b'*44},
                        {'managementIp':'10.253.240.3'},{'expiresAt':1000000},{'expiresAt':True},{'extra':1}]:
            with self.subTest(changes=list(changes)):
                with self.assertRaises(ValueError): self.restore(self.request(**changes))
                self.assertEqual(self.writes(),[])

    def test_removed_modified_or_duplicate_saved_route_does_not_reenroll(self):
        original=self.config
        for changed in [original.replace(self.block.encode(),b''),original+self.block.encode(),
                        original+b'PresharedKey = extra\n',original+b'AllowedIPs = 10.253.240.2/32\n',
                        original+b'\n[Peer]\nPublicKey = other\nAllowedIPs = 10.253.240.0/24\n']:
            self.config=changed
            with self.assertRaises(ValueError): self.restore()
            self.assertEqual(self.writes(),[])

    def test_foreign_live_peer_wrong_address_and_extra_ipv6_reject(self):
        for live in [{'unknown':'10.253.240.4/32'},{self.key:'10.253.240.3/32'},
                     {self.key:'10.253.240.2/32,fd00::1/128'}]:
            self.live=live
            with self.assertRaises(gateway.GatewayOperationError): self.restore()
            self.assertEqual(self.writes(),[])

    def test_configuration_changes_before_dispatch_reject(self):
        original=self.reader.side_effect
        def changed(path,limit):
            data=original(path,limit)
            return data+b'\n# changed' if self.reads>=3 and path==gateway.CONFIG else data
        self.reader.side_effect=changed
        with self.assertRaises(gateway.GatewayOperationError) as error:self.restore()
        self.assertEqual(error.exception.code,'GATEWAY_RECOVERY_REPAIR_CHANGED')
        self.assertEqual(self.writes(),[])

    def test_expiration_during_preflight_prevents_late_write(self):
        original=self.runner.side_effect
        def delayed(*args):
            result=original(*args);self.now=1026;return result
        self.runner.side_effect=delayed
        with self.assertRaises(gateway.GatewayOperationError) as error:self.restore()
        self.assertEqual(error.exception.code,'GATEWAY_RECOVERY_REPAIR_EXPIRED')
        self.assertEqual(self.writes(),[])

    def test_real_command_wrapper_has_bounded_timeout_and_fixed_error(self):
        # Undo only the run adapter to exercise the actual subprocess wrapper.
        mock.patch.stopall()
        for failure,code in [(gateway.subprocess.TimeoutExpired('wg',3),'SSH_COMMAND_TIMEOUT'),
                             (gateway.subprocess.CalledProcessError(1,'wg'),'GATEWAY_RECOVERY_RUNTIME_UNAVAILABLE')]:
            with mock.patch.object(gateway.subprocess,'check_output',side_effect=failure) as execute:
                with self.assertRaises(gateway.GatewayOperationError) as error:gateway.run('wg','show','incudal-mgmt','allowed-ips')
                self.assertEqual(error.exception.code,code)
                self.assertEqual(execute.call_args.kwargs['timeout'],3)

    def test_protected_file_rechecks_open_descriptor(self):
        from types import SimpleNamespace
        mock.patch.stopall()
        path=pathlib.Path('/protected/config')
        safe=SimpleNamespace(st_uid=0,st_mode=0o100600,st_nlink=1,st_size=4)
        for changed in [SimpleNamespace(st_uid=7,st_mode=0o100600,st_nlink=1,st_size=4),
                        SimpleNamespace(st_uid=0,st_mode=0o100622,st_nlink=1,st_size=4),
                        SimpleNamespace(st_uid=0,st_mode=0o100600,st_nlink=2,st_size=4),
                        SimpleNamespace(st_uid=0,st_mode=0o010600,st_nlink=1,st_size=4)]:
            with mock.patch.object(pathlib.Path,'lstat',return_value=safe),mock.patch.object(gateway.os,'open',return_value=19),\
                 mock.patch.object(gateway.os,'fstat',return_value=changed),mock.patch.object(gateway.os,'close') as close,\
                 mock.patch.object(gateway.os,'read') as read:
                with self.assertRaises(ValueError):gateway.read_protected_state(path,4096)
                read.assert_not_called();close.assert_called_once_with(19)


class GatewayTests(unittest.TestCase):
    def test_recovery_protocol_reads_exact_live_filter_not_old_ack(self):
        table={'table':{'family':'inet','name':'incudal_ingress_protocol'}}
        chain={'chain':{'family':'inet','table':'incudal_ingress_protocol','name':'forward','type':'filter','hook':'forward','prio':-20,'policy':'accept'}}
        document={'nftables':[table,chain]}
        gateway.verify_recovery_port_protocol(document,'tcp_udp')
        with self.assertRaises(gateway.GatewayOperationError):gateway.verify_recovery_port_protocol(document,'tcp')
        expressions=[
            {'match':{'op':'!=','left':{'meta':{'key':'iifname'}},'right':'incusbr0'}},
            {'match':{'op':'==','left':{'meta':{'key':'oifname'}},'right':'incusbr0'}},
            {'match':{'op':'==','left':{'meta':{'key':'l4proto'}},'right':'udp'}},
            {'match':{'op':'==','left':{'ct':{'key':'direction'}},'right':'original'}},
            {'counter':{'packets':312,'bytes':62000}},{'drop':None}]
        rule={'rule':{'family':'inet','table':'incudal_ingress_protocol','chain':'forward','expr':expressions}}
        document['nftables'].append(rule)
        gateway.verify_recovery_port_protocol(document,'tcp')
        with self.assertRaises(gateway.GatewayOperationError):gateway.verify_recovery_port_protocol(document,'tcp_udp')
        for index in range(len(expressions)):
            if 'counter' in expressions[index]:continue
            broken=json.loads(json.dumps(document));broken['nftables'][2]['rule']['expr'].pop(index)
            with self.assertRaises(gateway.GatewayOperationError):gateway.verify_recovery_port_protocol(broken,'tcp')
        for broken in [{}, {'nftables':[]}, {'nftables':[table,chain,rule,rule]}, {'nftables':[table,{**chain,'other':{}}]}]:
            with self.assertRaises(gateway.GatewayOperationError):gateway.verify_recovery_port_protocol(broken,'tcp')

    def test_recovery_probe_timeout_retains_a_retryable_code(self):
        for command in ['ssh-keyscan', 'ssh']:
            with mock.patch.object(gateway.subprocess, 'run', side_effect=gateway.subprocess.TimeoutExpired(command, 15)):
                with self.assertRaises(gateway.GatewayOperationError) as error:
                    gateway.recovery_probe_process([command])
                self.assertEqual(error.exception.code, 'SSH_COMMAND_TIMEOUT')

    def test_thousand_distinct_host_reservations_fit_without_changing_gateway(self):
        import uuid
        self.control = ipaddress.ip_interface('10.253.240.1/20')
        gateway.CONFIG.write_text(self.config.replace('/24', '/20'))
        assigned = {self.register('node-key-' + str(i), str(uuid.uuid4())) for i in range(1000)}
        self.assertEqual(len(assigned), 1000)
        self.assertNotIn(str(self.control.ip), assigned)
        self.assertTrue(all(ipaddress.ip_address(ip) in self.control.network for ip in assigned))

    def test_address_selection_preserves_first_free_and_full_occupied_ranges(self):
        cases=[
            ('10.253.240.1/24',[], '10.253.240.2'),
            ('10.253.240.9/28',['10.253.240.0/29','10.253.240.8/32'],'10.253.240.10'),
            ('10.253.240.1/24',['10.253.240.0/25','10.253.240.64/26','10.253.240.128/32'],'10.253.240.129'),
            ('10.253.240.1/24',['10.0.0.0/8'],None),
            ('10.253.240.1/24',['192.0.2.0/24','2001:db8::/32'],'10.253.240.2'),
            ('10.253.240.1/24',['10.253.240.2/32','10.253.240.4/30'],'10.253.240.3'),
            ('10.253.240.0/31',[],'10.253.240.1'),
            ('10.253.240.1/32',[],None),
        ]
        for address,routes,expected in cases:
            control=ipaddress.ip_interface(address);occupied=[ipaddress.ip_network(route)for route in routes]
            with self.subTest(address=address,routes=routes):
                target=gateway.first_available_peer_address(control,occupied)
                self.assertEqual(None if target is None else str(target),expected)
        # Different gateway locations and overlapping saved/live reservations
        # must agree with the original public first-free address contract.
        for gateway_host in [1,3,7,14]:
            control=ipaddress.ip_interface('10.253.240.'+str(gateway_host)+'/28')
            for routes in [[],['10.253.240.0/30'],['10.253.240.4/30','10.253.240.0/29'],
                           ['10.253.240.1/32','10.253.240.3/32','10.253.240.8/29']]:
                occupied=[ipaddress.ip_network(route)for route in routes]
                expected=next((ip for ip in control.network.hosts()if ip!=control.ip and not any(ip in net for net in occupied)),None)
                self.assertEqual(gateway.first_available_peer_address(control,occupied),expected)

    def test_missing_ssh_reply_is_not_reported_as_changed_identity(self):
        from types import SimpleNamespace
        with self.assertRaises(gateway.GatewayOperationError) as error:
            gateway.verified_host_scan(SimpleNamespace(stdout=b''), 'SHA256:' + 'a' * 43)
        self.assertEqual(error.exception.code, 'GATEWAY_DNS_HOST_UNREACHABLE')

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="incudal-gateway-test-")
        self.addCleanup(self.temp.cleanup)
        directory = pathlib.Path(self.temp.name)
        gateway.STATE = directory / "state"
        gateway.STATE.mkdir()
        gateway.CONFIG = directory / "wg.conf"
        self.config = "[Interface]\nPrivateKey = test-fixture-only\nAddress = 10.253.240.1/24\n\n[Peer]\nPublicKey = existing-peer\nAllowedIPs = 10.253.240.2/32\n"
        gateway.CONFIG.write_text(self.config)
        self.control = ipaddress.ip_interface("10.253.240.1/24")
        self.job = "11111111-1111-4111-8111-111111111111"
        self.runner = mock.patch.object(gateway, "run", return_value="").start()
        self.addCleanup(mock.patch.stopall)

    def register(self, key="new-peer", job=None):
        return gateway.register_peer(job or self.job, key, self.control, gateway.CONFIG.read_text(), {})

    def test_preserves_existing_peers_and_resumes_the_same_address(self):
        self.assertEqual(self.register(), "10.253.240.3")
        self.assertEqual(self.register(), "10.253.240.3")
        config = gateway.CONFIG.read_text()
        self.assertIn(self.config.rstrip(), config)
        self.assertEqual(config.count("# incudal-onboarding"), 1)
        saved = json.loads((gateway.STATE / (self.job + ".json")).read_text())
        self.assertEqual(saved["nodePublicKey"], "new-peer")

    def test_crash_after_reservation_can_resume_without_double_allocation(self):
        self.runner.side_effect = RuntimeError("simulated WireGuard failure")
        with self.assertRaises(RuntimeError):
            self.register()
        self.runner.side_effect = None
        self.assertEqual(self.register(), "10.253.240.3")
        self.assertEqual(self.register("second-peer", "22222222-2222-4222-8222-222222222222"), "10.253.240.4")

    def test_key_change_or_duplicate_registration_cannot_steal_an_address(self):
        self.register()
        before = gateway.CONFIG.read_text()
        with self.assertRaises(ValueError):
            self.register("changed-key")
        with self.assertRaises(ValueError):
            self.register("new-peer", "22222222-2222-4222-8222-222222222222")
        self.assertEqual(gateway.CONFIG.read_text(), before)

    def test_saved_configuration_reserves_entire_ranges_while_device_is_down(self):
        gateway.CONFIG.write_text(self.config.replace("10.253.240.2/32", "10.253.240.0/30, 10.253.240.4/32, fd00::/64"))
        self.assertEqual(self.register(), "10.253.240.5")

    def test_other_reservations_remain_occupied_before_wireguard_is_updated(self):
        (gateway.STATE / "other.json").write_text(json.dumps({"managementIp": "10.253.240.3", "nodePublicKey": "other-peer"}))
        self.assertEqual(self.register(), "10.253.240.4")

    def test_forced_command_rejects_shell_commands_and_traversal(self):
        for command in ["status; id", "add ../../etc/passwd key", "sh", "status extra"]:
            with mock.patch.dict(gateway.os.environ, {"SSH_ORIGINAL_COMMAND": command}):
                with self.assertRaises(ValueError):
                    gateway.main()
        self.runner.assert_not_called()

    def test_peer_endpoint_is_bound_to_registered_management_identity(self):
        self.register()
        self.runner.side_effect = lambda *args: {
            "endpoints": "new-peer\t8.8.4.4:40000\nunknown\t1.1.1.1:30000",
            "latest-handshakes": "new-peer\t1000",
            "allowed-ips": "new-peer\t10.253.240.3/32"
        }[args[-1]]
        with mock.patch.object(gateway.time, "time", return_value=1100):
            self.assertEqual(gateway.peer_status(self.control), [{"nodeId": self.job, "managementIp": "10.253.240.3", "publicIp": "8.8.4.4", "lastHandshakeAt": 1000, "listenPort": 40000}])
        self.assertFalse(any(call.args[-1] == "dump" for call in self.runner.call_args_list), "private keys must never be requested")

    def test_foreign_routes_and_nonpublic_endpoints_are_not_candidates(self):
        self.register()
        self.runner.side_effect = lambda *args: {
            "endpoints": "new-peer\t127.0.0.1:22", "latest-handshakes": "new-peer\t1000", "allowed-ips": "new-peer\t10.253.240.3/32"
        }[args[-1]]
        self.assertIsNone(gateway.peer_status(self.control)[0]["publicIp"])
        self.assertIsNone(gateway.peer_status(self.control)[0]["listenPort"])
        self.runner.side_effect = lambda *args: {
            "endpoints": "new-peer\t8.8.4.4:22", "latest-handshakes": "new-peer\t1000", "allowed-ips": "new-peer\t10.253.240.99/32"
        }[args[-1]]
        self.assertEqual(gateway.peer_status(self.control), [])

    def test_missing_or_invalid_public_endpoint_never_guesses_listen_port(self):
        self.register()
        for endpoint in ['(none)', '8.8.4.4:0', '8.8.4.4:65536', '8.8.4.4:invalid', '10.0.0.1:40000', '[::1]:40000']:
            with self.subTest(endpoint=endpoint):
                self.runner.side_effect = lambda *args: {
                    'endpoints': 'new-peer\t' + endpoint,
                    'latest-handshakes': 'new-peer\t1000',
                    'allowed-ips': 'new-peer\t10.253.240.3/32'
                }[args[-1]]
                peer = gateway.peer_status(self.control)[0]
                self.assertIsNone(peer['publicIp'])
                self.assertIsNone(peer['listenPort'])

    @unittest.skipUnless(hasattr(gateway.os, 'geteuid') and gateway.os.geteuid() == 0, 'root-owned DNS tool checks require Linux root')
    def test_dns_install_uses_only_reserved_management_ip_and_pinned_ssh(self):
        peer = base64.b64encode(bytes([2]) * 32).decode()
        self.register(peer)
        protected_tools = tempfile.TemporaryDirectory(prefix='incudal-dns-tools-', dir='/root') if hasattr(gateway.os, 'geteuid') and gateway.os.geteuid() == 0 else tempfile.TemporaryDirectory()
        self.addCleanup(protected_tools.cleanup)
        tools = pathlib.Path(protected_tools.name)
        for name in ['refresh-host-gateway-endpoint.py', 'install-host-gateway-dns.sh']:
            (tools / name).write_text('trusted fixture'); (tools / name).chmod(0o644)
        host_key = base64.b64encode(b'fixture-ssh-key').decode()
        fingerprint = 'SHA256:' + base64.b64encode(hashlib.sha256(b'fixture-ssh-key').digest()).decode().rstrip('=')
        request = {'hostname': 'gateway.example.com', 'port': 51820, 'sshPort': 2222, 'sshFingerprint': fingerprint, 'nodePublicKey': peer}
        commands = []
        def subprocess_run(args, **kwargs):
            commands.append(args)
            if args[0] == 'ssh-keyscan':
                return type('Result', (), {'returncode': 0, 'stdout': ('[10.253.240.3]:2222 ssh-ed25519 ' + host_key + '\n').encode()})()
            self.assertIn('root@10.253.240.3', args)
            self.assertIn('StrictHostKeyChecking=yes', args)
            self.assertIn('2222', args)
            self.assertNotIn('1.1.1.1', args)
            return type('Result', (), {'returncode': 0, 'stdout': b'Existing gateway DNS refresh enabled'})()
        self.runner.side_effect = lambda *args: '51820' if args[-1] == 'listen-port' else peer + '\t10.253.240.3/32'
        protected_state = tools / 'state'; protected_state.mkdir(mode=0o700)
        (protected_state / (self.job + '.json')).write_text((gateway.STATE / (self.job + '.json')).read_text())
        (protected_state / (self.job + '.json')).chmod(0o600)
        with mock.patch.object(gateway, 'DNS_TOOLS', tools), mock.patch.object(gateway, 'STATE', protected_state), \
             mock.patch.object(gateway, 'sys', type('System', (), {'stdin': type('Input', (), {'buffer': io.BytesIO(json.dumps(request).encode())})()})()), \
             mock.patch.object(gateway.subprocess, 'run', side_effect=subprocess_run):
            receipt = gateway.install_host_dns(self.job, self.control, peer)
            self.assertTrue(receipt['dnsRefreshInstalled'])
            self.assertEqual(commands[-1][0], 'ssh')


class ManagementPacketTests(unittest.TestCase):
    def packet(self, source='8.8.4.4', sport=41000, dport=51820, token=b'challenge', fragment=0):
        udp = struct.pack('!HHHH', sport, dport, len(token) + 8, 0) + token
        header = struct.pack('!BBHHHBBH4s4s', 0x45, 0, 20 + len(udp), 1, fragment, 64, 17, 0,
                             gateway.socket.inet_aton(source), gateway.socket.inet_aton('1.1.1.1'))
        return header + udp

    def test_only_exact_post_input_ipv4_udp_challenge_is_accepted(self):
        self.assertEqual(gateway.management_probe_packet(self.packet(), '8.8.4.4', 51820, b'challenge'), 41000)
        for packet in [self.packet(source='8.8.8.8'), self.packet(sport=0), self.packet(dport=22), self.packet(token=b'other'),
                       self.packet(fragment=0x2000), self.packet(fragment=1), self.packet()[:-1], self.packet()+b'padding',
                       bytes([0x65])+self.packet()[1:], self.packet()[:9]+bytes([6])+self.packet()[10:]]:
            self.assertIsNone(gateway.management_probe_packet(packet, '8.8.4.4', 51820, b'challenge'))
        for length in range(28): self.assertIsNone(gateway.management_probe_packet(self.packet()[:length], '8.8.4.4', 51820, b'challenge'))


class PinnedHostKeyTests(unittest.TestCase):
    def setUp(self):
        self.host = '10.253.240.2'; self.kind = 'ssh-ed25519'
        raw = struct.pack('!I', len(self.kind)) + self.kind.encode() + struct.pack('!I', 32) + bytes([17]) * 32
        self.key = base64.b64encode(raw).decode(); self.pin = 'SHA256:' + base64.b64encode(hashlib.sha256(raw).digest()).decode().rstrip('=')

    def check(self, changes=None):
        args = ['HOSTNAME', self.host, self.kind, self.key, self.pin]
        for index, value in (changes or {}).items(): args[index] = value
        # The same program runs with real argv; stdin avoids Windows' 32 KiB
        # CreateProcess ceiling for the intentionally oversized key fixture.
        program = "import json,sys\nsys.argv=['host-pin']+json.loads(sys.stdin.read())\n" + gateway.pinned_host_key_program(self.host, self.pin)
        return gateway.subprocess.run([sys.executable, '-I', '-B', '-c', program], input=json.dumps(args).encode(), capture_output=True, timeout=3)

    def test_original_key_authenticates_without_a_separate_unauthenticated_scan(self):
        for reason in ['HOSTNAME', 'ADDRESS']:
            result = self.check({0: reason}); self.assertEqual(result.returncode, 0)
            self.assertEqual(result.stdout.decode().strip(), self.host + ' ' + self.kind + ' ' + self.key)

    def test_order_lookup_never_grants_a_host_key(self):
        result = self.check({0: 'ORDER', 1: '(none)', 2: '(none)', 3: '(none)', 4: '(none)'})
        self.assertEqual(result.returncode, 0); self.assertEqual(result.stdout, b'')

    def test_changed_address_key_fingerprint_or_type_never_authenticates(self):
        for changes in [{0: 'unknown'}, {1: '10.253.240.3'}, {2: 'ssh-rsa'}, {2: 'ssh-ed25519 injected'},
                        {3: 'invalid'}, {3: base64.b64encode(b'other-key').decode()}, {3: 'a' * 32769}, {4: 'SHA256:' + 'a' * 43}]:
            result = self.check(changes); self.assertEqual(result.returncode, 1)
            self.assertEqual(result.stdout, b''); self.assertIn(b'INCUDAL_SSH_PIN_MISMATCH', result.stderr)


class ManagementReadyTests(unittest.TestCase):
    def setUp(self):
        self.job = '11111111-1111-4111-8111-111111111111'; self.nonce = 'a' * 32
        self.ready = {'nodeId': self.job, 'nonce': self.nonce, 'sourcePort': 41000}

    def line(self, changes=None):
        return b'INCUDAL_UDP_READY:' + json.dumps({**self.ready, **(changes or {})}).encode() + b'\n'

    def test_only_original_ssh_bound_nonce_and_a_new_port_can_prime(self):
        self.assertEqual(gateway.management_probe_ready(self.line(), self.job, self.nonce, 40774), 41000)
        for change in [{'nodeId': 'other'}, {'nonce': 'b' * 32}, {'sourcePort': 40774}, {'sourcePort': 0},
                       {'sourcePort': 65536}, {'sourcePort': True}, {'sourcePort': '41000'}, {'extra': True}]:
            with self.assertRaises(ValueError): gateway.management_probe_ready(self.line(change), self.job, self.nonce, 40774)
        for line in [self.line()[:-1], b'other:' + self.line(), b'INCUDAL_UDP_READY:{}\n',
                     b'INCUDAL_UDP_READY:' + b' ' * 512 + b'\n', b'INCUDAL_UDP_READY:{"sourcePort":1,"sourcePort":2}\n']:
            with self.assertRaises(ValueError): gateway.management_probe_ready(line, self.job, self.nonce, 40774)


class ManagementProcessTests(unittest.TestCase):
    def run_child(self, program, callback=lambda _line: None, timeout=3):
        return gateway.management_probe_process([sys.executable, '-I', '-B', '-c', program], callback, timeout)

    def test_readiness_is_delivered_while_original_ssh_process_is_still_running(self):
        seen = []
        result = self.run_child("import time;print('INCUDAL_UDP_READY:{}',flush=True);time.sleep(.1);print('receipt')", seen.append)
        self.assertEqual([line.replace(b'\r\n', b'\n') for line in seen], [b'INCUDAL_UDP_READY:{}\n']); self.assertEqual(result.stdout.replace(b'\r\n', b'\n'), b'receipt\n'); self.assertEqual(result.returncode, 0)

    def test_error_before_readiness_remains_a_failed_probe(self):
        seen = []
        result = self.run_child("import sys;print('INCUDAL_ERROR:HARDENING_KERNEL_UDP_PATH_UNVERIFIED');sys.exit(1)", seen.append)
        self.assertEqual(seen, []); self.assertEqual(result.returncode, 1)
        self.assertIn(b'HARDENING_KERNEL_UDP_PATH_UNVERIFIED', result.stdout)

    def test_malformed_readiness_stops_only_its_own_probe(self):
        def reject(_line): raise ValueError('invalid UDP probe readiness')
        with self.assertRaisesRegex(ValueError, 'invalid UDP probe readiness'):
            self.run_child("import time;print('INCUDAL_UDP_READY:{}',flush=True);time.sleep(20)", reject)

    def test_bounded_stdout_stderr_and_timeout_cannot_fake_success(self):
        for program in ["print('x'*513)", "print('first');print('x'*2049)",
                        "import sys;sys.stderr.write('x'*2049)"]:
            with self.assertRaises(ValueError): self.run_child(program)
        with self.assertRaises(gateway.GatewayOperationError) as error:
            self.run_child('import time;time.sleep(20)', timeout=.05)
        self.assertEqual(error.exception.code, 'SSH_COMMAND_TIMEOUT')


class ManagementNetworkTests(unittest.TestCase):
    def setUp(self):
        self.job = '11111111-1111-4111-8111-111111111111'; self.peer = base64.b64encode(bytes([11]) * 32).decode()
        self.nonce = 'a' * 32; self.response_nonce = 'b' * 32; self.original_port = 40774; self.source_port = 41000
        self.wire_source_port = self.source_port
        self.handshake = int(gateway.time.time())
        self.mode = 'proof'; self.sent = []; self.started = gateway.threading.Event(); self.responded = gateway.threading.Event(); self.emitted = False
        class Capture:
            def settimeout(_self, _timeout): pass
            def __enter__(_self): return _self
            def __exit__(_self, *_args): return False
            def sendto(_self, data, address):
                self.sent.append((data, address)); payload = data[8:]
                if payload == ('incudal-management-start-v1:' + self.nonce).encode(): self.started.set()
                if payload == ('incudal-management-response-v1:' + self.response_nonce).encode(): self.responded.set()
            def recvfrom(_self, _limit):
                if self.mode in ('proof', 'original-tuple') and self.started.is_set() and not self.emitted:
                    self.emitted = True
                    return ManagementPacketTests().packet(sport=self.wire_source_port, token=('incudal-management-probe-v1:' + self.nonce).encode()), ('8.8.4.4', 0)
                gateway.time.sleep(.01); raise gateway.socket.timeout()
            def close(_self): pass
        self.capture = Capture()
        def wg_command(*args):
            return {'endpoints': self.peer + '\t8.8.4.4:40774', 'listen-port': '51820', 'public-key': self.peer,
                    'latest-handshakes': self.peer + '\t' + str(self.handshake)}[args[-1]]
        for fixture in [mock.patch.object(gateway, 'run', side_effect=wg_command),
                        mock.patch.object(gateway, 'read_protected_state', return_value=b'fixture original helper'),
                        mock.patch.object(gateway.os, 'urandom', side_effect=[bytes.fromhex(self.nonce), bytes.fromhex(self.response_nonce)]),
                        mock.patch.object(gateway.socket, 'socket', return_value=self.capture),
                        mock.patch.object(gateway, 'management_probe_process', side_effect=self.process)]:
            fixture.start(); self.addCleanup(fixture.stop)

    def process(self, arguments, on_ready):
        self.assertIn('StrictHostKeyChecking=yes', arguments); self.assertIn('root@10.253.240.6', arguments)
        ready = {'nodeId': self.job, 'nonce': self.nonce, 'sourcePort': self.source_port}
        on_ready(b'INCUDAL_UDP_READY:' + json.dumps(ready).encode() + b'\n')
        self.assertTrue(self.started.wait(1), 'gateway must prime the fresh tuple over the authenticated readiness')
        if self.mode == 'proof': self.assertTrue(self.responded.wait(1))
        receipt = {**ready, 'listenPortPinned': True, 'udpRoundTripVerified': True}
        return gateway.subprocess.CompletedProcess(arguments, 0, self.job.encode() + b'\n' + json.dumps(receipt).encode(), b'')

    def test_gateway_first_flow_still_requires_a_real_inbound_challenge_and_reply(self):
        gateway.probe_host_network(self.job, '10.253.240.6', self.peer, pathlib.Path('/root/fixture-known-hosts'), 22)
        self.assertTrue(self.responded.is_set()); self.assertEqual(len(self.sent), 2)
        for data, address in self.sent:
            self.assertEqual(address, ('8.8.4.4', 41000)); self.assertEqual(struct.unpack('!HHHH', data[:8])[:2], (51820, 41000))
        self.assertNotEqual(self.sent[0][0][8:], self.sent[1][0][8:], 'priming is never the successful response')

    def test_stale_gateway_handshake_rejects_an_unanswered_readiness(self):
        self.handshake = 0
        self.mode = 'only-start'
        with self.assertRaises(gateway.GatewayOperationError) as error:
            gateway.probe_host_network(self.job, '10.253.240.6', self.peer, pathlib.Path('/root/fixture-known-hosts'), 22)
        self.assertEqual(error.exception.code, 'HARDENING_KERNEL_UDP_PATH_UNVERIFIED'); self.assertFalse(self.responded.is_set())

    def test_endpoint_dependent_nat_can_use_the_authenticated_wireguard_handshake(self):
        self.mode = 'only-start'
        gateway.probe_host_network(self.job, '10.253.240.6', self.peer, pathlib.Path('/root/fixture-known-hosts'), 22)
        self.assertFalse(self.responded.is_set(), 'the fallback must not invent a plaintext response')

    def test_nat_translated_source_port_returns_to_the_observed_public_tuple(self):
        self.wire_source_port = 52001
        gateway.probe_host_network(self.job, '10.253.240.6', self.peer, pathlib.Path('/root/fixture-known-hosts'), 22)
        replies = [(data, address) for data, address in self.sent
                   if data[8:] == ('incudal-management-response-v1:' + self.response_nonce).encode()]
        self.assertEqual(len(replies), 1)
        self.assertEqual(replies[0][1], ('8.8.4.4', self.wire_source_port))
        self.assertEqual(struct.unpack('!HHHH', replies[0][0][:8])[:2], (51820, self.wire_source_port))

class EndpointSeedTests(unittest.TestCase):
    def setUp(self):
        self.job = '11111111-1111-4111-8111-111111111111'
        self.peer = base64.b64encode(bytes([11]) * 32).decode()
        self.control = ipaddress.ip_interface('10.253.240.1/20')
        self.address = '10.253.240.6'
        self.request = {'nodePublicKey': self.peer, 'managementIp': self.address, 'publicIp': '8.8.4.4', 'listenPort': 40774, 'expiresAt': 1045000}
        self.saved = {'nodePublicKey': self.peer, 'managementIp': self.address}
        self.allowed = self.peer + '\t' + self.address + '/32'
        self.handshake = 0
        self.endpoint = '(none)'
        self.commands = []
        for fixture in [mock.patch.object(gateway.time, 'time', return_value=1000),
                        mock.patch.object(gateway, 'read_protected_state', side_effect=lambda *_args, **_kwargs: json.dumps(self.saved).encode()),
                        mock.patch.object(gateway, 'run', side_effect=self.wg_command), mock.patch.object(gateway.socket, 'socket')]:
            fixture.start(); self.addCleanup(fixture.stop)

    def wg_command(self, *args):
        self.commands.append(args)
        if args[:2] == ('wg', 'set'):
            self.assertEqual(args, ('wg', 'set', gateway.INTERFACE, 'peer', self.peer, 'endpoint', '8.8.4.4:40774'))
            self.endpoint = args[-1]; return ''
        return {'allowed-ips': self.allowed, 'latest-handshakes': self.peer + '\t' + str(self.handshake),
                'endpoints': self.peer + '\t' + self.endpoint}[args[-1]]

    def seed(self, changes=None, raw=None):
        payload = json.dumps({**self.request, **(changes or {})}).encode() if raw is None else raw
        with mock.patch.object(gateway.sys, 'stdin', types.SimpleNamespace(buffer=io.BytesIO(payload))):
            return gateway.seed_host_endpoint(self.job, self.control)

    def test_seed_only_original_peer_runtime_endpoint_and_trigger_management_handshake(self):
        self.assertEqual(self.seed(), {'nodeId': self.job, 'endpointSeeded': True, 'keysAndRoutesPreserved': True})
        self.assertEqual(self.endpoint, '8.8.4.4:40774')
        self.assertEqual(sum(args[:2] == ('wg', 'set') for args in self.commands), 1)
        gateway.socket.socket.return_value.__enter__.return_value.sendto.assert_called_once_with(b'\x00', (self.address, 9))
        self.assertFalse(any('remove' in args or 'private-key' in args for args in self.commands))

    def test_fresh_original_connection_is_not_changed(self):
        self.handshake = 999
        self.endpoint = '8.8.4.4:40774'
        self.assertFalse(self.seed()['endpointSeeded'])
        self.assertFalse(any(args[:2] == ('wg', 'set') for args in self.commands))
        gateway.socket.socket.assert_not_called()

    def test_fresh_handshake_with_previous_public_address_is_reconnected(self):
        self.handshake = 999
        self.endpoint = '8.8.8.8:40774'
        self.assertTrue(self.seed()['endpointSeeded'])
        self.assertEqual(self.endpoint, '8.8.4.4:40774')
        self.assertEqual(sum(args[:2] == ('wg', 'set') for args in self.commands), 1)
        self.assertFalse(any('remove' in args or 'private-key' in args for args in self.commands))

    def test_expired_or_invalid_requests_do_not_touch_runtime(self):
        for change in [{'expiresAt': 1000000}, {'expiresAt': 1060001}, {'expiresAt': True}, {'listenPort': 0}, {'listenPort': 65536},
                       {'listenPort': True}, {'publicIp': '127.0.0.1'}, {'publicIp': '10.0.0.1'}, {'publicIp': '169.254.169.254'},
                       {'publicIp': '224.0.0.1'}, {'publicIp': '8.8.4.4;id'}, {'extra': True}]:
            with self.assertRaises((ValueError, gateway.GatewayOperationError)): self.seed(change)
        with self.assertRaises(ValueError): self.seed(raw=json.dumps(self.request).encode()[:-1] + b',"listenPort":40774}')
        self.assertFalse(any(args[:2] == ('wg', 'set') for args in self.commands))

    def test_wrong_peer_management_binding_or_live_route_is_rejected(self):
        for change in [{'nodePublicKey': base64.b64encode(bytes([12]) * 32).decode()}, {'managementIp': '10.253.240.7'}]:
            with self.assertRaises(gateway.GatewayOperationError): self.seed(change)
        self.allowed = self.peer + '\t10.253.240.7/32'
        with self.assertRaises(gateway.GatewayOperationError): self.seed()
        self.assertFalse(any(args[:2] == ('wg', 'set') for args in self.commands))


class RetirementTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix='incudal-retirement-')
        self.addCleanup(self.temp.cleanup)
        self.root = pathlib.Path(self.temp.name)
        self.state = self.root / 'state'; self.state.mkdir()
        self.config = self.root / 'wg.conf'
        self.job = '11111111-1111-4111-8111-111111111111'
        self.request_id = '22222222-2222-4222-8222-222222222222'
        self.key = base64.b64encode(bytes([11])*32).decode()
        self.other = base64.b64encode(bytes([12])*32).decode()
        self.address = '10.253.240.6'
        self.control = ipaddress.ip_interface('10.253.240.1/20')
        self.block = '# incudal-onboarding '+self.job+'\n[Peer]\nPublicKey = '+self.key+'\nAllowedIPs = '+self.address+'/32\n'
        self.unrelated = '[Interface]\nAddress = 10.253.240.1/20\n\n[Peer]\nPublicKey = '+self.other+'\nAllowedIPs = 10.253.240.7/32\n\n'
        self.config.write_text(self.unrelated+self.block)
        (self.state/(self.job+'.json')).write_text(json.dumps({'nodePublicKey':self.key,'managementIp':self.address}))
        self.live = {self.key:[self.address+'/32'],self.other:['10.253.240.7/32']}
        self.writes = []
        mock.patch.object(gateway,'STATE',self.state).start();mock.patch.object(gateway,'CONFIG',self.config).start()
        # File ownership and OS WireGuard boundaries are tested on Linux; this
        # fixture executes the real journal/configuration lifecycle on disk.
        mock.patch.object(gateway,'read_protected_state',side_effect=lambda path,limit:path.read_bytes()).start()
        mock.patch.object(gateway,'recovery_live_routes',side_effect=lambda:dict(self.live)).start()
        mock.patch.object(gateway.time,'time',return_value=1000).start()
        def run(*args):
            self.writes.append(args)
            if args[-1]=='remove': self.live.pop(args[-2],None)
            return ''
        mock.patch.object(gateway,'run',side_effect=run).start();self.addCleanup(mock.patch.stopall)

    def retire(self, **changes):
        request={'nodePublicKey':self.key,'managementIp':self.address,'expiresAt':1025000,'requestId':self.request_id,**changes}
        with mock.patch.object(gateway.sys,'stdin',type('Input',(),{'buffer':io.BytesIO(json.dumps(request).encode())})()):
            return gateway.retire_peer(self.job,self.control)

    def test_delete_recreate_and_late_old_receipt_preserve_new_peer(self):
        self.assertTrue(self.retire()['registrationRetired'])
        self.assertEqual(self.config.read_text(),self.unrelated)
        self.assertEqual(self.live,{self.other:['10.253.240.7/32']})
        self.assertIsNone(gateway.registration(self.job))
        self.assertEqual(len(self.writes),1)
        new_key=base64.b64encode(bytes([13])*32).decode()
        address=gateway.register_peer(self.job,new_key,self.control,self.config.read_text(),{key:[ipaddress.ip_network(route) for route in routes] for key,routes in self.live.items()})
        self.live[new_key]=[address+'/32']
        before=self.config.read_text(),dict(self.live)
        self.assertTrue(self.retire()['registrationRetired'])
        self.assertEqual((self.config.read_text(),self.live),before,'late retirement must not touch a new generation')

    def test_crash_after_startup_config_write_resumes_without_duplicate_changes(self):
        original=gateway.atomic_write
        def publish(path,text):
            original(path,text)
            if path==self.config: raise RuntimeError('lost receipt after config publication')
        with mock.patch.object(gateway,'atomic_write',side_effect=publish):
            with self.assertRaises(RuntimeError):self.retire()
        self.assertTrue(self.retire()['registrationRetired'])
        self.assertEqual(self.config.read_text(),self.unrelated)
        self.assertEqual(self.live,{self.other:['10.253.240.7/32']})
        self.assertEqual(len(self.writes),1)

    def test_changed_foreign_duplicate_and_expired_requests_make_no_changes(self):
        before=self.config.read_text()
        for changes in [{'nodePublicKey':self.other},{'managementIp':'10.253.240.7'},{'expiresAt':1000000},{'extra':1}]:
            with self.subTest(changes=changes):
                with self.assertRaises(ValueError):self.retire(**changes)
                self.assertEqual(self.config.read_text(),before);self.assertEqual(self.writes,[])
        self.config.write_text(before+self.block)
        with self.assertRaises(ValueError):self.retire()
        self.assertEqual(self.writes,[])

    def test_incomplete_retirement_blocks_new_registration_until_finished(self):
        original=gateway.atomic_write
        def publish(path,text):
            original(path,text)
            if path==self.config: raise RuntimeError('interrupted')
        with mock.patch.object(gateway,'atomic_write',side_effect=publish):
            with self.assertRaises(RuntimeError):self.retire()
        with self.assertRaises(gateway.GatewayOperationError):gateway.register_peer(self.job,self.other,self.control,self.config.read_text(),self.live)
        self.retire()
        self.assertNotIn(self.key,self.live)

    def test_restored_deleted_node_without_peer_can_complete_retirement(self):
        self.config.write_text(self.unrelated)
        (self.state/(self.job+'.json')).unlink()
        self.live.pop(self.key)
        self.assertTrue(self.retire()['registrationRetired'])
        self.assertEqual(self.config.read_text(),self.unrelated)
        self.assertEqual(self.writes,[])

    def test_missing_reservation_does_not_authorize_an_untracked_live_peer(self):
        (self.state/(self.job+'.json')).unlink()
        with self.assertRaises(gateway.GatewayOperationError):self.retire()
        self.assertIn(self.key,self.live)
        self.assertEqual(self.writes,[])


class CertificateProbeTests(unittest.TestCase):
    def test_original_ssh_peer_identity_before_public_certificate(self):
        import os,types
        if not hasattr(os,'geteuid') or os.geteuid()!=0:self.skipTest('requires disposable Linux root metadata')
        job='11111111-1111-4111-8111-111111111111';peer=base64.b64encode(bytes([7])*32).decode()
        control=ipaddress.ip_interface('10.253.240.1/20');certificate='-----BEGIN CERTIFICATE-----\nYQ==\n-----END CERTIFICATE-----'
        with tempfile.TemporaryDirectory(dir='/root')as folder:
            state=pathlib.Path(folder);reservation=state/(job+'.json')
            reservation.write_text(json.dumps({'nodePublicKey':peer,'managementIp':'10.253.240.2'}));reservation.chmod(0o600)
            request={'sshPort':22,'sshFingerprint':'SHA256:'+'a'*43,'nodePublicKey':peer,'serverCertificate':True}
            calls=[]
            def execute(args):
                calls.append(args)
                if args[0]=='ssh-keyscan':return types.SimpleNamespace(stdout=b'fixture',stderr=b'',returncode=0)
                self.assertIn('StrictHostKeyChecking=yes',args);self.assertIn('/var/lib/incus/server.crt',args[-1]);self.assertNotIn('server.key',args[-1])
                return types.SimpleNamespace(stdout=(job+'\n'+certificate+'\n').encode(),stderr=b'',returncode=0)
            with mock.patch.object(gateway,'STATE',state),mock.patch.object(gateway,'run',return_value=peer+'\t10.253.240.2/32'),mock.patch.object(gateway,'recovery_probe_process',side_effect=execute),mock.patch.object(gateway,'verified_host_scan',return_value=['fixture known host']):
                with mock.patch.object(gateway.sys,'stdin',types.SimpleNamespace(buffer=io.BytesIO(json.dumps(request).encode()))):
                    value=gateway.probe_host(job,control)
                self.assertEqual(value['serverCertificate'],certificate);self.assertTrue(value['sshIdentityVerified'])
                self.assertEqual(len(calls),1)
                self.assertFalse(any(args[0]=='ssh-keyscan' for args in calls))
                self.assertTrue(any(value.startswith('KnownHostsCommand=') for value in calls[0]))
                with mock.patch.object(gateway.sys,'stdin',types.SimpleNamespace(buffer=io.BytesIO(json.dumps({**request,'nodePublicKey':base64.b64encode(bytes([8])*32).decode()}).encode()))):
                    with self.assertRaises(gateway.GatewayOperationError):gateway.probe_host(job,control)
                self.assertEqual(len(calls),1,'wrong peer rejected before SSH/certificate read')
                with mock.patch.object(gateway.sys,'stdin',types.SimpleNamespace(buffer=io.BytesIO(json.dumps({**request,'serverCertificate':False}).encode()))):
                    with self.assertRaises(ValueError):gateway.probe_host(job,control)

if __name__ == "__main__":
    unittest.main()
