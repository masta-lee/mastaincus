#!/usr/bin/env python3
"""Endpoint refresh regression: no remote shell, route or key updates allowed."""
import base64
import importlib.util
import json
import os
from pathlib import Path
import tempfile
import unittest
import sys
import types
import time
if os.name == 'nt':
    sys.modules.setdefault('fcntl', types.SimpleNamespace(LOCK_SH=1, LOCK_EX=2, LOCK_NB=4, LOCK_UN=8, flock=lambda *_: None))
import fcntl
import io
from contextlib import redirect_stdout
from unittest.mock import patch

spec = importlib.util.spec_from_file_location('dns_refresh', Path(__file__).with_name('refresh-host-gateway-endpoint.py'))
dns = importlib.util.module_from_spec(spec)
spec.loader.exec_module(dns)
PRIVATE = base64.b64encode(bytes([1]) * 32).decode()
PEER = base64.b64encode(bytes([2]) * 32).decode()
LOCAL = base64.b64encode(bytes([3]) * 32).decode()
IDENTITY = '11111111-1111-4111-8111-111111111111'
CONFIG = ('[Interface]\nPrivateKey = ' + PRIVATE + '\nAddress = 10.253.240.2/32\nMTU = 1420\n'
          '[Peer]\nPublicKey = ' + PEER + '\nAllowedIPs = 10.253.240.1/32\n'
          'Endpoint = gateway.example.com:51820\nPersistentKeepalive = 25\n')


class EndpointTests(unittest.TestCase):
    def setUp(self):
        self.calls = []
        self.contents = CONFIG
        self.enrollment = {'schemaVersion': 1, 'nodeId': IDENTITY, 'localPublicKey': LOCAL, 'peerPublicKey': PEER,
                           'localAddress': '10.253.240.2/32', 'allowedIp': '10.253.240.1/32', 'hostname': 'gateway.example.com', 'port': 51820}
        self.live = '8.8.4.4:51820'
        self.local = LOCAL
        self.peers = PEER
        self.allowed = PEER + '\t10.253.240.1/32'
        self.address = [{'addr_info': [{'family': 'inet', 'local': '10.253.240.2', 'prefixlen': 32}]}]
        self.reads = patch.object(dns, 'protected', side_effect=lambda path, _limit: self.contents if path == dns.CONFIG else json.dumps(self.enrollment) if path == dns.ENROLLMENT else IDENTITY)
        self.reads.start()
        self.addCleanup(self.reads.stop)

    def command(self, program, args, data=None):
        self.calls.append((program, args, data))
        if args == ['pubkey']:
            self.assertEqual(data, (PRIVATE + '\n').encode())
            return LOCAL
        if program.endswith('/ip'):
            return json.dumps(self.address)
        if args[0] == 'set':
            self.assertEqual(args, ['set', 'incudal-mgmt', 'peer', PEER, 'endpoint', '1.1.1.1:51820'])
            self.live = args[-1]
            return ''
        return {'public-key': self.local, 'peers': self.peers, 'allowed-ips': self.allowed,
                'endpoints': PEER + '\t' + self.live}[args[-1]]

    def refresh(self, lookup=lambda _host: '1.1.1.1'):
        return dns.refresh(execute=self.command, lookup=lookup)

    def test_dns_change_updates_only_endpoint_and_is_idempotent(self):
        self.assertTrue(self.refresh()['endpointChanged'])
        self.assertFalse(self.refresh()['endpointChanged'])
        self.assertEqual(sum(args[0] == 'set' for _, args, _ in self.calls), 1)
        self.assertEqual(self.contents, CONFIG)

    def test_dns_outage_and_nonpublic_answers_preserve_configuration(self):
        def outage(_host):
            raise OSError('fixture outage')
        for resolver in [outage, lambda _: '127.0.0.1', lambda _: '10.0.0.1', lambda _: '169.254.169.254']:
            with self.assertRaises((OSError, ValueError)):
                self.refresh(resolver)
        self.assertFalse(any(args[0] == 'set' for _, args, _ in self.calls))
        self.assertEqual(self.live, '8.8.4.4:51820')

    def test_wrong_live_identity_peer_route_or_address_refuses_update(self):
        for field, value in [('local', PEER), ('peers', PEER + '\n' + LOCAL),
                             ('allowed', PEER + '\t0.0.0.0/0'),
                             ('address', [{'addr_info': [{'family': 'inet', 'local': '10.253.240.3', 'prefixlen': 32}]}])]:
            previous = getattr(self, field)
            setattr(self, field, value)
            with self.assertRaises(ValueError):
                self.refresh()
            setattr(self, field, previous)
        self.assertFalse(any(args[0] == 'set' for _, args, _ in self.calls))

    def test_changed_durable_binding_or_domain_refuses_refresh(self):
        for name, value in [('peerPublicKey', LOCAL), ('nodeId', '22222222-2222-4222-8222-222222222222'), ('hostname', 'other.example.com')]:
            previous = self.enrollment[name]; self.enrollment[name] = value
            with self.assertRaises(ValueError): self.refresh()
            self.enrollment[name] = previous
        self.assertFalse(any(args[0] == 'set' for _, args, _ in self.calls))

    def test_config_changed_during_lookup_refuses_update(self):
        def changed(_host):
            self.contents = CONFIG.replace('51820', '51821')
            return '1.1.1.1'
        with self.assertRaises(ValueError):
            self.refresh(changed)
        self.assertFalse(any(args[0] == 'set' for _, args, _ in self.calls))

    def test_unsafe_configurations_and_endpoints_are_rejected(self):
        for value in [CONFIG + 'PostUp = sh\n', CONFIG + '[Peer]\n', CONFIG.replace('/32', '/24'),
                      CONFIG.replace('gateway.example.com', 'localhost'), CONFIG.replace('51820', '65536')]:
            with self.assertRaises(ValueError):
                dns.configuration(value)
        for value in ['https://gateway.example.com:51820', 'gateway.example.com;id:51820', '127.0.0.1:51820']:
            with self.assertRaises(ValueError):
                dns.endpoint(value)

    def test_literal_ip_is_preserved_without_dns_or_kernel_write(self):
        self.contents = CONFIG.replace('gateway.example.com', '8.8.4.4')
        self.assertEqual(self.refresh()['reason'], 'literal-ip')
        self.assertEqual(self.calls, [])


class ManagementProbeTests(unittest.TestCase):
    def setUp(self):
        self.config = Path('fixture-config')
        self.identity = Path('fixture-identity')
        self.contents = CONFIG.replace('MTU = 1420\n', 'MTU = 1420\nListenPort = 40774\n')
        self.handshake = str(int(time.time()))
        self.calls = []
        self.reads = patch.object(dns, 'protected', side_effect=lambda path, _limit: self.contents if path == self.config else IDENTITY)
        self.reads.start(); self.addCleanup(self.reads.stop)
        self.resolver = patch.object(dns, 'resolve', return_value='8.8.4.4')
        self.resolver.start(); self.addCleanup(self.resolver.stop)

    def command(self, program, args, data=None):
        self.calls.append((program, args, data))
        if args == ['pubkey']: return LOCAL
        if program.endswith('/ip'):
            return json.dumps([{'addr_info': [{'family': 'inet', 'local': '10.253.240.2', 'prefixlen': 32}]}])
        return {'public-key': LOCAL, 'peers': PEER, 'allowed-ips': PEER + '\t10.253.240.1/32',
                'endpoints': PEER + '\t8.8.4.4:51820', 'listen-port': '40774',
                'latest-handshakes': PEER + '\t' + self.handshake}[args[-1]]

    def value(self):
        return {'nodeId': IDENTITY, 'localPublicKey': LOCAL, 'peerPublicKey': PEER, 'nonce': 'a' * 32,
                'responseNonce': 'b' * 32, 'scriptHash': 'c' * 64, 'gatewayPort': 51820}

    def test_fresh_handshake_remains_valid_when_plaintext_tuple_is_blocked(self):
        class Blocked:
            def __enter__(self): return self
            def __exit__(self, *_args): return False
            def bind(self, _address): self.port = 41000
            def getsockname(self): return ('0.0.0.0', self.port)
            def settimeout(self, _value): pass
            def sendto(self, _data, _address): pass
            def recvfrom(self, _limit): raise dns.socket.timeout()
        result = dns.probe_management_udp(self.value(), config_path=self.config, identity_path=self.identity,
                                          execute=self.command, socket_factory=lambda *_args: Blocked())
        self.assertEqual(result['sourcePort'], 41000)
        self.assertTrue(result['udpRoundTripVerified'])

    def test_stale_handshake_or_stale_dns_endpoint_is_rejected(self):
        class Blocked:
            def __enter__(self): return self
            def __exit__(self, *_args): return False
            def bind(self, _address): pass
            def getsockname(self): return ('0.0.0.0', 41000)
            def settimeout(self, _value): pass
            def sendto(self, _data, _address): pass
            def recvfrom(self, _limit): raise dns.socket.timeout()
        self.handshake = '0'
        with self.assertRaises(dns.UdpProbeUnavailable):
            dns.probe_management_udp(self.value(), config_path=self.config, identity_path=self.identity,
                                     execute=self.command, socket_factory=lambda *_args: Blocked())
        self.handshake = str(int(time.time()))
        with patch.object(dns, 'resolve', return_value='9.9.9.9'):
            with self.assertRaises(dns.UdpProbeUnavailable):
                dns.probe_management_udp(self.value(), config_path=self.config, identity_path=self.identity,
                                         execute=self.command, socket_factory=lambda *_args: Blocked())


class MigrationTests(unittest.TestCase):
    def setUp(self):
        self.contents = CONFIG
        self.record = {'schemaVersion': 1, 'nodeId': IDENTITY, 'localPublicKey': LOCAL, 'peerPublicKey': PEER,
                       'localAddress': '10.253.240.2/32', 'allowedIp': '10.253.240.1/32', 'hostname': 'gateway.example.com', 'port': 51820}
        self.initial = dict(self.record)
        self.writes = []
        self.fail_config = False
        def read(path, _limit):
            return self.contents if path == dns.CONFIG else json.dumps(self.record) if path == dns.ENROLLMENT else IDENTITY
        def write(path, value):
            if path == dns.CONFIG and self.fail_config:
                raise OSError('controlled interrupted publication')
            self.writes.append(path)
            if path == dns.CONFIG:
                self.contents = value
            else:
                self.record = json.loads(value)
        for fixture in [patch.object(dns, 'protected', side_effect=read), patch.object(dns, 'atomic_file', side_effect=write),
                        patch.object(dns.Path, 'exists', return_value=True)]:
            fixture.start(); self.addCleanup(fixture.stop)

    def migrate(self, hostname='new.example.com', revision=1, previous=None, change=None):
        return dns.migrate({'binding': {**self.initial, 'hostname': hostname, **(change or {})}, 'revision': revision,
                           'previous': previous if previous is not None else [{'hostname': 'gateway.example.com', 'revision': 0}]}, execute=lambda *_: LOCAL)

    def test_explicit_domain_migration_preserves_every_other_config_line(self):
        self.assertTrue(self.migrate()['configurationChanged'])
        self.assertEqual(self.contents, CONFIG.replace('gateway.example.com', 'new.example.com'))
        self.assertEqual(self.record['revision'], 1)
        self.assertFalse(self.migrate()['configurationChanged'])
        self.assertEqual(self.record['previousHostname'], None)

    def test_late_legacy_or_revision_requests_cannot_rollback_domain(self):
        self.migrate()
        before = self.contents, dict(self.record)
        with self.assertRaises(ValueError):
            dns.enroll(self.initial, execute=lambda *_: LOCAL)
        for hostname, revision in [('gateway.example.com', 0), ('other.example.com', 1)]:
            with self.assertRaises(ValueError):
                self.migrate(hostname, revision, [])
        self.assertEqual((self.contents, self.record), before)

    def test_interrupted_config_write_resumes_same_request_without_rekey(self):
        self.fail_config = True
        with self.assertRaises(OSError):
            self.migrate()
        self.assertEqual(self.contents, CONFIG)
        self.assertEqual(self.record['hostname'], 'new.example.com')
        self.fail_config = False
        self.assertTrue(self.migrate()['configurationChanged'])
        self.assertEqual(self.contents, CONFIG.replace('gateway.example.com', 'new.example.com'))

    def test_skipped_revisions_and_domain_aba_use_revision_cas(self):
        self.migrate()
        history = [{'hostname': 'gateway.example.com', 'revision': 0}, {'hostname': 'new.example.com', 'revision': 1},
                   {'hostname': 'third.example.com', 'revision': 2}]
        self.migrate('gateway.example.com', 3, history)
        before = self.contents, dict(self.record)
        with self.assertRaises(ValueError):
            self.migrate('new.example.com', 1)
        self.assertEqual((self.contents, self.record), before)

    def test_wrong_old_domain_or_trust_is_rejected_before_write(self):
        for change in [{'nodeId': '22222222-2222-4222-8222-222222222222'}, {'peerPublicKey': LOCAL},
                       {'localAddress': '10.253.240.3/32'}, {'allowedIp': '10.253.240.4/32'}, {'port': 51821}]:
            with self.assertRaises(ValueError):
                self.migrate(change=change)
        self.migrate('gateway.example.com', 1, [])
        self.writes.clear()
        with self.assertRaises(ValueError):
            self.migrate('new.example.com', 2, [{'hostname': 'other.example.com', 'revision': 1}])
        self.assertEqual(self.writes, [])


class PortStateTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory(prefix='incudal-port-state-')
        self.addCleanup(self.directory.cleanup)
        self.state = Path(self.directory.name) / 'listen-port.json'
        self.current = {'schemaVersion': 1, 'nodeId': IDENTITY, 'localPublicKey': LOCAL, 'peerPublicKey': PEER,
                        'localAddress': '10.253.240.2/32', 'allowedIp': '10.253.240.1/32', 'hostname': 'gateway.example.com', 'port': 51820}
        self.config = dns.configuration(CONFIG)
        self.boot = '33333333-3333-4333-8333-333333333333'
        self.next_boot = '44444444-4444-4444-8444-444444444444'
        self.port = 40774
        self.handshake = 9999
        self.sets = []
        self.fail_set = False
        self.verified = 0
        self.original_config = CONFIG
        self.reader = patch.object(dns, 'protected', side_effect=lambda path, _limit: path.read_text())
        self.writer = patch.object(dns, 'atomic_file', side_effect=lambda path, value: path.write_text(value))
        self.reader.start(); self.writer.start()
        self.addCleanup(self.reader.stop); self.addCleanup(self.writer.stop)

    def execute(self, program, args, data=None):
        self.assertEqual(program, '/usr/bin/wg')
        if args[:2] == ['set', 'incudal-mgmt']:
            self.assertEqual(args[2], 'listen-port')
            durable = json.loads(self.state.read_text())
            self.assertEqual(durable['restoreBootId'], self.next_boot, 'the boot attempt must be durable before changing the runtime listener')
            self.sets.append(args)
            if self.fail_set: raise dns.RuntimeUnavailable('controlled runtime failure')
            self.port = int(args[3]); return ''
        return str(self.port) if args[-1] == 'listen-port' else PEER + '\t' + str(self.handshake)

    def verify(self):
        self.verified += 1
        self.assertEqual(self.original_config, CONFIG, 'legacy identity configuration must never be rewritten')

    def preserve(self, enroll=False, boot=None):
        return dns.preserve_listen_port(self.config, self.current, self.execute, self.verify,
                                       self.state, enroll, 10000, boot or self.boot)

    def test_first_proven_listener_is_saved_without_switching_port(self):
        self.assertTrue(self.preserve(True)['listenPortPersisted'])
        self.assertEqual(json.loads(self.state.read_text())['listenPort'], 40774)
        self.assertEqual(self.sets, [])
        self.assertTrue(self.preserve()['listenPortPersisted'])
        self.assertEqual(self.sets, [])

    def test_new_boot_restores_original_listener_once_without_config_change(self):
        self.preserve(True); self.port = 57841; self.handshake = 0
        self.assertTrue(self.preserve(boot=self.next_boot)['listenPortPersisted'])
        self.assertEqual(self.port, 40774)
        self.assertTrue(self.preserve(boot=self.next_boot)['listenPortPersisted'])
        self.assertEqual(len(self.sets), 1)
        self.assertEqual(self.original_config, CONFIG)

    def test_current_healthy_listener_is_adopted_without_flapping(self):
        self.preserve(True); self.port = 57841
        self.assertTrue(self.preserve(boot=self.next_boot)['listenPortPersisted'])
        self.assertEqual(json.loads(self.state.read_text())['listenPort'], 57841)
        self.assertEqual(self.sets, [])

    def test_same_boot_unproved_change_is_not_reversed(self):
        self.preserve(True); before = self.state.read_text(); self.port = 57841; self.handshake = 0
        self.assertFalse(self.preserve()['listenPortPersisted'])
        self.assertEqual(self.state.read_text(), before)
        self.assertEqual(self.sets, [])

    def test_failed_or_lost_runtime_attempt_is_not_repeated(self):
        self.preserve(True); self.port = 57841; self.handshake = 0; self.fail_set = True
        with self.assertRaises(dns.RuntimeUnavailable): self.preserve(boot=self.next_boot)
        self.assertEqual(json.loads(self.state.read_text())['restoreBootId'], self.next_boot)
        self.fail_set = False
        self.assertFalse(self.preserve(boot=self.next_boot)['listenPortPersisted'])
        self.assertEqual(len(self.sets), 1)
        self.assertEqual(self.port, 57841)

    def test_unproved_or_future_legacy_handshake_does_not_replace_saved_port(self):
        for stamp in [0, 9819, 10001]:
            self.handshake = stamp
            self.assertFalse(self.preserve(True)['listenPortPersisted'])
            self.assertFalse(self.state.exists())
        self.handshake = 10000
        self.assertTrue(self.preserve(True)['listenPortPersisted'])
        before = self.state.read_text(); self.port = 57841; self.handshake = 0
        self.assertFalse(self.preserve(True, self.next_boot)['listenPortPersisted'])
        self.assertEqual(self.state.read_text(), before)

    def test_new_explicit_config_pins_its_actual_listener_before_first_handshake(self):
        self.config = dns.configuration(CONFIG.replace('MTU = 1420', 'MTU = 1420\nListenPort = 40774'))
        self.handshake = 0
        self.assertTrue(self.preserve(True)['listenPortPersisted'])
        self.assertEqual(self.sets, [])
        self.port = 57841
        with self.assertRaises(ValueError): self.preserve(boot=self.next_boot)
        self.assertEqual(self.sets, [])

    def test_wrong_bound_identity_and_invalid_state_are_rejected_before_mutation(self):
        self.preserve(True); original = self.state.read_text(); self.port = 57841; self.handshake = 0
        for field, value in [('nodeId', self.next_boot), ('localPublicKey', PEER), ('peerPublicKey', LOCAL),
                             ('localAddress', '10.253.240.3/32'), ('allowedIp', '10.253.240.4/32'), ('port', 51821)]:
            saved = json.loads(original); saved['binding'][field] = value; self.state.write_text(json.dumps(saved))
            with self.assertRaises(ValueError): self.preserve(boot=self.next_boot)
        for field, value in [('version', True), ('listenPort', True), ('listenPort', 0), ('listenPort', 65536), ('bootId', 'bad'), ('restoreBootId', 0)]:
            saved = json.loads(original); saved[field] = value; self.state.write_text(json.dumps(saved))
            with self.assertRaises(ValueError): self.preserve(boot=self.next_boot)
        self.state.write_text(original[:-1] + ',"version":1}')
        with self.assertRaises(ValueError): self.preserve(boot=self.next_boot)
        self.assertEqual(self.sets, [])

    def test_identity_recheck_failure_preserves_runtime_and_original_state(self):
        self.preserve(True); before = self.state.read_text(); self.port = 57841; self.handshake = 0
        with patch.object(self, 'verify', side_effect=ValueError('identity changed')):
            with self.assertRaises(ValueError): self.preserve(boot=self.next_boot)
        self.assertEqual(self.state.read_text(), before)
        self.assertEqual(self.sets, [])


@unittest.skipUnless(hasattr(os, 'geteuid') and os.geteuid() == 0, 'root-owned file checks require Linux root')
class FileTests(unittest.TestCase):
    def test_existing_daemon_lock_reports_service_busy(self):
        with tempfile.TemporaryDirectory(prefix='incudal-dns-lock-', dir='/root') as directory:
            path = Path(directory) / 'lock'
            held = os.open(path, os.O_CREAT | os.O_RDWR, 0o600)
            waiting = os.open(path, os.O_RDWR)
            try:
                fcntl.flock(held, fcntl.LOCK_EX | fcntl.LOCK_NB)
                output = io.StringIO()
                with patch.object(dns.os, 'open', return_value=waiting), patch.object(dns.sys, 'argv', ['refresh', '--enroll']), redirect_stdout(output):
                    self.assertEqual(dns.main(), 1)
                self.assertEqual(json.loads(output.getvalue())['code'], 'HOST_GATEWAY_DNS_SERVICE_BUSY')
            finally:
                os.close(held)

    def test_explicit_enrollment_is_durable_idempotent_and_refuses_trust_change(self):
        with tempfile.TemporaryDirectory(prefix='incudal-dns-', dir='/root') as directory:
            root = Path(directory); config = root / 'config'; identity = root / 'identity'; binding = root / 'binding'
            config.write_text(CONFIG.replace('gateway.example.com', '8.8.4.4')); config.chmod(0o600)
            identity.write_text(IDENTITY); identity.chmod(0o600)
            value = {'schemaVersion': 1, 'nodeId': IDENTITY, 'localPublicKey': LOCAL, 'peerPublicKey': PEER,
                     'localAddress': '10.253.240.2/32', 'allowedIp': '10.253.240.1/32', 'hostname': 'gateway.example.com', 'port': 51820}
            run = lambda *_: LOCAL
            self.assertTrue(dns.enroll(value, config, identity, binding, run)['configurationChanged'])
            self.assertFalse(dns.enroll(value, config, identity, binding, run)['configurationChanged'])
            self.assertEqual(json.loads(binding.read_text()), value)
            self.assertEqual(binding.stat().st_mode & 0o777, 0o600)
            for name, changed in [('hostname', 'other.example.com'), ('peerPublicKey', LOCAL), ('localAddress', '10.253.240.3/32')]:
                with self.assertRaises(ValueError): dns.enroll({**value, name: changed}, config, identity, binding, run)
            # Simulate interrupted enrollment: binding written, config still has IP.
            config.write_text(CONFIG.replace('gateway.example.com', '8.8.4.4'))
            self.assertTrue(dns.enroll(value, config, identity, binding, run)['configurationChanged'])

    def test_protected_input_rejects_links_modes_and_hardlinks(self):
        with tempfile.TemporaryDirectory(prefix='incudal-dns-', dir='/root') as directory:
            root = Path(directory)
            file = root / 'config'
            file.write_text(CONFIG)
            file.chmod(0o600)
            self.assertEqual(dns.protected(file, 16384), CONFIG)
            file.chmod(0o644)
            with self.assertRaises(ValueError):
                dns.protected(file, 16384)
            file.chmod(0o600)
            link = root / 'link'
            link.symlink_to(file)
            with self.assertRaises(OSError):
                dns.protected(link, 16384)
            os.link(file, root / 'hardlink')
            with self.assertRaises(ValueError):
                dns.protected(file, 16384)


if __name__ == '__main__':
    unittest.main()
