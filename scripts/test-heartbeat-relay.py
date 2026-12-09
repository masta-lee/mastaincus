#!/usr/bin/env python3
"""Real bounded loopback TLS relay; root/system installation is never invoked."""
import base64
import hashlib
import hmac
import http.client
import http.server
import importlib.util
import ipaddress
import json
import os
from pathlib import Path
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import types
import unittest
from unittest.mock import patch

if os.name == 'nt': sys.modules.setdefault('fcntl', types.SimpleNamespace())
spec = importlib.util.spec_from_file_location('heartbeat_gateway', Path(__file__).with_name('onboarding-gateway.py'))
gateway = importlib.util.module_from_spec(spec); spec.loader.exec_module(gateway)
SECRET = b'isolated-relay-fixture'


class RelayTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.directory = tempfile.TemporaryDirectory(prefix='heartbeat-relay-fixture-')
        cls.root = Path(cls.directory.name)
        for name, ip in [('loopback', '127.0.0.1'), ('material', '10.253.24.1')]:
            subprocess.run([os.environ.get('REVIEW_OPENSSL', 'openssl'), 'req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '1',
                '-subj', '/CN=isolated relay fixture', '-addext', 'subjectAltName=IP:' + ip,
                '-keyout', str(cls.root / (name + '.key')), '-out', str(cls.root / (name + '.crt'))],
                check=True, capture_output=True, timeout=15)

    @classmethod
    def tearDownClass(cls): cls.directory.cleanup()

    def setUp(self):
        self.calls, self.response_size, self.trickle = [], 0, False
        testcase = self
        class Upstream(http.server.BaseHTTPRequestHandler):
            def log_message(self, *_): pass
            def do_POST(self):
                body = self.rfile.read(int(self.headers['Content-Length']))
                testcase.calls.append((self.path, dict(self.headers), body))
                status = 401 if self.headers['x-incudal-signature'] == 'invalid-fixture' else 200
                output = b'x' * testcase.response_size if testcase.response_size else b'{"ok":true}'
                self.send_response(status)
                self.send_header('Content-Length', str(len(output)))
                self.send_header('Content-Type', 'application/json')
                self.send_header('x-incudal-response-signature', hmac.new(SECRET, b'payincus/agent-response/v1\nfixture-nonce\n' + output, hashlib.sha256).hexdigest())
                self.send_header('Retry-After', '30'); self.send_header('Set-Cookie', 'fixture-must-not-forward')
                self.end_headers()
                try:
                    if testcase.trickle:
                        for byte in output:
                            self.wfile.write(bytes([byte])); self.wfile.flush(); time.sleep(.7)
                    else: self.wfile.write(output)
                except (OSError, ValueError): pass
        self.upstream = http.server.ThreadingHTTPServer(('127.0.0.1', 0), Upstream)
        self.upstream.daemon_threads = True
        self.upstream_thread = threading.Thread(target=self.upstream.serve_forever, kwargs={'poll_interval': .02})
        self.upstream_thread.start()
        original = http.client.HTTPConnection
        def fixed_connection(host, port, **kwargs):
            self.assertEqual((host, port), ('127.0.0.1', 3001))
            return original('127.0.0.1', self.upstream.server_address[1], **kwargs)
        self.connection_patch = patch.object(gateway.http.client, 'HTTPConnection', side_effect=fixed_connection)
        self.connection_patch.start()
        tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); tls.minimum_version = ssl.TLSVersion.TLSv1_2
        tls.load_cert_chain(str(self.root / 'loopback.crt'), str(self.root / 'loopback.key'))
        self.server = gateway.HeartbeatRelayServer(('127.0.0.1', 0), ipaddress.ip_network('127.0.0.0/8'), tls)
        self.thread = threading.Thread(target=self.server.serve_forever, kwargs={'poll_interval': .02})
        self.thread.start()
        self.client_tls = ssl.create_default_context(cafile=str(self.root / 'loopback.crt'))
        self.headers = {'x-incudal-agent-id': 'fixture-agent', 'x-incudal-timestamp': '1', 'x-incudal-nonce': 'fixture-nonce',
            'x-incudal-body-sha256': 'a' * 64, 'x-incudal-signature': 'fixture-original-signature'}

    def tearDown(self):
        self.server.shutdown(); self.thread.join(5); self.server.server_close()
        self.upstream.shutdown(); self.upstream_thread.join(5); self.upstream.server_close()
        self.connection_patch.stop()
        self.assertFalse(self.thread.is_alive()); self.assertEqual(self.server.slots._value, 32)

    def call(self, path=None, method='POST', body=b'{"fixture":1}', headers=None):
        client = http.client.HTTPSConnection('127.0.0.1', self.server.server_address[1], context=self.client_tls, timeout=5)
        try:
            client.request(method, path or gateway.HEARTBEAT_PATH, body, {**self.headers, **(headers or {})})
            response = client.getresponse(); return response.status, dict(response.getheaders()), response.read()
        finally: client.close()

    def raw(self, request):
        with socket.create_connection(self.server.server_address, timeout=5) as sock, self.client_tls.wrap_socket(sock, server_hostname='127.0.0.1') as connection:
            connection.sendall(request)
            response = http.client.HTTPResponse(connection); response.begin(); return response.status, response.read()

    def test_exact_path_fixed_upstream_original_bytes_and_response_mac(self):
        body = b'{ "fixture": 1, "body": "original-bytes" }'
        status, headers, output = self.call(body=body, headers={'x-forwarded-host': 'foreign.invalid', 'Host': 'foreign.invalid'})
        self.assertEqual(status, 200); self.assertEqual(output, b'{"ok":true}')
        path, upstream_headers, received = self.calls[0]
        self.assertEqual(path, gateway.HEARTBEAT_PATH); self.assertEqual(received, body)
        for name, value in self.headers.items(): self.assertEqual(upstream_headers[name], value)
        self.assertEqual(upstream_headers['Host'], '127.0.0.1:3001')
        self.assertNotIn('x-forwarded-host', upstream_headers); self.assertNotIn('Set-Cookie', headers)
        self.assertEqual(headers['Retry-After'], '30')
        self.assertEqual(headers['x-incudal-response-signature'], hmac.new(SECRET, b'payincus/agent-response/v1\nfixture-nonce\n' + output, hashlib.sha256).hexdigest())
        for path in ['/api/admin', gateway.HEARTBEAT_PATH + '?target=foreign', 'http://foreign.invalid/api/agent/heartbeat']:
            self.assertEqual(self.call(path=path)[0], 404)
        for method in ['GET', 'HEAD', 'PUT', 'DELETE', 'CONNECT']:
            self.assertIn(self.call(method=method)[0], [404, 405])
        self.assertEqual(len(self.calls), 1)

    def test_headers_body_limit_chunking_duplicates_and_auth_rejection(self):
        headers = b''.join(name.encode() + b': ' + value.encode() + b'\r\n' for name, value in self.headers.items())
        start = b'POST /api/agent/heartbeat HTTP/1.1\r\nHost: fixture\r\n' + headers
        for extra, status in [(b'Content-Length: 1048577\r\n', 413), (b'Content-Length: 2\r\nContent-Length: 2\r\n', 413),
                (b'Content-Length: 2\r\nTransfer-Encoding: chunked\r\n', 400), (b'Content-Length: 2\r\nx-incudal-nonce: second\r\n', 400)]:
            self.assertEqual(self.raw(start + extra + b'\r\n{}')[0], status)
        self.assertEqual(self.call(headers={'x-incudal-signature': 'x' * 257})[0], 400)
        self.assertEqual(len(self.calls), 0)
        self.assertEqual(self.call(headers={'x-incudal-signature': 'invalid-fixture'})[0], 401)

    def test_response_limit_has_no_unbounded_buffer(self):
        self.response_size = 1024 * 1024 + 1
        status, _, output = self.call()
        self.assertEqual(status, 502); self.assertEqual(output, b'')

    def test_slow_headers_and_tls_handshakes_share_four_second_lifetime(self):
        began = time.monotonic()
        with socket.create_connection(self.server.server_address, timeout=5) as sock, self.client_tls.wrap_socket(sock, server_hostname='127.0.0.1') as connection:
            connection.sendall(b'POST /api/agent/heartbeat HTTP/1.1\r\nX-Fixture: ')
            for _ in range(5):
                time.sleep(.7)
                try: connection.sendall(b'x')
                except OSError: break
            self.assertEqual(connection.recv(1), b'')
        self.assertLess(time.monotonic() - began, 4.8); self.assertEqual(len(self.calls), 0)
        connections = [socket.create_connection(self.server.server_address, timeout=5) for _ in range(33)]
        try:
            deadline = time.monotonic() + 2
            while self.server.slots._value > 0 and time.monotonic() < deadline: time.sleep(.02)
            self.assertEqual(self.server.slots._value, 0)
            connections[-1].settimeout(1); self.assertEqual(connections[-1].recv(1), b'')
        finally:
            for connection in connections: connection.close()

    def test_slow_upstream_is_also_canceled_by_connection_lifetime(self):
        self.trickle = True
        began = time.monotonic()
        with self.assertRaises((OSError, http.client.HTTPException)): self.call()
        self.assertLess(time.monotonic() - began, 4.8)
        deadline = time.monotonic() + 1
        while self.server.slots._value != 32 and time.monotonic() < deadline: time.sleep(.02)
        self.assertEqual(self.server.slots._value, 32)

    def test_coordination_capability_fails_closed_without_breaking_old_status(self):
        source = b'# exact current fixed coordinator\n'
        with patch.object(gateway, 'read_protected_state', return_value=source) as reader:
            self.assertEqual(gateway.maintenance_coordination_capability(), {'maintenanceCoordinationVersion': 2, 'maintenanceCoordinatorHash': hashlib.sha256(source).hexdigest()})
            self.assertEqual(reader.call_args.args[1], 131072)
        for failure in [FileNotFoundError(), PermissionError(), ValueError('untrusted')]:
            with patch.object(gateway, 'read_protected_state', side_effect=failure): self.assertEqual(gateway.maintenance_coordination_capability(), {})
        with patch.object(gateway, 'read_protected_state', return_value=b''): self.assertEqual(gateway.maintenance_coordination_capability(), {})

    def test_material_is_public_strict_and_binds_current_gateway_and_certificate(self):
        certificate = (self.root / 'material.crt').read_text()
        value = {'version': 1, 'platformId': '11111111-1111-4111-8111-111111111111', 'url': 'https://10.253.24.1:9444',
            'certificate': certificate, 'certificateSha256': hashlib.sha256(ssl.PEM_cert_to_DER_cert(certificate)).hexdigest(),
            'network': '10.253.16.0/20', 'gatewayPublicKey': base64.b64encode(b'x'*32).decode()}
        (self.root / 'heartbeat-relay.crt').write_text(certificate)
        current = dict(value)
        def read(path, *_args, **_kwargs): return json.dumps(current).encode() if path.name.endswith('.pub') else certificate.encode()
        with patch.object(gateway, 'HEARTBEAT_CERTS', self.root), patch.object(gateway, 'read_protected_state', side_effect=read):
            self.assertEqual(gateway.heartbeat_material(ipaddress.ip_interface('10.253.24.1/20'), value['gatewayPublicKey']), value)
            for change in [{'version': True}, {'extra': 1}, {'url': 'https://10.253.24.2:9444'}, {'certificateSha256': '0'*64},
                    {'gatewayPublicKey': base64.b64encode(b'\0'*32).decode()}, {'network': []}]:
                current = {**value, **change}
                with self.subTest(change=list(change)), self.assertRaises((ValueError, TypeError)): gateway.heartbeat_material(ipaddress.ip_interface('10.253.24.1/20'), value['gatewayPublicKey'])


if __name__ == '__main__': unittest.main()
