"""Disposable loopback adapter for the real restricted relay and Fastify API.

Only the fixture maps the product's immutable 127.0.0.1:3001 upstream to an
ephemeral loopback test port. It never runs installation or root file helpers.
"""
import importlib.util
import ipaddress
import os
from pathlib import Path
import ssl
import sys
import threading
import types

if os.name == 'nt':
    sys.modules.setdefault('fcntl', types.SimpleNamespace())
spec = importlib.util.spec_from_file_location('relay', Path(__file__).resolve().parents[2] / 'onboarding-gateway.py')
relay = importlib.util.module_from_spec(spec); spec.loader.exec_module(relay)
port = int(sys.argv[1])
assert 1024 < port < 65536
original = relay.http.client.HTTPConnection


def connection(host, upstream_port, **kwargs):
    assert host == '127.0.0.1' and upstream_port == 3001
    return original('127.0.0.1', port, **kwargs)


relay.http.client.HTTPConnection = connection
tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
tls.minimum_version = ssl.TLSVersion.TLSv1_2
tls.load_cert_chain(sys.argv[2], sys.argv[3])
with relay.HeartbeatRelayServer(('127.0.0.1', 0), ipaddress.ip_network('127.0.0.0/8'), tls) as server:
    thread = threading.Thread(target=server.serve_forever, kwargs={'poll_interval': .05})
    thread.start()
    print('READY ' + str(server.server_address[1]), flush=True)
    sys.stdin.buffer.read(1)
    server.shutdown(); thread.join(5)
    assert not thread.is_alive()
