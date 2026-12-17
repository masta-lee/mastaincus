#!/usr/bin/env python3
"""Refresh only the existing managed WireGuard peer's DNS endpoint.

No remote configuration is accepted. Local root-owned onboarding identity,
private key, peer identity, port and management routes remain authoritative.
"""
import base64
import fcntl
import ipaddress
import json
import os
import re
import stat
import subprocess
import sys
import time
import tempfile
import socket
import hashlib
from pathlib import Path

CONFIG = Path('/etc/wireguard/incudal-mgmt.conf')
IDENTITY = Path('/etc/incudal-onboarding-id')
ENROLLMENT = Path('/etc/incudal-gateway-dns.json')
ENROLLMENT_FIELDS = {'schemaVersion', 'nodeId', 'localPublicKey', 'peerPublicKey', 'localAddress', 'allowedIp', 'hostname', 'port'}
PORT_STATE = Path('/var/lib/incudal-gateway-dns/listen-port.json')
PORT_IDENTITY_FIELDS = ENROLLMENT_FIELDS - {'hostname', 'schemaVersion'}


class EndpointResolutionError(ValueError):
    pass


class RuntimeUnavailable(ValueError):
    pass


class UdpProbeUnavailable(ValueError):
    pass


def strict_object(pairs):
    result = {}
    for name, value in pairs:
        require(name not in result)
        result[name] = value
    return result


def require(value):
    if not value:
        raise ValueError('HOST_GATEWAY_ENDPOINT_REJECTED')


def protected(path, limit):
    for parent in path.parents:
        info = parent.lstat()
        require(stat.S_ISDIR(info.st_mode) and info.st_uid == 0 and not info.st_mode & 0o022)
    descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(descriptor, 'rb') as handle:
        info = os.fstat(handle.fileno())
        require(stat.S_ISREG(info.st_mode) and info.st_uid == 0 and info.st_nlink == 1 and not info.st_mode & 0o077 and info.st_size <= limit)
        value = handle.read(limit + 1)
        require(len(value) <= limit)
        return value.decode()


def public_ipv4(value):
    address = ipaddress.IPv4Address(value)
    require(str(address) == value and address.is_global and not address.is_multicast)
    return value


def endpoint(value):
    match = re.fullmatch(r'([a-zA-Z0-9.-]+):([0-9]{1,5})', value)
    require(match and 1 <= int(match[2]) <= 65535)
    host = match[1].lower()
    if re.fullmatch(r'[0-9.]+', host):
        public_ipv4(host)
    else:
        require(1 < len(host.split('.')) and len(host) <= 253 and not host.endswith(('.local', '.localhost', '.internal', '.invalid', '.test')) and
                all(re.fullmatch(r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?', label) for label in host.split('.')))
    return host, int(match[2])


def key(value):
    require(re.fullmatch(r'[A-Za-z0-9+/]{43}=', value))
    decoded = base64.b64decode(value, validate=True)
    require(len(decoded) == 32 and any(decoded) and base64.b64encode(decoded).decode() == value)
    return value


def configuration(raw):
    sections = {'Interface': {}, 'Peer': {}}
    current = None
    seen = set()
    for line in raw.splitlines():
        line = line.strip()
        if not line or line.startswith('#'):
            continue
        if line in ['[Interface]', '[Peer]']:
            current = line[1:-1]
            require(current not in seen)
            seen.add(current)
            continue
        require(current and '=' in line)
        name, value = (part.strip() for part in line.split('=', 1))
        allowed = ['PrivateKey', 'Address', 'MTU', 'ListenPort'] if current == 'Interface' else ['PublicKey', 'Endpoint', 'AllowedIPs', 'PersistentKeepalive', 'PresharedKey']
        require(name in allowed and name not in sections[current] and value)
        sections[current][name] = value
    require(seen == {'Interface', 'Peer'})
    interface, peer = sections['Interface'], sections['Peer']
    require(all(name in interface for name in ['PrivateKey', 'Address']) and all(name in peer for name in ['PublicKey', 'Endpoint', 'AllowedIPs']))
    key(interface['PrivateKey'])
    key(peer['PublicKey'])
    if 'PresharedKey' in peer:
        key(peer['PresharedKey'])
    listen_port = None
    if 'ListenPort' in interface:
        require(re.fullmatch(r'[1-9][0-9]{0,4}', interface['ListenPort']) and int(interface['ListenPort']) <= 65535)
        listen_port = int(interface['ListenPort'])
    local = ipaddress.IPv4Interface(interface['Address'])
    control = ipaddress.IPv4Network(peer['AllowedIPs'])
    require(local.network.prefixlen == 32 and control.prefixlen == 32 and str(local.ip).startswith('10.') and
            str(control.network_address).startswith('10.') and local.ip != control.network_address)
    host, port = endpoint(peer['Endpoint'])
    return {'privateKey': interface['PrivateKey'], 'publicKey': peer['PublicKey'], 'host': host, 'port': port,
            'localAddress': str(local), 'allowedIp': str(control), 'listenPort': listen_port}


def binding(config, node_id, execute):
    local_public = execute('/usr/bin/wg', ['pubkey'], (config['privateKey'] + '\n').encode())
    key(local_public)
    return {'schemaVersion': 1, 'nodeId': node_id, 'localPublicKey': local_public, 'peerPublicKey': config['publicKey'],
            'localAddress': config['localAddress'], 'allowedIp': config['allowedIp'], 'hostname': config['host'], 'port': config['port']}


def validate_enrollment(value):
    require(isinstance(value, dict) and set(value) == ENROLLMENT_FIELDS)
    require(type(value['schemaVersion']) is int and value['schemaVersion'] == 1 and
            isinstance(value['nodeId'], str) and re.fullmatch(r'[a-f0-9]{8}-(?:[a-f0-9]{4}-){3}[a-f0-9]{12}', value['nodeId']))
    key(value['localPublicKey']); key(value['peerPublicKey'])
    require(type(value['port']) is int and isinstance(value['hostname'], str))
    host, port = endpoint(value['hostname'] + ':' + str(value['port']))
    require(host == value['hostname'] and port == value['port'] and not re.fullmatch(r'[0-9.]+', host))
    local = ipaddress.IPv4Interface(value['localAddress']); control = ipaddress.IPv4Network(value['allowedIp'])
    require(str(local) == value['localAddress'] and str(control) == value['allowedIp'] and local.network.prefixlen == 32 and control.prefixlen == 32 and
            str(local.ip).startswith('10.') and str(control.network_address).startswith('10.') and local.ip != control.network_address)
    return value


def stored_enrollment(value):
    require(isinstance(value, dict) and set(value) in [ENROLLMENT_FIELDS, ENROLLMENT_FIELDS | {'revision', 'previousHostname'}])
    base = validate_enrollment({name: value[name] for name in ENROLLMENT_FIELDS})
    if 'revision' in value:
        require(type(value['revision']) is int and 0 <= value['revision'] < 2 ** 53)
        previous = value['previousHostname']
        require(previous is None or isinstance(previous, str) and endpoint(previous + ':' + str(base['port']))[0] == previous)
    return value


def atomic_file(path, value):
    # The parent and destination are checked before publishing; the destination
    # can never redirect the replacement to a symlink target.
    for parent in path.parents:
        info = parent.lstat()
        require(stat.S_ISDIR(info.st_mode) and info.st_uid == 0 and not info.st_mode & 0o022)
    descriptor, temporary = tempfile.mkstemp(prefix='.incudal-dns-', dir=path.parent)
    try:
        with os.fdopen(descriptor, 'wb') as handle:
            os.fchmod(handle.fileno(), 0o600)
            handle.write(value.encode()); handle.flush(); os.fsync(handle.fileno())
        if path.exists() or path.is_symlink():
            protected(path, 16384)
        os.replace(temporary, path)
        directory = os.open(path.parent, os.O_DIRECTORY | os.O_RDONLY | os.O_NOFOLLOW)
        try: os.fsync(directory)
        finally: os.close(directory)
    finally:
        if os.path.exists(temporary): os.unlink(temporary)


def current_boot_id():
    value = Path('/proc/sys/kernel/random/boot_id').read_text().strip()
    require(re.fullmatch(r'[a-f0-9]{8}-(?:[a-f0-9]{4}-){3}[a-f0-9]{12}', value))
    return value


def listen_port(execute):
    value = execute('/usr/bin/wg', ['show', 'incudal-mgmt', 'listen-port'])
    require(re.fullmatch(r'[1-9][0-9]{0,4}', value) and int(value) <= 65535)
    return int(value)


def fresh_handshake(config, execute, now):
    fields = execute('/usr/bin/wg', ['show', 'incudal-mgmt', 'latest-handshakes']).split()
    require(len(fields) == 2 and fields[0] == config['publicKey'] and re.fullmatch(r'0|[1-9][0-9]{0,12}', fields[1]))
    stamp = int(fields[1])
    # WireGuard rekeys every two minutes; encrypted keepalives do not update
    # latest-handshakes. Future timestamps remain invalid evidence.
    return stamp > 0 and 0 <= now - stamp <= 180


def read_port_state(path, current):
    raw = protected(path, 4096)
    value = json.loads(raw, object_pairs_hook=strict_object)
    require(isinstance(value, dict) and set(value) == {'version', 'binding', 'listenPort', 'bootId', 'restoreBootId'})
    require(type(value['version']) is int and value['version'] == 1 and
            value['binding'] == {name: current[name] for name in PORT_IDENTITY_FIELDS} and
            type(value['listenPort']) is int and 1 <= value['listenPort'] <= 65535)
    for name in ['bootId', 'restoreBootId']:
        require(name == 'restoreBootId' and value[name] is None or isinstance(value[name], str) and
                re.fullmatch(r'[a-f0-9]{8}-(?:[a-f0-9]{4}-){3}[a-f0-9]{12}', value[name]))
    return raw, value


def preserve_listen_port(config, current, execute, verify, state_path=PORT_STATE, enroll=False, now=None, boot_id=None):
    """Keep a proven listener without rewriting legacy WireGuard identity files.

    An unproved port is restored at most once after a different system boot.
    A healthy current listener is adopted, and a same-boot change is never
    repeatedly reversed. The attempt is durable before the runtime command.
    """
    now = time.time() if now is None else now
    restored = False
    exists = state_path.exists() or state_path.is_symlink()
    if not exists and not enroll:
        return {'listenPortPersisted': False, 'listenPortReason': 'not-enrolled'}
    boot_id = current_boot_id() if boot_id is None else boot_id
    port = listen_port(execute)
    raw, saved = read_port_state(state_path, current) if exists else (None, None)
    if config['listenPort'] is not None:
        require(port == config['listenPort'] and (saved is None or saved['listenPort'] == port))
    if enroll:
        if config['listenPort'] is None and not fresh_handshake(config, execute, now):
            return {'listenPortPersisted': False, 'listenPortReason': 'handshake-pending'}
        value = {'version': 1, 'binding': {name: current[name] for name in PORT_IDENTITY_FIELDS},
                 'listenPort': port, 'bootId': boot_id, 'restoreBootId': None}
    elif port == saved['listenPort']:
        value = {**saved, 'bootId': boot_id}
    elif fresh_handshake(config, execute, now):
        value = {**saved, 'listenPort': port, 'bootId': boot_id, 'restoreBootId': None}
    elif saved['bootId'] == boot_id or saved['restoreBootId'] == boot_id:
        return {'listenPortPersisted': False, 'listenPortReason': 'runtime-port-changed'}
    else:
        verify()
        require(protected(state_path, 4096) == raw)
        saved = {**saved, 'restoreBootId': boot_id}
        atomic_file(state_path, json.dumps(saved, separators=(',', ':')))
        execute('/usr/bin/wg', ['set', 'incudal-mgmt', 'listen-port', str(saved['listenPort'])])
        restored = True
        require(listen_port(execute) == saved['listenPort'])
        port = saved['listenPort']
        value = {**saved, 'bootId': boot_id}
        raw = protected(state_path, 4096)
    verify()
    if raw is not None:
        require(protected(state_path, 4096) == raw)
    if saved != value or raw is None:
        atomic_file(state_path, json.dumps(value, separators=(',', ':')))
    return {'listenPortPersisted': True, 'listenPortRestored': restored,
            'customerRoutesChanged': False}


def trusted_runtime_file(path, limit=65536):
    for parent in path.parents:
        info = parent.lstat()
        require(stat.S_ISDIR(info.st_mode) and info.st_uid == 0 and not info.st_mode & 0o022)
    descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(descriptor, 'rb') as handle:
        info = os.fstat(handle.fileno())
        require(stat.S_ISREG(info.st_mode) and info.st_uid == 0 and info.st_nlink == 1 and not info.st_mode & 0o022 and info.st_size <= limit)
        value = handle.read(limit + 1)
        require(len(value) == info.st_size and len(value) <= limit)
        return value


def probe_management_udp(value, config_path=CONFIG, identity_path=IDENTITY, state_path=PORT_STATE, execute=None, socket_factory=None):
    """Read-only admission probe over the existing pinned WireGuard identity."""
    execute = execute or command; socket_factory = socket_factory or socket.socket
    require(isinstance(value, dict) and set(value) == {'nodeId', 'localPublicKey', 'peerPublicKey', 'nonce', 'responseNonce', 'scriptHash', 'gatewayPort'})
    require(isinstance(value['nonce'], str) and re.fullmatch(r'[a-f0-9]{32}', value['nonce']) and
            isinstance(value['responseNonce'], str) and re.fullmatch(r'[a-f0-9]{32}', value['responseNonce']) and
            isinstance(value['scriptHash'], str) and re.fullmatch(r'[a-f0-9]{64}', value['scriptHash']) and
            type(value['gatewayPort']) is int and 1 <= value['gatewayPort'] <= 65535)
    identity = protected(identity_path, 64).strip(); original = protected(config_path, 16384)
    config = configuration(original); current = binding(config, identity, execute)
    require(identity == value['nodeId'] and current['localPublicKey'] == value['localPublicKey'] and
            current['peerPublicKey'] == value['peerPublicKey'] and config['port'] == value['gatewayPort'])
    require(execute('/usr/bin/wg', ['show', 'incudal-mgmt', 'public-key']) == current['localPublicKey'] and
            execute('/usr/bin/wg', ['show', 'incudal-mgmt', 'peers']) == current['peerPublicKey'] and
            execute('/usr/bin/wg', ['show', 'incudal-mgmt', 'allowed-ips']).split() == [current['peerPublicKey'], current['allowedIp']])
    addresses = json.loads(execute('/sbin/ip', ['-j', '-4', 'address', 'show', 'dev', 'incudal-mgmt']))
    require(isinstance(addresses, list) and len(addresses) == 1 and
            [(row.get('local'), row.get('prefixlen')) for row in addresses[0].get('addr_info', []) if row.get('family') == 'inet'] ==
            [(current['localAddress'].split('/')[0], 32)])
    port = listen_port(execute)
    if config['listenPort'] is not None:
        require(port == config['listenPort'])
    else:
        _, saved = read_port_state(state_path, current)
        require(saved['listenPort'] == port and hashlib.sha256(trusted_runtime_file(Path('/usr/local/libexec/incudal-gateway-dns'))).hexdigest() == value['scriptHash'])
        if Path('/usr/bin/systemctl').exists():
            unit = trusted_runtime_file(Path('/etc/systemd/system/incudal-gateway-dns.service')).decode()
            require('# payincus-host-gateway-dns-v1' in unit and
                    'ExecStart=/usr/bin/python3 -I -B /usr/local/libexec/incudal-gateway-dns --serve' in unit and
                    'ReadWritePaths=/run /var/lib/incudal-gateway-dns' in unit)
            require(execute('/usr/bin/systemctl', ['is-enabled', 'incudal-gateway-dns.service']) == 'enabled' and
                    execute('/usr/bin/systemctl', ['is-active', 'incudal-gateway-dns.service']) == 'active')
        else:
            unit = trusted_runtime_file(Path('/etc/init.d/incudal-gateway-dns')).decode()
            require('# payincus-host-gateway-dns-v1' in unit and 'command_args="-I -B /usr/local/libexec/incudal-gateway-dns --serve"' in unit)
            require(re.search(r'(?m)^\s*incudal-gateway-dns\s+\|\s+default\s*$', execute('/sbin/rc-update', ['show', 'default'])))
            execute('/sbin/rc-service', ['incudal-gateway-dns', 'status'])
    fields = execute('/usr/bin/wg', ['show', 'incudal-mgmt', 'endpoints']).split()
    require(len(fields) == 2 and fields[0] == current['peerPublicKey'])
    target, destination_port = endpoint(fields[1]); public_ipv4(target)
    # The runtime endpoint must still be the address the configured hostname
    # resolves to. This catches a stale WireGuard endpoint after DNS changes.
    try: resolved = resolve(config['host'])
    except EndpointResolutionError: raise UdpProbeUnavailable('HOST_GATEWAY_DNS_LOOKUP_FAILED') from None
    if resolved != target: raise UdpProbeUnavailable('HOST_GATEWAY_ENDPOINT_STALE')
    require(destination_port == value['gatewayPort'] and protected(config_path, 16384) == original and protected(identity_path, 64).strip() == identity)
    # A fresh authenticated WireGuard handshake is a real UDP round trip over
    # the pinned management identity. It remains valid where endpoint-dependent
    # NAT rejects a separate plaintext tuple in one or both directions.
    if not fresh_handshake(config, execute, time.time()): raise UdpProbeUnavailable('HOST_GATEWAY_UDP_PROBE_FAILED')
    with socket_factory(socket.AF_INET, socket.SOCK_DGRAM) as probe:
        probe.bind(('0.0.0.0', 0)); source_port = probe.getsockname()[1]
        require(type(source_port) is int and 1 <= source_port <= 65535 and source_port != port)
        probe.settimeout(2)
        round_trip = False
        for _ in range(3):
            probe.sendto(('incudal-management-probe-v1:' + value['nonce']).encode(), (target, destination_port))
            try: response, sender = probe.recvfrom(1024)
            except socket.timeout: continue
            if response == ('incudal-management-response-v1:' + value['responseNonce']).encode() and sender == (target, destination_port):
                round_trip = True; break
        # New plaintext tuples can be impossible behind the same NAT mapping
        # that carries WireGuard. The gateway independently requires its own
        # fresh authenticated handshake before accepting this fallback.
    require(listen_port(execute) == port and protected(config_path, 16384) == original and protected(identity_path, 64).strip() == identity and
            execute('/usr/bin/wg', ['show', 'incudal-mgmt', 'public-key']) == current['localPublicKey'] and
            execute('/usr/bin/wg', ['show', 'incudal-mgmt', 'peers']) == current['peerPublicKey'] and
            execute('/usr/bin/wg', ['show', 'incudal-mgmt', 'allowed-ips']).split() == [current['peerPublicKey'], current['allowedIp']])
    if not fresh_handshake(config, execute, time.time()): raise UdpProbeUnavailable('HOST_GATEWAY_UDP_PROBE_FAILED')
    return {'nodeId': identity, 'nonce': value['nonce'], 'sourcePort': source_port, 'listenPortPinned': True, 'udpRoundTripVerified': True}


def enroll(value, config_path=CONFIG, identity_path=IDENTITY, enrollment_path=ENROLLMENT, execute=None):
    execute = execute or command
    desired = validate_enrollment(value)
    node_id = protected(identity_path, 64).strip()
    original = protected(config_path, 16384)
    config = configuration(original)
    current = binding(config, node_id, execute)
    require(all(current[name] == desired[name] for name in ['schemaVersion', 'nodeId', 'localPublicKey', 'peerPublicKey', 'localAddress', 'allowedIp', 'port']))
    if enrollment_path.exists() or enrollment_path.is_symlink():
        saved = validate_enrollment(json.loads(protected(enrollment_path, 4096), object_pairs_hook=strict_object))
        # Re-enrollment cannot replace trust or silently change the permanent
        # domain. A partial old request may resume publishing its own endpoint.
        require(saved == desired)
        require(config['host'] == desired['hostname'] or re.fullmatch(r'[0-9.]+', config['host']))
    require(protected(config_path, 16384) == original and protected(identity_path, 64).strip() == node_id)
    # Publish the durable binding first. A crash before config replacement fails
    # closed in the daemon and the same explicit request can finish the update.
    atomic_file(enrollment_path, json.dumps(desired, separators=(',', ':')))
    updated, count = re.subn(r'(?m)^(\s*Endpoint\s*=\s*)[^\r\n]+$', lambda match: match[1] + desired['hostname'] + ':' + str(desired['port']), original)
    require(count == 1)
    if updated != original: atomic_file(config_path, updated)
    return {'enrolled': True, 'configurationChanged': updated != original, 'keysAndRoutesPreserved': True}


def migrate(value, config_path=CONFIG, identity_path=IDENTITY, enrollment_path=ENROLLMENT, execute=None):
    """Explicit monotonic hostname-only migration under the same enrolled identity.

    The controller's persisted revision history supplies the old-value CAS. A
    legacy unversioned enroll cannot overwrite this durable migration record.
    """
    execute = execute or command
    require(isinstance(value, dict) and set(value) == {'binding', 'revision', 'previous'})
    desired = validate_enrollment(value['binding'])
    revision = value['revision']
    require(type(revision) is int and 0 <= revision < 2 ** 53 and isinstance(value['previous'], list) and len(value['previous']) <= 64)
    previous = []
    for row in value['previous']:
        require(isinstance(row, dict) and set(row) == {'hostname', 'revision'} and type(row['revision']) is int and 0 <= row['revision'] < revision)
        host, _ = endpoint(row['hostname'] + ':' + str(desired['port']))
        require(host == row['hostname'] and not re.fullmatch(r'[0-9.]+', host))
        previous.append((host, row['revision']))
    require(len({item[1] for item in previous}) == len(previous))
    node_id = protected(identity_path, 64).strip()
    original = protected(config_path, 16384)
    config = configuration(original)
    current = binding(config, node_id, execute)
    immutable = ENROLLMENT_FIELDS - {'hostname'}
    require(all(current[name] == desired[name] for name in immutable))
    saved_raw = None
    if enrollment_path.exists() or enrollment_path.is_symlink():
        saved_raw = protected(enrollment_path, 4096)
        saved = stored_enrollment(json.loads(saved_raw, object_pairs_hook=strict_object))
        require(all(saved[name] == desired[name] for name in immutable))
        old_revision = saved.get('revision', 0)
        require(revision >= old_revision)
        require(config['host'] == saved['hostname'] or config['host'] == saved.get('previousHostname') or
                'revision' not in saved and re.fullmatch(r'[0-9.]+', config['host']))
        if revision == old_revision:
            require(saved['hostname'] == desired['hostname'])
        else:
            require((saved['hostname'], old_revision) in previous or 'revision' not in saved and
                    (saved['hostname'] == desired['hostname'] or any(host == saved['hostname'] for host, _ in previous)))
    else:
        require(config['host'] == desired['hostname'] or re.fullmatch(r'[0-9.]+', config['host']) or any(host == config['host'] for host, _ in previous))
    require(protected(config_path, 16384) == original and protected(identity_path, 64).strip() == node_id)
    if saved_raw is not None:
        require(protected(enrollment_path, 4096) == saved_raw)
    # Persist before publishing the config; previousHostname is a root-owned,
    # identity-checked continuation of this exact revision after interruption.
    record = {**desired, 'revision': revision, 'previousHostname': config['host'] if config['host'] != desired['hostname'] else None}
    atomic_file(enrollment_path, json.dumps(record, separators=(',', ':')))
    updated, count = re.subn(r'(?m)^(\s*Endpoint\s*=\s*)[^\r\n]+$', lambda match: match[1] + desired['hostname'] + ':' + str(desired['port']), original)
    require(count == 1)
    if updated != original:
        atomic_file(config_path, updated)
    return {'enrolled': True, 'configurationChanged': updated != original, 'revision': revision, 'keysAndRoutesPreserved': True}


def command(program, args, data=None):
    try:
        result = subprocess.run([program, *args], input=data, capture_output=True, timeout=10, check=False,
                                env={'PATH': '/usr/sbin:/usr/bin:/sbin:/bin', 'LC_ALL': 'C'})
    except (OSError, subprocess.SubprocessError):
        raise RuntimeUnavailable('HOST_GATEWAY_DNS_RUNTIME_UNAVAILABLE') from None
    if result.returncode != 0:
        raise RuntimeUnavailable('HOST_GATEWAY_DNS_RUNTIME_UNAVAILABLE')
    require(len(result.stdout) <= 16384)
    return result.stdout.decode().strip()


def resolve(host):
    # A separate process makes libc DNS resolution bounded even during outages.
    program = "import json,socket,sys;print(json.dumps(sorted(set(x[4][0] for x in socket.getaddrinfo(sys.argv[1],None,socket.AF_INET,socket.SOCK_DGRAM)))))"
    try:
        result = subprocess.run([sys.executable, '-I', '-c', program, host], capture_output=True, timeout=8, check=False,
                                env={'PATH': '/usr/sbin:/usr/bin:/sbin:/bin'})
        require(result.returncode == 0 and len(result.stdout) <= 4096)
        values = json.loads(result.stdout)
        require(isinstance(values, list) and len(values) == 1)
        return public_ipv4(values[0])
    except (ValueError, OSError, subprocess.SubprocessError):
        raise EndpointResolutionError('HOST_GATEWAY_DNS_LOOKUP_FAILED') from None


def refresh(config_path=CONFIG, identity_path=IDENTITY, execute=command, lookup=resolve, enrollment_path=ENROLLMENT,
            state_path=PORT_STATE, persist_port=False):
    identity = protected(identity_path, 64).strip()
    require(re.fullmatch(r'[a-f0-9]{8}-(?:[a-f0-9]{4}-){3}[a-f0-9]{12}', identity))
    original = protected(config_path, 16384)
    config = configuration(original)
    if re.fullmatch(r'[0-9.]+', config['host']):
        return {'refreshed': False, 'reason': 'literal-ip', 'customerRoutesChanged': False}
    enrolled = stored_enrollment(json.loads(protected(enrollment_path, 4096), object_pairs_hook=strict_object))
    current = binding(config, identity, execute)
    require(current == {name: enrolled[name] for name in ENROLLMENT_FIELDS})
    local_public = execute('/usr/bin/wg', ['pubkey'], (config['privateKey'] + '\n').encode())
    require(execute('/usr/bin/wg', ['show', 'incudal-mgmt', 'public-key']) == local_public)
    require(execute('/usr/bin/wg', ['show', 'incudal-mgmt', 'peers']) == config['publicKey'])
    require(execute('/usr/bin/wg', ['show', 'incudal-mgmt', 'allowed-ips']).split() == [config['publicKey'], config['allowedIp']])
    addresses = json.loads(execute('/sbin/ip', ['-j', '-4', 'address', 'show', 'dev', 'incudal-mgmt']))
    require(isinstance(addresses, list) and len(addresses) == 1 and
            [(row.get('local'), row.get('prefixlen')) for row in addresses[0].get('addr_info', []) if row.get('family') == 'inet'] ==
            [(config['localAddress'].split('/')[0], 32)])
    existing = execute('/usr/bin/wg', ['show', 'incudal-mgmt', 'endpoints'])
    fields = existing.split()
    require(len(existing.splitlines()) == 1 and len(fields) == 2 and fields[0] == config['publicKey'])
    def verify():
        require(protected(config_path, 16384) == original and protected(identity_path, 64).strip() == identity and
                binding(config, identity, execute) == current and execute('/usr/bin/wg', ['show', 'incudal-mgmt', 'public-key']) == current['localPublicKey'] and
                execute('/usr/bin/wg', ['show', 'incudal-mgmt', 'peers']) == config['publicKey'] and
                execute('/usr/bin/wg', ['show', 'incudal-mgmt', 'allowed-ips']).split() == [config['publicKey'], config['allowedIp']])
    port = preserve_listen_port(config, current, execute, verify, state_path, enroll=persist_port)
    resolved = lookup(config['host'])
    public_ipv4(resolved)
    desired = resolved + ':' + str(config['port'])
    require(protected(config_path, 16384) == original and protected(identity_path, 64).strip() == identity)
    if fields[1] != desired:
        execute('/usr/bin/wg', ['set', 'incudal-mgmt', 'peer', config['publicKey'], 'endpoint', desired])
        require(execute('/usr/bin/wg', ['show', 'incudal-mgmt', 'endpoints']).split() == [config['publicKey'], desired])
    return {'refreshed': True, 'endpointChanged': fields[1] != desired, 'customerRoutesChanged': False, **port}


def main():
    try:
        require(os.geteuid() == 0 and sys.argv[1:] in [[], ['--serve'], ['--enroll'], ['--migrate']])
        lock = os.open('/run/incudal-gateway-dns.lock', os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600)
        try:
            info = os.fstat(lock)
            require(stat.S_ISREG(info.st_mode) and info.st_uid == 0 and info.st_nlink == 1 and stat.S_IMODE(info.st_mode) == 0o600)
            try:
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                print('{"code":"HOST_GATEWAY_DNS_SERVICE_BUSY"}', flush=True)
                return 1
            if sys.argv[1:] == ['--enroll']:
                raw = sys.stdin.buffer.read(4097); require(len(raw) <= 4096)
                result = enroll(json.loads(raw, object_pairs_hook=strict_object))
                refreshed = refresh(persist_port=True)
                require(refreshed['refreshed'])
                print(json.dumps({**result, 'listenPortPersisted': refreshed['listenPortPersisted']}, separators=(',', ':')))
                return 0
            if sys.argv[1:] == ['--migrate']:
                raw = sys.stdin.buffer.read(24577); require(len(raw) <= 24576)
                result = migrate(json.loads(raw, object_pairs_hook=strict_object))
                refreshed = refresh(persist_port=True)
                require(refreshed['refreshed'])
                print(json.dumps({**result, 'endpointVerified': True, 'listenPortPersisted': refreshed['listenPortPersisted']}, separators=(',', ':')))
                return 0
            while True:
                try:
                    result = refresh()
                    if '--serve' not in sys.argv or result.get('endpointChanged') or result.get('listenPortRestored') or result.get('listenPortPersisted') is False:
                        print(json.dumps(result, separators=(',', ':')), flush=True)
                except (ValueError, OSError, KeyError, IndexError, TypeError, subprocess.SubprocessError):
                    print('{"code":"HOST_GATEWAY_DNS_REFRESH_FAILED","existingConfigurationPreserved":true}', flush=True)
                    if '--serve' not in sys.argv:
                        return 1
                if '--serve' not in sys.argv:
                    return 0
                time.sleep(30)
        finally:
            os.close(lock)
    except EndpointResolutionError:
        print('{"code":"HOST_GATEWAY_DNS_LOOKUP_FAILED"}')
        return 1
    except RuntimeUnavailable:
        print('{"code":"HOST_GATEWAY_DNS_RUNTIME_UNAVAILABLE"}')
        return 1
    except (ValueError, OSError, KeyError, TypeError, subprocess.SubprocessError):
        print('{"code":"HOST_GATEWAY_DNS_REFRESH_REJECTED"}')
        return 1


if __name__ == '__main__':
    sys.exit(main())
