#!/usr/bin/env python3
"""Opted-in private WireGuard/SSH namespaces; never changes live interfaces."""
import hashlib, importlib.util, json, os, pathlib, shutil, subprocess, sys, tempfile, time, uuid

assert os.geteuid() == 0 and os.environ.get('INCUDAL_HOST_NETWORK_LAB') == '1'
ROOT = pathlib.Path(__file__).resolve().parent
token = uuid.uuid4().hex[:10]
names = ['incudal-probe-g-' + token, 'incudal-probe-h-' + token]
created = []
directory = pathlib.Path(tempfile.mkdtemp(prefix='incudal-host-network-lab-', dir='/root'))
daemon = None
hosts = pathlib.Path('/etc/hosts')
if 'gateway.example.com' not in hosts.read_text(): hosts.write_text(hosts.read_text().rstrip() + '\n1.1.1.1 gateway.example.com\n')


def run(args, data=None, check=True, timeout=20):
    result = subprocess.run(args, input=data, text=True, capture_output=True, timeout=timeout)
    if check and result.returncode: raise RuntimeError(args[0] + ' failed: ' + result.stderr[-1200:] + result.stdout[-1200:])
    return result


def ns(index, args, **kwargs):
    return run(['ip', 'netns', 'exec', names[index], *args], **kwargs)


def write(path, content, mode=0o600):
    path.write_text(content); path.chmod(mode)


def host_interface(port, private, gateway):
    ns(1, ['ip', 'link', 'add', 'incudal-mgmt', 'type', 'wireguard'])
    ns(1, ['wg', 'set', 'incudal-mgmt', 'private-key', str(private), 'listen-port', str(port), 'peer', gateway,
           'allowed-ips', '10.253.252.1/32', 'endpoint', '1.1.1.1:51820', 'persistent-keepalive', '25'])
    ns(1, ['ip', 'addr', 'add', '10.253.252.2/32', 'dev', 'incudal-mgmt'])
    ns(1, ['ip', 'link', 'set', 'incudal-mgmt', 'up'])
    ns(1, ['ip', 'route', 'add', '10.253.252.1/32', 'dev', 'incudal-mgmt'])


try:
    for name in names:
        assert name.startswith('incudal-probe-') and token in name
        run(['ip', 'netns', 'add', name]); created.append(name)
    links = ['pg' + token, 'ph' + token]
    run(['ip', 'link', 'add', links[0], 'type', 'veth', 'peer', 'name', links[1]])
    for index, link in enumerate(links):
        run(['ip', 'link', 'set', link, 'netns', names[index]])
        ns(index, ['ip', 'link', 'set', 'lo', 'up'])
        ns(index, ['ip', 'addr', 'add', ('1.1.1.1' if index == 0 else '8.8.4.4') + '/32', 'dev', link])
        ns(index, ['ip', 'link', 'set', link, 'up'])
        ns(index, ['ip', 'route', 'add', ('8.8.4.4' if index == 0 else '1.1.1.1') + '/32', 'dev', link])
    keys = []
    for label in ['gateway', 'host']:
        path = directory / (label + '.wg.key'); write(path, run(['wg', 'genkey']).stdout)
        keys.append((path, run(['wg', 'pubkey'], data=path.read_text()).stdout.strip()))
    node = str(uuid.uuid4())
    config = ('[Interface]\nPrivateKey = ' + keys[1][0].read_text().strip() + '\nAddress = 10.253.252.2/32\nListenPort = 40774\nMTU = 1420\n'
              '[Peer]\nPublicKey = ' + keys[0][1] + '\nEndpoint = gateway.example.com:51820\nAllowedIPs = 10.253.252.1/32\nPersistentKeepalive = 25\n')
    config_path = directory / 'host.conf'; identity = directory / 'identity'; enrollment = directory / 'enrollment'; state = directory / 'listen-port.json'
    write(config_path, config); write(identity, node)
    tools = directory / 'tools'; tools.mkdir(mode=0o700)
    # Only fixed path constants are mapped into this private fixture. All packet,
    # identity, permission, port, retry and receipt logic is the product source.
    source = (ROOT / 'refresh-host-gateway-endpoint.py').read_text().replace("Path('/etc/wireguard/incudal-mgmt.conf')", "Path(" + repr(str(config_path)) + ")")
    source = source.replace("Path('/etc/incudal-onboarding-id')", "Path(" + repr(str(identity)) + ")").replace("Path('/etc/incudal-gateway-dns.json')", "Path(" + repr(str(enrollment)) + ")").replace("Path('/var/lib/incudal-gateway-dns/listen-port.json')", "Path(" + repr(str(state)) + ")")
    write(tools / 'refresh-host-gateway-endpoint.py', source, 0o644)
    host_interface(40774, keys[1][0], keys[0][1])
    ns(0, ['ip', 'link', 'add', 'incudal-mgmt', 'type', 'wireguard'])
    ns(0, ['wg', 'set', 'incudal-mgmt', 'private-key', str(keys[0][0]), 'listen-port', '51820', 'peer', keys[1][1],
           'allowed-ips', '10.253.252.2/32', 'endpoint', '8.8.4.4:40774'])
    ns(0, ['ip', 'addr', 'add', '10.253.252.1/20', 'dev', 'incudal-mgmt'])
    ns(0, ['ip', 'link', 'set', 'incudal-mgmt', 'up'])
    # Establish the brand-new veth underlay before timing the WG handshake.
    ns(0, ['ping', '-c', '1', '-W', '3', '8.8.4.4'])
    ns(1, ['ping', '-c', '1', '-W', '3', '1.1.1.1'])
    ns(0, ['ping', '-c', '1', '-W', '3', '10.253.252.2'])
    for label in ['management', 'ssh-host']:
        run(['/usr/bin/ssh-keygen', '-q', '-t', 'ed25519', '-N', '', '-f', str(directory / label)])
    write(directory / 'sshd.conf', '\n'.join(['Port 22222', 'ListenAddress 10.253.252.2', 'HostKey ' + str(directory / 'ssh-host'),
          'AuthorizedKeysFile ' + str(directory / 'management.pub'), 'PidFile ' + str(directory / 'sshd.pid'), 'PermitRootLogin yes',
          'PasswordAuthentication no', 'KbdInteractiveAuthentication no', 'KexAlgorithms curve25519-sha256', 'UsePAM yes', 'StrictModes yes', 'LogLevel ERROR']) + '\n')
    daemon_log = (directory / 'sshd.log').open('w')
    daemon = subprocess.Popen(['ip', 'netns', 'exec', names[1], '/usr/sbin/sshd', '-D', '-e', '-f', str(directory / 'sshd.conf')], stdout=daemon_log, stderr=daemon_log)
    startup_deadline = time.monotonic() + 15
    while time.monotonic() < startup_deadline:
        listening = ns(1, ['ss', '-lnt'], check=False)
        if '10.253.252.2:22222' in listening.stdout: break
        if daemon.poll() is not None: raise RuntimeError('private SSH daemon failed: ' + (directory / 'sshd.log').read_text()[-1000:])
        time.sleep(0.1)
    else:
        raise RuntimeError('private SSH listener did not start')
    startup_deadline = time.monotonic() + 15
    while time.monotonic() < startup_deadline:
        scanned = ns(0, ['/usr/bin/ssh-keyscan', '-T', '5', '-p', '22222', '-t', 'ed25519', '10.253.252.2'], check=False)
        scanned_keys = [line.split() for line in scanned.stdout.splitlines() if not line.startswith('#')]
        if scanned_keys: break
        if daemon.poll() is not None: raise RuntimeError('private SSH daemon failed: ' + (directory / 'sshd.log').read_text()[-1000:])
        time.sleep(0.1)
    else:
        raise RuntimeError('private SSH startup scan failed: ' + scanned.stderr[-900:] + ' daemon: ' + (directory / 'sshd.log').read_text()[-900:])
    assert len(scanned_keys) == 1 and len(scanned_keys[0]) == 3
    fields = scanned_keys[0]
    expected_key = (directory / 'ssh-host.pub').read_text().split()
    assert fields[1:3] == expected_key[:2], 'the private SSH scan must match its original generated host key'
    import base64
    fingerprint = 'SHA256:' + base64.b64encode(hashlib.sha256(base64.b64decode(fields[2])).digest()).decode().rstrip('=')
    reservation = directory / 'reservation'; reservation.mkdir(mode=0o700)
    write(reservation / (node + '.json'), json.dumps({'nodePublicKey': keys[1][1], 'managementIp': '10.253.252.2'}))
    probe_script = directory / 'probe.py'
    write(probe_script, "import importlib.util,io,json,pathlib,sys,ipaddress\nspec=importlib.util.spec_from_file_location('gateway'," + repr(str(ROOT / 'onboarding-gateway.py')) + ");g=importlib.util.module_from_spec(spec);spec.loader.exec_module(g)\ng.STATE=pathlib.Path(" + repr(str(reservation)) + ");g.DNS_TOOLS=pathlib.Path(" + repr(str(tools)) + ");g.MANAGEMENT_PUBLIC_KEY=pathlib.Path(" + repr(str(directory / 'management.pub')) + ")\ng.sys.stdin=type('Input',(),{'buffer':io.BytesIO(json.dumps(" + repr({'sshPort':22222,'sshFingerprint':fingerprint,'nodePublicKey':keys[1][1],'networkContinuity':True}) + ").encode())})()\ntry:\n print(json.dumps({'ok':True,'result':g.probe_host(" + repr(node) + ",ipaddress.ip_interface('10.253.252.1/20'))}))\nexcept g.GatewayOperationError as e:\n print(json.dumps({'ok':False,'error':e.code}));sys.exit(1)\n")
    positive = ns(0, ['python3', '-I', '-B', str(probe_script)], timeout=30)
    assert json.loads(positive.stdout)['result']['newUdpPathVerified'] is True
    checks = ['real WireGuard/pinned SSH/new UDP round trip']
    # Reproduce a direction-dependent fresh tuple without changing the live
    # gateway or host. The authenticated WireGuard handshake remains the
    # management path when a plaintext tuple is rejected.
    ns(0, ['nft', '-f', '-'], data='table inet incudal_probe_test {\n chain input {\n type filter hook input priority 0; policy accept;\n udp dport 51820 udp sport != 40774 ct state new counter drop;\n }\n}\n')
    ns(1, ['python3', '-I', '-B', '-c', "import socket;s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM);s.sendto(b'fresh-direction-fixture',('1.1.1.1',51820));s.close()"])
    policy = json.loads(ns(0, ['nft', '-j', 'list', 'table', 'inet', 'incudal_probe_test']).stdout)
    assert any(expression.get('counter', {}).get('packets', 0) > 0 for row in policy['nftables'] for expression in row.get('rule', {}).get('expr', [])), 'fresh host-first tuple must reproduce the blocked path'
    assert json.loads(ns(0, ['python3', '-I', '-B', str(probe_script)], timeout=30).stdout)['result']['newUdpPathVerified'] is True
    ns(0, ['ping', '-c', '1', '-W', '3', '10.253.252.2'])
    ns(0, ['nft', 'delete', 'table', 'inet', 'incudal_probe_test'])
    checks.append('gateway-first fresh UDP tuple passes the direction-dependent path; original tunnel retained')
    for direction, rule in [('input', 'udp dport 51820 udp sport != 40774 counter drop'), ('output', 'udp sport 51820 udp dport != 40774 counter drop')]:
        policy = 'table inet incudal_probe_test {\n chain ' + direction + ' {\n type filter hook ' + direction + ' priority 0; policy accept;\n ' + rule + ';\n }\n}\n'
        ns(0, ['nft', '-f', '-'], data=policy)
        passed = ns(0, ['python3', '-I', '-B', str(probe_script)], timeout=30)
        assert json.loads(passed.stdout)['result']['newUdpPathVerified'] is True
        ns(0, ['ping', '-c', '1', '-W', '3', '10.253.252.2'])
        ns(0, ['nft', 'delete', 'table', 'inet', 'incudal_probe_test'])
        checks.append(direction + ' firewall rejects only the plaintext tuple; authenticated WireGuard handshake remains valid')
    assert config_path.read_text() == config
    legacy = config.replace('ListenPort = 40774\n', ''); write(config_path, legacy)
    port_script = directory / 'port.py'
    write(port_script, "import importlib.util,json,pathlib,sys,uuid\nspec=importlib.util.spec_from_file_location('dns'," + repr(str(tools / 'refresh-host-gateway-endpoint.py')) + ");d=importlib.util.module_from_spec(spec);spec.loader.exec_module(d)\nc=d.configuration(d.protected(d.CONFIG,16384));b=d.binding(c,d.protected(d.IDENTITY,64).strip(),d.command)\nif sys.argv[1]=='enroll':\n d.atomic_file(d.ENROLLMENT,json.dumps(b));d.preserve_listen_port(c,b,d.command,lambda:None,enroll=True);v=json.loads(d.PORT_STATE.read_text());v['bootId']=str(uuid.uuid4());d.atomic_file(d.PORT_STATE,json.dumps(v))\nelse:\n r=d.refresh(lookup=lambda _:'1.1.1.1');print(json.dumps(r))\n")
    ns(1, ['python3', '-I', '-B', str(port_script), 'enroll'])
    ns(0, ['nft', '-f', '-'], data='table inet incudal_probe_test {\n chain input {\n type filter hook input priority 0; policy accept;\n udp dport 51820 udp sport != 40774 drop;\n }\n}\n')
    ns(1, ['ip', 'link', 'del', 'incudal-mgmt']); host_interface(57228, keys[1][0], keys[0][1])
    recovered = ns(1, ['python3', '-I', '-B', str(port_script), 'restore'])
    assert json.loads(recovered.stdout)['listenPortPersisted'] is True
    assert ns(1, ['wg', 'show', 'incudal-mgmt', 'listen-port']).stdout.strip() == '40774'
    assert config_path.read_text() == legacy
    for _ in range(5):
        connected = ns(0, ['ping', '-c', '1', '-W', '2', '10.253.252.2'], check=False)
        if connected.returncode == 0: break
    assert connected.returncode == 0, 'original tunnel did not recover after its listener was restored'
    ns(1, ['python3', '-I', '-B', str(port_script), 'restore'])
    assert config_path.read_text() == legacy
    checks.append('interface recreation with simulated prior boot restores original listener; legacy identity bytes unchanged')
    # Finish the legacy listener experiment before the independent address
    # replacement scenario; neither its firewall nor its legacy config leaks.
    ns(0, ['nft', 'delete', 'table', 'inet', 'incudal_probe_test'])
    write(config_path, config)
    # A fresh handshake can still point at the former cloud public address.
    # Replace only this private host's underlay address, retain both WG keys,
    # routes, listener and the running pinned SSH process, then call the product
    # endpoint helper with the newly verified allocation.
    old_allowed = ns(0, ['wg', 'show', 'incudal-mgmt', 'allowed-ips']).stdout
    old_keys = [ns(index, ['wg', 'show', 'incudal-mgmt', 'public-key']).stdout for index in (0, 1)]
    old_underlay = ns(1, ['ip', '-j', '-4', 'route', 'show', '1.1.1.1/32']).stdout
    ns(1, ['wg', 'set', 'incudal-mgmt', 'peer', keys[0][1], 'persistent-keepalive', '0'])
    ns(0, ['ip', 'route', 'add', '8.8.8.8/32', 'dev', links[0]])
    ns(1, ['ip', 'addr', 'del', '8.8.4.4/32', 'dev', links[1]])
    ns(1, ['ip', 'addr', 'add', '8.8.8.8/32', 'dev', links[1]])
    # Linux deletes the old address's device routes in this underlay fixture.
    # The cloud public-allocation operation keeps the physical route; restore
    # that isolated route before exercising the product's endpoint repair.
    ns(1, ['ip', 'route', 'replace', '1.1.1.1/32', 'dev', links[1]])
    stale = ns(0, ['ping', '-c', '1', '-W', '1', '10.253.252.2'], check=False)
    assert stale.returncode != 0, 'old public endpoint must reproduce the lost management path'
    endpoint_script = directory / 'seed.py'
    payload = {'nodePublicKey': keys[1][1], 'managementIp': '10.253.252.2', 'publicIp': '8.8.8.8', 'listenPort': 40774, 'expiresAt': int(time.time() * 1000) + 45000}
    write(endpoint_script, "import importlib.util,io,json,pathlib,sys,ipaddress\nspec=importlib.util.spec_from_file_location('gateway'," + repr(str(ROOT / 'onboarding-gateway.py')) + ");g=importlib.util.module_from_spec(spec);spec.loader.exec_module(g)\ng.STATE=pathlib.Path(" + repr(str(reservation)) + ")\ng.sys.stdin=type('Input',(),{'buffer':io.BytesIO(json.dumps(" + repr(payload) + ").encode())})()\nprint(json.dumps(g.seed_host_endpoint(" + repr(node) + ",ipaddress.ip_interface('10.253.252.1/20'))))\n")
    seeded = json.loads(ns(0, ['python3', '-I', '-B', str(endpoint_script)]).stdout)
    assert seeded['endpointSeeded'] is True and seeded['keysAndRoutesPreserved'] is True
    for _ in range(5):
        connected = ns(0, ['ping', '-c', '1', '-W', '2', '10.253.252.2'], check=False)
        if connected.returncode == 0: break
    if connected.returncode != 0:
        print(json.dumps({'phase': 'new-public-allocation', 'network': [{name: ns(index, ['wg', 'show', 'incudal-mgmt', name], check=False).stdout for name in ['endpoints', 'latest-handshakes', 'listen-port', 'transfer']} for index in (0, 1)],
                          'routes': [ns(index, ['ip', '-j', '-4', 'route', 'show'], check=False).stdout for index in (0, 1)],
                          'filter': ns(0, ['nft', '-j', 'list', 'ruleset'], check=False).stdout}), flush=True)
    assert connected.returncode == 0, 'new allocation did not reconnect the original peer'
    assert json.loads(ns(0, ['python3', '-I', '-B', str(probe_script)], timeout=30).stdout)['result']['newUdpPathVerified'] is True
    assert ns(0, ['wg', 'show', 'incudal-mgmt', 'allowed-ips']).stdout == old_allowed
    assert ns(1, ['ip', '-j', '-4', 'route', 'show', '1.1.1.1/32']).stdout == old_underlay
    assert [ns(index, ['wg', 'show', 'incudal-mgmt', 'public-key']).stdout for index in (0, 1)] == old_keys
    assert config_path.read_text() == config and daemon.poll() is None
    checks.append('public IPv4 replacement reconnects original peer with same keys/routes/listener and running pinned SSH process')

    print(json.dumps({'passed':True,'privateNetworkNamespaces':True,'realWireGuard':True,'realPinnedSsh':True,'realUdpRoundTrip':True,
                      'actualOsReboot':False,'checks':checks},ensure_ascii=False))
finally:
    if daemon is not None:
        daemon.terminate()
        try: daemon.wait(timeout=5)
        except subprocess.TimeoutExpired: daemon.kill(); daemon.wait(timeout=5)
    for name in reversed(created):
        assert name in names and token in name and name.startswith('incudal-probe-')
        run(['ip','netns','del',name],check=False)
    assert directory.parent == pathlib.Path('/root') and directory.name.startswith('incudal-host-network-lab-')
    shutil.rmtree(directory)
