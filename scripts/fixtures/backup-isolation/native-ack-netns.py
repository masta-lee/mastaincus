"""Real synthetic ACK/DROP control in a fresh anonymous network namespace.

Run only in an authorized disposable Linux test system. The parent network,
modules and other namespaces must remain unchanged. A platform environment
retains its separate full data audit; the CI runner contains no platform DB.
"""
import ctypes
import hashlib
import json
import os
from pathlib import Path
import re
import select
import selectors
import signal
import socket
import stat
import struct
import subprocess
import sys
import threading
import time

LIMIT = 4 * 1024**2
NAMESPACES = ('net', 'mnt', 'pid', 'user', 'uts', 'ipc', 'cgroup')
# Ubuntu 24.04 (iproute2 6.1.0-1ubuntu6.4) and Debian 13 install the regular ip
# ELF at /usr/bin/ip (/bin/ip -> /usr/bin/ip under usrmerge) with /usr/sbin/ip
# as a compatibility symlink; nft and conntrack are regular ELFs in /usr/sbin.
BINARIES = {'ip': '/usr/bin/ip', 'nft': '/usr/sbin/nft', 'conntrack': '/usr/sbin/conntrack'}
SUPPORTED_META = ({'version': '1.0.9', 'release_name': 'Old Doc Yak #3', 'json_schema_version': 1},
                  {'version': '1.1.3', 'release_name': 'Commodore Bullmoose #4', 'json_schema_version': 1})
COMMAND_EVIDENCE = []
CHILD_DISPATCH_DEADLINE = None
FAILURE_EVIDENCE = None


def require(value, code):
    if not value: raise ValueError('B1_ACK_NS_' + code)


def sha(raw): return hashlib.sha256(raw).hexdigest()


def strict(raw):
    def pairs(rows):
        value = {}
        for key, item in rows:
            require(key not in value, 'DUPLICATE_JSON'); value[key] = item
        return value
    return json.loads(raw, object_pairs_hook=pairs, parse_constant=lambda _: require(False, 'NONFINITE_JSON'))


def small(path, limit=65536):
    with open(path, 'rb') as stream: raw = stream.read(limit + 1)
    require(len(raw) <= limit, 'READ_LIMIT')
    return raw


def ns_open(kind):
    path = '/proc/self/ns/' + kind
    text = os.readlink(path)
    require(re.fullmatch(re.escape(kind) + r':\[[1-9][0-9]{1,20}\]', text), 'NS_LINK_INVALID')
    fd = os.open(path, os.O_RDONLY | os.O_CLOEXEC)
    row = os.fstat(fd)
    require(row.st_ino == int(text.split('[')[1][:-1]), 'NS_FD_IDENTITY')
    return fd, (row.st_dev, row.st_ino)


def ns_current():
    result = {}
    for kind in NAMESPACES:
        fd, identity = ns_open(kind)
        try: result[kind] = identity
        finally: os.close(fd)
    return result


def module_names():
    return sorted(line.split()[0].decode('ascii') for line in small('/proc/modules', 1048576).splitlines())

def counter_module_ready():
    if Path('/sys/module/nft_counter').is_dir(): return True
    # Linux 7.0 links nft_counter.o into the already-loaded nf_tables core.
    # Older/unknown layouts still require the separate loaded module.
    return re.fullmatch(r'7[.]0[.][0-9]+[A-Za-z0-9_.+-]*', os.uname().release) is not None and Path('/sys/module/nf_tables').is_dir()


def group_members(group):
    candidates = [path for path in Path('/proc').iterdir() if re.fullmatch('[1-9][0-9]{0,9}', path.name)]
    require(len(candidates) <= 4096, 'PROCESS_INVENTORY_LIMIT')
    members = []
    for path in candidates:
        try: fields = small(path / 'stat', 16384).rsplit(b')', 1)[1].split()
        except FileNotFoundError: continue
        require(len(fields) >= 20, 'PROCESS_STAT_INVALID')
        if int(fields[2]) == group: members.append(int(path.name))
    return members


def direct_children():
    raw = small('/proc/self/task/' + str(os.getpid()) + '/children', 4096)
    values = raw.split(); require(len(values) <= 32 and all(re.fullmatch(rb'[1-9][0-9]{0,9}', value) for value in values), 'DIRECT_CHILDREN_INVALID')
    return [int(value) for value in values]


def enable_subreaper():
    libc = ctypes.CDLL(None, use_errno=True)
    libc.prctl.argtypes = [ctypes.c_int, ctypes.c_ulong, ctypes.c_ulong, ctypes.c_ulong, ctypes.c_ulong]
    libc.prctl.restype = ctypes.c_int
    require(libc.prctl(36, 1, 0, 0, 0) == 0, 'OWN_PROCESS_SUBREAPER_FAILED')


def process_identity(pid):
    raw = small('/proc/' + str(pid) + '/stat', 16384)
    left, right = raw.find(b'('), raw.rfind(b')')
    require(left > 0 and right > left and raw[:left].strip() == str(pid).encode(), 'OWN_PROCESS_STAT_PID')
    fields = raw[right + 1:].split(); require(len(fields) >= 20, 'OWN_PROCESS_STAT_FIELDS')
    status = small('/proc/' + str(pid) + '/status', 16384)
    uids = [line.split()[1:] for line in status.splitlines() if line.startswith(b'Uid:')]
    require(len(uids) == 1 and uids[0] == [str(os.getuid()).encode()] * 4, 'OWN_PROCESS_UID_CHANGED')
    return {'pid': pid, 'parentPid': int(fields[1]), 'group': int(fields[2]), 'session': int(fields[3]), 'startTicks': int(fields[19]), 'uid': os.getuid()}


def assert_owned(child, identity):
    require(child.returncode is None and identity is not None and process_identity(child.pid) == identity and
        identity['parentPid'] == os.getpid() and identity['group'] == identity['session'] == child.pid and
        os.getpgid(child.pid) == child.pid, 'OWN_GROUP_IDENTITY_CHANGED')


def reap_adopted(group, leader):
    for pid in group_members(group):
        if pid == leader: continue
        try:
            identity = process_identity(pid)
            if identity['parentPid'] != os.getpid(): continue
            ended = os.waitid(os.P_PID, pid, os.WEXITED | os.WNOHANG | os.WNOWAIT)
            if ended is not None and process_identity(pid) == identity: os.waitpid(pid, os.WNOHANG)
        except (ProcessLookupError, FileNotFoundError, ChildProcessError): continue


def group_finished(child, identity):
    assert_owned(child, identity); reap_adopted(child.pid, child.pid)
    ended = os.waitid(os.P_PID, child.pid, os.WEXITED | os.WNOHANG | os.WNOWAIT)
    return ended is not None and not any(pid != child.pid for pid in group_members(child.pid))


def settle_owned(child, identity):
    # Original mature contract: keep the leader unreaped until both it and its
    # exact descendants are finished. TERM 2s + KILL 3s + wait 1s is bounded.
    forced = False
    if not group_finished(child, identity):
        assert_owned(child, identity); os.killpg(child.pid, signal.SIGTERM); forced = True
        deadline = time.monotonic() + 2
        while time.monotonic() < deadline and not group_finished(child, identity): time.sleep(0.02)
        if not group_finished(child, identity):
            assert_owned(child, identity); os.killpg(child.pid, signal.SIGKILL)
            deadline = time.monotonic() + 3
            while time.monotonic() < deadline and not group_finished(child, identity): time.sleep(0.02)
            require(group_finished(child, identity), 'OWN_GROUP_NOT_FINISHED_AFTER_KILL')
    return {'exitCode': child.wait(timeout=1), 'forcedOwnGroupCleanup': forced, 'groupDescendantsDrained': True}


def bounded_execute(argv, seconds, data=None, executable=None, pass_fds=()):
    require(signal.getsignal(signal.SIGCHLD) != signal.SIG_IGN and 0 < seconds <= 180, 'CHILD_REAP_OR_DEADLINE_POLICY')
    child = None; identity = None; primary = None; cleanup_error = None; settled = None
    output, error_output = bytearray(), bytearray()
    deadline = time.monotonic() + seconds
    try:
        child = subprocess.Popen(argv, executable=executable, pass_fds=pass_fds, close_fds=True,
            stdin=subprocess.PIPE if data is not None else subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            start_new_session=True, env={'PATH': '/usr/sbin:/usr/bin:/sbin:/bin', 'LC_ALL': 'C', 'LANG': 'C', 'PYTHONDONTWRITEBYTECODE': '1'})
        # Capture start/group immediately, before any post-Popen validation or
        # pipe setup can fail. An exited leader remains reserved by WNOWAIT.
        identity = process_identity(child.pid); assert_owned(child, identity)
        with selectors.DefaultSelector() as events:
            for stream, target in ((child.stdout, output), (child.stderr, error_output)):
                os.set_blocking(stream.fileno(), False); events.register(stream, selectors.EVENT_READ, ('output', target))
            pending = memoryview(data) if data is not None else memoryview(b'')
            if child.stdin is not None:
                if pending:
                    os.set_blocking(child.stdin.fileno(), False); events.register(child.stdin, selectors.EVENT_WRITE, ('input', None))
                else: child.stdin.close()
            while True:
                remaining = deadline - time.monotonic(); require(remaining > 0, 'NATIVE_COMMAND_DEADLINE')
                for event, _ in events.select(min(0.1, remaining)):
                    kind, target = event.data
                    if kind == 'output':
                        available = LIMIT - len(output) - len(error_output)
                        block = os.read(event.fd, min(65536, available + 1))
                        if not block: events.unregister(event.fd); continue
                        require(len(block) <= available, 'COMMAND_OUTPUT_LIMIT'); target.extend(block)
                    else:
                        count = os.write(event.fd, pending[:65536]); require(count > 0, 'COMMAND_INPUT_WRITE_FAILED'); pending = pending[count:]
                        if not pending: events.unregister(event.fd); child.stdin.close()
                ended = os.waitid(os.P_PID, child.pid, os.WEXITED | os.WNOHANG | os.WNOWAIT)
                if ended is not None and not events.get_map():
                    require(not pending, 'COMMAND_INPUT_INCOMPLETE')
                    require(group_finished(child, identity), 'NATIVE_DESCENDANT_PIPE_OR_GROUP_REMAINS')
                    settled = {'exitCode': child.wait(timeout=1), 'forcedOwnGroupCleanup': False, 'groupDescendantsDrained': True}; break
    except BaseException as error: primary = error
    finally:
        if child is not None:
            try:
                if child.returncode is None: settled = settle_owned(child, identity)
            except BaseException as error: cleanup_error = error
            finally:
                for stream in (child.stdin, child.stdout, child.stderr):
                    if stream is not None:
                        try: stream.close()
                        except BaseException as error:
                            if cleanup_error is None: cleanup_error = error
        evidence = {'identity': identity, 'deadlineSeconds': seconds, 'stdoutBytes': len(output), 'stderrBytes': len(error_output),
            'stdoutSha256': sha(output), 'stderrSha256': sha(error_output), 'settled': settled,
            'primaryCode': safe_error(primary), 'cleanupCode': safe_error(cleanup_error)}
        COMMAND_EVIDENCE.append(evidence)
    if primary is not None: raise primary
    if cleanup_error is not None: raise cleanup_error
    return bytes(output), bytes(error_output), settled['exitCode'], evidence


def safe_error(error):
    if error is None: return None
    text = str(error)
    return text if isinstance(error, ValueError) and re.fullmatch('B1_ACK_NS_[A-Z0-9_]+', text) else type(error).__name__


def os_error_evidence(error):
    if not isinstance(error, OSError): return None
    # Numeric errno and fixed code locations only; never stringify the error,
    # its arbitrary filename, arguments, traceback locals or environment.
    number = error.errno
    result = {'errno': number if type(number) is int and 0 < number <= 4095 else None,
        'program': next((name for name, path in BINARIES.items() if error.filename == path), None),
        'sourceLocations': []}
    trusted = {function.__code__: name for name, function in (
        ('main', main), ('parent_snapshot', parent_snapshot), ('ns_open', ns_open),
        ('command', command), ('binary_material', binary_material), ('small', small),
        ('module_names', module_names))}
    trace = error.__traceback__
    for _ in range(32):
        if trace is None: break
        frame = trace.tb_frame
        if frame.f_globals is globals() and frame.f_code in trusted:
            result['sourceLocations'].append({'function': trusted[frame.f_code], 'line': trace.tb_lineno})
        trace = trace.tb_next
    return result


def binary_material(fd, path):
    before = os.fstat(fd); named = Path(path).lstat()
    facts = lambda row: (row.st_dev, row.st_ino, row.st_mode, row.st_uid, row.st_gid, row.st_nlink, row.st_size, row.st_mtime_ns, row.st_ctime_ns)
    require(stat.S_ISREG(before.st_mode) and before.st_uid == before.st_gid == 0 and before.st_nlink == 1 and
        not before.st_mode & 0o6022 and 0 < before.st_size <= 16 * 1024**2 and facts(named) == facts(before), 'BINARY_HELD_IDENTITY')
    os.lseek(fd, 0, os.SEEK_SET); digest = hashlib.sha256(); count = 0
    while block := os.read(fd, 65536): count += len(block); require(count <= 16 * 1024**2, 'BINARY_LIMIT'); digest.update(block)
    require(count == before.st_size and facts(os.fstat(fd)) == facts(before) == facts(Path(path).lstat()), 'BINARY_CHANGED')
    return {'facts': facts(before), 'sha256': digest.hexdigest(), 'bytes': count}


def command(argv, seconds=8, data=None, ns_guard=None):
    require(0 < seconds <= 8, 'NATIVE_COMMAND_BOUND')
    if ns_guard is not None: ns_guard()
    require(argv[0] in BINARIES.values(), 'COMMAND_NOT_ALLOWED')
    if ns_guard is None:
        require(argv in ([BINARIES['nft'], '-j', 'list', 'ruleset'],
            [BINARIES['ip'], '-j', 'link', 'show'], [BINARIES['ip'], '-j', 'address', 'show'],
            [BINARIES['ip'], '-j', 'route', 'show', 'table', 'all']), 'GLOBAL_COMMAND_NOT_READ_ONLY')
    if CHILD_DISPATCH_DEADLINE is not None:
        seconds = min(seconds, CHILD_DISPATCH_DEADLINE - time.monotonic()); require(seconds > 0, 'CHILD_DISPATCH_DEADLINE')
    path = Path(argv[0])
    for parent in path.parents:
        row = parent.lstat(); require(stat.S_ISDIR(row.st_mode) and not parent.is_symlink() and row.st_uid == 0 and not row.st_mode & 0o022, 'BINARY_PARENT')
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        before = binary_material(fd, path)
        if CHILD_DISPATCH_DEADLINE is not None:
            seconds = min(seconds, CHILD_DISPATCH_DEADLINE - time.monotonic()); require(seconds > 0, 'CHILD_DISPATCH_DEADLINE')
        out, err, status, evidence = bounded_execute(argv, seconds, data, '/proc/self/fd/' + str(fd), (fd,))
        after = binary_material(fd, path); require(before == after, 'BINARY_BEFORE_AFTER_CHANGED')
        evidence.update(binary=str(path), binaryBefore=before, binaryAfter=after, namespace=ns_current()['net'])
    finally: os.close(fd)
    if ns_guard is not None: ns_guard()
    require(status == 0, 'NATIVE_COMMAND_NONZERO')
    if argv[0] == BINARIES['conntrack']:
        require(ns_guard is not None and argv[:5] == [BINARIES['conntrack'], '-L', '-p', 'tcp', '-s'] and
            re.fullmatch(rb'conntrack v[0-9.]+ \(conntrack-tools\): 1 flow entries have been shown\.\n', err),
            'CONNTRACK_COUNT_NOT_EXACTLY_ONE')
    else: require(not err, 'NATIVE_COMMAND_STDERR')
    return out


def parent_snapshot():
    return {'namespaces': ns_current(), 'machineId': small('/etc/machine-id', 128).decode().strip(),
        'bootId': small('/proc/sys/kernel/random/boot_id', 128).decode().strip(), 'kernelRelease': os.uname().release,
        'moduleNames': module_names(),
        'nftDefinitionSha256': nft_definition_digest(command([BINARIES['nft'], '-j', 'list', 'ruleset'])),
        'linksSha256': sha(command([BINARIES['ip'], '-j', 'link', 'show'])),
        'addressesSha256': addresses_definition_digest(command([BINARIES['ip'], '-j', 'address', 'show'])),
        'routesSha256': routes_definition_digest(command([BINARIES['ip'], '-j', 'route', 'show', 'table', 'all']))}


def addresses_definition_digest(raw):
    # Normalize only positive finite DHCP/RA lease countdowns while keeping
    # every interface, IP, prefix, scope, flag, expired (0) and forever (2^32-1).
    rows = strict(raw); require(type(rows) is list, 'ADDRESS_LIST_SHAPE')
    normalized = []
    for entry in rows:
        require(type(entry) is dict, 'ADDRESS_ENTRY_SHAPE')
        item = dict(entry)
        if 'addr_info' in item:
            require(type(item['addr_info']) is list, 'ADDRESS_INFO_SHAPE')
            infos = []
            for addr in item['addr_info']:
                require(type(addr) is dict, 'ADDRESS_INFO_ITEM_SHAPE')
                copy = dict(addr)
                for key in ('valid_life_time', 'preferred_life_time'):
                    if key in copy and type(copy[key]) is int and 0 < copy[key] < 2**32 - 1:
                        copy[key] = 'live-lease'
                infos.append(copy)
            item['addr_info'] = infos
        normalized.append(item)
    return sha(json.dumps(normalized, sort_keys=True, separators=(',', ':')).encode())


def routes_definition_digest(raw):
    # Normalize only positive finite RA route expires countdowns while keeping
    # every route destination, gateway, device, protocol, scope, table and metric.
    rows = strict(raw); require(type(rows) is list, 'ROUTE_LIST_SHAPE')
    normalized = []
    for entry in rows:
        require(type(entry) is dict, 'ROUTE_ENTRY_SHAPE')
        item = dict(entry)
        if 'expires' in item and type(item['expires']) is int and 0 < item['expires'] < 2**32 - 1:
            item['expires'] = 'live-expires'
        normalized.append(item)
    return sha(json.dumps(normalized, sort_keys=True, separators=(',', ':')).encode())


def nft_definition_digest(raw):
    # Only this additional network-definition check removes live counters.
    # The original seven-group/72-row/SQL B auditor remains entirely unchanged.
    value = strict(raw)
    def walk(row):
        if isinstance(row, dict):
            return {key: ({'packets': 'live', 'bytes': 'live'} if key == 'counter' and
                isinstance(item, dict) and set(item) == {'packets', 'bytes'} and
                all(type(number) is int and 0 <= number < 2**64 for number in item.values()) else walk(item)) for key, item in row.items()}
        if isinstance(row, list): return [walk(item) for item in row]
        return row
    return sha(json.dumps(walk(value), sort_keys=True, separators=(',', ':')).encode())


def tcp_info(connection):
    raw = connection.getsockopt(socket.IPPROTO_TCP, socket.TCP_INFO, 256)
    require(type(raw) is bytes and 232 <= len(raw) <= 256, 'TCP_INFO_LAYOUT_UNSUPPORTED')
    cookie_raw = connection.getsockopt(socket.SOL_SOCKET, getattr(socket, 'SO_COOKIE', 57), 8)
    require(len(cookie_raw) == 8, 'SOCKET_COOKIE_UNSUPPORTED')
    return {'state': raw[0], 'unacked': struct.unpack_from('=I', raw, 24)[0],
        'bytesAcked': struct.unpack_from('=Q', raw, 120)[0], 'notSentBytes': struct.unpack_from('=I', raw, 144)[0],
        'bytesSent': struct.unpack_from('=Q', raw, 200)[0], 'sendWindow': struct.unpack_from('=I', raw, 228)[0],
        'cookie': struct.unpack('=Q', cookie_raw)[0], 'infoBytes': len(raw), 'infoSha256': sha(raw)}


def validate_blocked(before, after, payload_bytes, drop_before, drop_after, peer_before, peer_after):
    validate_tcp_drop(before, after, payload_bytes, drop_before, drop_after)
    require(type(peer_before) is int and type(peer_after) is int and 0 <= peer_before == peer_after <= 1024, 'PEER_RECEIVED_FENCED_DATA')


def validate_tcp_drop(before, after, payload_bytes, drop_before, drop_after):
    require(type(payload_bytes) is int and 1 <= payload_bytes <= 256, 'PAYLOAD_SIZE')
    for row in (before, after):
        for key in ('state', 'cookie', 'unacked', 'bytesAcked', 'bytesSent', 'notSentBytes', 'sendWindow'): uint(row[key])
    for row in (drop_before, drop_after):
        require(type(row) is dict and set(row) == {'packets', 'bytes'}, 'DROP_COUNTER_SHAPE')
        for value in row.values(): uint(value)
    require(before['state'] == after['state'] == 1 and before['cookie'] == after['cookie'] and before['cookie'] > 0, 'CONNECTION_CHANGED')
    require(before['unacked'] == before['notSentBytes'] == 0 and before['sendWindow'] > 0, 'PRE_FENCE_NOT_IDLE')
    require(after['bytesAcked'] == before['bytesAcked'], 'PAYLOAD_ACKED')
    require(after['bytesSent'] - before['bytesSent'] >= payload_bytes, 'NO_TRANSMIT_ATTEMPT')
    require(after['notSentBytes'] >= payload_bytes or after['unacked'] > 0, 'NO_RETAINED_PAYLOAD')
    require(drop_after['packets'] > drop_before['packets'] and drop_after['bytes'] > drop_before['bytes'], 'NO_EXACT_DROP_HIT')


def uint(value, maximum=2**64 - 1):
    require(type(value) is int and 0 <= value <= maximum, 'UNSAFE_COUNTER')
    return value


def counter(expression):
    require(type(expression) is dict and set(expression) == {'counter'} and set(expression['counter']) == {'packets', 'bytes'}, 'COUNTER_SHAPE')
    return {key: uint(value) for key, value in expression['counter'].items()}


def validate_table(value, name, client_port, server_port, fenced, expected_identity=None):
    require(type(value) is dict and set(value) == {'nftables'} and type(value['nftables']) is list, 'NFT_TOP_SHAPE')
    rows = value['nftables']; require(len(rows) == (6 if fenced else 5), 'NFT_OBJECT_COUNT')
    require(rows[0] in [{'metainfo': meta} for meta in SUPPORTED_META], 'NFT_VERSION_NOT_REVIEWED')
    objects = rows[1:]
    require(all(type(row) is dict and len(row) == 1 for row in objects), 'NFT_OBJECT_SHAPE')
    tables = [row['table'] for row in objects if set(row) == {'table'}]
    chains = [row['chain'] for row in objects if set(row) == {'chain'}]
    rules = [row['rule'] for row in objects if set(row) == {'rule'}]
    require(len(tables) == 1 and len(chains) == 2 and len(rules) == (2 if fenced else 1), 'NFT_OBJECT_TYPES')
    table = tables[0]; require(set(table) == {'family', 'name', 'handle'} and table['family'] == 'inet' and table['name'] == name, 'NFT_TABLE')
    uint(table['handle']); require(table['handle'] > 0, 'NFT_HANDLE')
    chain_map = {row['name']: row for row in chains}; require(set(chain_map) == {'track', 'fence'}, 'NFT_CHAINS')
    for leaf, priority in (('track', -190), ('fence', -150)):
        row = chain_map[leaf]
        require(set(row) == {'family', 'table', 'name', 'handle', 'type', 'hook', 'prio', 'policy'} and
            row['family'] == 'inet' and row['table'] == name and row['type'] == 'filter' and row['hook'] == 'output' and
            type(row['prio']) is int and row['prio'] == priority and row['policy'] == 'accept', 'NFT_CHAIN_SHAPE')
        require(uint(row['handle']) > 0, 'NFT_CHAIN_HANDLE')
    rule_map = {row['chain']: row for row in rules}; require(set(rule_map) == ({'track', 'fence'} if fenced else {'track'}), 'NFT_RULE_CHAINS')
    counters, handles = {}, {}
    for leaf, row in rule_map.items():
        require(set(row) == {'family', 'table', 'chain', 'handle', 'expr'} and row['family'] == 'inet' and row['table'] == name,
                'NFT_RULE_SHAPE')
        require(uint(row['handle']) > 0, 'NFT_RULE_HANDLE')
        expr = row['expr']; require(type(expr) is list and len(expr) == (6 if leaf == 'fence' else 5), 'NFT_EXPR_COUNT')
        for index, protocol, field, right in ((0, 'ip', 'daddr', '127.0.0.1'), (1, 'tcp', 'sport', client_port), (2, 'tcp', 'dport', server_port)):
            require(expr[index] == {'match': {'op': '==', 'left': {'payload': {'protocol': protocol, 'field': field}}, 'right': right}}, 'NFT_TUPLE_CHANGED')
        ct_match = expr[3]
        require(type(ct_match) is dict and set(ct_match) == {'match'} and type(ct_match['match']) is dict and
            set(ct_match['match']) == {'op', 'left', 'right'} and ct_match['match']['op'] in ('in', '==') and
            ct_match['match']['left'] == {'ct': {'key': 'state'}}, 'NFT_CT_CHANGED')
        if leaf == 'track':
            right = ct_match['match']['right']
            require(type(right) is dict and set(right) == {'set'} and type(right['set']) is list and
                len(right['set']) == 2 and set(right['set']) == {'new', 'established'}, 'NFT_CT_CHANGED')
        else:
            require(ct_match['match']['right'] == 'established', 'NFT_CT_CHANGED')
        counters[leaf] = counter(expr[4]); handles[leaf] = row['handle']
        if leaf == 'fence': require(expr[5] == {'drop': None}, 'NFT_NOT_DROP')
    identity = {'table': table['handle'], 'trackChain': chain_map['track']['handle'], 'fenceChain': chain_map['fence']['handle'], 'trackRule': handles['track']}
    require(expected_identity is None or identity == expected_identity, 'OWNED_TABLE_REPLACED')
    return identity, counters, handles


def child(scope, expected_parent, dispatch_deadline):
    global CHILD_DISPATCH_DEADLINE
    require(type(dispatch_deadline) in (int, float) and 0 < dispatch_deadline - time.monotonic() <= 47, 'CHILD_DISPATCH_BOUND')
    CHILD_DISPATCH_DEADLINE = dispatch_deadline
    original = ns_current(); require(original == expected_parent, 'CHILD_PARENT_NS_CHANGED')
    held = []
    try:
        for kind in NAMESPACES:
            fd, identity = ns_open(kind); held.append(fd); require(identity == tuple(original[kind]), 'ORIGINAL_NS_FD_CHANGED')
        libc = ctypes.CDLL(None, use_errno=True); libc.unshare.argtypes = [ctypes.c_int]; libc.unshare.restype = ctypes.c_int
        require(libc.unshare(0x40000000) == 0, 'UNSHARE_NEWNET_FAILED')
        ns_fd, new_net = ns_open('net'); held.append(ns_fd)
        require(new_net != tuple(original['net']), 'NET_NS_NOT_NEW')
        current = ns_current(); require(all(current[kind] == tuple(original[kind]) for kind in NAMESPACES if kind != 'net'), 'NON_NET_NS_CHANGED')
        def guard():
            current = ns_current(); row = os.fstat(ns_fd)
            require(current['net'] == new_net and (row.st_dev, row.st_ino) == new_net, 'OWNED_NS_FD_CHANGED')
            require(all(current[kind] == tuple(original[kind]) for kind in NAMESPACES if kind != 'net'), 'NON_NET_NS_CHANGED')
        # Announce identity before any mutating native command.
        print(json.dumps({'phase': 'owned-new-netns', 'pid': os.getpid(), 'namespace': new_net}), flush=True)
        command([BINARIES['ip'], 'link', 'set', 'dev', 'lo', 'up'], ns_guard=guard)
        links = strict(command([BINARIES['ip'], '-j', 'link', 'show'], ns_guard=guard))
        require(len(links) == 1 and links[0]['ifname'] == 'lo' and links[0]['link_type'] == 'loopback', 'NS_HAS_NON_LOOPBACK_LINK')
        addresses = strict(command([BINARIES['ip'], '-j', 'address', 'show', 'dev', 'lo'], ns_guard=guard))
        require(len(addresses) == 1 and addresses[0]['ifname'] == 'lo', 'LO_ADDRESS_SHAPE')
        if not any(row.get('family') == 'inet' and row.get('local') == '127.0.0.1' and row.get('prefixlen') == 8 for row in addresses[0].get('addr_info', [])):
            command([BINARIES['ip'], 'address', 'add', '127.0.0.1/8', 'dev', 'lo'], ns_guard=guard)
        require(strict(command([BINARIES['ip'], '-j', 'route', 'show', 'table', 'main'], ns_guard=guard)) == [], 'NS_HAS_ROUTE')
        initial = strict(command([BINARIES['nft'], '-j', 'list', 'ruleset'], ns_guard=guard))
        require(type(initial) is dict and set(initial) == {'nftables'} and len(initial['nftables']) == 1 and initial['nftables'][0].get('metainfo') in SUPPORTED_META, 'NEW_NS_NFT_NOT_EMPTY_OR_SUPPORTED')
        received = bytearray(); errors = []; stop = threading.Event(); accepted = threading.Event(); peer_holder = []
        listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM); listener.bind(('127.0.0.1', 0)); listener.listen(1); listener.settimeout(1)
        client = socket.socket(socket.AF_INET, socket.SOCK_STREAM); client.bind(('127.0.0.1', 0)); client.settimeout(1)
        server_port, client_port = listener.getsockname()[1], client.getsockname()[1]
        name = 'b1_ack_' + scope
        creation = (f'create table inet {name}\ncreate chain inet {name} track {{ type filter hook output priority -190; policy accept; }}\n'
            f'create chain inet {name} fence {{ type filter hook output priority -150; policy accept; }}\n'
            f'add rule inet {name} track ip daddr 127.0.0.1 tcp sport {client_port} tcp dport {server_port} ct state {{ new, established }} counter\n').encode()
        # Text ruleset input on stdin must not pass -j: nftables 1.0.9 skips
        # stdin buffering under -j and drains /dev/stdin in its JSON parser.
        command([BINARIES['nft'], '-f', '-'], data=creation, ns_guard=guard)
        def table(fenced, identity=None):
            return validate_table(strict(command([BINARIES['nft'], '-j', '-a', 'list', 'table', 'inet', name], ns_guard=guard)), name, client_port, server_port, fenced, identity)
        identity, _, _ = table(False)
        def server():
            try:
                peer, address = listener.accept(); peer.settimeout(0.2); peer_holder.append(peer); accepted.set()
                while not stop.is_set():
                    try: data = peer.recv(256)
                    except socket.timeout: continue
                    if not data: break
                    received.extend(data); require(len(received) <= 1024, 'SYNTHETIC_PAYLOAD_LIMIT')
                    peer.sendall(data)
            except BaseException as error: errors.append(type(error).__name__); accepted.set()
        thread = threading.Thread(target=server, daemon=True); thread.start()
        try:
            client.connect(('127.0.0.1', server_port)); require(accepted.wait(2) and not errors and len(peer_holder) == 1, 'LOCAL_TCP_ACCEPT_FAILED')
            first = tcp_info(client); pre = ('pre-' + scope).encode(); negative = ('blocked-' + scope).encode(); post = ('post-' + scope).encode()
            client.sendall(pre); echoed = bytearray(); deadline = time.monotonic() + 8
            while len(echoed) < len(pre) and time.monotonic() < deadline:
                try: echoed.extend(client.recv(256))
                except socket.timeout: continue
            require(bytes(echoed) == pre, 'PRE_FENCE_NO_REAL_PEER_ECHO')
            while time.monotonic() < deadline:
                before = tcp_info(client); peer_before_info = tcp_info(peer_holder[0])
                if before['bytesAcked'] >= first['bytesAcked'] + len(pre) and before['unacked'] == before['notSentBytes'] == peer_before_info['unacked'] == peer_before_info['notSentBytes'] == 0: break
                time.sleep(0.02)
            else: require(False, 'PRE_FENCE_REAL_ACK_NOT_CONFIRMED')
            flow = command([BINARIES['conntrack'], '-L', '-p', 'tcp', '-s', '127.0.0.1', '-d', '127.0.0.1', '--sport', str(client_port), '--dport', str(server_port), '-o', 'extended'], ns_guard=guard)
            flow_rows = flow.decode('ascii').splitlines()
            require(len(flow_rows) == 1 and re.fullmatch(r'ipv4\s+2\s+tcp\s+6\s+[0-9]+\s+ESTABLISHED\s+'
                rf'src=127[.]0[.]0[.]1 dst=127[.]0[.]0[.]1 sport={client_port} dport={server_port}\s+'
                rf'src=127[.]0[.]0[.]1 dst=127[.]0[.]0[.]1 sport={server_port} dport={client_port}\s+\[ASSURED\](?: mark=0)?(?: use=[0-9]+)?\s*', flow_rows[0]),
                'PRE_FENCE_CT_NOT_EXACT_ESTABLISHED')
            add = f'add rule inet {name} fence ip daddr 127.0.0.1 tcp sport {client_port} tcp dport {server_port} ct state established counter drop\n'.encode()
            command([BINARIES['nft'], '-f', '-'], data=add, ns_guard=guard)
            _, counters, handles = table(True, identity); drop_before = counters['fence']; peer_before = len(received)
            client.sendall(negative); time.sleep(0.5); after = tcp_info(client)
            _, counters, handles_after = table(True, identity); require(handles_after == handles, 'DROP_RULE_REPLACED')
            validate_blocked(before, after, len(negative), drop_before, counters['fence'], peer_before, len(received))
            # Positive un-fence only inside the held new anonymous namespace.
            command([BINARIES['nft'], 'delete', 'rule', 'inet', name, 'fence', 'handle', str(handles['fence'])], ns_guard=guard)
            table(False, identity); client.sendall(post); deadline = time.monotonic() + 8
            expected = pre + negative + post
            while time.monotonic() < deadline:
                positive = tcp_info(client)
                if bytes(received) == expected and positive['bytesAcked'] >= after['bytesAcked'] + len(negative) + len(post) and positive['notSentBytes'] == positive['unacked'] == 0: break
                time.sleep(0.02)
            else: require(False, 'POST_UNFENCE_REAL_ACK_NOT_CONFIRMED')
            guard(); command([BINARIES['nft'], 'delete', 'table', 'inet', 'handle', str(identity['table'])], ns_guard=guard)
            empty = strict(command([BINARIES['nft'], '-j', 'list', 'ruleset'], ns_guard=guard)); require(len(empty['nftables']) == 1, 'OWNED_TABLE_NOT_REMOVED')
            result = {'phase': 'synthetic-ack-drop-control-complete', 'passed': True, 'scope': scope, 'namespace': new_net,
                'preFenceRealAck': True, 'blocked': {'before': before, 'after': after, 'dropBefore': drop_before, 'dropAfter': counters['fence'],
                    'peerBytesBefore': peer_before, 'peerBytesAfter': peer_before, 'payloadBytes': len(negative)},
                'originalUnackedPredicateWouldPass': after['unacked'] > 0,
                'postUnfenceRealAck': True, 'originalNamespaceUnchanged': True, 'globalNftWritten': False,
                'customersOrDatabaseTouched': False, 'ownedTableRemoved': True}
            print(json.dumps(result, sort_keys=True), flush=True)
        finally:
            stop.set(); client.close(); listener.close()
            for peer in peer_holder: peer.close()
            thread.join(timeout=2); require(not thread.is_alive(), 'SERVER_THREAD_NOT_JOINED')
    finally:
        for fd in reversed(held): os.close(fd)


def child_safe_code(raw):
    lines = raw.splitlines()
    if not lines: return None
    try: value = strict(lines[-1])
    except BaseException: return None
    if type(value) is not dict: return None
    code = value.get('code')
    return code if type(code) is str and re.fullmatch('B1_ACK_NS_[A-Z0-9_]+', code) else None


def child_safe_commands(raw):
    lines = raw.splitlines()
    if not lines: return None
    try: value = strict(lines[-1])
    except BaseException: return None
    if type(value) is not dict or type(value.get('commandEvidence')) is not list: return None
    allowed = set(BINARIES.values())
    rows = []
    for item in value['commandEvidence'][:32]:
        if type(item) is not dict: continue
        binary = item.get('binary')
        settled = item.get('settled') if type(item.get('settled')) is dict else {}
        exit_code = settled.get('exitCode')
        rows.append({'binary': binary if binary in allowed else None,
            'exitCode': exit_code if type(exit_code) is int else None,
            'stdoutBytes': item.get('stdoutBytes') if type(item.get('stdoutBytes')) is int else None,
            'stderrBytes': item.get('stderrBytes') if type(item.get('stderrBytes')) is int else None})
    return rows


def main():
    global FAILURE_EVIDENCE
    require(sys.platform == 'linux' and os.getuid() == os.getgid() == 0 and len(sys.argv) in (4, 5), 'ROOT_LINUX_ARGUMENTS')
    require(struct.calcsize('P') == 8 and os.uname().machine in ('x86_64', 'aarch64'), 'TCP_INFO_ABI_NOT_REVIEWED')
    mode, scope, expected_sha = sys.argv[1:4]
    require(mode in ('--run', '--child') and re.fullmatch('[a-f0-9]{32}', scope) and re.fullmatch('[a-f0-9]{64}', expected_sha), 'FIXED_ARGUMENTS')
    own = Path(__file__).resolve(); raw = small(own, 131072); require(sha(raw) == expected_sha, 'SOURCE_CHANGED')
    require(signal.getsignal(signal.SIGCHLD) != signal.SIG_IGN, 'UNREAPED_LEADER_POLICY')
    enable_subreaper()
    if mode == '--child':
        require(len(sys.argv) == 5, 'CHILD_BINDING_MISSING')
        parent = strict(sys.argv[4]); require(set(parent) == {'namespaces', 'dispatchDeadline'}, 'CHILD_PAYLOAD_SHAPE')
        child(scope, {key: tuple(value) for key, value in parent['namespaces'].items()}, parent['dispatchDeadline']); return
    require(len(sys.argv) == 4, 'RUN_ARGUMENTS')
    for path in BINARIES.values():
        row = Path(path).lstat(); require(stat.S_ISREG(row.st_mode) and not Path(path).is_symlink() and row.st_uid == 0 and not row.st_mode & 0o022, 'NATIVE_BINARY_NOT_PRESENT_OR_SAFE')
    modules_before_queries = module_names()
    for name in ('nfnetlink', 'nf_tables', 'nf_conntrack', 'nf_conntrack_netlink', 'nft_ct', 'nf_defrag_ipv4'):
        require(Path('/sys/module/' + name).is_dir(), 'MODULE_NOT_ALREADY_LOADED_' + name.upper())
    require(counter_module_ready(), 'COUNTER_MODULE_OR_REVIEWED_CORE_NOT_READY')
    before = parent_snapshot(); require(module_names() == modules_before_queries, 'READONLY_PREFLIGHT_MODULE_DRIFT')
    process = None; identity = None; primary = None; cleanup_error = None; after_error = None; after = None; settled = None
    output = bytearray(); error_output = bytearray()
    try:
        require(direct_children() == [], 'UNEXPECTED_PARENT_CHILD_BEFORE_NS')
        deadline = time.monotonic() + 60
        payload = {'namespaces': before['namespaces'], 'dispatchDeadline': deadline - 13}
        process = subprocess.Popen([sys.executable, '-I', '-B', str(own), '--child', scope, expected_sha, json.dumps(payload, separators=(',', ':'))],
            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE, close_fds=True, start_new_session=True,
            env={'PATH': '/usr/sbin:/usr/bin:/sbin:/bin', 'LC_ALL': 'C', 'LANG': 'C', 'PYTHONDONTWRITEBYTECODE': '1'})
        identity = process_identity(process.pid); assert_owned(process, identity)
        streams = {process.stdout.fileno(): output, process.stderr.fileno(): error_output}
        for fd in streams: os.set_blocking(fd, False)
        ended = None
        while (streams or ended is None) and time.monotonic() < deadline:
            if streams:
                for fd in select.select(list(streams), [], [], min(0.1, max(0.0, deadline - time.monotonic())))[0]:
                    available = LIMIT - len(output) - len(error_output)
                    block = os.read(fd, min(65536, available + 1))
                    if not block: del streams[fd]; continue
                    require(len(block) <= available, 'CHILD_OUTPUT_LIMIT'); streams[fd].extend(block)
            else:
                time.sleep(0.02)
            ended = os.waitid(os.P_PID, process.pid, os.WEXITED | os.WNOHANG | os.WNOWAIT)
            if ended is not None and not streams: break
        require(ended is not None and not streams, 'CHILD_DEADLINE')
        require(ended.si_code == os.CLD_EXITED and ended.si_status == 0 and not error_output, 'CHILD_NATURAL_NONZERO_OR_STDERR')
        rows = [strict(line) for line in output.splitlines()]
        require(len(rows) == 2 and rows[0]['phase'] == 'owned-new-netns' and rows[0]['pid'] == process.pid and
            rows[-1]['phase'] == 'synthetic-ack-drop-control-complete' and rows[-1]['passed'] is True and rows[-1]['namespace'] == rows[0]['namespace'], 'CHILD_RECEIPT_INVALID')
        require(group_finished(process, identity), 'CHILD_DESCENDANTS_NOT_FINISHED')
        settled = {'exitCode': process.wait(timeout=1), 'forcedOwnGroupCleanup': False, 'groupDescendantsDrained': True}
        require(settled['exitCode'] == 0, 'CHILD_WAIT_FAILED')
    except BaseException as error: primary = error
    finally:
        if process is not None:
            try:
                if process.returncode is None: settled = settle_owned(process, identity)
                require(direct_children() == [], 'OWNED_ORPHAN_PROCESS_REMAINS')
            except BaseException as error: cleanup_error = error
            finally:
                for stream in (process.stdout, process.stderr):
                    try: stream.close()
                    except BaseException as error:
                        if cleanup_error is None: cleanup_error = error
        # Always attempt the complete local parent snapshot even when cleanup
        # refuses. The enclosing original seven-group B after runs separately.
        try:
            after = parent_snapshot()
            require(after == before and module_names() == modules_before_queries, 'ORIGINAL_B_NETWORK_MODULE_OR_IDENTITY_CHANGED')
        except BaseException as error: after_error = error
        FAILURE_EVIDENCE = {'primaryCode': safe_error(primary), 'cleanupCode': safe_error(cleanup_error),
            'parentAfterCode': safe_error(after_error), 'childFailureCode': child_safe_code(output),
            'childCommands': child_safe_commands(output),
            'settled': settled, 'commandEvidence': COMMAND_EVIDENCE,
            'stdoutBytes': len(output), 'stderrBytes': len(error_output), 'stdoutSha256': sha(output), 'stderrSha256': sha(error_output)}
    if primary is not None: raise primary
    if cleanup_error is not None: raise cleanup_error
    if after_error is not None: raise after_error
    print(json.dumps({'passed': True, 'scope': scope, 'beforeParent': before, 'afterParent': after,
        'syntheticControl': rows[-1], 'childNaturalExit0': True, 'originalParentNetworkUnchanged': True,
        'fullOuterBProtectionStillRequired': True, 'globalNftWritten': False, 'serviceCustomerOrDatabaseWrite': False}, sort_keys=True))


if __name__ == '__main__':
    try: main()
    except BaseException as error:
        code = str(error) if isinstance(error, ValueError) and re.fullmatch('B1_ACK_NS_[A-Z0-9_]+', str(error)) else 'B1_ACK_NS_CONTROL_FAILED'
        print(json.dumps({'passed': False, 'code': code, 'errorClass': type(error).__name__, 'globalNftWritten': False,
                          'serviceCustomerOrDatabaseWrite': False, 'rawExceptionOrLocalsPrinted': False,
                          'osErrorEvidence': os_error_evidence(error),
                          'failureEvidence': FAILURE_EVIDENCE, 'commandEvidence': COMMAND_EVIDENCE}), flush=True)
        raise SystemExit(1) from None
