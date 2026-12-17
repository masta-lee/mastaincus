#!/usr/bin/env python3
"""Real retained published Agent -> same-source signed candidate on an empty VM.

The panel transport is an isolated TLS/HMAC fixture. Agents, supervisor,
filesystem, process identities and systemd are real; no production host is used.
"""
import argparse
import hashlib
import hmac
import json
import os
from pathlib import Path
import secrets
import ssl
import stat
import subprocess
import tempfile
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit

parser = argparse.ArgumentParser()
parser.add_argument('--old-elf', required=True)
parser.add_argument('--old-publisher', required=True)
parser.add_argument('--preview', required=True)
parser.add_argument('--source-commit', required=True)
parser.add_argument('--architecture', choices=['amd64', 'arm64'], required=True)
parser.add_argument('--case', choices=['normal', 'empty-lock', 'bad-response-mac'], default='normal')
parser.add_argument('--node', required=True)
parser.add_argument('--proof', required=True)
args = parser.parse_args()
assert os.name == 'posix' and os.geteuid() == 0
assert os.environ.get('GITHUB_ACTIONS') == 'true' and os.environ.get('RUNNER_ENVIRONMENT') == 'github-hosted'
assert os.uname().machine == ('x86_64' if args.architecture == 'amd64' else 'aarch64')
repo = Path(__file__).resolve().parent.parent
binary = Path('/usr/local/bin/incudal-agent')
config = Path('/etc/incudal-agent/config.yaml')
unit = Path('/etc/systemd/system/incudal-agent.service')
state = Path('/var/lib/incudal-agent/upgrade')
lock = Path('/run/incudal-agent-upgrade.lock')
assert not Path('/opt/incudal').exists() and not binary.exists() and not config.parent.exists() and not unit.exists()
assert not lock.exists() and not state.exists(), 'fresh disposable hosted VM only'
work = Path(tempfile.mkdtemp(prefix='legacy-agent-native-', dir='/root'))
log = (work / 'operations.log').open('wb')
phase = 'input-verification'

def command(argv, env=None, capture=False, timeout=90):
    result = subprocess.run(argv, cwd=repo, env=env, check=True, timeout=timeout,
                            stdout=subprocess.PIPE if capture else log, stderr=log)
    return result.stdout.decode() if capture else None

def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()

def copy_input(source, target, limit):
    fd = os.open(source, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        before = os.fstat(fd)
        assert stat.S_ISREG(before.st_mode) and before.st_nlink == 1 and 0 < before.st_size <= limit
        with os.fdopen(os.dup(fd), 'rb') as stream:
            data = stream.read(limit + 1)
        after = os.fstat(fd)
        assert len(data) == before.st_size and len(data) <= limit
        for key in ['st_dev', 'st_ino', 'st_size', 'st_mtime_ns', 'st_ctime_ns', 'st_mode', 'st_nlink']:
            assert getattr(before, key) == getattr(after, key)
        target.write_bytes(data)
        target.chmod(0o600)
    finally:
        os.close(fd)

private_preview = work / 'preview'
private_preview.mkdir(mode=0o700)
copy_input(args.old_elf, work / 'old-agent', 64 * 1024 * 1024)
copy_input(args.old_publisher, work / 'old-publisher.json', 256 * 1024)
for name in ['manifest.json', 'incudal-agent-linux-amd64', 'incudal-agent-linux-arm64',
             'incudal-agent-upgrade-supervisor-linux-amd64', 'incudal-agent-upgrade-supervisor-linux-arm64']:
    copy_input(Path(args.preview) / name, private_preview / name,
               256 * 1024 if name.endswith('.json') else 64 * 1024 * 1024)
verified = json.loads(command([args.node, str(repo / 'scripts/verify-legacy-agent-upgrade-input.mjs'),
    str(work / 'old-agent'), str(work / 'old-publisher.json'), str(private_preview),
    args.source_commit, args.architecture], capture=True))
manifest = json.loads((private_preview / 'manifest.json').read_text())
agent_id, secret = 'agt_' + secrets.token_urlsafe(24), 'ias_' + secrets.token_urlsafe(32)
old_seen, new_seen = threading.Event(), threading.Event()
observations = []
observation_lock = threading.Lock()

class Receiver(BaseHTTPRequestHandler):
    def log_message(self, *_):
        pass

    def do_POST(self):
        length = int(self.headers.get('Content-Length', '0'))
        if length <= 0 or length > 4 * 1024 * 1024:
            self.send_error(413)
            return
        body = self.rfile.read(length)
        body_hash = hashlib.sha256(body).hexdigest()
        message = '\n'.join(['POST', self.path, self.headers.get('x-incudal-timestamp', ''),
                             self.headers.get('x-incudal-nonce', ''), body_hash])
        valid = (self.path == '/api/agent/heartbeat' and self.headers.get('x-incudal-agent-id') == agent_id
                 and self.headers.get('x-incudal-body-sha256') == body_hash
                 and hmac.compare_digest(self.headers.get('x-incudal-signature', ''),
                    hmac.new(secret.encode(), message.encode(), hashlib.sha256).hexdigest()))
        version = json.loads(body).get('version') if valid else None
        if valid and version in [verified['oldVersion'], verified['version']]:
            with observation_lock:
                observations.append({'version': version, 'at': time.monotonic()})
            (old_seen if version == verified['oldVersion'] else new_seen).set()
        response = b'{"ok":true}'
        self.send_response(200 if valid else 401)
        self.send_header('Content-Type', 'application/json')
        nonce = self.headers.get('x-incudal-nonce', '')
        mac = hmac.new(secret.encode(), b'payincus/agent-response/v1\n' + nonce.encode() + b'\n' + response,
                       hashlib.sha256).hexdigest()
        if args.case == 'bad-response-mac' and version == verified['version']:
            mac = '0' * 64
        self.send_header('x-incudal-response-signature', mac)
        self.end_headers()
        self.wfile.write(response)

    def do_GET(self):
        request = urlsplit(self.path)
        name = request.path.rsplit('/', 1)[-1]
        if request.path == '/api/agent/manifest.json':
            data = (private_preview / 'manifest.json').read_bytes()
        elif request.path.startswith('/api/agent/binary/') and name in [item['name'] for item in manifest['files'].values()]:
            data = (private_preview / name).read_bytes()
        else:
            self.send_error(404)
            return
        self.send_response(200)
        self.send_header('Content-Length', str(len(data)))
        self.end_headers()
        self.wfile.write(data)

receiver = ThreadingHTTPServer(('127.0.0.1', 0), Receiver)
started = False
serving = False
try:
    phase = 'disposable-parent-preparation'
    # Hosted runner images may make /usr/local group-writable. Normalize only
    # root-owned real directories in this already-proven empty disposable VM;
    # never weaken the installer's parent checks or replace an existing identity.
    for name in ['/usr', '/usr/local', '/usr/local/bin', '/usr/local/libexec',
                 '/etc', '/etc/systemd', '/etc/systemd/system', '/var', '/var/lib', '/run']:
        parent = Path(name)
        if not parent.exists():
            parent.mkdir(mode=0o755)
        before = parent.lstat()
        assert stat.S_ISDIR(before.st_mode) and before.st_uid == 0 and before.st_gid == 0
        mode = stat.S_IMODE(before.st_mode)
        protected_mode = mode & ~0o022
        if mode != protected_mode:
            parent.chmod(protected_mode)
        after = parent.lstat()
        assert after.st_dev == before.st_dev and after.st_ino == before.st_ino
        assert stat.S_IMODE(after.st_mode) == protected_mode
        print(json.dumps({'phase': phase, 'parent': name, 'beforeMode': oct(mode), 'afterMode': oct(protected_mode)}), flush=True)
    phase = 'old-agent-start'
    config.parent.mkdir(mode=0o700)
    ca = config.parent / 'ci-panel-ca.pem'
    tls_key = work / 'panel.key'
    command(['openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '1', '-subj', '/CN=127.0.0.1',
             '-addext', 'subjectAltName=IP:127.0.0.1', '-keyout', str(tls_key), '-out', str(ca)])
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.load_cert_chain(ca, tls_key)
    receiver.socket = tls.wrap_socket(receiver.socket, server_side=True)
    threading.Thread(target=receiver.serve_forever, daemon=True).start()
    serving = True
    panel_url = 'https://127.0.0.1:' + str(receiver.server_port)
    binary.write_bytes((work / 'old-agent').read_bytes())
    binary.chmod(0o755)
    config.write_text(f'panel_url: "{panel_url}"\nagent_id: "{agent_id}"\nagent_secret: "{secret}"\n'
                      'heartbeat_interval_seconds: 30\nrequest_timeout_seconds: 10\n')
    config.chmod(0o600)
    unit.write_text('[Unit]\nDescription=Disposable formal Agent17 upgrade fixture\n[Service]\nType=simple\nUser=root\n'
                    f'ExecStart={binary} --config {config}\nEnvironment=SSL_CERT_FILE={ca}\nRestart=no\n')
    original_files = {str(config): digest(config), str(unit): digest(unit)}
    command(['systemctl', 'daemon-reload'])
    command(['systemctl', 'start', 'incudal-agent'])
    started = True
    assert old_seen.wait(50), 'formal old ELF did not send the authenticated original heartbeat'
    def process_identity():
        props = dict(line.split('=', 1) for line in command(['systemctl', 'show', 'incudal-agent',
                         '--property=MainPID,ActiveState,SubState'], capture=True).strip().splitlines())
        assert props['ActiveState'] == 'active' and props['SubState'] == 'running'
        pid = int(props['MainPID'])
        proc = Path('/proc') / str(pid)
        fields = (proc / 'stat').read_text().rsplit(')', 1)[1].split()
        return {'pid': pid, 'startId': Path('/proc/sys/kernel/random/boot_id').read_text().strip() + ':' + fields[19],
                'sha256': hashlib.sha256((proc / 'exe').read_bytes()).hexdigest()}
    old_identity = process_identity()
    assert old_identity['sha256'] == verified['oldSha256']
    empty_lock = None
    if args.case == 'empty-lock':
        lock.touch(mode=0o600, exist_ok=False)
        empty_lock = lock.stat()
    phase = 'supervisor-only-install'
    env = {**os.environ, 'INCUDAL_AGENT_SUPERVISOR_ONLY': '1', 'INCUDAL_PANEL_URL': panel_url,
           'CURL_CA_BUNDLE': str(ca), 'SSL_CERT_FILE': str(ca)}
    command(['bash', str(repo / 'server/templates/agent-install.sh')], env=env, timeout=120)
    assert process_identity() == old_identity, 'supervisor-only restarted or changed the formal old Agent'
    if empty_lock:
        current_lock = lock.stat()
        assert current_lock.st_dev == empty_lock.st_dev and current_lock.st_ino == empty_lock.st_ino and current_lock.st_size == 0
    else:
        assert not lock.exists(), 'supervisor-only touched the original upgrade lock'
    for file, sha in original_files.items():
        assert digest(Path(file)) == sha
    dropin = Path('/etc/systemd/system/incudal-agent-upgrade-supervisor.service.d')
    dropin.mkdir(mode=0o755)
    (dropin / 'ci-tls.conf').write_text('[Service]\nEnvironment=SSL_CERT_FILE=' + str(ca) + '\n')
    command(['systemctl', 'daemon-reload'])
    assert process_identity() == old_identity
    if empty_lock and verified['oldVersion'] in ['v1.0.24','v1.0.25']:
        # This fixture deliberately injects an unknown empty lock on newer Agents.
        # Only Agent17 has a proved migration; verify safe refusal and retain
        # the old process/lock rather than accepting a forged upgrade owner.
        phase = 'newer-agent-empty-lock-rejection'
        refused = subprocess.run([args.node, str(repo / 'scripts/prepare-legacy-agent-supervised-upgrade.mjs'),
                                  str(private_preview / 'manifest.json'), str(work / 'old-publisher.json'), panel_url],
                                 env=env, capture_output=True, timeout=90)
        assert refused.returncode != 0 and b'EMPTY_LOCK_PROOF_UNSUPPORTED_VERSION' in refused.stderr
        assert process_identity() == old_identity
        current_lock = lock.stat()
        assert current_lock.st_dev == empty_lock.st_dev and current_lock.st_ino == empty_lock.st_ino and current_lock.st_size == 0
        assert not (state / 'request.json').exists() and not (state / 'result.json').exists()
        assert not new_seen.is_set(), 'refused lock must never launch the candidate'
        for file, sha in original_files.items():
            assert digest(Path(file)) == sha
        old_seen.clear()
        assert old_seen.wait(50), 'refused upgrade must retain a fresh authenticated original heartbeat'
        proof = {**verified, 'case': args.case, 'phase': 'rejected-unverified-empty-lock', 'authenticatedHealth': True,
                 'oldProcess': old_identity, 'currentProcess': process_identity(), 'originalConfigAndUnitPreserved': True,
                 'emptyLockInodePreserved': True, 'candidateStarted': False,
                 'transport': 'isolated HTTPS/HMAC fixture; real formal ELF and systemd'}
        Path(args.proof).write_text(json.dumps(proof, indent=2) + '\n')
        print('PASS formal '+verified['oldVersion']+' unknown empty-lock refusal ' + json.dumps(proof))
        raise SystemExit(0)
    phase = 'signed-prepare'
    command([args.node, str(repo / 'scripts/prepare-legacy-agent-supervised-upgrade.mjs'),
             str(private_preview / 'manifest.json'), str(work / 'old-publisher.json'), panel_url], env=env, timeout=90)
    assert new_seen.wait(50), 'real signed candidate never sent its bound heartbeat'
    old_seen.clear()
    phase = 'native-terminal'
    result_path = state / 'result.json'
    deadline = time.monotonic() + 300
    result = None
    while time.monotonic() < deadline:
        if result_path.exists():
            value = json.loads(result_path.read_text())
            if value.get('phase') in ['succeeded', 'restored-running', 'rollback_failed']:
                result = value
                break
        time.sleep(0.5)
    assert result is not None, 'supervisor did not reach a natural bounded terminal result'
    expected = 'restored-running' if args.case == 'bad-response-mac' else 'succeeded'
    assert result['phase'] == expected
    assert result['authenticatedHealth'] == (expected == 'succeeded')
    current = process_identity()
    assert current['sha256'] == (verified['oldSha256'] if expected == 'restored-running' else verified['candidateSha256'])
    assert result['evidence']['pid'] == current['pid'] and result['evidence']['startId'] == current['startId']
    if expected == 'restored-running':
        assert old_seen.wait(50), 'rollback did not restore a valid original Agent17 heartbeat'
    if empty_lock:
        assert lock.stat().st_dev == empty_lock.st_dev and lock.stat().st_ino == empty_lock.st_ino
    for file, sha in original_files.items():
        assert digest(Path(file)) == sha
    status = dict(line.split('=', 1) for line in command(['systemctl', 'show', 'incudal-agent-upgrade-supervisor',
                        '--property=ActiveState,ExecMainStatus'], capture=True).strip().splitlines())
    end_deadline = time.monotonic() + 10
    while status['ActiveState'] not in ['inactive', 'failed'] and time.monotonic() < end_deadline:
        time.sleep(0.5)
        status = dict(line.split('=', 1) for line in command(['systemctl', 'show', 'incudal-agent-upgrade-supervisor',
                            '--property=ActiveState,ExecMainStatus'], capture=True).strip().splitlines())
    assert status['ActiveState'] in ['inactive', 'failed']
    assert (int(status['ExecMainStatus']) == 0) == (expected == 'succeeded')
    proof = {**verified, 'case': args.case, 'phase': result['phase'], 'authenticatedHealth': result['authenticatedHealth'],
             'oldProcess': old_identity, 'currentProcess': current, 'helperExit': int(status['ExecMainStatus']),
             'originalConfigAndUnitPreserved': True, 'emptyLockInodePreserved': bool(empty_lock),
             'transport': 'isolated HTTPS/HMAC fixture; real formal ELF and systemd'}
    Path(args.proof).write_text(json.dumps(proof, indent=2) + '\n')
    print('PASS formal Agent17 native supervised upgrade ' + json.dumps(proof))
except Exception:
    print('FAILED native legacy Agent upgrade at ' + phase, flush=True)
    log.flush()
    for line in (work / 'operations.log').read_text(errors='replace').splitlines()[-60:]:
        safe = line.replace(secret, '[redacted]').replace(agent_id, '[fixture-agent]')
        if not any(key in safe.lower() for key in ['agent_secret', 'password=', 'token=', 'secret=']):
            print(safe[:500])
    raise
finally:
    if started:
        subprocess.run(['systemctl', 'stop', 'incudal-agent-upgrade-supervisor', 'incudal-agent'], stdout=log, stderr=log)
    if serving:
        receiver.shutdown()
    receiver.server_close()
    log.close()
