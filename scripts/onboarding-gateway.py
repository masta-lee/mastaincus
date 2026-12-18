#!/usr/bin/env python3
"""Restricted SSH forced-command helper for the Incudal management gateway.

Authorize a dedicated key with:
restrict,command="/usr/local/sbin/incudal-onboarding-gateway" ssh-ed25519 ...
Only status, peer registration, fixed DNS installation and enrolled-host identity probes are supported.
"""
import fcntl
import ipaddress
import json
import os
import pathlib
import re
import shlex
import subprocess
import tempfile
import time
import hashlib
import base64
import sys
import stat
import ssl
import http.client
import http.server
import socketserver
import threading
import socket
import struct

INTERFACE = "incudal-mgmt"
CONFIG = pathlib.Path("/etc/wireguard") / (INTERFACE + ".conf")
STATE = pathlib.Path("/var/lib/incudal-onboarding")
MANAGEMENT_PUBLIC_KEY = pathlib.Path("/root/.ssh/incudal-host-management.pub")
DNS_TOOLS = pathlib.Path('/usr/local/libexec/incudal-onboarding-dns')
MAINTENANCE_MODULE_LIMITS = {'host-security-maintenance.py': 65536, 'host-kernel-maintenance.py': 128 * 1024}
KERNEL_RECONCILIATION_MODULE = 'host-kernel-reconciliation.py'
KERNEL_RECONCILIATION_LIMIT = 65536


def raise_management_ssh_transport_failure(result):
    if result.returncode != 255: return
    if b'Permission denied' in result.stderr: raise GatewayOperationError('GATEWAY_DNS_MANAGEMENT_AUTH_REQUIRED')
    if b'REMOTE HOST IDENTIFICATION HAS CHANGED' in result.stderr: raise GatewayOperationError('GATEWAY_DNS_HOST_IDENTITY_CHANGED')
    if b'INCUDAL_SSH_PIN_MISMATCH' in result.stderr or b'Host key verification failed' in result.stderr:
        raise GatewayOperationError('GATEWAY_DNS_HOST_IDENTITY_UNCONFIRMED')
    raise GatewayOperationError('GATEWAY_DNS_HOST_UNREACHABLE')


def harden_host(job, control):
    """Fixed installed security template only, for one pinned enrolled host."""
    raw = sys.stdin.buffer.read(16385)
    if len(raw) > 16384: raise ValueError('input too large')
    request = json.loads(raw, object_pairs_hook=strict_json)
    if not isinstance(request, dict) or set(request) != {'managementIp', 'sshPort', 'sshFingerprint', 'nodePublicKey', 'guests', 'allowUpdate', 'requestId', 'expiresAt'}:
        raise ValueError('invalid hardening request')
    if not isinstance(request['requestId'],str) or not re.fullmatch(r'[a-f0-9]{8}-(?:[a-f0-9]{4}-){3}[a-f0-9]{12}',request['requestId']):raise ValueError('invalid request id')
    if type(request['expiresAt']) is not int or not time.time()*1000 < request['expiresAt'] <= time.time()*1000+145000: raise ValueError('expired hardening')
    if type(request['allowUpdate']) is not bool or type(request['sshPort']) is not int or not 1 <= request['sshPort'] <= 65535: raise ValueError('invalid options')
    if not isinstance(request['sshFingerprint'], str) or not re.fullmatch(r'SHA256:[A-Za-z0-9+/]{43}', request['sshFingerprint']): raise ValueError('invalid fingerprint')
    if not isinstance(request['guests'], list) or len(request['guests']) > 1: raise ValueError('invalid guests')
    for guest in request['guests']:
        if not isinstance(guest, dict) or set(guest) != {'instanceId', 'pid'} or any(type(guest[key]) is not int or not 0 < guest[key] < 2**31 for key in guest): raise ValueError('invalid guest')
    saved = json.loads(read_protected_state(STATE / (job + '.json'), 4096), object_pairs_hook=strict_json)
    address = ipaddress.IPv4Address(saved['managementIp'])
    if address not in control.network or address in (control.ip, control.network.network_address, control.network.broadcast_address) or request['managementIp'] != str(address): raise ValueError('invalid target')
    peer = saved['nodePublicKey']
    if not isinstance(peer, str) or not re.fullmatch(r'[A-Za-z0-9+/]{43}=', peer) or request['nodePublicKey'] != peer: raise ValueError('peer mismatch')
    allowed = dict(line.split(maxsplit=1) for line in run('wg', 'show', INTERFACE, 'allowed-ips').splitlines())
    if allowed.get(peer) != str(address) + '/32': raise ValueError('route mismatch')
    template = read_protected_state(DNS_TOOLS / 'alpine-ssh-security.sh', 65536)
    payload = {**request, 'nodeId': job, 'template': base64.b64encode(template).decode()}
    script = "D=__import__('json').loads(__import__('base64').b64decode('" + base64.b64encode(json.dumps(payload).encode()).decode() + "'))\n" + HOST_HARDENING_SCRIPT
    with tempfile.TemporaryDirectory(prefix='incudal-security-', dir='/root') as directory:
        trust = pathlib.Path(directory) / 'known_hosts'; trust.write_text(''); trust.chmod(0o600)
        base = ['ssh', '-T', '-o', 'BatchMode=yes', '-o', 'StrictHostKeyChecking=yes', '-o', 'GlobalKnownHostsFile=/dev/null',
                '-o', 'UserKnownHostsFile=' + str(trust), '-o', 'ConnectTimeout=8', '-o', 'IdentitiesOnly=yes',
                '-i', str(MANAGEMENT_PUBLIC_KEY.with_suffix('')), '-p', str(request['sshPort'])]
        command = base + pinned_host_key_options(directory, address, request['sshFingerprint']) + ['root@' + str(address)]
        def invoke(tail, timeout, payload=None):
            options = {'capture_output': True, 'timeout': timeout, 'check': False}
            if payload is not None: options['input'] = payload
            try: return subprocess.run(command + [tail], **options)
            except subprocess.TimeoutExpired: raise GatewayOperationError('SSH_COMMAND_TIMEOUT') from None
        result = invoke('python3 -I -B -', 140, script.encode())
        if result.returncode == 255 and b'INCUDAL_SSH_PIN_MISMATCH' in result.stderr:
            # Only an offered non-default algorithm needs the bounded original
            # pin scan. No remote script executed before this SSH rejection.
            known = scan_registered_host(address, request['sshPort'], request['sshFingerprint'])
            trust.write_text(known[0] + '\n')
            command = base + ['root@' + str(address)]
            result = invoke('python3 -I -B -', 140, script.encode())
        raise_management_ssh_transport_failure(result)
        if result.returncode != 0:
            code = result.stdout.decode(errors='replace').strip()
            if code not in ['HARDENING_IDENTITY_CHANGED', 'HARDENING_PROBE_UNSUPPORTED', 'ALPINE_SSH_UPDATE_FAILED', 'ALPINE_SSH_VERIFICATION_FAILED', 'HARDENING_REMOTE_BUSY', 'HARDENING_JOURNAL_CONFLICT']:
                code = 'HARDENING_CHECK_FAILED'
            raise GatewayOperationError(code)
        if len(result.stdout) > 24576: raise ValueError('invalid receipt')
        receipt = json.loads(result.stdout, object_pairs_hook=strict_json)
        if not isinstance(receipt, dict) or set(receipt) != {'runtime', 'hostSshUpdated'} or type(receipt['hostSshUpdated']) is not bool: raise ValueError('invalid receipt')
        if not request['allowUpdate'] and receipt['hostSshUpdated']: raise ValueError('invalid read-only receipt')
        # Read-only work already used a new pinned root login and the fixed
        # script checked its UID and unchanged baseline. An update-authorized
        # request still needs a separate fresh login after its remote work.
        if request['allowUpdate']:
            fresh = invoke('id -u', 15)
            raise_management_ssh_transport_failure(fresh)
            if fresh.returncode != 0 or fresh.stdout.strip() != b'0': raise GatewayOperationError('ALPINE_SSH_VERIFICATION_FAILED')
    return {'nodeId': job, **receipt}


HOST_HARDENING_SCRIPT = r'''
import os,pathlib,json,time,base64,subprocess,re,fcntl,errno,stat,hashlib,tempfile
def active():
 if time.time()*1000 >= D['expiresAt']: raise ValueError('HARDENING_CHECK_FAILED')
def read(file):
 try:
  with pathlib.Path(file).open('r') as stream:return stream.read(8192).strip()
 except (OSError,ValueError):return None
def identity():
 if read('/etc/incudal-onboarding-id') != D['nodeId']: raise ValueError('HARDENING_IDENTITY_CHANGED')
template=base64.b64decode(D['template']).decode().replace('\r\n','\n')
def shell(tail, timeout, lock_fd=None, started=None):
 command=['timeout','-s','TERM','-k','3','85','sh','-s'] if tail=='alpine_ssh_security_update update' else ['sh','-s']
 if lock_fd is None:return subprocess.run(command,input=(template+'\n'+tail+'\n').encode(),capture_output=True,timeout=timeout,check=False)
 # Every descendant inherits the same flock description. A killed SSH/Python
 # parent cannot release it while apk or a package hook is still alive.
 process=subprocess.Popen(command,stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE,pass_fds=(lock_fd,))
 try:
  if started:started(process.pid)
  output,error=process.communicate((template+'\n'+tail+'\n').encode(),timeout=timeout)
 except BaseException:
  # Do not infer child termination from a transport timeout, or kill an
  # unverified PID. The fixed outer timeout bounds it; its inherited lock and
  # persisted PID/startTicks make the next request wait safely.
  raise
 return subprocess.CompletedProcess(command,process.returncode,output,error)

def process_owner(pid):
 value=read('/proc/'+str(pid)+'/stat')
 try:
  ticks=value.rsplit(')',1)[1].split()[19]
  if not ticks.isdigit():raise ValueError()
  return {'pid':pid,'startTicks':ticks}
 except (AttributeError,IndexError,ValueError):raise ValueError('HARDENING_REMOTE_BUSY')

def owner_alive(owner,boot):
 if not isinstance(owner,dict) or set(owner)!={'pid','startTicks'} or type(owner['pid']) is not int or owner['pid']<=0 or not isinstance(owner['startTicks'],str) or not owner['startTicks'].isdigit():raise ValueError('HARDENING_JOURNAL_CONFLICT')
 if boot!=read('/proc/sys/kernel/random/boot_id'):return False
 path=pathlib.Path('/proc/'+str(owner['pid']))
 if not path.exists():return False
 return process_owner(owner['pid'])==owner

def preflight():
 # All checks read actual target state. No host daemon, cache flush or cleanup.
 architecture=os.uname().machine;page_size=os.sysconf('SC_PAGE_SIZE');boot=read('/proc/sys/kernel/random/boot_id')
 if not re.fullmatch(r'[a-f0-9-]{36}',boot or ''):raise ValueError('HARDENING_PROBE_UNSUPPORTED')
 memory=read('/proc/meminfo') or ''
 available=re.search(r'^MemAvailable:\s+(\d+) kB$',memory,re.M)
 if not available:raise ValueError('HARDENING_PROBE_UNSUPPORTED')
 pressure_text=read('/proc/pressure/memory');pressure=None
 if pressure_text is not None:
  match=re.search(r'^some avg10=([0-9.]+) ',pressure_text,re.M)
  if not match:raise ValueError('HARDENING_PROBE_UNSUPPORTED')
  pressure=float(match.group(1))
 root=os.statvfs('/');busy=False
 enabled=read('/sys/module/apparmor/parameters/enabled')
 apparmor_support=enabled in ['Y','N']
 cmdline=(read('/proc/cmdline') or '').split()
 lsm=(read('/sys/kernel/security/lsm') or '').split(',')
 loader='unknown'
 for path,name in [('/boot/grub/grub.cfg','grub'),('/boot/extlinux.conf','extlinux'),('/boot/loader/loader.conf','systemd-boot')]:
  try:
   if pathlib.Path(path).is_file():loader=name;break
  except OSError:pass
 # The command line can contain private parameters. Return booleans only.
 apparmor_disabled='apparmor=0' in cmdline or any(part.startswith('lsm=') and 'apparmor' not in part[4:].split(',') for part in cmdline)
 # apk uses a POSIX byte-range lock. Opening read-only and taking a shared
 # nonblocking lock detects an active writer without creating/removing files.
 try:
  fd=os.open('/lib/apk/db/lock',os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
  try:
   if not stat.S_ISREG(os.fstat(fd).st_mode):raise ValueError('HARDENING_PROBE_UNSUPPORTED')
   try:fcntl.lockf(fd,fcntl.LOCK_SH|fcntl.LOCK_NB)
   except OSError as error:
    if error.errno in (errno.EACCES,errno.EAGAIN):busy=True
    else:raise
  finally:os.close(fd)
 except FileNotFoundError:pass
 for process in pathlib.Path('/proc').iterdir():
  if process.name.isdigit() and read(str(process/'comm')) in ['apk','apt','apt-get','dpkg','dnf','rpm']:busy=True;break
 return {'architecture':architecture,'bootId':boot,'pageSize':page_size,'memoryAvailableKiB':int(available.group(1)),
  'memoryPressure':pressure,'rootAvailableBytes':root.f_bavail*root.f_frsize,'rootAvailableInodes':root.f_favail,
  'rootReadonly':bool(root.f_flag & os.ST_RDONLY),'packageBusy':busy,'apparmorKernelSupport':apparmor_support,
  'apparmorBootDisabled':apparmor_disabled,'apparmorActive': 'apparmor' in lsm and enabled=='Y','bootloader':loader}

def writable(check):
 return check['architecture'] in ['x86_64','aarch64'] and check['pageSize'] in [4096,16384,65536] and not check['rootReadonly'] and not check['packageBusy'] and check['memoryAvailableKiB']>=131072 and (check['memoryPressure'] is None or check['memoryPressure']<5) and check['rootAvailableBytes']>=134217728 and check['rootAvailableInodes']>=512
def snapshot():
 identity();active()
 guests=[];ticks=[]
 for original in D['guests']:
  guest=dict(original);prefix='/proc/'+str(guest['pid'])
  guest['uidMap']=read(prefix+'/uid_map');guest['gidMap']=read(prefix+'/gid_map')
  status=read(prefix+'/status') or ''
  guest['seccomp']=next((int(line.split(':')[1].strip()) for line in status.splitlines() if line.startswith('Seccomp:')),None)
  guest['apparmor']=read(prefix+'/attr/current')
  stat=read(prefix+'/stat')
  ticks.append(stat.rsplit(')',1)[1].split()[19] if stat else None);guests.append(guest)
 release=read('/etc/alpine-release');lsm=(read('/sys/kernel/security/lsm') or '').split(',')
 fixed=bool(release and shell('alpine_ssh_assert_fixed && alpine_ssh_listener_current',8).returncode==0)
 return {'preflight':preflight(),'apparmor':'apparmor' in lsm and read('/sys/module/apparmor/parameters/enabled')=='Y','alpine':release is not None,
  'branch':'.'.join(release.split('.')[:2]) if release else None,'fixed':fixed,'guests':guests},ticks
def safe(guest):
 def mapping(text):
  try:
   maps=[list(map(int,line.split())) for line in (text or '').splitlines()]
   return bool(maps) and all(len(row)==3 and row[0]>=0 and row[1]>0 and row[2]>0 for row in maps) and any(row[0]==0 for row in maps)
  except ValueError:return False
 return mapping(guest['uidMap']) and mapping(guest['gidMap']) and guest['seccomp']==2

def protected(path, directory=False):
 for parent in [path,*path.parents]:
  info=parent.lstat()
  if info.st_uid!=0 or stat.S_ISLNK(info.st_mode) or info.st_mode&0o022:raise ValueError('HARDENING_JOURNAL_CONFLICT')
 info=path.lstat()
 if directory:
  if not stat.S_ISDIR(info.st_mode) or info.st_mode&0o077:raise ValueError('HARDENING_JOURNAL_CONFLICT')
 elif not stat.S_ISREG(info.st_mode) or info.st_nlink!=1 or info.st_size>65536 or info.st_mode&0o077:raise ValueError('HARDENING_JOURNAL_CONFLICT')

def security_baseline():
 # Digests remain only in the root-protected remote journal, never API/UI/logs.
 files=[pathlib.Path(name) for name in ['/etc/passwd','/etc/shadow','/etc/group','/etc/apk/repositories','/etc/conf.d/sshd']]
 files+=list(pathlib.Path('/etc/ssh').rglob('*'))
 if len(files)>256:raise ValueError('HARDENING_JOURNAL_CONFLICT')
 result={}
 for path in files:
  if path.is_symlink():raise ValueError('HARDENING_JOURNAL_CONFLICT')
  if not path.is_file():continue
  info=path.stat()
  if info.st_size>1048576:raise ValueError('HARDENING_JOURNAL_CONFLICT')
  with path.open('rb') as stream:content=stream.read(1048577)
  if len(content)>1048576:raise ValueError('HARDENING_JOURNAL_CONFLICT')
  result[str(path)]=[info.st_mode,info.st_uid,info.st_gid,hashlib.sha256(content).hexdigest()]
 return result

def journal_identity_matches(previous,expected):
 if not isinstance(previous,dict) or previous.get('version')!=2 or previous.get('phase') not in ['started','failed','verified']:raise ValueError('HARDENING_JOURNAL_CONFLICT')
 saved=previous.get('identity')
 if not isinstance(saved,dict) or set(saved)!=set(expected):raise ValueError('HARDENING_JOURNAL_CONFLICT')
 if saved==expected:return True
 # Only a completed receipt may be superseded by a newly pinned request after
 # a natural reboot or packaged recipe change. Keep original target/peer/pin.
 if previous['phase']!='verified' or any(saved[key]!=expected[key] for key in ['nodeId','nodePublicKey','sshFingerprint','architecture']):raise ValueError('HARDENING_JOURNAL_CONFLICT')
 return False

def journal_baseline_matches(previous,current,before):
 saved=previous.get('baseline')
 if not isinstance(saved,dict) or not saved:raise ValueError('HARDENING_JOURNAL_CONFLICT')
 if '/etc/ssh/sshd_config.apk-new' not in saved:current.pop('/etc/ssh/sshd_config.apk-new',None)
 if current==saved:return
 # A verified SSH package transaction is history, not a permanent freeze of
 # the administrator's SSH policy. Retain credential/host-key/account hashes;
 # only a regular root-owned main config may be revalidated against the
 # currently authenticated, patched listener. Started/failed work never adopts
 # a changed baseline, and arbitrary new/deleted files remain conflicts.
 path='/etc/ssh/sshd_config'
 old=saved.get(path);new=current.get(path)
 if previous.get('phase')!='verified' or not isinstance(old,list)or not isinstance(new,list)or len(old)!=4 or len(new)!=4:
  raise ValueError('HARDENING_JOURNAL_CONFLICT')
 if old[:3]!=new[:3]or not stat.S_ISREG(new[0])or new[0]&0o022 or new[1]!=0:
  raise ValueError('HARDENING_JOURNAL_CONFLICT')
 info=pathlib.Path(path).lstat()
 if not stat.S_ISREG(info.st_mode)or info.st_nlink!=1 or info.st_uid!=0 or info.st_mode&0o022:
  raise ValueError('HARDENING_JOURNAL_CONFLICT')
 if {key:value for key,value in current.items()if key!=path}!={key:value for key,value in saved.items()if key!=path}:
  raise ValueError('HARDENING_JOURNAL_CONFLICT')
 # Read-only parsing of the same original listener config is safe before a
 # library reexec. Requiring current mappings here would prevent the very
 # authorized maintenance that loads the installed patch. Package baseline,
 # original listener identity and all credentials/keys/other files still bind.
 if shell('alpine_ssh_standard_service && alpine_ssh_assert_fixed && "$(alpine_ssh_listener_binary)" -t',8).returncode:
  raise ValueError('HARDENING_JOURNAL_CONFLICT')

def journal_readonly(before):
 # Query the original task before accepting even an already-fixed listener.
 # This path neither creates state nor removes a legacy lock.
 directory=pathlib.Path('/var/lib/incudal-hardening')
 if not directory.exists():return
 protected(directory,True)
 journal=directory/'ssh.json'
 # AppArmor maintenance shares this protected directory but does not create
 # an SSH update journal. Its presence alone is not a broken SSH transaction.
 if not journal.exists():return
 lock=directory/'update.lock'
 if not lock.exists():raise ValueError('HARDENING_JOURNAL_CONFLICT')
 protected(lock);fd=os.open(lock,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
 try:
  try:fcntl.flock(fd,fcntl.LOCK_SH|fcntl.LOCK_NB)
  except BlockingIOError:raise ValueError('HARDENING_REMOTE_BUSY')
  if not journal.exists():return
  protected(journal)
  with journal.open('r') as stream:previous=json.loads(stream.read(65537))
  expected={'nodeId':D['nodeId'],'nodePublicKey':D['nodePublicKey'],'sshFingerprint':D['sshFingerprint'],
   'requestId':D['requestId'],'bootId':before['preflight']['bootId'],'architecture':before['preflight']['architecture'],
   'templateHash':hashlib.sha256(template.encode()).hexdigest()}
  journal_identity_matches(previous,expected)
  if previous['phase']=='started' and owner_alive(previous.get('owner'),expected['bootId']):raise ValueError('HARDENING_REMOTE_BUSY')
  journal_baseline_matches(previous,security_baseline(),before)
 finally:os.close(fd)

def journal_update(before):
 identity();active()
 directory=pathlib.Path('/var/lib/incudal-hardening')
 directory.mkdir(mode=0o700,exist_ok=True);protected(directory,True)
 lock=directory/'update.lock'
 fd=os.open(lock,os.O_CREAT|os.O_RDWR|os.O_NOFOLLOW|os.O_NONBLOCK,0o600)
 try:
  protected(lock)
  try:fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
  except BlockingIOError:raise ValueError('HARDENING_REMOTE_BUSY')
  journal=directory/'ssh.json'
  expected={'nodeId':D['nodeId'],'nodePublicKey':D['nodePublicKey'],'sshFingerprint':D['sshFingerprint'],
   'requestId':D['requestId'],'bootId':before['preflight']['bootId'],'architecture':before['preflight']['architecture'],
   'templateHash':hashlib.sha256(template.encode()).hexdigest()}
  previous=None
  try:
   protected(journal)
   with journal.open('r') as stream:previous=json.loads(stream.read(65537))
  except FileNotFoundError:pass
  same_request=journal_identity_matches(previous,expected) if previous else True
  # The lock is authoritative even across parent death. PID/startTicks also
  # rejects damaged/old ownership metadata; never clear a lock by elapsed time.
  if previous and previous['phase']=='started' and owner_alive(previous.get('owner'),expected['bootId']):raise ValueError('HARDENING_REMOTE_BUSY')
  baseline=security_baseline()
  if previous:
   journal_baseline_matches(previous,baseline,before)
  if previous and (not same_request or previous.get('baseline')!=baseline):
   # Preserve the old terminal record locally before replacing the current
   # pointer. Only root owns these receipts; never discard failed history.
   archived=directory/('ssh-'+hashlib.sha256(json.dumps(previous,sort_keys=True).encode()).hexdigest()+'.json')
   if archived.exists():
    protected(archived)
    if archived.read_text()!=json.dumps(previous,separators=(',',':')):raise ValueError('HARDENING_JOURNAL_CONFLICT')
   else:
    archive_fd=os.open(archived,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
    with os.fdopen(archive_fd,'w') as stream:stream.write(json.dumps(previous,separators=(',',':')));stream.flush();os.fsync(stream.fileno())
  owner=process_owner(os.getpid())
  def persist(phase,pid=None):
   nonlocal owner
   identity()
   if pid is not None:owner=process_owner(pid)
   descriptor,temporary=tempfile.mkstemp(prefix='.ssh-',dir=directory)
   try:
    with os.fdopen(descriptor,'w') as handle:
     os.fchmod(handle.fileno(),0o600);json.dump({'version':2,'identity':expected,'baseline':baseline,'phase':phase,'owner':owner},handle)
     handle.flush();os.fsync(handle.fileno())
    os.replace(temporary,journal)
    parent=os.open(directory,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    try:os.fsync(parent)
    finally:os.close(parent)
   finally:
    if os.path.exists(temporary):os.unlink(temporary)
  if not writable(preflight()):return False
  # A lost response does not permit replay: inspect the actual package/listener.
  if previous and shell('alpine_ssh_assert_fixed && alpine_ssh_listener_current',8).returncode==0:
   persist('verified');return False
  active();persist('started')
  result=shell('alpine_ssh_security_update update',90,fd,lambda pid:persist('started',pid))
  if result.returncode!=0 or not any(line in [b'INCUDAL_ALPINE_SSH_PATCH_INSTALLED',b'INCUDAL_ALPINE_SSH_ALREADY_FIXED'] for line in result.stdout.splitlines()):
   persist('failed');raise ValueError('ALPINE_SSH_UPDATE_FAILED')
  after=security_baseline()
  if '/etc/ssh/sshd_config.apk-new' not in baseline:after.pop('/etc/ssh/sshd_config.apk-new',None)
  if after!=baseline:raise ValueError('HARDENING_JOURNAL_CONFLICT')
  persist('verified');return True
 finally:os.close(fd)
try:
 identity();before,ticks=snapshot();updated=False
 journal_readonly(before)
 inspection_baseline=security_baseline()
 if D['allowUpdate'] and writable(before['preflight']) and all(safe(guest) for guest in before['guests']) and before['alpine'] and not before['fixed'] and before['branch'] in ['3.19','3.20','3.21','3.22','3.23','3.24','3.25']:
  identity();active()
  if D['expiresAt']-time.time()*1000 < 100000: raise ValueError('HARDENING_CHECK_FAILED')
  # Resource/lock state may have changed while the listener probe ran.
  if writable(preflight()):
   updated=journal_update(before)
 after,after_ticks=snapshot()
 final_baseline=security_baseline()
 if '/etc/ssh/sshd_config.apk-new' not in inspection_baseline:final_baseline.pop('/etc/ssh/sshd_config.apk-new',None)
 if final_baseline!=inspection_baseline:raise ValueError('HARDENING_JOURNAL_CONFLICT')
 if ticks!=after_ticks or after['branch']!=before['branch'] or any(after['preflight'][key]!=before['preflight'][key] for key in ['bootId','architecture','pageSize']): raise ValueError('HARDENING_IDENTITY_CHANGED')
 if updated and not after['fixed']: raise ValueError('ALPINE_SSH_VERIFICATION_FAILED')
 # This very SSH process and channel remains alive through the service reload.
 if os.getuid()!=0: raise ValueError('ALPINE_SSH_VERIFICATION_FAILED')
 print(json.dumps({'runtime':after,'hostSshUpdated':updated}))
except Exception as error:
 code=str(error)
 print(code if code in ['HARDENING_IDENTITY_CHANGED','ALPINE_SSH_UPDATE_FAILED','ALPINE_SSH_VERIFICATION_FAILED','HARDENING_REMOTE_BUSY','HARDENING_JOURNAL_CONFLICT'] else 'HARDENING_PROBE_UNSUPPORTED')
 raise SystemExit(1)
'''

def maintain_host(job, control):
    raw=sys.stdin.buffer.read(8193)
    if len(raw)>8192:raise ValueError('invalid maintenance request')
    request=json.loads(raw,object_pairs_hook=strict_json)
    keys={'managementIp','sshPort','sshFingerprint','nodePublicKey','operation'}
    if not isinstance(request,dict) or set(request)!=keys:raise ValueError('invalid maintenance request')
    operation=request['operation']
    if not isinstance(operation,dict):raise ValueError('invalid operation')
    kernel=operation.get('recipe')=='alpine-kernel-patch-v1'
    fields={'action','nodeId','requestId','identityHash','bootId','prepareHash','recipe','architecture','expiresAt','customers'}
    if set(operation)!=fields|({'expectedPlanHash'} if kernel else set()):raise ValueError('invalid operation')
    recipes=['alpine-kernel-patch-v1'] if kernel else ['alpine-apparmor-extlinux-v1','alpine-apparmor-grub-v1']
    actions=['inspect','prepare','status','reboot','rollback','verify','reconcile','complete'] if kernel else ['prepare','status','reboot','rollback','restore-customers']
    if operation['nodeId']!=job or operation['recipe'] not in recipes or operation['action'] not in actions:raise ValueError('invalid operation')
    if type(operation['expiresAt']) is not int or not time.time()*1000<operation['expiresAt']<=time.time()*1000+60000:raise ValueError('expired maintenance')
    if any(not isinstance(operation[key],str) or not re.fullmatch(r'[a-f0-9]{8}-(?:[a-f0-9]{4}-){3}[a-f0-9]{12}',operation[key]) for key in ['nodeId','requestId','bootId']):raise ValueError('invalid identity')
    if not isinstance(operation['identityHash'],str) or not re.fullmatch('[a-f0-9]{64}',operation['identityHash']):raise ValueError('invalid identity')
    if operation['architecture'] not in ['x86_64','aarch64'] or operation['prepareHash'] is not None and (not isinstance(operation['prepareHash'],str) or not re.fullmatch('[a-f0-9]{64}',operation['prepareHash'])):raise ValueError('invalid recipe')
    if not isinstance(operation['customers'],list) or len(operation['customers'])>1:raise ValueError('invalid customer baseline')
    if kernel:
        if operation['customers']!=[] or not isinstance(operation['prepareHash'],str):raise ValueError('invalid kernel baseline')
        if operation['action']=='inspect':
            if operation['expectedPlanHash'] is not None or operation['prepareHash']!='0'*64:raise ValueError('invalid kernel plan')
        elif not isinstance(operation['expectedPlanHash'],str) or not re.fullmatch('[a-f0-9]{64}',operation['expectedPlanHash']):raise ValueError('invalid kernel plan')
    for customer in operation['customers']:
        if not isinstance(customer,dict) or set(customer)!={'name','uuid','attempt','state','autostart'} or not isinstance(customer['name'],str) or not re.fullmatch('[a-zA-Z0-9][a-zA-Z0-9_.-]{0,62}',customer['name']) or customer['state'] not in ['running','stopped','suspended']:raise ValueError('invalid customer baseline')
        if customer['autostart'] is not None and customer['autostart'] not in ['true','false','0','1']:raise ValueError('invalid customer baseline')
        if any(not isinstance(customer[key],str) or not re.fullmatch(r'[a-f0-9]{8}-(?:[a-f0-9]{4}-){3}[a-f0-9]{12}',customer[key]) for key in ['uuid','attempt']):raise ValueError('invalid customer baseline')
    if type(request['sshPort']) is not int or not 1<=request['sshPort']<=65535 or not isinstance(request['sshFingerprint'],str) or not re.fullmatch(r'SHA256:[A-Za-z0-9+/]{43}',request['sshFingerprint']):raise ValueError('invalid SSH')
    saved=json.loads(read_protected_state(STATE/(job+'.json'),4096),object_pairs_hook=strict_json)
    address=ipaddress.IPv4Address(saved['managementIp']);peer=saved['nodePublicKey']
    if address not in control.network or address in (control.ip,control.network.network_address,control.network.broadcast_address) or request['managementIp']!=str(address) or peer!=request['nodePublicKey']:raise ValueError('invalid binding')
    allowed=dict(line.split(maxsplit=1) for line in run('wg','show',INTERFACE,'allowed-ips').splitlines())
    if allowed.get(peer)!=str(address)+'/32':raise ValueError('route mismatch')
    source=read_protected_state(DNS_TOOLS/'host-security-maintenance.py',65536,complete=True)
    kernel_source=read_protected_state(DNS_TOOLS/'host-kernel-maintenance.py',MAINTENANCE_MODULE_LIMITS['host-kernel-maintenance.py'],complete=True)
    reconciliation_source=None
    if b'MAINTENANCE_COORDINATION' in kernel_source:
        try: reconciliation_source=read_protected_state(DNS_TOOLS/KERNEL_RECONCILIATION_MODULE,KERNEL_RECONCILIATION_LIMIT,complete=True)
        except FileNotFoundError: pass
    if kernel and operation['action'] in ['reconcile','complete'] and not reconciliation_source: raise GatewayOperationError('HARDENING_KERNEL_CHANNEL_UPGRADE_REQUIRED')
    known=scan_registered_host(address,request['sshPort'],request['sshFingerprint'])
    with tempfile.TemporaryDirectory(prefix='incudal-maintenance-',dir='/root') as directory:
        trust=pathlib.Path(directory)/'known_hosts';trust.write_text(known[0]+'\n');trust.chmod(0o600)
        command=['ssh','-T','-o','BatchMode=yes','-o','StrictHostKeyChecking=yes','-o','GlobalKnownHostsFile=/dev/null',
          '-o','UserKnownHostsFile='+str(trust),'-o','ConnectTimeout=8','-o','IdentitiesOnly=yes','-i',str(MANAGEMENT_PUBLIC_KEY.with_suffix('')),
          '-p',str(request['sshPort']),'root@'+str(address),'python3 -I -B -']
        encoded=base64.b64encode(json.dumps(operation).encode()).decode()
        # Execute the fixed packaged module, not a caller-provided script.
        apparmor_encoded=base64.b64encode(source).decode()
        kernel_encoded=base64.b64encode(kernel_source).decode()
        reconciliation_encoded=base64.b64encode(reconciliation_source).decode() if reconciliation_source else ''
        script=("import base64,json,re\nREQUEST=json.loads(base64.b64decode("+repr(encoded)+"))\n"
          "try:\n kernel_scope={'__name__':'incudal_kernel_fixed'}\n"
          " exec(compile(base64.b64decode("+repr(kernel_encoded)+"),'incudal-host-kernel-maintenance.py','exec'),kernel_scope)\n"
          " apparmor_scope={'__name__':'incudal_apparmor_fixed'}\n"
          " exec(compile(base64.b64decode("+repr(apparmor_encoded)+"),'incudal-host-security-maintenance.py','exec'),apparmor_scope)\n"
          " apparmor_scope['KERNEL_JOURNAL_GUARD']=kernel_scope['assert_kernel_idle']\n"
          " kernel_scope['APPARMOR_JOURNAL_GUARD']=apparmor_scope['assert_apparmor_idle']\n"
          " if callable(apparmor_scope.get('kernel_prefix_sources')):kernel_scope['SOURCE_PLANNER']=lambda *args:apparmor_scope['kernel_prefix_sources'](kernel_scope,*args)\n"
          " if callable(apparmor_scope.get('kernel_prefix_bind')):apparmor_scope['kernel_prefix_bind'](kernel_scope)\n"
          " recovery_scope={'__name__':'incudal_kernel_reconciliation_fixed'}\n"
          " RECOVERY_SOURCE=base64.b64decode("+repr(reconciliation_encoded)+")\n"
          " if RECOVERY_SOURCE:exec(compile(RECOVERY_SOURCE,'incudal-host-kernel-reconciliation.py','exec'),recovery_scope)\n"
          " if RECOVERY_SOURCE:\n"
          "  original_guard=apparmor_scope['KERNEL_JOURNAL_GUARD']\n"
          "  apparmor_scope['KERNEL_JOURNAL_GUARD']=lambda value:(recovery_scope['agent_owner_allowed'](kernel_scope,value),original_guard(value))[-1]\n"
          " if REQUEST['recipe']=='alpine-kernel-patch-v1' and RECOVERY_SOURCE:result=recovery_scope['execute'](kernel_scope,REQUEST)\n"
          " else:\n"
          "  scope=kernel_scope if REQUEST['recipe']=='alpine-kernel-patch-v1' else apparmor_scope\n"
          "  result=scope['execute'](REQUEST)\n"
          " print(json.dumps(result))\n"
          "except Exception as error:\n code=str(error);print(json.dumps({'error':code if re.fullmatch('HARDENING_[A-Z_]{1,90}',code) else 'HARDENING_PREPARE_FAILED'}));raise SystemExit(1)\n")
        result=subprocess.run(command,input=script.encode(),capture_output=True,timeout=55000/1000,check=False)
        if len(result.stdout)>8192:raise GatewayOperationError('HARDENING_PREPARE_FAILED')
        try:receipt=json.loads(result.stdout,object_pairs_hook=strict_json)
        except ValueError:raise GatewayOperationError('HARDENING_REMOTE_RESULT_UNKNOWN')
        if result.returncode:
            code=receipt.get('error') if isinstance(receipt,dict) else None
            permitted=['HARDENING_JOURNAL_CONFLICT','HARDENING_REMOTE_BUSY','HARDENING_PREPARE_FAILED','HARDENING_RECIPE_UNSUPPORTED','HARDENING_RETRY_EXHAUSTED',
              'HARDENING_CONTROL_PLANE_TARGET','HARDENING_BOOT_LAYOUT_UNSUPPORTED','HARDENING_APPARMOR_KERNEL_UNSUPPORTED',
              'HARDENING_APPARMOR_TOOLS_REQUIRED','HARDENING_PREPARE_INCOMPLETE','HARDENING_FILESYSTEM_READONLY','HARDENING_DISK_LOW','HARDENING_MEMORY_LOW','HARDENING_PACKAGE_BUSY','HARDENING_REQUEST_EXPIRED','HARDENING_IDENTITY_CHANGED','HARDENING_CUSTOMER_BOOT_RECOVERY_UNVERIFIED','HARDENING_BUSY','HARDENING_GUEST_RUNTIME_UNSAFE']
            permitted+=['HARDENING_KERNEL_JOURNAL_CONFLICT','HARDENING_KERNEL_OTHER_JOURNAL_UNKNOWN','HARDENING_KERNEL_OTHER_MAINTENANCE',
              'HARDENING_KERNEL_PREPARE_FAILED','HARDENING_KERNEL_STEP_TIMEOUT','HARDENING_KERNEL_CHILD_PENDING',
              'HARDENING_KERNEL_UNTRUSTED_PATH','HARDENING_KERNEL_SOURCE_CHANGED','HARDENING_KERNEL_CACHE_CHANGED',
              'HARDENING_KERNEL_PLAN_CHANGED','HARDENING_KERNEL_REQUEST_UNKNOWN','HARDENING_KERNEL_BRANCH_UNSUPPORTED',
              'HARDENING_KERNEL_FLAVOR_AMBIGUOUS','HARDENING_KERNEL_VERSION_UNSUPPORTED','HARDENING_KERNEL_BOOT_LAYOUT_UNSUPPORTED',
              'HARDENING_KERNEL_BOOT_UNKNOWN','HARDENING_KERNEL_RUNNING_PACKAGE_MISMATCH','HARDENING_KERNEL_SERIES_CHANGE_REQUIRED',
              'HARDENING_KERNEL_HOST_OCCUPIED','HARDENING_KERNEL_HOST_BUSY','HARDENING_KERNEL_PACKAGE_PLAN_CHANGED',
              'HARDENING_KERNEL_PACKAGE_SOURCE_UNKNOWN','HARDENING_KERNEL_PACKAGE_POLICY_UNKNOWN','HARDENING_KERNEL_WORLD_CONSTRAINT',
              'HARDENING_KERNEL_PACKAGE_PAYLOAD_INCOMPLETE','HARDENING_KERNEL_PACKAGE_FORMAT_UNSUPPORTED','HARDENING_KERNEL_TOOLS_REQUIRED',
              'HARDENING_KERNEL_PREPARE_INCOMPLETE','HARDENING_KERNEL_PREPARE_CHANGED','HARDENING_KERNEL_PACKAGE_INVENTORY_CHANGED','HARDENING_KERNEL_RECONCILIATION_REQUIRED','HARDENING_KERNEL_RECONCILIATION_INVALID','HARDENING_MAINTENANCE_OWNER_CONFLICT','HARDENING_KERNEL_CHANNEL_UPGRADE_REQUIRED','HARDENING_KERNEL_BOOT_UNCONFIRMED',
              'HARDENING_KERNEL_REBOOT_UNCONFIRMED','HARDENING_KERNEL_ROLLBACK_INCOMPLETE','HARDENING_KERNEL_ROLLBACK_BOOT_UNCONFIRMED',
              'HARDENING_KERNEL_CLOCK_UNREADY','HARDENING_KERNEL_DNS_UNREADY','HARDENING_KERNEL_INCUS_UNREADY',
              'HARDENING_ADMIN_REQUIRED','HARDENING_IDENTITY_MISSING','HARDENING_KERNEL_ARCHIVE_CONFLICT',
              'HARDENING_KERNEL_BACKUP_CHANGED','HARDENING_KERNEL_BOOT_ARGUMENTS_CHANGED','HARDENING_KERNEL_BOOT_FILES_CHANGED',
              'HARDENING_KERNEL_BOOT_GENERATOR_UNSUPPORTED','HARDENING_KERNEL_BOOT_MISMATCH','HARDENING_KERNEL_CACHE_UNKNOWN',
              'HARDENING_KERNEL_CONFIGURATION_CHANGED','HARDENING_KERNEL_COPY_CHANGED','HARDENING_KERNEL_DISK_LOW',
              'HARDENING_KERNEL_INCUS_IDENTITY_UNKNOWN','HARDENING_KERNEL_MODULES_CHANGED','HARDENING_KERNEL_MODULES_UNKNOWN',
              'HARDENING_KERNEL_ORPHAN_PREPARATION','HARDENING_KERNEL_PACKAGE_DOWNGRADE_REFUSED',
              'HARDENING_KERNEL_PACKAGE_INVENTORY_UNKNOWN','HARDENING_KERNEL_PREPARE_STATE_UNKNOWN',
              'HARDENING_KERNEL_PROCESS_QUERY_INCOMPLETE','HARDENING_KERNEL_STAGING_CHANGED']
            raise GatewayOperationError(code if code in permitted else 'HARDENING_REMOTE_RESULT_UNKNOWN')
        return receipt


class GatewayOperationError(ValueError):
    def __init__(self, code):
        self.code = code
        super().__init__(code)


def verified_host_scan(scan, fingerprint):
    known = {}
    algorithms = set()
    for line in scan.stdout.decode(errors='replace').splitlines():
        fields = line.split()
        if len(fields) != 3 or fields[1] not in ['ssh-ed25519', 'ssh-rsa', 'ecdsa-sha2-nistp256']:
            continue
        try:
            actual = 'SHA256:' + base64.b64encode(hashlib.sha256(base64.b64decode(fields[2], validate=True)).digest()).decode().rstrip('=')
        except ValueError:
            continue
        algorithms.add(fields[1])
        if actual == fingerprint:
            known[(fields[1], fields[2])] = line
    if len(known) == 1:
        return list(known.values())
    if not scan.stdout.strip():
        raise GatewayOperationError('GATEWAY_DNS_HOST_UNREACHABLE')
    # A partial scan can contain a different, valid algorithm while the
    # original key's connection was dropped by sshd MaxStartups. It cannot
    # prove the original identity changed, and must never authorize a write.
    if algorithms != {'ssh-ed25519', 'ssh-rsa', 'ecdsa-sha2-nistp256'}:
        raise GatewayOperationError('GATEWAY_DNS_HOST_IDENTITY_UNCONFIRMED')
    raise GatewayOperationError('GATEWAY_DNS_HOST_IDENTITY_CHANGED')


def scan_registered_host(address, port, fingerprint, probe=None):
    # One unauthenticated connection at a time, stopping at the original pin.
    # Keep the whole scan bounded; never retry the remote installer here.
    deadline = time.monotonic() + 15
    observed = []
    timed_out = False
    for algorithm in ['ed25519', 'rsa', 'ecdsa']:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            timed_out = True
            break
        command = ['ssh-keyscan', '-T', '5', '-p', str(port), '-t', algorithm, str(address)]
        try:
            scan = probe(command) if probe else subprocess.run(command, capture_output=True, timeout=min(6, remaining), check=False)
        except subprocess.TimeoutExpired as error:
            timed_out = True
            if isinstance(error.stdout, bytes): observed.append(error.stdout)
            continue
        except GatewayOperationError as error:
            if error.code != 'SSH_COMMAND_TIMEOUT': raise
            timed_out = True
            continue
        if len(scan.stdout) > 65536: raise GatewayOperationError('GATEWAY_DNS_HOST_IDENTITY_UNCONFIRMED')
        observed.append(scan.stdout)
        try:
            return verified_host_scan(scan, fingerprint)
        except GatewayOperationError as error:
            if error.code not in ['GATEWAY_DNS_HOST_UNREACHABLE', 'GATEWAY_DNS_HOST_IDENTITY_UNCONFIRMED', 'GATEWAY_DNS_HOST_IDENTITY_CHANGED']: raise
    combined = subprocess.CompletedProcess([], 0, stdout=b'\n'.join(observed), stderr=b'')
    if timed_out and not combined.stdout.strip(): raise GatewayOperationError('SSH_COMMAND_TIMEOUT')
    return verified_host_scan(combined, fingerprint)


def strict_json(pairs):
    result = {}
    for name, value in pairs:
        if name in result: raise ValueError('duplicate input field')
        result[name] = value
    return result


def read_protected_state(path, limit, complete=False):
    for parent in [path, *path.parents]:
        info = parent.lstat()
        if info.st_uid != 0 or stat.S_ISLNK(info.st_mode) or info.st_mode & 0o022:
            raise ValueError('untrusted recovery state')
    descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        info = os.fstat(descriptor)
        if not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022 or info.st_nlink != 1 or info.st_size > limit:
            raise ValueError('invalid recovery state')
        if complete:
            parts = []; size = 0
            while size <= limit:
                part = os.read(descriptor, min(65536, limit + 1 - size))
                if not part: break
                parts.append(part); size += len(part)
            content = b''.join(parts)
        else:
            content = os.read(descriptor, limit + 1)
        if len(content) > limit or complete and len(content) != info.st_size: raise ValueError('invalid recovery state')
        return content
    finally:
        os.close(descriptor)


def maintenance_capability():
    # DNS v2 also exists in older helpers. Only a complete, protected pair can
    # advertise maintenance support; the controller compares both full hashes
    # with its packaged templates before dispatching a kernel operation.
    hashes = {}
    try:
        for name, limit in MAINTENANCE_MODULE_LIMITS.items():
            raw = read_protected_state(DNS_TOOLS / name, limit, complete=True)
            if not raw:
                return {}
            hashes[name] = hashlib.sha256(raw).hexdigest()
    except (OSError, ValueError):
        # A missing/unsafe module must not break legacy DNS or gateway status.
        return {}
    return {'maintenanceProtocolVersion': 2, 'maintenanceModuleHashes': hashes}


def kernel_reconciliation_capability():
    try:
        source = read_protected_state(DNS_TOOLS / KERNEL_RECONCILIATION_MODULE, KERNEL_RECONCILIATION_LIMIT, complete=True)
        if not source: return {}
        return {'kernelReconciliationVersion': 1, 'kernelReconciliationModuleHash': hashlib.sha256(source).hexdigest()}
    except (OSError, ValueError): return {}


def maintenance_coordination_capability():
    try:
        source = read_protected_state(pathlib.Path(__file__), 131072, complete=True)
        if not source: return {}
        return {'maintenanceCoordinationVersion': 2, 'maintenanceCoordinatorHash': hashlib.sha256(source).hexdigest()}
    except (OSError, ValueError): return {}


def install_host_dns(job, control, gateway_public):
    # A fixed one-hop operation, restricted to a previously reserved management
    # /32. It never connects to the host's customer-facing public SSH port.
    raw = sys.stdin.buffer.read(24577)
    if len(raw) > 24576: raise ValueError('input too large')
    request = json.loads(raw, object_pairs_hook=strict_json)
    fields = {'hostname', 'port', 'sshPort', 'sshFingerprint', 'nodePublicKey'}
    if not isinstance(request, dict) or set(request) not in [fields, fields | {'revision', 'previous'}, fields | {'persistListenPort'}, fields | {'revision', 'previous', 'persistListenPort'}]: raise ValueError('invalid DNS request')
    if 'persistListenPort' in request and request['persistListenPort'] is not True: raise ValueError('invalid listener request')
    migrating = 'revision' in request
    if migrating and (type(request['revision']) is not int or not 0 <= request['revision'] < 2 ** 53 or
                      not isinstance(request['previous'], list) or len(request['previous']) > 64): raise ValueError('invalid DNS migration')
    domain = request['hostname']
    if not isinstance(domain, str) or len(domain) > 253 or domain != domain.lower() or not re.fullmatch(r'(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z](?:[a-z0-9-]{0,61}[a-z0-9])?', domain): raise ValueError('invalid domain')
    if domain.endswith(('.localhost', '.local', '.internal', '.invalid', '.test')): raise ValueError('nonpublic domain')
    if any(type(request[name]) is not int or not 1 <= request[name] <= 65535 for name in ['port', 'sshPort']): raise ValueError('invalid port')
    if not isinstance(request['sshFingerprint'], str) or not re.fullmatch(r'SHA256:[A-Za-z0-9+/]{43}', request['sshFingerprint']): raise ValueError('invalid fingerprint')
    reservation = STATE / (job + '.json')
    for parent in [reservation, *reservation.parents]:
        info = parent.lstat()
        if info.st_uid != 0 or stat.S_ISLNK(info.st_mode) or info.st_mode & 0o022: raise ValueError('untrusted management reservation')
    if not reservation.is_file() or reservation.stat().st_size > 4096 or reservation.stat().st_nlink != 1: raise ValueError('invalid management reservation')
    saved = json.loads(reservation.read_text(), object_pairs_hook=strict_json)
    address = ipaddress.IPv4Address(saved['managementIp'])
    if address not in control.network or address in (control.ip, control.network.network_address, control.network.broadcast_address): raise ValueError('invalid management target')
    peer_key = saved['nodePublicKey']
    if not re.fullmatch(r'[A-Za-z0-9+/]{43}=', peer_key) or request['nodePublicKey'] != peer_key: raise ValueError('invalid peer identity')
    if run('wg', 'show', INTERFACE, 'listen-port') != str(request['port']): raise ValueError('gateway port conflict')
    allowed = dict(line.split(maxsplit=1) for line in run('wg', 'show', INTERFACE, 'allowed-ips').splitlines())
    if allowed.get(peer_key) != str(address) + '/32': raise ValueError('management route conflict')
    files = {}
    for name in ['refresh-host-gateway-endpoint.py', 'install-host-gateway-dns.sh']:
        path = DNS_TOOLS / name
        for parent in [path, *path.parents]:
            info = parent.lstat()
            if info.st_uid != 0 or stat.S_ISLNK(info.st_mode) or info.st_mode & 0o022: raise ValueError('untrusted DNS tool')
        if not path.is_file() or path.stat().st_size > 65536: raise ValueError('invalid DNS tool')
        files[name] = path.read_bytes()
    known = scan_registered_host(address, request['sshPort'], request['sshFingerprint'])
    binding = {'schemaVersion': 1, 'nodeId': job, 'localPublicKey': peer_key, 'peerPublicKey': gateway_public,
               'localAddress': str(address) + '/32', 'allowedIp': str(control.ip) + '/32', 'hostname': domain, 'port': request['port']}
    with tempfile.TemporaryDirectory(prefix='incudal-host-dns-', dir='/root') as directory:
        trust = pathlib.Path(directory) / 'known_hosts'; trust.write_text(known[0] + '\n'); trust.chmod(0o600)
        # Base64 contains no shell metacharacters. Only fixed trusted release
        # files and the strict JSON binding are transported, never user scripts.
        script = 'set -eu\numask 077\nd=$(mktemp -d /root/incudal-dns-install-XXXXXX)\ntrap \'rm -f "$d/refresh-host-gateway-endpoint.py" "$d/install-host-gateway-dns.sh"; rmdir "$d"\' EXIT\n'
        for name, content in files.items():
            script += "printf '%s' '" + base64.b64encode(content).decode() + "' | base64 -d > \"$d/" + name + '\"\n'
        payload = {'binding': binding, 'revision': request['revision'], 'previous': request['previous']} if migrating else binding
        script += "printf '%s' '" + base64.b64encode(json.dumps(payload, separators=(',', ':')).encode()).decode() + "' | base64 -d | bash \"$d/install-host-gateway-dns.sh\"" + (' --migrate' if migrating else '') + '\n'
        try:
            result = subprocess.run(['ssh', '-T', '-o', 'BatchMode=yes', '-o', 'StrictHostKeyChecking=yes', '-o', 'GlobalKnownHostsFile=/dev/null',
                                     '-o', 'UserKnownHostsFile=' + str(trust), '-o', 'ConnectTimeout=10', '-o', 'IdentitiesOnly=yes',
                                     '-i', str(MANAGEMENT_PUBLIC_KEY.with_suffix('')), '-p', str(request['sshPort']), 'root@' + str(address), 'sh -s'],
                                    input=script.encode(), capture_output=True, timeout=90, check=False)
        except subprocess.TimeoutExpired:
            raise GatewayOperationError('SSH_COMMAND_TIMEOUT') from None
        if result.returncode != 0:
            if result.returncode == 255:
                if b'Permission denied' in result.stderr:
                    raise GatewayOperationError('GATEWAY_DNS_MANAGEMENT_AUTH_REQUIRED')
                if b'Host key verification failed' in result.stderr or b'REMOTE HOST IDENTIFICATION HAS CHANGED' in result.stderr:
                    raise GatewayOperationError('GATEWAY_DNS_HOST_IDENTITY_CHANGED')
                raise GatewayOperationError('GATEWAY_DNS_HOST_UNREACHABLE')
            if b'"code":"HOST_GATEWAY_DNS_SERVICE_BUSY"' in result.stdout:
                raise GatewayOperationError('GATEWAY_DNS_SERVICE_BUSY')
            if b'"code":"HOST_GATEWAY_DNS_LOOKUP_FAILED"' in result.stdout:
                raise GatewayOperationError('GATEWAY_DNS_LOOKUP_FAILED')
            if b'"code":"HOST_GATEWAY_DNS_RUNTIME_UNAVAILABLE"' in result.stdout:
                raise GatewayOperationError('GATEWAY_DNS_RUNTIME_UNAVAILABLE')
            raise GatewayOperationError('GATEWAY_DNS_INSTALL_FAILED')
        if b'Existing gateway DNS refresh enabled' not in result.stdout: raise ValueError('missing DNS install receipt')
        if request.get('persistListenPort') and b'INCUDAL_LISTEN_PORT_PERSISTED' not in result.stdout:
            raise GatewayOperationError('GATEWAY_DNS_LISTEN_PORT_PENDING')
    return {'nodeId': job, 'dnsRefreshInstalled': True, 'endpoint': domain + ':' + str(request['port']), 'keysAndRoutesPreserved': True,
            **({'listenPortPersisted': True} if request.get('persistListenPort') else {}),
            **({'revision': request['revision']} if migrating else {})}


def run(*args):
    try:
        return subprocess.check_output(args, text=True, stderr=subprocess.DEVNULL, timeout=3).strip()
    except subprocess.TimeoutExpired:
        raise GatewayOperationError('SSH_COMMAND_TIMEOUT') from None
    except subprocess.CalledProcessError:
        raise GatewayOperationError('GATEWAY_RECOVERY_RUNTIME_UNAVAILABLE') from None


def seed_host_endpoint(job, control):
    raw = sys.stdin.buffer.read(2049)
    if len(raw) > 2048: raise ValueError('input too large')
    request = json.loads(raw, object_pairs_hook=strict_json)
    if not isinstance(request, dict) or set(request) != {'nodePublicKey', 'managementIp', 'publicIp', 'listenPort', 'expiresAt'}:
        raise ValueError('invalid endpoint request')
    now = int(time.time() * 1000)
    if type(request['expiresAt']) is not int or not now < request['expiresAt'] <= now + 60000:
        raise GatewayOperationError('GATEWAY_ENDPOINT_REQUEST_EXPIRED')
    if type(request['listenPort']) is not int or not 1 <= request['listenPort'] <= 65535 or not isinstance(request['publicIp'], str):
        raise ValueError('invalid endpoint port')
    public = ipaddress.IPv4Address(request['publicIp'])
    if not public.is_global or public.is_multicast or str(public) != request['publicIp']:
        raise ValueError('invalid public endpoint')
    saved = json.loads(read_protected_state(STATE / (job + '.json'), 4096, complete=True), object_pairs_hook=strict_json)
    peer = saved['nodePublicKey']
    address = ipaddress.IPv4Address(saved['managementIp'])
    if not re.fullmatch(r'[A-Za-z0-9+/]{43}=', peer) or request['nodePublicKey'] != peer or request['managementIp'] != str(address):
        raise GatewayOperationError('GATEWAY_DNS_HOST_IDENTITY_CHANGED')
    if address not in control.network or address in (control.ip, control.network.network_address, control.network.broadcast_address):
        raise ValueError('invalid management target')
    allowed = dict(line.split(maxsplit=1) for line in run('wg', 'show', INTERFACE, 'allowed-ips').splitlines())
    if allowed.get(peer) != str(address) + '/32': raise GatewayOperationError('GATEWAY_RECOVERY_ROUTE_MISMATCH')
    handshakes = dict(line.split(maxsplit=1) for line in run('wg', 'show', INTERFACE, 'latest-handshakes').splitlines())
    stamp = int(handshakes.get(peer, '0'))
    endpoints = dict(line.split(maxsplit=1) for line in run('wg', 'show', INTERFACE, 'endpoints').splitlines())
    seeded = endpoints.get(peer) != str(public) + ':' + str(request['listenPort']) or not (stamp > 0 and 0 <= time.time() - stamp <= 180)
    if seeded:
        run('wg', 'set', INTERFACE, 'peer', peer, 'endpoint', str(public) + ':' + str(request['listenPort']))
        # Reading the exact peer back never rewrites any other endpoint or its
        # allowed routes. The normal pinned management SSH probe proves success.
        endpoints = dict(line.split(maxsplit=1) for line in run('wg', 'show', INTERFACE, 'endpoints').splitlines())
        if endpoints.get(peer) != str(public) + ':' + str(request['listenPort']):
            raise GatewayOperationError('GATEWAY_ENDPOINT_RESULT_UNKNOWN')
        # Start an authenticated WireGuard handshake from the gateway as well;
        # no second interface/identity or customer route is created.
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
            probe.sendto(b'\x00', (str(address), 9))
    return {'nodeId': job, 'endpointSeeded': seeded, 'keysAndRoutesPreserved': True}


def management_probe_packet(packet, source, port, token):
    if len(packet) < 28: return None
    header = (packet[0] & 15) * 4
    if packet[0] >> 4 != 4 or header < 20 or packet[9] != 17 or int.from_bytes(packet[6:8], 'big') & 0x3fff or len(packet) < header + 8: return None
    if socket.inet_ntoa(packet[12:16]) != source: return None
    udp = packet[header:]; source_port, destination_port, length, _ = struct.unpack('!HHHH', udp[:8])
    if (not 1 <= source_port <= 65535 or destination_port != port or length != len(token) + 8 or len(udp) != length or
            int.from_bytes(packet[2:4], 'big') != len(packet) or udp[8:length] != token): return None
    return source_port



def pinned_host_key_program(address, fingerprint):
    """OpenSSH verifies the offered host key against the already enrolled pin.
    The ORDER lookup supplies no keys and never authorizes a new identity."""
    return "import base64,hashlib,re,sys\ntry:\n reason,host,kind,key,shown=sys.argv[1:]\n if reason=='ORDER':sys.exit(0)\n if reason not in ('HOSTNAME','ADDRESS') or host!=" + repr(str(address)) + " or shown!=" + repr(fingerprint) + ":raise ValueError()\n if len(key)>32768 or not re.fullmatch(r'[A-Za-z0-9@._+-]{1,64}',kind):raise ValueError()\n raw=base64.b64decode(key,validate=True)\n length=int.from_bytes(raw[:4],'big')\n if not 1<=length<=64 or raw[4:4+length].decode('ascii')!=kind:raise ValueError()\n if 'SHA256:'+base64.b64encode(hashlib.sha256(raw).digest()).decode().rstrip('=')!=" + repr(fingerprint) + ":raise ValueError()\n print(host+' '+kind+' '+key)\nexcept (ValueError,UnicodeError):\n print('INCUDAL_SSH_PIN_MISMATCH',file=sys.stderr);sys.exit(1)\n"


def pinned_host_key_options(directory, address, fingerprint):
    path = pathlib.Path(directory) / 'verify-host-key.py'
    path.write_text(pinned_host_key_program(address, fingerprint)); path.chmod(0o600)
    return ['-o', 'KnownHostsCommand=/usr/bin/python3 -I -B ' + str(path) + ' %I %H %t %K %f']

def management_probe_ready(line, job, nonce, original_port):
    prefix = b'INCUDAL_UDP_READY:'
    if not line.startswith(prefix) or not line.endswith(b'\n') or len(line) > 512:
        raise ValueError('invalid UDP probe readiness')
    ready = json.loads(line[len(prefix):], object_pairs_hook=strict_json)
    if (not isinstance(ready, dict) or set(ready) != {'nodeId', 'nonce', 'sourcePort'} or
            ready['nodeId'] != job or ready['nonce'] != nonce or type(ready['sourcePort']) is not int or
            not 1 <= ready['sourcePort'] <= 65535 or ready['sourcePort'] == original_port):
        raise ValueError('invalid UDP probe readiness')
    return ready['sourcePort']


def management_probe_process(arguments, on_ready, timeout=15):
    """Bounded pinned SSH stream. Readiness cannot count as a UDP receipt."""
    output = {}; failures = []
    with subprocess.Popen(arguments, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE) as child:
        def read_output():
            try:
                first = child.stdout.readline(513)
                if len(first) > 512: raise ValueError('network probe response too large')
                if first.startswith(b'INCUDAL_UDP_READY:'):
                    on_ready(first); first = b''
                data = first + child.stdout.read(2049 - len(first))
                if len(data) > 2048: raise ValueError('network probe response too large')
                output['stdout'] = data
            except Exception as error:
                failures.append(error)
                if child.poll() is None: child.kill()
        def read_error():
            try:
                data = child.stderr.read(2049)
                if len(data) > 2048: raise ValueError('network probe error too large')
                output['stderr'] = data
            except Exception as error:
                failures.append(error)
                if child.poll() is None: child.kill()
        readers = [threading.Thread(target=read_output, daemon=True), threading.Thread(target=read_error, daemon=True)]
        for reader in readers: reader.start()
        try:
            child.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            child.kill(); child.wait()
            raise GatewayOperationError('SSH_COMMAND_TIMEOUT') from None
        finally:
            for reader in readers: reader.join(timeout=1)
        if failures: raise failures[0]
        if any(reader.is_alive() for reader in readers): raise GatewayOperationError('SSH_COMMAND_TIMEOUT')
        return subprocess.CompletedProcess(arguments, child.returncode, output.get('stdout', b''), output.get('stderr', b''))


def peer_handshake_fresh(peer):
    handshakes = dict(line.split(maxsplit=1) for line in run('wg', 'show', INTERFACE, 'latest-handshakes').splitlines())
    try: stamp = int(handshakes.get(peer, '0'))
    except ValueError: return False
    return stamp > 0 and 0 <= time.time() - stamp <= 180


def probe_host_network(job, address, peer, trust, ssh_port, host_key_options=()):
    endpoints = dict(line.split(maxsplit=1) for line in run('wg', 'show', INTERFACE, 'endpoints').splitlines())
    match = re.fullmatch(r'([0-9.]+):([1-9][0-9]{0,4})', endpoints.get(peer, ''))
    if not match or not ipaddress.IPv4Address(match[1]).is_global: raise GatewayOperationError('HARDENING_KERNEL_UDP_PATH_UNVERIFIED')
    original_port = int(match[2]); gateway_port = int(run('wg', 'show', INTERFACE, 'listen-port'))
    if not 1 <= original_port <= 65535 or not 1 <= gateway_port <= 65535: raise ValueError('invalid runtime port')
    if not peer_handshake_fresh(peer):
        # A private UDP wake inside the tunnel asks WireGuard to establish its
        # normal authenticated handshake; no config, key or route changes.
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe: probe.sendto(b'\x00', (str(address), 9))
        except OSError: pass
        until = time.monotonic() + 3
        while time.monotonic() < until and not peer_handshake_fresh(peer): time.sleep(0.2)
    if not peer_handshake_fresh(peer): raise GatewayOperationError('HARDENING_KERNEL_UDP_PATH_UNVERIFIED')
    source = read_protected_state(DNS_TOOLS / 'refresh-host-gateway-endpoint.py', 65536, complete=True)
    nonce = os.urandom(16).hex(); response_nonce = os.urandom(16).hex()
    value = {'nodeId': job, 'localPublicKey': peer, 'peerPublicKey': run('wg', 'show', INTERFACE, 'public-key'),
             'gatewayPort': gateway_port, 'nonce': nonce, 'responseNonce': response_nonce, 'scriptHash': hashlib.sha256(source).hexdigest()}
    program = "import base64,json,sys,socket\nscope={'__name__':'incudal_udp_probe'}\nexec(compile(base64.b64decode('" + base64.b64encode(source).decode() + "'),'incudal-gateway-dns','exec'),scope)\nrequest=json.loads(base64.b64decode('" + base64.b64encode(json.dumps(value).encode()).decode() + "'))\n"
    # The existing helper still validates its durable identity, actual listener
    # and daemon hash. Only socket readiness travels over the original SSH pin.
    program += "class AnnouncingSocket(socket.socket):\n def bind(self,address):\n  super().bind(address)\n  print('INCUDAL_UDP_READY:'+json.dumps({'nodeId':request['nodeId'],'nonce':request['nonce'],'sourcePort':self.getsockname()[1]},separators=(',',':')),flush=True)\ntry:\n result=scope['probe_management_udp'](request,socket_factory=AnnouncingSocket)\nexcept scope['UdpProbeUnavailable']:\n print('INCUDAL_ERROR:HARDENING_KERNEL_UDP_PATH_UNVERIFIED');sys.exit(1)\nexcept (ValueError,OSError):\n print('INCUDAL_ERROR:HARDENING_KERNEL_MANAGEMENT_PORT_UNPINNED');sys.exit(1)\nprint(result['nodeId']);print(json.dumps(result,separators=(',',':')))"
    seen = []; ready_ports = []; stopped = threading.Event()
    try:
        # This raw capture proves the preferred fresh plaintext tuple when the
        # network admits it; endpoint-dependent NAT may instead require the
        # authenticated WireGuard handshake checked below.
        capture = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_UDP); capture.settimeout(0.2)
    except OSError: raise GatewayOperationError('HARDENING_KERNEL_UDP_PATH_UNVERIFIED') from None
    def receive():
        until = time.monotonic() + 15
        replies = 0; starts = 0; next_start = 0
        while not stopped.is_set() and time.monotonic() < until:
            # Some stateful paths admit a fresh tuple only after the gateway
            # initiates. This token merely opens that same new tuple; it is not
            # the response nonce and cannot satisfy the host's round-trip test.
            if ready_ports and not seen and starts < 3 and time.monotonic() >= next_start:
                token = ('incudal-management-start-v1:' + nonce).encode()
                initial = struct.pack('!HHHH', gateway_port, ready_ports[0], len(token) + 8, 0) + token
                try: capture.sendto(initial, (match[1], ready_ports[0]))
                except OSError: return
                starts += 1; next_start = time.monotonic() + 1
            try: packet, _ = capture.recvfrom(65536)
            except socket.timeout: continue
            except OSError: return
            port = management_probe_packet(packet, match[1], gateway_port, ('incudal-management-probe-v1:' + nonce).encode())
            # A NAT may translate the local ephemeral port. The authenticated
            # readiness still binds the private socket; the exact nonce and
            # enrolled public address bind the actual incoming wire tuple.
            # Reusing the established WireGuard tuple is not a fresh path.
            if ready_ports and port is not None and port != original_port and replies < 3:
                token = ('incudal-management-response-v1:' + response_nonce).encode()
                reply = struct.pack('!HHHH', gateway_port, port, len(token) + 8, 0) + token
                try: capture.sendto(reply, (match[1], port))
                except OSError: return
                seen.append(port); replies += 1
    thread = threading.Thread(target=receive, daemon=True); thread.start()
    try:
        def on_ready(line):
            if ready_ports: raise ValueError('duplicate UDP probe readiness')
            ready_ports.append(management_probe_ready(line, job, nonce, original_port))
        result = management_probe_process(['ssh', '-T', '-o', 'BatchMode=yes', '-o', 'StrictHostKeyChecking=yes', '-o', 'GlobalKnownHostsFile=/dev/null',
                '-o', 'UserKnownHostsFile=' + str(trust), '-o', 'ConnectTimeout=8', '-o', 'IdentitiesOnly=yes',
                '-i', str(MANAGEMENT_PUBLIC_KEY.with_suffix('')), '-p', str(ssh_port), *host_key_options, 'root@' + str(address), 'python3 -I -B -c ' + shlex.quote(program)], on_ready)
        if result.returncode:
            if b'INCUDAL_SSH_PIN_MISMATCH' in result.stderr: raise GatewayOperationError('GATEWAY_DNS_HOST_IDENTITY_UNCONFIRMED')
            if b'Permission denied' in result.stderr: raise GatewayOperationError('GATEWAY_DNS_MANAGEMENT_AUTH_REQUIRED')
            if result.returncode == 255: raise GatewayOperationError('GATEWAY_DNS_HOST_UNREACHABLE')
            raise GatewayOperationError('HARDENING_KERNEL_UDP_PATH_UNVERIFIED' if b'INCUDAL_ERROR:HARDENING_KERNEL_UDP_PATH_UNVERIFIED' in result.stdout else 'HARDENING_KERNEL_MANAGEMENT_PORT_UNPINNED')
        identity, _, raw = result.stdout.decode().strip().partition('\n'); receipt = json.loads(raw, object_pairs_hook=strict_json)
        if identity != job or not isinstance(receipt, dict) or set(receipt) != {'nodeId', 'nonce', 'sourcePort', 'listenPortPinned', 'udpRoundTripVerified'} or receipt['nodeId'] != job or receipt['nonce'] != nonce or receipt['listenPortPinned'] is not True or receipt['udpRoundTripVerified'] is not True or type(receipt['sourcePort']) is not int or ready_ports != [receipt['sourcePort']]:
            raise ValueError('invalid network probe receipt')
        # Endpoint-dependent NAT can hide the fresh plaintext tuple while the
        # authenticated WireGuard handshake remains the actual management path.
        if not seen and not peer_handshake_fresh(peer): raise GatewayOperationError('HARDENING_KERNEL_UDP_PATH_UNVERIFIED')
    finally:
        stopped.set(); capture.close(); thread.join(timeout=1)


def probe_host(job, control, lock=None):
    raw = sys.stdin.buffer.read(2049)
    if len(raw) > 2048: raise ValueError('input too large')
    request = json.loads(raw, object_pairs_hook=strict_json)
    if not isinstance(request, dict) or set(request) not in ({'sshPort', 'sshFingerprint', 'nodePublicKey'}, {'sshPort', 'sshFingerprint', 'nodePublicKey', 'portProtocol'}, {'sshPort', 'sshFingerprint', 'nodePublicKey', 'serverCertificate'}, {'sshPort', 'sshFingerprint', 'nodePublicKey', 'networkContinuity'}): raise ValueError('invalid probe request')
    if 'networkContinuity' in request and request['networkContinuity'] is not True: raise ValueError('invalid network probe')
    if 'serverCertificate' in request and request['serverCertificate'] is not True:raise ValueError('invalid certificate probe')
    if 'portProtocol' in request and request['portProtocol'] not in ('tcp', 'tcp_udp'): raise ValueError('invalid protocol')
    if type(request['sshPort']) is not int or not 1 <= request['sshPort'] <= 65535: raise ValueError('invalid port')
    if not isinstance(request['sshFingerprint'], str) or not re.fullmatch(r'SHA256:[A-Za-z0-9+/]{43}', request['sshFingerprint']): raise ValueError('invalid fingerprint')
    reservation = STATE / (job + '.json')
    if not reservation.exists(): raise GatewayOperationError('GATEWAY_RECOVERY_BINDING_MISSING')
    for path in [reservation, *reservation.parents]:
        info = path.lstat()
        if info.st_uid != 0 or stat.S_ISLNK(info.st_mode) or info.st_mode & 0o022: raise ValueError('untrusted reservation')
    if not reservation.is_file() or reservation.stat().st_size > 4096 or reservation.stat().st_nlink != 1: raise ValueError('invalid reservation')
    saved = json.loads(reservation.read_text(), object_pairs_hook=strict_json)
    address = ipaddress.IPv4Address(saved['managementIp'])
    if address not in control.network or address in (control.ip, control.network.network_address, control.network.broadcast_address): raise ValueError('invalid target')
    peer = saved['nodePublicKey']
    if not re.fullmatch(r'[A-Za-z0-9+/]{43}=', peer) or request['nodePublicKey'] != peer: raise GatewayOperationError('GATEWAY_DNS_HOST_IDENTITY_CHANGED')
    allowed = dict(line.split(maxsplit=1) for line in run('wg', 'show', INTERFACE, 'allowed-ips').splitlines())
    if allowed.get(peer) != str(address) + '/32': raise GatewayOperationError('GATEWAY_RECOVERY_ROUTE_MISMATCH')
    with tempfile.TemporaryDirectory(prefix='incudal-host-probe-', dir='/root') as directory:
        trust = pathlib.Path(directory) / 'known_hosts'; trust.write_text(''); trust.chmod(0o600)
        key_options = pinned_host_key_options(directory, address, request['sshFingerprint'])
        if request.get('networkContinuity'):
            original = read_protected_state(reservation, 4096, complete=True)
            if lock is not None: fcntl.flock(lock, fcntl.LOCK_UN)
            try:
                probe_host_network(job, address, peer, trust, request['sshPort'], key_options)
            except GatewayOperationError as error:
                if error.code != 'GATEWAY_DNS_HOST_IDENTITY_UNCONFIRMED': raise
                # A legacy pin may use a non-default host-key algorithm. Only
                # that case needs the original bounded multi-algorithm scan.
                known = scan_registered_host(address, request['sshPort'], request['sshFingerprint'], recovery_probe_process)
                trust.write_text(known[0] + '\n')
                probe_host_network(job, address, peer, trust, request['sshPort'])
            current_routes = dict(line.split(maxsplit=1) for line in run('wg', 'show', INTERFACE, 'allowed-ips').splitlines())
            if read_protected_state(reservation, 4096, complete=True) != original or current_routes.get(peer) != str(address) + '/32':
                raise GatewayOperationError('GATEWAY_DNS_HOST_IDENTITY_CHANGED')
            return {'nodeId': job, 'sshIdentityVerified': True, 'keysAndRoutesPreserved': True, 'listenPortPinned': True, 'newUdpPathVerified': True}
        command = 'head -c64 /etc/incudal-onboarding-id'
        if 'portProtocol' in request:
            command += '; printf "\\n"; nft -j list table inet incudal_ingress_protocol'
        if 'serverCertificate' in request:
            # Read only the public Incus certificate over the original pinned
            # SSH/peer route. No caller-controlled path or remote shell input.
            command += '; printf "\\n"; python3 -I -B -c '+shlex.quote("import pathlib,stat,os; p=pathlib.Path('/var/lib/incus/server.crt'); parents=[parent.lstat() for parent in p.parents]; assert all(stat.S_ISDIR(s.st_mode) and s.st_uid==0 and not s.st_mode&0o022 for s in parents); f=os.open(p,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK); s=os.fstat(f); assert stat.S_ISREG(s.st_mode) and s.st_uid==0 and s.st_nlink==1 and not s.st_mode&0o022 and s.st_size<=16384; data=os.read(f,16385); os.close(f); assert len(data)<=16384; print(data.decode(),end='')")
        arguments = ['ssh', '-T', '-o', 'BatchMode=yes', '-o', 'StrictHostKeyChecking=yes', '-o', 'GlobalKnownHostsFile=/dev/null',
                     '-o', 'UserKnownHostsFile=' + str(trust), '-o', 'ConnectTimeout=8', '-o', 'IdentitiesOnly=yes',
                     '-i', str(MANAGEMENT_PUBLIC_KEY.with_suffix('')), '-p', str(request['sshPort']), 'root@' + str(address), command]
        result = recovery_probe_process(arguments[:-2] + key_options + arguments[-2:])
        if result.returncode and b'INCUDAL_SSH_PIN_MISMATCH' in result.stderr:
            known = scan_registered_host(address, request['sshPort'], request['sshFingerprint'], recovery_probe_process)
            trust.write_text(known[0] + '\n'); result = recovery_probe_process(arguments)
        if result.returncode:
            if b'Permission denied' in result.stderr: raise GatewayOperationError('GATEWAY_DNS_MANAGEMENT_AUTH_REQUIRED')
            if b'Host key verification failed' in result.stderr or b'REMOTE HOST IDENTIFICATION HAS CHANGED' in result.stderr:
                raise GatewayOperationError('GATEWAY_DNS_HOST_IDENTITY_CHANGED')
            raise GatewayOperationError('GATEWAY_RECOVERY_HOST_UNREACHABLE')
        if len(result.stdout) > 65536: raise ValueError('probe response too large')
        identity, _, policy = result.stdout.decode().strip().partition('\n')
        if identity.strip() != job: raise GatewayOperationError('GATEWAY_DNS_HOST_IDENTITY_CHANGED')
        if 'portProtocol' in request:
            verify_recovery_port_protocol(json.loads(policy, object_pairs_hook=strict_json), request['portProtocol'])
        if 'serverCertificate' in request:
            if len(policy)>16384 or not re.fullmatch(r'-----BEGIN CERTIFICATE-----\n[A-Za-z0-9+/=\n]+\n-----END CERTIFICATE-----',policy):raise GatewayOperationError('HOST_TLS_CERTIFICATE_INVALID')
    return {'nodeId': job, 'sshIdentityVerified': True, 'keysAndRoutesPreserved': True,
            **({'serverCertificate':policy} if 'serverCertificate' in request else {}),
            **({'portProtocolVerified': request['portProtocol']} if 'portProtocol' in request else {})}


def verify_recovery_port_protocol(document, mode):
    """Read the actual dedicated-host filter; an old DB/Agent ack is insufficient."""
    code = 'OSS_RECOVERY_DELIVERY_PROTOCOL_PENDING'
    entries = document.get('nftables') if isinstance(document, dict) else None
    if not isinstance(entries, list) or len(entries) > 256: raise GatewayOperationError(code)
    chains = []; rules = []; tables = []
    for entry in entries:
        if not isinstance(entry, dict) or len(entry) != 1: raise GatewayOperationError(code)
        kind, value = next(iter(entry.items()))
        if kind == 'metainfo': continue
        if kind not in ('table', 'chain', 'rule') or not isinstance(value, dict): raise GatewayOperationError(code)
        if value.get('family') != 'inet': raise GatewayOperationError(code)
        if (value.get('name') if kind == 'table' else value.get('table')) != 'incudal_ingress_protocol': raise GatewayOperationError(code)
        {'table': tables, 'chain': chains, 'rule': rules}[kind].append(value)
    if len(tables) != 1 or len(chains) != 1: raise GatewayOperationError(code)
    chain = chains[0]
    if any(chain.get(k) != v for k, v in {'name':'forward', 'type':'filter', 'hook':'forward', 'prio':-20, 'policy':'accept'}.items()): raise GatewayOperationError(code)
    if mode == 'tcp_udp':
        if rules: raise GatewayOperationError(code)
        return
    if mode != 'tcp' or len(rules) != 1 or rules[0].get('chain') != 'forward': raise GatewayOperationError(code)
    expressions = rules[0].get('expr')
    if not isinstance(expressions, list): raise GatewayOperationError(code)
    normalized = []
    for expression in expressions:
        if isinstance(expression, dict) and set(expression) == {'counter'}: continue
        normalized.append(expression)
    wanted = [
        {'match': {'op':'!=', 'left':{'meta':{'key':'iifname'}}, 'right':'incusbr0'}},
        {'match': {'op':'==', 'left':{'meta':{'key':'oifname'}}, 'right':'incusbr0'}},
        {'match': {'op':'==', 'left':{'meta':{'key':'l4proto'}}, 'right':'udp'}},
        {'match': {'op':'==', 'left':{'ct':{'key':'direction'}}, 'right':'original'}},
        {'drop':None}
    ]
    if normalized != wanted: raise GatewayOperationError(code)


def recovery_probe_process(arguments):
    try:
        return subprocess.run(arguments, capture_output=True, timeout=15, check=False)
    except subprocess.TimeoutExpired:
        raise GatewayOperationError('SSH_COMMAND_TIMEOUT') from None


def atomic_write(path, content):
    fd, temp = tempfile.mkstemp(dir=path.parent)
    try:
        with os.fdopen(fd, "w") as file:
            file.write(content)
            file.flush()
            os.fsync(file.fileno())
        os.replace(temp, path)
        directory = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
    finally:
        if os.path.exists(temp):
            os.unlink(temp)


def repair_host_agent(job, control):
    """Fixed credential reconciliation for an already enrolled host, never a shell API."""
    raw = sys.stdin.buffer.read(4097)
    if len(raw) > 4096: raise ValueError('input too large')
    request = json.loads(raw, object_pairs_hook=strict_json)
    if not isinstance(request, dict) or set(request) != {'sshPort', 'sshFingerprint', 'nodePublicKey', 'agentId', 'agentSecret', 'expiresAt'}:
        raise ValueError('invalid agent repair')
    if type(request['expiresAt']) is not int or not time.time()*1000 < request['expiresAt'] <= time.time()*1000+30000: raise ValueError('expired repair')
    if type(request['sshPort']) is not int or not 1 <= request['sshPort'] <= 65535: raise ValueError('invalid port')
    if not isinstance(request['sshFingerprint'], str) or not re.fullmatch(r'SHA256:[A-Za-z0-9+/]{43}', request['sshFingerprint']): raise ValueError('invalid fingerprint')
    if not isinstance(request['agentId'], str) or not re.fullmatch(r'[A-Za-z0-9_-]{16,128}', request['agentId']): raise ValueError('invalid agent identity')
    if not isinstance(request['agentSecret'], str) or not re.fullmatch(r'ias_[A-Za-z0-9_-]{32,96}', request['agentSecret']): raise ValueError('invalid agent secret')
    reservation = STATE / (job + '.json')
    for path in [reservation, *reservation.parents]:
        info = path.lstat()
        if info.st_uid != 0 or stat.S_ISLNK(info.st_mode) or info.st_mode & 0o022: raise ValueError('untrusted reservation')
    if not reservation.is_file() or reservation.stat().st_size > 4096 or reservation.stat().st_nlink != 1: raise ValueError('invalid reservation')
    saved = json.loads(reservation.read_text(), object_pairs_hook=strict_json)
    address = ipaddress.IPv4Address(saved['managementIp'])
    if address not in control.network or address in (control.ip, control.network.network_address, control.network.broadcast_address): raise ValueError('invalid target')
    peer = saved['nodePublicKey']
    if request['nodePublicKey'] != peer or not re.fullmatch(r'[A-Za-z0-9+/]{43}=', peer): raise ValueError('peer mismatch')
    allowed = dict(line.split(maxsplit=1) for line in run('wg', 'show', INTERFACE, 'allowed-ips').splitlines())
    if allowed.get(peer) != str(address) + '/32': raise ValueError('route mismatch')
    known = scan_registered_host(address, request['sshPort'], request['sshFingerprint'])
    # Python is installed by both supported host installers. Transport secrets
    # through encrypted stdin only; no command arguments, stdout or log values.
    payload = base64.b64encode(json.dumps({'nodeId': job, 'agentId': request['agentId'], 'agentSecret': request['agentSecret'], 'expiresAt': request['expiresAt']}).encode()).decode()
    script = "D=__import__('json').loads(__import__('base64').b64decode('" + payload + "'))\n" + AGENT_REPAIR_SCRIPT
    with tempfile.TemporaryDirectory(prefix='incudal-agent-repair-', dir='/root') as directory:
        trust = pathlib.Path(directory) / 'known_hosts'; trust.write_text(known[0] + '\n'); trust.chmod(0o600)
        result = subprocess.run(['ssh', '-T', '-o', 'BatchMode=yes', '-o', 'StrictHostKeyChecking=yes', '-o', 'GlobalKnownHostsFile=/dev/null',
                                 '-o', 'UserKnownHostsFile=' + str(trust), '-o', 'ConnectTimeout=8', '-o', 'IdentitiesOnly=yes',
                                 '-i', str(MANAGEMENT_PUBLIC_KEY.with_suffix('')), '-p', str(request['sshPort']), 'root@' + str(address),
                                 'python3 -I -B -'], input=script.encode(), capture_output=True, timeout=40, check=False)
        if result.returncode != 0 or result.stdout.strip() != b'AGENT_CONFIG_RECONCILED':
            raise GatewayOperationError('AGENT_REPAIR_REMOTE_FAILED')
    return {'nodeId': job, 'agentId': request['agentId'], 'configReconciled': True, 'keysAndRoutesPreserved': True}


AGENT_REPAIR_SCRIPT = r'''
import os,stat,pathlib,re,tempfile,subprocess,fcntl,time
def active():
    if time.time()*1000 >= D['expiresAt']: raise ValueError('expired repair')
active()
def protected(path, limit):
    for parent in [path.parent, *path.parent.parents]:
        info=parent.lstat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022: raise ValueError('unsafe directory')
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    with os.fdopen(fd,'rb') as handle:
        info=os.fstat(handle.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_nlink != 1 or info.st_mode & 0o022 or info.st_size > limit: raise ValueError('unsafe file')
        return handle.read(limit+1)
if protected(pathlib.Path('/etc/incudal-onboarding-id'),128).decode().strip()!=D['nodeId']: raise ValueError('wrong node')
path=pathlib.Path('/etc/incudal-agent/config.yaml')
original=protected(path,65536)
lock=os.open(path.parent/'.repair.lock',os.O_CREAT|os.O_RDWR|os.O_NOFOLLOW|os.O_NONBLOCK,0o600)
try:
    info=os.fstat(lock)
    if not stat.S_ISREG(info.st_mode) or info.st_uid!=0 or info.st_nlink!=1 or info.st_mode & 0o077: raise ValueError('unsafe lock')
    fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
    if protected(path,65536)!=original: raise ValueError('configuration changed')
    text=original.decode()
    for field,value in [('agent_id',D['agentId']),('agent_secret',D['agentSecret'])]:
        text,count=re.subn(r'(?m)^'+field+r':[ \t]*[^\r\n]*',field+': "'+value+'"',text)
        if count!=1: raise ValueError('unexpected configuration')
    changed=text.encode()!=original
    if changed:
        fd,temp=tempfile.mkstemp(prefix='.agent-repair-',dir=path.parent)
        try:
            with os.fdopen(fd,'wb') as handle:
                os.fchmod(handle.fileno(),0o600);handle.write(text.encode());handle.flush();os.fsync(handle.fileno())
            active()
            if protected(path,65536)!=original: raise ValueError('configuration changed')
            os.replace(temp,path)
            directory=os.open(path.parent,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
            try: os.fsync(directory)
            finally: os.close(directory)
        finally:
            if os.path.exists(temp): os.unlink(temp)
    # A lost receipt after publication is idempotent. Restarting only the Agent
    # also covers a previous timeout between file publication and service restart.
    command=['systemctl','restart','incudal-agent'] if pathlib.Path('/run/systemd/system').is_dir() else ['rc-service','incudal-agent','restart']
    active()
    subprocess.run(command,check=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=20)
    print('AGENT_CONFIG_RECONCILED')
finally: os.close(lock)
'''


def ipv4_networks(value):
    return [network for item in re.split(r"[\s,]+", value.strip()) if item and item != "(none)"
            for network in [ipaddress.ip_network(item)] if network.version == 4]


def configured_peers(config):
    peers = {}
    for section in re.split(r"(?m)^\s*\[Peer\]\s*$", config)[1:]:
        fields = {}
        for line in section.splitlines():
            line = line.split("#", 1)[0].strip()
            if line.startswith("["):
                break
            if "=" in line:
                key, value = line.split("=", 1)
                fields[key.strip()] = value.strip()
        if fields.get("PublicKey"):
            key = fields["PublicKey"]
            if key in peers:
                raise ValueError("duplicate configured peer")
            peers[key] = ipv4_networks(fields.get("AllowedIPs", ""))
    return peers


def recovery_configured_peers(text):
    peers = {}
    for section in re.split(r'(?m)^\s*\[Peer\]\s*$', text)[1:]:
        fields = {}
        for line in section.splitlines():
            line = line.split('#', 1)[0].strip()
            if not line: continue
            if line.startswith('['): break
            if '=' not in line: raise ValueError('invalid saved peer')
            name, value = [part.strip() for part in line.split('=', 1)]
            if name in fields: raise ValueError('duplicate saved field')
            fields[name] = value
        key = fields.get('PublicKey')
        if not key or key in peers: raise ValueError('invalid saved peer')
        peers[key] = fields
    return peers


def recovery_live_routes():
    result = {}
    for line in run('wg', 'show', INTERFACE, 'allowed-ips').splitlines():
        if not line.strip(): continue
        key, value = line.split(maxsplit=1)
        if key in result: raise ValueError('duplicate live peer')
        result[key] = [str(ipaddress.ip_network(item)) for item in re.split(r'[\s,]+', value) if item and item != '(none)']
    return result


def read_recovery_state(control):
    allowed = recovery_live_routes()
    config_bytes = read_protected_state(CONFIG, 2*1024*1024)
    configured = recovery_configured_peers(config_bytes.decode('utf-8'))
    for key, routes in allowed.items():
        fields = configured.get(key)
        expected = [str(ipaddress.ip_network(item)) for item in re.split(r'[\s,]+', fields.get('AllowedIPs', '')) if item] if fields else None
        if routes != expected:
            raise GatewayOperationError('GATEWAY_RECOVERY_ADDRESS_CONFLICT')
    peers = []
    for path in sorted(STATE.glob('*.json')):
        if not re.fullmatch(r'[a-f0-9]{8}-(?:[a-f0-9]{4}-){3}[a-f0-9]{12}', path.stem): continue
        saved = json.loads(read_protected_state(path, 4096), object_pairs_hook=strict_json)
        if not isinstance(saved, dict) or set(saved) != {'managementIp', 'nodePublicKey'}:
            raise ValueError('invalid reservation')
        address = str(ipaddress.IPv4Address(saved['managementIp']))
        key = saved['nodePublicKey']
        if not isinstance(key, str) or not re.fullmatch(r'[A-Za-z0-9+/]{43}=', key): raise ValueError('invalid peer')
        if ipaddress.IPv4Address(address) not in control.network or ipaddress.IPv4Address(address) in (control.ip, control.network.network_address, control.network.broadcast_address):
            raise GatewayOperationError('GATEWAY_RECOVERY_ADDRESS_CONFLICT')
        peers.append({'nodeId': path.stem, 'managementIp': address, 'nodePublicKey': key, 'enabled': allowed.get(key) == [address + '/32']})
        if len(peers) > 10000: raise ValueError('too many peers')
    known_keys = {peer['nodePublicKey'] for peer in peers}
    if len(known_keys) != len(peers) or set(allowed) - known_keys:
        raise GatewayOperationError('GATEWAY_RECOVERY_UNKNOWN_PEER')
    if len({peer['managementIp'] for peer in peers}) != len(peers):
        raise GatewayOperationError('GATEWAY_RECOVERY_ADDRESS_CONFLICT')
    # A missing runtime route remains visible for the bounded repair path.
    # Duplicate/foreign routes never disappear in a dict conversion.
    return {'version': 1, 'observedAt': int(time.time() * 1000), 'peers': peers,
            'stateHash': hashlib.sha256(json.dumps(peers, sort_keys=True, separators=(',', ':')).encode()).hexdigest(),
            'configHash': hashlib.sha256(config_bytes).hexdigest(),
            'runtimeHash': hashlib.sha256(json.dumps(allowed, sort_keys=True, separators=(',', ':')).encode()).hexdigest()}


def restore_saved_peer(job, control, gateway_public):
    """Restore only a missing runtime /32 from this gateway's current file.

    The old controller database is never a source for recreating enrollment.
    A removed block, changed key/address or foreign live route is a conflict.
    The caller holds the same gateway mutation lock as peer registration.
    """
    raw = sys.stdin.buffer.read(4097)
    if len(raw) > 4096: raise ValueError('input too large')
    request = json.loads(raw, object_pairs_hook=strict_json)
    fields = {'nodePublicKey', 'managementIp', 'gatewayPublicKey', 'configHash', 'expiresAt'}
    if not isinstance(request, dict) or set(request) != fields: raise ValueError('invalid restore request')
    if type(request['expiresAt']) is not int or not time.time()*1000 < request['expiresAt'] <= time.time()*1000+30000:
        raise GatewayOperationError('GATEWAY_RECOVERY_REPAIR_EXPIRED')
    config_bytes = read_protected_state(CONFIG, 2*1024*1024)
    if (request['gatewayPublicKey'] != gateway_public or
        request['configHash'] != hashlib.sha256(config_bytes).hexdigest()):
        raise GatewayOperationError('GATEWAY_RECOVERY_REPAIR_CHANGED')
    reservation = read_protected_state(STATE / (job + '.json'), 4096)
    saved = json.loads(reservation, object_pairs_hook=strict_json)
    key, address = saved['nodePublicKey'], str(ipaddress.IPv4Address(saved['managementIp']))
    if (set(saved) != {'nodePublicKey', 'managementIp'} or request['nodePublicKey'] != key or request['managementIp'] != address or
        not re.fullmatch(r'[A-Za-z0-9+/]{43}=', key) or ipaddress.IPv4Address(address) not in control.network or
        ipaddress.IPv4Address(address) in (control.ip, control.network.network_address, control.network.broadcast_address)):
        raise GatewayOperationError('GATEWAY_RECOVERY_REPAIR_CHANGED')
    text = config_bytes.decode('utf-8')
    block = '# incudal-onboarding ' + job + '\n[Peer]\nPublicKey = ' + key + '\nAllowedIPs = ' + address + '/32\n'
    expected = [address + '/32']
    fields = recovery_configured_peers(text)
    configured = {peer: [str(ipaddress.ip_network(item)) for item in re.split(r'[\s,]+', value.get('AllowedIPs', '')) if item]
                  for peer, value in fields.items()}
    if (text.count('# incudal-onboarding ' + job) != 1 or block not in text or configured.get(key) != expected or
        set(fields.get(key, {})) != {'PublicKey', 'AllowedIPs'}):
        raise GatewayOperationError('GATEWAY_RECOVERY_SAVED_ROUTE_MISSING')
    for peer_key, subnets in configured.items():
        if peer_key != key and any(ipaddress.ip_address(address) in ipaddress.ip_network(subnet) for subnet in subnets):
            raise GatewayOperationError('GATEWAY_RECOVERY_ADDRESS_CONFLICT')
    live = recovery_live_routes()
    if set(live) - set(configured) or any(subnets != configured.get(peer_key) for peer_key, subnets in live.items()):
        raise GatewayOperationError('GATEWAY_RECOVERY_ADDRESS_CONFLICT')
    if key not in live:
        if time.time()*1000 >= request['expiresAt']: raise GatewayOperationError('GATEWAY_RECOVERY_REPAIR_EXPIRED')
        if (read_protected_state(CONFIG, 2*1024*1024) != config_bytes or
            read_protected_state(STATE / (job + '.json'), 4096) != reservation or
            run('wg', 'show', INTERFACE, 'public-key') != gateway_public):
            raise GatewayOperationError('GATEWAY_RECOVERY_REPAIR_CHANGED')
        if recovery_live_routes() != live:
            raise GatewayOperationError('GATEWAY_RECOVERY_REPAIR_CHANGED')
        if time.time()*1000 >= request['expiresAt']: raise GatewayOperationError('GATEWAY_RECOVERY_REPAIR_EXPIRED')
        run('wg', 'set', INTERFACE, 'peer', key, 'allowed-ips', address + '/32')
    observed = recovery_live_routes()
    if observed != {**live, key: expected}: raise GatewayOperationError('GATEWAY_RECOVERY_ROUTE_MISMATCH')
    return {'nodeId': job, 'runtimeRouteRestored': True, 'savedConfigurationPreserved': True}


def registration(job):
    path = STATE / (job + '.json')
    try: raw = read_protected_state(path, 4096)
    except FileNotFoundError:
        pending = []
        for receipt in (STATE / 'retired').glob(job + '-*.json'):
            saved = json.loads(read_protected_state(receipt, 4096), object_pairs_hook=strict_json)
            if saved.get('done') is False: pending.append(saved['registration'])
        if len(pending) > 1: raise GatewayOperationError('GATEWAY_RETIREMENT_CHANGED')
        return pending[0] if pending else None
    saved = json.loads(raw, object_pairs_hook=strict_json)
    if (not isinstance(saved, dict) or set(saved) != {'managementIp', 'nodePublicKey'} or
        not re.fullmatch(r'[A-Za-z0-9+/]{43}=', saved.get('nodePublicKey', ''))):
        raise GatewayOperationError('GATEWAY_RETIREMENT_CHANGED')
    saved['managementIp'] = str(ipaddress.IPv4Address(saved['managementIp']))
    return saved


def retire_peer(job, control):
    """Remove exactly one checked registration, with a durable crash receipt."""
    raw = sys.stdin.buffer.read(4097)
    if len(raw) > 4096: raise ValueError('input too large')
    request = json.loads(raw, object_pairs_hook=strict_json)
    if not isinstance(request, dict) or set(request) != {'nodePublicKey', 'managementIp', 'expiresAt', 'requestId'}:
        raise ValueError('invalid retirement request')
    if not isinstance(request['requestId'], str) or not re.fullmatch(r'[a-f0-9]{8}-(?:[a-f0-9]{4}-){3}[a-f0-9]{12}', request['requestId']):
        raise ValueError('invalid request id')
    if type(request['expiresAt']) is not int or not time.time()*1000 < request['expiresAt'] <= time.time()*1000+30000:
        raise GatewayOperationError('GATEWAY_RETIREMENT_EXPIRED')
    key, address = request['nodePublicKey'], str(ipaddress.IPv4Address(request['managementIp']))
    if not isinstance(key, str) or not re.fullmatch(r'[A-Za-z0-9+/]{43}=', key): raise ValueError('invalid peer')
    target = ipaddress.IPv4Address(address)
    if target not in control.network or target in (control.ip, control.network.network_address, control.network.broadcast_address):
        raise GatewayOperationError('GATEWAY_RETIREMENT_CHANGED')
    directory = STATE / 'retired'
    directory.mkdir(mode=0o700, exist_ok=True)
    journal = directory / (job + '-' + request['requestId'] + '.json')
    expected = {'nodePublicKey': key, 'managementIp': address}
    try: previous = json.loads(read_protected_state(journal, 4096), object_pairs_hook=strict_json)
    except FileNotFoundError: previous = None
    if previous and previous.get('registration') != expected:
        raise GatewayOperationError('GATEWAY_RETIREMENT_CHANGED')
    if previous and previous.get('registration') == expected and previous.get('done') is True:
        return {'nodeId': job, 'registrationRetired': True}
    saved = registration(job)
    if saved is not None and saved != expected:
        raise GatewayOperationError('GATEWAY_RETIREMENT_CHANGED')
    config = read_protected_state(CONFIG, 2*1024*1024).decode('utf-8')
    marker = '# incudal-onboarding ' + job
    block = marker + '\n[Peer]\nPublicKey = ' + key + '\nAllowedIPs = ' + address + '/32\n'
    fields = recovery_configured_peers(config)
    if marker in config:
        if config.count(marker) != 1 or config.count(block) != 1 or fields.get(key) != {'PublicKey': key, 'AllowedIPs': address + '/32'}:
            raise GatewayOperationError('GATEWAY_RETIREMENT_CHANGED')
    elif key in fields:
        raise GatewayOperationError('GATEWAY_RETIREMENT_CHANGED')
    for path in STATE.glob('*.json'):
        if path.stem == job: continue
        other = json.loads(read_protected_state(path, 4096), object_pairs_hook=strict_json)
        if other.get('nodePublicKey') == key or other.get('managementIp') == address:
            raise GatewayOperationError('GATEWAY_RETIREMENT_CHANGED')
    live = recovery_live_routes()
    if saved is None and previous is None and (marker in config or key in fields or key in live):
        raise GatewayOperationError('GATEWAY_RETIREMENT_CHANGED')
    if key in live and live[key] != [address + '/32']:
        raise GatewayOperationError('GATEWAY_RETIREMENT_CHANGED')
    if time.time()*1000 >= request['expiresAt']: raise GatewayOperationError('GATEWAY_RETIREMENT_EXPIRED')
    atomic_write(journal, json.dumps({'registration': expected, 'done': False}))
    # Remove the startup configuration before runtime. Every interruption can
    # finish using the journal; unrelated configuration and peers stay intact.
    if block in config: atomic_write(CONFIG, config.replace(block, '', 1))
    if key in live: run('wg', 'set', INTERFACE, 'peer', key, 'remove')
    if key in recovery_live_routes(): raise GatewayOperationError('GATEWAY_RETIREMENT_FAILED')
    path = STATE / (job + '.json')
    if path.exists(): path.unlink()
    atomic_write(journal, json.dumps({'registration': expected, 'done': True}))
    return {'nodeId': job, 'registrationRetired': True}


def first_available_peer_address(control, occupied):
    # Preserve IPv4Network.hosts() and first-fit ordering without comparing
    # every candidate against every occupied route for each new registration.
    network=control.network
    if network.version!=4:raise ValueError('invalid management network')
    edge=1 if network.prefixlen<31 else 0
    first,last=int(network.network_address)+edge,int(network.broadcast_address)-edge
    intervals=[(int(control.ip),int(control.ip))]
    for subnet in occupied:
        if not isinstance(subnet,(ipaddress.IPv4Network,ipaddress.IPv6Network)):
            raise ValueError('invalid occupied route')
        if subnet.version!=4:continue
        start=max(first,int(subnet.network_address));end=min(last,int(subnet.broadcast_address))
        if start<=end:intervals.append((start,end))
    target=first
    for start,end in sorted(intervals):
        if target<start:break
        if target<=end:target=end+1
        if target>last:return None
    return ipaddress.IPv4Address(target) if target<=last else None


def register_peer(job, public_key, control, config, live_peers):
    for journal in (STATE / 'retired').glob(job + '-*.json'):
        retired = json.loads(read_protected_state(journal, 4096), object_pairs_hook=strict_json)
        if retired.get('done') is not True: raise GatewayOperationError('GATEWAY_RETIREMENT_PENDING')
    peer_file = STATE / (job + ".json")
    peers = configured_peers(config)
    for key, subnets in live_peers.items():
        peers.setdefault(key, []).extend(subnets)
    reservations = {}
    for path in STATE.glob("*.json"):
        saved = json.loads(path.read_text())
        reservations[path.stem] = saved
        if path != peer_file and saved["nodePublicKey"] == public_key:
            raise ValueError("peer key already registered")
    occupied = [subnet for key, subnets in peers.items() if key != public_key for subnet in subnets]
    occupied.extend(ipaddress.ip_network(saved["managementIp"] + "/32")
                    for key, saved in reservations.items() if key != job)
    if job in reservations:
        saved = reservations[job]
        if saved["nodePublicKey"] != public_key:
            raise ValueError("peer key changed")
        target = ipaddress.ip_address(saved["managementIp"])
        if target not in control.network or target in (control.ip, control.network.network_address, control.network.broadcast_address):
            raise ValueError("invalid reserved address")
        if any(target in subnet for subnet in occupied):
            raise ValueError("peer address is occupied")
    else:
        if public_key in peers:
            raise ValueError("peer already belongs to another registration")
        target = first_available_peer_address(control, occupied)
        if target is None:
            raise ValueError("management network full")
    marker = "# incudal-onboarding " + job
    block = marker + "\n[Peer]\nPublicKey = " + public_key + "\nAllowedIPs = " + str(target) + "/32\n"
    if marker in config and block not in config:
        raise ValueError("registered configuration changed")
    # Reserve durably before changing WireGuard. A crash at any later step can
    # resume this same address, even if the peer is absent from the live device.
    atomic_write(peer_file, json.dumps({"managementIp": str(target), "nodePublicKey": public_key}))
    if marker not in config:
        atomic_write(CONFIG, config.rstrip() + "\n\n" + block)
    run("wg", "set", INTERFACE, "peer", public_key, "allowed-ips", str(target) + "/32")
    return str(target)


def peer_status(control):
    # Never use `wg show dump`: its first row includes the interface private key.
    endpoints = dict(line.split(maxsplit=1) for line in run("wg", "show", INTERFACE, "endpoints").splitlines() if line.strip())
    handshakes = dict(line.split(maxsplit=1) for line in run("wg", "show", INTERFACE, "latest-handshakes").splitlines() if line.strip())
    allowed = {line.split(maxsplit=1)[0]: ipv4_networks(line.split(maxsplit=1)[1])
               for line in run("wg", "show", INTERFACE, "allowed-ips").splitlines() if line.strip()}
    result = []
    now = int(time.time())
    for path in sorted(STATE.glob("*.json")):
        if not re.fullmatch(r"[a-f0-9-]{36}", path.stem):
            continue
        saved = json.loads(path.read_text())
        address = ipaddress.ip_address(saved["managementIp"])
        key = saved["nodePublicKey"]
        if address not in control.network or address == control.ip or allowed.get(key) != [ipaddress.ip_network(str(address) + "/32")]:
            continue
        endpoint = endpoints.get(key, "")
        match = re.fullmatch(r"([0-9.]+):([0-9]{1,5})", endpoint)
        public_ip = None
        listen_port = None
        if match and 1 <= int(match[2]) <= 65535:
            parsed = ipaddress.ip_address(match[1])
            if parsed.version == 4 and parsed.is_global and not parsed.is_multicast:
                public_ip = str(parsed)
                # The authenticated runtime endpoint is the original public
                # UDP port to retain when reseeding this peer after an IP change.
                listen_port = int(match[2])
        handshake = int(handshakes.get(key, "0"))
        result.append({"nodeId": path.stem, "managementIp": str(address), "publicIp": public_ip,
                       "lastHandshakeAt": handshake if 0 < handshake <= now + 30 else 0, "listenPort": listen_port})
    return result


HEARTBEAT_CERTS = pathlib.Path('/opt/incudal/server/certs')
HEARTBEAT_PORT = 9444
HEARTBEAT_PATH = '/api/agent/heartbeat'
HEARTBEAT_HEADERS = frozenset(('x-incudal-agent-id', 'x-incudal-timestamp', 'x-incudal-nonce', 'x-incudal-body-sha256', 'x-incudal-signature'))


def heartbeat_material(control=None, gateway_public=None):
    value = json.loads(read_protected_state(HEARTBEAT_CERTS / 'heartbeat-relay.pub', 16384, complete=True), object_pairs_hook=strict_json)
    if type(value) is not dict or set(value) != {'version', 'platformId', 'url', 'certificate', 'certificateSha256', 'network', 'gatewayPublicKey'} or \
            type(value['version']) is not int or value['version'] != 1 or type(value['platformId']) is not str or \
            not re.fullmatch(r'[a-f0-9]{8}-(?:[a-f0-9]{4}-){3}[a-f0-9]{12}', value['platformId']) or \
            type(value['url']) is not str or not re.fullmatch(r'https://10\.[0-9.]+:9444', value['url']) or \
            type(value['certificate']) is not str or type(value['certificateSha256']) is not str or \
            not re.fullmatch(r'[a-f0-9]{64}', value['certificateSha256']) or type(value['gatewayPublicKey']) is not str or \
            not re.fullmatch(r'[A-Za-z0-9+/]{43}=', value['gatewayPublicKey']) or not any(base64.b64decode(value['gatewayPublicKey'], validate=True)) or type(value['network']) is not str:
        raise ValueError('invalid heartbeat material')
    address = ipaddress.IPv4Address(value['url'][8:-5])
    network = ipaddress.IPv4Network(value['network'], strict=True)
    if not address in network or not 16 <= network.prefixlen <= 30 or not network.subnet_of(ipaddress.IPv4Network('10.0.0.0/8')) or \
            control is not None and (address != control.ip or network != control.network) or gateway_public is not None and gateway_public != value['gatewayPublicKey']:
        raise ValueError('heartbeat gateway changed')
    certificate = read_protected_state(HEARTBEAT_CERTS / 'heartbeat-relay.crt', 8192, complete=True).decode('ascii')
    if certificate != value['certificate'] or hashlib.sha256(ssl.PEM_cert_to_DER_cert(certificate)).hexdigest() != value['certificateSha256']:
        raise ValueError('heartbeat certificate changed')
    decoded = ssl._ssl._test_decode_cert(str(HEARTBEAT_CERTS / 'heartbeat-relay.crt'))
    if ('IP Address', str(address)) not in decoded.get('subjectAltName', ()) or ssl.cert_time_to_seconds(decoded['notBefore']) > time.time() or ssl.cert_time_to_seconds(decoded['notAfter']) <= time.time() + 60:
        raise ValueError('heartbeat certificate unavailable')
    return value


def prepare_heartbeat_relay():
    import grp
    # Only the controller that owns the sole loopback backend prepares this
    # listener. An independent gateway without that backend advertises nothing.
    environment_path = pathlib.Path('/opt/incudal/.env')
    if not environment_path.exists(): return {'status': 'waiting-channel', 'code': 'HEARTBEAT_RELAY_CONTROLLER_REQUIRED'}
    raw = read_protected_state(environment_path, 1024 * 1024, complete=True).decode()
    environment = dict(line.split('=', 1) for line in raw.splitlines() if '=' in line and not line.startswith('#'))
    platform = environment.get('GATEWAY_PLATFORM_ID', '')
    if environment.get('HOST', '127.0.0.1') != '127.0.0.1' or environment.get('PORT', '3001') != '3001' or \
            not re.fullmatch(r'[a-f0-9]{8}-(?:[a-f0-9]{4}-){3}[a-f0-9]{12}', platform):
        return {'status': 'waiting-channel', 'code': 'HEARTBEAT_RELAY_CONTROLLER_REQUIRED'}
    addresses = json.loads(run('ip', '-j', '-4', 'addr', 'show', 'dev', INTERFACE))[0]['addr_info']
    address = next(a for a in addresses if a['family'] == 'inet')
    control = ipaddress.ip_interface(str(address['local']) + '/' + str(address['prefixlen']))
    if not control.network.subnet_of(ipaddress.IPv4Network('10.0.0.0/8')) or not 16 <= control.network.prefixlen <= 30:
        raise ValueError('unsupported heartbeat network')
    gateway_public = run('wg', 'show', INTERFACE, 'public-key')
    certificate_path, key_path = HEARTBEAT_CERTS / 'heartbeat-relay.crt', HEARTBEAT_CERTS / 'heartbeat-relay.key'
    # The existing certs backup/restore path preserves this independent TLS
    # identity. Partial or different identities are never overwritten.
    present = [path.exists() or path.is_symlink() for path in [certificate_path, key_path]]
    if any(present) and not all(present): raise ValueError('partial heartbeat identity')
    if not any(present):
        read_protected_state(environment_path, 1024 * 1024)
        with tempfile.TemporaryDirectory(prefix='.heartbeat-', dir=str(HEARTBEAT_CERTS)) as directory:
            candidate = pathlib.Path(directory)
            process = subprocess.run(['/usr/bin/openssl', 'req', '-x509', '-newkey', 'ed25519', '-nodes', '-days', '365',
                '-subj', '/CN=Incudal heartbeat relay', '-addext', 'subjectAltName=IP:' + str(control.ip),
                '-addext', 'extendedKeyUsage=serverAuth', '-keyout', str(candidate / 'key'), '-out', str(candidate / 'cert')],
                capture_output=True, timeout=10, check=False)
            if process.returncode: raise ValueError('heartbeat certificate preparation failed')
            atomic_write(key_path, (candidate / 'key').read_text())
            atomic_write(certificate_path, (candidate / 'cert').read_text())
    read_protected_state(key_path, 8192, complete=True)
    descriptor = os.open(key_path, os.O_RDONLY | os.O_NOFOLLOW)
    try: os.fchmod(descriptor, 0o600); os.fsync(descriptor)
    finally: os.close(descriptor)
    certificate = read_protected_state(certificate_path, 8192, complete=True).decode('ascii')
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.load_cert_chain(str(certificate_path), str(key_path))
    material = {'version': 1, 'platformId': platform, 'url': 'https://' + str(control.ip) + ':' + str(HEARTBEAT_PORT),
        'certificate': certificate, 'certificateSha256': hashlib.sha256(ssl.PEM_cert_to_DER_cert(certificate)).hexdigest(),
        'network': str(control.network), 'gatewayPublicKey': gateway_public}
    metadata_path = HEARTBEAT_CERTS / 'heartbeat-relay.pub'
    if metadata_path.exists() or metadata_path.is_symlink():
        if heartbeat_material(control, gateway_public) != material: raise ValueError('heartbeat identity conflict')
    else: atomic_write(metadata_path, json.dumps(material, separators=(',', ':')))
    gid = grp.getgrnam('incudal').gr_gid
    for path in [metadata_path, certificate_path]:
        descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
        try: os.fchown(descriptor, 0, gid); os.fchmod(descriptor, 0o640); os.fsync(descriptor)
        finally: os.close(descriptor)
    heartbeat_material(control, gateway_public)
    unit_path = pathlib.Path('/etc/systemd/system/incudal-heartbeat-relay.service')
    unit = ('# payincus-heartbeat-relay-v1\n[Unit]\nDescription=Incudal restricted management heartbeat relay\n'
        'After=network.target wg-quick@incudal-mgmt.service\n[Service]\nType=simple\n'
        'ExecStart=/usr/bin/python3 -I -B /usr/local/sbin/incudal-onboarding-gateway --heartbeat-relay\n'
        'Restart=on-failure\nRestartSec=5\nTimeoutStopSec=8\nNoNewPrivileges=true\nProtectSystem=strict\n'
        'ProtectHome=true\nPrivateTmp=true\nPrivateDevices=true\nProtectKernelTunables=true\nProtectKernelModules=true\n'
        'RestrictAddressFamilies=AF_INET AF_UNIX\nCapabilityBoundingSet=\nLimitNOFILE=256\nTasksMax=40\nMemoryMax=96M\n'
        '[Install]\nWantedBy=multi-user.target\n')
    if unit_path.exists() or unit_path.is_symlink():
        previous = read_protected_state(unit_path, 8192, complete=True).decode()
        if not previous.startswith('# payincus-heartbeat-relay-v1\n'): raise ValueError('unrelated heartbeat service')
    atomic_write(unit_path, unit)
    run('systemctl', 'daemon-reload')
    run('systemctl', 'enable', 'incudal-heartbeat-relay.service')
    run('systemctl', 'restart', 'incudal-heartbeat-relay.service')
    run('systemctl', 'is-active', 'incudal-heartbeat-relay.service')
    return {'status': 'prepared', 'version': 1, 'url': material['url'], 'certificateSha256': material['certificateSha256']}


class HeartbeatRelayHandler(http.server.BaseHTTPRequestHandler):
    protocol_version = 'HTTP/1.1'
    def log_message(self, *_): pass  # Never log signed headers or request bodies.
    def reject(self, status):
        self.close_connection = True
        self.send_response(status); self.send_header('Content-Length', '0'); self.send_header('Connection', 'close'); self.end_headers()
    def do_POST(self):
        self.close_connection = True
        if self.path != HEARTBEAT_PATH: return self.reject(404)
        if not ipaddress.ip_address(self.client_address[0]) in self.server.management_network: return self.reject(403)
        if len(self.headers) > 20 or sum(len(k) + len(v) for k, v in self.headers.items()) > 8192 or self.headers.get('Transfer-Encoding') is not None:
            return self.reject(400)
        length = self.headers.get_all('Content-Length', [])
        if len(length) != 1 or not re.fullmatch(r'[0-9]{1,7}', length[0]) or not 0 < int(length[0]) <= 1024 * 1024:
            return self.reject(413)
        headers = {'Content-Type': 'application/json', 'Host': '127.0.0.1:3001'}
        for name in HEARTBEAT_HEADERS:
            values = self.headers.get_all(name, [])
            if len(values) != 1 or len(values[0]) > 256: return self.reject(400)
            headers[name] = values[0]
        body = self.rfile.read(int(length[0]))
        if len(body) != int(length[0]): return self.reject(400)
        # A fixed loopback destination and unchanged bytes preserve the normal
        # Fastify HMAC, nonce, credential status, ordering and response MAC.
        remaining = self.connection.heartbeat_expires_at - time.monotonic()
        if remaining <= 0: return self.reject(503)
        upstream = http.client.HTTPConnection('127.0.0.1', 3001, timeout=remaining)
        try:
            upstream.request('POST', HEARTBEAT_PATH, body=body, headers=headers)
            self.connection.heartbeat_upstream = upstream.sock
            remaining = self.connection.heartbeat_expires_at - time.monotonic()
            if remaining <= 0: return self.reject(503)
            if upstream.sock is not None: upstream.sock.settimeout(remaining)
            response = upstream.getresponse(); output = response.read(1024 * 1024 + 1)
            if len(output) > 1024 * 1024: return self.reject(502)
            self.send_response(response.status)
            for name in ['Content-Type', 'x-incudal-response-signature', 'Retry-After']:
                value = response.getheader(name)
                if value is not None and len(value) <= 256: self.send_header(name, value)
            self.send_header('Content-Length', str(len(output))); self.send_header('Connection', 'close'); self.end_headers()
            self.wfile.write(output)
        except (OSError, http.client.HTTPException): self.reject(503)
        finally: upstream.close()
    def do_GET(self): self.reject(404)
    def do_HEAD(self): self.reject(404)
    def do_PUT(self): self.reject(405)
    def do_DELETE(self): self.reject(405)
    def do_CONNECT(self): self.reject(405)


class HeartbeatRelayServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = False
    request_queue_size = 32
    def __init__(self, address, network, tls):
        self.management_network, self.tls, self.slots = network, tls, threading.BoundedSemaphore(32)
        super().__init__(address, HeartbeatRelayHandler)
    def get_request(self):
        connection, address = super().get_request(); connection.settimeout(4)
        return self.tls.wrap_socket(connection, server_side=True, do_handshake_on_connect=False), address
    def process_request(self, request, address):
        if not self.slots.acquire(blocking=False): self.shutdown_request(request); return
        # A lifetime deadline also bounds clients that trickle individual bytes.
        def expire():
            for connection in [request, getattr(request, 'heartbeat_upstream', None)]:
                if connection is None: continue
                try: connection.shutdown(2)
                except OSError: pass
                connection.close()
        request.heartbeat_expires_at = time.monotonic() + 4
        request.heartbeat_deadline = threading.Timer(4, expire); request.heartbeat_deadline.daemon = True
        request.heartbeat_deadline.start()
        try: super().process_request(request, address)
        except Exception: request.heartbeat_deadline.cancel(); self.slots.release(); raise
    def process_request_thread(self, request, address):
        try: super().process_request_thread(request, address)
        finally: request.heartbeat_deadline.cancel(); self.slots.release()
    def handle_error(self, *_): pass


def serve_heartbeat_relay():
    material = heartbeat_material()
    read_protected_state(HEARTBEAT_CERTS / 'heartbeat-relay.key', 8192, complete=True)
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); tls.minimum_version = ssl.TLSVersion.TLSv1_2
    tls.load_cert_chain(str(HEARTBEAT_CERTS / 'heartbeat-relay.crt'), str(HEARTBEAT_CERTS / 'heartbeat-relay.key'))
    address = str(ipaddress.IPv4Address(material['url'][8:-5]))
    with HeartbeatRelayServer((address, HEARTBEAT_PORT), ipaddress.ip_network(material['network']), tls) as server:
        server.serve_forever(poll_interval=0.5)


def main():
    os.umask(0o077)
    args = shlex.split(os.environ.get("SSH_ORIGINAL_COMMAND", ""))
    dns_request = len(args) == 2 and args[0] == 'dns' and re.fullmatch(r'[a-f0-9]{8}-(?:[a-f0-9]{4}-){3}[a-f0-9]{12}', args[1])
    probe_request = len(args) == 2 and args[0] == 'probe' and re.fullmatch(r'[a-f0-9]{8}-(?:[a-f0-9]{4}-){3}[a-f0-9]{12}', args[1])
    endpoint_request = len(args) == 2 and args[0] == 'endpoint' and re.fullmatch(r'[a-f0-9]{8}-(?:[a-f0-9]{4}-){3}[a-f0-9]{12}', args[1])
    agent_request = len(args) == 2 and args[0] == 'repair-agent' and re.fullmatch(r'[a-f0-9]{8}-(?:[a-f0-9]{4}-){3}[a-f0-9]{12}', args[1])
    security_request = len(args) == 2 and args[0] in ['security-hardening','security-maintenance'] and re.fullmatch(r'[a-f0-9]{8}-(?:[a-f0-9]{4}-){3}[a-f0-9]{12}', args[1])
    route_request = len(args) == 2 and args[0] == 'restore-route' and re.fullmatch(r'[a-f0-9]{8}-(?:[a-f0-9]{4}-){3}[a-f0-9]{12}', args[1])
    registration_request = len(args) == 2 and args[0] in ['registration', 'retire'] and re.fullmatch(r'[a-f0-9]{8}-(?:[a-f0-9]{4}-){3}[a-f0-9]{12}', args[1])
    if args not in (["status"], ["peers"], ["recovery-state"]) and not dns_request and not probe_request and not endpoint_request and not agent_request and not security_request and not route_request and not registration_request and not (len(args) == 3 and args[0] == "add" and re.fullmatch(r"[a-f0-9-]{36}", args[1]) and re.fullmatch(r"[A-Za-z0-9+/]{43}=", args[2])):
        raise ValueError("unsupported operation")
    STATE.mkdir(mode=0o700, parents=True, exist_ok=True)
    for parent in [STATE, *STATE.parents]:
        info = parent.lstat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
            raise ValueError('untrusted gateway directory')
    descriptor = os.open(STATE / 'lock', os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600)
    with os.fdopen(descriptor, 'a') as lock:
        info = os.fstat(lock.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_nlink != 1 or info.st_mode & 0o077:
            raise ValueError('untrusted gateway lock')
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise GatewayOperationError('GATEWAY_RECOVERY_BUSY') from None
        addresses = json.loads(run("ip", "-j", "-4", "addr", "show", "dev", INTERFACE))[0]["addr_info"]
        address = next(a for a in addresses if a["family"] == "inet")
        control = ipaddress.ip_interface(str(address["local"]) + "/" + str(address["prefixlen"]))
        if not control.ip in ipaddress.ip_network("10.0.0.0/8") or not 16 <= control.network.prefixlen <= 30:
            raise ValueError("unsupported management network")
        public_key_parts = MANAGEMENT_PUBLIC_KEY.read_text().split()
        if len(public_key_parts) < 2 or public_key_parts[0] != "ssh-ed25519" or not re.fullmatch(r"[A-Za-z0-9+/]+={0,2}", public_key_parts[1]):
            raise ValueError("management public key missing")
        result = {"publicKey": run("wg", "show", INTERFACE, "public-key"), "controlIp": str(control.ip),
                  "network": str(control.network), "managementSshPublicKey": " ".join(public_key_parts[:2]), "dnsProtocolVersion": 2, "recoveryProtocolVersion": 1, "retirementProtocolVersion": 1, "endpointSeedVersion": 1, "listenPortProtocolVersion": 1, "managementNetworkProbeVersion": 1}
        if registration_request:
            if args[0] == 'retire': print(json.dumps(retire_peer(args[1], control)))
            else: print(json.dumps({'nodeId': args[1], 'registration': registration(args[1])}))
            return
        if dns_request:
            # DNS installation reads the reservation and validates exact peer
            # identity; it does not mutate the controller's peers. Do not hold
            # the global gateway lock across slow per-host SSH installations.
            fcntl.flock(lock, fcntl.LOCK_UN)
            print(json.dumps(install_host_dns(args[1], control, result['publicKey']))); return
        if probe_request:
            print(json.dumps(probe_host(args[1], control, lock))); return
        if endpoint_request:
            print(json.dumps(seed_host_endpoint(args[1], control))); return
        if agent_request:
            fcntl.flock(lock, fcntl.LOCK_UN)
            print(json.dumps(repair_host_agent(args[1], control))); return
        if security_request:
            fcntl.flock(lock, fcntl.LOCK_UN)
            if args[0]=='security-maintenance':print(json.dumps(maintain_host(args[1],control)));return
            print(json.dumps(harden_host(args[1], control))); return
        if route_request:
            print(json.dumps(restore_saved_peer(args[1], control, result['publicKey']))); return
        if args in (["status"], ["peers"], ["recovery-state"]):
            capability = maintenance_capability()
            result.update(capability)
            if capability: result.update(kernel_reconciliation_capability())
            if capability: result.update(maintenance_coordination_capability())
        if args[0] == "recovery-state":
            result['recovery'] = read_recovery_state(control)
        if args[0] == "peers":
            result["peers"] = peer_status(control)
        if args[0] == "add":
            job, public_key = args[1:]
            peers = {}
            for line in run("wg", "show", INTERFACE, "allowed-ips").splitlines():
                fields = line.split(maxsplit=1)
                if len(fields) > 1:
                    peers[fields[0]] = ipv4_networks(fields[1])
            result["managementIp"] = register_peer(job, public_key, control, CONFIG.read_text(), peers)
        print(json.dumps(result))


if __name__ == "__main__":
    try:
        if os.geteuid() != 0: raise ValueError('root required')
        if sys.argv[1:] == ['--prepare-heartbeat-relay']: print(json.dumps(prepare_heartbeat_relay()))
        elif sys.argv[1:] == ['--heartbeat-relay']: serve_heartbeat_relay()
        elif sys.argv[1:]: raise ValueError('unsupported local operation')
        else: main()
    except Exception as error:
        # Fixed codes expose the failed step without keys or raw SSH output.
        code = error.code if isinstance(error, GatewayOperationError) else 'GATEWAY_OPERATION_FAILED'
        print('INCUDAL_ERROR:' + code)
        raise SystemExit(1)
