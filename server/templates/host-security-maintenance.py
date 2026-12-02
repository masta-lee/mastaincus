#!/usr/bin/env python3
"""Fixed host maintenance recipe. Native acceptance is required before activation.

Only stdin JSON from the pinned onboarding gateway is accepted. No caller can
provide shell text, filesystem paths, package names or replacement identities.
"""
import fcntl
import hashlib
import http.client
import json
import os
from pathlib import Path
import re
import stat
import socket
import subprocess
import sys
import tempfile
import time

ROOT = Path('/var/lib/incudal-hardening')
RECIPE = 'alpine-apparmor-extlinux-v1'
GRUB_RECIPE = 'alpine-apparmor-grub-v1'
KERNEL_JOURNAL_GUARD = None
def apparmor_packages(branch):
 base=['apparmor','apparmor-utils','apparmor-openrc']
 return base+(['apparmor-profiles-tunables','apparmor-profiles-abstractions','apparmor-profiles-api'] if branch=='3.24' else ['apparmor-profiles'])
UUID = re.compile(r'[a-f0-9]{8}-(?:[a-f0-9]{4}-){3}[a-f0-9]{12}')
def fail(code='HARDENING_JOURNAL_CONFLICT'): raise ValueError(code)
def strict_journal(pairs):
    value={}
    for key,item in pairs:
        if key in value:fail()
        value[key]=item
    return value
def journal_present(path):
    try:path.lstat()
    except FileNotFoundError:return False
    except OSError:fail()
    return True
def digest(data): return hashlib.sha256(data).hexdigest()
def require_current_request(value):
    if time.time()*1000>=value['expiresAt']:fail('HARDENING_REQUEST_EXPIRED')
def protected(path, directory=False):
    for parent in [path, *path.parents]:
        info=parent.lstat()
        if info.st_uid!=0 or stat.S_ISLNK(info.st_mode) or info.st_mode & 0o022: fail()
    info=path.lstat()
    if directory:
        if not stat.S_ISDIR(info.st_mode) or info.st_mode & 0o077: fail()
    elif not stat.S_ISREG(info.st_mode) or info.st_nlink!=1 or info.st_size>131072: fail()
def read(path):
    protected(path)
    data=path.read_bytes()
    if len(data)>131072: fail()
    return data
def atomic(path,data,mode=0o600):
    fd,name=tempfile.mkstemp(prefix='.maintenance-',dir=path.parent)
    try:
        with os.fdopen(fd,'wb') as stream:
            os.fchmod(stream.fileno(),mode);stream.write(data);stream.flush();os.fsync(stream.fileno())
        os.replace(name,path)
        parent=os.open(path.parent,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
        try:os.fsync(parent)
        finally:os.close(parent)
    finally:
        if os.path.exists(name):os.unlink(name)
def boot():return Path('/proc/sys/kernel/random/boot_id').read_text().strip()
def command(args,timeout=20):
    result=subprocess.run(args,capture_output=True,timeout=timeout,check=False,env={'PATH':'/usr/sbin:/usr/bin:/sbin:/bin','LC_ALL':'C'})
    if result.returncode:fail('HARDENING_PREPARE_FAILED')
    return result.stdout
def request(value):
    keys={'action','nodeId','requestId','identityHash','bootId','prepareHash','recipe','architecture','expiresAt','customers'}
    if not isinstance(value,dict) or set(value)!=keys:fail()
    if value['action'] not in ['prepare','status','reboot','rollback','restore-customers']:fail()
    if any(not isinstance(value[key],str) or not UUID.fullmatch(value[key]) for key in ['nodeId','requestId','bootId']):fail()
    if not isinstance(value['identityHash'],str) or not re.fullmatch(r'[a-f0-9]{64}',value['identityHash']):fail()
    if value['prepareHash'] is not None and (not isinstance(value['prepareHash'],str) or not re.fullmatch(r'[a-f0-9]{64}',value['prepareHash'])):fail()
    if value['recipe'] not in [RECIPE,GRUB_RECIPE] or value['architecture'] not in ['x86_64','aarch64']:fail('HARDENING_RECIPE_UNSUPPORTED')
    if not isinstance(value['customers'],list) or len(value['customers'])>1:fail()
    for customer in value['customers']:
        if not isinstance(customer,dict) or set(customer)!={'name','uuid','attempt','state','autostart'} or not isinstance(customer['name'],str) or not re.fullmatch('[a-zA-Z0-9][a-zA-Z0-9_.-]{0,62}',customer['name']) or customer['state'] not in ['running','stopped','suspended']:fail()
        if customer['autostart'] is not None and customer['autostart'] not in ['true','false','0','1']:fail()
        if any(not isinstance(customer[key],str) or not UUID.fullmatch(customer[key]) for key in ['uuid','attempt']):fail()
    if type(value['expiresAt']) is not int or not time.time()*1000<value['expiresAt']<=time.time()*1000+60000:fail('HARDENING_REQUEST_EXPIRED')
    return value
def identity(value):
    if Path('/etc/incudal-onboarding-id').read_text().strip()!=value['nodeId'] or os.uname().machine!=value['architecture']:fail('HARDENING_IDENTITY_CHANGED')
    # Ordinary customer hosts only. A controller/gateway needs a separately
    # accepted external recovery path; the ordinary recipe never reboots it.
    if any(Path(path).exists() for path in ['/opt/incudal','/usr/local/sbin/incudal-onboarding-gateway',
        '/etc/incudal-onboarding-gateway','/opt/incudal-gateway','/etc/incudal-gateway']):fail('HARDENING_CONTROL_PLANE_TARGET')
def prepare_boot(data):
    """One unambiguous Extlinux label; keep all other boot bytes and parameters."""
    text=data.decode('utf-8')
    if '\x00' in text or '\r' in text:fail('HARDENING_BOOT_LAYOUT_UNSUPPORTED')
    labels=re.findall(r'^\s*LABEL\s+([^\s]+)\s*$',text,re.I|re.M)
    if len(labels)!=1 or not re.search(r'^\s*(?:LINUX|KERNEL)\s+/[^\s]+\s*$',text,re.I|re.M):fail('HARDENING_BOOT_LAYOUT_UNSUPPORTED')
    lines=text.splitlines(keepends=True);indices=[i for i,line in enumerate(lines) if re.match(r'^\s*APPEND\s+',line,re.I)]
    if len(indices)!=1:fail('HARDENING_BOOT_LAYOUT_UNSUPPORTED')
    i=indices[0];match=re.match(r'^(\s*APPEND\s+)(.*?)(\n?)$',lines[i],re.I)
    args=match.group(2).split()
    if any(any(c in arg for c in '"\'`$\\') for arg in args):fail('HARDENING_BOOT_LAYOUT_UNSUPPORTED')
    updated=[];lsm=False
    for arg in args:
        if arg.startswith('apparmor='):continue
        if arg.startswith('security='):
            if arg not in ['security=apparmor','security=none']:fail('HARDENING_BOOT_LAYOUT_UNSUPPORTED')
            continue
        if arg.startswith('lsm='):
            if lsm:fail('HARDENING_BOOT_LAYOUT_UNSUPPORTED')
            items=arg[4:].split(',')
            if not items or any(not re.fullmatch('[a-z_]+',item) for item in items):fail()
            if 'apparmor' not in items:items.append('apparmor')
            arg='lsm='+','.join(items);lsm=True
        updated.append(arg)
    if not lsm:updated.append('lsm=landlock,lockdown,yama,integrity,apparmor,bpf')
    updated+=['apparmor=1','security=apparmor']
    lines[i]=match.group(1)+' '.join(updated)+match.group(3)
    return ''.join(lines).encode()
def security_arguments(args):
 result=[];seen=set()
 for arg in args:
  if not re.fullmatch(r'[a-zA-Z0-9_=,.:/+@%-]+',arg):fail('HARDENING_BOOT_LAYOUT_UNSUPPORTED')
  key=arg.split('=',1)[0]
  if key in ['apparmor','security','lsm']:
   if key in seen:fail('HARDENING_BOOT_LAYOUT_UNSUPPORTED')
   seen.add(key)
  if key=='apparmor':
   if arg not in ['apparmor=0','apparmor=1']:fail('HARDENING_BOOT_LAYOUT_UNSUPPORTED')
   continue
  if key=='security':
   if arg not in ['security=apparmor','security=none']:fail('HARDENING_BOOT_LAYOUT_UNSUPPORTED')
   continue
  if key=='lsm':
   items=arg[4:].split(',')
   if not items or len(items)!=len(set(items)) or any(not re.fullmatch('[a-z_]+',item) for item in items) or any(item in items for item in ['selinux','smack','tomoyo']):fail('HARDENING_BOOT_LAYOUT_UNSUPPORTED')
   if 'apparmor' not in items:items.append('apparmor')
   arg='lsm='+','.join(items)
  result.append(arg)
 if 'lsm' not in seen:result.append('lsm=landlock,lockdown,yama,loadpin,safesetid,integrity,apparmor,bpf')
 return result+['apparmor=1','security=apparmor']

def prepare_grub_defaults(data):
    text=data.decode('utf-8')
    if '\r' in text or '\x00' in text:fail('HARDENING_BOOT_LAYOUT_UNSUPPORTED')
    pattern=r'^(GRUB_CMDLINE_LINUX_DEFAULT=)([\"\'])([^\n]*?)\2[ \t]*$'
    matches=list(re.finditer(pattern,text,re.M))
    if len(matches)!=1 or len(re.findall(r'^\s*GRUB_CMDLINE_LINUX_DEFAULT\s*=',text,re.M))!=1:fail('HARDENING_BOOT_LAYOUT_UNSUPPORTED')
    # A second command-line source cannot silently override the managed value.
    for line in text.splitlines():
        if re.match(r'^\s*GRUB_CMDLINE_LINUX\s*=',line) and not re.fullmatch(r'GRUB_CMDLINE_LINUX=(?:""|\'\')[ \t]*',line):fail('HARDENING_BOOT_LAYOUT_UNSUPPORTED')
    match=matches[0];updated=' '.join(security_arguments(match[3].split()))
    return (text[:match.start()]+match[1]+match[2]+updated+match[2]+text[match.end():]).encode()

def prepare_grub_config(data):
    text=data.decode('utf-8')
    if '\r' in text or '\x00' in text:fail('HARDENING_BOOT_LAYOUT_UNSUPPORTED')
    pattern=r'^([ \t]*linux(?:efi)?[ \t]+)(/[^\s]+)([ \t]+)([^\n]+)$'
    matches=list(re.finditer(pattern,text,re.M))
    # One actual Linux entry plus an optional firmware menu. No guessing an
    # alternative kernel/root; preserve every byte outside the argument line.
    if len(matches)!=1 or len(re.findall(r'^\s*initrd(?:efi)?\s+/[^\s]+\s*$',text,re.M))!=1:fail('HARDENING_BOOT_LAYOUT_UNSUPPORTED')
    match=matches[0]
    if not re.fullmatch(r'/boot/vmlinuz-(virt|lts)',match[2]):fail('HARDENING_BOOT_LAYOUT_UNSUPPORTED')
    if len([arg for arg in match[4].split() if arg.startswith('root=')])!=1:fail('HARDENING_BOOT_LAYOUT_UNSUPPORTED')
    return (text[:match.start()]+match[1]+match[2]+match[3]+' '.join(security_arguments(match[4].split()))+text[match.end():]).encode()

def boot_path(value):return Path('/boot/grub/grub.cfg' if value['recipe']==GRUB_RECIPE else '/boot/extlinux.conf')
def boot_before(value):return ROOT/('grub.before' if value['recipe']==GRUB_RECIPE else 'extlinux.before')
def prepare_boot_for(value,data):return prepare_grub_config(data) if value['recipe']==GRUB_RECIPE else prepare_boot(data)

def grub_defaults_state(value):
    if value['recipe']!=GRUB_RECIPE:return None
    path=Path('/etc/default/grub');before=read(path);after=prepare_grub_defaults(before);mode=path.stat().st_mode&0o777
    if mode not in [0o600,0o640,0o644]:fail()
    atomic(ROOT/'grub-defaults.before',before)
    return {'beforeHash':digest(before),'afterHash':digest(after),'mode':mode}

def grub_defaults_check(state,write=False,restore=False):
    saved=state.get('grubDefaults')
    if saved is None:return
    if not isinstance(saved,dict) or set(saved)!={'beforeHash','afterHash','mode'} or saved['mode'] not in [0o600,0o640,0o644]:fail()
    path=Path('/etc/default/grub');before=read(ROOT/'grub-defaults.before');after=prepare_grub_defaults(before);current=read(path)
    if digest(before)!=saved['beforeHash'] or digest(after)!=saved['afterHash'] or digest(current) not in [saved['beforeHash'],saved['afterHash']] or path.stat().st_mode&0o777!=saved['mode']:fail()
    wanted=before if restore else after
    if write and current!=wanted:atomic(path,wanted,saved['mode'])

def installed_packages():
    output=command(['apk','info','-v'])
    lines=output.decode().splitlines()
    if not lines or any(not re.fullmatch(r'[a-zA-Z0-9+_.-]+-[0-9][a-zA-Z0-9+_.~-]*',line) for line in lines):fail('HARDENING_APPARMOR_TOOLS_REQUIRED')
    return sorted(lines)

def apparmor_install_plan(text):
    if re.search(r'\b(Upgrading|Downgrading|Purging|Removing|Reinstalling)\b',text):fail('HARDENING_APPARMOR_TOOLS_REQUIRED')
    packages=re.findall(r'Installing ([a-zA-Z0-9+_.-]+) \(([0-9][a-zA-Z0-9+_.~-]*)\)',text)
    if not packages or len(packages)>20 or len(packages)!=len(set(name for name,_ in packages))or text.count('Installing ')!=len(packages):fail('HARDENING_PACKAGE_BUSY')
    return sorted(name+'='+version for name,version in packages)

def apparmor_world_preserved(before,after,requested):
    existing=set(before.splitlines());current=set(after.splitlines())
    expected=set(existing)
    for name in requested:
        if not any(re.split(r'[@=~<>]',line,maxsplit=1)[0]==name for line in existing):expected.add(name)
    return current==expected

def apparmor_world():
    data=read(Path('/etc/apk/world'))
    if len(data)>65536 or b'\x00'in data or b'\r'in data:fail('HARDENING_PACKAGE_BUSY')
    return data.decode()

def clean_apparmor_package_cache(path):
    protected(path,True)
    for entry in path.iterdir():
        info=entry.lstat()
        if not stat.S_ISREG(info.st_mode)or info.st_uid!=0 or info.st_nlink!=1 or info.st_mode&0o022:fail()
        entry.unlink()
    path.rmdir()

def apparmor_tools_ready():
    branch='.'.join(Path('/etc/alpine-release').read_text().strip().split('.')[:2])
    if not Path('/usr/bin/aa-exec').is_file() or not os.access('/usr/bin/aa-exec',os.X_OK):return False
    check=subprocess.run(['/usr/bin/aa-exec','--help'],capture_output=True,timeout=5,env={'PATH':'/usr/sbin:/usr/bin:/sbin:/bin','LC_ALL':'C'})
    if check.returncode:return False
    if not Path('/etc/init.d/apparmor').is_file() or not any(Path(p).is_file() for p in ['/sbin/apparmor_parser','/usr/sbin/apparmor_parser']):return False
    if not Path('/etc/apparmor.d/tunables/global').is_file() or not Path('/etc/apparmor.d/abstractions/base').is_file():return False
    packages=subprocess.run(['apk','info','-e',*apparmor_packages(branch),'libapparmor'],capture_output=True,timeout=10,env={'PATH':'/usr/sbin:/usr/bin:/sbin:/bin','LC_ALL':'C'})
    if packages.returncode:return False
    return True

def ensure_grub_tools(lock_fd,state,persist,allowed=lambda:None):
 # Signed official same-branch packages only. No kernel/Incus/SSH upgrade,
 # and the child retains the root maintenance lock if transport is lost.
 branch='.'.join(Path('/etc/alpine-release').read_text().strip().split('.')[:2])
 if branch not in ['3.22','3.23','3.24']:fail('HARDENING_RECIPE_UNSUPPORTED')
 if Path('/sys/module/apparmor/parameters/enabled').read_text().strip() not in ['Y','N']:fail('HARDENING_APPARMOR_KERNEL_UNSUPPORTED')
 for path in ['/', '/boot']:
  space=os.statvfs(path)
  if space.f_flag&os.ST_RDONLY:fail('HARDENING_FILESYSTEM_READONLY')
  if space.f_bavail*space.f_frsize<134217728 or space.f_favail<512:fail('HARDENING_DISK_LOW')
 # A completed/partially installed plan must still prove its original
 # package baseline. Tool presence alone cannot bypass that transaction.
 plan=state.get('dependencyPlan')
 if plan is None and apparmor_tools_ready():
  allowed()
  command(['apparmor_parser','-Q','-T','-j','1','/etc/apparmor.d'],timeout=15)
  return False
 mem=re.search(r'^MemAvailable:\s+(\d+) kB$',Path('/proc/meminfo').read_text(),re.M)
 if not mem or int(mem[1])<131072:fail('HARDENING_MEMORY_LOW')
 for process in Path('/proc').iterdir():
  if not process.name.isdigit():continue
  try:name=(process/'comm').read_text().strip()
  except OSError:continue
  if name in ['apk','apt','apt-get','dpkg','rpm','dnf']:fail('HARDENING_PACKAGE_BUSY')
 repositories=ROOT/'apparmor.repositories'
 allowed()
 atomic(repositories,('https://dl-cdn.alpinelinux.org/alpine/v'+branch+'/main\nhttps://dl-cdn.alpinelinux.org/alpine/v'+branch+'/community\n').encode())
 signed_cache=ROOT/'apparmor-package-cache'
 if not signed_cache.exists():signed_cache.mkdir(mode=0o700)
 protected(signed_cache,True)
 cache_base=['apk','--cache-dir',str(signed_cache),'--cache-max-age','60','--timeout','10','--repositories-file',str(repositories)]
 # Simulate the signed dependency transaction first. Installing a missing
 # dependency is fine; replacing existing packages is a separate operation.
 if plan is None:
  # One bounded request only discovers the signed transaction. Persist
  # exact versions and the installed package baseline before yielding;
  # installation never shares the simulation's remaining time budget.
  before=installed_packages();world_before=apparmor_world()
  allowed()
  updated=subprocess.run(['timeout','10',*cache_base,'update'],capture_output=True,timeout=15,pass_fds=(lock_fd,),env={'PATH':'/usr/sbin:/usr/bin:/sbin:/bin','LC_ALL':'C'})
  if updated.returncode:fail('HARDENING_APPARMOR_TOOLS_REQUIRED')
  simulated=subprocess.run([*cache_base,'--simulate','add',*apparmor_packages(branch)],capture_output=True,timeout=15,pass_fds=(lock_fd,),env={'PATH':'/usr/sbin:/usr/bin:/sbin:/bin','LC_ALL':'C'})
  if simulated.returncode:fail('HARDENING_APPARMOR_TOOLS_REQUIRED')
  simulation=(simulated.stdout+simulated.stderr).decode(errors='replace')
  packages=apparmor_install_plan(simulation)
  if installed_packages()!=before or apparmor_world()!=world_before:fail('HARDENING_PACKAGE_BUSY')
  state['dependencyPlan']={'packages':packages,'installed':before,'phase':'planned','worldBefore':world_before}
  persist();return True
 if not isinstance(plan,dict) or set(plan)-{'worldBefore','worldAfter'} not in [{'packages','installed'},{'packages','installed','phase'}] or plan.get('phase','planned') not in ['planned','installed','verified'] or not isinstance(plan['packages'],list) or not 1<=len(plan['packages'])<=20 or any(not isinstance(p,str) or not re.fullmatch(r'[a-zA-Z0-9+_.-]+=[0-9][a-zA-Z0-9+_.~-]*',p) for p in plan['packages']) or not isinstance(plan['installed'],list) or not plan['installed'] or any(not isinstance(p,str) or not re.fullmatch(r'[a-zA-Z0-9+_.-]+-[0-9][a-zA-Z0-9+_.~-]*',p) for p in plan['installed']):fail()
 for key in ['worldBefore','worldAfter']:
  if key in plan and (not isinstance(plan[key],str)or len(plan[key].encode())>65536 or '\x00'in plan[key]or '\r'in plan[key]):fail()
 if 'worldAfter'in plan and 'worldBefore'not in plan:fail()
 if len({p.split('=',1)[0] for p in plan['packages']})!=len(plan['packages']) or len(set(plan['installed']))!=len(plan['installed']):fail()
 before_names={re.match(r'^(.*)-([0-9][a-zA-Z0-9+_.~-]*)$',line).group(1)for line in plan['installed']}
 original_requests=[name for name in apparmor_packages(branch)if name not in before_names]
 if 'worldAfter'in plan and not apparmor_world_preserved(plan['worldBefore'],plan['worldAfter'],original_requests):fail()
 current=installed_packages();new={p.replace('=','-',1) for p in plan['packages']}
 # Interrupted install may have added a subset of exactly planned packages.
 # Existing packages cannot be upgraded/downgraded or silently replaced.
 if not set(plan['installed']).issubset(current) or set(current)-set(plan['installed'])-new:fail('HARDENING_PACKAGE_BUSY')
 complete=set(current)==set(plan['installed'])|new
 if complete:
  if 'worldBefore'in plan:
   actual_world=apparmor_world()
   if 'worldAfter'in plan:
    if actual_world!=plan['worldAfter']:fail('HARDENING_PACKAGE_BUSY')
   else:
    if not apparmor_world_preserved(plan['worldBefore'],actual_world,original_requests):fail('HARDENING_PACKAGE_BUSY')
    plan['worldAfter']=actual_world;persist()
  if not apparmor_tools_ready():fail('HARDENING_APPARMOR_TOOLS_REQUIRED')
  if plan.get('phase')=='verified':
   clean_apparmor_package_cache(signed_cache);return False
  # Compilation is its own bounded request after installation, never
  # shares apk's 35-second budget. Use one worker on small hosts.
  allowed()
  command(['apparmor_parser','-Q','-T','-j','1','/etc/apparmor.d'],timeout=15)
  plan['phase']='verified';persist();clean_apparmor_package_cache(signed_cache);return True
 if plan.get('phase','planned')!='planned':fail('HARDENING_APPARMOR_TOOLS_REQUIRED')
 allowed()
 # Exact add atoms persist every dependency in world and block its next
 # security revision. The persisted full plan still pins this transaction;
 # refresh one signed private index, re-simulate and add only missing
 # reviewed AppArmor package names. Administrator constraints remain fixed.
 world=apparmor_world()
 if 'worldBefore'in plan:
  baseline_world=set(plan['worldBefore'].splitlines());current_world=set(world.splitlines())
  permitted=baseline_world|set(original_requests)
  if not baseline_world.issubset(current_world)or not current_world.issubset(permitted):fail('HARDENING_PACKAGE_BUSY')
 present={re.match(r'^(.*)-([0-9][a-zA-Z0-9+_.~-]*)$',p).group(1)for p in current}
 requested=[name for name in apparmor_packages(branch)if name not in present]
 if not requested:fail('HARDENING_APPARMOR_TOOLS_REQUIRED')
 if any(re.split(r'[@=~<>]',line,maxsplit=1)[0]in requested and line not in requested for line in world.splitlines()):fail('HARDENING_PACKAGE_BUSY')
 simulated=subprocess.run([*cache_base,'--simulate','add',*requested],capture_output=True,timeout=15,pass_fds=(lock_fd,),env={'PATH':'/usr/sbin:/usr/bin:/sbin:/bin','LC_ALL':'C'})
 if simulated.returncode:fail('HARDENING_APPARMOR_TOOLS_REQUIRED')
 remaining={p for p in plan['packages']if p.replace('=','-',1)not in current}
 if set(apparmor_install_plan((simulated.stdout+simulated.stderr).decode(errors='replace')))!=remaining or installed_packages()!=current or apparmor_world()!=world:fail('HARDENING_PACKAGE_BUSY')
 allowed()
 result=subprocess.run(['timeout','30',*cache_base,'add',*requested],capture_output=True,timeout=35,pass_fds=(lock_fd,),env={'PATH':'/usr/sbin:/usr/bin:/sbin:/bin','LC_ALL':'C'})
 if result.returncode:fail('HARDENING_APPARMOR_TOOLS_REQUIRED')
 world_after=apparmor_world()
 if not apparmor_world_preserved(world,world_after,requested):fail('HARDENING_PACKAGE_BUSY')
 if set(installed_packages())!=set(plan['installed'])|new:fail('HARDENING_PACKAGE_BUSY')
 clean_apparmor_package_cache(signed_cache)
 plan['phase']='installed'
 if 'worldBefore'in plan:plan['worldAfter']=world_after
 persist()
 return True

def environment(value=None):
    release=Path('/etc/alpine-release').read_text().strip()
    if '.'.join(release.split('.')[:2]) not in ['3.22','3.23','3.24']:fail('HARDENING_RECIPE_UNSUPPORTED')
    if Path('/sys/module/apparmor/parameters/enabled').read_text().strip() not in ['Y','N']:fail('HARDENING_APPARMOR_KERNEL_UNSUPPORTED')
    if not apparmor_tools_ready():fail('HARDENING_APPARMOR_TOOLS_REQUIRED')
    # Avoid editing generated/ambiguous boot arrangements or upgrading kernels.
    if not value or value['recipe']==RECIPE:
        if Path('/etc/update-extlinux.conf').exists() or Path('/boot/grub/grub.cfg').exists():fail('HARDENING_BOOT_LAYOUT_UNSUPPORTED')
    else:
        if Path('/boot/extlinux.conf').exists() or Path('/boot/loader/loader.conf').exists():fail('HARDENING_BOOT_LAYOUT_UNSUPPORTED')
        command(['grub-script-check','/boot/grub/grub.cfg'])
    for path in ['/', '/boot']:
        space=os.statvfs(path)
        if space.f_flag&os.ST_RDONLY:fail('HARDENING_FILESYSTEM_READONLY')
        if space.f_bavail*space.f_frsize<64*1024*1024 or space.f_favail<128:fail('HARDENING_DISK_LOW')
def empty_remote():
    inventory=json.loads(command(['incus','list','--all-projects','--format=json']))
    if not isinstance(inventory,list) or inventory:fail('HARDENING_CUSTOMER_BOOT_RECOVERY_UNVERIFIED')

def assert_customer_baseline(customers, prepared=False, preparing=False):
    if not customers:return empty_remote()
    inventory=json.loads(command(['incus','list','--all-projects','--format=json']))
    if not isinstance(inventory,list) or len(inventory)!=len(customers):fail('HARDENING_IDENTITY_CHANGED')
    for customer,remote in zip(customers,inventory):
        if not isinstance(remote,dict):fail()
        config=remote.get('config');effective=remote.get('expanded_config',config)
        if not isinstance(config,dict) or not isinstance(effective,dict):fail()
        if remote.get('project','default')!='default' or remote.get('name')!=customer['name'] or remote.get('type')!='container' or config.get('volatile.uuid')!=customer['uuid'] or config.get('user.payincus.provisioning-attempt')!=customer['attempt']:fail('HARDENING_IDENTITY_CHANGED')
        if remote.get('ephemeral') is not False:fail('HARDENING_CUSTOMER_BOOT_RECOVERY_UNVERIFIED')
        if remote.get('status')!=('Running' if customer['state']=='running' else 'Stopped'):fail('HARDENING_BUSY')
        if prepared:
            if effective.get('boot.autostart') not in ['false','0']:fail('HARDENING_CUSTOMER_BOOT_RECOVERY_UNVERIFIED')
        elif config.get('boot.autostart') not in ([customer['autostart'],'false'] if preparing else [customer['autostart']]):fail('HARDENING_IDENTITY_CHANGED')
        if effective.get('security.privileged','false') not in ['false','0']:fail('HARDENING_GUEST_RUNTIME_UNSAFE')

def guest_guard(remote):
    config=remote.get('config');effective=remote.get('expanded_config',config)
    if not isinstance(config,dict) or not isinstance(effective,dict):fail()
    guarded={key:value for key,value in effective.items() if key!='boot.autostart' and
        (re.match(r'^(limits\.|security\.|boot\.|environment\.|raw\.|linux\.|nvidia\.)',key) or
        re.match(r'^volatile\..+\.(hwaddr|last_state\.(ip_addresses|hwaddr))$',key) or
        re.match(r'^volatile\.(idmap|last_state\.idmap)',key))}
    return digest(json.dumps([remote.get('type'),remote.get('profiles'),remote.get('expanded_devices',remote.get('devices')),
        guarded,config.get('volatile.uuid'),config.get('user.payincus.provisioning-attempt')],sort_keys=True,separators=(',',':')).encode())

def local_incus(method,path,body=None,etag=None):
    """Root-owned local socket, bounded response, exact ETag for config CAS."""
    address=Path('/var/lib/incus/unix.socket')
    info=address.lstat()
    if info.st_uid!=0 or not stat.S_ISSOCK(info.st_mode) or stat.S_ISLNK(info.st_mode):fail()
    for parent in address.parents:
        item=parent.lstat()
        if item.st_uid!=0 or stat.S_ISLNK(item.st_mode) or item.st_mode&0o022:fail()
    connection=http.client.HTTPConnection('localhost',timeout=15)
    connection.sock=socket.socket(socket.AF_UNIX,socket.SOCK_STREAM);connection.sock.settimeout(15)
    try:
        connection.sock.connect(str(address))
        headers={'Content-Type':'application/json'}
        if etag:headers['If-Match']=etag
        connection.request(method,path,json.dumps(body).encode() if body is not None else None,headers)
        response=connection.getresponse();data=response.read(1048577)
        if len(data)>1048576 or response.status>=400:fail('HARDENING_IDENTITY_CHANGED' if response.status==412 else 'HARDENING_PREPARE_FAILED')
        result=json.loads(data)
        if result.get('type')=='error':fail('HARDENING_PREPARE_FAILED')
        return result,response.getheader('ETag')
    finally:connection.close()

def guest_read(customer):
    result,etag=local_incus('GET','/1.0/instances/'+customer['name'])
    remote=result.get('metadata')
    if not isinstance(remote,dict) or not etag or remote.get('name')!=customer['name'] or remote.get('type')!='container':fail()
    if remote.get('ephemeral') is not False:fail('HARDENING_CUSTOMER_BOOT_RECOVERY_UNVERIFIED')
    config=remote.get('config',{})
    if config.get('volatile.uuid')!=customer['uuid'] or config.get('user.payincus.provisioning-attempt')!=customer['attempt']:fail('HARDENING_IDENTITY_CHANGED')
    return remote,etag

def customer_boot_change(customer,saved,restore=False,allowed=lambda:None):
 remote,etag=guest_read(customer);current=remote['config'].get('boot.autostart')
 original=customer['autostart'];wanted=original if restore else 'false'
 if guest_guard(remote)!=saved['guardHash'] or current not in [original,'false']:fail('HARDENING_IDENTITY_CHANGED')
 if current!=wanted:
  config=dict(remote['config'])
  if wanted is None:config.pop('boot.autostart',None)
  else:config['boot.autostart']=wanted
  fields=['architecture','description','devices','ephemeral','profiles']
  if any(key not in remote for key in fields):fail()
  allowed()
  result,_=local_incus('PUT','/1.0/instances/'+customer['name'],{**{key:remote[key] for key in fields},'config':config},etag)
  if result.get('type')=='async':
   operation=result.get('operation')
   if not isinstance(operation,str) or not re.fullmatch(r'/1\.0/operations/[a-f0-9-]{36}',operation):fail()
   end=time.monotonic()+20
   while True:
    status,_=local_incus('GET',operation);metadata=status.get('metadata',{})
    if metadata.get('status')=='Success':break
    if metadata.get('status') in ['Failure','Cancelled'] or time.monotonic()>=end:fail('HARDENING_PREPARE_INCOMPLETE')
    time.sleep(0.2)
 after,_=guest_read(customer)
 if guest_guard(after)!=saved['guardHash'] or after['config'].get('boot.autostart')!=wanted:fail('HARDENING_IDENTITY_CHANGED')

def customer_boot_records(customers):
    records=[]
    for customer in customers:
        remote,_=guest_read(customer)
        if remote['config'].get('boot.autostart')!=customer['autostart']:fail('HARDENING_IDENTITY_CHANGED')
        records.append({'name':customer['name'],'guardHash':guest_guard(remote)})
    return records
def receipt(value, state):
    return {'nodeId':value['nodeId'],'requestId':value['requestId'],'identityHash':value['identityHash'],
        'prepareHash':state['prepareHash'],'originalBootId':state['identity']['bootId'],'bootId':boot(),
        'architecture':value['architecture'],'recipe':value['recipe'],'phase':state['phase']}
def runlevel_enabled():
    link=Path('/etc/runlevels/boot/apparmor')
    if not link.exists() and not link.is_symlink():return False
    for parent in link.parents:
        info=parent.lstat()
        if info.st_uid!=0 or stat.S_ISLNK(info.st_mode) or info.st_mode&0o022:fail()
    info=link.lstat()
    if info.st_uid!=0 or not stat.S_ISLNK(info.st_mode) or link.resolve()!=Path('/etc/init.d/apparmor').resolve():fail()
    protected(Path('/etc/init.d/apparmor'))
    return True
def validate_saved_apparmor_journal(state):
    required={'version','identity','phase','beforeHash','afterHash','customerBoot','runlevelBefore','bootMode','prepareHash'}
    if not isinstance(state,dict) or not required.issubset(state) or set(state)-required-{'grubDefaults','dependencyPlan','rolledBackAt','preparationRetries'} or type(state['version']) is not int or state['version']!=1:fail()
    saved=state['identity']
    if not isinstance(saved,dict) or set(saved)!={'nodeId','requestId','identityHash','bootId','architecture','recipe','customers'}:fail()
    # Reuse the original ten-field schema for data validation only. This
    # synthesized expiry neither dispatches work nor renews the saved intent.
    request({**saved,'action':'status','prepareHash':state['prepareHash'],'expiresAt':int(time.time()*1000)+59000})
    if state['phase'] not in ['preparing','prepared','reboot-intent','customers-restored','rolled-back'] or not isinstance(state['customerBoot'],list) or len(state['customerBoot'])!=len(saved['customers']) or any(not isinstance(record,dict) or set(record)!={'name','guardHash'} or record['name']!=customer['name'] or not isinstance(record['guardHash'],str) or not re.fullmatch('[a-f0-9]{64}',record['guardHash']) for customer,record in zip(saved['customers'],state['customerBoot'])):fail()
    if type(state['runlevelBefore']) is not bool or type(state['bootMode']) is not int or state['bootMode'] not in [0o600,0o640,0o644,0o700] or any(not isinstance(state[key],str) or not re.fullmatch('[a-f0-9]{64}',state[key]) for key in ['beforeHash','afterHash','prepareHash']):fail()
    if (saved['recipe']==GRUB_RECIPE)!=('grubDefaults' in state):fail()
    defaults=state.get('grubDefaults')
    if 'grubDefaults' in state and (not isinstance(defaults,dict) or set(defaults)!={'beforeHash','afterHash','mode'} or type(defaults['mode']) is not int or defaults['mode'] not in [0o600,0o640,0o644] or any(not isinstance(defaults[key],str) or not re.fullmatch('[a-f0-9]{64}',defaults[key]) for key in ['beforeHash','afterHash'])):fail()
    expected=digest(json.dumps([saved,state['beforeHash'],state['afterHash'],state['runlevelBefore'],state['bootMode'],defaults],sort_keys=True).encode())
    if expected!=state['prepareHash']:fail()
    if 'preparationRetries' in state and (type(state['preparationRetries']) is not int or not 0<=state['preparationRetries']<=2):fail()
    if 'rolledBackAt' in state and (type(state['rolledBackAt']) is not int or state['rolledBackAt']<=0):fail()
    if state['phase']=='rolled-back' and 'rolledBackAt' not in state:fail()
    plan=state.get('dependencyPlan')
    if 'dependencyPlan' in state:
        if not isinstance(plan,dict) or set(plan)-{'worldBefore','worldAfter'} not in [{'packages','installed'},{'packages','installed','phase'}] or plan.get('phase','planned') not in ['planned','installed','verified'] or not isinstance(plan['packages'],list) or not 1<=len(plan['packages'])<=20 or any(not isinstance(p,str) or not re.fullmatch(r'[a-zA-Z0-9+_.-]+=[0-9][a-zA-Z0-9+_.~-]*',p) for p in plan['packages']) or not isinstance(plan['installed'],list) or not plan['installed'] or any(not isinstance(p,str) or not re.fullmatch(r'[a-zA-Z0-9+_.-]+-[0-9][a-zA-Z0-9+_.~-]*',p) for p in plan['installed']):fail()
        if len({p.split('=',1)[0] for p in plan['packages']})!=len(plan['packages']) or len(set(plan['installed']))!=len(plan['installed']):fail()
        if 'worldAfter' in plan and 'worldBefore' not in plan:fail()
        for key in ['worldBefore','worldAfter']:
            if key in plan and (not isinstance(plan[key],str) or len(plan[key].encode())>65536 or '\x00' in plan[key] or '\r' in plan[key]):fail()
    return state

def assert_apparmor_idle(value):
    path=ROOT/'maintenance.json'
    if not journal_present(path):return
    state=validate_saved_apparmor_journal(json.loads(read(path),object_pairs_hook=strict_journal))
    if any(state['identity'][key]!=value[key] for key in ['nodeId','identityHash','architecture']):fail('HARDENING_KERNEL_OTHER_JOURNAL_UNKNOWN')
    if state['phase'] not in ['customers-restored','rolled-back']:fail('HARDENING_KERNEL_OTHER_MAINTENANCE')

def execute(raw):
 value=request(raw);identity(value)
 if os.getuid()!=0:fail()
 ROOT.mkdir(mode=0o700,exist_ok=True);protected(ROOT,True)
 lock=ROOT/'maintenance.lock';fd=os.open(lock,os.O_CREAT|os.O_RDWR|os.O_NOFOLLOW,0o600)
 try:
  protected(lock)
  try:fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
  except BlockingIOError:fail('HARDENING_REMOTE_BUSY')
  # The packaged transport's pure reader decides absence with lstat.
  # Path.exists() may hide I/O/permission failures on newer Python.
  if callable(KERNEL_JOURNAL_GUARD):KERNEL_JOURNAL_GUARD(value)
  elif journal_present(ROOT/'kernel-maintenance.json'):fail('HARDENING_KERNEL_OTHER_JOURNAL_UNKNOWN')
  journal=ROOT/'maintenance.json';state=None
  if journal_present(journal):
   state=json.loads(read(journal),object_pairs_hook=strict_journal)
   validate_saved_apparmor_journal(state)
  expected={key:value[key] for key in ['nodeId','requestId','identityHash','bootId','architecture','recipe','customers']}
  if state is not None and state['identity']!=expected:fail()
  if value['action']=='status' and value['prepareHash']=='0'*64:
   # Full original identity above remains mandatory. Discovery must
   # never finish preparation or create a new maintenance journal.
   return receipt(value,state or {'prepareHash':'0'*64,'identity':expected,'phase':'absent'})
  def persist():identity(value);atomic(journal,json.dumps(state,separators=(',',':')).encode())
  def finish_preparation():
   # A lost reply may leave our exact before/after bytes. Under the
   # inherited lock, finish only this journal's deterministic change.
   if boot()!=value['bootId']:fail('HARDENING_IDENTITY_CHANGED')
   require_current_request(value)
   # Persisted preparation owns dependency installation too. Return
   # after that bounded transaction; boot/customer changes happen on
   # the next request, within the gateway's separate time budget.
   if value['recipe']==GRUB_RECIPE and ensure_grub_tools(fd,state,persist,lambda:require_current_request(value)):return
   environment(value);assert_customer_baseline(value['customers'],preparing=True);path=boot_path(value);current=read(path);before=read(boot_before(value))
   grub_defaults_check(state)
   if (digest(before)!=state['beforeHash'] or digest(prepare_boot_for(value,before))!=state['afterHash'] or
    digest(current) not in [state['beforeHash'],state['afterHash']] or path.stat().st_mode&0o777!=state['bootMode']):fail()
   enabled=runlevel_enabled()
   if state['runlevelBefore'] and not enabled:fail()
   require_current_request(value)
   if not enabled:
    command(['rc-update','add','apparmor','boot'])
    if not runlevel_enabled():fail('HARDENING_PREPARE_INCOMPLETE')
   for customer,saved in zip(value['customers'],state['customerBoot']):
    customer_boot_change(customer,saved,allowed=lambda:require_current_request(value))
   assert_customer_baseline(value['customers'],prepared=True)
   require_current_request(value)
   grub_defaults_check(state,write=True)
   # Customer/API and runlevel checks above can take time. Compare
   # fresh bytes and mode before replacing the original boot file.
   current=read(path)
   if digest(current) not in [state['beforeHash'],state['afterHash']] or path.stat().st_mode&0o777!=state['bootMode']:fail()
   require_current_request(value)
   if digest(current)==state['beforeHash']:atomic(path,prepare_boot_for(value,before),state['bootMode'])
   if digest(read(path))!=state['afterHash']:fail()
   if value['recipe']==GRUB_RECIPE:command(['grub-script-check',str(path)])
   state['phase']='prepared';persist()
  if value['action']=='prepare':
   if state:
    if value['prepareHash'] not in [None,'0'*64,state['prepareHash']]:fail()
    if state.get('phase') not in ['prepared','preparing','reboot-intent','customers-restored','rolled-back']:fail()
    if state['phase']=='rolled-back':
     # A fresh controller retry may reuse only this exact
     # pre-reboot baseline. Never overwrite a newer boot,
     # customer, runlevel, file mode or administrator edit.
     if boot()!=value['bootId']:fail('HARDENING_IDENTITY_CHANGED')
     if type(state.get('rolledBackAt')) is not int or time.time()*1000<state['rolledBackAt']+120000:fail('HARDENING_REMOTE_BUSY')
     retries=state.get('preparationRetries',0)
     if type(retries) is not int or retries<0 or retries>=2:fail('HARDENING_RETRY_EXHAUSTED')
     assert_customer_baseline(value['customers'])
     if digest(read(boot_path(value)))!=state['beforeHash'] or boot_path(value).stat().st_mode&0o777!=state['bootMode'] or runlevel_enabled()!=state['runlevelBefore']:fail()
     grub_defaults_check(state)
     if value['recipe']==GRUB_RECIPE and digest(read(Path('/etc/default/grub')))!=state['grubDefaults']['beforeHash']:fail()
     for customer,saved in zip(value['customers'],state['customerBoot']):
      remote,_=guest_read(customer)
      if guest_guard(remote)!=saved['guardHash']:fail('HARDENING_IDENTITY_CHANGED')
     state['preparationRetries']=retries+1;state['phase']='preparing';persist()
    if state['phase']=='preparing':
     finish_preparation()
    return receipt(value,state)
   if boot()!=value['bootId']:fail('HARDENING_IDENTITY_CHANGED')
   assert_customer_baseline(value['customers'])
   path=boot_path(value);before=read(path);after=prepare_boot_for(value,before)
   defaults=grub_defaults_state(value)
   if value['recipe']!=GRUB_RECIPE:environment(value)
   require_current_request(value)
   # Save the original file before any modification. A changed file
   # between inspection and writing cannot be overwritten.
   backup=boot_before(value);atomic(backup,before)
   before_hash=digest(before);after_hash=digest(after);runlevel_before=runlevel_enabled();mode=path.stat().st_mode&0o777
   # Alpine grub-mkconfig also emits root-only executable (0700)
   # configuration files. Preserve it; never grant group/world write.
   if mode not in [0o600,0o640,0o644,0o700]:fail()
   state={'version':1,'identity':expected,'phase':'preparing','beforeHash':before_hash,'afterHash':after_hash,
    'customerBoot':customer_boot_records(value['customers']),
    **({'grubDefaults':defaults} if defaults is not None else {}),
    'runlevelBefore':runlevel_before,'bootMode':mode,
    'prepareHash':digest(json.dumps([expected,before_hash,after_hash,runlevel_before,mode,defaults],sort_keys=True).encode())}
   persist()
   finish_preparation();return receipt(value,state)
  if not state or value['prepareHash']!=state.get('prepareHash'):fail()
  if value['action']=='status':return receipt(value,state)
  if value['action']=='restore-customers':
   if state['phase'] not in ['reboot-intent','customers-restored'] or boot()==value['bootId']:fail()
   if not value['customers']:empty_remote()
   for customer,saved in zip(value['customers'],state['customerBoot']):customer_boot_change(customer,saved,restore=True)
   state['phase']='customers-restored';persist();return receipt(value,state)
  if value['action']=='rollback':
   if state['phase']=='rolled-back':return receipt(value,state)
   if state['phase'] not in ['prepared','preparing'] or boot()!=value['bootId']:fail()
   path=boot_path(value);grub_defaults_check(state)
   if digest(read(path)) not in [state['beforeHash'],state['afterHash']]:fail()
   before=read(boot_before(value))
   if digest(before)!=state['beforeHash']:fail()
   if path.stat().st_mode&0o777!=state['bootMode']:fail()
   enabled=runlevel_enabled()
   if state['runlevelBefore'] and not enabled:fail()
   if not state['runlevelBefore'] and enabled:
    command(['rc-update','del','apparmor','boot'])
    if runlevel_enabled():fail('HARDENING_PREPARE_INCOMPLETE')
   for customer,saved in zip(value['customers'],state['customerBoot']):customer_boot_change(customer,saved,restore=True)
   grub_defaults_check(state,write=True,restore=True)
   # Runlevel/customer recovery can wait on external processes. Do
   # not replace an administrator edit made during that interval.
   if digest(read(path)) not in [state['beforeHash'],state['afterHash']] or path.stat().st_mode&0o777!=state['bootMode']:fail()
   atomic(path,before,state['bootMode']);state['phase']='rolled-back';state['rolledBackAt']=int(time.time()*1000);persist();return receipt(value,state)
  if state['phase'] in ['reboot-intent','customers-restored'] or boot()!=value['bootId']:return receipt(value,state)
  if state['phase']!='prepared' or digest(read(boot_path(value)))!=state['afterHash'] or not runlevel_enabled():fail()
  grub_defaults_check(state)
  if value['recipe']==GRUB_RECIPE and digest(read(Path('/etc/default/grub')))!=state['grubDefaults']['afterHash']:fail()
  if time.time()*1000>=value['expiresAt']:fail('HARDENING_REQUEST_EXPIRED')
  identity(value);assert_customer_baseline(value['customers'],prepared=True)
  if time.time()*1000>=value['expiresAt']:fail('HARDENING_REQUEST_EXPIRED')
  # fsync the single intent before launching the fixed reboot. A lost
  # response, old DB or expired lease cannot enter this branch again.
  state['phase']='reboot-intent';persist()
  subprocess.Popen(['/sbin/reboot'],stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,pass_fds=(fd,))
  return receipt(value,state)
 finally:os.close(fd)
def kernel_prefix_cache(kernel, path):
 kernel['protected'](path, directory=True, private=True)
 files = sorted(path.iterdir())
 if not 2 <= len(files) <= 32:
  kernel['fail']('HARDENING_KERNEL_CACHE_UNKNOWN')
 total = 0
 for entry in files:
  if not re.fullmatch('APKINDEX\\.[a-f0-9]+\\.tar\\.gz|linux-(?:virt|lts)-[0-9][a-zA-Z0-9+_.~-]*\\.apk', entry.name):
   kernel['fail']('HARDENING_KERNEL_CACHE_UNKNOWN')
  total += kernel['protected'](entry, private=True, limit=256 * 1024 * 1024).st_size
  if total > kernel['MAX_TREE_BYTES']:
   kernel['fail']('HARDENING_KERNEL_CACHE_UNKNOWN')
 return {entry.name: kernel['file_proof'](entry, private=True, limit=256 * 1024 * 1024) for entry in files}

def kernel_prefix_record(kernel, path):
 if not journal_present(path):
  return None
 row = kernel['exact_object'](kernel['strict_json'](kernel['read'](path, private=True, limit=65536)), {'version', 'binding', 'sourceRequestId', 'sourceExpiresAt', 'createdAt', 'expiresAt', 'branch', 'flavor', 'candidateVersion', 'nativeName', 'contextHash', 'packagesHash', 'baselineHash', 'repositoriesSha256', 'cache'})
 binding = kernel['exact_object'](row['binding'], {'nodeId', 'identityHash', 'bootId', 'recipe', 'architecture'})
 if type(row['version']) is not int or row['version'] != 1 or any((not isinstance(binding[key], str) or not kernel['UUID'].fullmatch(binding[key]) for key in ('nodeId', 'bootId'))) or (not isinstance(binding['identityHash'], str)) or (not kernel['HASH'].fullmatch(binding['identityHash'])) or (binding['recipe'] != kernel['RECIPE']) or (not isinstance(binding['architecture'], str)) or (binding['architecture'] not in {'x86_64', 'aarch64'}) or (not isinstance(row['sourceRequestId'], str)) or (not kernel['UUID'].fullmatch(row['sourceRequestId'])) or any((type(row[key]) is not int for key in ('createdAt', 'expiresAt', 'sourceExpiresAt'))) or (not 0 < row['createdAt'] < row['sourceExpiresAt'] <= row['createdAt'] + 60000) or (row['expiresAt'] != row['createdAt'] + 300000):
  kernel['fail']('HARDENING_KERNEL_CACHE_CHANGED')
 if not isinstance(row['branch'], str) or row['branch'] not in {'3.22', '3.23', '3.24'} or (not isinstance(row['flavor'], str)) or (row['flavor'] not in {'linux-virt', 'linux-lts'}) or (not isinstance(row['candidateVersion'], str)) or (not kernel['VERSION'].fullmatch(row['candidateVersion'])) or any((not isinstance(row[key], str) or not kernel['HASH'].fullmatch(row[key]) for key in ('contextHash', 'packagesHash', 'baselineHash', 'repositoriesSha256'))) or (not isinstance(row['nativeName'], str)) or (not re.fullmatch(re.escape(row['flavor'] + '-' + row['candidateVersion']) + '\\.[a-f0-9]{8}\\.apk', row['nativeName'])) or (type(row['cache']) is not dict) or (not 2 <= len(row['cache']) <= 32):
  kernel['fail']('HARDENING_KERNEL_CACHE_CHANGED')
 total = 0
 for name, proof in row['cache'].items():
  if not re.fullmatch('APKINDEX\\.[a-f0-9]+\\.tar\\.gz|linux-(?:virt|lts)-[0-9][a-zA-Z0-9+_.~-]*\\.apk', name):
   kernel['fail']('HARDENING_KERNEL_CACHE_UNKNOWN')
  kernel['valid_proof'](proof)
  if (proof['mode'], proof['uid'], proof['gid']) != (384, 0, 0) or proof['size'] > 256 * 1024 * 1024:
   kernel['fail']('HARDENING_KERNEL_CACHE_CHANGED')
  total += proof['size']
 canonical = row['flavor'] + '-' + row['candidateVersion'] + '.apk'
 indices = [name for name in row['cache'] if name.endswith('.tar.gz')]
 if not 1 <= len(indices) <= 8 or total > kernel['MAX_TREE_BYTES'] or canonical not in row['cache'] or (row['nativeName'] not in row['cache']) or (row['cache'][canonical] != row['cache'][row['nativeName']]):
  kernel['fail']('HARDENING_KERNEL_CACHE_CHANGED')
 now = time.time() * 1000
 if not row['createdAt'] <= now < 2 ** 53:
  kernel['fail']('HARDENING_KERNEL_CACHE_CHANGED')
 return None if now >= row['expiresAt'] else row

def kernel_prefix_baseline_file(kernel, raw):
 if type(raw) is not bytes or len(raw) > kernel['MAX_JOURNAL_BYTES']:
  kernel['fail']('HARDENING_KERNEL_CACHE_UNKNOWN')
 digest = kernel['digest'](raw)
 path = kernel['ROOT'] / ('kernel-source-baseline-' + digest + '.json')
 if journal_present(path):
  if kernel['read'](path, private=True, limit=kernel['MAX_JOURNAL_BYTES']) != raw:
   kernel['fail']('HARDENING_KERNEL_CACHE_CHANGED')
 else:
  kernel['atomic'](path, raw)
 return digest

def kernel_fetch_args(kernel, args, branch, candidate, policy, value):
 if type(args) is not list or not 8 <= len(args) <= 32 or any(type(arg) is not str for arg in args) or args.count('--repositories-file') != 1 or '--repository' in args or args[-4:-2] != ['fetch', '--output']:
  kernel['fail']('HARDENING_KERNEL_PACKAGE_SOURCE_UNKNOWN')
 flavor = args[-1]
 if flavor not in ('linux-virt', 'linux-lts') or type(branch) is not str or not re.fullmatch(r'3\.[0-9]{2}', branch) or type(candidate) is not str or not kernel['VERSION'].fullmatch(candidate):
  kernel['fail']('HARDENING_KERNEL_PACKAGE_SOURCE_UNKNOWN')
 kernel['current_request'](value)
 repositories = kernel['official_repositories'](branch)
 at = args.index('--repositories-file') + 1
 if kernel['read'](Path(args[at]), private=True, limit=512) != repositories or kernel['signed_policy_candidate'](policy, flavor, branch, value['architecture'], candidate) != candidate:
  kernel['fail']('HARDENING_KERNEL_PACKAGE_SOURCE_UNKNOWN')
 main = repositories.decode().splitlines()[0]
 origins = {main, main + '/' + value['architecture'], main + '/' + value['architecture'] + '/APKINDEX.tar.gz'}
 selected, main_present = None, False
 for line in policy.decode().splitlines()[1:]:
  version = re.fullmatch(r'  ([0-9.]+-r[0-9]+):', line)
  if version:
   selected = version[1]
  elif selected == candidate and line.startswith('    ') and line[4:] in origins:
   main_present = True
 result = list(args)
 if main_present:
  result[at] = '/dev/null'
  result[-4:-4] = ['--repository', main]
 return result

def kernel_prefix_bind(kernel):
 # Reuse authenticated data at the initial read of a new inspect or a
 # prepare carrying the required plan hash. All write gates stay original.
 # The original full boot baseline is still read at its final comparison.
 import sys, types
 original = kernel['boot_baseline']
 source = kernel['source_transaction']
 if type(original) is not types.FunctionType or original.__globals__ is not kernel or type(source) is not types.FunctionType or source.__globals__ is not kernel:
  kernel['fail']('HARDENING_KERNEL_CACHE_CHANGED')
 def baseline(flavor, running):
  frame = sys._getframe(1)
  value, before, branch = frame.f_locals.get('value'), frame.f_locals.get('before'), frame.f_locals.get('branch')
  if (frame.f_code is not source.__code__ or frame.f_globals is not kernel or 'baseline' in frame.f_locals
    or type(value) is not dict or (value.get('action') != 'inspect' and
     (value.get('action') != 'prepare' or type(value.get('expectedPlanHash')) is not str or
                     not kernel['HASH'].fullmatch(value['expectedPlanHash']))) or type(before) is not dict
    or branch not in ('3.22', '3.23', '3.24') or before.get(flavor) is None
    or running != kernel['version_release'](before[flavor], flavor)):
   return original(flavor, running)
  path = kernel['ROOT'] / ('kernel-source-prefix-' + branch + '-' + flavor + '-' + value['architecture'] + '.json')
  prefix = kernel_prefix_record(kernel, path)
  binding = {key: value[key] for key in ('nodeId', 'identityHash', 'bootId', 'recipe', 'architecture')}
  if prefix is None or prefix['binding'] != binding or prefix['sourceRequestId'] == value['requestId']:
   return original(flavor, running)
  saved = kernel['ROOT'] / ('kernel-source-baseline-' + prefix['baselineHash'] + '.json')
  if not journal_present(saved):
   return original(flavor, running)
  raw = kernel['read'](saved, private=True, limit=kernel['MAX_JOURNAL_BYTES'])
  if kernel['digest'](raw) != prefix['baselineHash']:
   kernel['fail']('HARDENING_KERNEL_CACHE_CHANGED')
  kernel['current_request'](value)
  return kernel['strict_json'](raw)
 kernel['boot_baseline'] = baseline
 kernel['SOURCE_PLANNER'] = lambda *args: kernel_prefix_sources(kernel, *args)
 kernel['FETCH'] = lambda args, branch, candidate, policy, value: kernel_fetch_args(kernel, args, branch, candidate, policy, value)
 kernel_payload_cache_bind(kernel)
 kernel_manifest_bind(kernel)
 kernel_restore_bind(kernel)
 kernel_copy_bind(kernel)

def kernel_payload_cache_bind(kernel):
 """Cache data after full APK checks."""
 import hmac, marshal, sys, types
 original = kernel['kernel_payload']
 if type(original) is not types.FunctionType or original.__globals__ is not kernel:
  kernel['fail']('HARDENING_KERNEL_CACHE_CHANGED')
 code = kernel['digest'](marshal.dumps((kernel_payload_cache_bind.__code__, tuple((name, fn.__code__) for name, fn in sorted(kernel.items())
  if type(fn) is types.FunctionType and fn.__globals__ is kernel))))
 def payload(path, flavor, version):
  if kernel.get('LOCK_FD') is None:
   return original(path, flavor, version)
  proof = kernel['file_proof'](path, private=True, limit=256*1024*1024)
  context = {'version': 1, 'parser': code, 'pythonVersion': sys.version, 'flavor': flavor, 'packageVersion': version,
   'architecture': kernel['os'].uname().machine, 'archive': proof,
   'maxBytes': kernel['MAX_TREE_BYTES'], 'maxFiles': kernel['MAX_TREE_FILES']}
  memo = kernel['ROOT'] / ('kernel-payload-data-' + kernel['digest'](kernel['encoded'](context)) + '.json')
  key_path = kernel['ROOT'] / 'kernel-payload-data.key'
  present = kernel['journal_present'](memo)
  if present:
   if not kernel['journal_present'](key_path): kernel['fail']('HARDENING_KERNEL_CACHE_CHANGED')
   row = kernel['exact_object'](kernel['strict_json'](kernel['read'](memo, private=True, limit=kernel['MAX_JOURNAL_BYTES'])), {'context','payload','mac'})
  else:
   parsed = original(path, flavor, version)
   if kernel['file_proof'](path, private=True) != proof: kernel['fail']('HARDENING_KERNEL_CACHE_CHANGED')
   row = {'context': context, 'payload': parsed}
   if len(kernel['encoded']({**row, 'mac': '0'*64})) > kernel['MAX_JOURNAL_BYTES']: return parsed
   if not kernel['journal_present'](key_path):
    if any(kernel['ROOT'].glob('kernel-payload-data-*.json')): kernel['fail']('HARDENING_KERNEL_CACHE_CHANGED')
    kernel['atomic'](key_path, kernel['os'].urandom(32))
  key = kernel['read'](key_path, private=True, limit=32)
  if len(key) != 32: kernel['fail']('HARDENING_KERNEL_CACHE_CHANGED')
  content = {'context': row['context'], 'payload': row['payload']}
  mac = hmac.new(key, kernel['encoded'](content), hashlib.sha256).hexdigest()
  if present:
   if row['context'] != context or type(row['payload']) is not dict or type(row['mac']) is not str or not hmac.compare_digest(row['mac'], mac):
    kernel['fail']('HARDENING_KERNEL_CACHE_CHANGED')
   if kernel['file_proof'](path, private=True) != proof: kernel['fail']('HARDENING_KERNEL_CACHE_CHANGED')
  else:
   kernel['atomic'](memo, kernel['encoded']({**content, 'mac': mac}))
  return row['payload']
 kernel['kernel_payload'] = payload

def kernel_prefix_sources(kernel, value, directory, branch, flavor, before, base, context, baseline, repositories, receipts):
 kernel['current_request'](value)
 shared = kernel['ROOT'] / ('kernel-planning-cache-' + branch + '-' + flavor + '-' + value['architecture'])
 path = kernel['ROOT'] / ('kernel-source-prefix-' + branch + '-' + flavor + '-' + value['architecture'] + '.json')
 binding = {key: value[key] for key in ('nodeId', 'identityHash', 'bootId', 'recipe', 'architecture')}
 baseline_raw = kernel['encoded'](baseline)
 hashes = {'contextHash': kernel['digest'](kernel['encoded'](context)), 'packagesHash': kernel['digest'](kernel['encoded'](before)), 'baselineHash': kernel['digest'](baseline_raw), 'repositoriesSha256': kernel['digest'](repositories)}
 prefix = kernel_prefix_record(kernel, path)
 if prefix is not None and prefix['binding'] == binding:
  if prefix['branch'] != branch or prefix['flavor'] != flavor or any((prefix[key] != expected for key, expected in hashes.items())) or (prefix['sourceRequestId'] == value['requestId']):
   kernel['fail']('HARDENING_KERNEL_SOURCE_CHANGED')
  candidate = prefix['candidateVersion']
  if not kernel['same_series'](before[flavor], candidate) or tuple(map(int, kernel['VERSION'].fullmatch(candidate).groups())) <= tuple(map(int, kernel['VERSION'].fullmatch(before[flavor]).groups())):
   kernel['fail']('HARDENING_KERNEL_PACKAGE_PLAN_CHANGED')
  if kernel_prefix_cache(kernel, shared) != prefix['cache']:
   kernel['fail']('HARDENING_KERNEL_CACHE_CHANGED')
  canonical = flavor + '-' + candidate + '.apk'
  selected = sorted({canonical, prefix['nativeName']} | {name for name in prefix['cache'] if name.endswith('.tar.gz')})
  for name in selected:
   kernel['copy_checked'](shared / name, directory / 'cache' / name, prefix['cache'][name], receipts=receipts)
  if kernel_prefix_cache(kernel, shared) != prefix['cache']:
   kernel['fail']('HARDENING_KERNEL_CACHE_CHANGED')
  kernel['current_request'](value)
  return candidate
 if value['action'] != 'inspect':
  return kernel['signed_planning_cache'](value, directory, branch, flavor, before, base, verify_payload=False, receipts=receipts)
 prepared = kernel['signed_planning_cache'](value, directory, branch, flavor, before, base, verify_payload=False, receipts=receipts, source_only=True)
 if prepared is None:
  return None
 if type(prepared) is not tuple or len(prepared) != 4:
  kernel['fail']('HARDENING_KERNEL_PACKAGE_PLAN_CHANGED')
 candidate, native_name, size, wanted = prepared
 cached = kernel_prefix_cache(kernel, shared)
 if not isinstance(candidate, str) or not kernel['VERSION'].fullmatch(candidate) or (not isinstance(native_name, str)) or (type(size) is not int) or (type(wanted) is not dict):
  kernel['fail']('HARDENING_KERNEL_PACKAGE_PLAN_CHANGED')
 canonical = flavor + '-' + candidate + '.apk'
 selected = {canonical, native_name} | {name for name in cached if name.endswith('.tar.gz')}
 if set(wanted) != selected or any((cached.get(name) != proof for name, proof in wanted.items())) or canonical not in cached or (native_name not in cached) or (cached[canonical] != cached[native_name]) or (cached[canonical]['size'] != size):
  kernel['fail']('HARDENING_KERNEL_CACHE_CHANGED')
 if kernel['installed_packages'](value) != before or kernel['package_context']() != context:
  kernel['fail']('HARDENING_KERNEL_SOURCE_CHANGED')
 kernel['current_request'](value)
 created = int(time.time() * 1000)
 row = {'version': 1, 'binding': binding, 'sourceRequestId': value['requestId'], 'sourceExpiresAt': value['expiresAt'], 'createdAt': created, 'expiresAt': created + 300000, 'branch': branch, 'flavor': flavor, 'candidateVersion': candidate, 'nativeName': native_name, **hashes, 'cache': cached}
 payload = kernel['encoded'](row)
 if len(payload) > 65536:
  kernel['fail']('HARDENING_KERNEL_CACHE_UNKNOWN')
 kernel_prefix_baseline_file(kernel, baseline_raw)
 kernel['current_request'](value)
 kernel['atomic'](path, payload)
 kernel['current_request'](value)
 kernel['fail']('HARDENING_KERNEL_SOURCE_PREPARED')

def kernel_manifest_bind(kernel):
 import types
 original=kernel['module_manifest']
 if type(original)is not types.FunctionType or original.__globals__ is not kernel:return
 def manifest(path,require_modules=True,flavor=None):
  if kernel['sys'].platform!='linux':return original(path,require_modules,flavor)
  import resource
  if resource.getrlimit(resource.RLIMIT_NOFILE)[0]<512:return original(path,require_modules,flavor)
  value=kernel_fd_manifest(kernel,path,require_modules,flavor)
  return original(path,require_modules,flavor)if value is None else value
 kernel['module_manifest']=manifest

def kernel_fd_manifest(kernel,path,require_modules=True,flavor=None):
 """Bound read-only tree."""
 from contextlib import ExitStack
 api=kernel['os'];kind=kernel['stat'];path=kernel['Path'](path)
 def facts(row):return(row.st_dev,row.st_ino,row.st_mode,row.st_uid,row.st_gid,row.st_nlink,row.st_size,row.st_mtime_ns,row.st_ctime_ns)
 def refuse():kernel['fail']('HARDENING_KERNEL_SOURCE_CHANGED')
 def untrusted():kernel['fail']('HARDENING_KERNEL_UNTRUSTED_PATH')
 def directory(row):
  if not kind.S_ISDIR(row.st_mode)or row.st_uid!=0 or row.st_mode&0o022:untrusted()
 before=kernel['protected'](path,directory=True);result={};total=0
 with ExitStack()as holds:
  root=api.open(path,api.O_RDONLY|api.O_DIRECTORY|api.O_NOFOLLOW);holds.callback(api.close,root)
  if facts(api.fstat(root))!=facts(before):refuse()
  dirs=[(None,str(path),root,before)];pending=[('',root)]
  while pending:
   prefix,parent=pending.pop();children=[]
   with api.scandir(parent)as entries:
    for entry in entries:
     children.append(entry.name)
     if len(result)+len(children)>kernel['MAX_TREE_FILES']:kernel['fail']('HARDENING_KERNEL_DISK_LOW')
   for leaf in sorted(children):
    name=prefix+'/'+leaf if prefix else leaf;info=api.stat(leaf,dir_fd=parent,follow_symlinks=False)
    if kind.S_ISDIR(info.st_mode):
     if len(dirs)==256:return None
     directory(info);fd=api.open(leaf,api.O_RDONLY|api.O_DIRECTORY|api.O_NOFOLLOW,dir_fd=parent);holds.callback(api.close,fd)
     if facts(api.fstat(fd))!=facts(info):refuse()
     dirs.append((parent,leaf,fd,info));pending.append((name,fd));result[name]={'directory':True,'mode':kind.S_IMODE(info.st_mode)};continue
    if kind.S_ISLNK(info.st_mode):
     if prefix or leaf!='vmlinuz':untrusted()
     proof=kernel['module_alias_proof'](path/leaf,flavor)
    else:
     if not kind.S_ISREG(info.st_mode)or info.st_uid!=0 or info.st_mode&0o022 or info.st_nlink!=1 or info.st_size>64*1024*1024:untrusted()
     proof=kernel_fd_file(kernel,parent,leaf,info)
    result[name]=proof;total+=proof['size']
    if total>kernel['MAX_TREE_BYTES']or len(result)>kernel['MAX_TREE_FILES']:kernel['fail']('HARDENING_KERNEL_DISK_LOW')
  for parent,leaf,fd,info in dirs:
   named=path.lstat()if parent is None else api.stat(leaf,dir_fd=parent,follow_symlinks=False)
   directory(named)
   if facts(named)!=facts(info)or facts(api.fstat(fd))!=facts(info):refuse()
  if facts(kernel['protected'](path,directory=True))!=facts(before):refuse()
 if require_modules and(not result or not any(name.endswith(('.ko','.ko.gz','.ko.xz','.ko.zst'))for name in result)):kernel['fail']('HARDENING_KERNEL_MODULES_UNKNOWN')
 return result

def kernel_restore_bind(k):
 f=k['restore_module_tree'];mm=k['module_manifest']
 if type(f)is not type(kernel_restore_bind)or f.__globals__ is not k:return
 def restored(s):
  p=k['Path']('/lib/modules')/s['plan']['runningRelease'];m=s['transaction']['baseline']['modules'];fl=s['plan']['flavor']
  if p.exists()and k['stat'].S_IMODE(k['protected'](p,directory=True).st_mode)==0o755 and mm(k['run_directory'](s)/'old-modules',flavor=fl)==m and mm(p,require_modules=False,flavor=fl)==m:
   k['sync_directory'](p);return
  return f(s)
 k['restore_module_tree']=restored

def kernel_copy_bind(k):
 f=k['copy_modules'];p=k['file_proof'];m=k['module_manifest']
 if type(f)is not type(kernel_copy_bind)or f.__globals__ is not k:return
 def copied(*args,**kwargs):
  if k['sys'].platform!='linux':return f(*args,**kwargs)
  import resource
  if resource.getrlimit(resource.RLIMIT_NOFILE)[0]<512:return f(*args,**kwargs)
  proof,close=kernel_copy_file_reader(k,p);scanning=[False]
  def reader(*a,**kw):return p(*a,**kw)if scanning[0]else proof(*a,**kw)
  def manifest(*a,**kw):
   close();scanning[0]=True
   try:return m(*a,**kw)
   finally:scanning[0]=False
  k['file_proof']=reader;k['module_manifest']=manifest
  try:return f(*args,**kwargs)
  finally:k['file_proof']=p;k['module_manifest']=m;close()
 k['copy_modules']=copied


def kernel_copy_file_reader(k,original):
 o=k['os'];s=k['stat'];c={}
 def h(r):return(r.st_dev,r.st_ino,r.st_mode,r.st_uid,r.st_gid,r.st_nlink,r.st_size,r.st_mtime_ns,r.st_ctime_ns)
 def x():k['fail']('HARDENING_KERNEL_SOURCE_CHANGED')
 def t(r):
  if not s.S_ISDIR(r.st_mode)or r.st_uid!=0 or r.st_mode&0o022:k['fail']('HARDENING_KERNEL_UNTRUSTED_PATH')
 def close():
  for fd,chain in c.values():o.close(fd)
  c.clear()
 def directory(path):
  if path in c:return c[path]
  held=None if path.parent==path else directory(path.parent)
  if path.parent!=path and held is None:return None
  if len(c)==256:return None
  parent=None if held is None else held[0]
  i=path.lstat()if parent is None else o.stat(path.name,dir_fd=parent,follow_symlinks=False);t(i)
  fd=o.open(path if parent is None else path.name,o.O_RDONLY|o.O_DIRECTORY|o.O_NOFOLLOW,**({}if parent is None else{'dir_fd':parent}))
  chain=(()if held is None else held[1])+((path,parent,fd),)
  c[path]=(fd,chain)
  if h(o.fstat(fd))!=h(i):x()
  return c[path]
 def proof(path,private=False,limit=k['MAX_TREE_BYTES']):
  path=k['Path'](path)
  if not path.is_absolute()or'..'in path.parts:return original(path,private,limit)
  held=directory(path.parent)
  if held is None:return original(path,private,limit)
  parent,chain=held;v=[];leaf=path
  # Only paths and FDs are cached. Refresh every before/after directory fact.
  for path,a,df in chain:
   i=path.lstat()if a is None else o.stat(path.name,dir_fd=a,follow_symlinks=False);t(i)
   if h(o.fstat(df))!=h(i):x()
   v.append((path,a,df,i))
  i=o.stat(leaf.name,dir_fd=parent,follow_symlinks=False)
  result=kernel_fd_file(k,parent,leaf.name,i,private,limit)
  for path,a,df,row in v:
   named=path.lstat()if a is None else o.stat(path.name,dir_fd=a,follow_symlinks=False);t(named)
   if h(named)!=h(row)or h(o.fstat(df))!=h(row):x()
  return result
 return proof,close


def kernel_fd_file(k,parent,name,info,private=False,limit=64*1024*1024):
 o=k['os'];s=k['stat']
 def facts(r):return(r.st_dev,r.st_ino,r.st_mode,r.st_uid,r.st_gid,r.st_nlink,r.st_size,r.st_mtime_ns,r.st_ctime_ns)
 def changed():k['fail']('HARDENING_KERNEL_SOURCE_CHANGED')
 if not s.S_ISREG(info.st_mode)or info.st_uid!=0 or info.st_mode&0o022 or info.st_nlink!=1 or info.st_size>limit or private and info.st_mode&0o077:
  k['fail']('HARDENING_KERNEL_UNTRUSTED_PATH')
 fd=o.open(name,o.O_RDONLY|o.O_NOFOLLOW,dir_fd=parent)
 try:
  if facts(o.fstat(fd))!=facts(info):changed()
  digest=k['hashlib'].sha256();count=0
  while True:
   block=o.read(fd,1024*1024)
   if not block:break
   count+=len(block)
   if count>info.st_size:changed()
   digest.update(block)
  if count!=info.st_size or facts(o.fstat(fd))!=facts(info)or facts(o.stat(name,dir_fd=parent,follow_symlinks=False))!=facts(info):changed()
  return{'sha256':digest.hexdigest(),'size':info.st_size,'mode':s.S_IMODE(info.st_mode),'uid':info.st_uid,'gid':info.st_gid}
 finally:o.close(fd)


def main():
    data=sys.stdin.buffer.read(8193)
    if len(data)>8192:fail()
    try:print(json.dumps(execute(json.loads(data))))
    except Exception as error:
        code=str(error)
        print(json.dumps({'error':code if re.fullmatch('HARDENING_[A-Z_]{1,90}',code) else 'HARDENING_PREPARE_FAILED'}));raise SystemExit(1)
if __name__=='__main__':main()
