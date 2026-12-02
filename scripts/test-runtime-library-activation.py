"""Opt-in native service activation on a disposable GitHub runner."""
import fcntl,hashlib,importlib.util,json,os,pathlib,pwd,re,shutil,stat,subprocess,tempfile,time,traceback,sys

_DIAGNOSTIC_MODULE_CODE=sys._getframe().f_code

if os.environ.get('GITHUB_ACTIONS')!='true'or os.environ.get('RUNNER_ENVIRONMENT')!='github-hosted'or os.geteuid()!=0:
    raise SystemExit('DISPOSABLE_GITHUB_ROOT_RUNTIME_REQUIRED')

source=pathlib.Path('/usr/local/libexec/incudal/system-security-inventory.py')
expected=pathlib.Path(__file__).with_name('system-security-inventory.py')
assert hashlib.sha256(source.read_bytes()).digest()==hashlib.sha256(expected.read_bytes()).digest()
spec=importlib.util.spec_from_file_location('native_runtime_activation',source)
module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module)
root=pathlib.Path(tempfile.mkdtemp(prefix='incudal-runtime-library-native-'));root.chmod(0o700)
shared_database='incudal_runtime_library_native_test'
lock=None;shared_created=False;restore_timer=False
result={'success':False,'sameLibraryBytes':True,'actualManagedServices':True}
current_phase='prepare'

adapter_spec=importlib.util.spec_from_file_location('e03_automatic_adapter',
    pathlib.Path(__file__).with_name('test-runtime-automatic-adapter.py'))
adapter_module=importlib.util.module_from_spec(adapter_spec);adapter_spec.loader.exec_module(adapter_module)
automatic=None

def reacquire_platform_operation_lock(deadline):
    # Another legitimate maintenance lane can claim the lock after the
    # oneshot exits. Await its natural release within this same phase budget.
    fd=module.open_platform_operation_lock()
    try:
        while True:
            try:fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB);return fd
            except BlockingIOError:
                if time.monotonic()>=deadline:raise
                time.sleep(.1)
    except BaseException:
        os.close(fd);raise

def automatic_round(phase,natural=False,due=False,expected_exit=0):
    global lock,current_phase
    current_phase=phase
    assert automatic is not None and lock is not None
    if due:automatic.set_due()
    deadline=time.monotonic()+15*60
    os.close(lock);lock=None
    primary=None
    try:return automatic.run(phase,natural=natural,expected_exit=expected_exit,deadline=deadline)
    except BaseException as error:primary=error;raise
    finally:
        try:lock=reacquire_platform_operation_lock(deadline)
        except BaseException:
            if primary is None:raise
            emit_control_failure(sys.exc_info()[1],phase)

def rewrite_own_receipt(path,raw):
    assert path.parent.parent==pathlib.Path('/var/lib/incudal-system-security')
    assert re.fullmatch('runtime-backup-[a-f0-9]{32}',path.parent.name)and path.name=='completed.json'
    before=path.lstat();assert stat.S_ISREG(before.st_mode)and before.st_uid==0 and before.st_nlink==1 and not before.st_mode&0o077
    fd=os.open(path,os.O_WRONLY|os.O_NOFOLLOW|os.O_CLOEXEC)
    try:
        opened=os.fstat(fd);assert os.path.samestat(before,opened)
        with os.fdopen(fd,'wb',closefd=False)as output:
            output.write(raw);output.flush();os.ftruncate(fd,len(raw));os.fsync(fd)
        assert os.path.samestat(before,os.fstat(fd))and os.path.samestat(before,path.lstat())
    finally:os.close(fd)

def pg(sql,database='incudal'):
    return module.command(['runuser','-u','postgres','--','psql','-X','-At','-v','ON_ERROR_STOP=1','-d',database,'-c',sql],30)
def protected_configuration():
    files=['/opt/incudal/.env',*['/var/lib/incudal-gateway-controller/'+name for name in ['identity.json','enrollment.json','signing.pem']]]
    value={name:module.protected_hash(name)for name in files}
    # The application's signed financial baseline deliberately belongs to its
    # service account. Attest that exact owner, retaining the private mode.
    finance=pathlib.Path('/var/lib/incudal-finance/baseline.json')
    value[str(finance)]=module.protected_hash(finance,(pwd.getpwnam('incudal').pw_uid,),private=True)
    return value
def same_backend(before,after):
    assert all(before[key]==after[key]for key in ['app','environmentHash','codeHash','unitHashes','serviceHash'])
def verify_receipt(value,packages):
    backup=pathlib.Path('/var/lib/incudal-system-security')/value['backendActivation']['backup']
    receipt=json.loads((backup/'completed.json').read_text())
    assert receipt['phase']=='activated'and receipt['activationOnly']is True and receipt['drainConfirmed']is True
    assert receipt['packages']==[]and receipt['baselinePackages']==receipt['expectedPackages']==packages
    for name in ['database.dump','database-after-drain.dump']:
        path=backup/name;metadata=path.lstat()
        assert stat.S_ISREG(metadata.st_mode)and metadata.st_uid==0 and metadata.st_nlink==1 and not metadata.st_mode&0o077
        with path.open('rb')as stream:assert stream.read(5)==b'PGDMP'
    return receipt
def library_for(backend,database):
    def mapped(pid):
        paths=set()
        for line in pathlib.Path('/proc',str(pid),'maps').read_text().splitlines():
            fields=line.split(maxsplit=5)
            if len(fields)==6 and 'x'in fields[1]and fields[5].startswith('/')and not line.endswith(' (deleted)'):
                paths.add(str(pathlib.Path(fields[5]).resolve()))
        return paths
    common=mapped(backend['pid'])&mapped(database['pid'])
    candidates=[pathlib.Path(path)for path in common if re.fullmatch(r'/usr/lib/(?:x86_64|aarch64)-linux-gnu/libm\.so\.6',path)]
    assert len(candidates)==1
    return candidates[0]
def replace_identical_library(path):
    old=path.lstat();data=path.read_bytes()
    assert stat.S_ISREG(old.st_mode)and old.st_uid==0 and not old.st_mode&0o022
    fd,name=tempfile.mkstemp(prefix='.incudal-runtime-library-native-',dir=path.parent);os.close(fd)
    try:
        shutil.copy2(path,name);os.chown(name,old.st_uid,old.st_gid);os.chmod(name,stat.S_IMODE(old.st_mode))
        assert pathlib.Path(name).read_bytes()==data
        with open(name,'rb')as stream:os.fsync(stream.fileno())
        os.replace(name,path)
    finally:
        if os.path.exists(name):os.unlink(name)
    assert path.read_bytes()==data and path.stat().st_ino!=old.st_ino

def cleanup_step(name,action,failures):
    try:action();return True
    except BaseException:
        try:emit_control_failure(sys.exc_info()[1],'cleanup')
        except BaseException:pass
        failures.append(name)
        try:
            data=traceback.format_exc().encode()
            if len(data)<=1024*1024:
                adapter_module.create_file(root/('cleanup-'+name+'.private.log'),data,0o600)
            else:failures.append(name+'-diagnostic-limit')
        except BaseException:failures.append(name+'-diagnostic-write')
        return False

def emit_control_failure(error,phase):
    try:
        context=automatic.failure_snapshot()if automatic is not None else dict(adapter_module.LAST_DIAGNOSTIC)
        worker=adapter_module.worker
        return worker.emit_failure(error,phase,{'fixture':globals(),'adapter':vars(adapter_module),
            'worker':vars(worker),'inventory':vars(module)},context)
    except BaseException:
        return False

try:
    prepare_deadline=time.monotonic()+15*60
    assert pg('SELECT count(*)FROM hosts')=='0'and pg('SELECT count(*)FROM instances')=='0'
    assert not pathlib.Path('/var/lib/incudal-backup/recovery-hold.json').exists()
    restore_timer=module.command(['systemctl','show','incudal-system-security.timer','--property=ActiveState','--value'],20)=='active'
    module.command(['systemctl','stop','incudal-system-security.timer'],30)
    initial_worker=adapter_module.wait_worker_idle(module,prepare_deadline)
    lock=module.open_platform_operation_lock();fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
    module.verify_runtime_health();module.verify_runtime_integrity()
    backend=module.backend_runtime_proof();database=module.database_runtime_proof();packages=module.debian_installed_packages()
    module.verify_runtime_financial_integrity(backend['app']);protected=protected_configuration()
    current_phase='setup'
    automatic=adapter_module.AutomaticNativeFixture(module,root,packages);automatic.setup()
    current_phase='local'
    library=library_for(backend,database);replace_identical_library(library)
    assert module.runtime_process_has_replaced_libraries(backend['pid'])and module.runtime_process_has_replaced_libraries(database['pid'])
    value=automatic_round('local',natural=True,due=True)
    current=module.backend_runtime_proof();current_db=module.database_runtime_proof()
    assert current['pid']!=backend['pid']and current_db['pid']!=database['pid']
    same_backend(backend,current);module.verify_database_activation(current_db,database)
    assert not module.runtime_process_has_replaced_libraries(current['pid'])and not module.runtime_process_has_replaced_libraries(current_db['pid'])
    receipt=verify_receipt(value,packages)
    assert receipt['activatedBackendPID']==current['pid']and receipt['activatedDatabasePID']==current_db['pid']
    repeat=automatic_round('idempotent',natural=True)
    assert module.backend_runtime_proof()['pid']==current['pid']and module.database_runtime_proof()['pid']==current_db['pid']

    # The completed receipt is produced by this test's own real transaction.
    # Preserve both original and bad bytes; corrupt only its phase value.
    receipt_path=pathlib.Path('/var/lib/incudal-system-security')/value['backendActivation']['backup']/'completed.json'
    original_receipt=adapter_module.worker.read_root_file(receipt_path,1024*1024,private=True)
    broken=json.loads(original_receipt);assert broken['phase']=='activated'and broken['activationOnly']is True
    broken['phase']='aborted';broken_bytes=(json.dumps(broken,sort_keys=True)+'\n').encode()
    adapter_module.create_file(root/'original-completed.private.json',original_receipt,0o600)
    adapter_module.create_file(root/'broken-completed.private.json',broken_bytes,0o600)
    journal_path=pathlib.Path('/var/lib/incudal-system-security/runtime-maintenance.json')
    journal_before=journal_path.read_bytes();bad_backend=module.backend_runtime_proof();bad_pg=module.database_runtime_proof()
    protected_before=protected_configuration()
    rewrite_own_receipt(receipt_path,broken_bytes)
    try:
        automatic_round('bad-receipt',due=True,expected_exit=1)
        assert module.backend_runtime_proof()['pid']==bad_backend['pid']and module.database_runtime_proof()['pid']==bad_pg['pid']
        assert journal_path.read_bytes()==journal_before and receipt_path.read_bytes()==broken_bytes
        assert protected_configuration()==protected_before
    finally:rewrite_own_receipt(receipt_path,original_receipt)
    assert receipt_path.read_bytes()==original_receipt

    hold=pathlib.Path('/var/lib/incudal-backup/recovery-hold.json')
    assert not hold.exists()and not hold.is_symlink()
    hold_bytes=b'{"version":1,"reason":"E03_NATIVE_HOLD_TEST"}\n'
    held_backend=module.backend_runtime_proof();held_pg=module.database_runtime_proof()
    adapter_module.create_file(hold,hold_bytes,0o600)
    try:
        automatic_round('hold')
        assert module.backend_runtime_proof()['pid']==held_backend['pid']and module.database_runtime_proof()['pid']==held_pg['pid']
        assert journal_path.read_bytes()==journal_before and protected_configuration()==protected_before
    finally:
        assert adapter_module.worker.read_root_file(hold,8192,private=True)==hold_bytes;hold.unlink()
    assert pg("SELECT count(*)FROM pg_database WHERE datname='"+shared_database+"'")=='0'
    module.command(['runuser','-u','postgres','--','createdb',shared_database],30);shared_created=True
    pg("CREATE TABLE proof(value text PRIMARY KEY);INSERT INTO proof VALUES('shared-process-and-data-preserved')",shared_database)
    try:module.database_runtime_proof();raise AssertionError('SHARED_DATABASE_NOT_REJECTED')
    except ValueError as error:assert str(error)=='SYSTEM_SECURITY_DATABASE_SHARED_OR_REPLICATED'
    shared=module.database_runtime_proof(shared_read_only=True);current=module.backend_runtime_proof()
    replace_identical_library(library)
    assert module.runtime_process_has_replaced_libraries(current['pid'])and module.runtime_process_has_replaced_libraries(shared['pid'])
    value=automatic_round('shared',due=True)
    after=module.backend_runtime_proof();after_db=module.database_runtime_proof(shared_read_only=True)
    assert after['pid']!=current['pid']and after_db['pid']==shared['pid']and after_db['start']==shared['start']
    assert not module.runtime_process_has_replaced_libraries(after['pid'])and module.runtime_process_has_replaced_libraries(after_db['pid'])
    same_backend(current,after)
    assert value['databaseActivation']=={'state':'pending','error':'SYSTEM_SECURITY_DATABASE_UNREVIEWED'}
    assert verify_receipt(value,packages)['database']is None
    assert pg('SELECT value FROM proof',shared_database)=='shared-process-and-data-preserved'
    module.command(['runuser','-u','postgres','--','dropdb',shared_database],30);shared_created=False
    value=automatic_round('final',due=True)
    final=module.backend_runtime_proof();final_db=module.database_runtime_proof()
    same_backend(backend,final);module.verify_database_activation(final_db,database)
    assert not module.runtime_process_has_replaced_libraries(final['pid'])and not module.runtime_process_has_replaced_libraries(final_db['pid'])
    module.verify_runtime_health();module.verify_runtime_integrity();module.verify_runtime_financial_integrity(final['app'])
    assert module.debian_installed_packages()==packages and protected_configuration()==protected
    assert not list(library.parent.glob('.incudal-runtime-library-native-*'))
    result.update(success=True,fullActivation=True,idempotent=True,sharedDatabaseRestarts=0,twoVerifiedDumps=True,configurationIdentityFinancePreserved=True,automaticMaintain=True,naturalTimer=True,naturalRepeat=True,recoveryHeldNoLaunch=True,invalidCompletionNoLaunch=True,sourceGate=automatic.gate,onlyTestCompiledConstant=not automatic.gate,nativePackageUpdates=False)
except BaseException:
    emit_control_failure(sys.exc_info()[1],current_phase)
    (root/'error.private.log').write_text(traceback.format_exc())
    raise SystemExit('NATIVE_RUNTIME_LIBRARY_ACTIVATION_FAILED; private diagnostic: '+str(root/'error.private.log'))
finally:
    primary=sys.exc_info()[1];cleanup_failures=[]
    automatic_ok=automatic is None or cleanup_step('automatic',automatic.close,cleanup_failures)
    # A live/unreviewed automatic worker prevents dependent service/data
    # cleanup. Preserve its evidence; never mask the original exception.
    if automatic_ok and shared_created:
        cleanup_step('shared',lambda:module.command(['runuser','-u','postgres','--','dropdb',shared_database],30),cleanup_failures)
    if lock is not None:
        if automatic_ok:
            cleanup_step('recovery',lambda:(module.recover_runtime_maintenance(),module.verify_runtime_health()),cleanup_failures)
        cleanup_step('lock',lambda:os.close(lock),cleanup_failures)
    if automatic_ok and restore_timer:
        cleanup_step('timer',lambda:module.command(['systemctl','start','incudal-system-security.timer'],30),cleanup_failures)
    if cleanup_failures:
        result['success']=False;result['cleanupFailures']=cleanup_failures
    cleanup_step('summary',lambda:(root/'summary.json').write_text(json.dumps(result,sort_keys=True)),cleanup_failures)
    if cleanup_failures and primary is None:
        raise SystemExit('NATIVE_AUTOMATIC_CLEANUP_FAILED; original cleanup evidence is root private')
print('PASS actual managed runtime library activation: '+json.dumps(result,sort_keys=True))
