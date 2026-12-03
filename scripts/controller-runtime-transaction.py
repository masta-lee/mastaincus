"""Explicit maintenance validation inside the marked disposable VM."""

from contextlib import contextmanager
import fcntl
import json
import os
from pathlib import Path
import re
import stat
import time

ROOT = Path('/root/controller-runtime-lab')
JOURNAL = Path('/var/lib/incudal-system-security/runtime-maintenance.json')
CLIENT_ERRORS = {'SYSTEM_SECURITY_DATABASE_CLIENT_UNCONFIRMED', 'SYSTEM_SECURITY_DATABASE_CLIENT_CHANGED'}
FAULT_STEPS = ('journal', 'dumps', 'financial', 'configuration', 'native',
               'client-baseline', 'kill', 'client-rename', 'recover', 'recovery-receipt')


def check(ok, code):
    if not ok:
        raise ValueError(code)


def read(path):
    return json.loads(path.read_bytes())


@contextmanager
def lane(module):
    fd = module.open_platform_operation_lock()
    try:
        s = os.fstat(fd)
        check(stat.S_ISREG(s.st_mode) and s.st_uid == 0 and s.st_nlink == 1 and not s.st_mode & 0o077,
              'INVALID_MAINTENANCE_LOCK')
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        with module.runtime_client_repair_lock(fd):
            yield
    finally:
        os.close(fd)


def simulate(module, targets, before):
    limits = ['apt-get', '-o', 'DPkg::Lock::Timeout=5', '-o', 'APT::Get::AllowUnauthenticated=false',
              '--simulate', '--only-upgrade', '--no-remove', 'install']
    changes = module.patch_plan(module.command(limits + targets, 30), before, module.RUNTIME_DEBIAN_BASE_LIBRARIES)
    module.validate_runtime_libc_plan(changes, before)
    check({item.split('=')[0] for item in changes} == {'libc6', 'libc-bin'}, 'NO_REAL_REVIEWED_LIBC_PAIR')
    return sorted(changes)


def prepared_lookup_ids(module):
    import hashlib,hmac
    root=Path('/var/lib/incudal-system-security/before-sources')
    if not module.runtime_path_present(root/'lookups'):return frozenset()
    directory,key,count=module.before_lookup_cache(root)
    source=module.before_lookup_source();seen=set()
    for path in directory.iterdir():
        proof=module.runtime_payload_regular(path,65536,private=True,content=True)
        check(proof['mode']==0o600,'SYSTEM_SECURITY_BEFORE_SOURCE_REJECTED')
        def pairs(items):
            value={}
            for field,item in items:
                check(field not in value,'SYSTEM_SECURITY_BEFORE_SOURCE_REJECTED');value[field]=item
            return value
        row=json.loads(proof['content'],object_pairs_hook=pairs)
        check(type(row)is dict and set(row)=={'version','scope','result','mac'}and type(row['version'])is int and row['version']==1,
              'SYSTEM_SECURITY_BEFORE_SOURCE_REJECTED')
        scope=row['scope']
        check(type(scope)is dict and set(scope)=={'kind','archive','snapshotTime','indexSha256','package','version','architecture','sourceSha256'}and
              scope.get('kind')=='debian-before-lookup','SYSTEM_SECURITY_BEFORE_SOURCE_REJECTED')
        expected_name=hashlib.sha256(json.dumps(scope,sort_keys=True,separators=(',',':'),allow_nan=False).encode()).hexdigest()+'.json'
        check(path.name==expected_name,'SYSTEM_SECURITY_BEFORE_SOURCE_REJECTED')
        body={field:row[field]for field in ('version','scope','result')}
        raw=json.dumps(body,sort_keys=True,separators=(',',':'),allow_nan=False).encode()
        check(type(row['mac'])is str and re.fullmatch('[a-f0-9]{64}',row['mac'])and
              hmac.compare_digest(row['mac'],hmac.new(key,b'PayIncus-before-lookup-v1\n'+raw,hashlib.sha256).hexdigest()),
              'SYSTEM_SECURITY_BEFORE_SOURCE_REJECTED')
        if scope.get('sourceSha256')==source:
            seen.add(path.name)
    return frozenset(seen)


def prepare_authenticated_source(module, operation, backend, database, baseline, identity, events):
    # Only a new authenticated data memo permits a fresh source preparation.
    # Every operation retains its original 12 requests / 20 seconds; there is
    # no install, service action or fourth attempt in this fixture helper.
    for attempt in range(3):
        seen=prepared_lookup_ids(module)
        try:return operation()
        except ValueError as error:
            if str(error)!='SYSTEM_SECURITY_BEFORE_SOURCE_UNAVAILABLE':raise
            after=prepared_lookup_ids(module)
            if attempt==2 or not after-seen:raise
            check(not module.runtime_path_present(JOURNAL),'EXISTING_RUNTIME_TRANSACTION')
            check(Path('/proc/sys/kernel/random/boot_id').read_text().strip()==identity['boot'],'SOURCE_PREPARATION_BOOT_CHANGED')
            module.verify_runtime_integrity();module.verify_runtime_health()
            check(module.backend_runtime_proof()==backend,'SOURCE_PREPARATION_BACKEND_CHANGED')
            current=module.database_runtime_proof();module.verify_runtime_database_configuration(current,database)
            check(all(current.get(key)==database.get(key)for key in ('pid','start')),'SOURCE_PREPARATION_DATABASE_CHANGED')
            check(module.debian_installed_packages()==baseline,'SOURCE_PREPARATION_PACKAGES_CHANGED')
            module.verify_runtime_financial_integrity(backend['app'])
            events.append({'attempt':attempt+1,'error':'SYSTEM_SECURITY_BEFORE_SOURCE_UNAVAILABLE',
                           'memoCountBefore':len(seen),'memoCountAfter':len(after),'readOnly':True})


def prepare(module, identity):
    check(not JOURNAL.exists(), 'EXISTING_RUNTIME_TRANSACTION')
    module.verify_runtime_integrity()
    module.verify_runtime_health()
    backend, database = module.backend_runtime_proof(), module.database_runtime_proof()
    check(backend and database['major'] == 16 and not database.get('sharedReadOnly'), 'LOCAL_PG16_REQUIRED')
    module.verify_runtime_financial_integrity(backend['app'])
    baseline = module.debian_installed_packages()
    installed = module.inventory()['packages']
    check(module.libc_security_series(installed['libc6']) == '2.41', 'BASELINE_LIBC_CHANGED')
    changes = simulate(module, ['libc6', 'libc-bin'], installed)
    check(simulate(module, changes, installed) == changes, 'APT_PLAN_CHANGED')
    expected = dict(baseline)
    for item in changes:
        name, candidate = item.split('=', 1)
        keys = [k for k in baseline if k.split(':')[0] == name]
        check(len(keys) == 1 and baseline[keys[0]] == installed[name] != candidate, 'BASELINE_VERSION_CHANGED')
        expected[keys[0]] = candidate
    # Both the running executables and the retained packages must be genuine.
    source_events=[]
    policy = prepare_authenticated_source(module,lambda:module.prepare_runtime_systemd_policy(changes, baseline),
                                          backend,database,baseline,identity,source_events)
    check(policy and policy['qualification']['manager']['pid'] == 1 and
          policy['qualification']['journald']['pid'] > 1, 'SYSTEMD_QUALIFICATION_REQUIRED')
    vendors = {}
    layout = module.runtime_payload_layout()
    for name, path in [('nodejs', 'usr/bin/node'), ('postgresql-16', 'usr/lib/postgresql/16/bin/postgres'),
                       ('postgresql-client-16', 'usr/lib/postgresql/16/bin/psql')]:
        key, = [k for k in baseline if k.split(':')[0] == name]
        _, archive, _ = prepare_authenticated_source(module,
            lambda:module.acquire_runtime_debian_archive(name, baseline[key], key.split(':')[1], role='before'),
            backend,database,baseline,identity,source_events)
        # Node's genuine data archive exceeds the small-file reader's total
        # cap. The existing full manifest parser retains its 256 MiB archive
        # and 128 MiB file caps and authenticates every member's metadata.
        program = module.runtime_archive_payload(archive, layout).get('/' + path)
        check(isinstance(program, dict) and program.get('type') == 'file', 'VENDOR_BEFORE_UNREVIEWED')
        module.validate_runtime_payload_record('/' + path, program, layout)
        check(program['uid'] == program['gid'] == 0 and program['mode'] == 0o755,
              'VENDOR_BEFORE_UNREVIEWED')
        check(module.runtime_payload_regular('/' + path, 128 * 1024**2) == program,
              'VENDOR_BEFORE_MISMATCH')
        vendors[name] = program['sha256']
    return {'identity': identity, 'backend': backend, 'database': database, 'changes': changes,
            'baseline': baseline, 'expected': expected, 'vendors': vendors,
            'qualification': policy['qualification'], 'programs': policy['programs'],'sourceResumes':source_events}


def verify_cut(module, before, journal):
    check(journal.get('phase') == 'installed' and journal.get('drainConfirmed') is True and
          not journal.get('activationOnly') and journal['packages'] == before['changes'] and
          journal['backend'] == before['backend'] and journal['database'] == before['database'] and
          journal['baselinePackages'] == before['baseline'] and journal['expectedPackages'] == before['expected'] and
          set(journal['dumpEvidence']) == {'database.dump', 'database-after-drain.dump'} and
          module.debian_installed_packages() == before['expected'], 'INSTALLED_CUT_UNCONFIRMED')
    policy = journal['systemdPolicy']
    check(policy['bootId'] == before['identity']['boot'] and policy['qualification'] == before['qualification']
          and policy['programs'] == before['programs'] and re.fullmatch('[a-f0-9]{32}', policy['token']),
          'SYSTEMD_ORIGIN_CHANGED')
    module.verify_runtime_systemd_package_authority(journal, archives=True)
    module.verify_runtime_original_dumps(journal)
    module.verify_runtime_payload(journal, require='expected', archives=True)


def install_cut(module, before, saved):
    original = module.write_runtime_maintenance

    def after_durable_write(journal, directory=JOURNAL.parent):
        original(journal, directory)
        if journal.get('phase') == 'installed':
            check(read(JOURNAL) == journal, 'JOURNAL_NOT_DURABLE')
            verify_cut(module, before, journal)
            saved(ROOT / 'cut.json', journal)
            os._exit(75)

    module.write_runtime_maintenance = after_durable_write
    try:
        with lane(module):
            module.install_runtime_patches(before['changes'], before['backend'], before['database'],
                                           {'version': 1, 'patchState': 'prepared'}, before['expected'])
        raise ValueError('INSTALL_INTERRUPTION_NOT_REACHED')
    finally:
        module.write_runtime_maintenance = original


def wait_original_backend_start(module, before, identity):
    """Observe the original boot's startup and unshared PG; issue no actions."""
    import math
    started=time.monotonic();last_clock=started
    check(type(started)in (int,float)and math.isfinite(started)and 0<=started<=10**12,'ORIGINAL_BACKEND_CLOCK_CHANGED')
    deadline=started+20;queries=0;states=[];last_shared=None
    def clock():
        nonlocal last_clock
        value=time.monotonic()
        check(type(value)in (int,float)and math.isfinite(value)and last_clock<=value<=10**12,'ORIGINAL_BACKEND_CLOCK_CHANGED')
        last_clock=value;return value
    original_command=module.command
    def bounded(args,timeout=90,**kwargs):
        nonlocal queries
        remaining=deadline-clock()
        if (remaining<=0 or queries>=128)and last_shared is not None:raise last_shared
        check(remaining>0 and queries<128,'ORIGINAL_BACKEND_START_NOT_READY')
        queries+=1
        return original_command(args,min(timeout,remaining),**kwargs)
    module.command=bounded
    try:
        for attempt in range(128):
            check(Path('/proc/sys/kernel/random/boot_id').read_text().strip()==identity['boot'],'ORIGINAL_BACKEND_BOOT_CHANGED')
            raw=bounded(['systemctl','show','incudal-backend.service','--property=MainPID,ActiveState,Result'],20)
            fields=[line.split('=',1)for line in raw.splitlines()if '='in line]
            check(len(fields)==3 and len({key for key,value in fields})==3,'ORIGINAL_BACKEND_STATE_CHANGED')
            state=dict(fields)
            check(set(state)=={'MainPID','ActiveState','Result'}and re.fullmatch(r'0|[1-9][0-9]{0,9}',state['MainPID'])and
                  int(state['MainPID'])<2**31 and state['ActiveState']in ('inactive','activating','active')and state['Result']=='success',
                  'ORIGINAL_BACKEND_START_FAILED')
            if not states or states[-1]!=state['ActiveState']:states.append(state['ActiveState'])
            if state['ActiveState']=='active':
                backend=module.backend_runtime_proof()
                check(type(backend)is dict and backend.get('pid')==int(state['MainPID'])and backend['pid']>1 and
                      all(backend.get(key)==before['backend'].get(key)for key in
                          ('app','environmentHash','codeHash','serviceHash','unitHashes')),'ORIGINAL_BACKEND_CONFIGURATION_CHANGED')
                try:database=module.database_runtime_proof()
                except ValueError as error:
                    if str(error)!='SYSTEM_SECURITY_DATABASE_SHARED_OR_REPLICATED':raise
                    last_shared=error
                else:
                    last_shared=None
                    module.verify_runtime_database_configuration(database,before['database'])
                    check(database.get('sharedReadOnly')is not True,'SYSTEM_SECURITY_DATABASE_SHARED_OR_REPLICATED')
                    final=bounded(['systemctl','show','incudal-backend.service','--property=MainPID,ActiveState,Result'],20)
                    check(final==raw,'ORIGINAL_BACKEND_STATE_CHANGED')
                    check(Path('/proc/sys/kernel/random/boot_id').read_text().strip()==identity['boot'],'ORIGINAL_BACKEND_BOOT_CHANGED')
                    now=clock()
                    check(started<=now<deadline,'ORIGINAL_BACKEND_START_NOT_READY')
                    return {'version':1,'bootId':identity['boot'],'pid':backend['pid'],'states':states,
                            'queries':queries,'windowSeconds':20,'readOnly':True,'serviceActions':0}
            remaining=deadline-clock()
            if remaining<=0:
                if last_shared is not None:raise last_shared
                raise ValueError('ORIGINAL_BACKEND_START_NOT_READY')
            time.sleep(min(.2,remaining))
        if last_shared is not None:raise last_shared
        raise ValueError('ORIGINAL_BACKEND_START_NOT_READY')
    finally:
        module.command=original_command


def wait_faulted_database_stop(module, database, original, deadline):
    """Observe an owned kill through deactivation; validate only its stable result."""
    properties = 'MainPID,ActiveState,Result,InvocationID,ExecMainPID,ExecMainStartTimestampMonotonic'
    states = []
    while True:
        remaining = deadline - time.monotonic()
        check(remaining > 0, 'PG_FAULT_UNCONFIRMED')
        body = module.command(['systemctl', 'show', database['unit'], '--property=' + properties], min(20, remaining))
        check(type(body) is str and len(body) <= 8192, 'PG_FAULT_NATIVE_STATE_INVALID')
        pairs = [line.split('=', 1) for line in body.splitlines()]
        check(all(len(row) == 2 for row in pairs) and len(pairs) == len(set(row[0] for row in pairs)) == 6,
              'PG_FAULT_NATIVE_STATE_INVALID')
        raw = dict(pairs)
        check(set(raw) == set(properties.split(',')) and
              all(re.fullmatch('[0-9]{1,19}', raw[key]) for key in
                  ('MainPID', 'ExecMainPID', 'ExecMainStartTimestampMonotonic')), 'PG_FAULT_NATIVE_STATE_INVALID')
        current = {'pid': int(raw['MainPID']), 'active': raw['ActiveState'], 'result': raw['Result'],
                   'invocationId': raw['InvocationID'] or '0'*32, 'mainPID': int(raw['ExecMainPID']),
                   'startedUsec': int(raw['ExecMainStartTimestampMonotonic'])}
        check(all(0 <= current[key] < 2**63 for key in ('pid', 'mainPID', 'startedUsec')) and
              re.fullmatch('[a-f0-9]{32}', current['invocationId']) and current['result'] in
              ('success', 'exit-code', 'signal', 'core-dump', 'timeout', 'resources', 'protocol',
               'start-limit-hit', 'watchdog', 'oom-kill'), 'PG_FAULT_NATIVE_STATE_INVALID')
        terminal = current['active'] in ('failed', 'inactive') and current['pid'] == 0
        check(current['active'] in ('active', 'deactivating', 'failed', 'inactive') and
              current['pid'] in (0, original['pid']) and current['mainPID'] in (0, original['mainPID']) and
              current['startedUsec'] in (0, original['startedUsec']) and
              current['invocationId'] in ({original['invocationId'], '0'*32} if terminal else {original['invocationId']}),
              'PG_FAULT_PROCESS_CHANGED')
        if current['active'] == 'active':
            check(current == original, 'PG_FAULT_PROCESS_CHANGED')
        if current['active'] == 'deactivating':
            check(current['mainPID'] == original['mainPID'] and current['startedUsec'] == original['startedUsec'],
                  'PG_FAULT_PROCESS_CHANGED')
        if not states or states[-1] != current['active']:
            states.append(current['active'])
        if terminal:
            check(current['result'] != 'success', 'PG_FAULT_UNCONFIRMED')
            stable = module.runtime_boot_database_execution(database, current)
            check(stable == current, 'PG_FAULT_PROCESS_CHANGED')
            return {'execution': stable, 'states': states, 'readOnly': True, 'serviceActions': 0}
        time.sleep(min(.25, remaining))


def fault(module, before, cut, identity, saved, report=None):
    events = []

    def progress(step, position):
        # Only fixed step names leave this fixture. A receipt/serial failure
        # must not change its original command, deadline, result or exception.
        if step not in FAULT_STEPS or position not in ('before', 'after'):
            return
        events.append({'step': step, 'position': position})
        try:
            saved(ROOT / ('fault-progress-' + str(len(events)) + '.private.json'),
                  {'version': 1, 'sequence': len(events), 'events': list(events)})
        except BaseException:
            pass
        if report is not None:
            try:
                report(step, position)
            except BaseException:
                pass

    readiness=wait_original_backend_start(module,before,identity)
    saved(ROOT/'backend-readiness.private.json',readiness)
    progress('journal', 'before')
    journal = read(JOURNAL)
    check(journal == cut and identity['boot'] != cut['systemdPolicy']['bootId'], 'NEW_BOOT_JOURNAL_CHANGED')
    progress('journal', 'after')
    progress('dumps', 'before')
    module.verify_runtime_original_dumps(journal)
    progress('dumps', 'after')
    progress('financial', 'before')
    module.verify_runtime_financial_integrity(before['backend']['app'])
    progress('financial', 'after')
    progress('configuration', 'before')
    current = module.database_runtime_proof(journal=journal)
    module.verify_runtime_database_configuration(current, journal['database'])
    progress('configuration', 'after')
    unit = journal['database']['unit']
    progress('native', 'before')
    native_execution = module.runtime_boot_database_execution(journal['database'])
    native = module.runtime_boot_database_native(journal['database'], native_execution)
    check(current['pid'] == native['pid'] and current['start'] == native['start'], 'NATIVE_PG_BEFORE_CHANGED')
    progress('native', 'after')
    progress('client-baseline', 'before')
    client = Path('/usr/lib/postgresql/16/bin/psql')
    retained = client.with_name('psql.incudal-test-' + identity['id'])
    original_client = module.runtime_payload_regular(client, 128 * 1024**2)
    check(original_client['sha256'] == before['vendors']['postgresql-client-16'] and not retained.exists(),
          'PG_CLIENT_BEFORE_CHANGED')
    progress('client-baseline', 'after')
    with lane(module):
        progress('kill', 'before')
        check(module.runtime_boot_database_execution(journal['database']) == native_execution, 'NATIVE_PG_BEFORE_CHANGED')
        module.command(['systemctl', 'kill', '--kill-whom=main', '--signal=SIGKILL', unit], 8)
        until = time.monotonic() + 20
        stopped = wait_faulted_database_stop(module, journal['database'], native_execution, until)
        try:
            saved(ROOT / 'fault-pg-stop-observation.private.json', stopped)
        except BaseException:
            pass
        execution = stopped['execution']
        check(not execution['pid'] and execution['active'] in ('failed', 'inactive') and
              execution['result'] != 'success', 'PG_FAULT_UNCONFIRMED')
        progress('kill', 'after')
        progress('client-rename', 'before')
        client.rename(retained)
        progress('client-rename', 'after')
        sql_probe = module.database_runtime_proof
        observed = []

        def observe_before_sql(*args, **kwargs):
            state = read(JOURNAL).get('bootRecoveries', {}).get(identity['boot'], {})
            launches = state.get('databaseServiceRecoveryLaunches', [])
            if launches and launches[-1].get('native'):
                observed.append(launches[-1]['native'])
            return sql_probe(*args, **kwargs)

        module.database_runtime_proof = observe_before_sql
        try:
            progress('recover', 'before')
            module.recover_runtime_maintenance(JOURNAL)
            check(client.exists() and module.runtime_payload_regular(client, 16 * 1024**2) == original_client,
                  'PRODUCT_PG_CLIENT_REPAIR_MISSING')
            progress('recover', 'after')
        finally:
            module.database_runtime_proof = sql_probe
        progress('recovery-receipt', 'before')
        recovery = read(JOURNAL)['bootRecoveries'][identity['boot']]
        launches = recovery['databaseServiceRecoveryLaunches']
        repair = read(JOURNAL).get('psqlRepairs', {}).get(identity['boot'])
        check(len(launches) == 1 and launches[0]['state'] == 'started' and launches[0]['database'] is None and
              observed and launches[0]['native'] == observed[0] and 'databaseServiceRecovery' in recovery and
              isinstance(repair, dict) and repair.get('state') == 'published' and
              isinstance(recovery.get('psqlBootRecovery'), dict) and recovery.get('dumpPending') is False,
              'PRODUCT_PG_CLIENT_REPAIR_OR_NATIVE_LAUNCH_UNCONFIRMED')
        saved(ROOT / 'injected-client.json', {'client': original_client, 'nativeLaunch': launches[0],
                                              'path': str(retained), 'automaticPsqlRepair': True,
                                              'repairBinding': repair['binding']})
        progress('recovery-receipt', 'after')
    return client, retained


def restore_client(module, before, client, retained):
    """Read-only evidence of the product's repair; never restore from the fixture."""
    record = read(ROOT / 'injected-client.json')
    proof = module.runtime_payload_regular(retained, 128 * 1024**2)
    check(client.exists() and record.get('automaticPsqlRepair') is True and record['path'] == str(retained) and proof['sha256'] ==
          record['client']['sha256'] == before['vendors']['postgresql-client-16'], 'RETAINED_CLIENT_CHANGED')
    for field in ('mode', 'uid', 'gid', 'size'):
        check(proof[field] == record['client'][field], 'RETAINED_CLIENT_METADATA_CHANGED')
    check(module.runtime_payload_regular(client, 16 * 1024**2) == record['client'],
          'PRODUCT_CLIENT_RESTORATION_FAILED')


def recover(module, before, cut, identity):
    launch = read(ROOT / 'injected-client.json')['nativeLaunch']
    with lane(module):
        module.recover_runtime_maintenance(JOURNAL)
        state = read(JOURNAL)['bootRecoveries'][identity['boot']]
        check(state['databaseServiceRecoveryLaunches'] == [launch], 'SECOND_PG_LAUNCH')
        completed = read(JOURNAL.parent / cut['backup'] / 'completed.json')
        check(completed['phase'] == 'activated' and completed['bootConfirmation']['bootId'] == identity['boot'] and
              module.runtime_systemd_origin_hash(completed['systemdPolicy']) ==
              module.runtime_systemd_origin_hash(cut['systemdPolicy']), 'RECOVERY_ORIGIN_CHANGED')
        module.runtime_backup_evidence(JOURNAL.parent / cut['backup'], completed)
        module.verify_runtime_original_dumps(completed)
        module.verify_runtime_integrity()
        module.verify_runtime_health()
        module.verify_runtime_financial_integrity(before['backend']['app'])
        confirmation = module.runtime_systemd_boot_confirmation(completed)
        check(confirmation['mode'] == 'new-boot-read-only' and
              confirmation['originalBootId'] == before['identity']['boot'], 'BOOT_CONFIRMATION_MISSING')
        native = module.runtime_boot_database_native(completed['database'],
                                                     module.runtime_boot_database_execution(completed['database']))
        database = module.database_runtime_proof(journal=completed)
        backend = module.backend_runtime_proof()
        check(native == launch['native'] and native['pid'] == database['pid'] and native['start'] == database['start'],
              'RECOVERED_PG_PROCESS_CHANGED')
        check(backend and all(backend[k] == before['backend'][k] for k in
                              ('app', 'environmentHash', 'codeHash', 'unitHashes', 'serviceHash')),
              'RECOVERED_BACKEND_CHANGED')
        module.verify_runtime_libc_process(native['pid'], confirmation['libcFiles'])
        module.verify_runtime_libc_process(backend['pid'], confirmation['libcFiles'])
