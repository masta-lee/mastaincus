import assert from 'node:assert/strict'
import { mock } from 'node:test'
import { createCipheriv, createPublicKey, generateKeyPairSync, randomBytes, randomUUID, scryptSync } from 'node:crypto'
import { mkdtemp, readFile, readdir, rm, writeFile } from 'node:fs/promises'
import { join, resolve } from 'node:path'
import { tmpdir } from 'node:os'
import { EventEmitter } from 'node:events'
import { PassThrough, Readable, Writable } from 'node:stream'
import { pipeline } from 'node:stream/promises'
import ts from 'typescript'
import { ZipFile } from 'yazl'
import { openPromise } from 'yauzl'
import { BackupError, ensure, normalizeConfig, openSecret, sealSecret, publicConfig, recoveryRequestAllowed, validatePrefix, nextScheduledTime } from '../src/services/platform-backup-core.js'
import { decryptBackup, encryptBackup, hashFile, validAssetName, validateManifest } from '../src/services/platform-backup-archive.js'
import { AliyunOssClient, sanitizedOssError } from '../src/services/aliyun-oss-client.js'
import { assertDatabaseIntegrity, normalizedDumpHash, normalizePublicSchemaPrologue, publicSchemaFingerprint, restoreDumpToolchainHeader, databaseToolFailure, restoredLargeObjectOwnershipSql, compatiblePgRestorePrefix, type DatabaseIntegrity } from '../src/services/platform-backup-database.js'
import { createReadableZip, readableZipName, verifyReadableZip } from '../src/services/platform-backup-readable.js'
import { waitForProtectedBackendHealth, waitForRestoredAgentHeartbeats } from '../src/services/platform-backup-health.js'
import { retainGatewayEndpoints, reconcileArchivedGatewayPeers } from '../src/services/platform-backup-gateway.js'
import { mergeBackupEnvironment } from '../src/services/platform-backup-environment.js'
import { localRecoveryGateway } from '../src/services/platform-recovery-local-gateway.js'
import { parse as parseEnv } from 'dotenv'
import { Client } from 'pg'
import { utcPostgresPoolConfig } from '../src/lib/postgres-utc.js'
import { restoreControllerIdentity } from '../src/services/platform-backup-controller.js'
import { controllerSigningKeyId } from '../src/lib/controller-config.js'
import { ensureBackupLocales } from '../src/services/platform-backup-locale.js'
import { assertBackupVersion, assertMigrationHistory, normalizedReleaseSchema, releaseMigrationHash, releaseMigrations } from '../src/services/platform-backup-compatibility.js'
import { verifyAppWorkerLifecycle } from './fixtures/app-worker-lifecycle.js'
import { verifyRecoveryStateMode } from './fixtures/recovery-state-mode.js'
import { verifyRecoveryServiceStart } from './fixtures/recovery-service-start.js'
import { runInNewContext } from 'node:vm'

async function verifyArchiveSealScope(source: string) {
  const parsed=ts.createSourceFile('platform-backup-database.ts',source,ts.ScriptTarget.Latest,true,ts.ScriptKind.TS)
  const fn=parsed.statements.find(node=>ts.isFunctionDeclaration(node)&&node.name?.text==='verifyDatabaseBackup')
  assert.ok(fn)
  const code=ts.transpileModule(fn.getText(parsed).replace(/^export /,''),{compilerOptions:{target:ts.ScriptTarget.ES2022,module:ts.ModuleKind.ESNext}}).outputText
  for(const legacy of [false,true])for(const authenticatedRows of ['0','1'])for(const marker of [{},{hostCredentialSignature:'a'.repeat(64)}]){
    const events:string[]=[],checks:any[]=[],id=randomUUID(),expected={tables:[{schema:'public',name:'authentication_integrity_seals',rows:authenticatedRows}]}
    const verify=runInNewContext(code+';verifyDatabaseBackup',{ensure,JSON,process:{env:{ENCRYPTION_KEY:'isolated-archive-fixture'}},
      createBackupRestoreDatabase:async()=>events.push('create'),restoreDatabase:async()=>events.push('restore'),
      verifyRestoredDatabase:async()=>events.push('compare'),financialIntegrityStatePath:()=>'/private/current-marker',
      readFile:async()=>{events.push('current-marker');return JSON.stringify(marker)},
      verifyFinancialDatabaseSeals:async(...args:any[])=>{events.push('seals');checks.push(args)},
      quoteIdentifier:(value:string)=>value,localDatabaseAdmin:async()=>events.push('drop')})
    await verify('/private/original.dump',expected,'/private/verification',id,legacy)
    assert.equal(checks.length,1)
    assert.equal(checks[0][0],'incudal_verify_'+id.replace(/-/g,''));assert.equal(checks[0][2],legacy)
    assert.equal(checks[0][3],!legacy||authenticatedRows!=='0','legacy cannot turn nonempty authentication seals into unsealed data')
    assert.equal(checks[0][4],!legacy&&Object.hasOwn(marker,'hostCredentialSignature'),'legacy archive never inherits a newer controller marker')
    assert.equal(events.includes('current-marker'),!legacy)
    assert.deepEqual(events.filter(event=>event!=='current-marker'),['create','restore','compare','seals','drop'])
  }
  console.log('PASS current backups keep strict host seals; explicit legacy archives keep original format and nonempty authentication protection')
}

async function verifyPgToolProcessIdentity(source: string) {
  // Execute the current private functions without exporting a production test
  // hook. Only OS/process/file boundaries are simulated; pipeline is native.
  const parsed = ts.createSourceFile('platform-backup-database.ts', source, ts.ScriptTarget.Latest, true, ts.ScriptKind.TS)
  const names = ['postgresConnection', 'pgEnv', 'pgTool', 'connectedPgMajor', 'dumpVersionMajor', 'sqlDumpToolchain', 'compatiblePgRestorePrefix', 'executeCompatibleRestoreSql', 'runPgTool']
  const declarations = names.map(name => {
    const matches = parsed.statements.filter((node): node is ts.FunctionDeclaration => ts.isFunctionDeclaration(node) && node.name?.text === name)
    assert.equal(matches.length, 1, `execute the one original ${name} declaration`)
    return matches[0]
  })
  const run = declarations[names.indexOf('runPgTool')]
  assert.equal(run.parameters.length, 6, 'migration process identity has no OS privilege bypass parameter')
  const compatibility = declarations[names.indexOf('executeCompatibleRestoreSql')]
  const calls: ts.CallExpression[] = []
  const collect = (node: ts.Node) => {
    if (ts.isCallExpression(node) && ts.isIdentifier(node.expression) && node.expression.text === 'runPgTool') calls.push(node)
    ts.forEachChild(node, collect)
  }
  collect(compatibility)
  assert.equal(calls.length, 1)
  assert.equal(calls[0].arguments.length, 5, 'the original compatibility caller cannot request a separate privilege bypass')
  const executable = ts.transpileModule(declarations.map(node => node.getFullText(parsed)).join('\n'), {
    compilerOptions: { target: ts.ScriptTarget.ES2022, module: ts.ModuleKind.CommonJS }
  }).outputText
  const factory = new Function('ensure', 'exec', 'retainedMigrationIdentity', 'spawn', 'pipeline', 'createReadStream', 'createWriteStream', 'open', 'existsSync', 'pgQuery', 'databaseToolFailure', 'process', 'setTimeout', 'clearTimeout',
    `const exports = {};\n${executable}\nreturn { runPgTool, executeCompatibleRestoreSql };`)
  const target = 'incudal_restore_' + 'a'.repeat(32)
  const session = '--\n-- PostgreSQL database dump\n--\n\n-- Dumped from database version 16.15\n-- Dumped by pg_dump version 18.7\n\nBEGIN;\n\nSET statement_timeout = 0;\nSET lock_timeout = 0;\nSET idle_in_transaction_session_timeout = 0;\nSET transaction_timeout = 0;\nSET client_encoding = \'UTF8\';\n'
  const sql = Buffer.from(session + '-- ' + 'x'.repeat(4200) + '\nSELECT \'客户🙂\';\nCOMMIT;\n')
  type SpawnOptions = { uid: number; gid: number; env: Record<string, string>; stdio: string[] }
  for (const scenario of ['compatible', 'restore', 'dump', 'render', 'invalid-id', 'missing-identity', 'invalid-target']) {
    const launches: { program: string; args: string[]; options: SpawnOptions; input: Buffer[] }[] = []
    const identityCalls: string[] = [], idCalls: string[][] = [], output: Buffer[] = []
    let closed = 0, timers = 0, cleared = 0
    const runtimeUrl = 'postgresql://incudal:fixture-runtime-marker@127.0.0.1:5432/incudal'
    const execute = async (program: string, args: string[]) => {
      assert.equal(program, '/usr/bin/id')
      assert.ok(args[0] === '-u' || args[0] === '-g')
      assert.equal(args[1], 'incudal')
      idCalls.push(args)
      return { stdout: scenario === 'invalid-id' ? '0\n' : args[0] === '-u' ? '1001\n' : '1002\n' }
    }
    const migrationIdentity = async (url: URL) => {
      assert.equal(url.toString(), runtimeUrl)
      identityCalls.push(url.toString())
      if (scenario === 'missing-identity') throw new Error('DATABASE_MIGRATION_IDENTITY_UNTRUSTED')
      return new URL('postgresql://incudal_migrate:fixture-migration-marker@127.0.0.1:5432/incudal')
    }
    const launch = (program: string, args: string[], options: SpawnOptions) => {
      const input: Buffer[] = []
      launches.push({ program, args, options, input })
      assert.deepEqual(options.stdio, ['pipe', 'pipe', 'pipe'])
      const child = Object.assign(new EventEmitter(), {
        stdin: new PassThrough(), stdout: new PassThrough(), stderr: new PassThrough(), exitCode: null as number | null,
        kill: () => { assert.fail('completed simulated utility must not be killed') }
      })
      child.stdin.on('data', (chunk: Buffer) => input.push(Buffer.from(chunk)))
      child.stdin.once('finish', () => {
        child.stdout.end(Buffer.from('fixture-native-output'))
        child.exitCode = 0
        child.emit('close', 0)
      })
      return child
    }
    const tools = factory(ensure, execute, migrationIdentity, launch, pipeline,
      (filename: string) => { assert.equal(filename, 'fixture.dump'); return Readable.from([Buffer.from('PGDMPfixture')]) },
      (filename: string, options: { flags: string; mode: number }) => {
        assert.equal(filename, 'fixture.sql'); assert.deepEqual(options, { flags: 'wx', mode: 0o600 })
        return new Writable({ write(chunk, _encoding, done) { output.push(Buffer.from(chunk)); done() } })
      },
      async (filename: string, mode: string) => {
        assert.equal(filename, 'fixture.sql'); assert.equal(mode, 'r')
        return {
          read: async (buffer: Buffer, offset: number, length: number, position: number) => ({ bytesRead: sql.copy(buffer, offset, position, position + length) }),
          createReadStream: (options: {start: number; autoClose: boolean}) => { assert.deepEqual(options, {start: 4096, autoClose: false}); return Readable.from([sql.subarray(options.start)]) },
          close: async () => { closed++ }
        }
      },
      (program: string) => { assert.equal(program, '/usr/lib/postgresql/18/bin/pg_dump'); return true },
      async () => [{ version: '160015' }], databaseToolFailure, { env: { DATABASE_URL: runtimeUrl } },
      () => { timers++; return 'fixture-timer' }, (timer: string) => { assert.equal(timer, 'fixture-timer'); cleared++ })
    if (scenario === 'compatible') {
      await tools.executeCompatibleRestoreSql('fixture.sql', target, ['-X', '-v', 'ON_ERROR_STOP=1'])
      assert.equal(closed, 1)
      assert.equal(launches[0].program, '/usr/lib/postgresql/16/bin/psql')
      assert.deepEqual(Buffer.concat(launches[0].input), Buffer.from(sql.toString('utf8').replace('SET transaction_timeout = 0;\n', '')))
    } else if (scenario === 'invalid-target') {
      await assert.rejects(tools.executeCompatibleRestoreSql('fixture.sql', 'incudal', []), /OSS_DATABASE_INVALID/)
    } else if (scenario === 'dump') {
      await tools.runPgTool('/usr/lib/postgresql/16/bin/pg_dump', 'pg_dump', [], 'incudal_check_' + 'b'.repeat(32), undefined, 'fixture.sql')
    } else if (scenario === 'render') {
      await tools.runPgTool('/usr/lib/postgresql/18/bin/pg_restore', 'pg_restore', ['--file=-'], undefined, 'fixture.dump', 'fixture.sql')
    } else {
      const action = tools.runPgTool('/usr/lib/postgresql/16/bin/psql', 'psql', [], target, (async function* () { yield Buffer.from('SELECT 1;') })())
      if (scenario === 'invalid-id') await assert.rejects(action, /OSS_RUNTIME_INVALID/)
      else if (scenario === 'missing-identity') await assert.rejects(action, /DATABASE_MIGRATION_IDENTITY_UNTRUSTED/)
      else await action
    }
    if (['invalid-id', 'missing-identity', 'invalid-target'].includes(scenario)) {
      assert.equal(launches.length, 0, 'invalid OS or retained identity cannot fall back to an unprivileged credential-bearing child')
      assert.equal(timers, 0)
      continue
    }
    assert.deepEqual(idCalls, [['-u', 'incudal'], ['-g', 'incudal']])
    assert.equal(launches.length, 1)
    assert.equal(timers, 1); assert.equal(cleared, 1)
    const child = launches[0].options
    if (scenario === 'dump' || scenario === 'render') {
      assert.deepEqual([child.uid, child.gid], [1001, 1002])
      assert.equal(identityCalls.length, 0)
      assert.equal(child.env.PGUSER, 'incudal')
      assert.equal(child.env.PGPASSWORD, 'fixture-runtime-marker')
      assert.deepEqual(Buffer.concat(output), Buffer.from('fixture-native-output'))
    } else {
      assert.deepEqual([child.uid, child.gid], [0, 0], 'retained migration credentials stay in an OS-root utility process')
      assert.equal(identityCalls.length, 1)
      assert.equal(child.env.PGUSER, 'incudal_migrate')
      assert.equal(child.env.PGPASSWORD, 'fixture-migration-marker')
    }
  }
  console.log('PASS original PG utility behavior: compatibility/restore root identity; dump/render runtime identity; invalid identities refused; native streaming preserved')
}

process.env.ENCRYPTION_KEY = 'local-test-encryption-key-not-a-real-credential'
const workspace = await mkdtemp(join(tmpdir(), 'payincus-oss-test-'))
const importedIntervals: ReturnType<typeof setInterval>[] = []
assert.ok(resolve(workspace).startsWith(resolve(tmpdir(), 'payincus-oss-test-')))
try {
  await verifyRecoveryStateMode(workspace)
  await verifyRecoveryServiceStart()
  const installedLocales=['C','C.utf8','POSIX'],generatedLocales:string[]=[]
  const localeRuntime={list:async()=>installedLocales,generate:async(source:string,name:string)=>{
    assert.equal(source,'en_US');generatedLocales.push(name);installedLocales.push('en_US.utf8')
  }}
  await ensureBackupLocales(['en_US.UTF-8','en_US.UTF-8','C'],localeRuntime)
  await ensureBackupLocales(['en_US.UTF-8'],localeRuntime)
  assert.deepEqual(generatedLocales,['en_US.UTF-8'],'fresh B generates the source locale once, then reuses it')
  let standaloneReady=false
  const archiveOnlyGenerations:string[]=[]
  const archiveOnlyRuntime={list:async()=>['C','en_US.utf8'],standalone:async()=>standaloneReady,
    generate:async(source:string,name:string)=>{assert.equal(source,'en_US');archiveOnlyGenerations.push(name);standaloneReady=true}}
  await ensureBackupLocales(['en_US.UTF-8','en_US.UTF-8'],archiveOnlyRuntime)
  await ensureBackupLocales(['en_US.UTF-8'],archiveOnlyRuntime)
  assert.deepEqual(archiveOnlyGenerations,['en_US.UTF-8'],'locale -a alone cannot prove a running postmaster can see a newly grown archive; standalone data is prepared once')
  await assert.rejects(ensureBackupLocales(['en_US.UTF-8'],{list:async()=>['en_US.utf8'],standalone:async()=>false,generate:async()=>{}}),
    /LOCALE_UNAVAILABLE/,'reported installation without readable standalone data cannot pass')
  for(const name of ['../../private','--prefix=private','en_US.UTF-8;evil','en_US.UTF-8\n','en_US.ISO-8859-1'])
    await assert.rejects(ensureBackupLocales([name],localeRuntime),/LOCALE_UNSUPPORTED/)
  await assert.rejects(ensureBackupLocales(['de_DE.UTF-8'],{list:async()=>['C'],generate:async()=>{}}),/LOCALE_UNAVAILABLE/,'localedef success must be read back')
  await assert.rejects(ensureBackupLocales(['fr_FR.UTF-8'],{list:async()=>['C'],generate:async()=>{throw new BackupError('OSS_DATABASE_LOCALE_UNAVAILABLE',409)}}),/LOCALE_UNAVAILABLE/)
  const activeId=randomUUID(),deletedId=randomUUID(),activeKey=Buffer.alloc(32,1).toString('base64'),deletedKey=Buffer.alloc(32,2).toString('base64')
  const activePeer=`# incudal-onboarding ${activeId}\n[Peer]\nPublicKey = ${activeKey}\nAllowedIPs = 10.253.240.2/32\n`
  const deletedPeer=`# incudal-onboarding ${deletedId}\n[Peer]\nPublicKey = ${deletedKey}\nAllowedIPs = 10.253.240.3/32\n`
  const gatewayHeader='[Interface]\nPrivateKey = original-key\nAddress = 10.253.240.1/20\n'
  const reservations=new Map([[activeId,{nodePublicKey:activeKey,managementIp:'10.253.240.2'}],[deletedId,{nodePublicKey:deletedKey,managementIp:'10.253.240.3'}]])
  const originalNodes=[{id:activeId,hostId:1,nodePublicKey:activeKey,managementIp:'10.253.240.2',deletedAt:null},
    {id:deletedId,hostId:null,nodePublicKey:deletedKey,managementIp:'10.253.240.3',deletedAt:new Date()}]
  const archived=gatewayHeader+deletedPeer+activePeer
  const reconciled=reconcileArchivedGatewayPeers(archived,reservations,originalNodes)
  assert.equal(reconciled.config,gatewayHeader+activePeer,'only the deleted host block and its marker are removed')
  assert.deepEqual(reconciled.removedNodeIds,[deletedId]);assert.equal(reservations.size,2,'tombstone reservations remain')
  assert.equal(reconcileArchivedGatewayPeers(reconciled.config,reservations,originalNodes).config,reconciled.config)
  assert.equal(reconcileArchivedGatewayPeers(archived,reservations,originalNodes.map(node=>node.hostId===null?node:{...node,deletedAt:new Date()})).config,reconciled.config, 'hidden task history must not remove the current Host management route')
  assert.throws(()=>reconcileArchivedGatewayPeers(archived,reservations,originalNodes.slice(0,1)),/IDENTITY_CHANGED/)
  assert.throws(()=>reconcileArchivedGatewayPeers(archived,reservations,originalNodes.map(node=>({...node,deletedAt:null}))),/IDENTITY_CHANGED/)
  assert.throws(()=>reconcileArchivedGatewayPeers(archived+activePeer,reservations,originalNodes),/IDENTITY_CHANGED/)
  assert.throws(()=>reconcileArchivedGatewayPeers(archived.replace('10.253.240.3/32','10.253.240.2/32'),reservations,originalNodes),/IDENTITY_CHANGED/)
  assert.throws(()=>reconcileArchivedGatewayPeers(gatewayHeader+deletedPeer,reservations,originalNodes),/MISSING_ROUTES/)
  for(const [message,code] of [
    ['pg_restore: error: unsupported version (1.99) in file header','OSS_DATABASE_ARCHIVE_INVALID'],
    ['pg_restore: error: input file is too short','OSS_DATABASE_ARCHIVE_INVALID'],
    ['pg_dump: error: permission denied for table customers','OSS_DATABASE_TOOL_PERMISSION_DENIED'],
    ['connection to server failed: FATAL: password authentication failed for user private-user','OSS_DATABASE_TOOL_PERMISSION_DENIED'],
    ['pg_restore: error: could not write: No space left on device','OSS_DATABASE_STORAGE_FULL'],
    ['connection to server at localhost failed: Connection refused','OSS_DATABASE_UNAVAILABLE'],
    ['pg_restore: error: unknown SQL failure containing private-data','OSS_DATABASE_TOOL_FAILED']]){
    const error=databaseToolFailure(message)
    assert.equal(error.code,code);assert.equal(error.message,code,'private utility diagnostics never enter the task result')
  }
  assert.equal(databaseToolFailure('', 'ENOENT').code,'OSS_DATABASE_TOOL_MISSING')
  assert.equal(databaseToolFailure('', undefined, true).code,'OSS_DATABASE_TOOL_TIMEOUT')
  const replacement = 'DATABASE_URL=target-fixture\nENCRYPTION_KEY=target-fixture-key\nJWT_SECRET=target-session-fixture\nONBOARDING_GATEWAY_HOST=127.0.0.1\nONBOARDING_GATEWAY_FINGERPRINT=SHA256:' + 'A'.repeat(43) + '\nONBOARDING_WG_ENDPOINT=gateway.example.com:51820\n'
  const oldEnvironment = 'DATABASE_URL=old-fixture\nENCRYPTION_KEY=original-fixture-key\nJWT_SECRET=old-session-fixture\nONBOARDING_GATEWAY_FINGERPRINT=SHA256:' + 'B'.repeat(43) + '\n'
  const mapped = parseEnv(mergeBackupEnvironment(replacement, oldEnvironment, '[Interface]\nListenPort = 51999\n[Peer]\nPublicKey = fixture\n'))
  assert.equal(mapped.ONBOARDING_WG_ENDPOINT, 'gateway.example.com:51999')
  assert.equal(mapped.ONBOARDING_GATEWAY_FINGERPRINT, 'SHA256:' + 'A'.repeat(43), 'B must retain its own verified SSH host identity')
  assert.equal(mapped.JWT_SECRET, 'target-session-fixture'); assert.equal(mapped.DATABASE_URL, 'target-fixture')
  assert.equal(mapped.ENCRYPTION_KEY, 'original-fixture-key')
  assert.throws(() => mergeBackupEnvironment(replacement, oldEnvironment, '[Interface]\nListenPort = 0\n'), /OSS_GATEWAY_CONFIG_UNSUPPORTED/)
  assert.throws(() => mergeBackupEnvironment(replacement, oldEnvironment, '[Peer]\nListenPort = 51999\n'), /OSS_GATEWAY_CONFIG_UNSUPPORTED/)
  assert.throws(() => mergeBackupEnvironment(replacement.replace('127.0.0.1', 'gateway.example.com'), oldEnvironment, '[Interface]\nListenPort = 51999\n'), /OSS_GATEWAY_MAPPING_REQUIRED/)
  const localPair=generateKeyPairSync('ed25519')
  const rawLocal=localPair.publicKey.export({format:'der',type:'spki'}).subarray(-32)
  const sshPublic=Buffer.concat([Buffer.from([0,0,0,11]),Buffer.from('ssh-ed25519'),Buffer.from([0,0,0,32]),rawLocal]).toString('base64')
  const blankB='DATABASE_URL=target-fixture\nENCRYPTION_KEY=target-fixture-key\nJWT_SECRET=target-session-fixture\n'
  const originalA=oldEnvironment+'ONBOARDING_WG_ENDPOINT=original-gateway.example.com:51999\n'
  const discovered=localRecoveryGateway(blankB,originalA,`ssh-ed25519 ${sshPublic}`,'port 2222\nhostkey /etc/ssh/ssh_host_ed25519_key\n')
  const automaticLocal=parseEnv(mergeBackupEnvironment(blankB,originalA,'[Interface]\nListenPort = 51999\n',undefined,discovered))
  assert.equal(automaticLocal.ONBOARDING_GATEWAY_HOST,'127.0.0.1');assert.equal(automaticLocal.ONBOARDING_GATEWAY_PORT,'2222')
  assert.equal(automaticLocal.ONBOARDING_WG_ENDPOINT,'original-gateway.example.com:51999')
  assert.equal(automaticLocal.ONBOARDING_GATEWAY_FINGERPRINT,discovered.fingerprint)
  assert.equal(automaticLocal.DATABASE_URL,'target-fixture');assert.equal(automaticLocal.JWT_SECRET,'target-session-fixture')
  assert.equal(localRecoveryGateway(blankB,originalA,`ssh-ed25519 ${sshPublic}`,'port 2222\nhostkey /etc/ssh/ssh_host_ed25519_key\n','saved-in-database.example.com:51820').hostname,'saved-in-database.example.com')
  assert.throws(()=>localRecoveryGateway(blankB,originalA,`ssh-ed25519 ${sshPublic}`,'port 22\n'),/SSH_IDENTITY_MISSING/)
  assert.throws(()=>localRecoveryGateway(blankB,oldEnvironment,`ssh-ed25519 ${sshPublic}`,'port 22\n'),/DOMAIN_MISSING/)
  assert.throws(()=>localRecoveryGateway(blankB,originalA.replace('original-gateway.example.com','192.0.2.10'),`ssh-ed25519 ${sshPublic}`,'port 22\n'),/DOMAIN_MISSING/)
  assert.throws(()=>localRecoveryGateway(blankB,originalA,`ssh-ed25519 ${sshPublic}`,'port 22\nport 2222\n'),/SSH_AMBIGUOUS/)
  assert.throws(()=>localRecoveryGateway(blankB+'ONBOARDING_GATEWAY_HOST=external.example.test\n',originalA,`ssh-ed25519 ${sshPublic}`,'port 22\n'),/MAPPING_REQUIRED/)
  const signing = generateKeyPairSync('ed25519'), signingPem = signing.privateKey.export({ type: 'pkcs8', format: 'pem' }).toString()
  const signingPublic = createPublicKey(signing.privateKey).export({ type: 'spki', format: 'der' }).subarray(12).toString('base64')
  const platform = randomUUID(), packageSigningKey = Buffer.alloc(32, 7).toString('base64')
  const identity = { schemaVersion: 1, platformId: platform, signingKeyId: controllerSigningKeyId(signingPublic), packageSigningKey }
  const oldController = { schemaVersion: 2, platformId: platform, signingKeyPath: '/var/lib/incudal-gateway-controller/signing.pem',
    signingKeyId: identity.signingKeyId, packageSigningKey, components: { arm64: { directory: '/old-source-package', version: '1.7.1', sourceCommit: 'a'.repeat(40) } } }
  const replacementController = { ...oldController, platformId: randomUUID(), components: { arm64: { directory: '/var/lib/incudal-gateway-components/' + 'b'.repeat(64), version: '1.7.1', sourceCommit: 'b'.repeat(40) } } }
  const preparedController = restoreControllerIdentity(signingPem, JSON.stringify(identity), JSON.stringify(oldController), JSON.stringify(replacementController))
  assert.equal(preparedController.privatePem, signingPem); assert.equal(preparedController.platformId, platform)
  assert.deepEqual(JSON.parse(preparedController.enrollment).components, replacementController.components, 'only verified replacement component paths may survive recovery')
  assert.equal(parseEnv(mergeBackupEnvironment(replacement, oldEnvironment + 'GATEWAY_PLATFORM_ID=' + platform + '\n', undefined, platform)).GATEWAY_PLATFORM_ID, platform)
  assert.throws(() => mergeBackupEnvironment(replacement, oldEnvironment, undefined, platform), /OSS_CONTROLLER_PLATFORM_MISMATCH/)
  assert.throws(() => restoreControllerIdentity(signingPem, JSON.stringify({ ...identity, signingKeyId: 'key_' + 'f'.repeat(64) }), JSON.stringify(oldController), JSON.stringify(replacementController)), /OSS_CONTROLLER_TRUST_MISMATCH/)
  assert.throws(() => restoreControllerIdentity(signingPem, JSON.stringify(identity), JSON.stringify(oldController), JSON.stringify({ ...replacementController, packageSigningKey: Buffer.alloc(32, 9).toString('base64') })), /OSS_CONTROLLER_TRUST_MISMATCH/)
  assert.throws(() => restoreControllerIdentity(signingPem, JSON.stringify(identity), JSON.stringify(oldController), JSON.stringify({ ...replacementController, components: { arm64: { ...replacementController.components.arm64, directory: '/tmp/untrusted' } } })), /OSS_CONTROLLER_COMPONENTS_INVALID/)
  assertBackupVersion('1.6.8', '1.7.1')
  assertBackupVersion('v1.7.1', '1.7.1')
  assertBackupVersion('preview-abcdef1', 'preview-abcdef1')
  assertBackupVersion('v1.8.14-test.abcdef1', 'v1.8.14-test.abcdef1')
  for (const target of ['v1.8.14-test.abcdef2', 'v1.8.14', 'v1.8.15-test.abcdef1']) {
    assert.throws(() => assertBackupVersion('v1.8.14-test.abcdef1', target), /OSS_APP_VERSION_UNSUPPORTED/)
  }
  assert.throws(() => assertBackupVersion('v1.8.14', 'v1.8.14-test.abcdef1'), /OSS_APP_VERSION_UNSUPPORTED/)
  for (const invalid of ['v1.9007199254740993.0-test.abcdef1', 'v01.8.14-test.abcdef1', 'v1.8.14-test.']) {
    assert.throws(() => assertBackupVersion(invalid, invalid), /OSS_APP_VERSION_UNSUPPORTED/)
  }
  assert.throws(() => assertBackupVersion('preview-abcdef1', 'preview-abcdef2'), /OSS_APP_VERSION_UNSUPPORTED/)
  assert.throws(() => assertBackupVersion('1.7.2', '1.7.1'), /OSS_BACKUP_VERSION_NEWER/)
  for (const source of ['2.0.0', '1.7.1-rc.1', 'unknown', '1.9007199254740993.0']) assert.throws(() => assertBackupVersion(source, '1.7.1'), /OSS_APP_VERSION_UNSUPPORTED/)
  assert.throws(() => assertBackupVersion('0.6.1', '0.7.1'), /OSS_APP_VERSION_UNSUPPORTED/)
  const migrationFixture = join(workspace, 'migration-app/server/prisma/migrations/202610150001_fixture')
  await import('node:fs/promises').then(fs => fs.mkdir(migrationFixture, { recursive: true }))
  const migrationSql = 'CREATE FUNCTION example() RETURNS void LANGUAGE plpgsql AS $$\nBEGIN\n  RETURN;\nEND;\n$$;\n'
  await writeFile(join(migrationFixture, 'migration.sql'), migrationSql)
  const releaseRows = await releaseMigrations(join(workspace, 'migration-app'))
  assert.equal(releaseRows[0].acceptedChecksums.length, 2)
  for (const checksum of releaseRows[0].acceptedChecksums) assertMigrationHistory([{ migration_name: releaseRows[0].name, checksum }], releaseRows, true)
  assertMigrationHistory([], releaseRows)
  assert.throws(() => assertMigrationHistory([], releaseRows, true), /OSS_MIGRATION_HISTORY_MISMATCH/)
  assert.throws(() => assertMigrationHistory([{ migration_name: releaseRows[0].name, checksum: 'f'.repeat(64) }], releaseRows), /OSS_MIGRATION_HISTORY_MISMATCH/)
  assert.throws(() => assertMigrationHistory([{ migration_name: 'unknown', checksum: releaseRows[0].checksum }], releaseRows), /OSS_MIGRATION_HISTORY_MISMATCH/)
  assert.equal(normalizedReleaseSchema(migrationSql.replace(/\n/g, '\r\n'), releaseRows).replace(/\r\n/g, '\n'), migrationSql)
  const unknownBody = "SELECT $$unknown\r\nvalue$$;"
  assert.equal(normalizedReleaseSchema(unknownBody, releaseRows), unknownBody, 'unknown SQL or literal bytes must remain unchanged')
  assert.equal(releaseMigrationHash(releaseRows), releaseMigrationHash(releaseRows.map(r => ({ ...r, acceptedChecksums: r.acceptedChecksums.slice().reverse() }))))
  const realRelease = await releaseMigrations(resolve(import.meta.dirname, '../..'))
  assert.ok(realRelease.length > 200, 'release migration catalog must include the full historical schema')
  const newlineMigration = realRelease.find(row => row.name === '202610150001_host_pool_checkout')!
  assert.ok(newlineMigration.acceptedChecksums.includes('2917406bac0323defb81c040c3813bd39ad32cce77874e64b6e1dca4b0afee6f'))
  assert.ok(newlineMigration.acceptedChecksums.includes('5b6ad43ac8e41c1080633c7d501e765a7f83f7b0030a47048361400cbab089a8'))
  const peerKey = 'a'.repeat(43) + '=', otherKey = 'b'.repeat(43) + '='
  const gatewayConfig = `[Interface]\nPrivateKey = test-controller-identity\nAddress = 10.253.240.1/24\n[Peer]\nPublicKey = ${peerKey}\nAllowedIPs = 10.253.240.2/32\n`
  assert.ok(retainGatewayEndpoints(gatewayConfig, gatewayConfig, `${peerKey}\t192.0.2.1:51820\n`).includes('Endpoint = 192.0.2.1:51820'))
  assert.ok(retainGatewayEndpoints(gatewayConfig, gatewayConfig, `${peerKey}\t[2001:db8::1]:51820\n`).includes('Endpoint = [2001:db8::1]:51820'))
  for (const endpoint of ['(none)', '999.0.0.1:51820', '192.0.2.1:65536', '192.0.2.1:0', 'malicious;command:22']) assert.equal(retainGatewayEndpoints(gatewayConfig, gatewayConfig, `${peerKey}\t${endpoint}\n`), gatewayConfig)
  assert.equal(retainGatewayEndpoints(gatewayConfig, gatewayConfig.replace('test-controller-identity', 'other-identity'), `${peerKey}\t192.0.2.1:51820\n`), gatewayConfig.replace('test-controller-identity', 'other-identity'))
  assert.equal(retainGatewayEndpoints(gatewayConfig, gatewayConfig.replace(peerKey, otherKey), `${peerKey}\t192.0.2.1:51820\n`), gatewayConfig.replace(peerKey, otherKey))
  const fixedGateway = gatewayConfig + 'Endpoint = 192.0.2.2:51820\n'
  assert.equal(retainGatewayEndpoints(gatewayConfig, fixedGateway, `${peerKey}\t192.0.2.1:51820\n`), fixedGateway)
  const secret = sealSecret('test-password-123')
  assert.equal(openSecret(secret), 'test-password-123')
  assert.throws(() => openSecret('plaintext'), /OSS_SECRET_DECRYPT_FAILED/)
  const config = normalizeConfig({ enabled: false, region: 'oss-cn-hangzhou', bucket: 'test-backup-bucket', prefix: 'backups/', accessKeyId: 'TestAccessKeyId', accessKeySecret: 'TestSecretValue', backupPassword: 'test-password-123', intervalHours: 72, retention: 1 })
  assert.equal(config.nextRunAt, null)
  assert.ok(!JSON.stringify(publicConfig(config)).includes('TestSecretValue'))
  assert.ok(!('backupPassword' in publicConfig(config)))
  assert.throws(() => normalizeConfig({ ...config, enabled: true, accessKeySecret: '', backupPassword: '' }, config))
  // Connection settings can be saved before a bucket or encryption password is chosen.
  const credentialsInput = { enabled: false, region: 'oss-cn-hangzhou', bucket: '', prefix: 'backups/', accessKeyId: 'TestAccessKeyId', accessKeySecret: 'TestSecretValue', backupPassword: '', intervalHours: 24, retention: 3 }
  const credentials = normalizeConfig(credentialsInput)
  assert.equal(credentials.bucket, '')
  assert.equal(credentials.backupPassword, '')
  assert.equal(publicConfig(credentials).hasAccessKeySecret, true)
  assert.equal(publicConfig(credentials).hasBackupPassword, false)
  assert.throws(() => normalizeConfig({ ...credentialsInput, accessKeySecret: '' }), /OSS_CREDENTIAL_REQUIRED/)
  credentials.testedRevision = credentials.revision
  const retainedCredentials = normalizeConfig({ ...credentialsInput, revision: credentials.revision, accessKeySecret: '' }, credentials)
  assert.equal(openSecret(retainedCredentials.accessKeySecret), 'TestSecretValue')
  assert.throws(() => normalizeConfig({ ...credentialsInput, revision: credentials.revision, enabled: true, accessKeySecret: '' }, credentials), /OSS_BUCKET_REQUIRED/)
  const bucketSettings = normalizeConfig({ ...credentialsInput, revision: credentials.revision, bucket: config.bucket, accessKeySecret: '' }, credentials)
  assert.equal(bucketSettings.testedRevision, null, 'choosing a bucket invalidates the account-only test')
  bucketSettings.testedRevision = bucketSettings.revision
  assert.throws(() => normalizeConfig({ ...credentialsInput, revision: bucketSettings.revision, bucket: config.bucket, enabled: true, accessKeySecret: '' }, bucketSettings), /OSS_BACKUP_PASSWORD_REQUIRED/)
  const passwordSettings = normalizeConfig({ ...credentialsInput, revision: bucketSettings.revision, bucket: config.bucket, accessKeySecret: '', backupPassword: 'test-password-123' }, bucketSettings)
  assert.equal(passwordSettings.testedRevision, null)
  passwordSettings.testedRevision = passwordSettings.revision
  const enabledSettings = normalizeConfig({ ...credentialsInput, revision: passwordSettings.revision, bucket: config.bucket, enabled: true, accessKeySecret: '', backupPassword: '' }, passwordSettings)
  assert.equal(enabledSettings.testedRevision, enabledSettings.revision)
  assert.ok(enabledSettings.nextRunAt)
  const credentialsTransport = new AliyunOssClient(credentials)
  let accountTests = 0
  credentialsTransport.listBuckets = async () => { accountTests++; return { buckets: [], nextCursor: null } }
  credentialsTransport.assertBackupBucket = async () => { throw new Error('account test must not probe a bucket') }
  try {
    await credentialsTransport.test(credentials)
    assert.equal(accountTests, 1)
    await assert.rejects(credentialsTransport.listObjects(''), /OSS_BUCKET_REQUIRED/)
    await assert.rejects(credentialsTransport.backups('backups/'), /OSS_BUCKET_REQUIRED/)
  } finally { credentialsTransport.close() }
  const bucketTransport = new AliyunOssClient(bucketSettings)
  bucketTransport.listBuckets = async () => { throw new Error('selected bucket must not use account-only test') }
  bucketTransport.assertBackupBucket = async () => { throw new BackupError('OSS_AccessDenied') }
  try { await assert.rejects(bucketTransport.test(bucketSettings), /OSS_AccessDenied/) } finally { bucketTransport.close() }
  for (const [code, expected] of [['ENOENT', 'OSS_STATE_NOT_INITIALIZED'], ['EACCES', 'OSS_STATE_PERMISSION_DENIED'], ['EROFS', 'OSS_STATE_PERMISSION_DENIED'], ['ENOSPC', 'OSS_STATE_DISK_FULL'], ['ENOTFOUND', 'OSS_NETWORK_FAILED'], ['ETIMEDOUT', 'OSS_NETWORK_FAILED'], ['AccessDenied', 'OSS_AccessDenied']]) {
    const failure = sanitizedOssError({ code, message: 'sensitive fixture details' })
    assert.equal(failure.code, expected)
    assert.ok(!failure.message.includes('sensitive fixture details'))
  }
  assert.equal(sanitizedOssError({}).code, 'OSS_OPERATION_FAILED')
  // Keep the installed SDK's V4 signer and replace only its outbound HTTP transport.
  // Empty prefix= fails against OSS V4; browsing the root must omit that query key.
  const listingTransport = new AliyunOssClient(config)
  const listingRequests: URL[] = []
  ;(listingTransport.client as any).urllib = { request: async (url: string, options: any) => {
    const requestUrl = new URL(url)
    assert.ok(options.headers.authorization.startsWith('OSS4-HMAC-SHA256 '))
    assert.ok(!requestUrl.searchParams.has('prefix') || requestUrl.searchParams.get('prefix') !== '')
    listingRequests.push(requestUrl)
    return { status: 200, headers: {}, data: Buffer.from('<ListBucketResult><IsTruncated>false</IsTruncated><KeyCount>0</KeyCount></ListBucketResult>') }
  } }
  try {
    assert.deepEqual(await listingTransport.listObjects(''), { directories: [], objects: [], nextCursor: null })
    assert.equal(listingRequests[0].searchParams.has('prefix'), false)
    assert.equal(listingRequests[0].searchParams.get('list-type'), '2')
    assert.equal(listingRequests[0].searchParams.get('delimiter'), '/')
    await listingTransport.listObjects('nested', 'fixture+cursor/=')
    assert.equal(listingRequests[1].searchParams.get('prefix'), 'nested/')
    assert.equal(listingRequests[1].searchParams.get('continuation-token'), 'fixture+cursor/=')
  } finally { listingTransport.close() }
  for (const prefix of ['../escape', '/absolute', 'a/../b', 'a\\b', 'a//b', 'a%2fb', 'a\0b']) assert.throws(() => validatePrefix(prefix))
  assert.equal(validatePrefix('backups'), 'backups/')
  assert.equal(nextScheduledTime('2026-01-30T08:00:00Z', 72, Date.parse('2026-01-30T08:00:00Z')), '2026-02-02T08:00:00.000Z')
  assert.equal(nextScheduledTime('2026-01-30T08:00:00Z', 72, Date.parse('2026-02-08T09:00:00Z')), '2026-02-11T08:00:00.000Z')
  for (const url of ['/api/health', '/api/auth/me', '/api/system-config/public?login=1', '/api/oauth/providers']) assert.equal(recoveryRequestAllowed('GET', url), true)
  assert.equal(recoveryRequestAllowed('POST', '/api/auth/check-2fa'), true)
  assert.equal(recoveryRequestAllowed('POST', '/api/auth/login'), true)
  for (const url of ['/api/instances', '/api/users', '/api/host-onboarding/inventory', '/api/admin/system-update/version', '/api/oauth/github/callback', '/api/agent/heartbeat', '/api/auth/register', '/api/ws', '/api/admin/system-update/start']) {
    for (const method of ['GET', 'POST', 'PUT', 'DELETE']) assert.equal(recoveryRequestAllowed(method, url), false)
  }
  assert.equal(recoveryRequestAllowed('POST', '/api/system-config/public'), false)
  assert.equal(validAssetName('certs/onboarding-gateway.key.pub'), true)
  assert.equal(validAssetName('certs/../../authorized_keys.pub'), false)
  assert.equal(validAssetName('database-globals.sql'), true)
  assert.equal(validAssetName('database-integrity.json'), true)
  assert.equal(validAssetName('retirements/11111111-1111-4111-8111-111111111111-22222222-2222-4222-8222-222222222222.json'), true)
  assert.equal(validAssetName('retirements/../../authorized_keys'), false)
  const firstDump = '\\restrict RandomKey1\nCREATE ROLE example;\n\\unrestrict RandomKey1\n'
  const nextDump = '\\restrict RandomKey2\nCREATE ROLE example;\n\\unrestrict RandomKey2\n'
  assert.equal(normalizedDumpHash(firstDump), normalizedDumpHash(nextDump))
  assert.notEqual(normalizedDumpHash(firstDump), normalizedDumpHash(nextDump.replace('CREATE ROLE example;', 'CREATE ROLE different;')))
  const dumpToolchain = { databaseVersion: '16.15 (Debian 16.15-1.pgdg13+2)', dumpVersion: '16.15 (Debian 16.15-1.pgdg13+2)' }
  const databaseRuntime=await readFile(new URL('../src/services/platform-backup-database.ts',import.meta.url),'utf8')
  await verifyPgToolProcessIdentity(databaseRuntime)
  assert.ok(databaseRuntime.includes("NODE_ENV: 'production', JITI_FS_CACHE:'false'"),'root staging migrations must not write executable TypeScript caches into the installed release')
  const prismaRuntime=await readFile(new URL('../src/db/prisma.ts',import.meta.url),'utf8')
  assert.ok(prismaRuntime.includes('...utcPostgresPoolConfig(process.env.DATABASE_URL)'),'Prisma must use the UTC connection configuration')
  assert.equal((databaseRuntime.match(/\.\.\.utcPostgresPoolConfig\(url.toString\(\)\)/g)||[]).length,2,'backup query and recovery transaction must use the same UTC connection configuration')
  const pgFixture = 'postgresql://fixture:fixture@127.0.0.1:55449/fixture?application_name=fixture&connect_timeout=15'
  const pgCases = [
    { url: pgFixture, expected: '-c timezone=UTC' },
    { url: pgFixture + '&options=' + encodeURIComponent('-c timezone=Asia/Shanghai'), expected: '-c timezone=Asia/Shanghai -c timezone=UTC' },
    { url: pgFixture + '&options=' + encodeURIComponent('-c statement_timeout=7000 -c application_name=two\\ words'), expected: '-c statement_timeout=7000 -c application_name=two\\ words -c timezone=UTC' },
    { url: pgFixture + '&options=' + encodeURIComponent('-c application_name=trailing\\'), expected: '-c application_name=trailing -c timezone=UTC' },
    { url: pgFixture + '&options=' + encodeURIComponent('-c application_name=one\\\\two'), expected: '-c application_name=one\\\\two -c timezone=UTC' },
    { url: pgFixture + '&options=' + encodeURIComponent('-c timezone=Asia/Tokyo') + '&options=' + encodeURIComponent('-c statement_timeout=8000'), expected: '-c statement_timeout=8000 -c timezone=UTC' },
    { url: pgFixture + '&options=', expected: '-c timezone=UTC' },
  ]
  for (const entry of pgCases) {
    const config = utcPostgresPoolConfig(entry.url)
    const client = new Client(config) as unknown as { connectionParameters: { options: string; application_name: string; connectionTimeoutMillis: number } }
    assert.equal(client.connectionParameters.options, entry.expected, 'the actual pg client must retain valid options and apply UTC last')
    assert.equal(client.connectionParameters.application_name, 'fixture')
    assert.equal(new URL(config.connectionString!).searchParams.has('options'), false, 'the connection URL must not override the UTC options')
  }
  assert.throws(() => utcPostgresPoolConfig(pgFixture + '&options=' + encodeURIComponent('\\')), /^Error: POSTGRES_OPTIONS_INVALID$/)
  assert.throws(() => utcPostgresPoolConfig('postgresql://private-fixture@[invalid'), /^Error: POSTGRES_CONNECTION_INVALID$/)
  const publicBlock='\n--\n-- Name: public; Type: SCHEMA; Schema: -; Owner: -\n--\n\n-- *not* creating schema, since initdb creates it\n'
  const plain='SET row_security = off;\n\nSET default_table_access_method = heap;\nCREATE TABLE test(id integer);'
  const withPublic='SET row_security = off;\n'+publicBlock+'\nSET default_table_access_method = heap;\nCREATE TABLE test(id integer);'
  assert.equal(normalizePublicSchemaPrologue('\n'+withPublic),'\n'+plain)
  assert.equal(publicSchemaFingerprint('\n'+plain,normalizedDumpHash('\n'+withPublic)),normalizedDumpHash('\n'+withPublic),'legacy signed literal comment remains compatible')
  assert.notEqual(publicSchemaFingerprint('\n'+plain.replace('id integer','id text'),normalizedDumpHash('\n'+withPublic)),normalizedDumpHash('\n'+withPublic),'SQL type change still fails the old authenticated hash')
  const sameCommentInFunction='\n'+plain+'\nCREATE FUNCTION banner() RETURNS text LANGUAGE sql AS $$ SELECT '+JSON.stringify(publicBlock)+' $$;'
  assert.equal(normalizePublicSchemaPrologue(sameCommentInFunction),sameCommentInFunction,'a function string resembling generated comments is never removed')
  const typesFirst='\n'+withPublic.replace('SET default_table_access_method = heap;','-- types before tables\nCREATE TYPE state AS ENUM (\'paid\');\nSET default_table_access_method = heap;')
  const typesCanonical='\n'+plain.replace('SET default_table_access_method = heap;','-- types before tables\nCREATE TYPE state AS ENUM (\'paid\');\nSET default_table_access_method = heap;')
  assert.equal(normalizePublicSchemaPrologue(typesFirst),typesCanonical,'types/functions may precede tables in the complete platform schema')
  const changedPrologue='\n'+withPublic.replace('since initdb creates it','since a different policy creates it')
  assert.equal(normalizePublicSchemaPrologue(changedPrologue),changedPrologue,'only the exact pg_dump cosmetic block is equivalent')
  assert.equal(normalizePublicSchemaPrologue(withPublic+'\nCREATE FUNCTION text() RETURNS text LANGUAGE sql AS $$ SELECT '+JSON.stringify(publicBlock)+' $$;'),withPublic+'\nCREATE FUNCTION text() RETURNS text LANGUAGE sql AS $$ SELECT '+JSON.stringify(publicBlock)+' $$;')
  const schemaBody = "CREATE TABLE example (id bigint);\nCREATE FUNCTION example_banner() RETURNS text LANGUAGE sql AS $$ SELECT '-- Dumped by pg_dump version 16.15 (Ubuntu fixture)' $$;\n"
  const schemaHeader = `--\n-- PostgreSQL database dump\n--\n\n\\restrict SchemaKey\n\n-- Dumped from database version ${dumpToolchain.databaseVersion}\n-- Dumped by pg_dump version ${dumpToolchain.dumpVersion}\n\n`
  const legacySchemaDump = schemaHeader + schemaBody + '\\unrestrict SchemaKey\n'
  const destinationSchemaDump = legacySchemaDump.replaceAll('Debian 16.15-1.pgdg13+2', 'Ubuntu 16.15-1.pgdg24.04+2')
  assert.notEqual(normalizedDumpHash(destinationSchemaDump), normalizedDumpHash(legacySchemaDump))
  const mappedSchemaDump = restoreDumpToolchainHeader(destinationSchemaDump, dumpToolchain)
  assert.equal(normalizedDumpHash(mappedSchemaDump), normalizedDumpHash(legacySchemaDump), 'authenticated source toolchain must preserve legacy schema integrity hashes across distributions')
  assert.ok(mappedSchemaDump.includes(schemaBody), 'toolchain mapping must not rewrite SQL/function-body strings resembling dump headers')
  assert.notEqual(normalizedDumpHash(restoreDumpToolchainHeader(destinationSchemaDump.replace('id bigint', 'id text'), dumpToolchain)), normalizedDumpHash(legacySchemaDump), 'schema changes must remain integrity failures')
  assert.throws(() => restoreDumpToolchainHeader('SELECT 1;\n' + destinationSchemaDump, dumpToolchain), /OSS_DATABASE_DUMP_INVALID/)
  assert.throws(() => restoreDumpToolchainHeader(destinationSchemaDump, { ...dumpToolchain, dumpVersion: '16.15\nDROP TABLE example;' }), /OSS_DATABASE_DUMP_INVALID/)
  const restoreSession = (databaseVersion: string, dumpVersion: string, setting = 'SET transaction_timeout = 0;\n',
    options: { restricted?: boolean; transaction?: boolean; eol?: '\n' | '\r\n' } = {}) => {
    const restriction = options.restricted === false ? '' : '\\restrict FixtureRestore42\n\n'
    const transaction = options.transaction === false ? '' : 'BEGIN;\n\n'
    const text = `--\n-- PostgreSQL database dump\n--\n\n${restriction}-- Dumped from database version ${databaseVersion}\n-- Dumped by pg_dump version ${dumpVersion}\n\n${transaction}SET statement_timeout = 0;\nSET lock_timeout = 0;\nSET idle_in_transaction_session_timeout = 0;\n${setting}SET client_encoding = 'UTF8';\n`
    return options.eol === '\r\n' ? text.replaceAll('\n', '\r\n') : text
  }
  const restoreBody = Buffer.from(
    "COPY public.example (message) FROM stdin;\nSET transaction_timeout = 0;\n" +
    '客户数据库🙂'.repeat(600) +
    "\n\\.\nCREATE FUNCTION restored_message() RETURNS text LANGUAGE sql AS $$ SELECT 'SET transaction_timeout = 0;' $$;\nCOMMIT;\n\\unrestrict FixtureRestore42\n",
    'utf8')
  for (const databaseVersion of ['14.19', '15.14', '16.15 (Ubuntu 16.15-0ubuntu0.24.04.1)']) {
    for (const dumpVersion of ['16.15 (Ubuntu 16.15-0ubuntu0.24.04.1)', '17.7 (Debian 17.7-1.pgdg13+1)', '18.7 (Ubuntu 18.7-1.pgdg24.04+5)']) {
      for (const restricted of [false, true]) for (const transaction of [false, true]) for (const eol of ['\n', '\r\n'] as const) {
        const versions = { databaseVersion, dumpVersion }
        const options = { restricted, transaction, eol }
        const session = Buffer.from(restoreSession(databaseVersion, dumpVersion, undefined, options))
        const source = Buffer.concat([session, restoreBody])
        const original = Buffer.from(source)
        const head = source.subarray(0, 4096)
        const mapped = compatiblePgRestorePrefix(head, versions)
        const restored = Buffer.concat([mapped, source.subarray(head.length)])
        const expected = Buffer.concat([Buffer.from(restoreSession(databaseVersion, dumpVersion, '', options)), restoreBody])
        assert.deepEqual(restored, expected, 'only the unsupported session setting is removed across the actual 4096-byte read boundary')
        assert.deepEqual(source, original, 'compatibility mapping must not modify the authenticated input buffer')
        assert.ok(restored.includes(restoreBody), 'COPY data, UTF-8, SQL function bodies and transaction markers remain byte-for-byte')
        assert.equal(compatiblePgRestorePrefix(mapped, versions), mapped, 'reapplying compatibility after removal returns the same bytes and buffer')
        const noSetting = Buffer.from(restoreSession(databaseVersion, dumpVersion, '', options))
        assert.equal(compatiblePgRestorePrefix(noSetting, versions), noSetting, 'a valid old prologue without the setting remains untouched')
      }
    }
  }
  for (const versions of [
    { databaseVersion: '17.7', dumpVersion: '17.7' },
    { databaseVersion: '17.7', dumpVersion: '18.7' },
    { databaseVersion: '18.7', dumpVersion: '18.7' }
  ]) for (const setting of ['', 'SET transaction_timeout = 0;\n']) {
    const head = Buffer.from(restoreSession(versions.databaseVersion, versions.dumpVersion, setting))
    assert.equal(compatiblePgRestorePrefix(head, versions), head, 'PG17 and later keep supported session settings unchanged')
  }
  const restoreVersions = { databaseVersion: '16.15', dumpVersion: '18.7' }
  const restorePrefix = restoreSession(restoreVersions.databaseVersion, restoreVersions.dumpVersion)
  for (const invalid of [
    'SELECT 1;\n' + restorePrefix,
    restorePrefix.replace('BEGIN;\n\n', 'BEGIN;\nSET LOCAL role = postgres;\n\n'),
    restorePrefix.replace('SET transaction_timeout = 0;\n', 'SET transaction_timeout = 1;\n'),
    restorePrefix.replace('SET transaction_timeout = 0;\n', 'SET transaction_timeout = 0;\nSET transaction_timeout = 0;\n'),
    restorePrefix.replace('Dumped from database version 16.15', 'Dumped from database version 16.14'),
    restorePrefix.replace('\\restrict FixtureRestore42\n\n', '\\restrict FixtureRestore42\n\n\\restrict Duplicate42\n\n'),
    restorePrefix.replace('SET client_encoding', '\\connect incudal\nSET client_encoding'),
    restorePrefix.replace('SET statement_timeout = 0;\n', 'SET statement_timeout = 0;\nSET search_path = public;\n')
  ]) assert.throws(() => compatiblePgRestorePrefix(Buffer.from(invalid), restoreVersions), /OSS_DATABASE_ARCHIVE_INVALID/)
  for (const versions of [
    { databaseVersion: '16.15', dumpVersion: '15.14' },
    { databaseVersion: '16.15', dumpVersion: '19.0' },
    { databaseVersion: '13.20', dumpVersion: '18.7' },
    { databaseVersion: '19.0', dumpVersion: '19.0' }
  ]) assert.throws(() => compatiblePgRestorePrefix(Buffer.from(restorePrefix), versions), /OSS_POSTGRES_VERSION_MISMATCH/)
  for (const dumpVersion of ['18.7\nCOMMIT;', '18.7 (invalid\u0000version)']) {
    assert.throws(() => compatiblePgRestorePrefix(Buffer.from(restorePrefix), { ...restoreVersions, dumpVersion }), /OSS_DATABASE_ARCHIVE_INVALID/)
  }
  let healthClock = 0
  const healthRuntime = {
    now: () => healthClock,
    sleep: async (milliseconds: number) => { healthClock += milliseconds },
    fetch: async (url: string | URL | Request, options?: RequestInit) => {
      assert.equal(url, 'http://127.0.0.1:3001/api/health')
      assert.equal(options?.redirect, 'error')
      return new Response(JSON.stringify({ recoveryHeld: false, businessStartupReady: healthClock >= 45000 }), { status: healthClock >= 45000 ? 200 : 503 })
    }
  }
  await waitForProtectedBackendHealth(false, healthRuntime)
  assert.equal(healthClock, 45000, 'a healthy startup slower than 30 seconds must be allowed before resume is rolled back')
  for (const expectedHeld of [true,false]) for (const readyAt of [95000,590000]) {
    healthClock=0
    await waitForProtectedBackendHealth(expectedHeld,{...healthRuntime,fetch:async(url,options)=>{
      assert.equal(url,'http://127.0.0.1:3001/api/health');assert.equal(options?.redirect,'error')
      return new Response(JSON.stringify({recoveryHeld:expectedHeld,businessStartupReady:healthClock>=readyAt}),{status:healthClock>=readyAt?200:503})
    }})
    assert.equal(healthClock,readyAt,'both protected restore and resumed business allow valid startup within the actual ten-minute service budget')
  }
  healthClock = 0
  await assert.rejects(waitForProtectedBackendHealth(false, { ...healthRuntime, fetch: async () => new Response(JSON.stringify({ recoveryHeld: true })) }), /OSS_PROTECTED_START_FAILED/)
  assert.equal(healthClock, 10*60*1000, 'HTTP success with the wrong protection state must still fail within the bounded startup deadline')
  healthClock=0
  const heartbeatRuntime={now:()=>healthClock,sleep:async(ms:number)=>{healthClock+=ms},
    query:(async()=>[{activated:true,pending:healthClock<30000?'1':'0'}]) as any}
  await waitForRestoredAgentHeartbeats(randomUUID(),heartbeatRuntime)
  assert.equal(healthClock,30000,'restoration waits for a new heartbeat, not a saved online flag')
  healthClock=0
  await assert.rejects(waitForRestoredAgentHeartbeats(randomUUID(),{...heartbeatRuntime,query:(async()=>[{activated:true,pending:'1'}]) as any}),/AGENT_HEARTBEAT_PENDING/)
  assert.equal(healthClock,90000,'a missing heartbeat yields to durable automatic continuation')
  const databaseIntegrity: DatabaseIntegrity = { format: 1, dataEncoding: 'postgres-record-text-v1', database: { encoding: 6, datcollate: 'C.UTF-8', datctype: 'C.UTF-8', datlocprovider: 'c' }, schemaSha256: 'b'.repeat(64), tables: [{ schema: 'public', name: 'orders', kind: 'r', rows: '3', sha256: 'c'.repeat(64) }], sequences: [{ schema: 'public', name: 'orders_id_seq', reference: 'public.orders_id_seq', lastValue: '9007199254740993', isCalled: true }], largeObjects: { objects: '1', pages: '2', sha256: 'd'.repeat(64) } }
  assertDatabaseIntegrity(databaseIntegrity, structuredClone(databaseIntegrity))
  for (const changed of [
    { ...databaseIntegrity, tables: [] },
    { ...databaseIntegrity, tables: [{ ...databaseIntegrity.tables[0], rows: '2' }] },
    { ...databaseIntegrity, tables: [{ ...databaseIntegrity.tables[0], sha256: 'e'.repeat(64) }] },
    { ...databaseIntegrity, schemaSha256: 'e'.repeat(64) },
    { ...databaseIntegrity, sequences: [{ ...databaseIntegrity.sequences[0], lastValue: '9007199254740992' }] },
    { ...databaseIntegrity, largeObjects: { ...databaseIntegrity.largeObjects, sha256: 'e'.repeat(64) } }
  ]) assert.throws(() => assertDatabaseIntegrity(databaseIntegrity, changed), /OSS_DATABASE_INTEGRITY_MISMATCH/)
  assert.throws(() => assertDatabaseIntegrity(databaseIntegrity, { ...databaseIntegrity, database: { ...databaseIntegrity.database, datcollate: 'C' } }), /OSS_DATABASE_LOCALE_MISMATCH/)

  const dump = join(workspace, 'db'), env = join(workspace, 'env'), encrypted = join(workspace, 'payload.enc')
  await writeFile(dump, Buffer.alloc(256 * 1024, 61)); await writeFile(env, 'ENCRYPTION_KEY=test-archive-key\n')
  const metadata = { format: 1 as const, id: randomUUID(), installationId: randomUUID(), version: '1.6.7', createdAt: new Date().toISOString(), migrationHash: 'a'.repeat(64), postgresMajor: 16, databaseBytes: 1024 * 1024 }
  const previewVersion = 'preview-' + 'a'.repeat(7)
  validateManifest({ ...metadata, version: previewVersion, files: [{ name: 'database.dump', size: 1, sha256: 'a'.repeat(64) }, { name: 'runtime.env', size: 1, sha256: 'b'.repeat(64) }] })
  for (const version of ['preview-', 'preview-' + 'a'.repeat(6), 'preview-not-a-commit', 'preview-' + 'a'.repeat(41)]) {
    assert.throws(() => validateManifest({ ...metadata, version, files: [{ name: 'database.dump', size: 1, sha256: 'a'.repeat(64) }, { name: 'runtime.env', size: 1, sha256: 'b'.repeat(64) }] }), /OSS_ARCHIVE_INVALID/)
  }
  assertBackupVersion(previewVersion, previewVersion)
  assert.throws(() => assertBackupVersion(previewVersion, 'preview-' + 'b'.repeat(7)), /OSS_APP_VERSION_UNSUPPORTED/)
  const previewPath = join(workspace, 'preview.enc')
  await encryptBackup([{ name: 'database.dump', path: dump }, { name: 'runtime.env', path: env }], { ...metadata, version: previewVersion }, 'test-password-123', previewPath)
  const previewBackup = await decryptBackup(previewPath, 'test-password-123', join(workspace, 'preview-restored'))
  assert.equal(previewBackup.manifest.version, previewVersion, 'release preview archive must survive authenticated round trip')
  const manifest = await encryptBackup([{ name: 'database.dump', path: dump }, { name: 'runtime.env', path: env }], metadata, 'test-password-123', encrypted)
  const retirementName = 'retirements/11111111-1111-4111-8111-111111111111-22222222-2222-4222-8222-222222222222.json'
  const retirementSource = join(workspace, 'retirement.json'), retirementArchive = join(workspace, 'retirement.enc')
  const retirementContent = JSON.stringify({ registration: { nodePublicKey: Buffer.alloc(32, 22).toString('base64'), managementIp: '10.253.240.2' }, done: true })
  await writeFile(retirementSource, retirementContent)
  await encryptBackup([{ name: 'database.dump', path: dump }, { name: 'runtime.env', path: env }, { name: retirementName, path: retirementSource }], metadata, 'test-password-123', retirementArchive)
  const retirementRestored = await decryptBackup(retirementArchive, 'test-password-123', join(workspace, 'retirement-restored'))
  assert.equal(await readFile(retirementRestored.files.get(retirementName)!, 'utf8'), retirementContent, 'durable gateway retirement receipts survive authenticated OSS archive round trip')
  const gatewayAsset = join(workspace, 'source-gateway.conf'), environmentAsset = join(workspace, 'source-runtime.env'), mappingArchive = join(workspace, 'mapping.enc')
  await writeFile(gatewayAsset, '[Interface]\nListenPort = 51999\n')
  await writeFile(environmentAsset, oldEnvironment)
  const baselineAsset=join(workspace,'gateway-baseline.json')
  await writeFile(baselineAsset,JSON.stringify({version:1,publicKey:'A'.repeat(43)+'='}))
  await encryptBackup([{ name: 'database.dump', path: dump }, { name: 'runtime.env', path: environmentAsset }, { name: 'gateway.conf', path: gatewayAsset }, {name:'gateway-baseline.json',path:baselineAsset}], metadata, 'test-password-123', mappingArchive)
  const mappingDecoded = await decryptBackup(mappingArchive, 'test-password-123', join(workspace, 'mapping-restored'))
  assert.equal(await readFile(mappingDecoded.files.get('gateway-baseline.json')!,'utf8'),await readFile(baselineAsset,'utf8'))
  const mappedArchive = parseEnv(mergeBackupEnvironment(replacement, await readFile(mappingDecoded.files.get('runtime.env')!, 'utf8'), await readFile(mappingDecoded.files.get('gateway.conf')!, 'utf8')))
  assert.equal(mappedArchive.ONBOARDING_WG_ENDPOINT, 'gateway.example.com:51999')
  assert.equal(mappedArchive.ONBOARDING_GATEWAY_FINGERPRINT, 'SHA256:' + 'A'.repeat(43))
  const controllerKey = join(workspace, 'controller.pem'), controllerIdentity = join(workspace, 'controller-identity.json'), controllerEnrollment = join(workspace, 'controller-enrollment.json')
  await writeFile(controllerKey, signingPem); await writeFile(controllerIdentity, JSON.stringify(identity)); await writeFile(controllerEnrollment, JSON.stringify(oldController))
  const controllerArchive = join(workspace, 'controller.enc')
  await encryptBackup([{ name: 'database.dump', path: dump }, { name: 'runtime.env', path: env }, { name: 'controller/signing.pem', path: controllerKey },
    { name: 'controller/identity.json', path: controllerIdentity }, { name: 'controller/enrollment.json', path: controllerEnrollment }], metadata, 'test-password-123', controllerArchive)
  const controllerDecoded = await decryptBackup(controllerArchive, 'test-password-123', join(workspace, 'controller-restored'))
  assert.equal(restoreControllerIdentity(await readFile(controllerDecoded.files.get('controller/signing.pem')!, 'utf8'),
    await readFile(controllerDecoded.files.get('controller/identity.json')!, 'utf8'), await readFile(controllerDecoded.files.get('controller/enrollment.json')!, 'utf8'),
    JSON.stringify(replacementController)).privatePem, signingPem)
  assert.equal(readableZipName('2026-10-21T02:03:04.567Z'), 'payincus-backup-20261021-020304-UTC.zip')
  const readablePath = join(workspace, 'readable.zip')
  const readableSources = [{ name: 'database.dump', path: dump }, { name: 'tables/public/orders.sql', path: env }]
  const readableMeta = await createReadableZip(readableSources, metadata.createdAt, 'test-password-123', readablePath)
  assert.ok(readableMeta.name.endsWith('-UTC.zip'))
  const expectedReadable = await Promise.all(readableSources.map(async f => ({ name: f.name, size: (await readFile(f.path)).length, sha256: await hashFile(f.path) })))
  await verifyReadableZip(readablePath, 'test-password-123', expectedReadable)
  await assert.rejects(verifyReadableZip(readablePath, 'wrong-password', expectedReadable), /OSS_READABLE_ZIP_INVALID/)
  await assert.rejects(verifyReadableZip(readablePath, 'test-password-123', expectedReadable.map(f => ({ ...f, sha256: 'f'.repeat(64) }))), /OSS_READABLE_ZIP_INVALID/)
  const corruptedReadable = join(workspace, 'readable-corrupt.zip'); const rawReadable = await readFile(readablePath); rawReadable[rawReadable.indexOf(Buffer.from('database.dump')) + 70] ^= 1; await writeFile(corruptedReadable, rawReadable)
  await assert.rejects(verifyReadableZip(corruptedReadable, 'test-password-123', expectedReadable), /OSS_READABLE_ZIP_INVALID/)
  const decoded = await decryptBackup(encrypted, 'test-password-123', join(workspace, 'decoded'))
  assert.deepEqual(decoded.manifest, manifest)
  assert.ok(decoded.zipPath)
  const inspectedZip = await openPromise(decoded.zipPath!)
  const zipNames: string[] = []
  for await (const entry of inspectedZip.eachEntry()) zipNames.push(entry.fileName)
  assert.deepEqual(zipNames.sort(), ['database.dump', 'manifest.json', 'runtime.env'])
  assert.equal(await hashFile(decoded.files.get('database.dump')!), await hashFile(dump))
  const wrap = async (plaintext: Buffer, magic: 'PICBKP01' | 'PICBKP02', name: string) => {
    const salt = randomBytes(16), nonce = randomBytes(12), header = Buffer.concat([Buffer.from(magic), salt, nonce])
    const key = scryptSync('test-password-123', salt, 32, { N: 32768, r: 8, p: 1, maxmem: 64 * 1024 ** 2 })
    const cipher = createCipheriv('aes-256-gcm', key, nonce); cipher.setAAD(header)
    const path = join(workspace, name)
    await writeFile(path, Buffer.concat([header, cipher.update(plaintext), cipher.final(), cipher.getAuthTag()]))
    key.fill(0); return path
  }
  const manifestBytes = Buffer.from(JSON.stringify(manifest)), length = Buffer.alloc(4); length.writeUInt32BE(manifestBytes.length)
  const legacy = await wrap(Buffer.concat([length, manifestBytes, await readFile(dump), await readFile(env)]), 'PICBKP01', 'legacy.enc')
  const legacyDecoded = await decryptBackup(legacy, 'test-password-123', join(workspace, 'legacy-decoded'))
  assert.deepEqual(legacyDecoded.manifest, manifest)
  assert.equal(await hashFile(legacyDecoded.files.get('database.dump')!), await hashFile(dump))
  const buildZip = async (extra: 'duplicate' | 'missing' | 'symlink' | 'oversized' | 'hash-mismatch') => {
    const zip = new ZipFile(), chunks: Buffer[] = []
    const collected = (async () => { for await (const chunk of zip.outputStream as Readable) chunks.push(Buffer.from(chunk)); return Buffer.concat(chunks) })()
    zip.addBuffer(manifestBytes, 'manifest.json')
    if (extra !== 'missing') zip.addBuffer(await readFile(dump), 'database.dump', extra === 'symlink' ? { mode: 0o120777 } : {})
    const contents = await readFile(env)
    zip.addBuffer(extra === 'oversized' ? Buffer.alloc(2 * 1024 * 1024) : extra === 'hash-mismatch' ? Buffer.alloc(contents.length, 1) : contents, 'runtime.env')
    if (extra === 'duplicate') zip.addBuffer(contents, 'runtime.env')
    zip.end({ forceZip64Format: true, comment: '' }); return collected
  }
  for (const malformed of ['duplicate', 'missing', 'symlink', 'oversized', 'hash-mismatch'] as const) {
    const file = await wrap(await buildZip(malformed), 'PICBKP02', `${malformed}.enc`)
    const directory = join(workspace, `zip-${malformed}`)
    await assert.rejects(decryptBackup(file, 'test-password-123', directory), /OSS_ARCHIVE_/)
    assert.deepEqual(await readdir(directory), [], 'malformed ZIPs must leave no extracted files')
  }
  await assert.rejects(decryptBackup(encrypted, 'incorrect-password', join(workspace, 'wrong')), /OSS_ARCHIVE_AUTH_FAILED/)
  assert.deepEqual(await readdir(join(workspace, 'wrong')), [])
  const changed = await readFile(encrypted); changed[45] ^= 1
  const corrupt = join(workspace, 'corrupt.enc'); await writeFile(corrupt, changed)
  await assert.rejects(decryptBackup(corrupt, 'test-password-123', join(workspace, 'tampered')), /OSS_ARCHIVE_AUTH_FAILED/)
  assert.deepEqual(await readdir(join(workspace, 'tampered')), [])
  assert.throws(() => validateManifest({ ...manifest, files: [...manifest.files, { name: '../../etc/shadow', size: 0, sha256: 'a'.repeat(64) }] }), /OSS_ARCHIVE_PATH_INVALID/)
  assert.throws(() => validateManifest({ ...manifest, files: [manifest.files[0], manifest.files[0]] }), /OSS_ARCHIVE_PATH_INVALID/)

  // Execute the installed SDK's small PUT and multipart paths. Only the HTTP
  // boundary is replaced; SDK completion callbacks retain their real null shape.
  for (const bytes of [64, 256 * 1024]) {
    const upload = new AliyunOssClient(config), payload = join(workspace, `upload-${bytes}`)
    await writeFile(payload, Buffer.alloc(bytes, 37))
    const requests: Array<{ method: string; object: string }> = []
    ;(upload.client as any).request = async (params: any) => {
      if (params.stream) for await (const _chunk of params.stream) { /* consume local SDK stream */ }
      requests.push({ method: params.method, object: params.object })
      return { res: { status: 200, headers: { etag: 'fixture-etag' } }, data: { UploadId: 'fixture-upload-id' } }
    }
    upload.client.getStream = async () => ({ stream: Readable.from([await readFile(payload)]) } as never)
    let checkpoints = 0
    try {
      const prefix = await upload.upload(config, payload, { ...metadata, bytes, sha256: await hashFile(payload) }, join(workspace, `verify-${bytes}`), async checkpoint => {
        assert.equal(checkpoint.uploadId, 'fixture-upload-id'); checkpoints++
      })
      assert.equal(checkpoints > 0, bytes >= 100 * 1024)
      assert.equal(requests.at(-1)?.object, `${prefix}complete.json`)
      assert.equal(await hashFile(join(workspace, `verify-${bytes}`)), await hashFile(payload))
      // A damaged readback must not publish a completed backup marker.
      requests.length = 0
      upload.client.getStream = async () => ({ stream: Readable.from([Buffer.from('corrupt')]) } as never)
      await assert.rejects(upload.upload(config, payload, { ...metadata, bytes, sha256: await hashFile(payload) }, join(workspace, `bad-verify-${bytes}`)), /OSS_VERIFY_FAILED/)
      assert.ok(!requests.some(r => r.object?.endsWith('/complete.json')))
    } finally { upload.close() }
  }

  const transport = new AliyunOssClient(config)
  const discovery = new AliyunOssClient(config)
  try {
    const prefixes=[`old-root/${randomUUID()}/${randomUUID()}/`,`another-root/${randomUUID()}/${randomUUID()}/`]
    let page=0
    discovery.client.listV2=async(options:any)=>{
      assert.equal(Object.hasOwn(options,'prefix'),false,'whole bucket discovery must omit empty prefix for OSS V4 signing')
      assert.equal(options['continuation-token'],page===0?undefined:'second-page')
      const name=prefixes[page++]+'complete.json'
      return {objects:[{name}],isTruncated:page===1,nextContinuationToken:'second-page'} as never
    }
    discovery.readSmall=async(key:string)=>{const parts=key.split('/');return Buffer.from(JSON.stringify({...metadata,
      installationId:parts[1],id:parts[2],bytes:42,sha256:'a'.repeat(64)}))}
    assert.deepEqual((await discovery.backups('')).map(row=>row.prefix).sort(),prefixes.sort())
    assert.equal(page,2,'old installation backups are discovered across pages without an installation ID')
    page=0
    const invalidPrefix=`old-root/${randomUUID()}/${randomUUID()}/`
    discovery.client.listV2=async(options:any)=>{
      assert.equal(Object.hasOwn(options,'prefix'),false)
      assert.equal(options['continuation-token'],page===0?undefined:'second-page')
      return {objects:page++===0?[{name:prefixes[0]+'complete.json'},{name:invalidPrefix+'complete.json'},{name:'other-app/complete.json'}]:
        [{name:prefixes[1]+'complete.json'}],isTruncated:page===1,nextContinuationToken:'second-page'} as never
    }
    const readIndex=discovery.readSmall.bind(discovery)
    discovery.readSmall=async key=>key===invalidPrefix+'complete.json'?Buffer.from('{broken'):readIndex(key)
    const firstPage=await discovery.discoverBackups()
    assert.equal(firstPage.backups.length,1);assert.equal(firstPage.issues.length,1)
    assert.equal(firstPage.issues[0].prefix,invalidPrefix)
    const secondPage=await discovery.discoverBackups('',firstPage.nextCursor!)
    assert.equal(secondPage.backups.length,1);assert.equal(secondPage.nextCursor,null)
    assert.equal(page,2,'page discovery preserves valid backups and reports broken markers separately')
    discovery.client.listV2=async()=>({objects:[],isTruncated:true,nextContinuationToken:'same'} as never)
    await assert.rejects(discovery.discoverBackups('','same'),/CURSOR_INVALID/)
  }finally{discovery.close()}
  const companion = new AliyunOssClient(config)
  const published: string[] = []
  companion.client.multipartUpload = async (name: string) => { published.push(name); return {} as never }
  companion.client.put = async (name: string) => { published.push(name); return {} as never }
  companion.client.getStream = async (name: string) => ({ stream: Readable.from([await readFile(name.endsWith('.zip') ? readablePath : encrypted)]) } as never)
  try {
    await companion.upload(config, encrypted, { ...metadata, bytes: (await readFile(encrypted)).length, sha256: await hashFile(encrypted), readableZip: readableMeta }, join(workspace, 'both-verify'), undefined, readablePath)
    assert.deepEqual(published.map(name => name.split('/').at(-1)), ['payload.enc', readableMeta.name, 'complete.json'])
    published.length = 0
    companion.client.getStream = async (name: string) => ({ stream: Readable.from([name.endsWith('.zip') ? Buffer.from('bad zip') : await readFile(encrypted)]) } as never)
    await assert.rejects(companion.upload(config, encrypted, { ...metadata, bytes: (await readFile(encrypted)).length, sha256: await hashFile(encrypted), readableZip: readableMeta }, join(workspace, 'both-bad'), undefined, readablePath), /OSS_VERIFY_FAILED/)
    assert.ok(!published.some(name => name.endsWith('/complete.json')), 'ZIP readback failure must never publish success')
  } finally { companion.close() }
  const deleted: string[] = []
  const root = `${config.prefix}${config.installationId}/`
  const entries = [0, 1, 2, 3, 4, 5].map(i => ({ ...metadata, id: randomUUID(), installationId: config.installationId, prefix: `${root}${i}/`, bytes: 1, sha256: 'a'.repeat(64) }))
  // Exercise the real pruning loop with a controlled remote transport.
  transport.assertBackupBucket = async () => {}
  transport.backups = async () => entries
  transport.client.listV2 = async () => ({ objects: [], isTruncated: false } as never)
  transport.client.put = async () => ({} as never)
  transport.client.delete = async name => { deleted.push(name); return {} as never }
  for (const count of [1, 3, 5]) {
    deleted.length = 0
    await transport.retain({ ...config, retention: count }, new Set())
    assert.equal(deleted.length, (entries.length - count) * 3)
    assert.ok(deleted.every(key => key.startsWith(root)))
    assert.ok(deleted[0].endsWith('/complete.json'))
  }
  deleted.length = 0
  await transport.retain(config, new Set(entries.slice(1).map(b => b.prefix)))
  assert.equal(deleted.length, 0)
  transport.assertBackupBucket = async () => { throw new BackupError('OSS_AccessDenied') }
  await assert.rejects(transport.retain(config, new Set()), /OSS_AccessDenied/)
  assert.equal(deleted.length, 0)
  transport.close()
  const prune = new AliyunOssClient(config)
  const oldPrefix = `${root}${randomUUID()}/`
  const pruneDeleted: string[] = []
  prune.assertBackupBucket = async () => {}
  prune.backups = async () => [{ ...metadata, prefix: `${root}${metadata.id}/`, installationId: config.installationId, bytes: 1, sha256: 'a'.repeat(64) }, { ...metadata, prefix: oldPrefix, installationId: config.installationId, bytes: 1, sha256: 'a'.repeat(64) }]
  prune.client.listV2 = async (options: any) => ({ objects: options.prefix === oldPrefix ? [{ name: `${oldPrefix}${readableMeta.name}` }, { name: `${oldPrefix}unrelated.txt` }] : [], isTruncated: false } as never)
  prune.client.put = async () => ({} as never)
  prune.client.delete = async name => { pruneDeleted.push(name); return {} as never }
  try {
    await prune.retain({ ...config, retention: 1 }, new Set())
    assert.ok(pruneDeleted.includes(`${oldPrefix}${readableMeta.name}`))
    assert.ok(!pruneDeleted.includes(`${oldPrefix}unrelated.txt`))
  } finally { prune.close() }

  // Route authorization is checked on every endpoint, including read-only ones.
  process.env.DATABASE_URL = 'postgresql://localhost:5432/payincus_oss_test'
  process.env.PLATFORM_BACKUP_STATE_DIR = join(workspace, 'route-state')
  const { default: Fastify } = await import('fastify')
  // Route dependencies install process-wide auth housekeeping timers. Keep
  // their behavior during this test, but dispose only the timers we imported.
  const originalInterval = globalThis.setInterval
  const intervalMock = mock.method(globalThis, 'setInterval', ((...args: Parameters<typeof setInterval>) => {
    const timer = originalInterval(...args)
    importedIntervals.push(timer)
    return timer
  }) as typeof setInterval)
  let routes: typeof import('../src/routes/admin-aliyun-oss.js').default
  try { routes = (await import('../src/routes/admin-aliyun-oss.js')).default }
  finally { intervalMock.mock.restore() }
  const appServer = Fastify()
  appServer.decorate('authenticateAdmin', async (request: any, reply: any) => {
    if (!request.headers['x-test-user']) return reply.code(401).send({ error: 'Unauthorized' })
    request.user = { id: 1, role: 'admin', username: String(request.headers['x-test-user']) }
  })
  await appServer.register(routes, { prefix: '/api/admin/aliyun-oss' })
  try {
    for (const path of ['/config', '/regions', '/tasks', '/buckets', '/objects', '/backups']) {
      assert.equal((await appServer.inject({ url: `/api/admin/aliyun-oss${path}` })).statusCode, 401)
      assert.equal((await appServer.inject({ url: `/api/admin/aliyun-oss${path}`, headers: { 'x-test-user': 'ordinary-admin' } })).statusCode, 403)
      assert.equal((await appServer.inject({ url: `/api/admin/aliyun-oss${path}`, headers: { 'x-test-user': 'admin', host: 'demoadmin.payincus.com' } })).statusCode, 403)
    }
    const state = await appServer.inject({ url: '/api/admin/aliyun-oss/config', headers: { 'x-test-user': 'admin' } })
    assert.equal(state.statusCode, 200)
    assert.equal(state.json().config, null)
    process.env.PLATFORM_BACKUP_ALLOWED_ADMIN_IDS = 'invalid'
    assert.equal((await appServer.inject({ url: '/api/admin/aliyun-oss/config', headers: { 'x-test-user': 'admin' } })).statusCode, 403)
    delete process.env.PLATFORM_BACKUP_ALLOWED_ADMIN_IDS
  } finally { await appServer.close() }

  const source = await readFile(resolve(import.meta.dirname, '../src/services/platform-backup-worker.ts'), 'utf8')
  assert.ok(source.includes('CONTROLLER_BACKUP_FILES.every(name => files.has(name))'), 'partial controller identity must not be restored')
  assert.ok(source.includes('await verifyControllerEnrollment()') && source.includes("'OSS_CONTROLLER_PLATFORM_MISMATCH'"), 'controller identity and environment must be checked before backup')
  assert.ok(source.includes("files.set('controller/enrollment.json', enrollment)"), 'restore must use prepared replacement component catalog')
  assert.ok(source.indexOf("await client.upload(") < source.indexOf('await client.retain('), 'retention must follow verified upload')
  assert.ok(source.indexOf('await verifyDatabaseBackup(') < source.indexOf('await encryptBackup('), 'a backup must restore and match every source table before encryption or publication')
  const databaseSource = await readFile(resolve(import.meta.dirname, '../src/services/platform-backup-database.ts'), 'utf8')
  await verifyArchiveSealScope(databaseSource)
  const loTarget='incudal_restore_'+'a'.repeat(32),loSql=restoredLargeObjectOwnershipSql(loTarget,'incudal')
  assert.ok(loSql.startsWith(`\\connect "${loTarget}"\nBEGIN;\nSET LOCAL search_path = pg_catalog;`),'LO authorization runs only in the exact staging database, under one local-peer transaction')
  for(const target of ['incudal','postgres','incudal_restore_'+'a'.repeat(31),'incudal_restore_'+'a'.repeat(32)+'\n','incudal_restore_'+'a'.repeat(32)+';DROP DATABASE incudal'])
    assert.throws(()=>restoredLargeObjectOwnershipSql(target,'incudal'),/OSS_DATABASE_LO_RESTORE_SCOPE_INVALID/)
  for(const role of ['postgres','incudal_migrate','other_application','incudal\n','incudal;GRANT'])
    assert.throws(()=>restoredLargeObjectOwnershipSql(loTarget,role),/OSS_DATABASE_LO_RESTORE_SCOPE_INVALID/)
  assert.ok(loSql.includes('datdba=migration_id')&&loSql.includes('pg_auth_members WHERE member IN (runtime_id,migration_id) OR roleid IN (runtime_id,migration_id)')&&
    loSql.includes('rolsuper OR rolcreatedb OR rolcreaterole OR rolreplication OR rolbypassrls'),'unknown database ownership, elevated roles and either direction of membership cannot acquire LO rights')
  assert.ok(loSql.includes('m.lomowner NOT IN (runtime_id,migration_id)')&&loSql.includes('a.grantee NOT IN (runtime_id,migration_id)')&&
    loSql.indexOf('OSS_DATABASE_LO_RESTORE_AUTHORIZATION_INVALID')<loSql.indexOf('ALTER LARGE OBJECT'),'all unknown LO owners/ACLs are rejected before the first ownership write')
  assert.ok(loSql.includes('SELECT oid,lomowner FROM pg_largeobject_metadata ORDER BY oid')&&loSql.includes("GRANT SELECT,UPDATE ON LARGE OBJECT %s TO %I"),'zero-page objects are included and native read/write/delete capability is mapped by original OID')
  assert.ok(!/REASSIGN OWNED|SECURITY DEFINER|lo_compat_privileges|GRANT.*(?:pg_largeobject|incudal_migrate TO)|lo_create\(|lo_unlink\(/i.test(loSql),'mapping must not elevate roles, bypass permissions, grant catalogs or recreate/delete original data')
  const databasePreparation=await readFile(resolve(import.meta.dirname,'../../scripts/harden-database.py'),'utf8')
  assert.ok(databasePreparation.includes("s.classid='pg_catalog.pg_largeobject'::regclass AND s.objsubid=0")&&
    databasePreparation.includes('m.oid=s.objid AND m.lomowner=s.refobjid')&&databasePreparation.includes('s.dbid=(SELECT oid FROM pg_database WHERE datname=current_database())'),
    'hardening exempts only an existing runtime-owned LO in this database; every other ownership boundary remains strict')
  const dumpSource = databaseSource.slice(databaseSource.indexOf('export async function dumpDatabase('), databaseSource.indexOf('export async function restoreDatabase('))
  assert.ok(dumpSource.includes('--snapshot=') && dumpSource.includes('--large-objects') && !dumpSource.includes('--no-privileges') && !dumpSource.includes('--no-owner'), 'full dump must preserve ownership, grants and large objects under the shared snapshot')
  assert.ok(databaseSource.includes('--globals-only') && databaseSource.includes('OSS_DATABASE_FOREIGN_TABLE_UNSUPPORTED'), 'cluster authorization must be archived and silently omitted foreign data rejected')
  assert.ok(source.includes('rollbackJournal(directory)') && source.includes('protectedHealth()'), 'restore needs rollback and protected health verification')
  assert.equal((source.match(/await verifyBackupCompatibility\(/g) || []).length, 2, 'preview and final restore must both verify target compatibility')
  assert.ok(source.includes('raw.migrationHash === manifest.migrationHash') && source.includes('JSON.stringify(expected) === JSON.stringify(compatibility)'), 'authenticated raw history and preview destination identity must be pinned')
  assert.ok(source.indexOf('await verifyRestoredDatabase(staging, expected, directory, \'restore\')') < source.lastIndexOf('await verifyBackupCompatibility(plan.manifest'), 'verify archive data before isolated migrations change restored records')
  assert.ok(databaseSource.includes("/^incudal_(check|restore)_[a-f0-9]{32}$/") && databaseSource.includes("'server/node_modules/prisma/build/index.js'"), 'migration tooling must be trusted and restricted to isolated restore databases')
  assert.equal((source.match(/await createBackupRestoreDatabase\(staging/g) || []).length, 2, 'preview and restore must create staging databases with the authenticated backup locale')
  assert.ok(databaseSource.includes('LC_COLLATE ${quoteLiteral(properties.datcollate)} LC_CTYPE ${quoteLiteral(properties.datctype)}'), 'new-machine recovery must preserve the backup collation instead of inheriting destination defaults')
  assert.ok(source.includes("before-authorized-keys") && source.includes("await chmod(`${INSTALL}/server/certs/onboarding-gateway.key`, 0o640)"), 'gateway recovery must save local authorization and preserve backend key access')
  const app = await readFile(resolve(import.meta.dirname, '../src/app.ts'), 'utf8')
  await verifyAppWorkerLifecycle(app)
  assert.equal((source.match(/await refreshRestoredGateway\(gatewayBefore/g) || []).length, 2, 'restore and rollback must preserve unchanged live management tunnels')
  const gateway = await readFile(resolve(import.meta.dirname, '../src/services/platform-backup-gateway.ts'), 'utf8')
  assert.ok(gateway.includes('if (!reconcileNetwork && active && previous === next) return') && gateway.includes("['syncconf', 'incudal-mgmt', input]"), 'ordinary unchanged restore avoids restart; rollback must reconcile potentially interrupted live state')
  const layout = await readFile(resolve(import.meta.dirname, '../../client/src/components/layout/AppLayout.vue'), 'utf8')
  assert.ok(layout.includes("fetch(buildApiUrl('/health')") && layout.includes('state.recoveryHeld === true'), 'layout must check the public protection state without loading privileged settings')
  assert.ok(layout.includes('<section v-if="recoveryHeld"') && layout.includes('oss.protectionMessage') && layout.includes('<slot v-if="!recoveryHeld || (isAdminEntry && route.name === \'admin-aliyun-oss\')"'), 'held business pages must show recovery guidance instead of misleading empty lists while keeping recovery controls reachable')
  assert.ok(app.indexOf('if (recoveryHeld()) {') < app.indexOf('await initPrismaDatabase('), 'recovery gate precedes initialization and background jobs')
  const helper = await readFile(resolve(import.meta.dirname, '../../deploy/incudal-online-task.sh.example'), 'utf8')
  assert.ok(helper.includes('flock -n 9') && helper.includes('verify_manifest'), 'privileged workers must serialize with OTA and verify code')
  const backupAdmission = helper.slice(helper.indexOf('  platform-backup)'), helper.indexOf('  harden)'))
  assert.ok(backupAdmission.includes('flock -w 30 -E 75 9') && backupAdmission.indexOf('flock -w') < backupAdmission.indexOf('verify_manifest'), 'recovery continuation must wait boundedly for the prior root worker before verifying or executing code')
  const recoveryWorker = await readFile(resolve(import.meta.dirname, '../src/services/platform-backup-worker.ts'), 'utf8')
  assert.ok(recoveryWorker.includes('await pgQuery(QUARANTINE_RESTORED_GATEWAY_TASKS_SQL, [], staging)') &&
    recoveryWorker.indexOf('await pgQuery(QUARANTINE_RESTORED_GATEWAY_TASKS_SQL, [], staging)') < recoveryWorker.indexOf("journal.stage = 'switching'"),
  'restored text-status gateway tasks and bootstrap grants must be quarantined in staging before activation')
  const installer = await readFile(resolve(import.meta.dirname, '../../scripts/install-platform-backup.sh'), 'utf8')
  assert.ok(installer.includes('/usr/bin/systemctl daemon-reload') && !/^systemctl daemon-reload$/m.test(installer), 'startup installer must bypass the restricted task wrapper using the real systemctl path')
  const release = await readFile(resolve(import.meta.dirname, '../../.github/workflows/release.yml'), 'utf8')
  assert.ok(release.includes('cp scripts/install-platform-backup.sh release/scripts/'), 'release artifacts must include the backup executor installer')
  assert.ok(release.includes('cp scripts/platform-backup-recovery.py scripts/platform-backup-recovery-guide.md release/scripts/'), 'release must carry offline recovery instructions and tool')
  const freshInstall = await readFile(resolve(import.meta.dirname, '../../scripts/smoke-fresh-install.sh'), 'utf8')
  assert.ok(freshInstall.includes('RUN_BACKUP_COMPATIBILITY_DRILL=1') && freshInstall.includes('smoke-platform-backup-compatibility.mjs'), 'both release architectures must run isolated migration compatibility acceptance')
  const recoveryDrill = await readFile(resolve(import.meta.dirname, '../../scripts/smoke-platform-backup.mjs'), 'utf8')
  assert.ok(recoveryDrill.includes('const largeObjects=await createLargeObjectFixture()')&&
    recoveryDrill.includes('await verifyRestoredLargeObjects(largeObjects,true)')&&recoveryDrill.includes('SELECT lo_put($1::oid,0,$2::bytea)')&&
    recoveryDrill.includes('SELECT lo_unlink($1::oid) AS removed')&&recoveryDrill.includes("largeObjectState(preservedSource,fixture)"),
    'real release drill must preserve multi/zero-page OIDs/data, exercise native runtime CRUD and keep the source database unchanged')
  assert.ok(recoveryDrill.includes('if(core.recoveryHeld()){')&&recoveryDrill.includes('mutations wait for actual resume')&&
    recoveryDrill.includes('CREATE TABLE public.${probe}(id integer)')&&recoveryDrill.includes('SET ROLE incudal_migrate'),
    'LO regression keeps protection intact and checks that native data ownership does not restore DDL or role access')
  assert.ok(recoveryDrill.includes('await verifyBackupLocaleDrill()') && recoveryDrill.includes('await ensureBackupLocales([name])') &&
    recoveryDrill.includes('archiveRejected') && recoveryDrill.includes('noRestart:true'),
    'both release architectures must exercise archive-only new locales against the unchanged real postmaster')
  assert.ok(recoveryDrill.includes('CREATE DATABASE incudal OWNER incudal_migrate TEMPLATE template0') &&
    recoveryDrill.includes("'/opt/incudal/scripts/harden-database.py'") && recoveryDrill.includes("'/opt/incudal/scripts/migrate-database.sh'") &&
    recoveryDrill.includes("verifyFinancialDatabaseSeals('incudal', initialEnv.ENCRYPTION_KEY, false, true)"),
    'different-key restore must initialize an independent destination through shipped role/migration tools and reject the source key')
  for (const [sourcePath, publicPath] of [['scripts/platform-backup-recovery.py', 'client/public/recovery/payincus-recovery.py'], ['scripts/platform-backup-recovery-guide.md', 'client/public/recovery/恢复说明.md']]) assert.equal(await readFile(resolve(import.meta.dirname, '../..', sourcePath), 'utf8'), await readFile(resolve(import.meta.dirname, '../..', publicPath), 'utf8'))
  console.log('Platform backup guards passed: authenticated archive, tampering, paths, schedule, retention and restore boundaries.')
} finally {
  for (const timer of importedIntervals) clearInterval(timer)
  if(process.env.DATABASE_URL){const { closePrismaDatabase } = await import('../src/db/prisma.js');await closePrismaDatabase()}
  await rm(workspace, { recursive: true, force: true })
}
