// Disposable GitHub VM only. Runs the original published worker with real PG,
// filesystem, systemd, migration, helper installation and health checks.
// Only the not-yet-published candidate Release HTTP response is local.
import assert from 'node:assert/strict'
import { createHash, randomUUID } from 'node:crypto'
import { createReadStream } from 'node:fs'
import { readFile, writeFile, realpath, lstat, open } from 'node:fs/promises'
import { constants as fileFlags } from 'node:fs'
import { createRequire } from 'node:module'
import { Readable } from 'node:stream'
import { execFile, execFileSync } from 'node:child_process'
import { promisify } from 'node:util'
import { resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { verifyPanelDigest } from './panel-package-signature.mjs'
import { migrateCandidateRepositoryConfiguration } from './finalize-verified-owner-candidate.mjs'
import { hasCompletedRepositoryStartup, hasRecordedRepositoryStartup } from './repository-startup-execution-evidence.mjs'

assert.equal(process.env.GITHUB_ACTIONS, 'true')
assert.equal(process.env.RUNNER_ENVIRONMENT, 'github-hosted')
assert.equal(process.platform, 'linux'); assert.equal(process.getuid(), 0)
const [mode, archiveArg] = process.argv.slice(2)
assert.ok(['migrate', 'before', 'worker', 'rolled-back', 'after', 'root-rollback-prepare', 'root-rollback-wait', 'root-duplicate-after'].includes(mode))
const archive = resolve(archiveArg), stateFile = '/root/incudal-legacy-upgrade.json'
const atomic = await lstat('/opt/incudal/current').then(info => info.isSymbolicLink()).catch(() => false)
let app = await realpath(atomic ? '/opt/incudal/current' : '/opt/incudal')
const require = createRequire(app + '/server/package.json')
const env = require('dotenv').parse(await readFile('/opt/incudal/.env'))
const exec = promisify(execFile)
const hash = bytes => createHash('sha256').update(bytes).digest('hex')
const identities = ['/var/lib/incudal-gateway-controller/signing.pem', '/var/lib/incudal-gateway-controller/identity.json',
  '/etc/wireguard/incudal-mgmt.conf', '/root/.ssh/incudal-host-management', '/opt/incudal/.env']
const { Client } = require('pg')
const baseline = process.env.UPGRADE_DRILL_BASELINE_VERSION
assert.match(baseline || '', /^v\d+\.\d+\.\d+$/)

async function prepareLegacyHostCredentials(client, ownerId, previous) {
  if (previous) {
    assert.equal(previous.ownerId,ownerId,'retry keeps the original host owner')
    const rows=(await client.query('SELECT id,user_id AS "ownerId",name FROM hosts WHERE id=$1',[previous.id])).rows
    assert.equal(rows.length,1,'retry requires the original host record')
    assert.equal(rows[0].ownerId,ownerId);assert.equal(rows[0].name,'legacy-credential-fixture')
    return previous // Preserve the existing ciphertext, seal, token and expiry; never insert/re-sign it on retry.
  }
  assert.equal((await client.query("SELECT 1 FROM hosts WHERE user_id=$1 AND name='legacy-credential-fixture'",[ownerId])).rows.length,0,'cannot adopt an existing unrecorded fixture')
  const originalPassword=['synthetic','legacy','caddy'].join('-'),originalToken=randomUUID()
  const row=(await client.query("INSERT INTO hosts(user_id,name,url,caddy_enabled,caddy_username,caddy_password,caddy_port,install_token,install_token_expire,updated_at) VALUES($1,'legacy-credential-fixture','https://8.8.8.8:8443',true,'legacy-caddy-user',$2,8444,$3,NOW()+INTERVAL '1 day',NOW()) RETURNING id,install_token_expire AT TIME ZONE 'UTC' AS expiry",[ownerId,originalPassword,originalToken])).rows[0]
  return {id:row.id,ownerId,password:originalPassword,token:originalToken,expiresAt:row.expiry.toISOString()}
}

async function verifyLegacyHostCredentials(state, encryptedAtRest = false) {
  if (!state.hostCredentials) throw Error('LEGACY_HOST_CREDENTIAL_FIXTURE_MISSING')
  const code = "import {readFileSync,existsSync} from 'node:fs';import {pathToFileURL} from 'node:url';const state=JSON.parse(process.env.LEGACY_CREDENTIAL_STATE);const app=process.env.LEGACY_CREDENTIAL_APP;process.argv[1]=app+'/server/dist/app.js';for(const file of ['/usr/local/libexec/incudal/legacy-database-startup.mjs','/usr/local/libexec/incudal/host-credentials-runtime/host-credentials-startup.mjs'])if(existsSync(file))await import(pathToFileURL(file).href+'?credential-read-fixture');const db=await import(pathToFileURL(app+'/server/dist/db/prisma.js').href);const h=await db.prisma.host.findUnique({where:{id:state.hostCredentials.id}});if(h?.caddyPassword!==state.hostCredentials.password||h?.installToken!==state.hostCredentials.token||h?.userId!==state.hostCredentials.ownerId||h?.installTokenExpire?.toISOString()!==state.hostCredentials.expiresAt)throw Error('LEGACY_HOST_CREDENTIAL_READ_MISMATCH');const hosts=await import(pathToFileURL(app+'/server/dist/db/hosts.js').href);if(hosts.getHostByIdInternal){const v=await hosts.getHostByIdInternal(h.id);if(v.caddy_password!==state.hostCredentials.password)throw Error('LEGACY_CADDY_CONSUMER_MISMATCH')}if(db.closePrismaDatabase)await db.closePrismaDatabase();else await db.prisma.$disconnect();console.log('PASS original installed DB/Caddy reader retained original credentials');process.exit(0)"
  const output = execFileSync('/usr/sbin/runuser',['-u','incudal','--','/usr/bin/node','--input-type=module','-'],{input:code,cwd:app,env:{...env,PATH:'/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin',NODE_ENV:'production',LEGACY_CREDENTIAL_APP:app,LEGACY_CREDENTIAL_STATE:JSON.stringify({hostCredentials:state.hostCredentials})},encoding:'utf8',maxBuffer:1024*1024,timeout:180000})
  assert.ok(output.includes('PASS original installed DB/Caddy reader'))
  if (encryptedAtRest) {
    const unit = execFileSync('/usr/bin/systemctl',['show','incudal-backend.service','-p','Environment','--value'],{encoding:'utf8'})
    assert.ok(unit.includes('host-credentials-runtime/host-credentials-startup.mjs'),'actual backend unit retains the protected preload')
    const client=new Client({connectionString:env.DATABASE_URL});await client.connect()
    try {
      const row=(await client.query('SELECT caddy_password,install_token,install_token_hash,credential_seal FROM hosts WHERE id=$1',[state.hostCredentials.id])).rows[0]
      assert.notEqual(row.caddy_password,state.hostCredentials.password);assert.notEqual(row.install_token,state.hostCredentials.token)
      assert.match(row.credential_seal,/^[a-f0-9]{64}$/);assert.match(row.install_token_hash,/^[a-f0-9]{64}$/)
    } finally { await client.end() }
  }
  console.log('PASS original installed credential/Caddy reader and '+(encryptedAtRest?'protected storage after genuine upgrade/rollback':'legacy plaintext fixture before the original worker'))
}

async function verifyRootLauncherGitGate() {
  const sourcePath=app+'/deploy/incudal-online-task.sh.example',helperPath='/usr/local/libexec/incudal/incudal-online-task'
  const [source,helper]=await Promise.all([readFile(sourcePath),readFile(helperPath)])
  for(const path of [sourcePath,helperPath]) {
    const info=await lstat(path)
    assert.ok(info.isFile()&&!info.isSymbolicLink()&&info.uid===0&&info.gid===0&&info.nlink===1&&!(info.mode&0o022),'root launcher must retain protected original metadata')
  }
  const archiveSource=['before','rolled-back','root-rollback-wait','root-duplicate-after'].includes(mode)?process.env.UPGRADE_DRILL_BASELINE_ARCHIVE:archive
  assert.ok(archiveSource,'original baseline archive must remain available for independent helper comparison')
  const expectedSource=execFileSync('tar',['-xOf',archiveSource,'./deploy/incudal-online-task.sh.example'],{maxBuffer:1024*1024})
  assert.ok(source.equals(expectedSource),'startup must never change the sealed deployment template')
  const old='https://github.com/mastalee928/payincus.git',current='https://github.com/masta-lee/mastaincus.git'
  const raw=execFileSync('/usr/bin/git',['-C','/opt/incudal','config','--local','--get-all','remote.origin.url'],{encoding:'utf8'}).trim()
  assert.ok([old,current].includes(raw),'root launcher requires one exact maintained or retired origin')
  const expected=raw===current&&source.includes(Buffer.from(old))&&!source.includes(Buffer.from(current))
    ?Buffer.from(source.toString('utf8').replaceAll(old,current)):source
  let retainedSecure=false
  if(!helper.equals(expected)) {
    const securePath='/usr/local/libexec/incudal/database-secure-task'
    const secureInfo=await lstat(securePath)
    const secure=await readFile(securePath)
    const currentTemplate=execFileSync('tar',['-xOf',archive,'./deploy/incudal-online-task.sh.example'],{maxBuffer:1024*1024})
    retainedSecure=hash(source)==='15fd9cac0a7af20a2a8499b10637c7d3696c99ef1abe81eacce728134011219a'&&helper.equals(currentTemplate)&&secure.equals(helper)&&
      secureInfo.isFile()&&!secureInfo.isSymbolicLink()&&secureInfo.uid===0&&secureInfo.gid===0&&secureInfo.nlink===1&&(secureInfo.mode&0o777)===0o755
  }
  assert.ok(helper.equals(expected)||retainedSecure,'installed helper must follow the actual origin or retain its verified current security launcher after rollback')
  const declaration=helper.toString('utf8').match(/^verify_git_control\(\) \{[\s\S]*?^\}/m)?.[0]
  assert.ok(declaration,'execute the exact shipped launcher gate, not a fixture replacement')
  execFileSync('/usr/bin/env',['-i','PATH=/usr/sbin:/usr/bin:/sbin:/bin','HOME=/var/cache/incudal-ota','LC_ALL=C','/usr/bin/bash','-s'],{
    input:'set -euo pipefail\nINSTALL_DIR=/opt/incudal\nfail() { printf "%s\\n" "ROOT_LAUNCHER_GIT_GATE_REFUSED" >&2; exit 1; }\n'+declaration+'\nverify_git_control\n',
    stdio:['pipe','pipe','pipe'],timeout:30000
  })
  const startup='/usr/local/libexec/incudal/incudal-repository-source-startup'
  const initialLegacyBefore=mode==='before'&&process.env.UPGRADE_DRILL_INSTALLER_SOURCE!=='current'&&process.env.UPGRADE_DRILL_RETRY!=='true'
  let startupInfo
  try { startupInfo=await lstat(startup) } catch(error) { if(error?.code!=='ENOENT')throw error }
  assert.ok(startupInfo||initialLegacyBefore,'the current installer and every post-candidate phase must retain the repository startup guard')
  if(startupInfo) {
    assert.ok(startupInfo.isFile()&&!startupInfo.isSymbolicLink()&&startupInfo.uid===0&&startupInfo.gid===0&&startupInfo.nlink===1&&(startupInfo.mode&0o777)===0o755,
      'the actual repository startup guard must remain a protected regular file')
    const candidateInstaller=execFileSync('tar',['-xOf',archive,'./scripts/install-panel.sh'],{maxBuffer:1024*1024}).toString('utf8')
    const marker="<<'INCUDAL_REPOSITORY_SOURCE_SCRIPT'\n",end='\nINCUDAL_REPOSITORY_SOURCE_SCRIPT'
    assert.equal(candidateInstaller.split(marker).length,2)
    assert.equal(candidateInstaller.split(end).length,2)
    const candidateStartup=Buffer.from(candidateInstaller.split(marker)[1].split(end)[0]+'\n')
    assert.ok((await readFile(startup)).equals(candidateStartup),'the active startup guard must match its independently signed candidate installer in complete bytes')
    const readStartupSnapshot=()=>JSON.parse(execFileSync('/usr/bin/python3',['-I','-B',
      fileURLToPath(new URL('./test-repository-current-rollback-native-trace.py',import.meta.url)),'--snapshot',
      '--expected-sha256',hash(candidateStartup),'--expected-bytes',String(candidateStartup.length)],
      {encoding:'utf8',maxBuffer:1024*1024,timeout:60000}))
    const reloadControl=mode==='rolled-back'&&process.env.UPGRADE_DRILL_STARTUP_RELOAD_CONTROL==='true'
    if(reloadControl) {
      assert.ok(hasCompletedRepositoryStartup(readStartupSnapshot()),'reload control requires a genuine completed native startup before reloading')
      execFileSync('/usr/bin/systemctl',['daemon-reload'],{timeout:30000})
    }
    const snapshot=readStartupSnapshot()
    let completed=hasCompletedRepositoryStartup(snapshot)
    const nativeCompleted=completed
    if(reloadControl)assert.equal(nativeCompleted,false,'the unchanged native unit reload must reproduce the strict execution-tuple rejection')
    const legacyRetryBefore=mode==='before'&&process.env.UPGRADE_DRILL_RETRY==='true'
    if(!completed&&(legacyRetryBefore||['rolled-back','after','root-rollback-prepare','root-rollback-wait','root-duplicate-after'].includes(mode))) {
      const work=process.env.UPGRADE_DRILL_WORK
      assert.match(work||'',/^\/root\/incudal-upgrade-drill-[A-Za-z0-9]{6}$/)
      const directoryInfo=await lstat(work)
      assert.ok(directoryInfo.isDirectory()&&!directoryInfo.isSymbolicLink()&&directoryInfo.uid===0&&directoryInfo.gid===0&&(directoryInfo.mode&0o777)===0o700)
      let observation=mode==='root-rollback-prepare'?'startup-preflight-observation.jsonl':'startup-observation.jsonl'
      if(mode==='rolled-back'||legacyRetryBefore)observation='startup-legacy-upgrade-observation.jsonl'
      if(mode==='after')observation='startup-post-upgrade-observation.jsonl'
      const proof=await open(work+'/'+observation,fileFlags.O_RDONLY|fileFlags.O_NOFOLLOW|fileFlags.O_NONBLOCK)
      try {
        const before=await proof.stat()
        assert.ok(before.isFile()&&before.uid===0&&before.gid===0&&before.nlink===1&&(before.mode&0o777)===0o600&&before.size>0&&before.size<=2*1024*1024)
        const bytes=await proof.readFile()
        const after=await proof.stat(),named=await lstat(work+'/'+observation)
        for(const key of ['dev','ino','size','mtimeMs','ctimeMs','mode','uid','gid','nlink'])assert.equal(after[key],before[key])
        assert.equal(named.dev,before.dev);assert.equal(named.ino,before.ino)
        const reports=bytes.toString('utf8').trimEnd().split('\n').map(line=>JSON.parse(line))
        if(reports[0]?.phase==='current-startup-observer-await-install') {
          assert.ok(mode==='rolled-back'||legacyRetryBefore)
          const pending=reports.shift()
          assert.equal(pending.readonly,true);assert.equal(pending.deadlineSeconds,300)
          assert.equal(pending.expectedNormalizerSha256,hash(candidateStartup))
          assert.equal(pending.expectedNormalizerBytes,candidateStartup.length)
        }
        completed=hasRecordedRepositoryStartup(snapshot,reports)
      } finally { await proof.close() }
    }
    if(!completed || process.env.UPGRADE_DRILL_STARTUP_DIAGNOSTICS==='true') {
      // The native reader exposes only validated unit fields, hashed command
      // arguments and protected file metadata, never environment or file bodies.
      console.error(JSON.stringify({...snapshot,phase:'repository-startup-execution-snapshot',mode,completed,nativeCompleted,reloadControl}))
    }
    assert.ok(completed,'actual root startup correction must complete through the loaded backend unit')
    for(const unit of ['incudal-online-update@1.service','incudal-online-rollback@1.service']) {
      const after=execFileSync('/usr/bin/systemctl',['show',unit,'--property=After','--value'],{encoding:'utf8'})
      assert.ok(after.trim().split(/\s+/).includes('incudal-backend.service'),'actual loaded root task unit must wait for backend startup: '+unit)
    }
  }
  console.log('PASS exact shipped root launcher Git gate and unchanged sealed template after actual service startup')
}

if (mode === 'root-rollback-prepare') {
  const state=JSON.parse(await readFile(stateFile))
  assert.ok(atomic && state.atomic && process.env.UPGRADE_DRILL_SCENARIO==='rollback' && process.env.UPGRADE_DRILL_INSTALLER_SOURCE==='current')
  await verifyRootLauncherGitGate()
  assert.equal(JSON.parse(await readFile(app+'/version.json')).version,state.candidateVersion)
  const client=new Client({connectionString:env.DATABASE_URL});await client.connect()
  try {
    const task=(await client.query('SELECT status,backup_path FROM system_update_tasks WHERE id=$1',[state.taskId])).rows[0]
    assert.equal(task.status,'success');assert.equal(task.backup_path,state.oldApp)
  }finally{await client.end()}
  assert.equal(execFileSync('/usr/bin/git',['-C','/opt/incudal','config','--local','--get-all','remote.origin.url'],{encoding:'utf8'}).trim(),'https://github.com/masta-lee/mastaincus.git')
  // Only this disposable fixture's exact legacy origin changes. The original
  // old archive, rollback release, runtime and identities stay unchanged.
  execFileSync('/usr/bin/git',['-C','/opt/incudal','remote','set-url','origin','https://github.com/mastalee928/payincus.git'])
  execFileSync('/usr/local/libexec/incudal/incudal-online-task',['seal'],{stdio:'pipe',timeout:180000})
  state.rootRollbackUnit='incudal-online-rollback@'+state.taskId+'.service'
  await writeFile(stateFile,JSON.stringify(state),{mode:0o600})
  console.log('PASS exact legacy-origin fixture for actual root rollback; original candidate and rollback archive unchanged')
} else if (mode === 'root-rollback-wait' || mode === 'root-duplicate-after') {
  const state=JSON.parse(await readFile(stateFile))
  // systemctl start in the shell waits for the actual oneshot's natural exit.
  // Successful inactive units may be garbage-collected, so do not rely on a
  // transient InvocationID/timestamp surviving after that completed job.
  const unit=mode==='root-rollback-wait'?state.rootRollbackUnit:'incudal-online-update@'+state.taskId+'.service'
  const output=execFileSync('/usr/bin/systemctl',['show',unit,'--property=Result,ExecMainStatus,Job,ExecStart'],{encoding:'utf8'})
  assert.match(output,/^Result=success$/m);assert.match(output,/^ExecMainStatus=0$/m)
  // systemctl renders an absent completed job as either empty or numeric zero.
  // The synchronous start has returned; any active/nonzero job still fails.
  assert.match(output,/^Job=(?:0)?$/m)
  const operation=mode==='root-rollback-wait'?'rollback':'update'
  let launcher='/usr/local/libexec/incudal/incudal-online-task'
  if(output.includes('argv[]=/usr/local/libexec/incudal/database-secure-task ')) {
    launcher='/usr/local/libexec/incudal/database-secure-task'
    const info=await lstat(launcher),bytes=await readFile(launcher)
    const candidateTemplate=execFileSync('tar',['-xOf',archive,'./deploy/incudal-online-task.sh.example'],{maxBuffer:1024*1024})
    assert.ok(info.isFile()&&!info.isSymbolicLink()&&info.uid===0&&info.gid===0&&info.nlink===1&&(info.mode&0o777)===0o755&&bytes.equals(candidateTemplate),
      'the retained root security unit must execute the exact protected candidate launcher')
  }
  assert.ok(output.includes('argv[]='+launcher+' '+operation+' '+state.taskId+' ;'),'actual root unit must retain an authenticated shipped launcher and exact task argument')
  if(mode==='root-rollback-wait')assert.ok((await readFile('/opt/incudal/update-logs/system-update-'+state.taskId+'-rollback.log','utf8')).includes('Rollback completed successfully'))
  else assert.ok((await readFile('/opt/incudal/update-logs/system-update-'+state.taskId+'.log','utf8')).trimEnd().endsWith('System update task '+state.taskId+' is already claimed or finished; skipping duplicate worker'),'actual next root unit must enter the original completed-task guard')
  app=await realpath('/opt/incudal/current')
  assert.equal(app,state.oldApp)
  assert.equal(execFileSync('/usr/bin/git',['-C','/opt/incudal','config','--local','--get-all','remote.origin.url'],{encoding:'utf8'}).trim(),'https://github.com/masta-lee/mastaincus.git')
  await verifyRootLauncherGitGate()
  const client=new Client({connectionString:env.DATABASE_URL});await client.connect()
  try{
    const task=(await client.query('SELECT status FROM system_update_tasks WHERE id=$1',[state.taskId])).rows[0]
    assert.equal(task.status,'rolled_back','root duplicate task must preserve the completed rollback')
    for(const file of identities)assert.equal(hash(await readFile(file)),state.original[file],'actual root rollback must preserve controller/network/environment identity: '+file)
  }finally{await client.end()}
  assert.equal(JSON.parse(await readFile(app+'/version.json')).version,state.baseline)
  execFileSync('/usr/bin/systemctl',['is-active','--quiet','incudal-backend'])
  console.log(mode==='root-rollback-wait'?'PASS actual root rollback, internal backend restart and immediate migrated-helper gate without another restart':'PASS next actual root update unit reached the original duplicate-worker guard without another restart')
} else if (mode === 'migrate') {
  // Use the candidate's real root migration path. Newer original installers
  // have already revoked DDL from the application identity; its environment
  // and every retained credential remain unchanged on disk.
  const { runBundledSystemUpdateMigrations } = await import(archive + '/server/dist/lib/system-update-runtime.js')
  await runBundledSystemUpdateMigrations(archive, { env: { ...process.env, ...env },
    stdout: data => process.stdout.write(data), stderr: data => process.stderr.write(data) })
  console.log('PASS rollback-state setup: actual candidate Prisma migrations applied while old runtime stays installed')
} else if (mode === 'before') {
  assert.equal(JSON.parse(await readFile(app + '/version.json')).version, baseline)
  await verifyRootLauncherGitGate()
  const client = new Client({ connectionString: env.DATABASE_URL }); await client.connect()
  try {
    const admin = (await client.query("SELECT id FROM users WHERE role='admin' ORDER BY id LIMIT 1")).rows[0]
    assert.ok(admin)
    const { stdout: packageText } = await exec('tar', ['-xOf', archive, './server/package.json'])
    const applicationVersion = JSON.parse(packageText).version
    const { stdout: metadataText } = await exec('tar', ['-xOf', archive, './version.json'])
    const candidateVersion = JSON.parse(metadataText).version
    assert.ok(verifyPanelDigest(candidateVersion, process.arch === 'arm64' ? 'arm64' : 'amd64',
      hash(await readFile(archive)), (await readFile(archive + '.sig', 'utf8')).trim()), 'exact candidate publisher/version must verify before the old worker runs')
    migrateCandidateRepositoryConfiguration(archive,candidateVersion)
    // Unpublished semver candidates must exercise their actual signed target.
    // Plain previews retain the stable target supported by the published old worker.
    const target = /^v\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.-]+)?$/.test(candidateVersion) ? candidateVersion : 'v' + applicationVersion
    assert.match(target, /^v\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.-]+)?$/)
    const task = (await client.query("INSERT INTO system_update_tasks(target_version,status,started_by_user_id,updated_at) VALUES($1,'pending',$2,NOW()) RETURNING id", [target, admin.id])).rows[0]
    const original = {}
    for (const file of identities) original[file] = hash(await readFile(file))
    const enrollment = JSON.parse(await readFile('/var/lib/incudal-gateway-controller/enrollment.json'))
    for (const component of Object.values(enrollment.components)) {
      assert.equal(component.version, baseline.slice(1))
      const envelope = JSON.parse(await readFile(component.directory + '/manifest.json'))
      const manifest = JSON.parse(Buffer.from(envelope.payload, 'base64'))
      assert.equal(manifest.files.length, 21)
    }
    const applied = (await client.query("SELECT count(*)::int AS n FROM _prisma_migrations WHERE migration_name='20261111170000_instance_renewal_price' AND finished_at IS NOT NULL AND rolled_back_at IS NULL")).rows[0].n
    assert.equal(applied, 1)
    const retry=process.env.UPGRADE_DRILL_RETRY==='true'
    const previous=retry?JSON.parse(await readFile(stateFile)):undefined
    if(retry){assert.equal(previous.baseline,baseline);assert.deepEqual(original,previous.original);assert.ok(previous.hostCredentials)}
    const hostCredentials=await prepareLegacyHostCredentials(client,admin.id,previous?.hostCredentials)
    await writeFile(stateFile, JSON.stringify({ taskId: task.id, target, applicationVersion, candidateVersion, baseline, original, atomic, oldApp: app, oldComponents: previous?.oldComponents||enrollment.components,hostCredentials }), { mode: 0o600 })
    await verifyLegacyHostCredentials(JSON.parse(await readFile(stateFile)),retry)
    console.log(`PASS legacy baseline: genuine ${baseline} installed, original 21-file components and controller/network identity recorded`)
  } finally { await client.end() }
} else if (mode === 'worker') {
  const state = JSON.parse(await readFile(stateFile))
  const bytes = await readFile(archive), sha256 = hash(bytes), arch = process.arch === 'arm64' ? 'arm64' : 'amd64'
  const name = `incudal-${state.target}-linux-${arch}.tar.gz`
  const url = `https://github.com/masta-lee/mastaincus/releases/download/${state.target}/${name}`
  const manifestUrl = `https://github.com/masta-lee/mastaincus/releases/download/${state.target}/ota-manifest.json`
  const signature=(await readFile(archive+'.sig','utf8')).trim()
  const manifest = { artifacts: [{ name, platform: 'linux', arch, url, sha256, size: bytes.length,version:state.target,signature }] }
  const metadata = { tag_name: state.target, draft: false, assets: [
    { id: 1, name: 'ota-manifest.json', browser_download_url: manifestUrl },
    { id: 2, name, browser_download_url: url, size: bytes.length, digest: 'sha256:' + sha256 }
  ] }
  const fetchOriginal = globalThis.fetch
  globalThis.fetch = async (input, options) => {
    const address = String(input)
    if (address === `https://api.github.com/repos/masta-lee/mastaincus/releases/tags/${state.target}`) return Response.json(metadata)
    if (address === manifestUrl || address === 'https://api.github.com/repos/masta-lee/mastaincus/releases/assets/1') return Response.json(manifest)
    if (address === url || address === 'https://api.github.com/repos/masta-lee/mastaincus/releases/assets/2') {
      return new Response(Readable.toWeb(createReadStream(archive)), { headers: { 'content-length': String(bytes.length) } })
    }
    return fetchOriginal(input, options)
  }
  for (const [key, value] of Object.entries(env)) process.env[key] = value
  // Exercise the unchanged historical worker against the new repository.
  // Credentials and the on-disk identity remain those of the original install.
  process.env.SYSTEM_UPDATE_RELEASE_REPOSITORY = 'masta-lee/mastaincus'
  process.env.LC_ALL = 'C'
  process.env.INCUDAL_APP_DIR = app; process.env.INSTALL_DIR = '/opt/incudal'
  process.env.SYSTEM_UPDATE_APPLY_MODE = 'artifact'; process.env.SERVICE_NAME = 'incudal-backend'
  process.env.PATH = '/usr/local/libexec/incudal/ota-path:' + process.env.PATH
  process.argv = [process.execPath, app + '/server/dist/scripts/run-system-update-task.js', String(state.taskId), state.target]
  // Same platform maintenance lock as the root wrapper is held by the shell.
  await import(app + '/server/dist/scripts/run-system-update-task.js')
} else if (mode === 'rolled-back') {
  await verifyRootLauncherGitGate()
  const state = JSON.parse(await readFile(stateFile))
  const client = new Client({ connectionString: env.DATABASE_URL }); await client.connect()
  try {
    const task = (await client.query('SELECT status FROM system_update_tasks WHERE id=$1', [state.taskId])).rows[0]
    assert.equal(task.status, 'rolled_back')
    assert.equal(JSON.parse(await readFile(app + '/server/package.json')).version, state.baseline.slice(1))
    for (const file of identities) assert.equal(hash(await readFile(file)), state.original[file])
    const enrollment = JSON.parse(await readFile('/var/lib/incudal-gateway-controller/enrollment.json'))
    assert.ok(Object.values(enrollment.components).every(component => component.version === state.baseline.slice(1)))
    await exec('python3', ['-I', '-B', app + '/scripts/enroll-gateway-controller.py', '--verify'])
    await exec('systemctl', ['is-active', '--quiet', 'incudal-backend'])
    await verifyLegacyHostCredentials(state,true)
    console.log('PASS actual old worker recovered after post-install failure: old runtime and component enrollment restored, original identities preserved')
  } finally { await client.end() }
} else {
  await verifyRootLauncherGitGate()
  const state = JSON.parse(await readFile(stateFile))
  const client = new Client({ connectionString: env.DATABASE_URL }); await client.connect()
  try {
    const task = (await client.query('SELECT status,backup_path FROM system_update_tasks WHERE id=$1', [state.taskId])).rows[0]
    assert.equal(task.status, 'success', 'the actual old online-update worker must finish without rollback')
    assert.equal(JSON.parse(await readFile(app + '/version.json')).version, state.candidateVersion)
    assert.equal(atomic, state.atomic)
    if (atomic) { assert.equal(task.backup_path, state.oldApp); assert.notEqual(app, state.oldApp) }
    for (const file of identities) assert.equal(hash(await readFile(file)), state.original[file], 'controller/network/environment identity preserved: ' + file)
    assert.equal((await client.query("SELECT count(*)::int AS n FROM _prisma_migrations WHERE migration_name='20261111170000_instance_renewal_price' AND finished_at IS NOT NULL AND rolled_back_at IS NULL")).rows[0].n, 1)
    const version = JSON.parse(await readFile(app + '/server/package.json'))
    assert.equal(version.version, state.applicationVersion)
    const enrollment = JSON.parse(await readFile('/var/lib/incudal-gateway-controller/enrollment.json'))
    for (const component of Object.values(enrollment.components)) {
      assert.equal(component.version, state.applicationVersion)
      assert.ok((await readFile(component.directory + '/scripts/ensure-time-sync.py')).length > 0)
    }
    assert.equal(hash(await readFile(app + '/scripts/ensure-time-sync.py')), hash(await readFile('/usr/local/libexec/incudal/ensure-time-sync.py')))
    await exec('systemctl', ['is-active', '--quiet', 'incudal-backend'])
    await exec('systemctl', ['is-enabled', '--quiet', 'incudal-time-sync.timer'])
    const { stdout } = await exec('curl', ['-fsS', '--max-time', '5', 'http://127.0.0.1:3001/api/health'])
    assert.equal(JSON.parse(stdout).status, 'ok')
    await verifyLegacyHostCredentials(state,true)
    console.log(`PASS genuine ${state.baseline} worker -> new complete archive -> original identities preserved -> migrations/helpers/clock installed -> one healthy backend; candidate HTTP transport was local`)
  } finally { await client.end() }
}
