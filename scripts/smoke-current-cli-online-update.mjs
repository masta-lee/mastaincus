// Disposable release VM: exercise the installed candidate's actual CLI with
// a real published signed target, then prepare the original worker's return.
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { execFile } from 'node:child_process'
import { readFile, realpath, writeFile } from 'node:fs/promises'
import { createRequire } from 'node:module'
import { promisify } from 'node:util'
import { setTimeout as delay } from 'node:timers/promises'

assert.equal(process.env.GITHUB_ACTIONS, 'true')
assert.equal(process.env.RUNNER_ENVIRONMENT, 'github-hosted')
const originalCliSources = Object.freeze({
  'v1.8.18': '39b7d90e69bfecdae3c0ba04fed3a091e7505345',
  'v1.8.19': '3e1f45f9644e0850b347bb7539e4791575304043',
  'v1.8.20': '771fbbca85f76ebe1ad390aee1e419ad2f1a2ee4',
  'v1.8.21': '272580cb85ee18bad8dec424eb56adf5322d6023',
  'v1.8.22': '81d8b275d87796224ebbd33c4c9a249ce9e53d49',
  'v1.8.23': '3e2d714108b669428d46250abe4b4714466e0de6',
  'v1.8.24': '34d55aee1485eb8506df378fa32c1f5d33b430d4',
  'v1.8.25': '254f5d8c950c9f6cf13313d53c7025aa23c3afdc',
  'v1.8.26': 'c8e15ecae3c77fe206f444621542b9548b68dc44',
  'v1.8.27': '36703efd2be965226f2045c159ff614a8a434880'
})
const baselineVersion = process.env.UPGRADE_DRILL_BASELINE_VERSION
assert.ok(Object.hasOwn(originalCliSources, baselineVersion))
const baselineSource = originalCliSources[baselineVersion]
assert.ok(['clean', 'migrated-atomic'].includes(process.env.UPGRADE_DRILL_SCENARIO))
assert.equal(process.platform, 'linux')
assert.equal(process.getuid(), 0)
const stateFile = '/root/incudal-legacy-upgrade.json'
const state = JSON.parse(await readFile(stateFile, 'utf8'))
async function installedAppDir(realpathFn = realpath) {
  try {
    const current = await realpathFn('/opt/incudal/current')
    assert.ok(current.startsWith('/opt/incudal/releases/'))
    return current
  } catch (error) {
    if (error.code !== 'ENOENT') throw error
    const flat = await realpathFn('/opt/incudal')
    assert.equal(flat, '/opt/incudal')
    return flat
  }
}
const app = await installedAppDir()
assert.equal(JSON.parse(await readFile(app + '/version.json', 'utf8')).version, state.candidateVersion)
const require = createRequire(app + '/server/package.json')
const { Client } = require('pg')
const env = require('dotenv').parse(await readFile('/opt/incudal/.env'))
const execute = promisify(execFile)
const paths = ['/var/lib/incudal-gateway-controller/signing.pem', '/var/lib/incudal-gateway-controller/identity.json',
  '/etc/wireguard/incudal-mgmt.conf', '/root/.ssh/incudal-host-management', '/opt/incudal/.env']
const hash = value => createHash('sha256').update(value).digest('hex')
const original = new Map(await Promise.all(paths.map(async path => [path, hash(await readFile(path))])))
const rootPath = '/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin'
const launcherFields = ['LoadState', 'FragmentPath', 'DropInPaths', 'User', 'Group', 'WorkingDirectory',
  'RootDirectory', 'RootImage', 'ExecStart', 'ExecStartPre', 'ExecStartPost', 'ExecCondition']
const launcherFacts = (await execute('/usr/bin/systemctl', ['show', 'incudal-online-update@1.service',
  ...launcherFields.flatMap(field => ['-p', field])], { env: { PATH: rootPath, LC_ALL: 'C' }, timeout: 10000 })).stdout
console.log('CLI_LAUNCHER_FACTS ' + JSON.stringify(Object.fromEntries(launcherFacts.trim().split('\n').map(line => {
  const at = line.indexOf('='); return [line.slice(0, at), line.slice(at + 1)]
}))))
// Observe the installed CLI's actual public transport without changing its
// request, response, retries or TLS checks. The root worker strips NODE_OPTIONS.
const releaseTrace = `const original=globalThis.fetch;
globalThis.fetch=async function(...args){let route='other';try{const u=new URL(String(args[0]));
if(u.hostname==='api.github.com')route=u.pathname.includes('/releases/tags/')?'release-metadata':'asset-api';
else if(u.hostname==='github.com')route='release-asset';else if(u.hostname==='release-assets.githubusercontent.com')route='asset-cdn';}catch{}
try{const response=await original.apply(this,args);console.error('CLI_RELEASE_TRANSPORT '+JSON.stringify({route,status:response.status}));return response;}
catch(error){const code=error?.cause?.code||error?.code;console.error('CLI_RELEASE_TRANSPORT '+JSON.stringify({route,errorCode:typeof code==='string'&&/^(ECONNRESET|ECONNREFUSED|ETIMEDOUT|EAI_AGAIN|ENETUNREACH|UND_ERR_(SOCKET|CONNECT_TIMEOUT|HEADERS_TIMEOUT|BODY_TIMEOUT)|ABORT_ERR)$/.test(code)?code:'transport-error'}));throw error;}};`
const tracedNodeOptions = [process.env.NODE_OPTIONS || '', '--import=data:text/javascript;base64,' + Buffer.from(releaseTrace).toString('base64')].filter(Boolean).join(' ')
const client = new Client({ connectionString: env.DATABASE_URL })
await client.connect()
try {
  let stdout
  try {
    const result = await execute('/usr/bin/bash', [app + '/scripts/apply-online-update.sh', baselineVersion], {
      // This runner already has a repository-scoped Agent download token.
      // Reuse it for the supported panel metadata setting in this child only;
      // many public CI jobs otherwise share the anonymous GitHub API quota.
      cwd: '/opt/incudal', env: { ...process.env, PATH: rootPath, NODE_ENV: 'production', RUN_DB_CHECKS: '1', NODE_OPTIONS: tracedNodeOptions,
        SYSTEM_UPDATE_RELEASE_TOKEN: process.env.SYSTEM_UPDATE_RELEASE_TOKEN || process.env.GITHUB_TOKEN || process.env.INCUDAL_AGENT_RELEASE_TOKEN || '' },
      timeout: 120000, maxBuffer: 1024 * 1024
    })
    stdout = result.stdout
    for (const line of result.stderr.split('\n')) if (line.startsWith('CLI_RELEASE_TRANSPORT ')) console.log(line)
  } catch (error) {
    for (const line of String(error.stderr || '').split('\n')) if (line.startsWith('CLI_RELEASE_TRANSPORT ')) console.error(line)
    throw error
  }
  const response = JSON.parse(stdout)
  assert.equal(response.task.targetVersion, baselineVersion)
  assert.equal(response.task.fromVersion, state.candidateVersion)
  assert.ok(Number.isSafeInteger(response.task.id) && response.task.id > state.taskId)
  const taskId = response.task.id
  let task
  const deadline = Date.now() + 12 * 60_000
  while (Date.now() < deadline) {
    task = (await client.query('SELECT status,from_version,target_version FROM system_update_tasks WHERE id=$1', [taskId])).rows[0]
    assert.ok(task)
    if (!['pending', 'running'].includes(task.status)) break
    await delay(1000)
  }
  assert.equal(task?.status, 'success', 'the installed default CLI must complete through its actual fixed root unit')
  assert.equal(task.from_version, state.candidateVersion)
  assert.equal(task.target_version, baselineVersion)
  const unit = 'incudal-online-update@' + taskId + '.service'
  let properties = ''
  while (Date.now() < deadline) {
    properties = (await execute('/usr/bin/systemctl', ['show', unit, '-p', 'ActiveState', '-p', 'Result', '-p', 'ExecMainStatus'],
      { env: { PATH: rootPath, LC_ALL: 'C' }, timeout: 10000 })).stdout
    if (properties.includes('ActiveState=inactive')) break
    await delay(1000)
  }
  assert.match(properties, /^ActiveState=inactive$/m)
  assert.match(properties, /^Result=success$/m)
  assert.match(properties, /^ExecMainStatus=0$/m)
  const published = JSON.parse(await readFile((await installedAppDir()) + '/version.json', 'utf8'))
  assert.equal(published.version, baselineVersion)
  assert.ok([baselineSource.slice(0, 12), baselineSource].includes(published.gitCommit))
  for (const path of paths) assert.equal(hash(await readFile(path)), original.get(path), 'CLI keeps original identity: ' + path)
  await execute('/usr/bin/systemctl', ['is-active', '--quiet', 'incudal-backend'])
  const health = JSON.parse((await execute('curl', ['-fsS', '--max-time', '5', 'http://127.0.0.1:3001/api/health'])).stdout)
  assert.equal(health.status, 'ok')
  assert.equal(health.recoveryHeld, false)

  // Prepare a new fixture task for this baseline's already-tested original worker.
  // Earlier completed/failed tasks and the original identity snapshot remain.
  const admin = (await client.query("SELECT id FROM users WHERE role='admin' AND status='active' ORDER BY id LIMIT 1")).rows[0]
  assert.ok(admin)
  const restore = (await client.query("INSERT INTO system_update_tasks(target_version,from_version,status,started_by_user_id,updated_at) VALUES($1,$2,'pending',$3,NOW()) RETURNING id",
    [state.target, baselineVersion, admin.id])).rows[0]
  await writeFile(stateFile, JSON.stringify({ ...state, originalTaskId: state.taskId, publicCliTaskId: taskId,
    taskId: restore.id, oldApp: await installedAppDir() }), { mode: 0o600 })
  console.log('PASS installed candidate CLI -> real published ' + baselineVersion + ' through default root systemd path; original identities and healthy backend retained; original worker return prepared')
} finally { await client.end() }
