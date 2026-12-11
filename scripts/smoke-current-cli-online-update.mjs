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
assert.equal(process.env.UPGRADE_DRILL_BASELINE_VERSION, 'v1.8.18')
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
const client = new Client({ connectionString: env.DATABASE_URL })
await client.connect()
try {
  const { stdout } = await execute('/usr/bin/bash', [app + '/scripts/apply-online-update.sh', 'v1.8.18'], {
    cwd: '/opt/incudal', env: { ...process.env, PATH: rootPath, NODE_ENV: 'production', RUN_DB_CHECKS: '1' },
    timeout: 120000, maxBuffer: 1024 * 1024
  })
  const response = JSON.parse(stdout)
  assert.equal(response.task.targetVersion, 'v1.8.18')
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
  assert.equal(task.target_version, 'v1.8.18')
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
  assert.equal(published.version, 'v1.8.18')
  assert.ok(['39b7d90e69bf', '39b7d90e69bfecdae3c0ba04fed3a091e7505345'].includes(published.gitCommit))
  for (const path of paths) assert.equal(hash(await readFile(path)), original.get(path), 'CLI keeps original identity: ' + path)
  await execute('/usr/bin/systemctl', ['is-active', '--quiet', 'incudal-backend'])
  const health = JSON.parse((await execute('curl', ['-fsS', '--max-time', '5', 'http://127.0.0.1:3001/api/health'])).stdout)
  assert.equal(health.status, 'ok')
  assert.equal(health.recoveryHeld, false)

  // Prepare a new fixture task for the already-tested original v18 worker.
  // Earlier completed/failed tasks and the original identity snapshot remain.
  const admin = (await client.query("SELECT id FROM users WHERE role='admin' AND status='active' ORDER BY id LIMIT 1")).rows[0]
  assert.ok(admin)
  const restore = (await client.query("INSERT INTO system_update_tasks(target_version,from_version,status,started_by_user_id,updated_at) VALUES($1,$2,'pending',$3,NOW()) RETURNING id",
    [state.target, 'v1.8.18', admin.id])).rows[0]
  await writeFile(stateFile, JSON.stringify({ ...state, originalTaskId: state.taskId, publicCliTaskId: taskId,
    taskId: restore.id, oldApp: await installedAppDir() }), { mode: 0o600 })
  console.log('PASS installed candidate CLI -> real published v1.8.18 through default root systemd path; original identities and healthy backend retained; original worker return prepared')
} finally { await client.end() }
