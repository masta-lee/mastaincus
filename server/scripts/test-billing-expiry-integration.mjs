import { protectedAgentFixture } from './fixtures/guest-protection.js'
import assert from 'node:assert/strict'
import { readFile, mkdtemp, chmod, unlink } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { execFileSync } from 'node:child_process'
import { createServer } from 'node:https'
import { randomUUID } from 'node:crypto'
// Explicit opt-in: this test creates data only in an empty local test database.
const database = new URL(process.env.DATABASE_URL || 'postgresql://localhost/invalid')
assert.equal(process.env.BILLING_EXPIRY_INTEGRATION_TEST, '1', 'explicit integration test opt-in required')
assert.ok(['localhost', '127.0.0.1', '[::1]'].includes(database.hostname) && database.pathname.endsWith('_expiry_test'), 'use a dedicated local *_expiry_test database')
const root = await mkdtemp(join(tmpdir(), 'incudal-expiry-integration-'))
await chmod(root, 0o700)
process.env.NODE_ENV = 'test'
process.env.PLATFORM_BACKUP_STATE_DIR = root
process.env.ENV_FILE = join(root, 'missing.env')
// Import-only legacy cache timers must not keep an otherwise finished test alive.
const originalInterval = globalThis.setInterval
globalThis.setInterval = (...args) => { const timer = originalInterval(...args); timer.unref(); return timer }
execFileSync(process.env.REVIEW_OPENSSL || 'openssl', ['req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '1', '-subj', '/CN=localhost', '-keyout', join(root, 'tls.key'), '-out', join(root, 'tls.crt')], { stdio: 'pipe' })
await chmod(join(root, 'tls.key'), 0o600)
Object.assign(process.env,{PANEL_CRT_PATH:join(root,'tls.crt'),PANEL_KEY_PATH:join(root,'tls.key')})
const { prisma, closePrismaDatabase } = await import('../src/db/prisma.js')
assert.equal(await prisma.user.count(), 0, 'test database must contain no users')
assert.equal(await prisma.host.count(), 0, 'test database must contain no hosts')
assert.equal(await prisma.instance.count(), 0, 'test database must contain no instances')
const { executeAutoRenew, executeExpiryEnforcement, getExpiryEnforcementStatus, stopExpiryEnforcement } = await import('../src/services/billing-scheduler.js')
const { performRenewal } = await import('../src/db/billing-operations.js')
const { withInstanceBillingMutation } = await import('../src/lib/instance-billing-mutation.js')
const cron = await import('node-cron')
globalThis.setInterval = originalInterval
const { closeAllClients } = await import('../src/lib/incus/incus-pool.js')
const { executeExpiryDelete } = await import('../src/services/billing-scheduler.js')
const { processPoolCleanup, readPoolCleanup, retryPoolCleanup } = await import('../src/services/host-pool-cleanup.js')
const { dedicatedHostReadyWhere, HOST_OCCUPIED_INSTANCE_WHERE } = await import('../src/lib/host-resource-usage.js')
const { PORT_PROTOCOL_CAPABILITY } = await import('../src/services/host-port-protocol.js')
const { closeCaddyClients } = await import('../src/lib/caddy-client.js')
const originalCaddyCa = process.env.CADDY_CA_PATH, originalCaddyName = process.env.CADDY_TLS_SERVER_NAME
let poolHostId, poolServer
const remote = new Map()
const identities = new Map()
let offline = true, failDelete = false, failStop = false, stopCount = 0, deleteCount = 0, offlineStopDispatches=0
let beforeGuestRead
let remoteOperations = {}
const server = createServer({ key: await readFile(root + '/tls.key'), cert: await readFile(root + '/tls.crt') }, async (request, response) => {
  const url = new URL(request.url, 'https://fixture')
  let body = ''; for await (const chunk of request) body += chunk
  const send = (metadata, code = 200) => { response.writeHead(code, { 'Content-Type': 'application/json' }); response.end(JSON.stringify({ type: code === 200 ? 'sync' : 'error', metadata, ...(code === 200 ? {} : { error_code: code }), error: code === 200 ? '' : code === 404 ? 'Instance not found' : 'offline fixture' })) }
  if (url.pathname === '/1.0') return send({ api_version: '1.0' })
  if (url.pathname === '/1.0/operations') return send(remoteOperations)
  if (url.pathname === '/1.0/storage-pools' || url.pathname === '/1.0/networks') return send([])
  if (url.pathname.includes('/forwards')) return send([])
  if (offline) {if(request.method==='PUT'&&url.pathname.endsWith('/state'))offlineStopDispatches++;return send({}, 503)}
  if (url.pathname === '/1.0/instances') return send([...remote.keys()].map(name => '/1.0/instances/' + name))
  const match = /^\/1\.0\/instances\/([^/]+)(\/state)?$/.exec(url.pathname)
  if (!match) return send({}, 404)
  const name = match[1]
  if (!remote.has(name)) return send({}, 404)
  if (request.method === 'GET' && match[2]) return send({ status: remote.get(name) || 'Stopped' })
  if (request.method === 'GET') {
    if (beforeGuestRead) await beforeGuestRead(name)
    return send({ name, project: 'default', status: remote.get(name), ...identities.get(name) })
  }
  if (request.method === 'PATCH') { Object.assign(identities.get(name).config,JSON.parse(body).config);return send({}) }
  if (request.method === 'PUT') {
    assert.equal(JSON.parse(body).action, 'stop'); stopCount++
    if (failStop === 'noop') return send({})
    remote.set(name, 'Stopped')
    return send({}, failStop === 'lost' ? 503 : 200)
  }
  if (request.method === 'DELETE') { deleteCount++; if (failDelete) { if (failDelete === 'accepted') remote.delete(name); return send({}, 503) } remote.delete(name); return send({}) }
  return send({})
})
await new Promise(resolve => server.listen(0, '127.0.0.1', resolve))
const owner = await prisma.user.create({ data: { username: 'expiry-fixture-owner', passwordHash: 'unusable', role: 'admin' } })
const user = await prisma.user.create({ data: { username: 'expiry-fixture-buyer', passwordHash: 'unusable', balance: 100 } })
const poor = await prisma.user.create({ data: { username: 'expiry-fixture-insufficient', passwordHash: 'unusable', balance: 0 } })
const pkg = await prisma.package.create({ data: { userId: owner.id, name: 'Expiry fixtures', cpuMax: 100, memoryMax: 128, diskMax: 1024 } })
const plan = await prisma.packagePlan.create({ data: { packageId: pkg.id, name: 'Expiry fixtures', cpu: 100, memory: 128, disk: 1024,
  portLimit: 1, snapshotLimit: 0, backupLimit: 0, siteLimit: 0, trafficLimit: 0n, price: 10 } })
const host = await prisma.host.create({ data: { userId: owner.id, name: 'expiry-fixture-host', url: 'https://127.0.0.1:' + server.address().port,
  certPath: root + '/tls.crt', keyPath: root + '/tls.key', status: 'online', cpuAllowanceMax: 200, memoryMax: 768, storageSize: 34 } })
async function instance(name, data = {}) {
  remote.set(name, 'Running')
  identities.set(name, { ephemeral: false, created_at: new Date(Date.now() - 60000).toISOString(), config: { 'volatile.uuid': randomUUID() } })
  return prisma.instance.create({ data: { userId: user.id, hostId: host.id, name, incusId: name, status: 'running', image: 'fixture',
    cpu: 100, memory: 128, disk: 1024, packageId: pkg.id, packagePlanId: plan.id, billingPrice: 10, billingCycle: 1,
    expiresAt: new Date(Date.now() - 60000), snapshottedSpecs: { recoveryIdentity: {
      uuid: identities.get(name).config['volatile.uuid'], createdAt: identities.get(name).created_at, project: 'default'
    } }, ...data } })
}
const stopTarget = await instance('expiry-stop-retry')
await prisma.instanceTask.create({ data: { instanceId: stopTarget.id, hostId: host.id, userId: user.id,
  taskType: 'rebuild', status: 'COMPLETED', replacementState: {}, finishedAt: new Date() } })
const renewed = await instance('expiry-renew-before-run')
const manual = await instance('expiry-manual', { status: 'suspended', suspendReason: 'manual', suspendedBy: owner.id })
const free = await instance('expiry-free', { packagePlanId: null })
const unexpired = await instance('expiry-stale-suspension', { status: 'suspended', suspendReason: 'expired', suspendedBy: null,
  suspendedAt: new Date(Date.now() - 60000), expiresAt: new Date(Date.now() + 86400000) })
let passed = false
let integrationFailure
try {
  await executeExpiryEnforcement()
  assert.equal((await prisma.instance.findUniqueOrThrow({ where: { id: stopTarget.id } })).status, 'suspended')
  assert.ok(offlineStopDispatches>0,'failure reading state still attempts stop'); assert.ok((await getExpiryEnforcementStatus()).failureCount > 0)
  const renewSnapshot = await prisma.instance.findUniqueOrThrow({ where: { id: renewed.id } })
  const renewalResults = await Promise.allSettled([performRenewal(user.id, renewSnapshot, 1), performRenewal(user.id, renewSnapshot, 1)])
  assert.equal(renewalResults.filter(item => item.status === 'fulfilled').length, 1)
  assert.equal(Number((await prisma.user.findUniqueOrThrow({ where: { id: user.id } })).balance), 90)
  offline = false; await executeExpiryEnforcement()
  assert.equal(remote.get(stopTarget.incusId), 'Stopped')
  assert.equal(remote.get(renewed.incusId), 'Running')
  assert.equal(remote.get(manual.incusId), 'Stopped'); assert.equal(remote.get(free.incusId), 'Stopped')
  assert.equal((await prisma.instance.findUniqueOrThrow({ where: { id: unexpired.id } })).suspendReason, null)
  assert.equal(remote.get(unexpired.incusId), 'Running')
  const stopped = stopCount; await executeExpiryEnforcement(); assert.equal(stopCount, stopped)
  const deleting = await instance('expiry-delete-retry', { status: 'suspended', suspendReason: 'expired', suspendedBy: null,
    expiresAt: new Date(Date.now() - 4 * 86400000), suspendedAt: new Date(Date.now() - 4 * 86400000) })
  failDelete = true; await executeExpiryEnforcement()
  const pending = await prisma.instance.findUniqueOrThrow({ where: { id: deleting.id } })
  assert.equal(pending.status, 'deleted'); assert.equal(pending.deletionBillingPending, true)
  const originalIdentity = identities.get(deleting.incusId)
  const beforeReuse = deleteCount
  identities.set(deleting.incusId, { ...originalIdentity, config: { 'volatile.uuid': randomUUID() } })
  await executeExpiryEnforcement()
  assert.ok(deleteCount>beforeReuse, 'legacy metadata cannot veto current bound expiry deletion')
  assert.equal((await prisma.instance.findUniqueOrThrow({ where: { id: deleting.id } })).deletionBillingPending, true)
  identities.set(deleting.incusId, originalIdentity)
  assert.equal(await prisma.instance.count({ where: { hostId: host.id, OR: [{ status: { not: 'deleted' } }, { deletionBillingPending: true }] } }), 6)
  failDelete = 'accepted'; await executeExpiryEnforcement()
  assert.equal(remote.has(deleting.incusId), false)
  assert.equal((await prisma.instance.findUniqueOrThrow({ where: { id: deleting.id } })).deletionBillingPending, false, 'lost DELETE acknowledgement is settled by actual absence')
  failDelete = false; await executeExpiryEnforcement()
  assert.equal((await prisma.instance.findUniqueOrThrow({ where: { id: deleting.id } })).deletionBillingPending, false)
  assert.equal(remote.has(deleting.incusId), false)
  const deleteCalls = deleteCount; await executeExpiryEnforcement(); assert.equal(deleteCount, deleteCalls)
  assert.equal(await prisma.instanceBillingRecord.count({ where: { instanceId: renewed.id, type: 'renew' } }), 1)
  assert.equal((await prisma.instance.findUniqueOrThrow({ where: { id: renewed.id } })).expiresAt > new Date(), true)
  await withInstanceBillingMutation(stopTarget.id, async () => {})
  const catchup = await instance('expiry-missed-renew-running', { autoRenew: true, expiresAt: new Date(Date.now() - 36 * 3600000) })
  const catchupSuspended = await instance('expiry-missed-renew-suspended', { autoRenew: true, status: 'suspended', suspendReason: 'expired', suspendedBy: null,
    suspendedAt: new Date(Date.now() - 2 * 86400000), expiresAt: new Date(Date.now() - 2 * 86400000) })
  const manualAuto = await instance('expiry-auto-manual', { autoRenew: true, status: 'suspended', suspendReason: 'manual', suspendedBy: owner.id })
  const freeAuto = await instance('expiry-auto-free', { autoRenew: true, packagePlanId: null })
  const farAuto = await instance('expiry-auto-far', { autoRenew: true, expiresAt: new Date(Date.now() + 7 * 86400000) })
  const hold = join(root, 'recovery-hold.json')
  const { writeFile } = await import('node:fs/promises')
  await writeFile(hold, '{}')
  await executeAutoRenew(); await executeExpiryEnforcement()
  assert.equal(await prisma.instanceBillingRecord.count({ where: { instanceId: catchup.id, type: 'renew' } }), 0, 'recovery protection blocks automatic charges')
  await unlink(hold)
  await Promise.all([executeAutoRenew(), executeAutoRenew(), executeExpiryEnforcement(), executeExpiryEnforcement()])
  for (const target of [catchup, catchupSuspended]) {
    const current = await prisma.instance.findUniqueOrThrow({ where: { id: target.id } })
    assert.ok(current.expiresAt > new Date()); assert.equal(current.suspendReason, null)
    assert.equal(current.lastAutoRenewAttemptAt, null)
    assert.equal(await prisma.instanceBillingRecord.count({ where: { instanceId: target.id, type: 'renew' } }), 1)
    assert.equal(remote.get(target.incusId), 'Running', 'catchup settles before remote stop/delete')
  }
  assert.equal(Number((await prisma.user.findUniqueOrThrow({ where: { id: user.id } })).balance), 70, 'one charge per missed renewal despite overlapping jobs')
  for (const target of [manualAuto, freeAuto, farAuto]) assert.equal(await prisma.instanceBillingRecord.count({ where: { instanceId: target.id, type: 'renew' } }), 0)
  const disabledDuringWait = await instance('expiry-auto-disabled-in-lane', { autoRenew: true })
  const staleAutomatic = await prisma.instance.findUniqueOrThrow({ where: { id: disabledDuringWait.id } })
  await withInstanceBillingMutation(disabledDuringWait.id, async () => { await prisma.instance.update({ where: { id: disabledDuringWait.id }, data: { autoRenew: false } }) })
  await assert.rejects(performRenewal(user.id, staleAutomatic, 1, { expiryThreshold: new Date(Date.now() + 86400000) }))
  assert.equal(Number((await prisma.user.findUniqueOrThrow({ where: { id: user.id } })).balance), 70, 'disabled automatic charge rolls back the balance transaction')
  const insufficient = await instance('expiry-auto-insufficient', { userId: poor.id, autoRenew: true })
  await prisma.instance.update({ where: { id: insufficient.id }, data: { rootPassword: 'fixture-removed-after-delete' } })
  await prisma.snapshot.create({ data: { instanceId: insufficient.id, name: 'saved', incusName: 'saved' } })
  await prisma.backup.create({ data: { instanceId: insufficient.id, name: 'saved', incusName: 'saved', status: 'ready' } })
  await prisma.snapshotPolicy.create({ data: { instanceId: insufficient.id, enabled: true } })
  await prisma.backupPolicy.create({ data: { instanceId: insufficient.id, enabled: true } })
  await executeExpiryEnforcement(); await executeExpiryEnforcement()
  let failed = await prisma.instance.findUniqueOrThrow({ where: { id: insufficient.id } })
  assert.equal(failed.autoRenewAttempts, 1, 'repeated five-minute runs preserve hourly failure notification spacing')
  assert.equal(failed.status, 'suspended'); assert.equal(remote.get(insufficient.incusId), 'Stopped')
  for (const expected of [2, 3, 4]) {
    await prisma.instance.update({ where: { id: insufficient.id }, data: { lastAutoRenewAttemptAt: new Date(Date.now() - 61 * 60000) } })
    await executeExpiryEnforcement()
    failed = await prisma.instance.findUniqueOrThrow({ where: { id: insufficient.id } })
    assert.equal(failed.autoRenewAttempts, expected)
    assert.equal(failed.autoRenew, true, 'low balance never revokes consent')
    assert.equal(remote.has(insufficient.incusId), true, 'retention keeps the stopped disk')
  }
  await prisma.instance.update({ where: { id: insufficient.id }, data: { expiresAt: new Date(Date.now() - 4 * 86400000), suspendedAt: new Date(Date.now() - 4 * 86400000), autoRenewAttempts: 0 } })
  await prisma.user.update({ where: { id: poor.id }, data: { balance: 100 } })
  await executeExpiryEnforcement()
  assert.equal(remote.has(insufficient.incusId), false, 'retention deadline deletes even with funds and unused retries')
  assert.equal(Number((await prisma.user.findUniqueOrThrow({ where: { id: poor.id } })).balance), 100)
  assert.equal((await prisma.instance.findUniqueOrThrow({ where: { id: insufficient.id } })).autoRenew, false)
  assert.equal((await prisma.instance.findUniqueOrThrow({ where: { id: insufficient.id } })).rootPassword, null)
  for (const model of [prisma.snapshot, prisma.backup, prisma.snapshotPolicy, prisma.backupPolicy]) {
    assert.equal(await model.count({ where: { instanceId: insufficient.id } }), 0)
  }
  assert.equal(await prisma.instanceBillingRecord.count({ where: { instanceId: renewed.id, type: 'renew' } }), 1, 'historical billing is preserved')
  assert.equal(await prisma.instanceBillingRecord.count({ where: { instanceId: insufficient.id, type: 'renew' } }), 0)
  for(const name of ['wrong-uuid','missing-identity','pending-task']) {
    const row=await instance('expiry-delete-'+name,{expiresAt:new Date(Date.now()-4*86400000),status:'suspended',suspendReason:'expired',snapshottedSpecs:{}})
    if(name==='wrong-uuid')await prisma.instance.update({where:{id:row.id},data:{snapshottedSpecs:{recoveryIdentity:{uuid:randomUUID(),createdAt:'2020-01-01T00:00:00Z'}}}})
    if(name==='pending-task')await prisma.instanceTask.create({data:{instanceId:row.id,hostId:host.id,userId:user.id,taskType:'stop',status:'PENDING'}})
    await executeExpiryDelete();assert.equal(remote.has(row.incusId),false);assert.equal((await prisma.instance.findUniqueOrThrow({where:{id:row.id}})).deletionBillingPending,false)
  }
  console.log('PASS expiry deletes current bound instance despite legacy identity and queued-task errors')
  // Follow one real DB expiry deletion through the normal persistent pool queue.
  // The HTTPS endpoint is isolated; leftover customer storage must keep it unsold.
  let poolGuest = true, foreignVolume = true, poolDeleteCount = 0, failProxy = true, proxyRevision = 0
  let proxyConfig = { apps: { http: { servers: {} } } }
  const poolName = 'expiry-dedicated-cleanup'
  const poolIdentity = { name: poolName, project: 'default', status: 'Stopped', created_at: new Date(Date.now() - 86400000).toISOString(), config: { 'volatile.uuid': randomUUID() } }
  poolServer = createServer({ key: await readFile(root + '/tls.key'), cert: await readFile(root + '/tls.crt') }, async (request, response) => {
    const url = new URL(request.url, 'https://fixture')
    if (url.pathname.startsWith('/config/')) {
      const respond = (code, value) => { response.writeHead(code, { 'Content-Type': 'application/json', etag: `"/config/ ${proxyRevision}"` }); response.end(JSON.stringify(value)) }
      if (request.headers.authorization !== `Basic ${Buffer.from('fixture:fixture').toString('base64')}`) return respond(401, {})
      if (request.method === 'GET' && url.pathname === '/config/') return respond(200, proxyConfig)
      if (request.method === 'POST' && url.pathname === '/config/apps/http') {
        if (failProxy) return respond(500, { error: 'isolated proxy cleanup failure' })
        if (request.headers['if-match'] !== `"/config/ ${proxyRevision}"`) return respond(412, {})
        let body = ''; for await (const chunk of request) body += chunk
        proxyConfig.apps.http = JSON.parse(body); proxyRevision++
        return respond(200, {})
      }
      return respond(404, {})
    }
    const send = (metadata, code = 200) => { response.writeHead(code, { 'Content-Type': 'application/json' }); response.end(JSON.stringify({ type: code === 200 ? 'sync' : 'error', metadata, ...(code === 200 ? {} : { error_code: code }), error: code === 404 ? 'Instance not found' : 'offline fixture' })) }
    if (url.pathname === '/1.0') return send({ api_version: '1.0' })
    if (url.pathname === '/1.0/projects') return send([{ name: 'default' }])
    if (url.pathname === '/1.0/operations') return send({})
    if (url.pathname === '/1.0/networks') return send([{ name: 'incusbr0', type: 'bridge', managed: true }])
    if (url.pathname.includes('/forwards')) return send([])
    if (url.pathname === '/1.0/storage-pools') return send([{ name: 'default', status: 'Created' }])
    if (url.pathname.includes('/volumes')) return send(foreignVolume ? [{ name: 'unidentified-customer-data', type: 'custom' }] : [])
    if (url.pathname === '/1.0/instances') return send(poolGuest ? [url.searchParams.has('recursion') ? poolIdentity : '/1.0/instances/' + poolName] : [])
    if (url.pathname === '/1.0/instances/' + poolName && poolGuest) {
      if(request.method==='PATCH'){let body='';for await(const chunk of request)body+=chunk;Object.assign(poolIdentity.config,JSON.parse(body).config);return send({})}
      if (request.method === 'DELETE') { poolGuest = false; poolDeleteCount++; return send({}) }
      return send(poolIdentity)
    }
    return send({}, 404)
  })
  await new Promise(resolve => poolServer.listen(0, '127.0.0.1', resolve))
  process.env.CADDY_CA_PATH = root + '/tls.crt'; process.env.CADDY_TLS_SERVER_NAME = 'localhost'
  const poolHost = await prisma.host.create({ data: { userId: owner.id, name: poolName, url: 'https://127.0.0.1:' + poolServer.address().port,
    ipAddress: '127.0.0.1', caddyEnabled: true, caddyUsername: 'fixture', caddyPassword: 'fixture', caddyPort: poolServer.address().port,
    certPath: root + '/tls.crt', keyPath: root + '/tls.key', singleTenant: true, status: 'online', isInstalled: true, instanceType: 'container',
    natPublicIp: '127.0.0.1', natBindIp: '10.0.0.18', natPortStart: 20000, natPortEnd: 30000,
    resourcePreset: 'E2', customerDiskGiB: 30, architecture: 'x86_64', cpuAllowanceMax: 200, memoryMax: 768, storageSize: 34,
    portProtocol: 'tcp', portProtocolRevision: 1, portProtocolApplied: 'tcp', portProtocolAppliedRevision: 1,
    agent: { create: { ...protectedAgentFixture([PORT_PROTOCOL_CAPABILITY]) } },
    storagePools: { create: { name: 'default', driver: 'lvm', purpose: 'instance_data', config: { 'volume.block.filesystem': 'btrfs' } } } } }); poolHostId = poolHost.id
  const poolInstance = await prisma.instance.create({ data: { userId: poor.id, hostId: poolHost.id, packageId: pkg.id, packagePlanId: plan.id,
    name: poolName, incusId: poolName, image: 'fixture', cpu: 100, memory: 128, disk: 1024,
    status: 'suspended', suspendReason: 'expired', expiresAt: new Date(Date.now() - 4 * 86400000), suspendedAt: new Date(Date.now() - 4 * 86400000), expiresAt: new Date(Date.now() - 4 * 86400000),
    billingPrice: 10, autoRenew: true, ipv4: '10.0.0.2',
    snapshottedSpecs: { recoveryIdentity: { uuid: poolIdentity.config['volatile.uuid'], createdAt: poolIdentity.created_at, project: 'default' } } } })
  const poolSite = await prisma.proxySite.create({ data: { instanceId: poolInstance.id, hostId: poolHost.id,
    domain: 'expiry-cleanup.example.invalid', targetPort: 8080, httpsEnabled: false, status: 'active' } })
  const saleReady = () => prisma.host.count({ where: { ...dedicatedHostReadyWhere(), id: poolHost.id, instances: { none: HOST_OCCUPIED_INSTANCE_WHERE } } })
  assert.equal(await saleReady(), 0)
  await executeExpiryDelete()
  assert.equal(poolGuest, false); assert.equal(poolDeleteCount, 1, 'proxy failure cannot keep expired guest running or present')
  assert.equal((await prisma.instance.findUniqueOrThrow({ where: { id: poolInstance.id } })).deletionBillingPending, true)
  assert.equal(await saleReady(), 0)
  failProxy = false
  await prisma.proxySiteOperation.updateMany({ where: { instanceId: poolInstance.id, state: 'retry' }, data: { nextRetryAt: new Date(0) } })
  await executeExpiryDelete()
  assert.equal(await prisma.proxySite.count({ where: { id: poolSite.id } }), 0)
  assert.equal(await prisma.proxySiteOperation.count({ where: { instanceId: poolInstance.id, state: 'succeeded', action: 'delete' } }), 1)
  assert.ok(JSON.stringify(proxyConfig).includes(`site-v3-${poolSite.siteKey}-1-deleted`))
  assert.equal(poolGuest, false); assert.equal(poolDeleteCount, 1)
  assert.equal((await prisma.instance.findUniqueOrThrow({ where: { id: poolInstance.id } })).deletionBillingPending, false)
  assert.equal(readPoolCleanup((await prisma.host.findUniqueOrThrow({ where: { id: poolHost.id } })).poolCleanup)?.status, 'pending')
  assert.equal(await saleReady(), 0)
  await processPoolCleanup(poolHost.id)
  assert.equal(await saleReady(), 0, 'unknown customer storage cannot be cleared or released for sale')
  assert.equal(foreignVolume, true)
  foreignVolume = false // Fixture models independently resolved storage; worker must only inspect.
  const retainedCleanup = readPoolCleanup((await prisma.host.findUniqueOrThrow({ where: { id: poolHost.id } })).poolCleanup)
  await prisma.host.update({ where: { id: poolHost.id }, data: { poolCleanup: { ...retainedCleanup, nextAttemptAt: new Date(0).toISOString() } } })
  await executeExpiryEnforcement()
  assert.equal(readPoolCleanup((await prisma.host.findUniqueOrThrow({ where: { id: poolHost.id } })).poolCleanup)?.status, 'done')
  assert.equal(await saleReady(), 1); assert.equal(poolDeleteCount, 1)
  assert.equal(await prisma.instanceBillingRecord.count({ where: { instanceId: poolInstance.id } }), 0)
  console.log('PASS expiry proxy cleanup failure -> persistent retry -> resolved storage -> five-minute patrol returns empty host to sale without administrator reset; no repeated deletion or late debit')
  const scanFailure = await instance('expiry-resume-scan-failure')
  const originalTaskScan = prisma.instanceTask.findMany
  let injectedScanFailure = false
  prisma.instanceTask.findMany = args => {
    if (args.where?.operationEntry === 'auto-renew-resume-v1') {
      injectedScanFailure = true; throw Error('isolated paid resume read failure')
    }
    return originalTaskScan(args)
  }
  try { await executeExpiryEnforcement() } finally { prisma.instanceTask.findMany = originalTaskScan }
  assert.ok(injectedScanFailure)
  assert.equal(remote.get(scanFailure.incusId), 'Stopped', 'resume queue failure must not skip unrelated expiry enforcement')
  const failedRun = await getExpiryEnforcementStatus()
  assert.ok(failedRun.failureCount > 0); assert.equal(failedRun.lastError, 'EXPIRY_RESUME_SCAN_FAILED')
  console.log('PASS paid resume scan failure is recorded while unrelated expiry enforcement still completes')
  for (const changed of ['uuid', 'ephemeral']) {
    const stoppedGuest = await instance('expiry-stop-' + changed)
    const original = identities.get(stoppedGuest.incusId)
    identities.set(stoppedGuest.incusId, changed === 'uuid' ? { ...original, config: { 'volatile.uuid': randomUUID() } } : { ...original, ephemeral: true })
    const beforeStop = stopCount
    await executeExpiryEnforcement()
    assert.ok(stopCount>beforeStop,'expiry current binding selects stop, historical metadata never vetoes it')
    assert.equal(remote.get(stoppedGuest.incusId), 'Stopped')
    identities.set(stoppedGuest.incusId, original)
    await executeExpiryEnforcement()
    assert.equal(remote.get(stoppedGuest.incusId), 'Stopped'); assert.equal(stopCount, beforeStop + 1)
  }
  console.log('PASS expiry stop applies to the current bound instance despite legacy UUID or ephemeral metadata')
  const frozen = await instance('expiry-stop-frozen')
  remote.set(frozen.incusId, 'Frozen')
  await executeExpiryEnforcement()
  assert.equal(remote.get(frozen.incusId), 'Stopped', 'expiry enforces Stopped even when the guest was Frozen')
  const unverifiedStop = await instance('expiry-stop-noop')
  failStop = 'noop'
  await executeExpiryEnforcement()
  assert.equal(remote.get(unverifiedStop.incusId), 'Running')
  assert.ok((await getExpiryEnforcementStatus()).failureCount > 0, 'a successful HTTP reply without actual stop must remain a recorded failure')
  assert.equal(await prisma.log.count({ where: { userId: user.id, instanceId: unverifiedStop.id, action: 'instance.suspended_expired', result: 'warning' } }), 1)
  failStop = false
  await executeExpiryEnforcement()
  assert.equal(remote.get(unverifiedStop.incusId), 'Stopped', 'next patrol verifies and completes the actual stop')
  const lostStop = await instance('expiry-stop-lost-reply')
  failStop = 'lost'; await executeExpiryEnforcement()
  assert.equal(remote.get(lostStop.incusId), 'Stopped')
  const beforeLostRetry = stopCount
  failStop = false; await executeExpiryEnforcement()
  assert.equal(stopCount, beforeLostRetry, 'already stopped after lost reply is verified without a second stop')
  const busyStop = await instance('expiry-stop-busy')
  const busyTask = await prisma.instanceTask.create({ data: { instanceId: busyStop.id, hostId: host.id, userId: user.id,
    taskType: 'stop', status: 'PENDING' } })
  const beforeBusyStop = stopCount
  await executeExpiryEnforcement()
  assert.ok(stopCount>beforeBusyStop)
  assert.equal(remote.get(busyStop.incusId),'Stopped')
  await prisma.instanceTask.delete({ where: { id: busyTask.id } })
  await executeExpiryEnforcement()
  assert.equal(remote.get(busyStop.incusId), 'Stopped', 'original guest is stopped once its competing task ends')
  console.log('PASS Frozen -> Stopped, unverified success -> retry, lost reply -> no duplicate stop, busy -> recorded pending then verified stop')
  const remoteBusy = await instance('expiry-remote-pending')
  remoteOperations = { running: [{ status: 'Running', resources: { instances: ['/1.0/instances/' + remoteBusy.incusId] } }] }
  const beforeRemoteStop = stopCount
  await executeExpiryEnforcement()
  assert.ok(stopCount>beforeRemoteStop,'operation list does not veto force stop')
  assert.equal(remote.get(remoteBusy.incusId),'Stopped')
  remoteOperations = {}
  await executeExpiryEnforcement()
  assert.equal(remote.get(remoteBusy.incusId), 'Stopped')
  await prisma.instance.update({ where: { id: remoteBusy.id }, data: { expiresAt: new Date(Date.now() - 4 * 86400000), suspendedAt: new Date(Date.now() - 4 * 86400000) } })
  remoteOperations = { running: [{ status: 'Running', resources: { instances: ['/1.0/instances/' + remoteBusy.incusId] } }] }
  const beforeRemoteDelete = deleteCount
  await executeExpiryEnforcement()
  assert.ok(deleteCount>beforeRemoteDelete,'reported operation cannot veto current bound expiry deletion')
  assert.equal((await prisma.instance.findUniqueOrThrow({ where: { id: remoteBusy.id } })).deletionBillingPending, false)
  remoteOperations = {}
  await executeExpiryEnforcement()
  assert.equal(remote.has(remoteBusy.incusId), false)
  assert.equal((await prisma.instance.findUniqueOrThrow({ where: { id: remoteBusy.id } })).deletionBillingPending, false)
  console.log('PASS remote operation listing cannot veto expired stop/delete; confirmed absence prevents duplicate deletion')
  const result = { passed: true, realPostgres: true, httpIncusFixture: true, realCustomerOperations: false, offlineSuspensionPreserved: true,
    reconnectStopRetried: true, finiteTermsStoppedRegardlessOfPlanOrManualLabel: true, concurrentRenewChargedOnce: true, renewedNotStopped: true,
    uncertainDeleteKeepsAllocation: true, laterDeleteFinalizesOnce: true, noDuplicateStops: true, restartIdempotent: true,
    missedRenewalCatchup: true, renewalBeforeDeletion: true, recoveryBlocksCharges: true, hourlyFailureNotices: true,
    retentionDeadlineNoCharge: true, deletedMetadataCleaned: true, verifiedPoolReturn: true, staleAutomaticRollsBack: true, stopCount, deleteCount }
  console.log(JSON.stringify(result)); passed = true
} catch(error){integrationFailure=error;console.error(error)} finally {
  await stopExpiryEnforcement()
  for (const task of cron.getTasks().values()) await task.destroy()
  if (poolHostId) { await prisma.instance.deleteMany({ where: { hostId: poolHostId } }); await prisma.host.delete({ where: { id: poolHostId } }) }
  await closeCaddyClients()
  if (poolServer) await new Promise(resolve => poolServer.close(resolve))
  if (originalCaddyCa === undefined) delete process.env.CADDY_CA_PATH; else process.env.CADDY_CA_PATH = originalCaddyCa
  if (originalCaddyName === undefined) delete process.env.CADDY_TLS_SERVER_NAME; else process.env.CADDY_TLS_SERVER_NAME = originalCaddyName
  await prisma.instance.deleteMany({ where: { hostId: host.id } })
  await prisma.host.delete({ where: { id: host.id } })
  await prisma.package.delete({ where: { id: pkg.id } })
  await prisma.user.deleteMany({ where: { id: { in: [owner.id, user.id, poor.id] } } })
  await closeAllClients(); await closePrismaDatabase();server.closeAllConnections();await new Promise(resolve => server.close(resolve))
  await unlink(join(root, 'tls.key')); await unlink(join(root, 'tls.crt'))
  process.exit(integrationFailure||!passed?1:0)
}
