import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import Fastify from 'fastify'
import { protectedAgentFixture } from './fixtures/guest-protection.js'

const url = new URL(process.env.DATABASE_URL || '')
assert.ok(['127.0.0.1', 'localhost', '[::1]'].includes(url.hostname) && url.pathname.endsWith('_pool_test'), 'Use an isolated local *_pool_test database')
process.env.JWT_SECRET ||= 'host-replacement-integration-only'
const { prisma, closePrismaDatabase } = await import('../src/db/prisma.js')
const { encryptSensitiveData } = await import('../src/lib/security.js')
const { requestHostReplacement, replacementCandidates, executeHostReplacement } = await import('../src/services/host-replacement.js')
const { default: routes } = await import('../src/routes/host-replacements.js')
const { closeAllClients } = await import('../src/lib/incus/incus-pool.js')
const { IncusApiError } = await import('../src/lib/incus/incus-client.js')
const { prepareDedicatedDelivery } = await import('../src/services/dedicated-delivery.js')

const prefix = `replace-test-${randomUUID().slice(0, 8)}`
const owner = await prisma.user.create({ data: { username: `${prefix}-admin`, passwordHash: 'unusable-test-hash', role: 'admin' } })
const buyer = await prisma.user.create({ data: { username: `${prefix}-buyer`, passwordHash: 'unusable-test-hash', balance: 100 } })
const group = await prisma.hostMachineGroup.create({ data: { name: prefix } })
const region = await prisma.hostRegionGroup.create({ data: { name: prefix, machineGroupId: group.id, countryCode: 'de' } })
const otherRegion = await prisma.hostRegionGroup.create({ data: { name: `${prefix}-us`, machineGroupId: group.id, countryCode: 'us' } })
let sequence = 0
async function makeHost(extra: Record<string, unknown> = {}) {
  const host = await prisma.host.create({ data: {
    userId: owner.id, name: `${prefix}-${++sequence}`, url: 'https://127.0.0.1:1',
    status: 'online', isInstalled: true, certPath: 'fixture.crt', keyPath: 'fixture.key', singleTenant: true, machineGroupId: group.id,
    regionGroupId: region.id, resourcePreset: 'E2', architecture: 'x86_64',
    cpuAllowanceMax: 200, memoryMax: 768, storageSize: 38, customerDiskGiB: 30,
    natPublicIp: `192.0.2.${sequence}`, natPortStart: 20000, natPortEnd: 30000,
    agent: { create: protectedAgentFixture() }, ...extra
  } })
  await prisma.storagePool.create({ data: { hostId: host.id, name: 'test', driver: 'lvm', purpose: 'instance_data', config: { 'volume.block.filesystem': 'btrfs' } } })
  return host
}
const expiresAt = new Date('2030-01-01T00:00:00Z')
const instanceData = (hostId: number, name: string) => ({
  hostId, userId: buyer.id, name: `${prefix}-${name}`, incusId: `${prefix}-${name}`,
  status: 'running', image: 'fixture-debian-12', cpu: 200, memory: 768, disk: 30720,
  ipv4: '10.10.1.46', dedicatedIpv4: true, dedicatedNetworkReady: true,
  rootPassword: encryptSensitiveData(randomUUID()), billingPrice: 1, expiresAt
})
const app = Fastify()
app.decorate('authenticateAdmin', async (request: any, reply: any) => {
  if (request.headers['x-test-role'] !== 'admin') return reply.code(403).send({ code: 'FORBIDDEN' })
  request.user = { id: owner.id, username: owner.username, role: 'admin' }
})
await app.register(routes, { prefix: '/instances' })
let failure: unknown
try {
  const sourceA = await makeHost({ status: 'offline' })
  const sourceB = await makeHost({ status: 'offline' })
  const a = await prisma.instance.create({ data: instanceData(sourceA.id, 'a') })
  const b = await prisma.instance.create({ data: instanceData(sourceB.id, 'b') })
  const target = await makeHost()
  const crossRegion = await makeHost({ regionGroupId: otherRegion.id, countryCode: 'us' })
  const quarantined = await makeHost({ poolFaulted: true })
  let quarantineWrites = 0
  const quarantineClient = { request: async () => { quarantineWrites++; throw Error('must not contact a quarantined target') } } as any
  await assert.rejects(prepareDedicatedDelivery(quarantineClient, a.id, {
    hostId: quarantined.id, name: a.incusId, ipv4: '10.10.1.46', password: 'fixture-only'
  }), /管理通道或公网配置未就绪/)
  await assert.rejects(prepareDedicatedDelivery(quarantineClient, a.id, {
    hostId: quarantined.id, name: a.incusId, ipv4: '10.10.1.46', password: 'fixture-only', replacementTaskId: 2147483647
  }), /管理通道或公网配置未就绪/)
  assert.equal(quarantineWrites, 0, 'credentials or an unrelated receipt cannot bypass quarantine')
  const missingCertificate = await makeHost({ certPath: null, keyPath: null })
  await makeHost({ architecture: 'aarch64' })
  await makeHost({ memoryMax: 512 })
  const incompatible = await Promise.all([
    makeHost({ cpuAllowanceMax: 300 }), makeHost({ memoryMax: 1024 }),
    makeHost({ customerDiskGiB: 60 }), makeHost({ customerDiskGiB: 20 }),
    makeHost({ resourcePreset: 'ARM2C' }), makeHost({ regionGroupId: otherRegion.id, memoryMax: 1024 })
  ])
  await makeHost({ status: 'offline' })
  assert.deepEqual((await replacementCandidates(a.id)).map(host => host.id), [target.id])
  assert.deepEqual((await replacementCandidates(a.id, true)).map(host => host.id).sort((a, b) => a - b), [target.id, crossRegion.id])
  const options = await app.inject({ method: 'GET', url: `/instances/${a.id}/replacement-options?allRegions=true`, headers: { 'x-test-role': 'admin' } })
  assert.equal(options.statusCode, 200)
  assert.deepEqual(options.json().hosts.map((host: { id: number }) => host.id).sort((a: number, b: number) => a - b), [target.id, crossRegion.id])
  assert.equal(options.json().hosts.find((host: { id: number }) => host.id === crossRegion.id).regionGroupEntry.name, otherRegion.name)
  const wrongScope = await app.inject({ method: 'POST', url: `/instances/${a.id}/replace-host`, headers: { 'x-test-role': 'admin' }, payload: { targetHostId: crossRegion.id, acknowledgeRebuild: true } })
  assert.equal(wrongScope.statusCode, 409, 'cross-region execution requires the selected all-regions scope')
  for (const host of incompatible) {
    const rejected = await app.inject({ method: 'POST', url: `/instances/${a.id}/replace-host`, headers: { 'x-test-role': 'admin' }, payload: { targetHostId: host.id, acknowledgeRebuild: true, allRegions: true } })
    assert.equal(rejected.statusCode, 409, 'larger, smaller or different configurations cannot bypass candidate validation')
  }
  for (const method of ['GET', 'POST'] as const) {
    const response = await app.inject({ method, url: `/instances/${a.id}/${method === 'GET' ? 'replacement-options' : 'replace-host'}`,
      headers: { 'x-test-role': 'user' }, ...(method === 'POST' ? { payload: { targetHostId: crossRegion.id, acknowledgeRebuild: true, allRegions: true } } : { query: { allRegions: 'true' } }) })
    assert.equal(response.statusCode, 403, 'only administrators may view or execute replacement')
  }
  const unconfirmed = await app.inject({ method: 'POST', url: `/instances/${a.id}/replace-host`, headers: { 'x-test-role': 'admin' }, payload: { targetHostId: target.id } })
  assert.equal(unconfirmed.statusCode, 400, 'rebuilding without a backup requires explicit acknowledgement')
  await assert.rejects(requestHostReplacement(a.id, target.id, owner.id, 2147483647), /备份/)
  await assert.rejects(requestHostReplacement(a.id, missingCertificate.id, owner.id), /未就绪/)
  await assert.rejects(() => prisma.instance.create({ data: instanceData(quarantined.id, 'must-not-sell') }), /HOST_POOL_FAULTED/)

  const results = await Promise.allSettled([
    requestHostReplacement(a.id, target.id, owner.id), requestHostReplacement(b.id, target.id, owner.id)
  ])
  assert.equal(results.filter(result => result.status === 'fulfilled').length, 1, 'two requests cannot reserve the same spare')
  const task = await prisma.instanceTask.findFirstOrThrow({ where: { targetHostId: target.id, taskType: 'replace_host' } })
  const before = task.instanceId === a.id ? a : b
  assert.equal((await prisma.host.findUniqueOrThrow({ where: { id: target.id } })).cpuUsed, 200)
  assert.equal((await prisma.host.findUniqueOrThrow({ where: { id: before.hostId } })).poolFaulted, false, 'request preserves delivered source readiness')
  assert.equal((await prisma.instance.findUniqueOrThrow({ where: { id: before.id } })).dedicatedNetworkReady, true)
  assert.equal((await replacementCandidates(before.id)).some(host => host.id === target.id), false)

  // Connection failure before any creation releases only the unused target.
  const processing = await prisma.instanceTask.update({ where: { id: task.id }, data: { status: 'PROCESSING' } })
  await assert.rejects(executeHostReplacement(processing))
  await prisma.instanceTask.update({ where: { id: task.id }, data: { status: 'FAILED' } })
  const released = await prisma.host.findUniqueOrThrow({ where: { id: target.id } })
  assert.equal(released.poolFaulted, false)
  assert.equal(released.cpuUsed, 0)
  assert.equal(released.memoryUsed, 0)
  assert.equal(released.diskUsed, 0)
  const preserved = await prisma.instance.findUniqueOrThrow({ where: { id: before.id } })
  assert.equal(preserved.dedicatedNetworkReady, true, 'failure before creation does not hide existing customer networking')
  assert.equal((await prisma.host.findUniqueOrThrow({ where: { id: before.hostId } })).poolFaulted, false)
  assert.equal(preserved.hostId, before.hostId)
  assert.equal(preserved.userId, before.userId)
  assert.equal(preserved.billingPrice?.toString(), before.billingPrice?.toString())
  assert.equal(preserved.expiresAt?.toISOString(), before.expiresAt?.toISOString())
  assert.equal(Number((await prisma.user.findUniqueOrThrow({ where: { id: buyer.id } })).balance), 100)
  assert.equal(await prisma.balanceLog.count({ where: { userId: buyer.id } }), 0)

  const crossRequest = await app.inject({ method: 'POST', url: `/instances/${before.id}/replace-host`, headers: { 'x-test-role': 'admin' }, payload: { targetHostId: crossRegion.id, acknowledgeRebuild: true, allRegions: true } })
  assert.equal(crossRequest.statusCode, 202, 'same configuration in another region can be reserved')
  const crossTask = await prisma.instanceTask.update({ where: { id: crossRequest.json().taskId }, data: { status: 'PROCESSING' } })
  await assert.rejects(executeHostReplacement(crossTask))
  await prisma.instanceTask.update({ where: { id: crossTask.id }, data: { status: 'FAILED' } })
  assert.equal((await prisma.host.findUniqueOrThrow({ where: { id: crossRegion.id } })).cpuUsed, 0)

  for (const fault of ['existing-target', 'create-response-lost', 'start-failed', 'success']) {
    const spare = await makeHost()
    const queued = await requestHostReplacement(before.id, spare.id, owner.id)
    const running = await prisma.instanceTask.update({ where: { id: queued.taskId }, data: { status: 'PROCESSING' } })
    if (fault === 'success') await prisma.instance.update({ where: { id: before.id }, data: { dedicatedIpv4: false } })
    const targetName = `u${before.userId}-replace${running.id}`
    let remote: any = fault === 'existing-target' ? { name: targetName, status: 'Running' } : null
    const calls: string[] = []
    // Local image and the current client interface keep this controlled transport
    // focused on replacement receipts; real image imports/paid boot are separate.
    const connect: any = async () => ({ baseUrl: spare.url, withBillingInstance() { return this }, async restorePaidBootPolicy() {}, request: async (method: string, path: string, payload: any) => {
      calls.push(method + ' ' + path)
      if (method === 'GET') {
        if (!remote) throw new IncusApiError('Instance not found', 404, path)
        return structuredClone(remote)
      }
      if (method === 'POST' && path === '/1.0/instances') {
        const saved = (await prisma.instanceTask.findUniqueOrThrow({ where: { id: running.id } })).replacementState as any
        assert.equal(saved.stage, 'creating'); assert.equal(saved.targetMarker, payload.config['user.payincus.replacement'])
        assert.equal(saved.targetMarker, payload.config['user.payincus.provisioning-attempt'])
        remote = { name: targetName, type: 'container', devices: payload.devices, profiles: payload.profiles, status: 'Stopped', project: 'default', created_at: new Date().toISOString(),
          config: { ...payload.config, 'volatile.uuid': randomUUID() } }
        if (fault === 'create-response-lost') throw Error('creation accepted; response lost')
        return {}
      }
      if (method === 'PUT' && payload.action === 'start') {
        if (fault !== 'success') throw Error('start failed')
        remote.status = 'Running'; return {}
      }
      if (method === 'DELETE' && path.includes('/files?')) return {}
      throw Error('unexpected replacement fixture request')
    } })
    if (fault === 'success') {
      await executeHostReplacement(running, connect)
      const delivered = await prisma.instance.findUniqueOrThrow({ where: { id: before.id } })
      assert.equal(delivered.hostId, spare.id)
      assert.equal((delivered.snapshottedSpecs as any).managedCleanup.uuid, remote.config['volatile.uuid'])
      assert.equal((delivered.snapshottedSpecs as any).managedCleanup.attempt, remote.config['user.payincus.provisioning-attempt'])
      assert.equal((delivered.snapshottedSpecs as any).recoveryIdentity.createdAt, remote.created_at)
      const { registeredGuestIdentity } = await import('../src/lib/registered-guest-identity.js')
      assert.deepEqual(await registeredGuestIdentity(prisma, delivered, spare), { uuid: remote.config['volatile.uuid'], createdAt: remote.created_at })
      assert.equal(delivered.expiresAt!.getTime(), before.expiresAt!.getTime())
      await prisma.host.update({ where: { id: before.hostId }, data: { poolFaulted: false } })
      await prisma.instance.update({ where: { id: before.id }, data: { hostId: before.hostId, incusId: before.incusId, dedicatedIpv4: true } })
      console.log('PASS replacement success: persisted current provisioning and lifecycle identity, original expiry retained')
      continue
    }
    await assert.rejects(executeHostReplacement(running, connect))
    await prisma.instanceTask.update({ where: { id: running.id }, data: { status: 'FAILED' } })
    const cleanup = (await prisma.host.findUniqueOrThrow({ where: { id: spare.id } })).poolCleanup as any
    assert.equal(cleanup.kind, fault === 'existing-target' ? 'verify_empty' : 'failed_target')
    assert.equal(cleanup.name, targetName)
    assert.ok(!calls.some(call => call === `DELETE /1.0/instances/${targetName}`), 'failure persists cleanup instead of blindly deleting the instance by name')
    if (fault === 'existing-target') assert.ok(calls.every(call => call.startsWith('GET')))
    if (fault === 'start-failed') { assert.equal(cleanup.uuid, remote.config['volatile.uuid']); assert.equal(cleanup.createdAt, remote.created_at) }
    if (fault === 'create-response-lost') assert.equal(cleanup.marker, remote.config['user.payincus.replacement'])
    assert.equal((await prisma.instance.findUniqueOrThrow({ where: { id: before.id } })).hostId, before.hostId)
    console.log(`PASS replacement execution ${fault}: persisted creation binding, original customer preserved, no blind cleanup`)
  }

  // After a process interruption, an uncertain remote target stays quarantined.
  const retry = await requestHostReplacement(before.id, target.id, owner.id)
  const uncertain = await prisma.instanceTask.update({ where: { id: retry.taskId }, data: { status: 'PROCESSING', replacementState: {
    sourceHostId: before.hostId, sourceIncusId: before.incusId, backupUploadId: null,
    targetIncusId: `${prefix}-uncertain`, stage: 'creating'
  } } })
  await assert.rejects(executeHostReplacement(uncertain))
  await prisma.instanceTask.update({ where: { id: retry.taskId }, data: { status: 'FAILED' } })
  assert.equal((await prisma.host.findUniqueOrThrow({ where: { id: target.id } })).poolFaulted, true)
  assert.equal((await prisma.host.findUniqueOrThrow({ where: { id: target.id } })).cpuUsed, 200)
  assert.equal((await replacementCandidates(before.id)).some(host => host.id === target.id), false)
  await assert.rejects(() => prisma.instance.create({ data: instanceData(target.id, 'unsafe-reuse') }), /HOST_POOL_FAULTED/)
  console.log('Host replacement: permissions, concurrent reservation, billing preservation, verified release and persistent quarantine passed')
} catch (error) {
  failure = error
} finally {
  await app.close()
  await prisma.instance.deleteMany({ where: { userId: buyer.id } })
  await prisma.host.deleteMany({ where: { userId: owner.id } })
  await prisma.hostRegionGroup.deleteMany({ where: { id: { in: [region.id, otherRegion.id] } } })
  await prisma.hostMachineGroup.delete({ where: { id: group.id } })
  await prisma.user.deleteMany({ where: { id: { in: [buyer.id, owner.id] } } })
  await closeAllClients()
  await closePrismaDatabase()
}
if (failure) console.error(failure)
process.exit(failure ? 1 : 0)
