import assert from 'node:assert/strict'
import { createHash, createHmac, randomUUID, X509Certificate } from 'node:crypto'
import { execFileSync, spawn, type ChildProcessWithoutNullStreams } from 'node:child_process'
import { mkdir, mkdtemp, readFile, rm, writeFile } from 'node:fs/promises'
import { createServer, request as httpsRequest } from 'node:https'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { fileURLToPath } from 'node:url'
import Fastify from 'fastify'
import { Prisma } from '@prisma/client'

const database = new URL(process.env.DATABASE_URL || '')
assert.equal(database.hostname, '127.0.0.1')
assert.match(database.pathname, /^\/[a-z0-9_]+_pool_test$/)
assert.notEqual(process.env.NODE_ENV, 'production')
const timers = globalThis.setInterval
globalThis.setInterval = ((...args: Parameters<typeof setInterval>) => timers(...args).unref()) as typeof setInterval
const { prisma, closePrismaDatabase } = await import('../src/db/prisma.js')
const queue = await import('../src/services/host-maintenance-instruction-queue.js')
const coordination = await import('../src/services/host-maintenance-coordination.js')
const { transferHostIdentity } = await import('../src/lib/transfer-host-identity.js')
const { createAgentBodyHash, createAgentSignature, generateAgentId, generateAgentSecret, hashAgentSecret } = await import('../src/lib/agent-auth.js')
const { encryptSensitiveData } = await import('../src/lib/security.js')
const { closeAllClients } = await import('../src/lib/incus/incus-pool.js')
const { recoveryHeld } = await import('../src/services/platform-backup-core.js')
const { default: agentRoutes } = await import('../src/routes/agent.js')
const { default: securityHardeningRoutes } = await import('../src/routes/security-hardening.js')
globalThis.setInterval = timers

const tag = 'maintenance-queue-' + randomUUID().slice(0, 8), root = await mkdtemp(join(tmpdir(), tag))
const keyPath = join(root, 'key.pem'), certPath = join(root, 'cert.pem')
Object.assign(process.env,{PANEL_CRT_PATH:certPath,PANEL_KEY_PATH:keyPath})
execFileSync(process.env.REVIEW_OPENSSL || 'openssl', ['req','-x509','-newkey','rsa:2048','-nodes','-days','1',
  '-subj','/CN=loopback fixture','-addext','subjectAltName=IP:127.0.0.1','-keyout',keyPath,'-out',certPath],
  { stdio: 'pipe', windowsHide: true })
const certificate = await readFile(certPath), key = await readFile(keyPath), binaryHash = 'a'.repeat(64)
const beforeCapable = coordination.hostMaintenanceCoordinationDependencies.capable
coordination.hostMaintenanceCoordinationDependencies.capable = async () => true
let beforeRemote: (() => Promise<void>) | undefined, failRemote = false, remoteReads = 0, cases = 0
const remote = createServer({ key, cert: certificate, ca: certificate, requestCert: true, rejectUnauthorized: true }, async (req, res) => {
  assert.ok((req.socket as any).authorized, 'real Incus mTLS must pass')
  assert.equal(req.method, 'GET', 'the fixture must observe zero customer writes')
  res.setHeader('content-type', 'application/json')
  if (req.url === '/1.0') return res.end(JSON.stringify({ type: 'sync', metadata: { api_version: '1.0' } }))
  assert.ok(['/1.0/instances?recursion=1&all-projects=true','/1.0/operations?recursion=1&all-projects=true'].includes(req.url!))
  remoteReads++
  try {
    const action = beforeRemote; beforeRemote = undefined; await action?.()
    if (failRemote) { res.statusCode = 503; return res.end(JSON.stringify({ type: 'error', error: 'fixture traffic failure', error_code: 503 })) }
    res.end(JSON.stringify({ type: 'sync', metadata: req.url!.startsWith('/1.0/instances') ? [] : {} }))
  } catch { res.statusCode = 503; res.end(JSON.stringify({ type: 'error', error: 'fixture boundary failed', error_code: 503 })) }
})
await new Promise<void>(resolve => remote.listen(0, '127.0.0.1', resolve))
const remoteUrl = `https://127.0.0.1:${(remote.address() as any).port}`
const owner = await prisma.user.create({ data: { username: tag, passwordHash: 'unusable-isolated-fixture', role: 'admin' } })
const hosts: number[] = [], secrets = new Map<number, string>(), app = Fastify({ logger: false })
app.decorate('authenticate',async()=>{})
app.decorate('authenticateAdmin',async(request:any)=>{request.user={id:Number(request.headers['x-fixture-actor']||owner.id),role:'admin'}})
await app.register(agentRoutes, { prefix: '/api/agent' })
await app.register(securityHardeningRoutes, { prefix: '/api/hosts' })
await app.listen({ host: '127.0.0.1', port: 0 })
let relay: ChildProcessWithoutNullStreams | undefined
const holdRoot = process.env.PLATFORM_BACKUP_STATE_DIR || join(root, 'empty-recovery')
process.env.PLATFORM_BACKUP_STATE_DIR = holdRoot
const holdFile = join(holdRoot, 'recovery-hold.json')

const pause = (ms = 20) => new Promise(resolve => setTimeout(resolve, ms))
let nextHostName = 0
async function wait(check: () => Promise<boolean>, message: string) {
  const end = Date.now() + 15_000
  while (!await check()) { assert.ok(Date.now() < end, message); await pause() }
}
async function makeHost(mode: 'needed' | 'verified' | 'services' = 'needed') {
  const host = await prisma.host.create({ data: { userId: owner.id, name: tag + nextHostName++, url: remoteUrl, singleTenant: true,
    status: 'online', isInstalled: true, certPath, keyPath, serverCertificate: certificate.toString(), serverFingerprint: new X509Certificate(certificate).fingerprint256 } })
  hosts.push(host.id)
  const requestId = randomUUID(), identity = transferHostIdentity(host), secret = generateAgentSecret(), now = new Date().toISOString()
  const fence = mode === 'needed' ? null : { version: 1, requestId, hostIdentity: identity, phase: 'verified', binaryHash, instances: [] }
  if (fence) await prisma.host.update({ where: { id: host.id }, data: { securityHardening: { incusCompat: fence } } })
  const report = { hostProvisioningStatus: { version: 1, ready: true, checkedAt: now, incusCompat: mode === 'needed' ? 'needed' : 'verified',
    compatHash: binaryHash, ...(fence ? { compatRequest: requestId } : {}), ...(mode === 'services' ? { serviceSecurity: { version: 1,
      state: 'activation-required', pending: ['clock'], observationHash: 'b'.repeat(64), checkedAt: now, nextCheckAt: new Date(Date.now()+60000).toISOString() } } : {}) } }
  const agent = await prisma.hostAgent.create({ data: { hostId: host.id, agentId: generateAgentId(), secretHash: hashAgentSecret(secret),
    secretEncrypted: encryptSensitiveData(secret), enabled: true, status: 'online', lastSeenAt: new Date(),
    capabilities: ['incus-sysinfo-compat-v1','maintenance-coordination-v2','host-service-security-v1'], lastReport: report } })
  secrets.set(agent.id, secret)
  return { host, agent }
}
const state = async (id: number) => (await prisma.host.findUniqueOrThrow({ where: { id } })).securityHardening as any
const task = (hostId: number) => prisma.hostMaintenanceInstructionTask.findUniqueOrThrow({ where: { hostId } })
async function processTask(hostId: number) { await queue.processHostMaintenanceInstruction(hostId, (await task(hostId)).generation) }
const body = (agent: any) => ({ version: 'isolated-current', capabilities: agent.capabilities,
  hostProvisioningStatus: agent.lastReport.hostProvisioningStatus, metrics: { heartbeatIntervalSeconds: 30 } })
const sign = (agent: any, payload: unknown, timestamp = Date.now(), nonce = randomUUID()) => ({
  'x-incudal-agent-id': agent.agentId, 'x-incudal-timestamp': String(timestamp), 'x-incudal-nonce': nonce,
  'x-incudal-body-sha256': createAgentBodyHash(payload), 'x-incudal-signature': createAgentSignature(secrets.get(agent.id)!,
    { method: 'POST', path: '/api/agent/heartbeat', timestamp: String(timestamp), nonce, bodyHash: createAgentBodyHash(payload) }) })
function verifyMac(agent: any, nonce: string, response: { body: string; headers: Record<string, any> }) {
  assert.equal(response.headers['x-incudal-response-signature'], createHmac('sha256', secrets.get(agent.id)!).update('payincus/agent-response/v1\n'+nonce+'\n').update(response.body).digest('hex'))
}

try {
  assert.equal(await coordination.refreshHostMaintenanceCoordination(), true)
  const healthy = await makeHost('verified'), healthyState = JSON.stringify(await state(healthy.host.id))
  for (let i=0;i<5;i++) await queue.enqueueHostMaintenanceInstruction(healthy.agent)
  assert.equal(await prisma.hostMaintenanceInstructionTask.count(), 0)
  assert.equal(JSON.stringify(await state(healthy.host.id)), healthyState); cases++

  const upgraded = await makeHost('verified'), oldFence = (await state(upgraded.host.id)).incusCompat
  const newHash = 'b'.repeat(64)
  const oldProof = { version: 1, phase: 'verified', requestId: oldFence.requestId, hostIdentity: oldFence.hostIdentity, binaryHash,
    checkedAt: new Date().toISOString(), guests: [] }
  await prisma.host.update({ where: { id: upgraded.host.id }, data: { securityHardening: { incusCompat: { ...oldFence, phase: 'prepared' } } } })
  upgraded.agent = await prisma.hostAgent.update({ where: { id: upgraded.agent.id }, data: {
    capabilities: [...upgraded.agent.capabilities as string[], 'incus-compat-baseline-v1'],
    lastReport: { hostProvisioningStatus: { version: 1, ready: true, checkedAt: new Date().toISOString(),
      incusCompat: 'needed', compatRequest: oldFence.requestId, compatHash: newHash, compatVerified: oldProof } } } })
  await queue.enqueueHostMaintenanceInstruction(upgraded.agent); await processTask(upgraded.host.id)
  assert.equal((await state(upgraded.host.id)).incusCompat.phase,'prepared','the old completion never creates an intermediate saleable generation')
  assert.deepEqual((await state(upgraded.host.id)).incusCompatHistory[0].fence, oldFence, 'the exact verified original is retained')
  assert.deepEqual((await state(upgraded.host.id)).incusCompatHistory[0].preparedFence, {...oldFence,phase:'prepared'},'the original prepared source is also retained')
  assert.equal((await task(upgraded.host.id)).instruction && ((await task(upgraded.host.id)).instruction as any).binaryHash,newHash)
  assert.equal((upgraded.agent.lastReport as any).hostProvisioningStatus.compatHash, newHash, 'candidate report is never rewritten to look installed')
  assert.equal((await state(upgraded.host.id)).incusCompat.phase, 'prepared')
  assert.equal((await state(upgraded.host.id)).incusCompat.binaryHash, newHash)
  assert.deepEqual((await state(upgraded.host.id)).incusCompatHistory[0].fence, oldFence, 'prior verified target remains in the durable upgrade history')
  assert.equal((await state(upgraded.host.id)).incusCompat.requestId, oldFence.requestId, 'existing journal authority is preserved for the scoped new candidate')
  assert.equal((await queue.readHostMaintenanceInstruction(upgraded.agent))?.binaryHash, newHash); cases++
  const originalInstruction = (await task(upgraded.host.id)).instruction as any
  for (const hash of [undefined, binaryHash, 'invalid']) {
    const changed = { ...originalInstruction, binaryHash: hash }; if (hash === undefined) delete changed.binaryHash
    await prisma.hostMaintenanceInstructionTask.update({ where: { hostId: upgraded.host.id }, data: { instruction: changed } })
    assert.equal(await queue.readHostMaintenanceInstruction(upgraded.agent), null, 'a stored permission must bind the exact prepared binary'); cases++
  }
  await prisma.hostMaintenanceInstructionTask.update({ where: { hostId: upgraded.host.id }, data: { instruction: originalInstruction } })
  const candidateC = 'c'.repeat(64), unappliedB = (await state(upgraded.host.id)).incusCompat
  upgraded.agent = await prisma.hostAgent.update({ where: { id: upgraded.agent.id }, data: { lastReport: {
    hostProvisioningStatus: { version: 1, ready: true, checkedAt: new Date().toISOString(), incusCompat: 'needed',
      compatRequest: oldFence.requestId, compatHash: candidateC, compatVerified: { ...oldProof, checkedAt: new Date().toISOString() } } } } })
  assert.equal(await queue.readHostMaintenanceInstruction(upgraded.agent), null, 'A→B→C revokes the unapplied B permission before any new planning')
  await queue.enqueueHostMaintenanceInstruction(upgraded.agent); await processTask(upgraded.host.id)
  const rebased = await state(upgraded.host.id)
  assert.deepEqual(rebased.incusCompatHistory[1].fence, unappliedB)
  assert.equal(rebased.incusCompatHistory[1].fence.phase, 'prepared', 'unapplied B is never falsely completed')
  assert.equal(rebased.incusCompatHistory[1].reason, 'superseded-unapplied')
  assert.equal(rebased.incusCompat.binaryHash, candidateC)
  assert.equal((await queue.readHostMaintenanceInstruction(upgraded.agent))?.binaryHash, candidateC); cases++
  upgraded.agent = await prisma.hostAgent.update({ where: { id: upgraded.agent.id }, data: { lastReport: {
    hostProvisioningStatus: { version: 1, ready: true, checkedAt: new Date().toISOString(), incusCompat: 'verified',
      compatRequest: oldFence.requestId, compatHash: candidateC } } } })
  await queue.enqueueHostMaintenanceInstruction(upgraded.agent); await processTask(upgraded.host.id)
  assert.equal((await state(upgraded.host.id)).incusCompat.phase, 'verified')
  assert.equal((await state(upgraded.host.id)).incusCompat.binaryHash, candidateC); cases++
  await queue.enqueueHostMaintenanceInstruction(upgraded.agent)

  for (const mutation of [{ requestId: randomUUID() }, { hostIdentity: 'f'.repeat(64) }, { binaryHash: 'invalid' }, { phase: 'prepared' },
    { checkedAt: new Date(Date.now() - 91000).toISOString() }, { version: true }, { extra: 'untrusted' }]) {
    const target = await makeHost('verified'), fence = (await state(target.host.id)).incusCompat
    const prepared = { ...fence, phase: 'prepared' }
    await prisma.host.update({ where: { id: target.host.id }, data: { securityHardening: { incusCompat: prepared } } })
    target.agent = await prisma.hostAgent.update({ where: { id: target.agent.id }, data: {
      capabilities: [...target.agent.capabilities as string[], 'incus-compat-baseline-v1'],
      lastReport: { hostProvisioningStatus: { version: 1, ready: true, checkedAt: new Date().toISOString(),
        incusCompat: 'needed', compatRequest: fence.requestId, compatHash: newHash,
        compatVerified: { ...oldProof, requestId: fence.requestId, hostIdentity: fence.hostIdentity, ...mutation } } } } })
    await queue.enqueueHostMaintenanceInstruction(target.agent); await processTask(target.host.id)
    assert.deepEqual((await state(target.host.id)).incusCompat, prepared, 'invalid prior-generation evidence cannot clear or rebase a pending fence')
    assert.equal((await task(target.host.id)).error, 'HOST_INCUS_COMPATIBILITY_BASELINE_REQUIRED')
    assert.equal((await task(target.host.id)).instruction, null); cases++
    await prisma.hostMaintenanceInstructionTask.deleteMany({ where: { hostId: target.host.id } })
  }

  for (const phase of ['verified', 'rolled-back']) {
    const target = await makeHost('verified'), original = (await state(target.host.id)).incusCompat
    const prepared = { ...original, phase: 'prepared', binaryHash: 'c'.repeat(64) }
    await prisma.host.update({ where: { id: target.host.id }, data: { securityHardening: { incusCompat: prepared } } })
    target.agent = await prisma.hostAgent.update({ where: { id: target.agent.id }, data: {
      capabilities: [...target.agent.capabilities as string[], 'incus-compat-baseline-v1'], lastReport: { hostProvisioningStatus: {
        version: 1, ready: true, checkedAt: new Date().toISOString(), incusCompat: 'needed', compatRequest: original.requestId,
        compatHash: newHash, compatVerified: { ...oldProof, phase, requestId: original.requestId, hostIdentity: original.hostIdentity, checkedAt: new Date().toISOString() } } } } })
    await queue.enqueueHostMaintenanceInstruction(target.agent); await processTask(target.host.id)
    const result = await state(target.host.id)
    assert.deepEqual(result.incusCompatHistory[0].fence, prepared)
    assert.equal(result.incusCompatHistory[0].reason, phase === 'rolled-back' ? 'superseded-rolled-back' : 'superseded-unapplied')
    assert.equal(result.incusCompat.phase, 'prepared'); assert.equal(result.incusCompat.binaryHash, newHash)
    assert.equal(result.incusCompat.requestId, original.requestId)
    assert.equal((await queue.readHostMaintenanceInstruction(target.agent))?.binaryHash, newHash); cases++
    await prisma.hostMaintenanceInstructionTask.deleteMany({ where: { hostId: target.host.id } })
  }
  for (const reason of ['HOST_MAINTENANCE_JOURNAL_UNKNOWN','HOST_MAINTENANCE_JOURNAL_CONFLICT','HOST_MAINTENANCE_COORDINATION_PENDING','HOST_INCUS_COMPATIBILITY_CHECK_FAILED']) {
    const target = await makeHost('verified'), original = (await state(target.host.id)).incusCompat
    const prepared = { ...original, phase: 'prepared', binaryHash: 'c'.repeat(64) }
    await prisma.host.update({ where: { id: target.host.id }, data: { securityHardening: { incusCompat: prepared } } })
    target.agent = await prisma.hostAgent.update({ where: { id: target.agent.id }, data: {
      capabilities: [...target.agent.capabilities as string[], 'incus-compat-baseline-v1'], lastReport: { hostProvisioningStatus: {
        version: 1, ready: true, checkedAt: new Date().toISOString(), incusCompat: 'needed', compatRequest: original.requestId,
        compatHash: newHash, compatError: reason,
        compatVerified: { ...oldProof, requestId: original.requestId, hostIdentity: original.hostIdentity, checkedAt: new Date().toISOString() } } } } })
    await queue.enqueueHostMaintenanceInstruction(target.agent); await processTask(target.host.id)
    assert.deepEqual((await state(target.host.id)).incusCompat, prepared, 'a healthy daemon does not release another persistent maintenance owner')
    assert.equal((await state(target.host.id)).incusCompatHistory, undefined)
    assert.equal((await task(target.host.id)).error, reason)
    assert.equal(await queue.readHostMaintenanceInstruction(target.agent), null); cases++
    await prisma.hostMaintenanceInstructionTask.deleteMany({ where: { hostId: target.host.id } })
  }

  const basic = await makeHost()
  await queue.enqueueHostMaintenanceInstruction(basic.agent)
  const first = await task(basic.host.id)
  await prisma.hostMaintenanceInstructionTask.update({ where: { hostId: basic.host.id }, data: { attempts: 2, nextAttemptAt: new Date(Date.now()+60000) } })
  for (let i=0;i<8;i++) {
    const report = { ...basic.agent.lastReport as any, metrics: { cpu: i }, signedAt: Date.now(), hostProvisioningStatus: { ...(basic.agent.lastReport as any).hostProvisioningStatus, checkedAt: new Date().toISOString() } }
    basic.agent = await prisma.hostAgent.update({ where: { id: basic.agent.id }, data: { lastReport: report, lastSeenAt: new Date() } })
    await queue.enqueueHostMaintenanceInstruction(basic.agent)
  }
  const merged = await task(basic.host.id)
  assert.equal(merged.generation, first.generation); assert.equal(merged.requestedAt.getTime(), first.requestedAt.getTime()); assert.equal(merged.attempts, 2)
  assert.equal(merged.workHash, first.workHash); cases++
  await prisma.hostMaintenanceInstructionTask.update({ where: { hostId: basic.host.id }, data: { nextAttemptAt: new Date(0) } })
  await processTask(basic.host.id)
  assert.equal((await task(basic.host.id)).status, 'completed')
  assert.equal((await state(basic.host.id)).incusCompat.phase, 'prepared')
  assert.ok(await queue.readHostMaintenanceInstruction(basic.agent)); cases++
  await prisma.host.update({ where: { id: basic.host.id }, data: { status: 'offline' } })
  assert.equal(await queue.readHostMaintenanceInstruction(basic.agent), null)
  await prisma.host.update({ where: { id: basic.host.id }, data: { status: 'online' } }); cases++

  for (const capability of ['incus-sysinfo-compat-v1','maintenance-coordination-v2','host-service-security-v1']) {
    const originalCapabilities = basic.agent.capabilities as string[]
    await prisma.hostAgent.update({ where: { id: basic.agent.id }, data: { capabilities: originalCapabilities.filter(value => value !== capability) } })
    assert.equal(await queue.readHostMaintenanceInstruction(basic.agent), null, 'new reports must revoke stored protocol authority: ' + capability)
    await prisma.hostAgent.update({ where: { id: basic.agent.id }, data: { capabilities: originalCapabilities } })
    assert.ok(await queue.readHostMaintenanceInstruction(basic.agent)); cases++
  }

  for (const change of ['generation','credential','capability','identity','occupied','hold','cancel'] as const) {
    const target = await makeHost()
    await queue.enqueueHostMaintenanceInstruction(target.agent)
    const stop = new AbortController()
    let guestId: number | undefined
    beforeRemote = async () => {
      if (change === 'generation') {
        target.agent = await prisma.hostAgent.update({ where: { id: target.agent.id }, data: { lastReport: { hostProvisioningStatus: { incusCompat: 'needed', compatHash: 'c'.repeat(64) } } } })
        await queue.enqueueHostMaintenanceInstruction(target.agent)
      } else if (change === 'credential') await prisma.hostAgent.update({ where: { id: target.agent.id }, data: { enabled: false, status: 'disabled' } })
      else if (change === 'capability') await prisma.hostAgent.update({ where: { id: target.agent.id }, data: { capabilities: ['incus-sysinfo-compat-v1'] } })
      else if (change === 'identity') await prisma.host.update({ where: { id: target.host.id }, data: { url: remoteUrl + '/different-identity' } })
      else if (change === 'occupied') guestId = (await prisma.instance.create({ data: { hostId: target.host.id, userId: owner.id, name: tag, incusId: randomUUID(), image: 'fixture', cpu: 1, memory: 128, disk: 1024, status: 'stopped' } })).id
      else if (change === 'hold') { await mkdir(holdRoot,{recursive:true}); await writeFile(holdFile,'{}'); assert.equal(recoveryHeld(),true) }
      else stop.abort()
    }
    await queue.processHostMaintenanceInstruction(target.host.id, (await task(target.host.id)).generation, stop.signal)
    if(change==='cancel')assert.equal((await task(target.host.id)).attempts,0,'shutdown does not consume a failed-work retry')
    assert.equal((await state(target.host.id))?.incusCompat, undefined, 'obsolete result cannot ghost-write a fence: ' + change)
    if(change==='credential')await assert.rejects(queue.readHostMaintenanceInstruction(target.agent),/AGENT_DISABLED/)
    else assert.equal(await queue.readHostMaintenanceInstruction(target.agent), null)
    if (change === 'hold') await rm(holdFile)
    if (guestId) await prisma.instance.delete({ where: { id: guestId } })
    await prisma.hostMaintenanceInstructionTask.deleteMany({ where: { hostId: target.host.id } }); cases++
  }

  const expired = await makeHost()
  await queue.enqueueHostMaintenanceInstruction(expired.agent)
  const previous = await prisma.hostMaintenanceInstructionTask.update({ where: { hostId: expired.host.id }, data: { status: 'processing', leaseToken: randomUUID(), leaseUntil: new Date(0) } })
  await processTask(expired.host.id)
  const restarted = await task(expired.host.id)
  assert.equal(restarted.status,'completed')
  await queue.processHostMaintenanceInstruction(expired.host.id, previous.generation, undefined, previous)
  assert.deepEqual(await task(expired.host.id),restarted); cases++

  const services=await makeHost('services')
  await queue.enqueueHostMaintenanceInstruction(services.agent);await processTask(services.host.id)
  assert.equal((await state(services.host.id)).incusCompat.purpose,'host-service-security')
  assert.equal((await queue.readHostMaintenanceInstruction(services.agent))?.purpose,'host-service-security');cases++
  const serviceReport=services.agent.lastReport as any
  services.agent=await prisma.hostAgent.update({where:{id:services.agent.id},data:{lastReport:{...serviceReport,hostProvisioningStatus:{...serviceReport.hostProvisioningStatus,serviceSecurity:{...serviceReport.hostProvisioningStatus.serviceSecurity,state:'checked',pending:[],observationHash:'c'.repeat(64),checkedAt:new Date().toISOString()}}}}})
  await queue.enqueueHostMaintenanceInstruction(services.agent);await processTask(services.host.id)
  assert.equal((await state(services.host.id)).incusCompat.phase,'prepared','empty pending list alone cannot prove original activation');cases++
  const verifiedServiceReport=services.agent.lastReport as any
  services.agent=await prisma.hostAgent.update({where:{id:services.agent.id},data:{lastReport:{...verifiedServiceReport,hostProvisioningStatus:{...verifiedServiceReport.hostProvisioningStatus,serviceSecurity:{...verifiedServiceReport.hostProvisioningStatus.serviceSecurity,appliedObservationHash:'b'.repeat(64),checkedAt:new Date().toISOString()}}}}})
  await queue.enqueueHostMaintenanceInstruction(services.agent);await processTask(services.host.id)
  assert.equal((await state(services.host.id)).incusCompat.phase,'verified');cases++

  const interrupted=await makeHost('services')
  await queue.enqueueHostMaintenanceInstruction(interrupted.agent);await processTask(interrupted.host.id)
  const originalService=(await state(interrupted.host.id)).incusCompat
  const pendingReport={hostProvisioningStatus:{version:1,ready:false,checkedAt:new Date().toISOString(),incusCompat:'pending',
    compatRequest:originalService.requestId,compatHash:binaryHash,compatError:'HOST_MAINTENANCE_COORDINATION_PENDING',
    serviceSecurity:{version:1,state:'unknown',pending:['dns'],observationHash:'c'.repeat(64),originalObservationHash:'b'.repeat(64),
      checkedAt:new Date().toISOString(),nextCheckAt:new Date(Date.now()+60000).toISOString()}}}
  const resumeCapabilities=[...interrupted.agent.capabilities as string[],'incus-compat-baseline-v1']
  interrupted.agent=await prisma.hostAgent.update({where:{id:interrupted.agent.id},data:{capabilities:resumeCapabilities,lastReport:pendingReport}})
  const resumePayload=body(interrupted.agent),resumeHeaders=sign(interrupted.agent,resumePayload)
  const resumeHeartbeat=await app.inject({method:'POST',url:'/api/agent/heartbeat',headers:resumeHeaders,payload:resumePayload})
  assert.equal(resumeHeartbeat.statusCode,200);verifyMac(interrupted.agent,resumeHeaders['x-incudal-nonce'],resumeHeartbeat)
  interrupted.agent=await prisma.hostAgent.findUniqueOrThrow({where:{id:interrupted.agent.id}})
  assert.equal((interrupted.agent.lastReport as any).hostProvisioningStatus.serviceSecurity.originalObservationHash,'b'.repeat(64),'real authenticated heartbeat retains original writer separately');cases++
  const beforeResumeReads=remoteReads;failRemote=true
  await queue.enqueueHostMaintenanceInstruction(interrupted.agent);await processTask(interrupted.host.id)
  failRemote=false
  const originalPermit=await queue.readHostMaintenanceInstruction(interrupted.agent)
  assert.equal(originalPermit?.purpose,'host-service-security');assert.equal(originalPermit?.observationHash,'b'.repeat(64))
  assert.equal(originalPermit?.binaryHash,binaryHash);assert.equal(remoteReads,beforeResumeReads,'in-flight daemon exit must not deadlock renewal of its existing permission')
  assert.deepEqual((await state(interrupted.host.id)).incusCompat,originalService,'continuation retains the original service fence');cases++
  for(const mutation of ['original-observation','candidate','capability','unknown-journal','conflicting-journal'] as const){
    const altered=structuredClone(pendingReport)
    if(mutation==='original-observation')altered.hostProvisioningStatus.serviceSecurity.originalObservationHash='d'.repeat(64)
    if(mutation==='candidate')altered.hostProvisioningStatus.compatHash='d'.repeat(64)
    if(mutation==='unknown-journal')altered.hostProvisioningStatus.compatError='HOST_MAINTENANCE_JOURNAL_UNKNOWN'
    if(mutation==='conflicting-journal')altered.hostProvisioningStatus.compatError='HOST_MAINTENANCE_JOURNAL_CONFLICT'
    interrupted.agent=await prisma.hostAgent.update({where:{id:interrupted.agent.id},data:{lastReport:altered,
      capabilities:mutation==='capability'?resumeCapabilities.filter(c=>c!=='incus-compat-baseline-v1'):resumeCapabilities}})
    await queue.enqueueHostMaintenanceInstruction(interrupted.agent);await processTask(interrupted.host.id)
    assert.equal(await queue.readHostMaintenanceInstruction(interrupted.agent),null,'unproven original service continuation: '+mutation)
    assert.deepEqual((await state(interrupted.host.id)).incusCompat,originalService);cases++
  }
  interrupted.agent=await prisma.hostAgent.update({where:{id:interrupted.agent.id},data:{lastReport:pendingReport,capabilities:resumeCapabilities}})
  await queue.enqueueHostMaintenanceInstruction(interrupted.agent);await processTask(interrupted.host.id)
  await mkdir(holdRoot,{recursive:true});await writeFile(holdFile,'{}')
  assert.equal(await queue.readHostMaintenanceInstruction(interrupted.agent),null,'recovery hold also fences original in-flight service continuation')
  assert.deepEqual((await state(interrupted.host.id)).incusCompat,originalService);await rm(holdFile);cases++
  const completedServiceReport={hostProvisioningStatus:{...pendingReport.hostProvisioningStatus,incusCompat:'needed',compatHash:'d'.repeat(64),compatError:'',
    compatVerified:{version:1,phase:'verified',requestId:originalService.requestId,hostIdentity:originalService.hostIdentity,binaryHash,
      checkedAt:new Date().toISOString(),guests:[]},
    serviceSecurity:{...pendingReport.hostProvisioningStatus.serviceSecurity,state:'checked',pending:[],originalObservationHash:'',appliedObservationHash:'b'.repeat(64),checkedAt:new Date().toISOString()}}}
  interrupted.agent=await prisma.hostAgent.update({where:{id:interrupted.agent.id},data:{lastReport:completedServiceReport}})
  await queue.enqueueHostMaintenanceInstruction(interrupted.agent);await processTask(interrupted.host.id)
  const advancedService=await state(interrupted.host.id)
  assert.equal(advancedService.incusCompat.phase,'prepared','new target remains fenced while original service completion is recorded atomically')
  assert.equal(advancedService.incusCompat.binaryHash,'d'.repeat(64));assert.equal(advancedService.incusCompat.requestId,originalService.requestId)
  assert.equal(advancedService.incusCompatHistory[0].reason,'completed-service-previous-generation')
  assert.deepEqual(advancedService.incusCompatHistory[0].preparedFence,originalService)
  assert.equal(advancedService.incusCompatHistory[0].fence.phase,'verified')
  assert.equal((await queue.readHostMaintenanceInstruction(interrupted.agent))?.purpose,'incus-compat');cases++

  const failed = await makeHost(); await queue.enqueueHostMaintenanceInstruction(failed.agent); failRemote = true
  for (let i=0;i<6;i++) {
    await prisma.hostMaintenanceInstructionTask.update({ where: { hostId: failed.host.id }, data: { nextAttemptAt: new Date(0) } })
    await processTask(failed.host.id)
  }
  failRemote = false
  assert.equal((await task(failed.host.id)).status,'blocked'); assert.equal((await task(failed.host.id)).attempts,6)
  await queue.enqueueHostMaintenanceInstruction(failed.agent)
  const failedReads=remoteReads; await processTask(failed.host.id)
  assert.equal(remoteReads,failedReads); assert.equal((await task(failed.host.id)).status,'blocked'); cases++

  const manual=await makeHost();await queue.enqueueHostMaintenanceInstruction(manual.agent)
  const paused=await prisma.hostMaintenanceInstructionTask.update({where:{hostId:manual.host.id},data:{status:'blocked',attempts:6,
    error:'HARDENING_KERNEL_CHANNEL_UPGRADE_REQUIRED',instruction:{private:'must-clear'},expiresAt:new Date(Date.now()+60000)}})
  const beforeManual=JSON.stringify(await state(manual.host.id)),retryUrl=`/api/hosts/${manual.host.id}/security-hardening/instruction-retry`
  assert.equal((await app.inject({method:'POST',url:retryUrl,payload:{force:true}})).statusCode,400)
  for(const data of [{role:'user' as const},{role:'admin' as const,status:'banned' as const}]){
    await prisma.user.update({where:{id:owner.id},data})
    assert.equal((await app.inject({method:'POST',url:retryUrl,payload:{}})).statusCode,403)
    assert.equal((await task(manual.host.id)).generation,paused.generation);cases++
  }
  await prisma.user.update({where:{id:owner.id},data:{role:'admin',status:'active'}})
  await mkdir(holdRoot,{recursive:true});await writeFile(holdFile,'{}')
  assert.equal((await app.inject({method:'POST',url:retryUrl,payload:{}})).statusCode,503)
  assert.equal((await task(manual.host.id)).status,'blocked');await rm(holdFile);cases++
  const retried=await Promise.all([app.inject({method:'POST',url:retryUrl,payload:{}}),app.inject({method:'POST',url:retryUrl,payload:{}})])
  assert.deepEqual(retried.map(response=>response.statusCode).sort(),[200,409])
  const requeued=await task(manual.host.id)
  assert.equal(requeued.generation,paused.generation+1);assert.equal(requeued.status,'pending');assert.equal(requeued.attempts,0)
  assert.equal(requeued.instruction,null);assert.equal(requeued.expiresAt,null);assert.equal(requeued.error,null)
  assert.equal(JSON.stringify(await state(manual.host.id)),beforeManual);assert.equal(await queue.readHostMaintenanceInstruction(manual.agent),null);cases++
  const manualView=(await app.inject({method:'GET',url:`/api/hosts/${manual.host.id}/security-hardening`})).json()
  assert.equal(manualView.instructionQueue.status,'pending');assert.equal(manualView.instructionQueue.reason,null);assert.equal(manualView.instructionQueue.history[0].kind,'retry')
  assert.equal(manualView.instructionQueue.history[0].reason,paused.error)
  assert.doesNotMatch(JSON.stringify(manualView),/must-clear|credentialHash|leaseToken|secretEncrypted/);cases++
  for(const reason of ['HOST_MAINTENANCE_INSTRUCTION_STALE','HARDENING_KERNEL_CHANNEL_UPGRADE_REQUIRED']){
    const target=await makeHost();await queue.enqueueHostMaintenanceInstruction(target.agent)
    const failureAt=Date.now()-5000
    const waiting=await prisma.hostMaintenanceInstructionTask.update({where:{hostId:target.host.id},data:{status:'blocked',attempts:6,error:reason,
      report:{hostProvisioningStatus:(target.agent.lastReport as any).hostProvisioningStatus,failedAt:new Date(failureAt).toISOString()}}})
    target.agent=await prisma.hostAgent.update({where:{id:target.agent.id},data:{lastReport:{...(target.agent.lastReport as any),signedAt:failureAt-1},lastSeenAt:new Date()}})
    await queue.enqueueHostMaintenanceInstruction(target.agent);assert.equal((await task(target.host.id)).status,'blocked','late report cannot rearm waiting')
    const payload=body(target.agent),headers=sign(target.agent,payload),response=await app.inject({method:'POST',url:'/api/agent/heartbeat',headers,payload})
    assert.equal(response.statusCode,200);verifyMac(target.agent,headers['x-incudal-nonce'],response)
    assert.equal((await task(target.host.id)).status,'pending');assert.equal((await task(target.host.id)).generation,waiting.generation+1)
    assert.equal((await task(target.host.id)).error,null)
    assert.equal((await state(target.host.id))?.incusCompat,undefined);cases++
  }

  await prisma.hostMaintenanceInstructionTask.deleteMany({ where: { hostId: { in: hosts } } })
  const batch = await Promise.all(Array.from({length:18},()=>makeHost()))
  for (const target of batch) await queue.enqueueHostMaintenanceInstruction(target.agent)
  let release!:()=>void, entered!:()=>void
  const slow = new Promise<void>(resolve=>release=resolve), started = new Promise<void>(resolve=>entered=resolve)
  beforeRemote=async()=>{entered();await slow}
  queue.startHostMaintenanceInstructionWorker()
  await started
  const heartbeatPayload=body(healthy.agent), heartbeatHeaders=sign(healthy.agent,heartbeatPayload), began=Date.now()
  const during=await app.inject({method:'POST',url:'/api/agent/heartbeat',payload:heartbeatPayload,headers:heartbeatHeaders})
  assert.equal(during.statusCode,200); assert.ok(Date.now()-began<2000); verifyMac(healthy.agent,heartbeatHeaders['x-incudal-nonce'],during)
  assert.equal(during.json().maintenanceCoordination.incusCompatBaselineVersion,1,'separate-baseline support is inside the authenticated heartbeat reply')
  release()
  let peak=0
  await wait(async()=>{peak=Math.max(peak,await prisma.hostMaintenanceInstructionTask.count({where:{status:'processing'}}));return await prisma.hostMaintenanceInstructionTask.count({where:{hostId:{in:batch.map(t=>t.host.id)},status:'completed'}})===batch.length},'all hosts must progress despite one slow host')
  await queue.stopHostMaintenanceInstructionWorker()
  assert.ok(peak<=3); assert.equal(await prisma.hostMaintenanceInstructionTask.count({where:{status:'processing'}}),0); cases++

  // Real loopback HMAC, response MAC, nonce replay and TLS relay. The fixture
  // alone maps the immutable upstream 3001 to this isolated Fastify port.
  const python=process.platform==='win32'?'python':'python3'
  relay=spawn(python,['-I','-B',fileURLToPath(new URL('../../scripts/fixtures/heartbeat-relay/server.py',import.meta.url)),String((app.server.address() as any).port),certPath,keyPath],{windowsHide:true,stdio:'pipe'})
  const relayPort=await new Promise<number>((resolve,reject)=>{
    const timeout=setTimeout(()=>reject(Error('RELAY_FIXTURE_START_TIMEOUT')),10000)
    relay!.once('error',reject);relay!.once('exit',()=>reject(Error('RELAY_FIXTURE_EXITED')))
    relay!.stdout.on('data',chunk=>{const match=String(chunk).match(/READY ([0-9]+)/);if(match){clearTimeout(timeout);resolve(Number(match[1]))}})
  })
  const relayCall=(payload:unknown,headers:Record<string,string>,path='/api/agent/heartbeat')=>new Promise<{status:number;body:string;headers:any}>((resolve,reject)=>{
    const encoded=JSON.stringify(payload),req=httpsRequest({hostname:'127.0.0.1',port:relayPort,path,method:'POST',ca:certificate,
      headers:{...headers,'content-type':'application/json','content-length':Buffer.byteLength(encoded)},timeout:5000},res=>{
        let output='';res.on('data',part=>output+=part);res.once('end',()=>resolve({status:res.statusCode!,body:output,headers:res.headers}))
      });req.once('error',reject);req.once('timeout',()=>req.destroy(Error('RELAY_FIXTURE_TIMEOUT')));req.end(encoded)
  })
  const through=sign(healthy.agent,heartbeatPayload),relayed=await relayCall(heartbeatPayload,through)
  assert.equal(relayed.status,200);verifyMac(healthy.agent,through['x-incudal-nonce'],relayed)
  const watermark=(await prisma.hostAgent.findUniqueOrThrow({where:{id:healthy.agent.id}})).lastSeenAt
  assert.equal((await relayCall(heartbeatPayload,through)).status,401,'same nonce is shared across channels')
  assert.equal((await relayCall(heartbeatPayload,{...sign(healthy.agent,heartbeatPayload),'x-incudal-signature':'0'.repeat(64)})).status,401)
  assert.equal((await relayCall(heartbeatPayload,sign(healthy.agent,heartbeatPayload),'/api/admin')).status,404)
  assert.deepEqual((await prisma.hostAgent.findUniqueOrThrow({where:{id:healthy.agent.id}})).lastSeenAt,watermark);cases++
  relay.stdin.end('x');await new Promise<void>((resolve,reject)=>{relay!.once('exit',code=>code===0?resolve():reject(Error('RELAY_FIXTURE_SHUTDOWN_FAILED')))});relay=undefined

  const loadHosts=await prisma.host.createManyAndReturn({data:Array.from({length:1000},(_,index)=>({userId:owner.id,name:tag+'-load-'+index,url:remoteUrl,singleTenant:true,status:'online',isInstalled:true}))})
  hosts.push(...loadHosts.map(host=>host.id))
  const loadAgents=await prisma.hostAgent.createManyAndReturn({data:loadHosts.map(host=>{
    const secret=generateAgentSecret();return{hostId:host.id,agentId:generateAgentId(),secretHash:hashAgentSecret(secret),secretEncrypted:encryptSensitiveData(secret),enabled:true,status:'online',capabilities:['incus-sysinfo-compat-v1'],lastReport:{},lastSeenAt:new Date()}
  })})
  const {decryptSensitiveDataStrict}=await import('../src/lib/security.js')
  for(const agent of loadAgents)secrets.set(agent.id,decryptSensitiveDataStrict(agent.secretEncrypted))
  const latencies:number[]=[], startedAt=Date.now()
  for(let index=0;index<loadAgents.length;index+=24)await Promise.all(loadAgents.slice(index,index+24).map(async agent=>{
    const payload={version:'isolated-load',capabilities:['incus-sysinfo-compat-v1'],hostProvisioningStatus:{version:1,ready:true,checkedAt:new Date().toISOString(),incusCompat:'verified',compatHash:binaryHash},metrics:{heartbeatIntervalSeconds:30}}
    const headers=sign(agent,payload),began=performance.now(),response=await app.inject({method:'POST',url:'/api/agent/heartbeat',headers,payload})
    latencies.push(performance.now()-began);assert.equal(response.statusCode,200);verifyMac(agent,headers['x-incudal-nonce'],response)
  }))
  latencies.sort((a,b)=>a-b)
  const p95=latencies[Math.ceil(latencies.length*.95)-1],p99=latencies[Math.ceil(latencies.length*.99)-1]
  assert.ok(p95<=2000,`1000-host P95 ${p95.toFixed(1)}ms exceeds 2s`);assert.ok(p99<=4000,`1000-host P99 ${p99.toFixed(1)}ms exceeds 4s`)
  assert.equal(await prisma.hostMaintenanceInstructionTask.count({where:{hostId:{in:loadHosts.map(h=>h.id)}}}),0);cases++
  console.log(`PASS ${cases} PG queue/lease/current-authority/fairness/real mTLS/relay controls; 1000 HMAC heartbeats P95=${p95.toFixed(1)}ms P99=${p99.toFixed(1)}ms duration=${Date.now()-startedAt}ms, concurrency=24; loopback fixture only`)
} finally {
  beforeRemote=undefined;failRemote=false
  await queue.stopHostMaintenanceInstructionWorker()
  if(relay){relay.stdin.end('x');await new Promise(resolve=>relay!.once('exit',resolve))}
  coordination.hostMaintenanceCoordinationDependencies.capable=beforeCapable
  await closeAllClients();await app.close();await new Promise<void>(resolve=>remote.close(()=>resolve()))
  await rm(holdFile,{force:true})
  await prisma.hostMaintenanceInstructionTask.deleteMany({where:{hostId:{in:hosts}}})
  await prisma.instance.deleteMany({where:{hostId:{in:hosts}}})
  await prisma.host.deleteMany({where:{id:{in:hosts}}});await prisma.user.delete({where:{id:owner.id}})
  await closePrismaDatabase();await rm(root,{recursive:true,force:true})
}
