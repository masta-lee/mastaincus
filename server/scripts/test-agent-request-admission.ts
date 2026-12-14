/** Real local HTTP/HMAC/PostgreSQL: unauthenticated bodies never reach the parser. */
import assert from 'node:assert/strict'
import { createHash, createHmac, randomUUID } from 'node:crypto'
import { request as httpRequest } from 'node:http'
import { Transform } from 'node:stream'
import { spawn } from 'node:child_process'
import { fileURLToPath } from 'node:url'
import Fastify from 'fastify'

const database = new URL(process.env.DATABASE_URL || '')
assert.equal(database.hostname, '127.0.0.1')
assert.match(database.pathname, /^\/[a-z0-9_]+_pool_test$/)
assert.notEqual(process.env.NODE_ENV, 'production')
const { prisma, closePrismaDatabase } = await import('../src/db/prisma.js')
const { generateAgentId, generateAgentSecret, hashAgentSecret, createAgentSignature, createAgentBodyHash, agentTimestampWindowMs } = await import('../src/lib/agent-auth.js')
const { agentRequestBudget } = await import('../src/lib/agent-request-budget.js')
const { encryptSensitiveData } = await import('../src/lib/security.js')
const { default: routes } = await import('../src/routes/agent.js')
const { default: inventoryRoutes } = await import('../src/routes/host-inventory.js')
const { upsertPoolPrice, poolInventory, publicPoolCatalog } = await import('../src/services/host-pool-prices.js')
const { GUEST_NETWORK_CAPABILITY } = await import('../src/lib/guest-network-protection.js')
const { HOST_PROVISIONING_CAPABILITY } = await import('../src/lib/host-provisioning-tools.js')
const tag = 'agent-admission-' + randomUUID()
const owner = await prisma.user.create({ data: { username: tag, passwordHash: 'unusable-isolated-fixture', role: 'admin' } })
const host = await prisma.host.create({ data: { userId: owner.id, name: tag, url: 'https://127.0.0.1:1', status: 'online' } })
const secret = generateAgentSecret()
const agent = await prisma.hostAgent.create({ data: { hostId: host.id, agentId: generateAgentId(), enabled: true, status: 'online',
  secretHash: hashAgentSecret(secret), secretEncrypted: encryptSensitiveData(secret), lastSeenAt: new Date() } })
const bodyLimit = 10 * 1024 * 1024
const app = Fastify({ bodyLimit, forceCloseConnections: true })
app.decorate('authenticate', async () => {})
app.decorate('authenticateAdmin', async (request: any) => { request.user = { id: owner.id, role: 'admin', username: owner.username } })
let parsed = 0
let firstChunk: (() => void) | undefined
app.addHook('preParsing', async (request, _reply, payload) => {
  parsed++
  if (!request.headers['x-fixture-race']) return payload
  const observed = new Transform({ transform(chunk, _encoding, done) { firstChunk?.(); done(null, chunk) } })
  payload.once('error', error => { observed.destroy(error) })
  return payload.pipe(observed)
})
let beforeHandler: ((request: import('fastify').FastifyRequest) => Promise<void> | undefined) | undefined
app.addHook('preHandler', async request => { await beforeHandler?.(request) })
const loadHostIds: number[] = []
let loadGroupId: number | undefined
const beforeFetch = globalThis.fetch
const beforeAgentRead = prisma.hostAgent.findUnique.bind(prisma.hostAgent)
const headerReads: Array<Record<string, boolean> | undefined> = []
prisma.hostAgent.findUnique = (async (args: any) => { headerReads.push(args.select); return beforeAgentRead(args) }) as typeof prisma.hostAgent.findUnique
globalThis.fetch = async () => new Response(JSON.stringify({ tag_name: 'agent-v1.0.3', assets: [] }), { status: 200 })
const path = '/api/agent/heartbeat'
function sign(body: string, options: { agentId?: string; secret?: string; timestamp?: string; nonce?: string; bodyHash?: string } = {}) {
  const timestamp = options.timestamp ?? String(Date.now()), nonce = options.nonce ?? randomUUID()
  const bodyHash = options.bodyHash ?? createHash('sha256').update(body).digest('hex')
  return { 'x-incudal-agent-id': options.agentId ?? agent.agentId, 'x-incudal-timestamp': timestamp, 'x-incudal-nonce': nonce,
    'x-incudal-body-sha256': bodyHash, 'x-incudal-signature': createAgentSignature(options.secret ?? secret, { method: 'POST', path, timestamp, nonce, bodyHash }) }
}
async function headerOnly(headers: Record<string, string>, length = 10485760) {
  return new Promise<{ status: number; code: string }>((resolve, reject) => {
    const request = httpRequest({ host: '127.0.0.1', port: (app.server.address() as { port: number }).port, path, method: 'POST',
      headers: { ...headers, 'content-type': 'application/json', 'content-length': String(length) }, agent: false }, response => {
      let body = ''
      response.setEncoding('utf8'); response.on('data', chunk => { body += chunk })
      response.once('end', () => { clearTimeout(timer); request.destroy(); resolve({ status: response.statusCode!, code: JSON.parse(body).code }) })
    })
    const timer = setTimeout(() => { request.destroy(); reject(Error('Authentication waited for an unsent body')) }, 2000)
    request.once('error', error => { clearTimeout(timer); reject(error) })
    request.flushHeaders()
  })
}
function wire(body: string, headers: Record<string, string>, end = true, timeoutMs = 45000) {
  let request!: ReturnType<typeof httpRequest>
  let responseStarted = false
  let connectedResolve!: () => void, connectedReject!: (error: Error) => void
  const connected = new Promise<void>((resolve, reject) => { connectedResolve = resolve; connectedReject = reject })
  // Most callers only need the response; retain error handling for both lanes.
  connected.catch(() => {})
  const response = new Promise<{ status: number; body: string; headers: Record<string, unknown> }>((resolve, reject) => {
    request = httpRequest({ host: '127.0.0.1', port: (app.server.address() as { port: number }).port, path, method: 'POST', agent: false,
      headers: { ...headers, 'content-type': 'application/json', 'content-length': Buffer.byteLength(body) } }, reply => {
      responseStarted = true
      let output = ''; reply.setEncoding('utf8'); reply.on('data', chunk => { output += chunk })
      reply.once('error', reject); reply.once('end', () => { clearTimeout(timer); resolve({ status: reply.statusCode!, body: output, headers: reply.headers }) })
    })
    const timer = setTimeout(() => { request.destroy(); reject(Error('Isolated heartbeat did not settle')) }, timeoutMs)
    request.once('socket', socket => { if (socket.connecting) socket.once('connect', connectedResolve); else connectedResolve() })
    request.once('error', error => { connectedReject(error); if (!responseStarted) { clearTimeout(timer); reject(error) } })
    if (end) request.end(body)
    else request.flushHeaders()
  })
  return { request, response, connected }
}
async function settledBudget(timeoutMs = 2000) {
  const until = Date.now() + timeoutMs
  while (agentRequestBudget.snapshot().activeRequests !== 0) {
    assert.ok(Date.now() < until, 'finished/disconnected heartbeat must release its budget: ' + JSON.stringify(agentRequestBudget.snapshot()))
    await new Promise(resolve => setTimeout(resolve, 10))
  }
  assert.deepEqual(agentRequestBudget.snapshot(), { activeRequests: 0, bufferedBytes: 0, agents: 0 })
}
async function reconnectLoad() {
  const group = await prisma.hostMachineGroup.create({ data: { name: tag + '-load' } }); loadGroupId = group.id
  const region = await prisma.hostRegionGroup.create({ data: { machineGroupId: group.id, name: 'Isolated region', countryCode: 'us' } })
  const { price } = await upsertPoolPrice({ machineGroupId: group.id, regionGroupId: region.id, resourcePreset: 'E2', diskGiB: 30, monthlyPrice: 1000, setupFee: 0 }, owner.id)
  const hosts = await prisma.host.createManyAndReturn({ data: Array.from({ length: 1000 }, (_, index) => ({ userId: owner.id, name: tag + '-load-' + index,
    url: 'https://127.0.0.1:1', singleTenant: true, machineGroupId: group.id, regionGroupId: region.id, resourcePreset: 'E2' as const, customerDiskGiB: 30,
    status: 'online', isInstalled: true, certPath: 'isolated.crt', keyPath: 'isolated.key', architecture: 'x86_64', cpuAllowanceMax: 200, memoryMax: 768,
    storageSize: 38, natPublicIp: `198.18.${Math.floor(index / 256)}.${index % 256}`, natPortStart: 20000, natPortEnd: 30000 })) })
  loadHostIds.push(...hosts.map(host => host.id))
  await prisma.storagePool.createMany({ data: hosts.map(host => ({ hostId: host.id, name: 'isolated', driver: 'lvm', purpose: 'instance_data' as const,
    config: { 'volume.block.filesystem': 'btrfs' } })) })
  const capabilities = [GUEST_NETWORK_CAPABILITY, HOST_PROVISIONING_CAPABILITY], secrets = new Map<string, string>()
  const ready = () => ({ guestProtectionStatus: { applied: true, checkedAt: new Date().toISOString() },
    hostProvisioningStatus: { version: 1, ready: true, checkedAt: new Date().toISOString() } })
  const agents = await prisma.hostAgent.createManyAndReturn({ data: hosts.map(host => {
    const secret = generateAgentSecret(), agentId = generateAgentId(); secrets.set(agentId, secret)
    return { hostId: host.id, agentId, secretHash: hashAgentSecret(secret), secretEncrypted: encryptSensitiveData(secret), enabled: true,
      status: 'online', capabilities, lastSeenAt: new Date(), lastReport: { signedAt: Date.now(), ...ready() } }
  }) })
  const customers = await prisma.instance.createManyAndReturn({ data: hosts.slice(0, 2).map((host, index) => ({ userId: owner.id, hostId: host.id,
    name: tag + '-customer-' + index, incusId: randomUUID(), image: 'isolated/debian', status: 'running', cpu: 200, memory: 768, disk: 30720,
    ipv4: `192.0.2.${index + 1}`, ipv6: `2001:db8::${index + 1}`, expiresAt: new Date(Date.now() + 30 * 86400000) })) })
  const serialize = (value: unknown) => JSON.stringify(value, (_key, value) => typeof value === 'bigint' ? value.toString() : value)
  const customerBefore = serialize(customers.sort((a, b) => a.id - b.id))
  async function inventory(label: string) {
    const response = await app.inject({ method: 'GET', url: '/inventory-api/inventory' })
    assert.equal(response.statusCode, 200)
    const counts = response.json().groups.find((row: any) => row.id === group.id).counts
    assert.deepEqual(counts, { total: 1000, available: 998, assigned: 2, unavailable: 0 }, label)
    assert.equal((await poolInventory()).find(row => row.machineGroupId === group.id)?.idle, 998, label)
    assert.equal((await publicPoolCatalog()).regions.find(row => row.id === region.id)?.products.find(row => row.id === price.id)?.idle, 998, label)
    assert.equal(serialize(await prisma.instance.findMany({ where: { id: { in: customers.map(row => row.id) } }, orderBy: { id: 'asc' } })), customerBefore,
      'heartbeat admission preserves existing customer identity/addresses/expiry/resources and stored state')
  }
  const payload = (padding = 0) => JSON.stringify({ version: 'isolated-load', capabilities, ...ready(), metrics: { heartbeatIntervalSeconds: 30 }, ...(padding ? { padding: 'x'.repeat(padding) } : {}) })
  function signed(agent: typeof agents[number], body: string) { return sign(body, { agentId: agent.agentId, secret: secrets.get(agent.agentId)! }) }
  const statuses = new Map<number, number>()
  function verify(agent: typeof agents[number], headers: Record<string, string>, response: Awaited<ReturnType<typeof wire>['response']>) {
    statuses.set(response.status, (statuses.get(response.status) ?? 0) + 1)
    if (response.status !== 200) {
      const error = JSON.parse(response.body)
      throw Error(`Heartbeat ${response.status} ${error.code ?? ''}: ${error.message ?? error.error ?? ''}`)
    }
    assert.equal(response.status, 200, response.body)
    assert.equal(response.headers['x-incudal-response-signature'], createHmac('sha256', secrets.get(agent.agentId)!)
      .update('payincus/agent-response/v1\n' + headers['x-incudal-nonce'] + '\n').update(response.body).digest('hex'))
  }
  await inventory('before reconnect')
  console.log('Reconnect fixture: 1000 healthy hosts prepared; initial inventory 998 available / 2 assigned / 0 unavailable')
  assert.equal(app.server.listening, true)
  let entered!: () => void, release!: () => void, completed = 0
  const allParsed = new Promise<void>(resolve => { entered = resolve }), hold = new Promise<void>(resolve => { release = resolve })
  beforeHandler = request => {
    if (!request.headers['x-fixture-burst']) return
    if (++completed === agents.length) entered()
    return hold
  }
  const bodies = agents.map(() => payload(64 * 1024)), expectedBytes = bodies.reduce((total, body) => total + Buffer.byteLength(body), 0), began = performance.now()
  let fail!: (error: unknown) => void
  const failure = new Promise<never>((_resolve, reject) => { fail = reject })
  const burst = (async () => {
    const operations: Promise<void>[] = []
    try {
      // Stagger TCP handshakes only. Every parsed report stays held below, so
      // application concurrency and buffered bytes still reach exactly 1000.
      for (let index = 0; index < agents.length; index += 32) {
        const connecting: Promise<void>[] = []
        for (let at = index; at < Math.min(index + 32, agents.length); at++) {
          const agent = agents[at], body = bodies[at], headers = signed(agent, body), pending = wire(body, { ...headers, 'x-fixture-burst': '1' })
          const operation = pending.response.then(response => { verify(agent, headers, response) }).catch(error => { fail(error); throw error })
          operation.catch(() => {}); operations.push(operation); connecting.push(pending.connected)
        }
        await Promise.all(connecting)
      }
    } catch (error) { fail(error) }
    return Promise.allSettled(operations)
  })()
  let deadline: ReturnType<typeof setTimeout> | undefined
  try {
    await Promise.race([allParsed, failure,
      new Promise<never>((_resolve, reject) => { deadline = setTimeout(() => reject(Error(`Only ${completed}/1000 reports reached the protected handler`)), 30000) })])
    clearTimeout(deadline)
    assert.deepEqual(agentRequestBudget.snapshot(), { activeRequests: 1000, bufferedBytes: expectedBytes, agents: 1000 }, 'all 1000 authentic reports fit at the same time')
    console.log(`Reconnect fixture: all 1000 bodies buffered simultaneously (${expectedBytes} bytes); verifying inventory and forged traffic`)
    await inventory('during 1000 simultaneously buffered reports')
    const parsedBeforeAttack = parsed
    for (let index = 0; index < 200; index += 40) await Promise.all(agents.slice(index, index + 40).map(async agent => {
      const body = '{}', headers = signed(agent, body)
      assert.deepEqual(await headerOnly({ ...headers, 'x-incudal-signature': '0'.repeat(64) }), { status: 401, code: 'AGENT_SIGNATURE_INVALID' })
    }))
    assert.equal(parsed, parsedBeforeAttack, 'forged IDs cannot enter body processing or claim real host budgets')
    assert.deepEqual(agentRequestBudget.snapshot(), { activeRequests: 1000, bufferedBytes: expectedBytes, agents: 1000 })
  } finally { clearTimeout(deadline); beforeHandler = undefined; release(); await burst }
  const failed = (await burst).filter((result): result is PromiseRejectedResult => result.status === 'rejected')
  if (failed.length) console.log('Reconnect failures:', Object.fromEntries(statuses), failed.slice(0, 3).map(result => String(result.reason.message)))
  assert.equal((await burst).filter(result => result.status === 'rejected').length, 0, 'all authentic reconnect reports must succeed')
  await settledBudget(); await inventory('after reconnect and concurrent forged traffic')
  const burstMs = performance.now() - began
  assert.ok(burstMs < 60000, `1000-host reconnect exceeded one normal heartbeat interval: ${burstMs.toFixed(1)}ms`)
  const latencies: number[] = []
  for (let round = 0; round < 2; round++) {
    for (let index = 0; index < agents.length; index += 24) await Promise.all(agents.slice(index, index + 24).map(async agent => {
      const body = payload(), headers = signed(agent, body), began = performance.now(), response = await wire(body, headers).response
      latencies.push(performance.now() - began); verify(agent, headers, response)
    }))
    await settledBudget(); await inventory('after normal heartbeat round ' + (round + 1))
  }
  latencies.sort((a, b) => a - b)
  console.log(`PASS 1000 simultaneous real HTTP/HMAC reports (${expectedBytes} buffered bytes), 200 forged requests and two further 1000-host rounds; 998 available/2 assigned/0 unavailable throughout; reconnect=${burstMs.toFixed(1)}ms regular P95=${latencies[Math.ceil(latencies.length * .95) - 1].toFixed(1)}ms; isolated receipts, no native customer/network claim`)
  // Independent sender timers model real hosts rather than sharing the
  // backend's event loop/GC. Synthetic credentials travel only over stdin.
  const child = spawn(process.execPath, ['--import', 'tsx', fileURLToPath(new URL('./fixtures/agent-request-admission-client.ts', import.meta.url))],
    { cwd: fileURLToPath(new URL('../', import.meta.url)), windowsHide: true, stdio: ['pipe', 'pipe', 'pipe'] })
  let output = '', diagnostics = '', running = true
  child.stdout.setEncoding('utf8'); child.stderr.setEncoding('utf8')
  child.stdout.on('data', chunk => { output = (output + chunk).slice(-65536) })
  child.stderr.on('data', chunk => { diagnostics = (diagnostics + chunk).slice(-4096) })
  child.stdin.once('error', () => {})
  const clientCompleted = new Promise<Record<string, any>>((resolve, reject) => {
    child.once('error', () => { running = false; reject(Error('TIMED_CLIENT_FIXTURE_START_FAILED')) })
    child.once('exit', code => {
      running = false
      const records = output.trim().split('\n').filter(Boolean).map(line => JSON.parse(line))
      const result = records.findLast(row => row.type === 'result')
      if (code !== 0 || !result?.success) return reject(Error('Timed clients failed: ' + JSON.stringify(result ?? { diagnostics })))
      resolve(result)
    })
  })
  clientCompleted.catch(() => {})
  child.stdin.end(JSON.stringify({ url: `http://127.0.0.1:${(app.server.address() as { port: number }).port}${path}`,
    agents: agents.map(agent => ({ agentId: agent.agentId, secret: secrets.get(agent.agentId)! })), capabilities, intervalMs: 30000, deadlineMs: 120000 }))
  const clientStarted = performance.now()
  try {
    while (running) {
      await Promise.race([clientCompleted.then(() => {}), new Promise(resolve => setTimeout(resolve, 10000))])
      if (running) await inventory('during independent 5s / 20s retry budgets')
      assert.ok(performance.now() - clientStarted < 150000, 'independent sender fixture must settle')
    }
    const result = await clientCompleted
    assert.equal(result.recovered, 1000); assert.ok(result.elapsedMs < 120000)
    console.log(`PASS independent Agent retry/next-tick timings: all 1000 authenticated replies, ${result.attempts} attempts / ${result.timeouts} transient timeouts, ${result.elapsedMs.toFixed(1)}ms; no new unavailable stock during sampled recovery`)
  } finally { if (running) child.kill(); await clientCompleted.catch(() => {}) }
  // Queued cancellations release immediately; handlers already running retain
  // their body until the existing DB/optional-operation deadlines settle.
  await settledBudget(15000); await inventory('after independent timed clients recovered')
}
try {
  await app.register(routes, { prefix: '/api/agent' })
  await app.register(inventoryRoutes, { prefix: '/inventory-api' })
  // The fixture opens 1000 loopback sockets in one tick; keep its accept queue
  // separate from the application admission budget under test.
  await app.listen({ host: '127.0.0.1', port: 0, backlog: 4096 })
  const malformed = await app.inject({ method: 'POST', url: path, headers: { 'content-type': 'application/json' }, payload: '{' })
  assert.equal(malformed.statusCode, 401, 'missing credentials must be rejected before malformed JSON is parsed')
  assert.equal(malformed.json().code, 'AGENT_AUTH_REQUIRED')
  assert.equal(parsed, 0, 'unauthenticated requests never enter preParsing')
  assert.deepEqual(await headerOnly({}), { status: 401, code: 'AGENT_AUTH_REQUIRED' })
  assert.deepEqual(await headerOnly({ ...sign('{}'), 'x-incudal-signature': '0'.repeat(64) }), { status: 401, code: 'AGENT_SIGNATURE_INVALID' })
  assert.deepEqual(await headerOnly(sign('{}', { agentId: 'invalid' })), { status: 401, code: 'AGENT_AUTH_INVALID' })
  assert.deepEqual(await headerOnly(sign('{}', { timestamp: String(Date.now() - agentTimestampWindowMs - 1000) })), { status: 401, code: 'AGENT_AUTH_EXPIRED' })
  assert.deepEqual(await headerOnly(sign('{}', { agentId: generateAgentId() })), { status: 401, code: 'AGENT_DISABLED' })
  assert.ok(JSON.stringify(await prisma.hostAgent.findUniqueOrThrow({ where: { id: agent.id } })) === JSON.stringify(agent), 'rejected headers leave current Agent state untouched')
  await prisma.hostAgent.update({ where: { id: agent.id }, data: { enabled: false, status: 'disabled' } })
  assert.deepEqual(await headerOnly(sign('{}')), { status: 401, code: 'AGENT_DISABLED' })
  await prisma.hostAgent.update({ where: { id: agent.id }, data: { enabled: true, status: 'online' } })
  assert.equal(parsed, 0)
  assert.deepEqual((await prisma.hostAgent.findUniqueOrThrow({ where: { id: agent.id } })).lastSeenAt, agent.lastSeenAt)
  assert.ok(headerReads.length >= 3 && headerReads.every(select => select?.secretEncrypted && !select.lastReport && !select.capabilities),
    'early authentication reads only credential/state fields, never the stored report')
  prisma.hostAgent.findUnique = beforeAgentRead
  await settledBudget()
  const normal = '{"version":"isolated","metrics":{"heartbeatIntervalSeconds":30}}'
  const originalHeaders = sign(normal)
  const altered = await wire(normal.replace('isolated', 'modified'), originalHeaders).response
  assert.equal(altered.status, 401)
  assert.equal(JSON.parse(altered.body).code, 'AGENT_BODY_HASH_MISMATCH')
  assert.equal(await prisma.hostAgentNonce.count({ where: { agentId: agent.agentId, nonce: originalHeaders['x-incudal-nonce'] } }), 0)
  const accepted = await wire(normal, originalHeaders).response
  assert.equal(accepted.status, 200)
  assert.equal(accepted.headers['x-incudal-response-signature'], createHmac('sha256', secret)
    .update('payincus/agent-response/v1\n' + originalHeaders['x-incudal-nonce'] + '\n').update(accepted.body).digest('hex'))
  assert.equal(JSON.parse((await wire(normal, originalHeaders).response).body).code, 'AGENT_NONCE_REPLAY')
  const legacy = '{"z":1,"a":{"y":2,"x":3}}'
  assert.equal((await wire(legacy, sign(legacy, { bodyHash: createAgentBodyHash(JSON.parse(legacy)) })).response).status, 200, 'old normalized signatures remain valid')
  const maximal = JSON.stringify({ padding: 'x'.repeat(bodyLimit - Buffer.byteLength(JSON.stringify({ padding: '' }))) })
  assert.equal(Buffer.byteLength(maximal), bodyLimit)
  assert.equal((await wire(maximal, sign(maximal)).response).status, 200, 'the original 10 MiB report limit remains accepted')
  const oversized = maximal + ' '
  const oversizedHeaders = sign(oversized)
  assert.equal((await headerOnly(oversizedHeaders, Buffer.byteLength(oversized))).status, 413, 'authenticated over-limit Content-Length is rejected without uploading it')
  assert.equal(await prisma.hostAgentNonce.count({ where: { agentId: agent.agentId, nonce: oversizedHeaders['x-incudal-nonce'] } }), 0)
  const invalidJson = sign('{')
  assert.equal((await wire('{', invalidJson).response).status, 400)
  assert.equal(await prisma.hostAgentNonce.count({ where: { agentId: agent.agentId, nonce: invalidJson['x-incudal-nonce'] } }), 0)

  for (const mode of ['disabled', 'key-change', 'expired'] as const) {
    const before = await prisma.hostAgent.findUniqueOrThrow({ where: { id: agent.id } })
    let started!: () => void
    const received = new Promise<void>(resolve => { started = resolve })
    firstChunk = started
    const headers = sign(normal), pending = wire(normal, { ...headers, 'x-fixture-race': '1' }, false)
    pending.request.write(normal.slice(0, 10)); await received; firstChunk = undefined
    const now = Date.now
    try {
      if (mode === 'disabled') await prisma.hostAgent.update({ where: { id: agent.id }, data: { enabled: false, status: 'disabled' } })
      if (mode === 'key-change') {
        const replacement = generateAgentSecret()
        await prisma.hostAgent.update({ where: { id: agent.id }, data: { secretEncrypted: encryptSensitiveData(replacement), secretHash: hashAgentSecret(replacement) } })
      }
      if (mode === 'expired') { const at = Date.now() + agentTimestampWindowMs + 1000; Date.now = () => at }
      pending.request.end(normal.slice(10))
      const response = await pending.response
      assert.equal(response.status, 401, 'identity/time changes while the real body is streaming must be rejected')
      assert.equal(JSON.parse(response.body).code, mode === 'disabled' ? 'AGENT_DISABLED' : mode === 'key-change' ? 'AGENT_SIGNATURE_INVALID' : 'AGENT_AUTH_EXPIRED')
      const after = await prisma.hostAgent.findUniqueOrThrow({ where: { id: agent.id } })
      assert.deepEqual(after.lastSeenAt, before.lastSeenAt)
      assert.deepEqual(after.lastReport, before.lastReport)
      assert.equal(await prisma.hostAgentNonce.count({ where: { agentId: agent.agentId, nonce: headers['x-incudal-nonce'] } }), 0)
    } finally {
      Date.now = now; pending.request.destroy()
      await prisma.hostAgent.update({ where: { id: agent.id }, data: { enabled: true, status: 'online', secretHash: agent.secretHash, secretEncrypted: agent.secretEncrypted } })
    }
  }
  let started!: () => void
  const received = new Promise<void>(resolve => { started = resolve }); firstChunk = started
  const abortedHeaders = sign(normal), aborted = wire(normal, { ...abortedHeaders, 'x-fixture-race': '1' }, false)
  const closed = aborted.response.catch(() => undefined)
  aborted.request.write(normal.slice(0, 10)); await received; firstChunk = undefined; aborted.request.destroy(); await closed
  await settledBudget()
  assert.equal(await prisma.hostAgentNonce.count({ where: { agentId: agent.agentId, nonce: abortedHeaders['x-incudal-nonce'] } }), 0)
  assert.equal((await wire(normal, sign(normal)).response).status, 200, 'disconnect does not strand normal heartbeat admission')
  await settledBudget()
  console.log('PASS real HTTP header-only admission, 10 MiB compatibility, wire/legacy response MAC, nonce ordering, streaming revocation/key/time races and disconnect recovery')
  await reconnectLoad()
} finally {
  beforeHandler = undefined
  prisma.hostAgent.findUnique = beforeAgentRead
  await app.close(); globalThis.fetch = beforeFetch
  await prisma.instance.deleteMany({ where: { hostId: { in: loadHostIds } } })
  await prisma.host.deleteMany({ where: { id: { in: loadHostIds } } })
  if (loadGroupId) {
    await prisma.hostPoolPrice.deleteMany({ where: { machineGroupId: loadGroupId } })
    await prisma.hostRegionGroup.deleteMany({ where: { machineGroupId: loadGroupId } })
    await prisma.hostMachineGroup.delete({ where: { id: loadGroupId } })
  }
  await prisma.log.deleteMany({ where: { userId: owner.id } })
  await prisma.host.delete({ where: { id: host.id } }); await prisma.user.delete({ where: { id: owner.id } }); await closePrismaDatabase()
}
process.exit(0)
