import assert from 'node:assert/strict'
import { randomBytes, X509Certificate } from 'node:crypto'
import { execFileSync } from 'node:child_process'
import { mkdtemp, readFile, rm, lstat, realpath } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { request as httpRequest } from 'node:http'
import { createServer as tlsServer, connect as tlsConnect } from 'node:tls'
import Fastify from 'fastify'
import { limitTicketPayload, MAX_TICKET_JSON_BODY_BYTES } from '../src/lib/request-budget.js'
import { analyzeAuditDataSafely, analyzeAuditData, assertSafeAuditRegexPattern, parseProcesses, type AuditRuleDefinition } from '../src/lib/instance-audit.js'
import { AuditComputationError, auditWorkerActivity } from '../src/lib/audit-worker.js'
import { registeredHostVerificationTls, HostVerificationIdentityError } from '../src/lib/host-verification-identity.js'
import { generateTerminalAccessTicket, consumeTerminalAccessTicket, revokeTerminalTicketsForInstance, generateOAuthBindTicket, consumeOAuthBindTicket } from '../src/lib/action-ticket.js'
import { instanceUserSessionIds } from '../src/lib/terminal-proxy.js'

// No real database or production credentials. The HTTP routes and computation
// paths are genuine; models below are explicitly isolated behavioural fixtures.
process.env.NODE_ENV = 'test'
process.env.DATABASE_URL = 'postgresql://fixture:fixture@127.0.0.1:1/security_fix_pool_test'
process.env.JWT_SECRET = randomBytes(32).toString('hex')
process.env.ENCRYPTION_KEY = randomBytes(32).toString('hex')
const { prisma, closePrismaDatabase } = await import('../src/db/prisma.js')
const { default: publicRoutes } = await import('../src/routes/public-api.js')
const { default: hostingRoutes } = await import('../src/routes/hosting.js')
const restores: Array<() => void> = []
function replace(model: string, method: string, implementation: (...args: any[]) => any) {
  const holder = (prisma as any)[model], original = holder[method]
  holder[method] = implementation
  restores.push(() => { holder[method] = original })
}
const root = resolve(import.meta.dirname, '../..')
let assertions = 0

async function transferRevocation() {
  const old = generateTerminalAccessTicket(1, 42, 10, 'old-owner')
  const current = generateTerminalAccessTicket(2, 42, 10, 'new-owner')
  const other = generateTerminalAccessTicket(1, 43, 10, 'other-instance')
  const oauth = generateOAuthBindTicket(1, 10, 'old-owner')
  assert.equal(revokeTerminalTicketsForInstance(42, 1), 1)
  assert.equal(consumeTerminalAccessTicket(old, 42).valid, false)
  assert.equal(consumeTerminalAccessTicket(current, 42).valid, true)
  assert.equal(consumeTerminalAccessTicket(other, 43).valid, true)
  assert.equal(consumeOAuthBindTicket(oauth).valid, true)
  assert.equal(revokeTerminalTicketsForInstance(42, 1), 0)
  const opening = new Map([['opening-old', { instanceId: 42, userId: 1 }], ['opening-new', { instanceId: 42, userId: 2 }]])
  const active = new Map([['active-old', { instanceId: 42, userId: 1 }], ['active-new', { instanceId: 42, userId: 2 }], ['other', { instanceId: 43, userId: 1 }]])
  assert.deepEqual(instanceUserSessionIds(42, 1, opening, active), ['opening-old', 'active-old'])
  const source = (await readFile(join(root, 'server/src/db/transfers.ts'), 'utf8')).replaceAll('\r\n', '\n')
  const commit = source.lastIndexOf('}, TRANSFER_TRANSACTION_OPTIONS)')
  const revoke = source.lastIndexOf('revokeTerminalTicketsForInstance(instanceId, fromUserId)')
  const close = source.lastIndexOf('closeInstanceUserSessions(instanceId, fromUserId')
  assert.ok(commit >= 0 && revoke > commit && close > revoke, 'only committed transfer may revoke the former owner')
  const ackStart = source.indexOf("if (transfer?.status === 'accepted'")
  const ackEnd = source.indexOf("if (!transfer || transfer.status !== 'processing'", ackStart)
  assert.ok(ackStart >= 0 && ackEnd > ackStart)
  assert.ok(!source.slice(ackStart, ackEnd).includes('closeInstance') && !source.slice(ackStart, ackEnd).includes('revokeTerminal'), 'duplicate ack cannot have pre-commit revocation effects')
  assertions += 10
  console.log('PASS transfer controls: former-owner tickets/opening/active selection, new-owner/other-instance preservation and post-commit binding; DB commit itself is not mocked as a real PG test')
}

async function jsonTransport() {
  const app = Fastify({ logger: false })
  let handlers = 0
  app.post('/json', { preParsing: limitTicketPayload, bodyLimit: 304 * 1024 * 1024 }, async () => { handlers++; return { ok: true } })
  try {
    assert.equal((await app.inject({ method: 'POST', url: '/json', payload: { text: 'small' } })).statusCode, 200)
    const before = handlers
    const large = JSON.stringify({ text: 'x'.repeat(MAX_TICKET_JSON_BODY_BYTES + 1000) })
    assert.equal((await app.inject({ method: 'POST', url: '/json', headers: { 'content-type': 'application/json' }, payload: large })).statusCode, 413)
    assert.equal(handlers, before)
    const origin = await app.listen({ host: '127.0.0.1', port: 0 })
    const status = await new Promise<number>((done, fail) => {
      const request = httpRequest(origin + '/json', { method: 'POST', headers: { 'content-type': 'application/json', 'transfer-encoding': 'chunked' } }, response => {
        response.resume(); response.once('end', () => done(response.statusCode!))
      })
      request.once('error', fail)
      request.end(large)
    })
    assert.equal(status, 413)
    assert.equal(handlers, before)
    assertions += 5
    console.log('PASS bounded JSON: content-length and real chunked socket both reject before handler execution')
  } finally { await app.close() }
}

async function routeBoundaries() {
  const actor = { id: 1, username: 'fixture-actor', email: 'actor@example.invalid', role: 'user', status: 'active', avatarStyle: 'initials', avatarBadgeId: null, hasCreatedHostBefore: true }
  const target = { ...actor, id: 9, username: 'fixture-target', email: 'not-public@example.invalid' }
  const rawToken = 'pat_' + randomBytes(32).toString('base64url')
  const { hashPublicApiToken, getPublicApiTokenPrefix } = await import('../src/lib/public-api-auth.js')
  const token = { id: 7, userId: 1, name: 'fixture', tokenHash: hashPublicApiToken(rawToken), tokenPrefix: getPublicApiTokenPrefix(rawToken), scopes: ['tickets:write', 'products:read'], revokedAt: null, expiresAt: new Date(Date.now() + 60000), user: actor }
  replace('publicApiToken', 'findUnique', async () => token)
  replace('publicApiToken', 'update', async () => token)
  replace('log', 'create', async ({ data }) => ({ id: 1, ...data }))
  replace('systemConfig', 'findUnique', async () => null)
  replace('user', 'findUnique', async ({ where }) => where.id === 1 ? actor : target)
  replace('user', 'findMany', async ({ select }) => {
    assert.equal(select.email, undefined, 'unrelated search does not even select email')
    return [{ ...target, hostingBlocksReceived: [] }]
  })
  replace('instance', 'count', async () => 1)
  replace('instance', 'findFirst', async ({ where }) => where.packageId === 6 && where.userId === 1 ? { id: 100 } : null)
  replace('hostingUserBlock', 'findUnique', async () => null)
  const block = { id: 10, blockedUserId: target.id, blockedUser: target, remark: null, createdAt: new Date() }
  replace('hostingUserBlock', 'upsert', async ({ include }) => { assert.equal(include.blockedUser.select.email, undefined); return block })
  replace('hostingUserBlock', 'findMany', async ({ include }) => { assert.equal(include.blockedUser.select.email, undefined); return [block] })
  const packages = [
    { id: 1, userId: 9, globalShared: true, hidden: false },
    { id: 2, userId: 9, globalShared: true, hidden: true },
    { id: 3, userId: 9, globalShared: false, hidden: false },
    { id: 4, userId: 1, globalShared: false, hidden: true },
    { id: 5, userId: 9, globalShared: false, hidden: false },
    { id: 6, userId: 9, globalShared: false, hidden: true }
  ].map(row => ({ ...row, active: true, name: 'fixture-product-' + row.id, description: null, instanceType: 'container', networkMode: 'nat_ipv4', monthlyTrafficLimit: 0n,
    plans: [{ id: row.id * 10, name: 'fixture-plan', isActive: true, trafficLimit: 0n, price: 10, setupFee: 1, billingCycle: 1 }] }))
  const visible = (where: any) => { assert.equal(where.globalShared, true); assert.equal(where.hidden, false); return packages.filter(row => row.globalShared && !row.hidden) }
  replace('package', 'findMany', async ({ where }) => visible(where))
  replace('package', 'count', async ({ where }) => visible(where).length)
  replace('package', 'findFirst', async ({ where }) => packages.find(row => row.id === where.id && row.active) || null)
  replace('package', 'findUnique', async ({ where }) => packages.find(row => row.id === where.id && (where.hidden === undefined || row.hidden === where.hidden)) || null)
  replace('packageShare', 'findFirst', async ({ where }) => where.packageId === 5 && where.sharedToId === 1 ? { id: 1 } : null)
  const app = Fastify({ logger: false })
  let parsed = 0
  app.addHook('preParsing', async (_request, _reply, payload) => { parsed++; return payload })
  app.decorate('authenticate', async request => { request.user = actor as any })
  app.decorate('authenticateUser', async request => { request.user = actor as any })
  app.decorate('authenticateAdmin', async request => { request.user = actor as any })
  app.decorate('requireAdmin', async () => {})
  try {
    await app.register(publicRoutes, { prefix: '/v1' })
    await app.register(hostingRoutes, { prefix: '/hosting' })
    for (const path of ['/v1/tickets', '/v1/tickets/1/replies']) {
      const before = parsed
      const denied = await app.inject({ method: 'POST', url: path, headers: { 'content-type': 'application/json' }, payload: '{broken-json' })
      assert.equal(denied.statusCode, 401, denied.body)
      assert.equal(parsed, before, 'anonymous request rejected before any parsing hook')
      const bounded = await app.inject({ method: 'POST', url: path, headers: { 'content-type': 'application/json', authorization: 'Bearer ' + rawToken }, payload: JSON.stringify({ content: 'x'.repeat(MAX_TICKET_JSON_BODY_BYTES + 1) }) })
      assert.equal(bounded.statusCode, 413, bounded.body)
      assertions += 3
    }
    const headers = { authorization: 'Bearer ' + rawToken }
    const list = await app.inject({ url: '/v1/products', headers })
    assert.equal(list.statusCode, 200, list.body)
    assert.deepEqual(list.json().data.map((row: any) => row.id), [1])
    for (const [id, expected] of [[1, 200], [2, 404], [3, 404], [4, 200], [5, 200], [6, 200]] as const) {
      const response = await app.inject({ url: '/v1/products/' + id, headers })
      assert.equal(response.statusCode, expected, response.body)
      assertions++
    }
    const search = await app.inject({ url: '/hosting/blocks/search?keyword=fixture' })
    assert.equal(search.statusCode, 200, search.body)
    assert.equal(search.json().users[0].email, null)
    const created = await app.inject({ method: 'POST', url: '/hosting/blocks', payload: { userId: target.id } })
    assert.equal(created.statusCode, 200, created.body)
    assert.equal(created.json().block.email, null)
    const blocks = await app.inject({ url: '/hosting/blocks' })
    assert.equal(blocks.statusCode, 200, blocks.body)
    assert.equal(blocks.json().blocks[0].email, null)
    for (const response of [search, created, blocks]) assert.ok(!response.body.includes(target.email), 'search/create/list cannot reveal unrelated email')
    assertions += 11
    console.log('PASS actual HTTP routes: auth-before-parser, JSON bounds, public/hidden/private/owned/shared/instance-backed visibility and search-block-list privacy; models are isolated fixtures')
  } finally { await app.close() }
}

async function auditIsolation() {
  const custom = { id: 'custom:fixture', severity: 'low', category: 'fixture', name: 'fixture-rule', targetTypes: ['process'], matchType: 'regex', patternText: '(?<=marker )value', caseSensitive: false, source: 'custom', enabled: true } as AuditRuleDefinition
  const rows = () => parseProcesses('42 1 root S 0 0 00:01 fixture marker VALUE')
  await assertSafeAuditRegexPattern(custom.patternText)
  const normal = rows()
  const result = await analyzeAuditDataSafely({ processes: normal, connections: [], startupItems: [], rules: [custom] }, { actorId: 1 })
  assert.equal(result.findings.length, 1)
  assert.equal(result.findings[0].matchedText, 'VALUE')
  assert.equal(normal[0].findings.length, 1, 'annotations returned to the original caller')
  assert.throws(() => analyzeAuditData({ processes: rows(), connections: [], startupItems: [], rules: [custom] }), /AUDIT_REGEX_WORKER_REQUIRED/)
  await assert.rejects(assertSafeAuditRegexPattern('('), (error: any) => error.code === 'AUDIT_REGEX_INVALID')
  const first = assertSafeAuditRegexPattern('first', { actorId: 10 })
  const second = assertSafeAuditRegexPattern('second', { actorId: 11 })
  await assert.rejects(assertSafeAuditRegexPattern('third', { actorId: 12 }), (error: any) => error.code === 'AUDIT_COMPUTE_BUSY')
  await assert.rejects(assertSafeAuditRegexPattern('same-owner', { actorId: 10 }), (error: any) => error.code === 'AUDIT_COMPUTE_BUSY')
  await Promise.all([first, second])
  let ready = false, ticks = 0
  const timer = setInterval(() => { ticks++ }, 5)
  try {
    const expensive = { ...custom, patternText: '^(a|aa)+$' }
    const data = rows(); data[0].command = 'a'.repeat(128) + '!'; data[0].args = ''
    assert.ok(/^a{128}!/.test(`${data[0].command} ${data[0].args}`), 'anchored regex must actually consume the adversarial prefix, not fail on a leading space')
    await assert.rejects(analyzeAuditDataSafely({ processes: data, connections: [], startupItems: [], rules: [expensive] }, {
      actorId: 1, computeBudgetMs: 200, onReady: () => { ready = true }
    }), (error: any) => error instanceof AuditComputationError && error.code === 'AUDIT_COMPUTE_TIMEOUT')
    assert.equal(ready, true, 'actual worker reached computation, not merely startup timeout')
    assert.ok(ticks > 1, 'main loop remains responsive during backtracking')
  } finally { clearInterval(timer) }
  assert.deepEqual(auditWorkerActivity(), { workers: 0, actors: 0 }, 'termination completed before re-admission')
  await assertSafeAuditRegexPattern('after-timeout', { actorId: 1 })
  assertions += 12
  console.log('PASS regex controls: native lookbehind/case semantics, annotations, off-main execution, invalid syntax, global/account bounds, observed backtracking timeout, responsive main loop and complete termination')
}

async function tlsIdentity() {
  const temporaryRoot = await realpath(tmpdir())
  assert.ok(!/(^|[\\/])ociworker(?:-dist)?([\\/]|$)/i.test(temporaryRoot), 'protected directories cannot be test scratch space')
  const folder = await mkdtemp(join(temporaryRoot, 'payincus-security-tls-'))
  const originalDirectory = await lstat(folder), originalPath = await realpath(folder)
  const cert = join(folder, 'fixture.pem'), key = join(folder, 'fixture.key')
  try {
    execFileSync(process.env.REVIEW_OPENSSL || 'openssl', ['req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '1', '-subj', '/CN=fixture.test', '-keyout', key, '-out', cert], { stdio: 'ignore', windowsHide: true })
    const certificate = await readFile(cert, 'utf8'), fingerprint = new X509Certificate(certificate).fingerprint256
    const input = { url: 'https://fixture.test', serverCertificate: certificate, serverFingerprint: fingerprint }
    const options = registeredHostVerificationTls(input)
    assert.equal(options.rejectUnauthorized, true)
    assert.equal(options.checkServerIdentity('fixture.test', { fingerprint256: fingerprint }), undefined)
    assert.ok(options.checkServerIdentity('fixture.test', { fingerprint256: 'not-the-registered-peer' }) instanceof HostVerificationIdentityError)
    for (const changed of [{ ...input, url: 'http://fixture.test' }, { ...input, serverCertificate: null }, { ...input, serverFingerprint: 'wrong' }, { ...input, url: 'https://userinfo:password@fixture.test' }]) {
      assert.throws(() => registeredHostVerificationTls(changed), HostVerificationIdentityError)
    }
    const sockets = new Set<any>()
    const server = tlsServer({ key: await readFile(key), cert: certificate }, socket => { socket.end() })
    server.on('connection', socket => { sockets.add(socket); socket.once('close', () => sockets.delete(socket)) })
    server.on('tlsClientError', () => {})
    await new Promise<void>(done => server.listen(0, '127.0.0.1', done))
    try {
      await new Promise<void>((done, fail) => {
        const socket = tlsConnect({ host: '127.0.0.1', port: (server.address() as any).port, servername: 'fixture.test', ...options }, () => {
          try { assert.equal(socket.authorized, true); done() } catch (error) { fail(error) } finally { socket.destroy() }
        })
        socket.setTimeout(3000, () => { socket.destroy(); fail(new Error('TLS_FIXTURE_TIMEOUT')) })
        socket.once('error', fail)
      })
    } finally { for (const socket of sockets) socket.destroy(); await new Promise<void>(done => server.close(() => done())) }
    assertions += 8
    console.log('PASS TLS controls: independent stored certificate/pin, HTTP/missing/changed/userinfo rejection and real local pinned TLS handshake; no production host contacted')
  } finally {
    const metadata = await lstat(folder)
    assert.ok(metadata.isDirectory() && !metadata.isSymbolicLink() && await realpath(folder) === originalPath)
    assert.equal(metadata.dev, originalDirectory.dev)
    assert.equal(metadata.ino, originalDirectory.ino)
    await rm(folder, { recursive: true })
  }
}

try {
  await transferRevocation()
  await jsonTransport()
  await routeBoundaries()
  await auditIsolation()
  await tlsIdentity()
  console.log(`PASS project security behavioural controls (${assertions} checks); native PG lock/commit and deployed installer workflows remain separate evidence`)
} finally {
  for (const restore of restores.reverse()) restore()
  await closePrismaDatabase()
}
