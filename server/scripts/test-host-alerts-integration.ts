import assert from 'node:assert/strict'
import { createRequire } from 'node:module'
import { randomBytes, randomUUID } from 'node:crypto'
import { mkdtemp, rm } from 'node:fs/promises'
import { readFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import Fastify from 'fastify'
import jwt from '@fastify/jwt'
import ts from 'typescript'

const url = new URL(process.env.DATABASE_URL || '')
assert.equal(url.hostname, '127.0.0.1'); assert.ok(url.pathname.endsWith('_pool_test'))
const require = createRequire(import.meta.url), { Pool } = require('pg')
const raw = new Pool({ connectionString: url.href, max: 2 })
assert.equal((await raw.query('SELECT count(*)::int count FROM users')).rows[0].count, 0, 'requires an empty dedicated test database')
const state = await mkdtemp(join(tmpdir(), 'host-alert-integration-'))
Object.assign(process.env, { NODE_ENV: 'test', JWT_SECRET: randomBytes(32).toString('hex'), ENCRYPTION_KEY: randomBytes(32).toString('hex'),
  FINANCIAL_INTEGRITY_STATE_DIR: state, PLATFORM_BACKUP_STATE_DIR: join(state, 'empty-recovery') })
const { prisma, closePrismaDatabase, initializeFinancialDatabaseIntegrity } = await import('../src/db/prisma.js')
const { encryptSensitiveData, generateRefreshToken, getRefreshTokenSessionId, isAccessTokenInvalidated } = await import('../src/lib/security.js')
const { sealNotificationConfig } = await import('../src/lib/notification-config.js')
const { scanHostAvailability, getHostAlertSnapshot, getHostAvailabilityAlerts } = await import('../src/services/host-availability-alerts.js')
const { deliverHostAlertDigests } = await import('../src/services/host-alert-delivery.js')
const { FinancialIntegrityError } = await import('../src/lib/financial-integrity.js')
const { AuthenticationIntegrityError } = await import('../src/lib/authentication-integrity.js')
const { validateRecoverySession } = await import('../src/services/platform-recovery-operator.js')
const { recoveryHeld } = await import('../src/services/platform-backup-core.js')
let checks = 0
const equal = (actual: unknown, expected: unknown, message?: string) => { checks++; assert.deepEqual(actual, expected, message) }
const ok = (value: unknown, message?: string) => { checks++; assert.ok(value, message) }
const snapshotJSON = (value: unknown) => JSON.stringify(value, (_key, field) => typeof field === 'bigint' ? field.toString() : field)
const base = new Date('2026-12-08T00:00:00Z')
let clock = new Date(base), mode: 'ok' | '429' | 'missing-receipt' | 'board-fail' = 'ok', nextMessage = 100
const calls: Array<{ method: string; text: string }> = []
const fetcher = (async (input: any, options: any) => {
  const body = JSON.parse(options.body), method = String(input).split('/').at(-1)!
  calls.push({ method, text: body.text })
  if (mode === '429') return new Response(JSON.stringify({ ok: false, description: 'test flood control', parameters: { retry_after: 1800 } }), { status: 429 })
  if (mode === 'missing-receipt') return new Response(JSON.stringify({ ok: true }), { status: 200 })
  if (mode === 'board-fail' && method === 'editMessageText') return new Response(JSON.stringify({ ok: false, description: 'test board error' }), { status: 500 })
  return new Response(JSON.stringify({ ok: true, result: { message_id: method === 'editMessageText' ? body.message_id : ++nextMessage } }), { status: 200 })
}) as typeof fetch
const sendCount = () => calls.filter(call => call.method === 'sendMessage').length
const agents: Array<{ id: number; hostId: number }> = []
const healthy = new Set<number>()
const beat = async (ids: number[], at: Date) => { if (ids.length) await prisma.hostAgent.updateMany({ where: { id: { in: ids } }, data: { status: 'online', lastSeenAt: at } }) }
const scan = async (at: Date, checkedAt = at) => { clock = checkedAt; await beat([...healthy], at); return scanHostAvailability(at, () => false, () => clock) }
const deliver = async (cursor: number, at = clock) => deliverHostAlertDigests(at, cursor, { fetcher })
const app = Fastify()
try {
  await initializeFinancialDatabaseIntegrity()
  const admin = await prisma.user.create({ data: { username: 'host-alert-admin-' + randomUUID(), passwordHash: 'unusable-fixture', role: 'admin' } })
  const customer = await prisma.user.create({ data: { username: 'host-alert-user-' + randomUUID(), passwordHash: 'unusable-fixture', role: 'user' } })
  const botToken = `123456789:${randomBytes(32).toString('base64url')}`
  const config = sealNotificationConfig({ botToken, chatId: '-100123456789' })
  await prisma.notificationChannel.create({ data: { userId: admin.id, name: 'fixture-host', type: 'telegram', alertCategory: 'host', config } })
  await prisma.notificationChannel.create({ data: { userId: admin.id, name: 'duplicate-target', type: 'telegram', alertCategory: 'host', config } })
  await prisma.notificationChannel.create({ data: { userId: customer.id, name: 'customer-not-eligible', type: 'telegram', alertCategory: 'host', config } })
  await prisma.notificationChannel.create({ data: { userId: admin.id, name: 'other-category', type: 'telegram', alertCategory: 'payment', config } })
  for (let offset = 0; offset < 1000; offset += 4) {
    await Promise.all(Array.from({ length: 4 }, async (_, index) => {
      const n = offset + index
      const host = await prisma.host.create({ data: { userId: admin.id, name: `fixture-host-${n}`, url: 'https://fixture.invalid', status: 'online', regionGroup: n < 500 ? '地区A' : '地区B' } })
      const agent = await prisma.hostAgent.create({ data: { hostId: host.id, agentId: randomUUID(), secretHash: 'fixture-hash', secretEncrypted: encryptSensitiveData('fixture-agent-secret'), status: 'online', lastSeenAt: new Date(base.getTime() - 240000) } })
      agents[n] = { id: agent.id, hostId: host.id }
    }))
  }
  const instance = await prisma.instance.create({ data: { userId: customer.id, hostId: agents[0].hostId, incusId: 'fixture-original-uuid', name: 'fixture-customer', image: 'fixture', status: 'running', cpu: 100, memory: 768, disk: 30,
    billingPrice: 10, renewalPrice: 10, expiresAt: new Date(base.getTime() + 86400000), rootPassword: encryptSensitiveData('fixture-retained-secret') } })
  const originalInstance = snapshotJSON(await prisma.instance.findUnique({ where: { id: instance.id } }))
  const originalHosts = snapshotJSON(await prisma.host.findMany({ orderBy: { id: 'asc' } }))
  const first = await scan(base)
  equal(first.completed, true)
  equal(await prisma.hostAvailabilityIncident.count({ where: { endedAt: null } }), 1000)
  equal(await prisma.hostAvailabilityEvent.count(), 1000)
  equal(await prisma.hostAgent.count({ where: { status: 'offline' } }), 1000)
  await deliver(first.initialCursor)
  equal(sendCount(), 1, '1000 nodes and duplicate channels are one destination/message')
  ok(calls[0].text.includes('1000'))
  ok(calls[0].text.includes('另 990 台'))
  const target = await prisma.hostAlertTargetState.findFirstOrThrow({ where: { active: true } })
  equal(target.lastEventId, 1000); equal(target.boardMessageId, 101)
  await deliver(first.initialCursor, new Date(base.getTime() + 60000)); equal(sendCount(), 1, 'unchanged round is not resent')
  await deliver(first.initialCursor, new Date(base.getTime() + 900000)); equal(sendCount(), 2, 'unresolved reminder is one 15-minute summary')
  await deliver(first.initialCursor, new Date(base.getTime() + 900001)); equal(sendCount(), 2)

  const recovering = agents.slice(0, 10).map(item => item.id)
  const t1 = new Date(base.getTime() + 960000)
  await beat(recovering, t1); const observed = await scan(t1)
  equal((await getHostAlertSnapshot()).recovering, 10)
  equal(await prisma.hostAvailabilityEvent.count({ where: { kind: 'recovered' } }), 0)
  equal(await prisma.hostAgent.count({ where: { id: { in: recovering }, status: 'online' } }), 10, 'notification debounce does not delay actual online state')
  await deliver(observed.initialCursor); equal(sendCount(), 2, 'one fresh sample edits the board but does not announce recovery')
  await scan(new Date(base.getTime() + 990000)); equal(await prisma.hostAvailabilityEvent.count({ where: { kind: 'recovered' } }), 0, 'same sample is not two heartbeats')
  const t2 = new Date(base.getTime() + 1020000)
  await beat(recovering, t2); recovering.forEach(id => healthy.add(id)); const confirmed = await scan(t2)
  equal((await getHostAlertSnapshot()).unresolved, 990)
  equal(await prisma.hostAvailabilityEvent.count({ where: { kind: 'recovered' } }), 10)
  await deliver(confirmed.initialCursor); equal(sendCount(), 3, 'partial recovery is one summary')
  equal(snapshotJSON(await prisma.instance.findUnique({ where: { id: instance.id } })) === originalInstance, true, 'customer record/spec/expiry/secret is unchanged')
  equal(snapshotJSON(await prisma.host.findMany({ orderBy: { id: 'asc' } })) === originalHosts, true, 'host identity/config/inventory fields are unchanged')

  const extraHost = await prisma.host.create({ data: { userId: admin.id, name: 'fixture-extra', url: 'https://fixture.invalid', status: 'online' } })
  const extra = await prisma.hostAgent.create({ data: { hostId: extraHost.id, agentId: randomUUID(), secretHash: 'fixture-hash', secretEncrypted: encryptSensitiveData('fixture'), status: 'online', lastSeenAt: new Date(base.getTime() - 240000) } })
  const failAt = new Date(base.getTime() + 1200000), failedScan = await scan(failAt)
  const beforeFailure = await prisma.hostAlertTargetState.findUniqueOrThrow({ where: { targetKey: target.targetKey } })
  mode = '429'; const callBeforeFailure = calls.length; await deliver(failedScan.initialCursor)
  equal(calls.length - callBeforeFailure, 1, '429 prevents a second board request')
  let failedState = await prisma.hostAlertTargetState.findUniqueOrThrow({ where: { targetKey: target.targetKey } })
  equal(failedState.lastEventId, beforeFailure.lastEventId)
  equal(failedState.noticeNextAttemptAt?.getTime(), failAt.getTime() + 1800000)
  equal(failedState.boardNextAttemptAt?.getTime(), failAt.getTime() + 1800000)
  await beat([extra.id], new Date(failAt.getTime() + 60000)); await scan(new Date(failAt.getTime() + 60000))
  await beat([extra.id], new Date(failAt.getTime() + 120000)); healthy.add(extra.id); await scan(new Date(failAt.getTime() + 120000))
  const pausedCalls = calls.length; mode = 'ok'; await deliver(failedScan.initialCursor, new Date(failAt.getTime() + 120000)); equal(calls.length, pausedCalls)
  const failures = await getHostAvailabilityAlerts({ filter: 'delivery' })
  equal(failures.summary.deliveryFailures, 1)
  ok(failures.deliveries[0].lastError)
  equal(JSON.stringify(failures).includes(botToken), false, 'API never returns bot credentials')
  await deliver(failedScan.initialCursor, new Date(failAt.getTime() + 1800000))
  const retried = calls.filter(call => call.method === 'sendMessage').at(-1)!.text
  ok(retried.includes('本轮新增离线：0'))
  ok(retried.includes('恢复：1'))
  ok(retried.includes('fixture-extra'))
  equal((await prisma.hostAlertTargetState.findUniqueOrThrow({ where: { targetKey: target.targetKey } })).noticeError, null)

  const countOriginal = prisma.instance.groupBy
  prisma.instance.groupBy = (async () => { throw Error('controlled count failure') }) as typeof countOriginal
  try {
    await scan(new Date(failAt.getTime() + 1860000))
    equal((await getHostAlertSnapshot()).affectedInstances, null, 'count failure cannot turn into zero')
    const unknown = await getHostAvailabilityAlerts({ filter: 'open', page: 2, search: '地区B' })
    equal(unknown.pageSize, 20); equal(unknown.incidents.length, 20); equal(unknown.summary.unresolved, 990, 'summary stays global under pagination/search')
    equal(unknown.incidents.every(row => row.instanceCount === null), true)
  } finally { prisma.instance.groupBy = countOriginal }
  await prisma.hostAgent.update({ where: { id: agents[10].id }, data: { enabled: false } })
  await prisma.hostAgent.delete({ where: { id: agents[11].id } })
  const retireAt = new Date(failAt.getTime() + 1920000), retired = await scan(retireAt)
  equal(await prisma.hostAvailabilityIncident.count({ where: { endReason: 'unmonitored' } }), 1)
  equal(await prisma.hostAvailabilityIncident.count({ where: { endReason: 'removed' } }), 1)
  await deliver(retired.initialCursor)
  ok(!calls.filter(call => call.method === 'sendMessage').at(-1)!.text.includes('已全部稳定恢复'), 'retirement is not recovery')

  const remaining = agents.slice(12).map(item => item.id)
  const all1 = new Date(retireAt.getTime() + 60000), all2 = new Date(retireAt.getTime() + 120000)
  await beat(remaining, all1); await scan(all1)
  await beat(remaining, all2); remaining.forEach(id => healthy.add(id)); const allRecovered = await scan(all2)
  equal((await getHostAlertSnapshot()).unresolved, 0)
  await deliver(allRecovered.initialCursor)
  ok(calls.filter(call => call.method === 'sendMessage').at(-1)!.text.includes('已全部稳定恢复'))
  const completeSends = sendCount(); await deliver(allRecovered.initialCursor, new Date(all2.getTime() + 60000)); equal(sendCount(), completeSends, 'all-clear is not repeated')

  // The transaction reads a heartbeat committed after the scan began. This is
  // fresh at observation time, not a future heartbeat; the old scan-start upper
  // bound repeatedly erased the recovery candidate under normal traffic.
  const lateHost = await prisma.host.create({ data: { userId: admin.id, name: 'fixture-during-scan', url: 'https://fixture.invalid', status: 'online' } })
  const lateAgent = await prisma.hostAgent.create({ data: { hostId: lateHost.id, agentId: randomUUID(), secretHash: 'fixture-hash', secretEncrypted: encryptSensitiveData('fixture'), status: 'online', lastSeenAt: new Date(base.getTime() - 240000) } })
  const late0 = new Date(all2.getTime() + 60000)
  await scan(late0)
  const lateIncident = await prisma.hostAvailabilityIncident.findUniqueOrThrow({ where: { activeAgentId: lateAgent.id } })
  const late1 = new Date(late0.getTime() + 60000), sample1 = new Date(late1.getTime() + 500), read1 = new Date(late1.getTime() + 1000)
  await beat([lateAgent.id], sample1); await scan(late1, read1)
  let lateState = await prisma.hostAvailabilityIncident.findUniqueOrThrow({ where: { id: lateIncident.id } })
  equal(lateState.recoveryHeartbeatAt?.getTime(), sample1.getTime(), 'post-start heartbeat becomes an observed recovery candidate')
  equal(lateState.endedAt, null, 'one post-start sample cannot confirm recovery')
  await scan(new Date(late1.getTime() + 30000))
  equal((await prisma.hostAvailabilityIncident.findUniqueOrThrow({ where: { id: lateIncident.id } })).endedAt, null, 'rereading the same post-start sample does not confirm recovery')
  const futureAt = new Date(late1.getTime() + 45000)
  await beat([lateAgent.id], new Date(futureAt.getTime() + 1)); await scan(futureAt)
  equal((await prisma.hostAvailabilityIncident.findUniqueOrThrow({ where: { id: lateIncident.id } })).recoveryHeartbeatAt, null, 'a heartbeat ahead of actual observation time still resets recovery')
  const restart = new Date(late1.getTime() + 60000)
  await beat([lateAgent.id], restart); await scan(restart)
  const gap = new Date(restart.getTime() + 91000)
  await beat([lateAgent.id], gap); await scan(gap)
  lateState = await prisma.hostAvailabilityIncident.findUniqueOrThrow({ where: { id: lateIncident.id } })
  equal(lateState.endedAt, null, 'a long interval still requires a new recovery candidate')
  equal(lateState.recoveryCandidateAt?.getTime(), gap.getTime())
  const late2 = new Date(gap.getTime() + 60000), sample2 = new Date(late2.getTime() + 733), read2 = new Date(late2.getTime() + 1000)
  const lateHostBefore = snapshotJSON(await prisma.host.findUnique({ where: { id: lateHost.id } }))
  await beat([lateAgent.id], sample2); await scan(late2, read2)
  lateState = await prisma.hostAvailabilityIncident.findUniqueOrThrow({ where: { id: lateIncident.id } })
  equal(lateState.endReason, 'recovered', 'two distinct fresh observed samples close the original incident')
  equal(lateState.endedAt?.getTime(), read2.getTime(), 'recovery is recorded at actual observation time')
  equal(await prisma.hostAvailabilityEvent.count({ where: { incidentId: lateIncident.id, kind: 'recovered' } }), 1, 'recovery has one durable event')
  equal(snapshotJSON(await prisma.host.findUnique({ where: { id: lateHost.id } })), lateHostBefore, 'alert recovery never changes host inventory or maintenance gates')
  equal(snapshotJSON(await prisma.instance.findUnique({ where: { id: instance.id } })), originalInstance, 'post-start recovery leaves the original customer untouched')
  healthy.add(lateAgent.id)

  // Real auth decorators and exact new route schema; no app workers/listener.
  await app.register(jwt, { secret: process.env.JWT_SECRET! })
  const appSource = readFileSync(new URL('../src/app.ts', import.meta.url), 'utf8'), start = appSource.indexOf('async function ensureActiveAccessToken('), end = appSource.indexOf('// 注意: 安全响应头', start)
  const compile = (source: string) => ts.transpileModule(source, { compilerOptions: { target: ts.ScriptTarget.ES2022, module: ts.ModuleKind.None } }).outputText
  new Function('fastify', 'prisma', 'isAccessTokenInvalidated', 'validateRecoverySession', 'recoveryHeld', 'FinancialIntegrityError', 'AuthenticationIntegrityError', compile(appSource.slice(start, end)))(
    app, prisma, isAccessTokenInvalidated, validateRecoverySession, recoveryHeld, FinancialIntegrityError, AuthenticationIntegrityError)
  const routeSource = readFileSync(new URL('../src/routes/host-inventory.ts', import.meta.url), 'utf8'), file = ts.createSourceFile('host-inventory.ts', routeSource, ts.ScriptTarget.Latest, true, ts.ScriptKind.TS)
  let route: ts.CallExpression | undefined
  const visit = (node: ts.Node) => { if (ts.isCallExpression(node) && node.arguments[0]?.getText(file) === "'/inventory/alerts'") route = node; ts.forEachChild(node, visit) }
  visit(file); ok(route)
  new Function('fastify', 'getHostAvailabilityAlerts', compile(route!.getText(file)))(app, getHostAvailabilityAlerts)
  const adminSid = getRefreshTokenSessionId(await generateRefreshToken(admin.id, admin.username, 'admin'))
  const userSid = getRefreshTokenSessionId(await generateRefreshToken(customer.id, customer.username, 'user'))
  const adminJwt = app.jwt.sign({ id: admin.id, role: 'admin', sid: adminSid }), userJwt = app.jwt.sign({ id: customer.id, role: 'user', sid: userSid })
  const request = (query: string, token?: string) => app.inject({ method: 'GET', url: '/inventory/alerts' + query, headers: token ? { authorization: 'Bearer ' + token } : {} })
  equal((await request('?filter=history&page=2', adminJwt)).statusCode, 200)
  equal((await request('', userJwt)).statusCode, 403); equal((await request('')).statusCode, 401)
  equal((await request('?page=0', adminJwt)).statusCode, 400); equal((await request('?filter=invalid', adminJwt)).statusCode, 400)
  await raw.query('INSERT INTO host_availability_incidents(host_agent_id,host_id,host_name,owner_label,detected_at,updated_at) VALUES(1,1,$1,$2,NOW(),NOW())', ['invalid-active', 'fixture']).then(() => assert.fail('invalid active record accepted'), () => { checks++ })
  equal(snapshotJSON(await prisma.instance.findUnique({ where: { id: instance.id } })) === originalInstance, true)
  console.log(`PASS ${checks} real PG/Fastify host-alert checks with 1000 agents: one deduplicated digest, 15min reminder, strict recovery samples, no online delay/customer changes, partial/all recovery, 429 pause/ack cursor, current-state retry, unknown counts, retirement/history and admin-only API; Telegram is intercepted`)
} finally {
  await app.close(); await closePrismaDatabase(); await raw.end(); await rm(state, { recursive: true, force: true })
}
