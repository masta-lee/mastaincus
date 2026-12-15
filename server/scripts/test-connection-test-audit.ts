import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { performance } from 'node:perf_hooks'
import { setTimeout as delay } from 'node:timers/promises'
import Fastify from 'fastify'

const database = new URL(process.env.DATABASE_URL || '')
assert.ok(database.hostname === '127.0.0.1' && database.pathname.endsWith('_pool_test'))
process.env.NODE_ENV = 'test'
const { prisma, closePrismaDatabase } = await import('../src/db/prisma.js')
const { encryptSensitiveData } = await import('../src/lib/security.js')
const { sealNotificationConfig } = await import('../src/lib/notification-config.js')
const { StorageFactory } = await import('../src/storage/factory.js')
const { default: storageRoutes } = await import('../src/routes/storage-configs.js')
const { default: notificationRoutes } = await import('../src/routes/notifications.js')
const { safeOutboundDispatcher } = await import('../src/lib/outbound-security.js')
const tag = 'connection-audit-' + randomUUID().slice(0, 8)
const users = await Promise.all(['owner', 'other', 'admin'].map(name => prisma.user.create({ data: {
  username: tag + '-' + name, passwordHash: randomUUID(), role: name === 'admin' ? 'admin' : 'user'
} })))
const privateSentinel = 'PRIVATE_CONNECTION_SENTINEL_' + randomUUID()
const storage = await prisma.storageConfig.create({ data: { userId: users[0].id, name: tag, type: 'WEBDAV',
  host: 'https://8.8.8.8', username: privateSentinel, password: encryptSensitiveData(privateSentinel) } })
const channel = await prisma.notificationChannel.create({ data: { userId: users[0].id, name: tag, type: 'webhook',
  config: sealNotificationConfig({ url: 'https://8.8.8.8/webhook', secret: privateSentinel }) } })
const originalCreate = StorageFactory.create, originalFetch = globalThis.fetch
let actor = users[0], mode: 'success' | 'failure' | 'held' = 'success', active = 0, providerCalls = 0, fetchCalls = 0
let finish!: () => void
let gate: Promise<void>
StorageFactory.create = (() => ({ async testConnection() {
  providerCalls++
  if (mode === 'failure') throw Error('https://' + privateSentinel + '@8.8.8.8/raw-sdk-error')
  if (mode === 'held') { active++; try { await gate } finally { active-- } }
} })) as typeof StorageFactory.create
globalThis.fetch = (async (input, options) => {
  const target = new URL(String(input)), settings = options as RequestInit & { dispatcher?: unknown }
  assert.equal(target.hostname, '8.8.8.8', 'No actual notification transport may leave the fixture')
  assert.equal(settings.dispatcher, safeOutboundDispatcher); assert.equal(settings.redirect, 'manual')
  fetchCalls++
  return new Response(mode === 'failure' ? privateSentinel : '{}', { status: mode === 'failure' ? 403 : 200 })
}) as typeof fetch
const app = Fastify({ genReqId: () => tag + '-' + randomUUID() })
app.decorate('authenticate', async (request: any) => { request.user = { id: actor.id, username: actor.username, role: actor.role } })
const test = (kind: 'storage' | 'notification', id = kind === 'storage' ? storage.id : channel.id) =>
  app.inject({ method: 'POST', url: '/' + kind + '/' + id + '/test', headers: { 'x-request-id': privateSentinel } })
try {
  await app.register(storageRoutes, { prefix: '/storage' }); await app.register(notificationRoutes, { prefix: '/notification' })
  for (const kind of ['storage', 'notification'] as const) {
    mode = 'success'; assert.equal((await test(kind)).statusCode, 200)
    mode = 'failure'; assert.equal((await test(kind)).statusCode, 400)
  }
  const beforeDenied = { providerCalls, fetchCalls, logs: await prisma.log.count({ where: { userId: users[0].id } }) }
  for (actor of users.slice(1)) for (const kind of ['storage', 'notification'] as const) assert.equal((await test(kind)).statusCode, 403, 'other user/admin cannot test someone else\'s configuration')
  assert.deepEqual({ providerCalls, fetchCalls, logs: await prisma.log.count({ where: { userId: users[0].id } }) }, beforeDenied)
  actor = users[0]; mode = 'held'; gate = new Promise<void>(resolve => { finish = resolve })
  const pending = Array.from({ length: 4 }, () => test('storage'))
  const end = performance.now() + 5000
  while (active !== 4) { assert.ok(performance.now() < end); await delay(10) }
  try { const busy = await test('storage'); assert.equal(busy.statusCode, 429); assert.equal(busy.json().error, 'STORAGE_TEST_BUSY') }
  finally { finish() }
  assert.ok((await Promise.all(pending)).every(result => result.statusCode === 200))
  assert.equal(active, 0); mode = 'success'; assert.equal((await test('storage')).statusCode, 200)
  StorageFactory.create = originalCreate
  await prisma.storageConfig.update({ where: { id: storage.id }, data: { host: 'http://127.0.0.1:1' } })
  assert.equal((await test('storage')).statusCode, 400, 'original storage transport rejects private targets')
  await prisma.notificationChannel.update({ where: { id: channel.id }, data: { config: sealNotificationConfig({ url: 'http://127.0.0.1:1' }) } })
  const beforePrivate = fetchCalls
  assert.equal((await test('notification')).statusCode, 400, 'original notification transport rejects private targets')
  assert.equal(fetchCalls, beforePrivate)
  const logs = await prisma.log.findMany({ where: { userId: users[0].id, action: { in: ['storage.connection_test', 'notification.connection_test'] } } })
  assert.equal(logs.length, 12)
  for (const kind of ['storage', 'notification']) {
    assert.ok(logs.some(log => log.action === kind + '.connection_test' && log.result === 'success' && log.content.includes('[HTTP: 200]')))
    assert.ok(logs.some(log => log.action === kind + '.connection_test' && log.result === 'failed' && log.content.includes('[HTTP: 400]')))
  }
  assert.ok(logs.some(log => log.content.includes('[HTTP: 429]') && log.content.includes('STORAGE_TEST_BUSY')))
  assert.ok(logs.every(log => !log.content.includes(privateSentinel) && !log.content.includes('raw-sdk-error') && !log.content.includes('https://')))
  assert.ok(logs.every(log => log.content.includes('[request: ' + tag) && log.content.includes('[IP: 127.0.0.1]')))
  assert.ok(logs.some(log => log.content.includes('[type: webdav]')))
  console.log('PASS actual storage/notification routes persist success, failure, busy/recovery and private-target denial; ownership holds and audit excludes credentials/SDK body/URL')
} finally {
  finish?.(); await app.close(); StorageFactory.create = originalCreate; globalThis.fetch = originalFetch
  await prisma.log.deleteMany({ where: { userId: { in: users.map(user => user.id) } } })
  await prisma.storageConfig.delete({ where: { id: storage.id } }); await prisma.notificationChannel.delete({ where: { id: channel.id } })
  await prisma.user.deleteMany({ where: { id: { in: users.map(user => user.id) } } }); await closePrismaDatabase()
}
process.exit(0)
