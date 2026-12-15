import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { performance } from 'node:perf_hooks'
import Fastify from 'fastify'

const database = new URL(process.env.DATABASE_URL || '')
assert.ok(database.hostname === '127.0.0.1' && database.pathname.endsWith('_pool_test'))
process.env.NODE_ENV = 'test'
const { prisma, closePrismaDatabase } = await import('../src/db/prisma.js')
const providers = await import('../src/db/payment-providers.js')
const { default: routes } = await import('../src/routes/recharge.js')
const { default: billingRoutes } = await import('../src/routes/admin-billing.js')
const { encryptSensitiveData } = await import('../src/lib/security.js')
const { invalidateAllConfigCache } = await import('../src/lib/config-cache.js')
const tag = 'recharge-input-' + randomUUID().slice(0, 8), originalFetch = globalThis.fetch
const saved = await prisma.systemConfig.findMany({ where: { key: 'free_site_mode' } })
const user = await prisma.user.create({ data: { username: tag, passwordHash: randomUUID() } })
const admin = await prisma.user.create({ data: { username: tag + '-admin', passwordHash: randomUUID(), role: 'admin' } })
let actor = user, paymentCalls = 0
const session = { sid: randomUUID(), iat: Math.floor(Date.now() / 1000) + 1 }
const providerIds: number[] = []
const app = Fastify({ genReqId: () => tag + '-' + randomUUID() })
app.decorate('authenticate', async (request: any) => { request.user = { id: actor.id, username: actor.username, role: actor.role, ...session } })
app.decorate('requireAdmin', async (_request: any, reply: any) => { if (actor.role !== 'admin') return reply.code(403).send({ code: 'FORBIDDEN' }) })
app.decorate('authenticateAdmin', async (request: any, reply: any) => {
  if (actor.role !== 'admin') return reply.code(403).send({ code: 'FORBIDDEN' })
  request.user = { id: actor.id, username: actor.username, role: actor.role, ...session }
})
globalThis.fetch = (async () => { paymentCalls++; throw Error('No external payment transport is authorized in this fixture') }) as typeof fetch
const makeProvider = async (suffix: string, input: Partial<Parameters<typeof providers.createPaymentProvider>[0]> = {}) => {
  const provider = await providers.createPaymentProvider({ name: tag + suffix, type: 'manual', status: 'active',
    config: { instructions: 'Isolated test payment' }, ...input })
  providerIds.push(provider.id); return provider
}
const snapshot = async () => ({ orders: await prisma.rechargeRecord.count({ where: { userId: user.id } }),
  balance: String((await prisma.user.findUniqueOrThrow({ where: { id: user.id } })).balance),
  ledger: await prisma.balanceLog.count({ where: { userId: user.id } }), calls: paymentCalls })
const post = (url: string, value?: unknown) => app.inject({ method: 'POST', url,
  ...(value === undefined ? {} : { payload: JSON.stringify(value), headers: { 'content-type': 'application/json' } }) })
try {
  await prisma.systemConfig.upsert({ where: { key: 'free_site_mode' }, create: { key: 'free_site_mode', value: 'false' }, update: { value: 'false' } })
  invalidateAllConfigCache()
  await app.register(routes); await app.register(billingRoutes)
  const manual = await makeProvider('-manual')
  const overflowGross = await makeProvider('-gross', { feeRate: 0.01 })
  const epayConfig = { version: 'v1', apiurl: 'https://8.8.8.8', pid: '123', key: randomUUID() }
  const surcharge = await makeProvider('-surcharge', { type: 'yipay', config: epayConfig, feeFixed: 0.01 })
  const hugeFee = await makeProvider('-fee', { type: 'yipay', config: epayConfig, feeRate: 0.1, feeFixed: providers.MAX_RECHARGE_AMOUNT })
  const changedMethod = await makeProvider('-method', { type: 'yipay', methods: ['alipay', 'wxpay'],
    config: { ...epayConfig, methodFees: { alipay: { feeRate: 0, feeFixed: 0 }, wxpay: { feeRate: 0, feeFixed: 0.01 } } } })
  const before = await snapshot()
  for (const body of [undefined, null, [], false, 0, 42, 'invalid', {}]) {
    const response = await post('/api/recharge/orders', body)
    assert.equal(response.statusCode, 400, 'missing/invalid required create body must be a client error')
    assert.deepEqual(await snapshot(), before)
  }
  for (const amount of [0, -1, 1e100, providers.MAX_RECHARGE_AMOUNT + 0.01, '10', {}, [], null]) {
    const response = await post('/api/recharge/orders', { providerId: manual.id, amount })
    assert.equal(response.statusCode, 400)
    assert.deepEqual(await snapshot(), before)
  }
  const overflowJson = await app.inject({ method: 'POST', url: '/api/recharge/orders', headers: { 'content-type': 'application/json' },
    payload: '{"providerId":' + manual.id + ',"amount":1e309}' })
  assert.equal(overflowJson.statusCode, 400); assert.deepEqual(await snapshot(), before)
  for (const input of [
    { providerId: manual.id, amount: 10, creditTarget: 1e100 },
    { providerId: overflowGross.id, amount: 10, creditTarget: providers.MAX_RECHARGE_AMOUNT },
    { providerId: surcharge.id, amount: providers.MAX_RECHARGE_AMOUNT },
    { providerId: hugeFee.id, amount: 10 }
  ]) {
    const response = await post('/api/recharge/orders', input)
    assert.equal(response.statusCode, 400, 'input, gross-up, fee and payable capacity are rejected before persistence/payment')
    assert.deepEqual(await snapshot(), before)
  }
  const start = performance.now()
  for (const amount of [Number.MAX_VALUE, Infinity, NaN, providers.MAX_RECHARGE_AMOUNT + 1]) {
    assert.equal(providers.calculateRechargeAmountForCredit(overflowGross, amount), null)
  }
  assert.ok(performance.now() - start < 1000, 'extreme gross-up requests terminate without an unbounded loop')
  assert.equal(providers.calculateRechargeAmountForCredit(overflowGross, providers.MAX_RECHARGE_AMOUNT), null)
  assert.equal(providers.calculateRechargeAmountForCredit(manual, providers.MAX_RECHARGE_AMOUNT), providers.MAX_RECHARGE_AMOUNT)
  console.log('PASS real Fastify/PG: omitted and non-object create bodies, overflow JSON/input/gross-up/fee/payable return 400 with no order, ledger, balance or payment call')

  const normal = await post('/api/recharge/orders', { providerId: manual.id, amount: 10 })
  assert.equal(normal.statusCode, 200)
  const orderNo = normal.json().order.orderNo
  const original = await prisma.rechargeRecord.findUniqueOrThrow({ where: { orderNo } })
  for (const body of [null, [], false, 42, 'invalid', { paymentMethod: null }, { paymentMethod: [] }, { paymentMethod: 1 }, { paymentMethod: 'x'.repeat(101) }]) {
    const response = await post('/api/recharge/orders/' + orderNo + '/repay', body)
    assert.equal(response.statusCode, 400)
    assert.ok(JSON.stringify(await prisma.rechargeRecord.findUniqueOrThrow({ where: { orderNo } })) === JSON.stringify(original), 'invalid repay preserves the original payment selection')
  }
  const noBody = await post('/api/recharge/orders/' + orderNo + '/repay')
  const emptyObject = await post('/api/recharge/orders/' + orderNo + '/repay', {})
  assert.equal(noBody.statusCode, 200); assert.equal(emptyObject.statusCode, 200)
  assert.equal(await prisma.rechargeRecord.count({ where: { userId: user.id } }), 1)
  assert.equal(paymentCalls, 0)
  const upper = await post('/api/recharge/orders', { providerId: manual.id, amount: providers.MAX_RECHARGE_AMOUNT })
  assert.equal(upper.statusCode, 200); assert.equal(upper.json().order.amount, providers.MAX_RECHARGE_AMOUNT)
  const method = await post('/api/recharge/orders', { providerId: changedMethod.id, amount: providers.MAX_RECHARGE_AMOUNT, paymentMethod: 'alipay' })
  assert.equal(method.statusCode, 200)
  const methodNo = method.json().order.orderNo
  const methodBefore = JSON.stringify(await prisma.rechargeRecord.findUniqueOrThrow({ where: { orderNo: methodNo } }))
  const methodOverflow = await post('/api/recharge/orders/' + methodNo + '/repay', { paymentMethod: 'wxpay' })
  assert.equal(methodOverflow.statusCode, 400)
  assert.equal(JSON.stringify(await prisma.rechargeRecord.findUniqueOrThrow({ where: { orderNo: methodNo } })), methodBefore)
  console.log('PASS legal upper bound and omitted/empty repay still work; invalid method and changed-method surcharge preserve the saved order')

  actor = admin
  const adminBefore = JSON.stringify(await prisma.rechargeRecord.findUniqueOrThrow({ where: { orderNo } }))
  for (const suffix of ['complete', 'fail']) {
    for (const body of [null, [], false, 42, 'invalid']) {
      const response = await post('/api/admin/recharge/orders/' + orderNo + '/' + suffix, body)
      assert.equal(response.statusCode, 400)
      assert.equal(JSON.stringify(await prisma.rechargeRecord.findUniqueOrThrow({ where: { orderNo } })), adminBefore)
      assert.equal(await prisma.balanceLog.count({ where: { userId: user.id } }), 0)
      assert.equal(String((await prisma.user.findUniqueOrThrow({ where: { id: user.id } })).balance), '0')
    }
  }
  const invalidCompletion = await post('/api/admin/recharge/orders/' + orderNo + '/complete', { actualAmount: providers.MAX_RECHARGE_AMOUNT + 1 })
  assert.equal(invalidCompletion.statusCode, 400)
  const completed = await post('/api/admin/recharge/orders/' + orderNo + '/complete')
  assert.equal(completed.statusCode, 200)
  assert.equal(String((await prisma.user.findUniqueOrThrow({ where: { id: user.id } })).balance), '10')
  assert.equal(await prisma.balanceLog.count({ where: { userId: user.id } }), 1)
  const failed = await post('/api/admin/recharge/orders/' + upper.json().order.orderNo + '/fail')
  assert.equal(failed.statusCode, 200)
  assert.equal((await prisma.rechargeRecord.findUniqueOrThrow({ where: { orderNo: upper.json().order.orderNo } })).status, 'failed')
  console.log('PASS malformed optional administrator bodies have no money side effect; omitted completion/failure retain their established defaults')

  actor = user
  const snapshotOrder = await post('/api/recharge/orders', { providerId: changedMethod.id, amount: 10 })
  assert.equal(snapshotOrder.statusCode, 200)
  const record = await prisma.rechargeRecord.findUniqueOrThrow({ where: { orderNo: snapshotOrder.json().order.orderNo } })
  const invalidSnapshot = encryptSensitiveData(JSON.stringify({ type: 'antom', config: { privateSentinel: randomUUID() } }))
  await prisma.rechargeRecord.update({ where: { id: record.id }, data: { providerConfigSnapshot: invalidSnapshot } })
  const rejectedBefore = JSON.stringify(await prisma.rechargeRecord.findUniqueOrThrow({ where: { id: record.id } }))
  for (const suffix of ['repay', 'verify']) {
    const response = await post('/api/recharge/orders/' + record.orderNo + '/' + suffix, {})
    assert.equal(response.statusCode, 500, 'invalid existing snapshot retains the fail-closed outcome')
    assert.ok(!response.body.includes(invalidSnapshot))
  }
  const callback = await app.inject({ method: 'GET', url: '/api/recharge/callback/' + changedMethod.id + '?out_trade_no=' + encodeURIComponent(record.orderNo) })
  assert.equal(callback.statusCode, 500)
  actor = admin
  const sync = await post('/api/admin/billing/recharge-records/' + record.id + '/sync', {})
  assert.equal(sync.statusCode, 500)
  assert.equal(JSON.stringify(await prisma.rechargeRecord.findUniqueOrThrow({ where: { id: record.id } })), rejectedBefore)
  assert.equal(paymentCalls, 0)
  const audits = await prisma.log.findMany({ where: { action: 'recharge.provider_snapshot_rejected', content: { contains: '[record: ' + record.id + ']' } } })
  assert.equal(audits.length, 4)
  for (const operation of ['repay', 'verify', 'callback', 'admin_sync']) assert.ok(audits.some(log => log.content.includes('[operation: ' + operation + ']')))
  assert.ok(audits.every(log => log.result === 'failed' && !log.content.includes(invalidSnapshot) && !log.content.includes('privateSentinel')))
  console.log('PASS invalid provider snapshot rejects repay/verify/callback/admin sync with four attributable safe audits, zero payment call and unchanged order')
} finally {
  await app.close(); globalThis.fetch = originalFetch
  await prisma.log.deleteMany({ where: { OR: [{ userId: { in: [user.id, admin.id] } }, { content: { contains: '[request: ' + tag } }] } })
  await prisma.balanceLog.deleteMany({ where: { userId: user.id } })
  await prisma.rechargeRecord.deleteMany({ where: { userId: user.id } })
  await prisma.user.deleteMany({ where: { id: { in: [user.id, admin.id] } } })
  await prisma.paymentProvider.deleteMany({ where: { id: { in: providerIds } } })
  await prisma.systemConfig.deleteMany({ where: { key: 'free_site_mode' } })
  if (saved.length) await prisma.systemConfig.createMany({ data: saved })
  invalidateAllConfigCache(); await closePrismaDatabase()
}
process.exit(0)
