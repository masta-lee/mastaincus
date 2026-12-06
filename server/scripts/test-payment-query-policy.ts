import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import ts from 'typescript'
import { ACTIVE_QUERY_UNAVAILABLE, callbackOnlyPaymentQuery, callbackQueryNote, callbackQueryNoteView } from '../src/lib/payment-query-policy.js'

for (const [type, config, expected] of [
  ['upaypro', {}, true], ['yipay', { version: 'v2' }, true], ['yipay', { version: 'v1' }, false],
  ['yipay', { key: 'fixture-only' }, false], ['heleket', {}, false], ['antom', {}, false]
] as Array<[string, Record<string, unknown>, boolean]>) {
  assert.equal(callbackOnlyPaymentQuery(type, config), expected)
  assert.equal(Boolean(callbackQueryNote(type, config)), expected)
}
assert.equal(callbackQueryNoteView({ verification: callbackQueryNote('upaypro', {}) }), 'callback_only')
for (const details of [null, [], {}, { verification: { version: 2, mode: 'callback_only' } }, { verification: { version: 1, mode: 'paid' } }]) {
  assert.equal(callbackQueryNoteView(details), 'automatic')
}
assert.equal(ACTIVE_QUERY_UNAVAILABLE, 'PAYMENT_ACTIVE_QUERY_UNAVAILABLE')
const source = readFileSync(new URL('../src/services/checkout-payments.ts', import.meta.url), 'utf8')
const file = ts.createSourceFile('checkout-payments.ts', source, ts.ScriptTarget.Latest, true, ts.ScriptKind.TS)
const fn = file.statements.find(node => ts.isFunctionDeclaration(node) && node.name?.text === 'verifyCheckoutPayments')
assert.ok(fn)
const js = ts.transpileModule(fn.getText(file).replace(/^export\s+/, ''), { compilerOptions: { target: ts.ScriptTarget.ES2022 } }).outputText
let writes = 0, locks = 0, gatewayQueries = 0, settled = 0, held = false, failCommit = false
const payment = (id: string, type: string, config: Record<string, unknown>) => ({ id, orderId: 'order', providerType: type,
  cfg: config, configSnapshot: id + '-frozen', details: {} as Record<string, unknown>, status: 'pending', payableCents: 1234, method: 'alipay' })
let rows = [payment('epay', 'yipay', { version: 'v2' }), payment('upay', 'upaypro', {})]
const tx = { checkoutPayment: {
  findUnique: async ({ where }: any) => rows.find(row => row.id === where.id),
  update: async ({ where, data }: any) => {
    assert.deepEqual(Object.keys(data), ['details'], 'fallback may only persist capability/next-action metadata')
    const row = rows.find(row => row.id === where.id)!; row.details = structuredClone(data.details); writes++; return row
  }
} }
const prisma = {
  checkoutOrder: { findFirst: async ({ where }: any) => { assert.deepEqual(where, { id: 'order', userId: 7 }); return { payments: rows.map(row => ({ ...row })) } } },
  $transaction: async (work: (value: any) => Promise<any>) => {
    const before = structuredClone(rows), beforeWrites = writes
    try { const result = await work(tx); if (failCommit) throw Error('controlled COMMIT failure'); return result }
    catch (error) { rows = before; writes = beforeWrites; throw error }
  }
}
class CheckoutError extends Error { constructor(message: string, readonly status?: number) { super(message) } }
const verify = new Function('prisma', 'recoveryHeld', 'lockCheckout', 'frozenConfig', 'callbackOnlyPaymentQuery', 'callbackQueryNoteView',
  'callbackQueryNote', 'getCheckout', 'CheckoutError', 'createEpayClient', 'settleCheckoutPayment', `${js}\nreturn verifyCheckoutPayments`)(
  prisma, () => held, async (_tx: any, id: string, userId: number) => { assert.equal(id, 'order'); assert.equal(userId, 7); locks++ },
  (row: any) => row.cfg, callbackOnlyPaymentQuery, callbackQueryNoteView, callbackQueryNote,
  async () => ({ status: 'pending', payments: rows.map(row => ({ id: row.id, verificationMode: callbackQueryNoteView(row.details) })) }),
  CheckoutError, () => { gatewayQueries++; throw Error('unsupported gateway must not be queried') }, () => { settled++; throw Error('unsupported status cannot settle') })
await verify(7, 'order')
assert.equal(writes, 2); assert.equal(locks, 2); assert.equal(gatewayQueries, 0); assert.equal(settled, 0)
assert.ok(rows.every(row => row.status === 'pending' && row.payableCents === 1234 && row.configSnapshot === row.id + '-frozen'))
await verify(7, 'order'); assert.equal(writes, 2, 'capability hint is idempotent')
rows = [payment('upay', 'upaypro', {})]; failCommit = true
await assert.rejects(verify(7, 'order'), /COMMIT failure/)
assert.deepEqual(rows[0].details, {}); failCommit = false
held = true; await assert.rejects(verify(7, 'order'), /恢复/); assert.deepEqual(rows[0].details, {})
assert.ok(source.includes("COALESCE(details #>> '{verification,mode}', '') <> 'callback_only'"), 'legacy rows with missing JSON paths must remain eligible')
assert.ok(source.includes('ORDER BY updated_at ASC, id ASC LIMIT 5'), 'sweep remains bounded and stable')
const view = readFileSync(new URL('../src/services/checkout-orders.ts', import.meta.url), 'utf8')
assert.ok(view.includes('payments: order.payments.map(({ details, ...payment })'), 'raw gateway details are not exposed')
console.log('PASS unsupported query policy: original invoice/config/status preserved, persistent idempotent hint, no gateway calls or settlement, COMMIT rollback and recovery hold; isolated collaborators only')
console.log('PASS legacy sweep and public DTO contracts: missing JSON paths included, bounded five-invoice reads and no raw detail exposure. Native PG predicate/COMMIT and real gateways remain separate verification.')
