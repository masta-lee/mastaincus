import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { Prisma } from '@prisma/client'
import { calculateTicketRefund, type TicketRefundInput, type TicketRefundBill } from '../src/lib/ticket-refund-calc.js'
import { assertTicketDeletionReceipt } from '../../client/src/api/ticket-delete-receipt.js'
import { recoveredLifecycleLedger } from '../src/services/platform-recovery-lifecycle-ledger.js'

const now = new Date('2026-12-14T00:00:00.000Z'), day = 86_400_000
const quote = (days: number, price = '30.00', bills: TicketRefundBill[] = [{ type: 'newPurchase', amount: '35.00', remark: '新开通 1 个月，含初装费 ¥5.00（订单 test）' }], change: Partial<TicketRefundInput> = {}) =>
  calculateTicketRefund({ billingPrice: price, billingCycle: 1, packagePlanId: 1, expiresAt: new Date(now.getTime() + days * day), ...change }, bills, now)

assert.equal(quote(15.75).refundAmount, 15.75, 'fractional days must not be rounded to whole days')
assert.equal(quote(0.5, '10.00').refundAmount, 0.16, '0.1666... is truncated, never rounded up')
assert.equal(quote(0.2999).refundAmount, 0.29, 'sub-cent values stay below the next cent')
assert.equal(quote(30, '0.29').refundAmount, 0.29, 'exact cent boundaries cannot lose a cent to binary floating point')
assert.equal(quote(30, '0.01').refundAmount, 0.01)
assert.equal(quote(0.001, '0.01').refundAmount, 0)
assert.equal(quote(40).refundAmount, 30, 'initial setup fee is not part of refundable service principal')
assert.equal(quote(20, '90.00', undefined, { billingCycle: 3 }).refundAmount, 20, 'cycle price is converted to a monthly price without rounding')
assert.equal(quote(30, '300.00').refundAmount, 30, 'a later price increase cannot refund the old setup fee')
assert.equal(quote(-1).refundAmount, 0)
assert.equal(quote(20, '0.00').refundAmount, 0)
assert.equal(quote(20, '30.00', [], { packagePlanId: null }).refundAmount, 0)
assert.equal(quote(20, '30.00', []).refundAmount, 0, 'no paid record means no invented wallet credit')
for (const amount of ['-35.00', '35.00']) assert.equal(quote(20, '30.00', [
  { type: 'newPurchase', amount: '35.00', remark: '含初装费 ¥5.00' }, { type: 'refund', amount, remark: 'already refunded' }
]).refundAmount, 0, 'both legacy positive and negative refunds prevent duplicate money')
assert.equal(quote(60, '30.00', [
  { type: 'newPurchase', amount: '35.00', remark: '含初装费 ¥5.00' },
  { type: 'renew', amount: '30.00', remark: null }, { type: 'upgrade', amount: '3.00', remark: null },
  { type: 'refund', amount: '-4.00', remark: null }
]).refundAmount, 59, 'renewals, upgrades and previous refunds retain the paid-principal cap')
assert.throws(() => quote(1, '30.00', [{ type: 'newPurchase', amount: '35.00', remark: '含初装费 ¥invalid' }]), /BILLING_INVALID/)

const done = { success: true, pending: false, refundPending: false, refundAmount: 0 }
assert.doesNotThrow(() => assertTicketDeletionReceipt(done, false))
assert.doesNotThrow(() => assertTicketDeletionReceipt({ ...done, refundAmount: 0.16 }, true))
assert.throws(() => assertTicketDeletionReceipt({ ...done, refundAmount: 0.16, refundPending: true }, true), /UNCONFIRMED/, 'ticket refunds must be credited to the wallet, never queued externally')
assert.doesNotThrow(() => assertTicketDeletionReceipt({ ...done, success: false, pending: true }, true))
for (const receipt of [null, {}, { refundAmount: 0 }, { ...done, success: false }, { ...done, pending: true },
  { ...done, refundAmount: NaN }, { ...done, refundAmount: -1 }, { ...done, refundAmount: 0.001 },
  { ...done, success: false, pending: true, refundAmount: 0.16 }]) {
  assert.throws(() => assertTicketDeletionReceipt(receipt, true), /UNCONFIRMED/)
}
assert.throws(() => assertTicketDeletionReceipt({ ...done, refundAmount: 1 }, false), /UNCONFIRMED/)

const ledgerTime = new Date(), paidBill = { id: 1, instanceId: 1, userId: 1, type: 'newPurchase', amount: new Prisma.Decimal('0.16'),
  balanceLogId: null, createdAt: ledgerTime, purchaseBatchId: 'order' }
const refundBill = { ...paidBill, id: 2, type: 'refund', amount: new Prisma.Decimal('-0.16'), purchaseBatchId: null }
const externalReceipt = { status: 'refunded', createdAt: ledgerTime, handledAt: ledgerTime, resolution: 'verified', principalCents: 16,
  amountCents: 16, instanceId: 1, orderId: 'order', paymentId: 'payment', receiptId: 'receipt',
  order: { userId: 1, paidAt: ledgerTime, paymentId: 'payment', totalCents: 16 },
  payment: { orderId: 'order', providerId: 1, payableCents: 16, feeCents: 0 },
  receipt: { paymentId: 'payment', providerId: 1, amountCents: 16 } }
const externalDb = { checkoutRefund: { findMany: async () => [externalReceipt],
  aggregate: async () => ({ _sum: { amountCents: 16, principalCents: 16 } }) } } as unknown as Prisma.TransactionClient
const recoveredGuest = { id: 1, userId: 1, hostId: 1, incusId: 'original', status: 'deleted', version: 1,
  deletionIntent: { version: 2, adminRefundType: 'daily', status: 'done', revision: '11111111-1111-4111-8111-111111111111',
    actor: { id: 1 }, mode: 'admin', ownerId: 1, hostId: 1, name: 'original', instanceVersion: 1, hostIdentity: 'original-host',
    requestedAt: new Date(ledgerTime.getTime() - 1000).toISOString(), refund: true, refundAmount: 0.16, refundPending: false,
    refundBillingRecordId: 2, attempts: 1, sites: [] } }
const [externalDaily] = await recoveredLifecycleLedger(externalDb, [recoveredGuest], [paidBill, refundBill])
assert.equal(externalDaily.recoverySettlementCents, undefined, 'even a verified external refund cannot prove a daily wallet refund')
const [legacyExternal] = await recoveredLifecycleLedger(externalDb,
  [{ ...recoveredGuest, deletionIntent: { ...recoveredGuest.deletionIntent, version: 1, adminRefundType: 'remaining' } }], [paidBill, refundBill])
assert.equal(legacyExternal.recoverySettlementCents, 16, 'existing verified original-source refunds keep their recovery proof')

const source = (path: string) => readFileSync(new URL(path, import.meta.url), 'utf8')
const route = source('../src/routes/admin-billing.ts'), worker = source('../src/services/instance-deletion.ts')
assert.ok(route.includes('await app.register(adminTicketRefundRoutes)') && route.includes('instance.version !== expectedVersion'))
assert.ok(source('../src/routes/admin-ticket-refund.ts').includes('onRequest: [app.authenticate, app.requireAdmin]'))
assert.ok(worker.includes("state.adminRefundType === 'daily' ? (await getTicketInstanceRefundQuote(instance, tx, new Date(state.requestedAt))).refundAmount"),
  'durable retry must retain the remaining time at the accepted deletion request')
assert.ok(worker.includes("state.adminRefundType === 'daily' ? await creditTicketInstanceRefund(tx, instance, refundAmount)"))
assert.ok(worker.includes("version: options.adminRefundType === 'daily' ? 2 : 1"), 'new policy intents must be refused by old v1 workers')
assert.doesNotMatch(source('../src/services/ticket-instance-refund.ts'), /refundInstancePayment|requestCheckoutRefund/, 'ticket wallet settlement cannot create an external refund')
const deleteOffset = worker.indexOf('await deleteInstance(incus, state.name)')
const quoteOffset = worker.indexOf('getTicketInstanceRefundQuote(instance, tx, new Date(state.requestedAt))')
assert.ok(deleteOffset >= 0 && quoteOffset > deleteOffset, 'remote deletion must remain before daily refund settlement')
const card = source('../../client/src/components/tickets/TicketInstanceOwnerCard.vue')
assert.ok(card.includes('const TicketInstanceDeleteModal = isAdminEntry') && card.includes('@settled="onDeleteSettled"'))
const tickets = source('../../client/src/views/TicketsView.vue')
assert.ok(card.includes("emit('deleted', props.instanceSummary.id)") && tickets.includes('@deleted="onInstanceDeleted"') &&
  tickets.includes('selectedTicket.value?.instance?.id !== instanceId'), 'confirmed deletion must refresh the matching ticket balance with the original session/navigation guards')
assert.ok(!card.includes("mergedInstance.packagePlanId ? t('admin.billing.deleteRefund')"))
const modal = source('../../client/src/components/tickets/TicketInstanceDeleteModal.vue')
assert.ok(modal.includes("request.id, 'daily'") && modal.includes('assertTicketDeletionReceipt(result, withRefund)') && modal.includes('session.current()'))
console.log('Ticket refund guards passed: exact 30-day proration, truncated cents, setup/paid/refund caps, receipts and administrator-only wiring')
