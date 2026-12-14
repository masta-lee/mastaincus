import type { Instance, Prisma } from '@prisma/client'
import { prisma } from '../db/prisma.js'
import { getInstanceBillingLineageIds } from '../db/billing-records.js'
import { calculateTicketRefund } from '../lib/ticket-refund-calc.js'

/** Preview and durable deletion settlement use the same original paid bills. */
export async function getTicketInstanceRefundQuote(
  instance: Pick<Instance, 'id' | 'billingPrice' | 'billingCycle' | 'expiresAt' | 'packagePlanId'>,
  tx?: Prisma.TransactionClient,
  now = new Date()
) {
  const client = tx || prisma
  const instanceIds = await getInstanceBillingLineageIds(instance.id, client)
  const bills = await client.instanceBillingRecord.findMany({ where: { instanceId: { in: instanceIds },
    type: { in: ['newPurchase', 'renew', 'upgrade', 'refund'] } }, select: { type: true, amount: true, remark: true } })
  return calculateTicketRefund(instance, bills, now)
}

/** Caller holds the instance and recipient balance locks. Ticket daily refunds
 * always credit the wallet, including purchases paid through an external receipt. */
export async function creditTicketInstanceRefund(tx: Prisma.TransactionClient, instance: Pick<Instance,
  'id' | 'userId' | 'billingPrice' | 'billingCycle' | 'expiresAt' | 'packagePlanId'>, amount: number) {
  const limit = await getTicketInstanceRefundQuote(instance, tx)
  if (!Number.isFinite(amount) || amount <= 0 || amount > limit.maxRefundable ||
      Math.abs(amount * 100 - Math.round(amount * 100)) > 1e-7) throw new Error('TICKET_REFUND_BILLING_INVALID')
  const user = await tx.user.update({ where: { id: instance.userId }, data: { balance: { increment: amount } } })
  const ledger = await tx.balanceLog.create({ data: { userId: instance.userId, instanceId: instance.id,
    type: 'refund', amount, balanceBefore: user.balance.minus(amount), balanceAfter: user.balance,
    remark: '管理员工单删除实例退款' } })
  return { balanceLogId: ledger.id, externalCents: 0, walletAmount: amount, refundIds: [] as string[] }
}
