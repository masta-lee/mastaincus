/** The ticket refund policy uses 30 days and truncates only the final cents. */
type Money = string | number | { toString(): string }
export interface TicketRefundInput {
  billingPrice: Money | null
  billingCycle: number | null
  expiresAt: Date | null
  packagePlanId: number | null
}
export interface TicketRefundBill {
  type: string
  amount: Money
  remark: string | null
}
export interface TicketRefundQuote {
  monthlyPrice: number
  remainingDays: number
  maxRefundable: number
  refundAmount: number
}
const DAY_MS = 86_400_000
function cents(value: Money): bigint {
  const match = /^(-?)(\d+)(?:\.(\d{1,2}))?$/.exec(String(value))
  if (!match) throw new Error('TICKET_REFUND_BILLING_INVALID')
  const amount = BigInt(match[2]) * 100n + BigInt((match[3] || '').padEnd(2, '0'))
  return match[1] ? -amount : amount
}
const positive = (value: bigint) => value > 0n ? value : 0n
function yuan(value: bigint): number {
  const amount = Number(value)
  if (!Number.isSafeInteger(amount)) throw new Error('TICKET_REFUND_BILLING_INVALID')
  return amount / 100
}

export function calculateTicketRefund(input: TicketRefundInput, bills: TicketRefundBill[], now = new Date()): TicketRefundQuote {
  const empty = { monthlyPrice: 0, remainingDays: 0, maxRefundable: 0, refundAmount: 0 }
  if (!input.packagePlanId || input.billingPrice === null || !input.expiresAt) return empty
  const cycle = input.billingCycle || 1
  const priceCents = cents(input.billingPrice)
  const duration = input.expiresAt.getTime() - now.getTime()
  if (!Number.isSafeInteger(cycle) || cycle < 1 || cycle > 24 || priceCents < 0n || !Number.isSafeInteger(duration)) {
    throw new Error('TICKET_REFUND_BILLING_INVALID')
  }
  let paidServiceCents = 0n, refundedCents = 0n
  for (const bill of bills) {
    const amount = cents(bill.amount)
    if (bill.type === 'refund') {
      refundedCents += amount < 0n ? -amount : amount
    } else if (['newPurchase', 'renew', 'upgrade'].includes(bill.type) && amount > 0n) {
      let setupFee = 0n
      // Pool purchases persist the original fee in the bill, even if catalog
      // prices change later. Never infer this fee from today's product price.
      if (bill.type === 'newPurchase' && bill.remark?.includes('含初装费')) {
        const fee = /含初装费\s*[¥￥]\s*(\d+(?:\.\d{1,2})?)(?=[^\d.]|$)/.exec(bill.remark)
        if (!fee) throw new Error('TICKET_REFUND_BILLING_INVALID')
        setupFee = cents(fee[1])
      }
      paidServiceCents += positive(amount - setupFee)
    }
  }
  const maxRefundableCents = positive(paidServiceCents - refundedCents)
  const remainingMs = Math.max(0, duration)
  // Integer division is exact: neither fractional days nor intermediate prices
  // are rounded, and a cent boundary cannot lose a cent to floating-point error.
  const calculatedCents = priceCents * BigInt(remainingMs) / (BigInt(cycle) * 30n * BigInt(DAY_MS))
  return { monthlyPrice: yuan(priceCents) / cycle, remainingDays: remainingMs / DAY_MS,
    maxRefundable: yuan(maxRefundableCents),
    refundAmount: yuan(calculatedCents < maxRefundableCents ? calculatedCents : maxRefundableCents) }
}
