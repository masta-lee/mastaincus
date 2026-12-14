import type { TicketDeletionReceipt } from '@/types/ticket-instance-delete'

export function assertTicketDeletionReceipt(value: unknown, refund: boolean): asserts value is TicketDeletionReceipt {
  const result = value as TicketDeletionReceipt | null
  if (!result || typeof result.success !== 'boolean' || typeof result.pending !== 'boolean' ||
      result.success === result.pending || result.refundPending !== false ||
      !Number.isFinite(result.refundAmount) || result.refundAmount < 0 ||
      Math.abs(result.refundAmount * 100 - Math.round(result.refundAmount * 100)) > 1e-7 ||
      !refund && (result.refundAmount !== 0 || result.refundPending) ||
      result.pending && (result.refundAmount !== 0 || result.refundPending)) {
    throw new Error('TICKET_DELETE_RECEIPT_UNCONFIRMED')
  }
}
