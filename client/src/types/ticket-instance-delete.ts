export interface TicketRefundPreview {
  instanceId: number
  ownerId: number
  hostId: number
  incusId: string
  version: number
  monthlyPrice: number
  remainingDays: number
  maxRefundable: number
  refundAmount: number
}

export interface TicketDeletionReceipt {
  success: boolean
  pending: boolean
  refundPending: boolean
  refundAmount: number
}
