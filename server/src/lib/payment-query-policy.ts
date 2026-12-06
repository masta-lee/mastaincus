// Capability is about the implemented, verified protocol, never proof of payment.
// UPAY's public status page is not signed amount/order evidence; EPay V2 has no
// verified active-query implementation here. Do not infer paid/unpaid from either.
export const ACTIVE_QUERY_UNAVAILABLE = 'PAYMENT_ACTIVE_QUERY_UNAVAILABLE'
export function callbackOnlyPaymentQuery(type: string, config: Record<string, unknown>): boolean {
  return type === 'upaypro' || type === 'yipay' && config.version !== 'v1' &&
    !(typeof config.key === 'string' && config.key.length > 0 && !config.platform_public_key)
}
export function callbackQueryNote(type: string, config: Record<string, unknown>) {
  return callbackOnlyPaymentQuery(type, config) ? {
    version: 1, mode: 'callback_only', reason: ACTIVE_QUERY_UNAVAILABLE,
    nextAction: 'verify_original_receipt_and_resend_signed_callback'
  } : undefined
}
export function callbackQueryNoteView(details: unknown): 'callback_only' | 'automatic' {
  if (!details || typeof details !== 'object' || Array.isArray(details)) return 'automatic'
  const note = (details as Record<string, unknown>).verification
  return note && typeof note === 'object' && !Array.isArray(note) &&
    (note as Record<string, unknown>).version === 1 && (note as Record<string, unknown>).mode === 'callback_only' ? 'callback_only' : 'automatic'
}
