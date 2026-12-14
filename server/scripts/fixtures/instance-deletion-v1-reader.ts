import type { DeletionIntent } from '../../src/services/instance-deletion.js'

// Frozen executable reader from official v1.8.20 (771fbbca85f76ebe1ad390aee1e419ad2f1a2ee4).
// Its version gate must keep a rolled-back worker from applying its old refund policy.
export function readLegacyDeletionIntent(value: unknown): DeletionIntent | null {
  const state = value as DeletionIntent | null
  return state?.version === 1 && typeof state.revision === 'string' && Number.isSafeInteger(state.actor?.id) &&
    ['admin', 'host', 'owner', 'user_destroy'].includes(state.mode) && typeof state.name === 'string' &&
    typeof state.hostIdentity === 'string' && Array.isArray(state.sites) && Number.isSafeInteger(state.attempts) && state.attempts >= 0 &&
    Number.isSafeInteger(state.instanceVersion) && Number.isSafeInteger(state.ownerId) && Number.isSafeInteger(state.hostId) &&
    Number.isFinite(Date.parse(state.requestedAt)) && ['pending', 'retry', 'blocked', 'done'].includes(state.status) ? state : null
}
