import { isIP } from 'node:net'
import type { FastifyRequest } from 'fastify'
import { createLog } from '../db/logs.js'
import { resolveRechargeProviderConfigSnapshot } from './recharge-provider-snapshot.js'

export type RechargeSnapshotAudit = {
  request: FastifyRequest
  providerId: number
  recordId: number | null
  operation: 'repay' | 'verify' | 'callback' | 'admin_sync'
}

export async function resolveAuditedRechargeProviderConfig(
  providerType: string, currentConfig: Record<string, unknown>, snapshotValue: unknown,
  audit: RechargeSnapshotAudit
): Promise<{ config: Record<string, unknown>; source: 'snapshot' | 'provider' }> {
  try { return resolveRechargeProviderConfigSnapshot(providerType, currentConfig, snapshotValue) }
  catch (error) {
    if (error instanceof Error && error.message === 'RECHARGE_PROVIDER_SNAPSHOT_INVALID') {
      const { request, providerId, recordId, operation } = audit
      const requestId = /^[a-zA-Z0-9-]{1,80}$/.test(String(request.id)) ? String(request.id) : 'unavailable'
      const ip = isIP(request.ip) ? request.ip : 'unavailable'
      await createLog(request.user?.id ?? null, 'security', 'recharge.provider_snapshot_rejected',
        `Recharge provider snapshot rejected [operation: ${operation}] [provider: #${providerId}] [record: ${recordId ?? 'none'}] [request: ${requestId}] [IP: ${ip}]`, 'failed')
    }
    // Existing invalid snapshots never fall back to current merchant credentials.
    throw error
  }
}
