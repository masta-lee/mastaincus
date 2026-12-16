import { Prisma } from '@prisma/client'
import { prisma } from '../db/prisma.js'
import { guestProtectionReady } from '../lib/guest-network-protection.js'
import { hostProvisioningToolsReady } from '../lib/host-provisioning-tools.js'
import { hardeningIdentityHash } from '../lib/hardening-identity.js'
import { hardeningContention, SECURITY_HARDENING_ENABLED_KEY } from '../lib/security-hardening.js'
import { hostUnfinishedCreationWhere } from '../lib/host-resource-usage.js'
import { readHostMaintenanceIntent } from '../lib/host-maintenance-plan.js'
import { recoveryHeld } from './platform-backup-core.js'

// Older keyscan could leave a raw identity-change code after a partial reply.
// Give only that legacy code the existing pinned, read-only recovery path; a
// current confirmed mismatch is HARDENING_IDENTITY_CHANGED and stays blocked.
const recoverable = ['ONBOARDING_STEP_FAILED', 'GATEWAY_DNS_HOST_IDENTITY_CHANGED', 'HARDENING_BUSY', 'GATEWAY_RECOVERY_BUSY',
  'GATEWAY_DNS_HOST_UNREACHABLE', 'GATEWAY_RECOVERY_HOST_UNREACHABLE', 'GATEWAY_DNS_HOST_IDENTITY_UNCONFIRMED',
  'SSH_CONNECT_FAILED', 'SSH_DISCONNECTED', 'SSH_COMMAND_TIMEOUT']
const occupied: Prisma.InstanceWhereInput = { OR: [{ status: { not: 'deleted' } }, { provisioningCleanupPending: true }, { deletionBillingPending: true }] }
let cursor: { id: string; updatedAt: Date } | undefined

/** Recover only an already installed, empty enrollment under its original
 * identity. No installer, peer, credential or stock state is rewritten. The
 * next worker first inspects the original Incus/SSH target read-only. */
export async function recoverFailedHostOnboarding(): Promise<number> {
  if (recoveryHeld()) return 0
  // Walk every page before wrapping. An older ineligible page must not
  // permanently hide later tasks, even when the failed queue exceeds a cache.
  const candidates = await prisma.hostOnboardingNode.findMany({ where: { deletedAt: null, status: 'failed', step: 'hardening',
    hostId: { not: null }, errorCode: { in: recoverable }, updatedAt: { lte: new Date(Date.now() - 15000) },
    ...(cursor ? { OR: [{ updatedAt: { gt: cursor.updatedAt } }, { updatedAt: cursor.updatedAt, id: { gt: cursor.id } }] } : {}) },
    select: { id: true, hostId: true, updatedAt: true }, orderBy: [{ updatedAt: 'asc' }, { id: 'asc' }], take: 8 })
  if (!candidates.length) cursor = undefined
  let recovered = 0
  for (const candidate of candidates) {
    if (recoveryHeld()) break
    cursor = { id: candidate.id, updatedAt: candidate.updatedAt }
    try {
      recovered += await prisma.$transaction(async tx => {
        await tx.$executeRaw`SET LOCAL lock_timeout = '500ms'`
        if (!(await tx.$queryRaw<Array<{ id: number }>>`SELECT id FROM hosts WHERE id = ${candidate.hostId!} FOR NO KEY UPDATE SKIP LOCKED`).length) return 0
        if (!(await tx.$queryRaw<Array<{ id: string }>>`SELECT id FROM host_onboarding_nodes WHERE id = ${candidate.id} FOR UPDATE SKIP LOCKED`).length) return 0
        const node = await tx.hostOnboardingNode.findUnique({ where: { id: candidate.id }, include: { batch: true } })
        const host = await tx.host.findUnique({ where: { id: candidate.hostId! }, include: { agent: true, onboardingNode: { include: { batch: true } } } })
        if (recoveryHeld() || !node || node.deletedAt || node.status !== 'failed' || node.step !== 'hardening' ||
          !recoverable.includes(node.errorCode || '') || node.hostId !== candidate.hostId || !host || host.onboardingNode?.id !== node.id) return 0
        const nodeLeaseUntil = node.leaseUntil?.getTime() ?? NaN
        if (node.leaseToken && (!Number.isFinite(nodeLeaseUntil) || nodeLeaseUntil > Date.now())) return 0
        if (node.leaseUntil && (!Number.isFinite(nodeLeaseUntil) || nodeLeaseUntil > Date.now())) return 0
        await tx.$queryRaw`SELECT id FROM users WHERE id = ${node.batch.createdById} FOR SHARE`
        await tx.$queryRaw`SELECT id FROM system_configs WHERE key = ${SECURITY_HARDENING_ENABLED_KEY} FOR SHARE`
        const actor = await tx.user.findUnique({ where: { id: node.batch.createdById }, select: { status: true, role: true } })
        const policy = await tx.systemConfig.findUnique({ where: { key: SECURITY_HARDENING_ENABLED_KEY } })
        if (actor?.role !== 'admin' || actor.status !== 'active' || !['true', '1'].includes(policy?.value || '') ||
          host.status !== 'online' || !host.singleTenant || !host.isInstalled || host.installPending || host.poolFaulted || host.publicIpSyncBlocked ||
          !host.serverCertificate || !host.serverFingerprint || !node.managementIp || !node.nodePublicKey || !node.sshFingerprint ||
          host.managementSshHost !== node.managementIp || host.managementSshPort !== node.sshPort || host.managementSshUser !== 'root' ||
          !host.agent?.enabled || !host.agent.lastSeenAt || Date.now() - host.agent.lastSeenAt.getTime() >= 90000 ||
          !guestProtectionReady(host.agent) || !hostProvisioningToolsReady(host.agent)) return 0
        const state = host.securityHardening && typeof host.securityHardening === 'object' && !Array.isArray(host.securityHardening)
          ? host.securityHardening as Record<string, Prisma.JsonValue> : {}
        const leaseUntil = typeof state.leaseUntil === 'string' ? Date.parse(state.leaseUntil) : NaN
        if (state.leaseToken && (!Number.isFinite(leaseUntil) || leaseUntil > Date.now())) return 0
        if (state.leaseUntil != null && (!Number.isFinite(leaseUntil) || leaseUntil > Date.now())) return 0
        if (state.identityHash && state.identityHash !== hardeningIdentityHash(host)) return 0
        if (state.maintenance && readHostMaintenanceIntent(state.maintenance).identityHash !== hardeningIdentityHash(host)) return 0
        if (await tx.instance.count({ where: { hostId: host.id, ...occupied } }) || await tx.checkoutReservation.count({ where: { hostId: host.id } }) ||
          await tx.instanceTask.count({ where: hostUnfinishedCreationWhere(host.id) }) ||
          await tx.instanceTask.count({ where: { status: { in: ['PENDING', 'PROCESSING'] }, OR: [{ hostId: host.id }, { targetHostId: host.id }] } })) return 0
        const changed = await tx.hostOnboardingNode.updateMany({ where: { id: node.id, status: 'failed', deletedAt: null, errorCode: node.errorCode,
          hostId: host.id }, data: { status: 'queued', errorCode: 'HARDENING_READ_ONLY_RECOVERY', completedAt: null, leaseToken: null, leaseUntil: null } })
        if (changed.count) await tx.log.create({ data: { userId: node.batch.createdById, module: 'host', action: 'host.onboarding.auto_recovery', result: 'warning',
          content: `宿主 #${host.id} 原接入任务已自动续接，先只读复核原身份与安全检查。` } })
        return changed.count
      }, { maxWait: 1000, timeout: 5000 })
    } catch (error) {
      if (!hardeningContention(error)) console.warn('[Onboarding] Original failed task recovery deferred', candidate.id)
    }
  }
  return recovered
}
