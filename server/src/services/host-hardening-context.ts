import type { Prisma } from '@prisma/client'
import { hardeningPublicView } from '../lib/hardening-view.js'
import { hardeningReceiptMatches, hardeningStockSelect } from '../lib/hardening-identity.js'
import { hostLiveStatus } from '../lib/host-live-status.js'
import { dedicatedHostReadyWhere, HOST_OCCUPIED_INSTANCE_WHERE, hostUnfinishedCreationWhere } from '../lib/host-resource-usage.js'
import { poolCapacityReady, poolCapacitySelect, poolKeyOf, unfinishedPoolHostIds, unfinishedPoolTaskSelect, unsellableReason } from '../lib/pool-stock.js'
import { acceptHeartbeatDiagnostics } from '../lib/agent-heartbeat-diagnostics.js'
import { HOST_INSTRUCTION_LOG_ACTIONS, HOST_INSTRUCTION_LOG_MODULE, hostInstructionLogPrefix, hostInstructionPublicView } from '../lib/host-maintenance-instruction-diagnostics.js'

/** The administrative detail uses the same stock predicates as inventory and
 * checkout. Communication, stock and hardening are independent read facts. */
export async function hostHardeningContext(tx: Prisma.TransactionClient, id: number) {
  const host = await tx.host.findUnique({ where: { id }, select: { ...hardeningStockSelect, ...poolCapacitySelect,
    status: true, singleTenant: true, poolFaulted: true, publicIpSyncBlocked: true, machineGroupId: true, regionGroupId: true,
    resourcePreset: true, customerDiskGiB: true, _count: { select: { instances: { where: HOST_OCCUPIED_INSTANCE_WHERE } } },
    agent: { select: { enabled: true, lastSeenAt: true, lastReport: true } } } })
  if (!host) return null
  const now = new Date(), key = poolKeyOf(host)
  const [ready, price, reservations, moves, unfinished, instruction, instructionHistory] = await Promise.all([
    tx.host.findFirst({ where: { AND: [{ id }, dedicatedHostReadyWhere(now)] }, select: hardeningStockSelect }),
    key.resourcePreset && key.regionGroupId !== null && key.diskGiB !== null ? tx.hostPoolPrice.findFirst({ where: { active: true,
      machineGroupId: key.machineGroupId, resourcePreset: key.resourcePreset, regionGroupId: key.regionGroupId, diskGiB: key.diskGiB }, select: { id: true } }) : null,
    tx.checkoutReservation.count({ where: { hostId: id } }),
    tx.instanceTask.count({ where: { targetHostId: id, taskType: { in: ['change_host','replace_host'] }, status: { in: ['PENDING','PROCESSING'] } } }),
    tx.instanceTask.findMany({ where: hostUnfinishedCreationWhere(id), select: unfinishedPoolTaskSelect }),
    tx.hostMaintenanceInstructionTask.findUnique({ where: { hostId: id }, select: { status: true, attempts: true, requestedAt: true, startedAt: true, nextAttemptAt: true, error: true } }),
    tx.log.findMany({ where: { module: HOST_INSTRUCTION_LOG_MODULE, action: { in: HOST_INSTRUCTION_LOG_ACTIONS },
      content: { startsWith: hostInstructionLogPrefix(id) }, createdAt: { gte: new Date(now.getTime() - 90 * 86400_000) } },
      orderBy: { createdAt: 'desc' }, take: 6, select: { action: true, content: true, createdAt: true } })
  ])
  const reason = unsellableReason({ occupied: host._count.instances > 0, reserved: Boolean(reservations || moves || unfinishedPoolHostIds(unfinished).includes(id)),
    quarantined: host.poolFaulted, ipPending: host.publicIpSyncBlocked, resourcePreset: host.resourcePreset, customerDiskGiB: host.customerDiskGiB,
    singleTenant: host.singleTenant, ready: Boolean(ready && hardeningReceiptMatches(ready)), capacityReady: poolCapacityReady(host), hasPrice: Boolean(price) })
  const observedAt = now.toISOString(), report = host.agent?.lastReport as Record<string, unknown> | null
  const diagnostics = report && typeof report.signedAt === 'number' && host.agent?.lastSeenAt ?
    acceptHeartbeatDiagnostics(report.heartbeatDiagnostics, report.signedAt, host.agent.lastSeenAt.getTime()) : null
  return { hostId: id, ...hardeningPublicView(host.securityHardening),
    heartbeat: { lastSeenAt: host.agent?.lastSeenAt?.toISOString() || null, status: hostLiveStatus(host.status, host.agent, now.getTime()), observedAt },
    readiness: { stock: reason === 'assigned' ? 'assigned' as const : reason === null ? 'available' as const : 'unavailable' as const, observedAt },
    heartbeatDiagnostics: diagnostics, instructionQueue: hostInstructionPublicView(instruction, instructionHistory, id, observedAt) }
}
