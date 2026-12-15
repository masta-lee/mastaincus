import { Prisma } from '@prisma/client'
import { prisma } from '../db/prisma.js'
import { recoveryHeld } from './platform-backup-core.js'
import { canConfirmHostRecovery, HOST_OFFLINE_ALERT_AFTER_MS, HOST_RECOVERY_FRESH_MS, HOST_ALERT_DETAIL_LIMIT, HOST_ALERT_SCAN_HEALTH_KEY, type HostAlertSnapshot, type HostAlertChanges } from '../lib/host-alert-policy.js'

const agentSelect = { id: true, hostId: true, enabled: true, status: true, lastSeenAt: true, adminOfflineAlertedAt: true,
  host: { select: { id: true, name: true, regionGroup: true, regionGroupEntry: { select: { name: true } },
    user: { select: { username: true, role: true } } } } } as const
const openWhere = { endedAt: null, activeAgentId: { not: null } } as const
type Agent = Prisma.HostAgentGetPayload<{ select: typeof agentSelect }>
const ownerLabel = (agent: Agent) => agent.host.user.role === 'admin' ? '官方节点' : `托管主：${agent.host.user.username}`

async function ensureIncident(tx: Prisma.TransactionClient, agent: Agent, now: Date, count: number | null) {
  let incident = await tx.hostAvailabilityIncident.findUnique({ where: { activeAgentId: agent.id } })
  if (!incident) {
    const detectedAt = agent.adminOfflineAlertedAt || now
    incident = await tx.hostAvailabilityIncident.create({ data: { activeAgentId: agent.id, hostAgentId: agent.id, hostId: agent.hostId,
      hostName: agent.host.name, ownerLabel: ownerLabel(agent), regionGroup: agent.host.regionGroupEntry?.name || agent.host.regionGroup,
      detectedAt, lastHeartbeatBefore: agent.lastSeenAt && agent.lastSeenAt.getTime() < detectedAt.getTime() ? agent.lastSeenAt : null,
      lastHeartbeatAt: agent.lastSeenAt, instanceCount: count } })
    await tx.hostAvailabilityEvent.create({ data: { incidentId: incident.id, kind: 'offline', createdAt: now } })
  }
  return incident
}

async function endIncident(tx: Prisma.TransactionClient, id: number, agentId: number, reason: 'recovered' | 'unmonitored' | 'removed', now: Date) {
  const claimed = await tx.hostAvailabilityIncident.updateMany({ where: { id, activeAgentId: agentId, endedAt: null },
    data: { activeAgentId: null, endedAt: now, endReason: reason, recoveryCandidateAt: null, recoveryHeartbeatAt: null } })
  if (claimed.count === 1) await tx.hostAvailabilityEvent.create({ data: { incidentId: id, kind: reason, createdAt: now } })
}

async function setScanHealth(now: Date, errors: number) {
  const value = JSON.stringify({ status: errors ? 'failed' : 'ok', checkedAt: now.toISOString(), error: errors ? `${errors} 台节点未能完成状态核验，原未恢复记录保留` : null })
  await prisma.systemConfig.upsert({ where: { key: HOST_ALERT_SCAN_HEALTH_KEY },
    create: { key: HOST_ALERT_SCAN_HEALTH_KEY, type: 'json', value, label: '宿主告警扫描状态' }, update: { value } })
}

export async function getHostAlertScanHealth(): Promise<{ scanStatus: 'pending' | 'ok' | 'failed'; lastScanAt: Date | null; scanError: string | null }> {
  const row = await prisma.systemConfig.findUnique({ where: { key: HOST_ALERT_SCAN_HEALTH_KEY }, select: { value: true } })
  if (!row) return { scanStatus: 'pending', lastScanAt: null, scanError: '宿主告警尚未完成首次核验，不代表所有节点正常' }
  try {
    const value = JSON.parse(row.value), date = new Date(value.checkedAt)
    if (!['ok', 'failed'].includes(value.status) || !Number.isFinite(date.getTime())) throw Error('invalid health')
    return { scanStatus: value.status, lastScanAt: date, scanError: typeof value.error === 'string' ? value.error : null }
  } catch { return { scanStatus: 'failed', lastScanAt: null, scanError: '宿主告警检查记录无法解析，不能确认当前状态' } }
}

/** One completed scan fences the event cursor before any delivery. Only the
 * original online->offline transition writes agent status; recovery is notice-only. */
export async function scanHostAvailability(now = new Date(), shouldStop: () => boolean = () => false,
  observedNow: () => Date = () => new Date()): Promise<{ initialCursor: number; completed: boolean }> {
  if (recoveryHeld() || shouldStop()) return { initialCursor: 0, completed: false }
  const initialCursor = (await prisma.hostAvailabilityEvent.aggregate({ _max: { id: true } }))._max.id || 0
  const active = await prisma.hostAvailabilityIncident.findMany({ where: openWhere, select: { id: true, activeAgentId: true } })
  const activeByAgent = new Map(active.map(item => [item.activeAgentId!, item.id]))
  let agents: Agent[]
  try {
    agents = await prisma.hostAgent.findMany({ where: { OR: [{ enabled: true, lastSeenAt: { not: null } }, { id: { in: [...activeByAgent.keys()] } }] }, select: agentSelect })
  } catch { await setScanHealth(now, Math.max(1, active.length)); return { initialCursor, completed: !shouldStop() } }
  const byId = new Map(agents.map(agent => [agent.id, agent]))
  const hostIds = agents.map(agent => agent.hostId)
  let counts: Map<number, number> | null = null
  try {
    const rows = await prisma.instance.groupBy({ by: ['hostId'], where: { hostId: { in: hostIds }, status: { not: 'deleted' } }, _count: { _all: true } })
    counts = new Map(rows.map(row => [row.hostId, row._count._all]))
  } catch { /* Unknown impact must not become a misleading zero. */ }
  let errors = 0
  for (const item of active) {
    if (shouldStop()) return { initialCursor, completed: false }
    if (!byId.has(item.activeAgentId!)) {
      try { await prisma.$transaction(tx => endIncident(tx, item.id, item.activeAgentId!, 'removed', now)) } catch { errors++ }
    }
  }
  const staleBefore = new Date(now.getTime() - HOST_OFFLINE_ALERT_AFTER_MS)
  const relevant = agents.filter(agent => activeByAgent.has(agent.id) || agent.adminOfflineAlertedAt ||
    agent.enabled && ['online', 'offline'].includes(agent.status) && agent.lastSeenAt && agent.lastSeenAt < staleBefore)
  // Bounded DB parallelism, no remote host work. Wait for all committed events
  // before publishing their sequence cursor (including a stopped scan).
  for (let offset = 0; offset < relevant.length; offset += 4) {
    if (shouldStop()) return { initialCursor, completed: false }
    await Promise.all(relevant.slice(offset, offset + 4).map(async snapshot => {
      try {
        await prisma.$transaction(async tx => {
          const agent = await tx.hostAgent.findUnique({ where: { id: snapshot.id }, select: agentSelect })
          // Heartbeats committed during this scan can be newer than its start.
          // Judge the sample against the time it was actually read, while still
          // rejecting heartbeats ahead of the controller's current clock.
          const checkedAt = observedNow()
          const freshAfter = new Date(checkedAt.getTime() - HOST_RECOVERY_FRESH_MS)
          if (!agent || agent.hostId !== snapshot.hostId) {
            const id = activeByAgent.get(snapshot.id); if (id) await endIncident(tx, id, snapshot.id, 'removed', now)
            return
          }
          let incident = await tx.hostAvailabilityIncident.findUnique({ where: { activeAgentId: agent.id } })
          if (!agent.enabled) {
            if (incident) await endIncident(tx, incident.id, agent.id, 'unmonitored', now)
            await tx.hostAgent.updateMany({ where: { id: agent.id, enabled: false, adminOfflineAlertedAt: { not: null } }, data: { adminOfflineAlertedAt: null } })
            return
          }
          const stale = !!agent.lastSeenAt && agent.lastSeenAt < staleBefore && ['online', 'offline'].includes(agent.status)
          const instanceCount = counts ? counts.get(agent.hostId) || 0 : null
          if (stale && agent.status === 'online') {
            const claimed = await tx.hostAgent.updateMany({ where: { id: agent.id, enabled: true, status: 'online', lastSeenAt: { lt: staleBefore } },
              data: { status: 'offline', adminOfflineAlertedAt: agent.adminOfflineAlertedAt || now } })
            if (claimed.count !== 1) return
            agent.adminOfflineAlertedAt ||= now
          }
          if (!incident && (stale || agent.adminOfflineAlertedAt)) incident = await ensureIncident(tx, agent, now, instanceCount)
          if (!incident) return
          const metadata = { hostName: agent.host.name, ownerLabel: ownerLabel(agent), regionGroup: agent.host.regionGroupEntry?.name || agent.host.regionGroup,
            lastHeartbeatAt: agent.lastSeenAt, instanceCount }
          const fresh = !!agent.lastSeenAt && agent.lastSeenAt >= freshAfter && agent.lastSeenAt <= checkedAt
          if (!fresh) {
            await tx.hostAvailabilityIncident.update({ where: { id: incident.id }, data: { ...metadata, recoveryCandidateAt: null, recoveryHeartbeatAt: null } })
            return
          }
          if (canConfirmHostRecovery(incident.recoveryHeartbeatAt, agent.lastSeenAt, checkedAt)) {
            // Recheck the exact fresh sample; a concurrent heartbeat/status change
            // cannot close a different or stale observation.
            const claimed = await tx.hostAgent.updateMany({ where: { id: agent.id, enabled: true, lastSeenAt: agent.lastSeenAt }, data: { adminOfflineAlertedAt: null } })
            if (claimed.count === 1) {
              await tx.hostAvailabilityIncident.update({ where: { id: incident.id }, data: metadata })
              await endIncident(tx, incident.id, agent.id, 'recovered', checkedAt)
              return
            }
          }
          const consecutive = incident.recoveryHeartbeatAt && agent.lastSeenAt!.getTime() - incident.recoveryHeartbeatAt.getTime() <= HOST_RECOVERY_FRESH_MS
          await tx.hostAvailabilityIncident.update({ where: { id: incident.id }, data: { ...metadata,
            recoveryCandidateAt: consecutive ? incident.recoveryCandidateAt || agent.lastSeenAt : agent.lastSeenAt,
            recoveryHeartbeatAt: agent.lastSeenAt } })
        }, { maxWait: 5000, timeout: 10000 })
      } catch { errors++ }
    }))
  }
  if (shouldStop()) return { initialCursor, completed: false }
  await setScanHealth(now, errors)
  return { initialCursor, completed: true }
}

export async function getHostAlertSnapshot(): Promise<HostAlertSnapshot> {
  const [unresolved, recovering, impact, oldest, items, health] = await Promise.all([
    prisma.hostAvailabilityIncident.count({ where: openWhere }),
    prisma.hostAvailabilityIncident.count({ where: { ...openWhere, recoveryCandidateAt: { not: null } } }),
    prisma.hostAvailabilityIncident.aggregate({ where: openWhere, _sum: { instanceCount: true }, _count: { instanceCount: true, _all: true } }),
    prisma.hostAvailabilityIncident.aggregate({ where: openWhere, _min: { detectedAt: true } }),
    prisma.hostAvailabilityIncident.findMany({ where: openWhere, orderBy: [{ detectedAt: 'asc' }, { id: 'asc' }], take: HOST_ALERT_DETAIL_LIMIT }),
    getHostAlertScanHealth()
  ])
  const affectedInstances = impact._count.instanceCount === impact._count._all && health.scanStatus === 'ok' ? impact._sum.instanceCount || 0 : null
  return { unresolved, recovering, affectedInstances, oldestDetectedAt: oldest._min.detectedAt, items, ...health }
}

export async function getHostAlertChanges(afterId: number, throughId: number): Promise<HostAlertChanges> {
  const changed = { events: { some: { id: { gt: afterId, lte: throughId } } } }
  const [offline, recovered, retired, rows] = await Promise.all([
    prisma.hostAvailabilityIncident.count({ where: { ...changed, ...openWhere, recoveryCandidateAt: null } }),
    prisma.hostAvailabilityIncident.count({ where: { ...changed, endReason: 'recovered' } }),
    prisma.hostAvailabilityIncident.count({ where: { ...changed, endReason: { in: ['removed', 'unmonitored'] } } }),
    prisma.hostAvailabilityIncident.findMany({ where: { ...changed, endReason: 'recovered' }, orderBy: [{ endedAt: 'desc' }, { id: 'desc' }], take: HOST_ALERT_DETAIL_LIMIT, select: { hostName: true } })
  ])
  return { offline, recovered, retired, recoveredNames: rows.map(row => row.hostName) }
}

export async function getHostAvailabilityAlerts(query: { page?: number; filter?: 'open' | 'history' | 'delivery'; search?: string }) {
  const page = Math.min(100000, Math.max(1, Number.isSafeInteger(query.page) ? query.page! : 1)), pageSize = 20
  const filter = query.filter || 'open', search = query.search?.trim().slice(0, 100)
  const [snapshot, deliveryFailures] = await Promise.all([getHostAlertSnapshot(), prisma.hostAlertTargetState.count({ where: { OR: [{ noticeError: { not: null } }, { boardError: { not: null } }] } })])
  const summary = { unresolved: snapshot.unresolved, recovering: snapshot.recovering, affectedInstances: snapshot.affectedInstances, deliveryFailures,
    oldestDetectedAt: snapshot.oldestDetectedAt?.toISOString() || null, scanStatus: snapshot.scanStatus, lastScanAt: snapshot.lastScanAt?.toISOString() || null, scanError: snapshot.scanError }
  if (filter === 'delivery') {
    const where = { OR: [{ noticeError: { not: null } }, { boardError: { not: null } }], ...(search ? { channelName: { contains: search, mode: 'insensitive' as const } } : {}) }
    const [total, rows] = await Promise.all([prisma.hostAlertTargetState.count({ where }), prisma.hostAlertTargetState.findMany({ where, orderBy: { updatedAt: 'desc' }, skip: (page - 1) * pageSize, take: pageSize })])
    return { summary, incidents: [], deliveries: rows.map(row => ({ targetKey: row.targetKey, channelId: row.channelId, channelName: row.channelName, active: row.active,
      pending: row.pendingInitial || !!row.noticeError || !!row.boardError, noticeAttempts: row.noticeAttempts,
      noticeNextAttemptAt: row.noticeNextAttemptAt?.toISOString() || null, lastError: row.noticeError,
      boardAttempts: row.boardAttempts, boardNextAttemptAt: row.boardNextAttemptAt?.toISOString() || null, boardError: row.boardError, lastSentAt: row.lastNoticeAt?.toISOString() || null })), total, page, pageSize }
  }
  const where = { ...(filter === 'open' ? openWhere : {}), ...(search ? { OR: [{ hostName: { contains: search, mode: 'insensitive' as const } }, { regionGroup: { contains: search, mode: 'insensitive' as const } }, { ownerLabel: { contains: search, mode: 'insensitive' as const } }] } : {}) }
  const [total, rows] = await Promise.all([prisma.hostAvailabilityIncident.count({ where }), prisma.hostAvailabilityIncident.findMany({ where,
    orderBy: filter === 'open' ? [{ detectedAt: 'asc' as const }, { id: 'asc' as const }] : [{ detectedAt: 'desc' as const }, { id: 'desc' as const }], skip: (page - 1) * pageSize, take: pageSize })])
  const hosts = new Set((await prisma.host.findMany({ where: { id: { in: rows.map(row => row.hostId) } }, select: { id: true } })).map(host => host.id))
  return { summary, deliveries: [], incidents: rows.map(row => ({ id: row.id, hostId: row.hostId, hostName: row.hostName, hostPresent: hosts.has(row.hostId),
    ownerLabel: row.ownerLabel, regionGroup: row.regionGroup, status: row.endReason || (row.recoveryCandidateAt ? 'recovering' : 'offline'),
    detectedAt: row.detectedAt.toISOString(), lastHeartbeatAt: row.lastHeartbeatAt?.toISOString() || null, recoveryCandidateAt: row.recoveryCandidateAt?.toISOString() || null,
    endedAt: row.endedAt?.toISOString() || null, endReason: row.endReason, instanceCount: row.instanceCount })), total, page, pageSize }
}
