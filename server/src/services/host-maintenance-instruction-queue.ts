import { createHash, randomUUID } from 'node:crypto'
import { Prisma, type Host, type HostMaintenanceInstructionTask } from '@prisma/client'
import { prisma } from '../db/prisma.js'
import { incusCompatibilityPermit } from './incus-compatibility.js'
import { readHostServiceObservation } from './host-service-security.js'
import { transferHostIdentity } from '../lib/transfer-host-identity.js'
import { lockCurrentHostAgent, type HostAgentRecord } from '../lib/host-agent-credentials.js'
import { hostRebootMaintenanceBlocked } from '../lib/host-maintenance-gate.js'
import { recoveryHeld } from './platform-backup-core.js'
import { WorkerActivity } from '../workers/worker-activity.js'
import { refreshHostMaintenanceCoordination, currentHostMaintenanceCoordination } from './host-maintenance-coordination.js'
import { registeredGuestIdentity } from '../lib/registered-guest-identity.js'

const object = (v: unknown): Record<string, unknown> => v && typeof v === 'object' && !Array.isArray(v) ? v as Record<string, unknown> : {}
const digest = (v: unknown) => createHash('sha256').update(JSON.stringify(v)).digest('hex')
const maintenanceCapabilities = ['incus-sysinfo-compat-v1', 'maintenance-coordination-v2', 'host-service-security-v1']
// A stored permission belongs to the current protocol capabilities as well as
// the credential. A capability removed by a newer report revokes old delivery.
const credential = (a: HostAgentRecord) => digest([a.id, a.agentId, a.secretHash, a.secretEncrypted,
  maintenanceCapabilities.filter(capability => Array.isArray(a.capabilities) && a.capabilities.includes(capability))])
const leaseMs = 60_000, concurrency = 3
const activity = new WorkerActivity()
let controller: AbortController | undefined

/** Timestamps and metrics refresh the report, never the identity of actual work. */
export function hostMaintenanceReportKey(report: unknown): string {
  const p = object(object(report).hostProvisioningStatus), s = object(p.serviceSecurity)
  return digest([p.incusCompat, p.compatRequest || '', p.compatHash || '', s.version, s.state,
    s.observationHash || '', s.appliedObservationHash || '', Array.isArray(s.pending) ? [...s.pending].sort() : null])
}

export function hostMaintenanceWorkNeeded(agent: HostAgentRecord, host: Host, now = Date.now()): boolean {
  if (!host.singleTenant || host.status !== 'online' || host.installPending || host.poolFaulted || hostRebootMaintenanceBlocked(host.securityHardening) ||
      !Array.isArray(agent.capabilities) || !agent.capabilities.includes('incus-sysinfo-compat-v1')) return false
  const p = object(object(agent.lastReport).hostProvisioningStatus), fence = object(object(host.securityHardening).incusCompat)
  if (!['needed', 'pending', 'verified'].includes(String(p.incusCompat)) || typeof p.compatHash !== 'string' || !/^[a-f0-9]{64}$/.test(p.compatHash)) return false
  const service = readHostServiceObservation(p.serviceSecurity, now)
  if (fence.purpose === 'host-service-security') return Boolean(service)
  if (service?.state === 'activation-required' && service.pending.length && p.incusCompat === 'verified' && agent.capabilities.includes('host-service-security-v1')) return true
  return p.incusCompat !== 'verified' || fence.phase === 'prepared'
}

export async function enqueueHostMaintenanceInstruction(agent: HostAgentRecord): Promise<void> {
  if (recoveryHeld()) return
  // The common healthy case requires one read and no transaction/queue write.
  const host = await prisma.host.findUnique({ where: { id: agent.hostId } })
  if (!host) return
  const needed = hostMaintenanceWorkNeeded(agent, host), key = hostMaintenanceReportKey(agent.lastReport)
  if (!needed && !await prisma.hostMaintenanceInstructionTask.findUnique({ where: { hostId: host.id }, select: { hostId: true } })) return
  await prisma.$transaction(async tx => {
    await tx.$executeRaw`SET LOCAL lock_timeout='250ms'`
    await lockCurrentHostAgent(tx, agent)
    const current = await tx.hostAgent.findUniqueOrThrow({ where: { id: agent.id } })
    const target = await tx.host.findUniqueOrThrow({ where: { id: host.id } })
    if (hostMaintenanceReportKey(current.lastReport) !== key || recoveryHeld()) return
    if (!hostMaintenanceWorkNeeded(current, target)) {
      await tx.hostMaintenanceInstructionTask.deleteMany({ where: { hostId: host.id } })
      return
    }
    const saved = await tx.hostMaintenanceInstructionTask.findUnique({ where: { hostId: host.id } })
    const fingerprint = credential(current), identity = transferHostIdentity(target), now = new Date()
    const report = { hostProvisioningStatus: object(current.lastReport).hostProvisioningStatus || null }
    if (saved && saved.workHash === key && saved.credentialHash === fingerprint && saved.hostIdentity === identity) {
      // Preserve queue position, current lease, failures and valid instruction.
      const retry = saved.status === 'completed' && saved.nextAttemptAt <= now &&
        (!saved.expiresAt || saved.expiresAt.getTime() <= now.getTime() + 5000)
      await tx.hostMaintenanceInstructionTask.update({ where: { hostId: host.id }, data: {
        report: report as Prisma.InputJsonValue, ...(retry ? { status: 'pending' } : {})
      } })
      return
    }
    const data = { agentRecordId: current.id, credentialHash: fingerprint, hostIdentity: identity, workHash: key,
      report: report as Prisma.InputJsonValue, status: 'pending', requestedAt: now, nextAttemptAt: now,
      startedAt: null, leaseToken: null, leaseUntil: null, attempts: 0, error: null, instruction: Prisma.DbNull, expiresAt: null }
    await tx.hostMaintenanceInstructionTask.upsert({ where: { hostId: host.id }, create: { hostId: host.id, ...data },
      update: { ...data, generation: { increment: 1 } } })
  }, { maxWait: 250, timeout: 1500 })
}

function currentAgent(agent: HostAgentRecord, task: HostMaintenanceInstructionTask, now = Date.now()): boolean {
  return agent.enabled && agent.status !== 'disabled' && agent.id === task.agentRecordId && credential(agent) === task.credentialHash &&
    Boolean(agent.lastSeenAt && agent.lastSeenAt.getTime() <= now + 5000 && now - agent.lastSeenAt.getTime() <= 90_000) &&
    hostMaintenanceReportKey(agent.lastReport) === task.workHash
}

async function noTaskConflicts(tx: Prisma.TransactionClient, hostId: number): Promise<boolean> {
  return !await tx.instanceTask.count({ where: { status: { in: ['PENDING', 'PROCESSING'] },
    OR: [{ hostId }, { targetHostId: hostId }, { replacementState: { path: ['sourceHostId'], equals: hostId } }] } }) &&
    !await tx.restoreTask.count({ where: { hostId, status: { in: ['PENDING', 'PROCESSING'] } } }) &&
    !await tx.backupUploadTask.count({ where: { hostId, status: { in: ['PENDING', 'PROCESSING'] } } }) &&
    !await tx.checkoutReservation.count({ where: { hostId } })
}

export async function readHostMaintenanceInstruction(agent: HostAgentRecord): Promise<Awaited<ReturnType<typeof incusCompatibilityPermit>>> {
  if (recoveryHeld()) return null
  return prisma.$transaction(async tx => {
    await tx.$executeRaw`SET LOCAL lock_timeout='250ms'`
    await tx.$queryRaw`SELECT id FROM hosts WHERE id=${agent.hostId} FOR SHARE`
    await lockCurrentHostAgent(tx, agent)
    const task = await tx.hostMaintenanceInstructionTask.findUnique({ where: { hostId: agent.hostId } })
    const host = await tx.host.findUnique({ where: { id: agent.hostId } })
    const latest = await tx.hostAgent.findUnique({ where: { id: agent.id } })
    const now = Date.now()
    if (!task || task.status === 'blocked' || !host || !latest || recoveryHeld() || !currentAgent(latest, task, now) || !task.expiresAt || task.expiresAt.getTime() <= now ||
        task.hostIdentity !== transferHostIdentity(host) || host.status !== 'online' || host.poolFaulted || host.installPending ||
        !host.singleTenant || hostRebootMaintenanceBlocked(host.securityHardening) || !await noTaskConflicts(tx, host.id) ||
        Array.isArray(latest.capabilities) && latest.capabilities.includes('maintenance-coordination-v2') && !currentHostMaintenanceCoordination()) return null
    const instruction = object(task.instruction), fence = object(object(host.securityHardening).incusCompat)
    const report = object(object(latest.lastReport).hostProvisioningStatus)
    if (fence.version !== 1 || instruction.requestId !== fence.requestId || instruction.hostIdentity !== fence.hostIdentity || fence.phase !== 'prepared' ||
        fence.hostIdentity !== task.hostIdentity || fence.binaryHash !== report.compatHash ||
        typeof instruction.expiresAt !== 'string' || Date.parse(instruction.expiresAt) <= now || !Number.isFinite(Date.parse(instruction.expiresAt))) return null
    const guests = await tx.instance.findMany({ where: { hostId: host.id, status: { not: 'deleted' } }, orderBy: { id: 'asc' } })
    const baseline = Array.isArray(fence.instances) ? fence.instances.map(object) : [], permitted = Array.isArray(instruction.guests) ? instruction.guests.map(object) : []
    if (guests.length !== baseline.length || guests.length !== permitted.length) return null
    for (const guest of guests) {
      const saved = baseline.find(row => row.id === guest.id && row.name === guest.incusId), allowed = permitted.find(row => row.name === guest.incusId)
      const identity = await registeredGuestIdentity(tx, guest, host), state = guest.status === 'running' ? 'Running' : guest.status === 'stopped' ? 'Stopped' : null
      if (!saved || !allowed || !state || identity.uuid !== saved.uuid || allowed.uuid !== saved.uuid || allowed.state !== saved.state ||
          state !== saved.state && !(saved.state === 'Running' && state === 'Stopped')) return null
    }
    if (instruction.purpose === 'host-service-security' && (instruction.observationHash !== fence.observationHash ||
        fence.purpose !== 'host-service-security' || guests.length || readHostServiceObservation(report.serviceSecurity, now)?.observationHash !== fence.observationHash)) return null
    return task.instruction as Awaited<ReturnType<typeof incusCompatibilityPermit>>
  }, { maxWait: 250, timeout: 1500 })
}

async function claimTask(hostId?: number, generation?: number): Promise<HostMaintenanceInstructionTask | null> {
  if (recoveryHeld()) return null
  return prisma.$transaction(async tx => {
    await tx.$executeRaw`SET LOCAL lock_timeout='1s'`
    const now = new Date()
    const selection = hostId === undefined ? Prisma.empty : Prisma.sql`AND host_id=${hostId} AND generation=${generation!}`
    const rows = await tx.$queryRaw<Array<{ host_id: number }>>(Prisma.sql`
      SELECT host_id FROM host_maintenance_instruction_tasks
      WHERE ((status='pending' AND next_attempt_at<=${now}) OR (status='processing' AND lease_until<=${now}))
      ${selection} ORDER BY next_attempt_at,requested_at,host_id FOR UPDATE SKIP LOCKED LIMIT 1`)
    if (!rows[0]) return null
    return tx.hostMaintenanceInstructionTask.update({ where: { hostId: rows[0].host_id }, data: {
      status: 'processing', startedAt: now, leaseToken: randomUUID(), leaseUntil: new Date(now.getTime() + leaseMs)
    } })
  }, { maxWait: 1000, timeout: 2500 })
}

export async function processHostMaintenanceInstruction(hostId: number, generation: number, signal?: AbortSignal,
  claimed?: HostMaintenanceInstructionTask): Promise<void> {
  if (signal?.aborted || recoveryHeld()) return
  const task = claimed || await claimTask(hostId, generation)
  if (!task) return
  const where = { hostId, generation: task.generation, status: 'processing', leaseToken: task.leaseToken }
  const assertClaim = async (tx: Prisma.TransactionClient) => {
    if (signal?.aborted || recoveryHeld()) throw Error('HOST_MAINTENANCE_INSTRUCTION_CANCELED')
    await tx.$queryRaw`SELECT host_id FROM host_maintenance_instruction_tasks WHERE host_id=${hostId} FOR UPDATE`
    const current = await tx.hostMaintenanceInstructionTask.findUnique({ where: { hostId } })
    const agent = await tx.hostAgent.findUnique({ where: { id: task.agentRecordId } })
    const host = await tx.host.findUnique({ where: { id: hostId } })
    if (!current || current.generation !== task.generation || current.status !== 'processing' || current.leaseToken !== task.leaseToken ||
        !current.leaseUntil || current.leaseUntil.getTime() <= Date.now() || current.workHash !== task.workHash ||
        !agent || !host || !currentAgent(agent, task) || transferHostIdentity(host) !== task.hostIdentity || signal?.aborted || recoveryHeld())
      throw Error('HOST_MAINTENANCE_INSTRUCTION_STALE')
    if (Array.isArray(agent.capabilities) && agent.capabilities.includes('maintenance-coordination-v2') && !currentHostMaintenanceCoordination()) throw Error('HARDENING_KERNEL_CHANNEL_UPGRADE_REQUIRED')
  }
  try {
    const agent = await prisma.hostAgent.findUnique({ where: { id: task.agentRecordId } })
    const host = await prisma.host.findUnique({ where: { id: hostId } })
    if (!agent || !host) {
      await prisma.hostMaintenanceInstructionTask.deleteMany({ where })
      return
    }
    if (!currentAgent(agent, task) || transferHostIdentity(host) !== task.hostIdentity) throw Error('HOST_MAINTENANCE_INSTRUCTION_STALE')
    // The guard runs inside the short privileged claim, BEFORE any fence write.
    const instruction = await incusCompatibilityPermit(agent, assertClaim)
    await prisma.$transaction(async tx => {
      await lockCurrentHostAgent(tx, agent)
      await assertClaim(tx)
      await tx.hostMaintenanceInstructionTask.updateMany({ where, data: { status: 'completed', startedAt: null, leaseToken: null, leaseUntil: null,
        attempts: 0, nextAttemptAt: new Date(Date.now() + 30_000), instruction: instruction ? instruction as Prisma.InputJsonValue : Prisma.DbNull,
        expiresAt: instruction ? new Date(instruction.expiresAt) : null, error: null } })
    }, { maxWait: 1000, timeout: 3000 })
  } catch {
    const attempts = Math.min(6, task.attempts + 1), delay = Math.min(15 * 60_000, 15_000 * 2 ** attempts)
    await prisma.hostMaintenanceInstructionTask.updateMany({ where, data: { status: attempts >= 6 ? 'blocked' : 'pending', startedAt: null, leaseToken: null, leaseUntil: null,
      nextAttemptAt: new Date(Date.now() + delay), attempts,
      error: signal?.aborted ? 'HOST_MAINTENANCE_INSTRUCTION_CANCELED' : attempts >= 6 ? 'HOST_MAINTENANCE_INSTRUCTION_BLOCKED' : 'HOST_MAINTENANCE_INSTRUCTION_RETRY' } })
  }
}

function pause(signal: AbortSignal): Promise<void> {
  return new Promise(resolve => {
    const finish = () => { clearTimeout(timer); signal.removeEventListener('abort', finish); resolve() }
    const timer = setTimeout(finish, 500)
    signal.addEventListener('abort', finish, { once: true })
    if (signal.aborted) finish()
  })
}
async function consume(signal: AbortSignal): Promise<void> {
  while (!signal.aborted) {
    try {
      await refreshHostMaintenanceCoordination(signal)
      const task = await claimTask()
      if (task) { await processHostMaintenanceInstruction(task.hostId, task.generation, signal, task); continue }
    } catch { if (!signal.aborted) console.warn('[HostMaintenance] HOST_MAINTENANCE_INSTRUCTION_RETRY') }
    await pause(signal)
  }
}
export function startHostMaintenanceInstructionWorker(): void {
  if (controller) return
  controller = new AbortController()
  for (let worker = 0; worker < concurrency; worker++) void activity.run(() => consume(controller!.signal))
}
export async function stopHostMaintenanceInstructionWorker(): Promise<void> {
  controller?.abort()
  await activity.drain()
  controller = undefined
}
