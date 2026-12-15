import { randomUUID } from 'node:crypto'
import { Prisma } from '@prisma/client'
import { prisma } from '../db/prisma.js'
import { refreshHostMaintenanceCoordination } from './host-maintenance-coordination.js'
import { lockCurrentHostAgent, type HostAgentRecord } from '../lib/host-agent-credentials.js'
import { LEGACY_KERNEL_TERMINAL_REASON } from '../lib/host-provisioning-tools.js'
import { hardeningIdentityHash } from '../lib/hardening-identity.js'
import { hostMaintenanceBlocked } from '../lib/host-maintenance-gate.js'
import { withHostMaintenanceLane } from '../lib/host-operation-lane.js'
import { HOST_MAINTENANCE_REVISION, readHostMaintenanceIntent, recordMaintenanceEvent } from '../lib/host-maintenance-plan.js'
import { automaticHostKernelPatchAllowed, HOST_KERNEL_MAINTENANCE_RECIPE, HOST_KERNEL_MAX_PREPARATION_RETRIES,
  HOST_KERNEL_CHANNEL_UPGRADE_REQUIRED, HOST_KERNEL_CHANNEL_RECHECK_DELAY,
  HOST_KERNEL_PREPARATION_WINDOW, HOST_KERNEL_RETRY_DELAY, HOST_KERNEL_STATE_REVISION, nextHostKernelAction,
  readHostKernelIntent, readHostKernelReceipt, readHostKernelInspection, readHostKernelReconciliationReceipt, type HostKernelReconciliationReceipt, type HostKernelArchitecture, type HostKernelInspection,
  type HostKernelIntent, type HostKernelReceipt, type HostKernelState } from '../lib/host-kernel-maintenance-plan.js'
import { onboardingOwnsHardening, ownsOnboardingHardeningLease } from '../lib/onboarding-hardening-owner.js'
import { hardeningPreflightCheck } from './host-security-inspection.js'
import { hostKernelMaintenanceCommand, hostKernelReconciliationCommand, type HostKernelOperation, type HostKernelRecoveryOperation } from './host-kernel-maintenance-channel.js'
import { verifyHostManagementNetwork } from './host-management-network.js'
import { authorizeHostMaintenance, lockHostMaintenanceCustomers, readHostMaintenanceCustomers,
  assertHostMaintenanceRemoteBaseline, hostMaintenanceDependencies, type HostMaintenanceHost } from './host-security-maintenance.js'

type Enrollment = { nodeId: string; leaseToken: string }
const include = { onboardingNode: { include: { batch: true } }, agent: true } as const
const record = (value: unknown): Record<string, unknown> => value && typeof value === 'object' && !Array.isArray(value) ? value as Record<string, unknown> : {}
const json = (value: unknown) => value as Prisma.InputJsonValue
const zero = '0'.repeat(64)
const code = (error: unknown): string => error instanceof Error && /^HARDENING_[A-Z_]{1,90}$/.test(error.message) ? error.message : 'HARDENING_KERNEL_REMOTE_UNKNOWN'
export const hostKernelMaintenanceDependencies = {
  held: hostMaintenanceDependencies.held, command: hostKernelMaintenanceCommand, accepted: automaticHostKernelPatchAllowed,
  connect: hostMaintenanceDependencies.connect, invalidate: hostMaintenanceDependencies.invalidate, inspect: hostMaintenanceDependencies.inspect,
  recoveryCommand: hostKernelReconciliationCommand,
  coordination: refreshHostMaintenanceCoordination,
  managementNetwork: verifyHostManagementNetwork,
}
type Dependencies = Omit<typeof hostKernelMaintenanceDependencies, 'recoveryCommand'> & { recoveryCommand?: typeof hostKernelReconciliationCommand }

function enrollmentOwns(host: HostMaintenanceHost, enrollment?: Enrollment): boolean {
  return enrollment ? ownsOnboardingHardeningLease(host.onboardingNode, enrollment) : !onboardingOwnsHardening(host.onboardingNode)
}
function kernelState(identityHash: string, status: HostKernelState['status'], plan: HostKernelInspection | null, reason: string | null,
  delay: number): HostKernelState {
  const now = Date.now()
  return { revision: HOST_KERNEL_STATE_REVISION, identityHash, status, plan, reason,
    checkedAt: new Date(now).toISOString(), nextCheckAt: new Date(now + delay).toISOString() }
}
function originalOperation(intent: HostKernelIntent, action: HostKernelOperation['action']): HostKernelOperation {
  return { ...intent, action, expectedPlanHash: intent.expectedPlanHash, customers: [] }
}
function recoveryOperation(intent: HostKernelIntent, action: HostKernelRecoveryOperation['action']): HostKernelRecoveryOperation {
  return { ...originalOperation(intent, 'verify'), action }
}
function checkReceipt(host: HostMaintenanceHost, intent: HostKernelIntent, raw: unknown): HostKernelReceipt {
  const receipt = readHostKernelReceipt(raw)
  if (receipt.nodeId !== host.onboardingNode?.id || receipt.requestId !== intent.requestId || receipt.identityHash !== intent.identityHash ||
    receipt.originalBootId !== intent.bootId || receipt.recipe !== intent.recipe || receipt.architecture !== intent.architecture ||
    receipt.plan !== null && receipt.plan.planHash !== intent.expectedPlanHash ||
    intent.prepareHash !== zero && receipt.prepareHash !== intent.prepareHash) throw Error('HARDENING_KERNEL_RESULT_UNKNOWN')
  return receipt
}
async function emptyHost(tx: Prisma.TransactionClient, host: HostMaintenanceHost, deps: Dependencies, intent: HostKernelIntent) {
  if ((await readHostMaintenanceCustomers(tx, host.id, intent)).length) throw Error('HARDENING_KERNEL_HOST_OCCUPIED')
  await assertHostMaintenanceRemoteBaseline(host, tx, { ...hostMaintenanceDependencies, connect: deps.connect }, intent)
}
async function lockedHost(tx: Prisma.TransactionClient, hostId: number, deps: Dependencies, enrollment?: Enrollment) {
  await tx.$executeRaw`SET LOCAL lock_timeout='2s'`
  await tx.$queryRaw`SELECT pg_advisory_xact_lock(4128,1)::text`
  await lockHostMaintenanceCustomers(tx, hostId)
  // Maintenance changes only non-key state. Keep mutations/credential
  // rotation excluded while permitting the Agent's KEY SHARE liveness lock.
  await tx.$queryRaw`SELECT id FROM hosts WHERE id=${hostId} FOR NO KEY UPDATE`
  const host = await tx.host.findUniqueOrThrow({ where: { id: hostId }, include })
  if (!enrollmentOwns(host, enrollment)) throw Error('HARDENING_BUSY')
  await authorizeHostMaintenance(tx, host, deps.held, enrollment)
  return host
}
async function currentIntent(tx: Prisma.TransactionClient, hostId: number, deps: Dependencies, requestId: string, enrollment?: Enrollment) {
  const host = await lockedHost(tx, hostId, deps, enrollment), state = record(host.securityHardening)
  const intent = readHostKernelIntent(state.maintenance)
  if (intent.requestId !== requestId || intent.identityHash !== hardeningIdentityHash(host)) throw Error('HARDENING_IDENTITY_CHANGED')
  return { host, state, intent }
}
async function requireCoordinatedAgent(tx: Prisma.TransactionClient, hostId: number) {
  await tx.$queryRaw`SELECT id FROM host_agents WHERE host_id=${hostId} FOR SHARE`
  const agent = await tx.hostAgent.findUnique({ where: { hostId }, select: { enabled: true, status: true, capabilities: true, lastSeenAt: true } })
  if (!agent?.enabled || agent.status === 'disabled' || !agent.lastSeenAt || agent.lastSeenAt.getTime()>Date.now()+1000 || Date.now()-agent.lastSeenAt.getTime()>90000 ||
      !Array.isArray(agent.capabilities) || !agent.capabilities.includes('maintenance-coordination-v2')) throw Error(HOST_KERNEL_CHANNEL_UPGRADE_REQUIRED)
}
async function saveKernelSummary(host: HostMaintenanceHost, summary: HostKernelState, deps: Dependencies, enrollment?: Enrollment) {
  if (deps.held()) return
  await prisma.$transaction(async tx => {
    await tx.$executeRaw`SET LOCAL lock_timeout='2s'`
    await tx.$queryRaw`SELECT id FROM hosts WHERE id=${host.id} FOR NO KEY UPDATE`
    const current = await tx.host.findUnique({ where: { id: host.id }, include })
    if (!current || !enrollmentOwns(current, enrollment) || hardeningIdentityHash(current) !== summary.identityHash || deps.held()) return
    const state = record(current.securityHardening)
    // A stale read-only check cannot overwrite an active maintenance receipt.
    if (state.maintenance && hostMaintenanceBlocked(state)) return
    await tx.host.update({ where: { id: current.id }, data: { securityHardening: json({ ...state, kernel: summary }) } })
  }, { maxWait: 3000, timeout: 8000 })
}

/** Signed planning writes only a separate summary. Waiting for empty inventory
 * or native acceptance never synthesizes a primary fault or maintenance fence. */
export async function inspectAutomaticHostKernelMaintenance(hostId: number, deps: Dependencies = hostKernelMaintenanceDependencies,
  enrollment?: Enrollment): Promise<HostKernelReceipt | null> {
  if (deps.held()) return null
  const host = await prisma.host.findUnique({ where: { id: hostId }, include })
  if (!host || !enrollmentOwns(host, enrollment) || hostMaintenanceBlocked(host.securityHardening)) return null
  const identityHash = hardeningIdentityHash(host), environment = record(record(host.securityHardening).environment)
  try {
    if (!['x86_64', 'aarch64'].includes(String(environment.architecture)) || typeof environment.bootId !== 'string' ||
      !/^[a-f0-9]{8}-(?:[a-f0-9]{4}-){3}[a-f0-9]{12}$/.test(environment.bootId)) throw Error('HARDENING_KERNEL_BOOT_UNKNOWN')
    for (let sourceStep = 0; sourceStep < 2; sourceStep++) {
      if (deps.held()) return null
      // Authentication is bounded and committed before the separate read-only
      // network wait; no host row/instance lock spans index downloads.
      const target = await prisma.$transaction(async tx => {
        const current = await tx.host.findUnique({ where: { id: host.id }, include })
        if (!current || !enrollmentOwns(current, enrollment) || hostMaintenanceBlocked(current.securityHardening)) throw Error('HARDENING_BUSY')
        const currentEnvironment = record(record(current.securityHardening).environment)
        if (hardeningIdentityHash(current) !== identityHash || currentEnvironment.bootId !== environment.bootId ||
          currentEnvironment.architecture !== environment.architecture) throw Error('HARDENING_IDENTITY_CHANGED')
        await authorizeHostMaintenance(tx, current, deps.held, enrollment)
        return current
      }, { maxWait: 3000, timeout: 8000 })
      const operation: HostKernelOperation = { action: 'inspect', requestId: randomUUID(), identityHash,
        bootId: environment.bootId, prepareHash: zero, recipe: HOST_KERNEL_MAINTENANCE_RECIPE,
        architecture: environment.architecture as HostKernelArchitecture, expectedPlanHash: null, customers: [] }
      if (deps.held()) return null
      const receipt = readHostKernelReceipt(await deps.command(target, operation))
      if (receipt.phase !== 'inspected' || !receipt.plan || receipt.nodeId !== target.onboardingNode?.id || receipt.requestId !== operation.requestId ||
        receipt.identityHash !== identityHash || receipt.originalBootId !== operation.bootId || receipt.recipe !== operation.recipe ||
        receipt.architecture !== operation.architecture) throw Error('HARDENING_KERNEL_RESULT_UNKNOWN')
      const plan = receipt.plan
      if (plan.status === 'blocked' && plan.reason === 'HARDENING_KERNEL_SOURCE_PREPARED') {
        await saveKernelSummary(target, kernelState(identityHash, 'retry', plan, plan.reason,
          sourceStep === 0 ? 1000 : 5 * 60_000), deps, enrollment)
        if (sourceStep === 0) continue
        return receipt
      }
      if (plan.status === 'blocked' && ['HARDENING_KERNEL_STEP_TIMEOUT', 'HARDENING_REQUEST_EXPIRED'].includes(plan.reason || '')) {
        // A bounded read-only download/check timeout is retryable. Keep the
        // original healthy receipt and cache; do not create a maintenance fence
        // or leave a transient observation on the six-hour blocked cadence.
        await saveKernelSummary(target, kernelState(identityHash, 'retry', plan, plan.reason, 5 * 60_000), deps, enrollment)
        return receipt
      }
      let status: HostKernelState['status'] = plan.status, reason = plan.reason, delay = 6 * 60 * 60_000
      if (plan.status === 'available') {
        const occupied = await prisma.instance.count({ where: { hostId, OR: [{ status: { not: 'deleted' } },
          { provisioningCleanupPending: true }, { deletionBillingPending: true }] } })
        status = occupied ? 'waiting-empty' : deps.accepted(plan, receipt.architecture) ? 'available' : 'waiting-native'
        reason = occupied ? 'HARDENING_KERNEL_HOST_OCCUPIED' : status === 'waiting-native' ? 'HARDENING_KERNEL_NATIVE_ACCEPTANCE_REQUIRED' : null
        delay = occupied ? 5 * 60_000 : status === 'waiting-native' ? 60 * 60_000 : 1000
      }
      await saveKernelSummary(target, kernelState(identityHash, status, plan, reason, delay), deps, enrollment)
      return receipt
    }
    return null
  } catch (error) {
    const reason = code(error), waitingChannel = reason === HOST_KERNEL_CHANNEL_UPGRADE_REQUIRED
    await saveKernelSummary(host, kernelState(identityHash, waitingChannel ? 'waiting-channel' : 'retry', null, reason,
      waitingChannel ? HOST_KERNEL_CHANNEL_RECHECK_DELAY : 5 * 60_000), deps, enrollment)
    return null
  }
}

export async function prepareAutomaticHostKernelMaintenance(hostId: number, deps: Dependencies = hostKernelMaintenanceDependencies,
  enrollment?: Enrollment): Promise<void> {
  const receipt = await inspectAutomaticHostKernelMaintenance(hostId, deps, enrollment)
  if (!receipt || receipt.plan?.status !== 'available' || !deps.accepted(receipt.plan, receipt.architecture) || deps.held()) return
  const plan = receipt.plan
  let registered = false
  try {
    if (!await deps.coordination()) throw Error(HOST_KERNEL_CHANNEL_UPGRADE_REQUIRED)
    await withHostMaintenanceLane(hostId, async () => {
      const target = await prisma.$transaction(async tx => {
        const current = await lockedHost(tx, hostId, deps, enrollment)
        await requireCoordinatedAgent(tx, hostId)
        if (hostMaintenanceBlocked(current.securityHardening) || hardeningIdentityHash(current) !== receipt.identityHash) throw Error('HARDENING_BUSY')
        return current
      }, { maxWait: 3000, timeout: 8000 })
      const checkedAt = Date.now()
      const probe = readHostKernelIntent({ revision: HOST_MAINTENANCE_REVISION, recipe: HOST_KERNEL_MAINTENANCE_RECIPE,
        requestId: randomUUID(), identityHash: receipt.identityHash, bootId: receipt.bootId, prepareHash: zero, architecture: receipt.architecture,
        phase: 'prepared', rebootIssued: false, startedAt: new Date(checkedAt).toISOString(), deadline: new Date(checkedAt + HOST_KERNEL_PREPARATION_WINDOW).toISOString(),
        customers: [], expectedPlanHash: plan.planHash })
      // Discover unknown all-project guests/operations before reserving stock.
      // This is a read-only probe; the actual intent/authority is claimed below.
      await emptyHost(prisma, target, deps, probe)
      // Admission only: failure updates the separate kernel summary, never the
      // existing healthy receipt or stock. No reboot/authority is claimed yet.
      await deps.managementNetwork(target)
      if (!await deps.coordination()) throw Error(HOST_KERNEL_CHANNEL_UPGRADE_REQUIRED)
      await prisma.$transaction(async tx => {
      const host = await lockedHost(tx, hostId, deps, enrollment), state = record(host.securityHardening)
      await requireCoordinatedAgent(tx, hostId)
      if (hostMaintenanceBlocked(state) || hardeningIdentityHash(host) !== receipt.identityHash) throw Error('HARDENING_BUSY')
      const environment = record(state.environment)
      if (environment.architecture !== receipt.architecture || environment.bootId !== receipt.bootId) throw Error('HARDENING_KERNEL_BOOT_CHANGED')
      const others = await tx.host.findMany({ where: { id: { not: hostId }, securityHardening: { path: ['maintenance'], not: Prisma.AnyNull } }, select: { securityHardening: true } })
      if (others.some(row => hostMaintenanceBlocked(row.securityHardening))) throw Error('HARDENING_BATCH_PAUSED')
      if (await tx.instance.count({ where: { hostId, OR: [{ status: { not: 'deleted' } }, { provisioningCleanupPending: true }, { deletionBillingPending: true }] } }))
        throw Error('HARDENING_KERNEL_HOST_OCCUPIED')
      const now = Date.now()
      const intent = readHostKernelIntent({ revision: HOST_MAINTENANCE_REVISION, recipe: HOST_KERNEL_MAINTENANCE_RECIPE,
        requestId: randomUUID(), identityHash: hardeningIdentityHash(host), bootId: receipt.bootId, prepareHash: zero,
        architecture: receipt.architecture, phase: 'prepared', rebootIssued: false, startedAt: new Date(now).toISOString(),
        deadline: new Date(now + HOST_KERNEL_PREPARATION_WINDOW).toISOString(), customers: [], expectedPlanHash: plan.planHash })
      if ((await readHostMaintenanceCustomers(tx, host.id, intent)).length) throw Error('HARDENING_KERNEL_HOST_OCCUPIED')
      await authorizeHostMaintenance(tx, host, deps.held, enrollment)
      if (Date.now() >= Date.parse(intent.deadline)) throw Error('HARDENING_REQUEST_EXPIRED')
      // Keep an independently parsed terminal intent in the admin evidence;
      // neither expiry nor a read-only check can archive a nonterminal one.
      const previous = state.maintenance ? record(state.maintenance).recipe === HOST_KERNEL_MAINTENANCE_RECIPE
        ? readHostKernelIntent(state.maintenance) : readHostMaintenanceIntent(state.maintenance) : null
      const archive = Array.isArray(state.maintenanceHistory) ? state.maintenanceHistory.slice(-7) : []
      if (previous) archive.push({ at: new Date(now).toISOString(), intent: previous })
      recordMaintenanceEvent(intent)
      await tx.host.update({ where: { id: hostId }, data: { securityHardening: json({ ...state,
        ...(previous ? { maintenanceHistory: archive } : {}), maintenance: intent,
        kernel: kernelState(intent.identityHash, 'maintaining', plan, null, 1000), nextCheckAt: new Date(now + 1000).toISOString() }) } })
      registered = true
      }, { maxWait: 3000, timeout: 8000 })
    })
  } catch (error) {
    const host = await prisma.host.findUnique({ where: { id: hostId }, include })
    if (host) await saveKernelSummary(host, kernelState(hardeningIdentityHash(host),
      code(error) === HOST_KERNEL_CHANNEL_UPGRADE_REQUIRED ? 'waiting-channel' : ['HARDENING_KERNEL_HOST_OCCUPIED', 'HARDENING_BUSY', 'HARDENING_KERNEL_HOST_BUSY', 'HARDENING_CUSTOMER_BOOT_RECOVERY_UNVERIFIED'].includes(code(error)) ? 'waiting-empty' : 'retry',
      plan, code(error), code(error) === HOST_KERNEL_CHANNEL_UPGRADE_REQUIRED ? HOST_KERNEL_CHANNEL_RECHECK_DELAY : 5 * 60_000), deps, enrollment)
  }
  if (registered) await resumeAutomaticHostKernelMaintenance(hostId, deps, enrollment)
}

async function bootProof(tx: Prisma.TransactionClient, host: HostMaintenanceHost, deps: Dependencies, intent: HostKernelIntent, bootId: string, enrollment?: Enrollment,
  authorize?: () => Promise<void>) {
  await emptyHost(tx, host, deps, intent)
  const report = await deps.inspect(host, [], false, authorize || (() => authorizeHostMaintenance(tx, host, deps.held, enrollment)), Date.now() + 40_000, randomUUID())
  const agent = await tx.hostAgent.findUnique({ where: { hostId: host.id }, select: { enabled: true, lastSeenAt: true, lastReport: true } })
  if (report.preflight.bootId !== bootId || bootId === intent.bootId || report.preflight.architecture !== intent.architecture ||
    !report.alpine || !report.fixed || !report.apparmor || !report.preflight.apparmorActive || report.guests.length ||
    hardeningPreflightCheck(report.preflight).status !== 'verified' || !agent?.enabled || !agent.lastSeenAt ||
    agent.lastSeenAt.getTime() < Date.parse(intent.startedAt) || agent.lastSeenAt.getTime() > Date.now() + 1000 || Date.now() - agent.lastSeenAt.getTime() > 90_000 ||
    record(record(agent.lastReport).metrics).bootId !== bootId) throw Error('HARDENING_KERNEL_RECONNECT_INCOMPLETE')
  return report
}

async function persistProgress(tx: Prisma.TransactionClient, host: HostMaintenanceHost, state: Record<string, unknown>,
  intent: HostKernelIntent, plan: HostKernelInspection | null, status: HostKernelState['status'] = 'maintaining', reason: string | null = null,
  delay = 1000) {
  recordMaintenanceEvent(intent, reason || undefined)
  await tx.host.update({ where: { id: host.id }, data: { securityHardening: json({ ...state, maintenance: intent,
    kernel: kernelState(intent.identityHash, status, plan, reason, delay), nextCheckAt: new Date(Date.now() + delay).toISOString() }) } })
}

async function releaseVerifiedKernelOwner(hostId: number, requestId: string, deps: Dependencies, enrollment?: Enrollment,
  agent?: HostAgentRecord, authority?: (tx: Prisma.TransactionClient) => Promise<void>) {
  if (!deps.recoveryCommand || deps.held()) throw Error(HOST_KERNEL_CHANNEL_UPGRADE_REQUIRED)
  const checked = async (tx: Prisma.TransactionClient) => {
    const context = await currentIntent(tx, hostId, deps, requestId, enrollment)
    if (agent) await lockCurrentHostAgent(tx, agent, 'host')
    await authority?.(tx)
    return context
  }
  if (agent && !await deps.coordination()) throw Error(HOST_KERNEL_CHANNEL_UPGRADE_REQUIRED)
  const context = await prisma.$transaction(checked, { maxWait: 3000, timeout: 8000 })
  if (!['restoring','verified'].includes(context.intent.phase) || context.intent.finalization?.status !== 'pending') return
  const final = context.intent.finalization
  const bootId = record(record(record(record(context.host).agent).lastReport).metrics).bootId
  if (typeof bootId !== 'string') throw Error('HARDENING_KERNEL_RECONNECT_INCOMPLETE')
  const authorize = async () => {
    if (agent && !await deps.coordination()) throw Error(HOST_KERNEL_CHANNEL_UPGRADE_REQUIRED)
    await prisma.$transaction(async tx => {
      const current = await checked(tx)
      if (!['restoring','verified'].includes(current.intent.phase) || current.intent.finalization?.status !== 'pending' ||
          current.intent.finalization.bootId !== final.bootId || current.intent.prepareHash !== context.intent.prepareHash) throw Error('HARDENING_KERNEL_JOURNAL_CONFLICT')
    }, { maxWait: 3000, timeout: 8000 })
  }
  // Full final inspection is outside any long PG transaction. The persisted
  // pending finalization is itself a stock/write fence, including after restart.
  // A natural reboot after a lost acknowledgement needs a fresh proof of the
  // same original candidate. Preserve the original boot/request/barrier; bind
  // only the eventual completion receipt to the newly observed current boot.
  const report = await bootProof(prisma, context.host, deps, context.intent, bootId, enrollment, authorize)
  await authorize()
  const released = readHostKernelReconciliationReceipt(await deps.recoveryCommand(context.host, recoveryOperation(context.intent, 'complete')))
  const kernel = checkReceipt(context.host, context.intent, released.kernel)
  if (kernel.bootId !== bootId || kernel.phase !== 'activated') throw Error('HARDENING_KERNEL_BOOT_UNCONFIRMED')
  if (agent && !await deps.coordination()) throw Error(HOST_KERNEL_CHANNEL_UPGRADE_REQUIRED)
  await prisma.$transaction(async tx => {
    const current = await checked(tx)
    if (!['restoring','verified'].includes(current.intent.phase) || current.intent.finalization?.status !== 'pending' || current.intent.finalization.bootId !== final.bootId) throw Error('HARDENING_KERNEL_JOURNAL_CONFLICT')
    const agent = await tx.hostAgent.findUnique({ where: { hostId }, select: { enabled: true, lastSeenAt: true, lastReport: true } })
    if (!agent?.enabled || !agent.lastSeenAt || agent.lastSeenAt.getTime() > Date.now() + 1000 || Date.now() - agent.lastSeenAt.getTime() > 90_000 ||
        record(record(agent.lastReport).metrics).bootId !== bootId || deps.held()) throw Error('HARDENING_KERNEL_RECONNECT_INCOMPLETE')
    current.intent.finalization = { ...current.intent.finalization, bootId, proofHash: released.proofHash, status: 'released', checkedAt: new Date().toISOString() }
    current.intent.phase = 'verified'
    delete current.intent.error
    await persistProgress(tx, current.host, { ...current.state, environment: report.preflight }, current.intent, kernel.plan, 'activated', null, 6 * 60 * 60_000)
  }, { maxWait: 3000, timeout: 8000 })
}

/** An old controller's verified kernel intent predates the root-owner complete
 * acknowledgement. Recheck that exact original activation before admitting a
 * different component writer; never repeat preparation/reboot or renew it. */
export async function completeLegacyVerifiedHostKernelMaintenance(agent: HostAgentRecord,
  authority?: (tx: Prisma.TransactionClient) => Promise<void>, deps: Dependencies = hostKernelMaintenanceDependencies): Promise<void> {
  const report = record(record(agent.lastReport).hostProvisioningStatus)
  if (!Array.isArray(agent.capabilities) ||
      !agent.capabilities.includes('maintenance-coordination-v2') || deps.held()) return
  const selected = await prisma.host.findUnique({ where: { id: agent.hostId }, select: { securityHardening: true } })
  const raw = record(record(selected?.securityHardening).maintenance)
  const pending = raw.recipe === HOST_KERNEL_MAINTENANCE_RECIPE && ['restoring','verified'].includes(String(raw.phase)) &&
    record(raw.finalization).status === 'pending'
  // The first attempt durably changes verified to restoring. Later reports can
  // say waiting-authority instead of legacy-terminal; the original pending
  // acknowledgement must continue through this same authenticated queue entry.
  if (!pending && report.compatError !== LEGACY_KERNEL_TERMINAL_REASON) return
  if (raw.recipe !== HOST_KERNEL_MAINTENANCE_RECIPE || raw.phase === 'aborted') throw Error('HARDENING_KERNEL_JOURNAL_CONFLICT')
  if (!pending && raw.phase !== 'verified') return
  const original = readHostKernelIntent(raw)
  if (!original.rebootIssued || original.prepareHash === zero) throw Error('HARDENING_KERNEL_JOURNAL_CONFLICT')
  if (original.phase === 'verified' && original.finalization?.status === 'released') return
  if (!deps.recoveryCommand || !await deps.coordination()) throw Error(HOST_KERNEL_CHANNEL_UPGRADE_REQUIRED)
  const complete = async () => {
    if (pending) {
      await releaseVerifiedKernelOwner(agent.hostId, original.requestId, deps, undefined, agent, authority)
      return
    }
    const checked = async (tx: Prisma.TransactionClient) => {
      const current = await currentIntent(tx, agent.hostId, deps, original.requestId)
      await lockCurrentHostAgent(tx, agent, 'host')
      await authority?.(tx)
      if (current.intent.phase !== 'verified' || current.intent.prepareHash !== original.prepareHash ||
          current.intent.architecture !== original.architecture || current.intent.identityHash !== original.identityHash ||
          current.intent.rebootIssued !== original.rebootIssued ||
          current.intent.bootId !== original.bootId || current.intent.expectedPlanHash !== original.expectedPlanHash ||
          current.intent.startedAt !== original.startedAt || current.intent.deadline !== original.deadline)
        throw Error('HARDENING_KERNEL_JOURNAL_CONFLICT')
      return current
    }
    const authorize = async () => {
      if (!await deps.coordination()) throw Error(HOST_KERNEL_CHANNEL_UPGRADE_REQUIRED)
      await prisma.$transaction(checked, { maxWait: 3000, timeout: 8000 })
    }
    const context = await prisma.$transaction(checked, { maxWait: 3000, timeout: 8000 })
    const bootId = record(record(agent.lastReport).metrics).bootId
    if (typeof bootId !== 'string') throw Error('HARDENING_KERNEL_BOOT_UNKNOWN')
    const report = await bootProof(prisma, context.host, deps, context.intent, bootId, undefined, authorize)
    await authorize()
    await prisma.$transaction(async tx => {
      const current = await checked(tx)
      current.intent.phase = 'restoring'
      current.intent.finalization = { version: 1, bootId, proofHash: zero, checkedAt: new Date().toISOString(), status: 'pending' }
      await persistProgress(tx, current.host, { ...current.state, environment: report.preflight }, current.intent,
        null, 'activated', null)
    }, { maxWait: 3000, timeout: 8000 })
    await releaseVerifiedKernelOwner(agent.hostId, original.requestId, deps, undefined, agent, authority)
  }
  await withHostMaintenanceLane(agent.hostId, async () => {
    try { await complete() } catch (error) {
      // Record a failed completion only while its exact original fence remains
      // pending and current Agent/queue authority still permits this write.
      // An occupied/changed host before that transition stays untouched.
      if (!deps.held()) await prisma.$transaction(async tx => {
        const current = await currentIntent(tx, agent.hostId, deps, original.requestId)
        await lockCurrentHostAgent(tx, agent, 'host')
        await authority?.(tx)
        if (!['restoring','verified'].includes(current.intent.phase) || current.intent.finalization?.status !== 'pending' ||
            current.intent.prepareHash !== original.prepareHash || current.intent.startedAt !== original.startedAt ||
            current.intent.deadline !== original.deadline) return
        const reason = code(error)
        current.intent.error = reason
        let plan: HostKernelInspection | null = null
        try { if (record(current.state.kernel).plan) plan = readHostKernelInspection(record(current.state.kernel).plan) } catch { /* retain the fixed error */ }
        await persistProgress(tx, current.host, current.state, current.intent, plan, 'retry', reason, 30_000)
      }, { maxWait: 3000, timeout: 8000 }).catch(() => undefined)
      throw error
    }
  })
}

export async function resumeAutomaticHostKernelMaintenance(hostId: number, deps: Dependencies = hostKernelMaintenanceDependencies,
  enrollment?: Enrollment): Promise<void> {
  if (deps.held()) return
  await withHostMaintenanceLane(hostId, async () => {
    let original: HostKernelIntent | undefined
    try {
      const selected = await prisma.host.findUnique({ where: { id: hostId }, select: { securityHardening: true } })
      if (!record(selected?.securityHardening).maintenance) return
      original = readHostKernelIntent(record(selected?.securityHardening).maintenance)
      if (['restoring','verified'].includes(original.phase) && original.finalization?.status === 'pending') {
        await releaseVerifiedKernelOwner(hostId, original.requestId, deps, enrollment)
        return
      }
      if (['verified', 'aborted'].includes(original.phase)) return
      const statusContext = await prisma.$transaction(tx => currentIntent(tx, hostId, deps, original!.requestId, enrollment), { maxWait: 3000, timeout: 8000 })
      const statusReceipt = await deps.command(statusContext.host, originalOperation(statusContext.intent, 'status'))
      const pending = await prisma.$transaction(async tx => {
        const { host, state, intent } = await currentIntent(tx, hostId, deps, original!.requestId, enrollment)
        const receipt = checkReceipt(host, intent, statusReceipt)
        if (intent.prepareHash === zero && receipt.prepareHash !== zero) intent.prepareHash = receipt.prepareHash
        let decision = nextHostKernelAction(intent, receipt, Date.now(), deps.held())
        if (receipt.phase === 'absent' && !intent.rebootIssued && intent.prepareHash === zero &&
          ['HARDENING_KERNEL_PLAN_CHANGED', 'HARDENING_KERNEL_ORPHAN_PREPARATION'].includes(intent.error || '')) decision = 'abort'
        if (decision === 'prepare' && (intent.preparationRetries || 0) >= HOST_KERNEL_MAX_PREPARATION_RETRIES)
          decision = receipt.phase === 'absent' ? 'abort' : 'rollback'
        if (decision === 'blocked') throw Error('HARDENING_KERNEL_JOURNAL_CONFLICT')
        let nativeRequired = false
        if (decision === 'prepare' || decision === 'reboot') {
          // A persisted request is not release acceptance. Recheck the current
          // native gate before package writes or crossing the root reboot
          // barrier, including a lost-dispatch retry. An already-issued root
          // barrier still proceeds through its original safe boot recovery.
          let plan = receipt.plan
          if (!plan) try { plan = readHostKernelInspection(record(state.kernel).plan) } catch { /* absence grants only abort authority */ }
          if (!plan || plan.planHash !== intent.expectedPlanHash || !deps.accepted(plan, intent.architecture)) {
            nativeRequired = true
            decision = receipt.phase === 'absent' ? 'abort' : 'rollback'
          }
        }
        if (decision === 'prepare') {
          if ((await readHostMaintenanceCustomers(tx, host.id, intent)).length) throw Error('HARDENING_KERNEL_HOST_OCCUPIED')
          await persistProgress(tx, host, state, intent, receipt.plan)
          return { host, intent, decision, receipt, nativeRequired }
        }
        if (decision === 'rollback') {
          if ((await readHostMaintenanceCustomers(tx, host.id, intent)).length) throw Error('HARDENING_KERNEL_HOST_OCCUPIED')
          await persistProgress(tx, host, state, intent, receipt.plan)
          return { host, intent, decision, receipt, nativeRequired }
        }
        if (decision === 'abort') {
          intent.phase = 'aborted'; intent.rebootIssued = false; delete intent.error
          let plan = receipt.plan
          if (!plan && nativeRequired) try { plan = readHostKernelInspection(record(state.kernel).plan) } catch { /* no root state was created */ }
          await persistProgress(tx, host, state, intent, plan, nativeRequired ? 'waiting-native' : 'retry',
            nativeRequired ? 'HARDENING_KERNEL_NATIVE_ACCEPTANCE_REQUIRED' : 'HARDENING_KERNEL_PREPARATION_ABORTED',
            nativeRequired ? 60 * 60_000 : HOST_KERNEL_RETRY_DELAY)
          return null
        }
        if (decision === 'reboot') {
          if ((await readHostMaintenanceCustomers(tx, host.id, intent)).length) throw Error('HARDENING_KERNEL_HOST_OCCUPIED')
          intent.phase = 'reboot-intent'; intent.rebootIssued = true; delete intent.error
        } else if (decision === 'wait' && receipt.phase === 'reboot-intent') intent.phase = 'waiting-boot'
        else if (decision === 'verify' || decision === 'complete') intent.phase = 'restoring'
        await persistProgress(tx, host, state, intent, receipt.plan, 'maintaining', null, 30_000)
        return { host, intent, decision, receipt, nativeRequired }
      }, { maxWait: 3000, timeout: 8000 })
      if (!pending || deps.held()) return
      if (['prepare', 'rollback', 'reboot'].includes(pending.decision)) {
        const action = pending.decision as 'prepare' | 'rollback' | 'reboot'
        if (action !== 'rollback' && !await deps.coordination()) throw Error(HOST_KERNEL_CHANNEL_UPGRADE_REQUIRED)
        const assertCurrent = async (tx: Prisma.TransactionClient) => {
          const { host, state, intent } = await currentIntent(tx, hostId, deps, pending.intent.requestId, enrollment)
          if (action !== 'rollback') await requireCoordinatedAgent(tx, hostId)
          if (intent.phase !== pending.intent.phase || intent.prepareHash !== pending.intent.prepareHash ||
              intent.rebootIssued !== pending.intent.rebootIssued || intent.deadline !== pending.intent.deadline ||
              intent.expectedPlanHash !== pending.intent.expectedPlanHash) throw Error('HARDENING_KERNEL_JOURNAL_CONFLICT')
          if ((await readHostMaintenanceCustomers(tx, host.id, intent)).length) throw Error('HARDENING_KERNEL_HOST_OCCUPIED')
          if (action === 'prepare' && (intent.rebootIssued || Date.now() >= Date.parse(intent.deadline) ||
              (intent.preparationRetries || 0) >= HOST_KERNEL_MAX_PREPARATION_RETRIES)) throw Error('HARDENING_REQUEST_EXPIRED')
          if (action === 'reboot' && (intent.phase !== 'reboot-intent' || !intent.rebootIssued)) throw Error('HARDENING_KERNEL_JOURNAL_CONFLICT')
          return { host, state, intent }
        }
        // The committed intent continues to reserve stock. All network waits
        // occur outside PG; authority/occupation are current at both boundaries.
        const target = await prisma.$transaction(assertCurrent, { maxWait: 3000, timeout: 8000 })
        await emptyHost(prisma, target.host, deps, target.intent)
        await prisma.$transaction(assertCurrent, { maxWait: 3000, timeout: 8000 })
        if (deps.held()) return
        const result = checkReceipt(target.host, target.intent, await deps.command(target.host, originalOperation(target.intent, action)))
        await prisma.$transaction(async tx => {
          const { host, state, intent } = await assertCurrent(tx)
          if (action === 'prepare') {
            if (!['prepared-artifacts', 'packages-installed', 'boot-staged', 'prepared'].includes(result.phase)) throw Error('HARDENING_KERNEL_PREPARE_INCOMPLETE')
            if (result.phase === 'prepared') intent.prepareHash = result.prepareHash
            await persistProgress(tx, host, state, intent, result.plan)
          } else if (action === 'rollback') {
            if (result.phase !== 'rolled-back') throw Error('HARDENING_KERNEL_ROLLBACK_INCOMPLETE')
            intent.phase = 'aborted'; intent.rebootIssued = false; delete intent.error
            await persistProgress(tx, host, state, intent, result.plan, pending.nativeRequired ? 'waiting-native' : 'retry',
              pending.nativeRequired ? 'HARDENING_KERNEL_NATIVE_ACCEPTANCE_REQUIRED' : 'HARDENING_KERNEL_INSTALLED_BOOT_REQUIRED',
              pending.nativeRequired ? 60 * 60_000 : HOST_KERNEL_RETRY_DELAY)
          } else {
            if (result.phase !== 'reboot-intent') throw Error('HARDENING_KERNEL_REBOOT_UNCONFIRMED')
            intent.phase = 'waiting-boot'
            await persistProgress(tx, host, state, intent, result.plan, 'maintaining', null, 30_000)
          }
        }, { maxWait: 3000, timeout: 8000 })
        if (action === 'reboot') await deps.invalidate(hostId)
      } else if (pending.decision === 'verify' || pending.decision === 'complete') {
        await deps.invalidate(hostId)
        const context = await prisma.$transaction(tx => currentIntent(tx, hostId, deps, pending.intent.requestId, enrollment), { maxWait: 3000, timeout: 8000 })
        const authorize = async () => { await prisma.$transaction(tx => currentIntent(tx, hostId, deps, pending.intent.requestId, enrollment), { maxWait: 3000, timeout: 8000 }) }
        const verifiedReport = await bootProof(prisma, context.host, deps, context.intent, pending.receipt.bootId, enrollment, authorize)
        await authorize()
        let activated: HostKernelReceipt, reconciliation: HostKernelReconciliationReceipt | undefined
        try { activated = checkReceipt(context.host, context.intent, await deps.command(context.host, originalOperation(context.intent, 'verify'))) }
        catch (error) {
          const reason = code(error)
          if (['HARDENING_KERNEL_PACKAGE_INVENTORY_CHANGED', 'HARDENING_KERNEL_PREPARE_CHANGED'].includes(reason)) {
            if (!deps.recoveryCommand) throw Error(HOST_KERNEL_CHANNEL_UPGRADE_REQUIRED)
            await authorize()
            reconciliation = readHostKernelReconciliationReceipt(await deps.recoveryCommand(context.host, recoveryOperation(context.intent, 'reconcile')))
            activated = checkReceipt(context.host, context.intent, reconciliation.kernel)
          } else if (reason === 'HARDENING_KERNEL_BOOT_MISMATCH') {
            await emptyHost(prisma, context.host, deps, context.intent)
            await authorize()
            const rolled = checkReceipt(context.host, context.intent, await deps.command(context.host, originalOperation(context.intent, 'rollback')))
            if (rolled.phase !== 'rolled-back' || rolled.bootId === context.intent.bootId) throw Error('HARDENING_KERNEL_ROLLBACK_INCOMPLETE')
            await prisma.$transaction(async tx => {
              const current = await currentIntent(tx, hostId, deps, pending.intent.requestId, enrollment)
              current.intent.phase = 'aborted'; current.intent.rebootIssued = false; delete current.intent.error
              await persistProgress(tx, current.host, { ...current.state, environment: verifiedReport.preflight }, current.intent, rolled.plan, 'retry', 'HARDENING_KERNEL_INSTALLED_BOOT_REQUIRED', HOST_KERNEL_RETRY_DELAY)
            }, { maxWait: 3000, timeout: 8000 })
            return
          } else throw error
        }
        if (activated.phase !== 'activated' || activated.bootId !== pending.receipt.bootId) throw Error('HARDENING_KERNEL_BOOT_UNCONFIRMED')
        // Root activation is only one component. Complete current inspection
        // before recording verification, and keep a fence until root-owner ack.
        const finalReport = await bootProof(prisma, context.host, deps, context.intent, activated.bootId, enrollment, authorize)
        await prisma.$transaction(async tx => {
          const current = await currentIntent(tx, hostId, deps, pending.intent.requestId, enrollment)
          const agent = await tx.hostAgent.findUnique({ where: { hostId }, select: { enabled: true, lastSeenAt: true, lastReport: true } })
          if (!agent?.enabled || !agent.lastSeenAt || agent.lastSeenAt.getTime() > Date.now() + 1000 || Date.now() - agent.lastSeenAt.getTime() > 90_000 ||
              record(record(agent.lastReport).metrics).bootId !== activated.bootId || deps.held()) throw Error('HARDENING_KERNEL_RECONNECT_INCOMPLETE')
          current.intent.phase = deps.recoveryCommand ? 'restoring' : 'verified'; delete current.intent.error
          if (deps.recoveryCommand) current.intent.finalization = { version: 1, bootId: activated.bootId, proofHash: reconciliation?.proofHash || zero, checkedAt: new Date().toISOString(), status: 'pending' }
          await persistProgress(tx, current.host, { ...current.state, environment: finalReport.preflight }, current.intent, activated.plan, 'activated', null, 6 * 60 * 60_000)
        }, { maxWait: 3000, timeout: 8000 })
        if (deps.recoveryCommand) await releaseVerifiedKernelOwner(hostId, pending.intent.requestId, deps, enrollment)
      }
    } catch (error) {
      if (!original) throw error
      if (deps.held()) return
      await prisma.$transaction(async tx => {
        await tx.$executeRaw`SET LOCAL lock_timeout='2s'`
        await tx.$queryRaw`SELECT id FROM hosts WHERE id=${hostId} FOR NO KEY UPDATE`
        const host = await tx.host.findUnique({ where: { id: hostId }, include })
        if (!host || !enrollmentOwns(host, enrollment)) return
        const state = record(host.securityHardening), intent = readHostKernelIntent(state.maintenance)
        if (intent.requestId !== original!.requestId || intent.identityHash !== hardeningIdentityHash(host)) return
        const reason = code(error)
        intent.error = reason
        if (['HARDENING_IDENTITY_CHANGED', 'HARDENING_KERNEL_JOURNAL_CONFLICT', 'HARDENING_KERNEL_PLAN_CHANGED', 'HARDENING_KERNEL_CACHE_CHANGED'].includes(reason)) intent.phase = 'blocked'
        if (!intent.rebootIssued && ['HARDENING_KERNEL_STEP_TIMEOUT', 'HARDENING_KERNEL_PREPARE_FAILED'].includes(reason))
          intent.preparationRetries = Math.min(HOST_KERNEL_MAX_PREPARATION_RETRIES, (intent.preparationRetries || 0) + 1)
        let plan: HostKernelInspection | null = null
        try { if (record(state.kernel).plan) plan = readHostKernelInspection(record(state.kernel).plan) } catch { /* keep fixed error only */ }
        const waitingChannel = reason === HOST_KERNEL_CHANNEL_UPGRADE_REQUIRED
        await persistProgress(tx, host, state, intent, plan,
          waitingChannel ? 'waiting-channel' : 'retry', reason, waitingChannel ? HOST_KERNEL_CHANNEL_RECHECK_DELAY : 30_000)
      }, { maxWait: 3000, timeout: 8000 })
    }
  })
}
