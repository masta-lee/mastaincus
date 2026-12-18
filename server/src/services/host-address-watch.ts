import type { Prisma } from '@prisma/client'
import { prisma } from '../db/prisma.js'
import { lockCurrentHostAgent, type HostAgentRecord } from '../lib/host-agent-credentials.js'
import { hostAddressObservation, hostAddressReport, publicAddressSource, sealHostAddressObservation, type HostAddressObservation, type HostAddressReport } from '../lib/host-address-observation.js'
import { isOnboardingPublicIPv4 } from '../lib/host-onboarding.js'
import { hostMaintenanceBlocked } from '../lib/host-maintenance-gate.js'
import { publicIpState } from '../lib/host-public-ip.js'
import { orderedPublicIpv6, publicIpv6State } from '../lib/host-public-ipv6.js'
import { recoveryHeld } from './platform-backup-core.js'

type AgentAuthority = Pick<HostAgentRecord, 'id' | 'hostId' | 'agentId' | 'secretHash' | 'secretEncrypted' | 'enabled' | 'status'>
type Event = { agent: AgentAuthority; report: HostAddressReport; source: string; signedAt: number; receivedAt: number; retryAt: number; bytes: number }
const pending = new Map<number, Event>()
let queuedBytes = 0, stopped = true, timer: ReturnType<typeof setTimeout> | undefined, running: Promise<void> | undefined
export function enqueueHostAddressObservation(agent: AgentAuthority, raw: unknown, source: string, signedAt: number, receivedAt = Date.now()): boolean {
  let report: HostAddressReport | null
  try { report = hostAddressReport(raw, signedAt, receivedAt) } catch { return false }
  const ip = publicAddressSource(source)
  if (!report || !ip || (report.ipv4ProbeFailed && isOnboardingPublicIPv4(ip))) return false
  const old = pending.get(agent.hostId)
  if (old && old.signedAt >= signedAt) return true
  const bytes = Buffer.byteLength(JSON.stringify(report)) + 1024
  if ((!old && pending.size >= 5000) || queuedBytes - (old?.bytes ?? 0) + bytes > 8 * 1024 * 1024) return false
  const authority: AgentAuthority = { id: agent.id, hostId: agent.hostId, agentId: agent.agentId, secretHash: agent.secretHash, secretEncrypted: agent.secretEncrypted, enabled: agent.enabled, status: agent.status }
  pending.set(agent.hostId, { agent: authority, report, source: ip, signedAt, receivedAt, retryAt: 0, bytes }); queuedBytes += bytes - (old?.bytes ?? 0)
  return true
}
export async function recordHostAddressObservation(event: Omit<Event, 'retryAt' | 'bytes'>) {
  if (recoveryHeld() || Date.now() - event.receivedAt > 90000) return
  await prisma.$transaction(async tx => {
    await tx.$executeRaw`SET LOCAL lock_timeout = '1s'`
    await lockCurrentHostAgent(tx, event.agent, 'host')
    if (recoveryHeld() || Date.now() - event.receivedAt > 90000) return
    const host = await tx.host.findUniqueOrThrow({ where: { id: event.agent.hostId }, include: { onboardingNode: true } })
    const node = host.onboardingNode
    if (!host.singleTenant || !host.serverFingerprint || !node || node.status !== 'succeeded' || node.deletedAt || node.id !== event.report.nodeId ||
        !node.managementIp || !node.nodePublicKey || !node.sshFingerprint || hostMaintenanceBlocked(host.securityHardening)) return
    const previous = hostAddressObservation(host.publicIpSync, host.id, host.serverFingerprint)
    if (previous && previous.nodeId !== node.id) return
    if (previous && event.signedAt <= previous.signedAt && event.receivedAt - Date.parse(previous.checkedAt) < 90000) return
    const at = new Date(event.receivedAt).toISOString(), state = publicIpState(host.publicIpSync)
    const observation: HostAddressObservation = previous ? { ...previous, checkedAt: at, signedAt: event.signedAt } : {
      version: 1, hostId: host.id, nodeId: node.id, serverFingerprint: host.serverFingerprint, checkedAt: at, signedAt: event.signedAt,
      ipv4: state.observedIp || host.natPublicIp, ipv4State: 'observed', ipv4CheckedAt: state.managementCheckedAt,
      ipv4Failures: 0, firstIpv4FailureAt: null, ipv6: [], ipv6Known: false, vnicId: null, mac: null, privateIp: null
    }
    if (isOnboardingPublicIPv4(event.source)) {
      observation.ipv4 = event.source; observation.ipv4State = 'observed'; observation.ipv4CheckedAt = at; observation.ipv4Failures = 0; observation.firstIpv4FailureAt = null
    } else if (event.report.ipv4ProbeFailed) {
      observation.firstIpv4FailureAt ??= at; observation.ipv4Failures = Math.min(100, observation.ipv4Failures + 1)
      if (observation.ipv4Failures >= 3 && event.receivedAt - Date.parse(observation.firstIpv4FailureAt) >= 60000 &&
          event.receivedAt - (Date.parse(observation.ipv4CheckedAt || '') || 0) >= 180000) {
        observation.ipv4 = null; observation.ipv4State = 'unconfirmed'
      }
    }
    const automaticIpv4 = state.settings.mode === 'auto'
    const ipv4Changed = automaticIpv4 && observation.ipv4State === 'observed' && Boolean(observation.ipv4) && observation.ipv4 !== host.natPublicIp
    if (automaticIpv4) {
      if (observation.ipv4State === 'unconfirmed') { state.observedIp = null; state.candidateIp = null; state.status = 'pending'; state.error = 'IP_ADDRESS_UNCONFIRMED' }
      else if (observation.ipv4) {
        const newCandidate = state.observedIp !== observation.ipv4 || state.candidateIp !== observation.ipv4
        state.observedIp = observation.ipv4; state.candidateIp = observation.ipv4
        if ((ipv4Changed && newCandidate) || state.error === 'IP_ADDRESS_UNCONFIRMED') { state.nextCheckAt = new Date(0).toISOString(); state.status = 'pending'; state.error = null; state.retryAttempts = 0 }
      }
    }
    const automaticIpv6 = host.ipv6Mode === 3 && !host.ipv6Subnet
    const vnic = event.report.vnics?.filter(item => item.privateIp === host.natBindIp)
    if (vnic && vnic.length === 1 && (!observation.vnicId || observation.vnicId === vnic[0]!.vnicId && observation.mac === vnic[0]!.mac && observation.privateIp === vnic[0]!.privateIp)) {
      observation.ipv6 = vnic[0]!.ipv6; observation.ipv6Known = automaticIpv6
      observation.vnicId = vnic[0]!.vnicId; observation.mac = vnic[0]!.mac; observation.privateIp = vnic[0]!.privateIp
    } else if (!automaticIpv6) observation.ipv6Known = false
    const ipv6 = publicIpv6State(host.publicIpv6Sync)
    if (observation.ipv6Known) {
      const addresses = orderedPublicIpv6(observation.ipv6, ipv6.primary)
      if (JSON.stringify(addresses) !== JSON.stringify(ipv6.addresses)) { ipv6.changedAt = at; ipv6.status = addresses.length ? 'pending' : 'synced'; ipv6.error = null }
      if (!addresses.length) { ipv6.status = 'synced'; ipv6.error = null }
      ipv6.addresses = addresses; ipv6.primary = addresses[0] ?? null; ipv6.checkedAt = at
    }
    await tx.host.update({ where: { id: host.id }, data: {
      publicIpSync: { ...state, addressObservation: sealHostAddressObservation(observation) } as unknown as Prisma.InputJsonValue,
      ...(ipv4Changed ? { publicIpSyncBlocked: true } : {}),
      ...(observation.ipv6Known ? { natPublicIpv6: ipv6.primary, publicIpv6Sync: ipv6 as unknown as Prisma.InputJsonValue,
        ...(!ipv6.addresses.length ? { natBindIpv6: null } : {}) } : {})
    } })
  }, { timeout: 5000, maxWait: 1000 })
}
export async function flushHostAddressObservations() {
  if (recoveryHeld()) return
  const due = [...pending.values()].filter(event => event.retryAt <= Date.now()).slice(0, 32)
  let index = 0
  await Promise.all(Array.from({ length: Math.min(4, due.length) }, async () => {
    while (index < due.length && !recoveryHeld()) {
      const event = due[index++]!
      if (pending.get(event.agent.hostId) !== event) continue
      pending.delete(event.agent.hostId); queuedBytes -= event.bytes
      try { await recordHostAddressObservation(event) }
      catch (error) {
        if (error instanceof Error && error.message === 'AGENT_DISABLED') continue
        if (!pending.has(event.agent.hostId) && pending.size < 5000 && queuedBytes + event.bytes <= 8 * 1024 * 1024 && Date.now() - event.receivedAt < 90000) {
          event.retryAt = Date.now() + 15000; pending.set(event.agent.hostId, event); queuedBytes += event.bytes
        }
        console.warn('[HostAddress] Observation deferred for host #' + event.agent.hostId + '; original host and customer protection retained')
      }
    }
  }))
}
export function startHostAddressWatch() {
  if (!stopped) return; stopped = false
  const tick = () => {
    running = flushHostAddressObservations().catch(() => console.warn('[HostAddress] Observation check deferred')).finally(() => {
      running = undefined; if (!stopped) { timer = setTimeout(tick, 1000); timer.unref() }
    })
  }
  timer = setTimeout(tick, 1000); timer.unref()
}
export async function stopHostAddressWatch() { stopped = true; clearTimeout(timer); await running; pending.clear(); queuedBytes = 0 }
