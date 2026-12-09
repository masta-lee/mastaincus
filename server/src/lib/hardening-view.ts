import { SECURITY_HARDENING_REVISION, hardeningFailure, hardeningDiagnostic, hardeningPhaseLabel, type HardeningPhase } from './security-hardening.js'
import { hostMaintenanceBlocked } from './host-maintenance-gate.js'
import { readHostMaintenanceIntent, type HostMaintenanceIntent } from './host-maintenance-plan.js'
import { HOST_KERNEL_MAINTENANCE_RECIPE, HOST_KERNEL_STATE_REVISION, readHostKernelIntent, readHostKernelInspection, type HostKernelInspection } from './host-kernel-maintenance-plan.js'

const record = (value: unknown): Record<string, unknown> => value && typeof value === 'object' && !Array.isArray(value) ? value as Record<string, unknown> : {}
const phases: HardeningPhase[] = ['authority','inventory','runtime','host-inspection','customer-ssh','receipt','finished']
const date = (value: unknown) => typeof value === 'string' && value.length <= 32 && Number.isFinite(Date.parse(value)) ? new Date(value).toISOString() : null
const count = (value: unknown) => Number.isSafeInteger(value) && Number(value) >= 0 && Number(value) <= 1000000 ? Number(value) : 0
const reason = (value: unknown) => typeof value === 'string' && value.length > 0 ? hardeningFailure(new Error(value)).reason || null : null
const uuid = /^[a-f0-9]{8}-(?:[a-f0-9]{4}-){3}[a-f0-9]{12}$/
const digest = /^[a-f0-9]{64}$/
type DiagnosticSource = 'maintenance' | 'kernel' | 'compatibility' | 'inspection'
export function hardeningPublicView(value: unknown) {
  const state = record(value), nextCheckAt = date(state.nextCheckAt)
  const current = state.revision === SECURITY_HARDENING_REVISION
  const status = typeof state.status === 'string' && ['retry','needs-maintenance','verified'].includes(state.status) ? state.status : 'pending'
  const phase = phases.includes(state.phase as HardeningPhase) ? state.phase as HardeningPhase : null
  const fresh = current && nextCheckAt !== null && Date.parse(nextCheckAt) > Date.now()
  const check = (input: unknown) => {
    const row = record(input)
    return { status: typeof row.status === 'string' && ['verified','not-applicable','retry','needs-maintenance'].includes(row.status) ? row.status : 'retry',
      reason: reason(row.reason) }
  }
  const host = record(state.host), diagnostic = record(state.diagnostic), environment = record(state.environment)
  const maintenance = record(state.maintenance), kernel = record(state.kernel), compatibility = record(state.incusCompat)
  const hasMaintenance = state.maintenance !== undefined && state.maintenance !== null
  const hasKernel = state.kernel !== undefined && state.kernel !== null
  const hasCompatibility = state.incusCompat !== undefined && state.incusCompat !== null
  let intent: HostMaintenanceIntent | null = null
  if (hasMaintenance) {
    try {
      if (maintenance.recipe === HOST_KERNEL_MAINTENANCE_RECIPE) intent = readHostKernelIntent(state.maintenance)
      else if (['alpine-apparmor-extlinux-v1','alpine-apparmor-grub-v1'].includes(String(maintenance.recipe))) intent = readHostMaintenanceIntent(state.maintenance)
    } catch { /* Unknown or invalid receipts remain blocked; never invent terminal proof. */ }
  }
  const history = (intent?.history || []).map(event => ({ phase:event.phase, at:event.at, reason:reason(event.reason) }))
  const finalization = intent?.recipe === HOST_KERNEL_MAINTENANCE_RECIPE ? record(maintenance.finalization) : {}
  const finalizationPending = finalization.status === 'pending'
  const awaitingFinalAcknowledgement = finalizationPending && !!intent && ['restoring','verified'].includes(intent.phase) && intent.rebootIssued
  const activeMaintenance = hasMaintenance && (!intent || !['verified','aborted'].includes(intent.phase) || finalizationPending)
  let kernelPlan: HostKernelInspection | null = null
  let kernelPlanValid = kernel.plan === null
  if (hasKernel && kernel.plan !== null) {
    try { kernelPlan = readHostKernelInspection(kernel.plan); kernelPlanValid = true } catch { /* No raw plan fields are exposed. */ }
  }
  const kernelValid = kernel.revision === HOST_KERNEL_STATE_REVISION && typeof kernel.identityHash === 'string' && digest.test(kernel.identityHash) &&
    typeof kernel.status === 'string' && ['available','up-to-date','waiting-empty','waiting-native','waiting-channel','maintaining','activated','retry','blocked'].includes(kernel.status) &&
    date(kernel.checkedAt) !== null && date(kernel.nextCheckAt) !== null && kernelPlanValid
  const compatibilityValid = compatibility.version === 1 && typeof compatibility.requestId === 'string' && uuid.test(compatibility.requestId) &&
    typeof compatibility.hostIdentity === 'string' && digest.test(compatibility.hostIdentity) && typeof compatibility.binaryHash === 'string' && digest.test(compatibility.binaryHash) &&
    typeof compatibility.phase === 'string' && ['prepared','verified'].includes(compatibility.phase) && Array.isArray(compatibility.instances) && compatibility.instances.every(input => {
      const row = record(input)
      return Number.isSafeInteger(row.id) && Number(row.id) > 0 && Number(row.id) <= 2147483647 && typeof row.name === 'string' &&
        /^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,62}$/.test(row.name) && typeof row.uuid === 'string' && uuid.test(row.uuid) && typeof row.state === 'string' && ['Running','Stopped'].includes(row.state)
    })
  const kernelReason = reason(kernel.reason) || reason(kernelPlan?.reason)
  const compatibilityReason = reason(compatibility.error) || reason(compatibility.reason)
  const diagnose = (code: string, source: DiagnosticSource, failurePhase: HardeningPhase = 'host-inspection', forceFailure = false, nextActionKey?: string) => {
    const result = hardeningDiagnostic(code, failurePhase)
    return { ...result, source, kind: forceFailure || result.action !== 'wait' ? 'failure' as const : 'waiting' as const,
      ...(nextActionKey ? { nextActionKey } : {}) }
  }
  const finalizing = (source: DiagnosticSource = 'maintenance') => ({
    ...diagnose('HARDENING_KERNEL_RECONCILIATION_REQUIRED',source,'host-inspection',false,'maintenanceFinalizing'),
    action:'wait' as const,kind:'waiting' as const
  })
  const maintenanceReason = reason(maintenance.error)
  const inspectionReason = reason(diagnostic.reason) || reason(state.error)
  // Prefer a current maintenance failure, then compatibility failure, over an
  // old initial check. A successful prepared phase is waiting, not a failure.
  const maintenanceFailure = hasMaintenance && !intent ? diagnose(maintenance.recipe === HOST_KERNEL_MAINTENANCE_RECIPE ? 'HARDENING_KERNEL_RESULT_UNKNOWN' : 'HARDENING_JOURNAL_CONFLICT','maintenance','host-inspection',true) :
    activeMaintenance && maintenanceReason ? awaitingFinalAcknowledgement && maintenanceReason === 'HARDENING_KERNEL_RECONCILIATION_REQUIRED' ? finalizing() : diagnose(maintenanceReason,'maintenance') : null
  const kernelFailure = hasKernel && !kernelValid ? diagnose(kernelReason || 'HARDENING_KERNEL_RESULT_UNKNOWN','kernel','host-inspection',true) :
    kernelReason && !['up-to-date','activated'].includes(String(kernel.status)) ? awaitingFinalAcknowledgement && kernelReason === 'HARDENING_KERNEL_RECONCILIATION_REQUIRED' ? finalizing('kernel') : diagnose(kernelReason,'kernel') : null
  const compatibilityFailure = hasCompatibility && !compatibilityValid ? diagnose(compatibilityReason || 'HARDENING_JOURNAL_CONFLICT','compatibility','host-inspection',true) :
    compatibilityReason && compatibility.phase !== 'verified' ? diagnose(compatibilityReason,'compatibility') : null
  const waitingKey = intent?.phase === 'restoring' ? 'maintenanceRestoring' : ['reboot-intent','waiting-boot'].includes(intent?.phase || '') ? 'maintenanceBoot' : 'maintenancePrepared'
  const failure = [maintenanceFailure,kernelFailure,compatibilityFailure].find(issue => issue?.kind === 'failure') ||
    maintenanceFailure || kernelFailure || compatibilityFailure ||
    (activeMaintenance ? awaitingFinalAcknowledgement ? finalizing() : intent?.phase === 'blocked' ? diagnose(inspectionReason || 'HARDENING_REMOTE_RESULT_UNKNOWN','maintenance','host-inspection',true) :
      diagnose('HARDENING_MAINTENANCE_PENDING','maintenance','host-inspection',false,waitingKey) : null) ||
    (hasCompatibility && compatibility.phase === 'prepared' ? diagnose('HARDENING_MAINTENANCE_PENDING','compatibility','host-inspection',false,'compatibilityWait') : null) ||
    (inspectionReason ? diagnose(inspectionReason,'inspection',phases.includes(diagnostic.phase as HardeningPhase) ? diagnostic.phase as HardeningPhase : phase || 'authority') : null)
  const maintenanceBlocked = hostMaintenanceBlocked(state)
  const maintenanceFailed = maintenance.phase === 'blocked' || Boolean(failure && failure.source !== 'inspection' && failure.kind === 'failure')
  const safeNumber = (key: string, max = Number.MAX_SAFE_INTEGER) => typeof environment[key] === 'number' &&
    Number.isFinite(environment[key]) && Number(environment[key]) >= 0 && Number(environment[key]) <= max ? environment[key] as number : null
  return {
    revision: current ? SECURITY_HARDENING_REVISION : null, status: maintenanceFailed ? 'needs-maintenance' : status === 'verified' && (!fresh || phase !== 'finished' || maintenanceBlocked) ? 'pending' : status,
    fresh, attempts: count(state.attempts), updateAttempts: count(state.updateAttempts), checkedAt: date(state.checkedAt), nextCheckAt,
    phase, phaseLabel: phase ? hardeningPhaseLabel(phase) : null, maintenanceBlocked,
    host: Object.keys(host).length ? { apparmor: check(host.apparmor), ssh: check(host.ssh), preflight: check(host.preflight) } : null,
    instances: (Array.isArray(state.instances) ? state.instances : []).slice(0,1).flatMap(input => {
      const row=record(input)
      return Number.isSafeInteger(row.instanceId) && Number(row.instanceId)>0 && Number(row.instanceId)<=2147483647 ?
        [{ instanceId: Number(row.instanceId),isolation:check(row.isolation),ssh:check(row.ssh) }] : []
    }),
    environment: Object.keys(environment).length ? {
      architecture: ['x86_64','aarch64'].includes(String(environment.architecture)) ? String(environment.architecture) : null,
      pageSize: [4096,16384,65536].includes(Number(environment.pageSize)) ? Number(environment.pageSize) : null,
      memoryAvailableKiB: safeNumber('memoryAvailableKiB'), memoryPressure:safeNumber('memoryPressure',100),
      rootAvailableBytes:safeNumber('rootAvailableBytes'),rootAvailableInodes:safeNumber('rootAvailableInodes'),
      rootReadonly:typeof environment.rootReadonly==='boolean'?environment.rootReadonly:null,
      packageBusy:typeof environment.packageBusy==='boolean'?environment.packageBusy:null,
      apparmorKernelSupport:typeof environment.apparmorKernelSupport==='boolean'?environment.apparmorKernelSupport:null,
      apparmorBootDisabled:typeof environment.apparmorBootDisabled==='boolean'?environment.apparmorBootDisabled:null,
      apparmorActive:typeof environment.apparmorActive==='boolean'?environment.apparmorActive:null,
      bootloader:['grub','extlinux','systemd-boot'].includes(String(environment.bootloader))?String(environment.bootloader):'unknown'
    }:null,
    diagnostic: failure ? { phase:failure.phase, reason:failure.reason, action:failure.action, source:failure.source, kind:failure.kind,
      ...(failure.nextActionKey ? { nextActionKey:failure.nextActionKey } : {}),
      instanceId:failure.source === 'inspection' && Number.isSafeInteger(diagnostic.instanceId)&&Number(diagnostic.instanceId)>0&&Number(diagnostic.instanceId)<=2147483647?Number(diagnostic.instanceId):null }:null,
    maintenance:hasMaintenance?{
      phase:intent?.phase || 'blocked', startedAt:date(maintenance.startedAt),deadline:date(maintenance.deadline),rebootIssued:maintenance.rebootIssued===true,
      history, reason:maintenanceReason,
      ...(finalization.status === 'pending' || finalization.status === 'released' ? {finalization:{status:finalizationPending?'pending' as const:'released' as const,checkedAt:date(finalization.checkedAt)}} : {})
    }:null,
    kernel:hasKernel?{
      status:kernelValid?String(kernel.status):'blocked', reason:kernelReason || (!kernelValid?'HARDENING_KERNEL_RESULT_UNKNOWN':null),
      checkedAt:date(kernel.checkedAt),nextCheckAt:date(kernel.nextCheckAt),
      runningRelease:kernelValid?kernelPlan?.runningRelease || null:null,candidateRelease:kernelValid?kernelPlan?.candidateRelease || null:null
    }:null,
    compatibility:hasCompatibility?{phase:compatibilityValid?String(compatibility.phase):'blocked',reason:compatibilityReason || (!compatibilityValid?'HARDENING_JOURNAL_CONFLICT':null)}:null
  }
}
