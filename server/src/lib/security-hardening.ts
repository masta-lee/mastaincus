export const SECURITY_HARDENING_REVISION = 'customer-hardening-v4'
export const SECURITY_HARDENING_ENABLED_KEY = 'automatic_security_hardening'
export const SSH_JOURNAL_POLICY_REVISION = 'completed-ssh-library-policy-v3'
export type HardeningPhase = 'authority' | 'inventory' | 'runtime' | 'host-inspection' | 'customer-ssh' | 'receipt' | 'finished'
export type HardeningDiagnostic = {
  phase: HardeningPhase; reason: string; instanceId?: number; action: 'wait' | 'inspect' | 'blocked'; nextAction: string; nextActionKey?: string
}
export type HardeningCheck = { status: 'verified' | 'not-applicable' | 'retry' | 'needs-maintenance'; reason?: string }
export type HardeningState = {
  revision: string; status: 'verified' | 'retry' | 'needs-maintenance'; attempts: number; checkedAt: string; nextCheckAt: string
  updateAttempts?: number
  identityHash?: string
  remoteRequestId?: string
  incusCompat?: unknown
  maintenance?: unknown
  kernel?: unknown
  phase?: HardeningPhase; diagnostic?: HardeningDiagnostic
  leaseToken?: string; host?: { apparmor: HardeningCheck; ssh: HardeningCheck; preflight?: HardeningCheck }
  leaseUntil?: string
  environment?: import('../services/host-security-inspection.js').HostHardeningPreflight
  instances?: Array<{ instanceId: number; isolation: HardeningCheck; ssh: HardeningCheck }>
  error?: string
  journalPolicyRevision?: string
}
// Refresh a healthy receipt ahead of expiry without manufacturing new trust.
// The old expiry remains effective until the full read-only pass succeeds.
export function hardeningReceiptRenewalDue(value: Partial<HardeningState>, now = Date.now()): boolean {
  const expires = Date.parse(value.nextCheckAt || '')
  const lease = Date.parse(value.leaseUntil || '')
  return value.revision === SECURITY_HARDENING_REVISION && value.status === 'verified' && value.phase === 'finished' &&
    Number.isFinite(expires) && expires > now && expires - now <= 6 * 3600000 &&
    (!value.leaseToken || Number.isFinite(lease) && lease <= now)
}
/** A new verified listener policy gets one read-only inspection. Preserve the
 * prior receipt until it finishes; neither a version marker nor a lease grants
 * permission to change host SSH or bypass unknown/expired admission evidence. */
export function hardeningListenerPolicyInspectionDue(value: Partial<HardeningState>, now = Date.now()): boolean {
  const expiry = Date.parse(value.nextCheckAt || ''), lease = Date.parse(value.leaseUntil || '')
  return value.revision === SECURITY_HARDENING_REVISION && value.status === 'verified' && value.phase === 'finished' &&
    value.journalPolicyRevision !== SSH_JOURNAL_POLICY_REVISION && Number.isFinite(expiry) && expiry > now &&
    (!value.leaseToken || Number.isFinite(lease) && lease <= now)
}
/** Recheck the old completed-journal comparison once after its repair ships.
 * This only bypasses scheduling; remote identity and file checks still decide. */
export function hardeningJournalReadyForRetry(value: Partial<HardeningState>): boolean {
  return value.status === 'needs-maintenance' && value.error === 'HARDENING_JOURNAL_CONFLICT' &&
    value.journalPolicyRevision !== SSH_JOURNAL_POLICY_REVISION
}
// Fixed display codes only. These mappings do not grant a maintenance action,
// change a receipt, or relax the existing identity/boot/inventory gates.
const maintenanceNextActions = {
  reconcile: '沿原请求核对已启动内核、原准备快照与全部包/引导/模块证据；仅支持该原任务的受信补验通过后才能继续，不修改原 hash、不清回执或再次重启',
  packages: '只读比较当前完整软件包清单与原准备快照，核官方签名和来源；更新者未确认，不推断变更合法，不覆盖原快照或解除门禁',
  bootFiles: '只读核原引导文件、参数、DTB 与备份的内容和权限；差异未解决前保留原回执，不重写启动配置或再次重启',
  modules: '逐文件核候选模块、元数据、权限与原签名包；缺项或差异未通过前不把新启动标为已验证',
  originalRequest: '查询原请求与持久回执，核原身份、实际启动及回退结果；不因超时重做准备，不重复重启，原期限和屏障保持',
  owner: '只读核共享锁与持久更新所有者；所有者不明或与原请求冲突时保留门禁，不抢占、不删除锁或回执',
  writeWait: '等待当前受信更新者结束，再沿原请求重新核锁、身份和清单；排队不代表允许写入，原预算与期限不延长',
  empty: '等待客户与在途操作按原流程完成；重新核当前占用后再决定维护，不停止、迁移或删除客户来腾空宿主',
  channel: '沿原受信组件升级流程补齐所需维护/补验能力，再查询同一原请求；旧组件未支持时不下发新动作',
  native: '保留原客户和启动记录；该系统、架构与方案完成独立原生启动及回退验收前，不启用新的自动维护',
  resources: '只读复查资源、时间、DNS 和 Incus 实际就绪情况；条件恢复后按原请求续接，不清理客户数据或改变客户网络',
  evidence: '只读核原身份、完整签名包、工具和准备/回退证据；缺证据或差异未解决前不继续写入，也不把维护标绿'
} as const
// status, diagnostic action, fixed description, fixed next-action key.
const maintenanceDiagnostics: Readonly<Record<string, readonly ['retry' | 'needs-maintenance', HardeningDiagnostic['action'], string, keyof typeof maintenanceNextActions]>> = Object.freeze({
  HARDENING_KERNEL_PREPARE_CHANGED: ['needs-maintenance','blocked','原准备 hash、软件包清单、引导文件或模块与记录不一致；补验未完成，更新者未确认','reconcile'],
  HARDENING_KERNEL_PACKAGE_INVENTORY_CHANGED: ['needs-maintenance','blocked','当前完整软件包清单与原准备快照不同；更新者未确认，不能据此认定合法','packages'],
  HARDENING_KERNEL_BOOT_FILES_CHANGED: ['needs-maintenance','blocked','引导文件或其内容、权限与原准备证据不同','bootFiles'],
  HARDENING_KERNEL_MODULES_CHANGED: ['needs-maintenance','blocked','候选内核模块或其完整文件证据与原记录不同','modules'],
  HARDENING_KERNEL_RECONCILIATION_REQUIRED: ['needs-maintenance','blocked','原内核维护仍需绑定同一请求的完整受信补验或收尾确认，当前尚未完成','reconcile'],
  HARDENING_KERNEL_RECONCILIATION_INVALID: ['needs-maintenance','blocked','原内核维护补验的身份、范围或证据无效，未解除门禁','reconcile'],
  HARDENING_MAINTENANCE_OWNER_CONFLICT: ['needs-maintenance','blocked','持久更新所有者与当前维护不一致或无法确认，未抢占写入','owner'],
  HARDENING_MAINTENANCE_WRITE_DEFERRED: ['retry','wait','当前维护写入已延后，等待受信更新者结束后复核','writeWait'],
  HARDENING_KERNEL_CHANNEL_UPGRADE_REQUIRED: ['retry','wait','原受信组件尚不具备所需内核维护能力','channel'],
  HARDENING_KERNEL_NATIVE_ACCEPTANCE_REQUIRED: ['needs-maintenance','blocked','当前内核方案尚未完成该系统与架构的原生启动及回退验收','native'],
  HARDENING_KERNEL_HOST_OCCUPIED: ['retry','wait','宿主仍有客户或在途交付，等待原流程，不强行腾空','empty'],
  HARDENING_KERNEL_HOST_BUSY: ['retry','wait','宿主仍有未完成操作，内核维护暂缓','empty'],
  HARDENING_KERNEL_SOURCE_PREPARED: ['retry','wait','原内核准备记录仍在，先按同一请求续接','originalRequest'],
  HARDENING_KERNEL_OTHER_MAINTENANCE: ['retry','wait','另一项宿主维护仍未结束，当前请求等待','writeWait'],
  HARDENING_KERNEL_REMOTE_UNKNOWN: ['retry','inspect','未取得原内核维护的明确远端结果','originalRequest'],
  HARDENING_KERNEL_RESULT_UNKNOWN: ['retry','inspect','内核维护回执结构、身份或证据未能确认','originalRequest'],
  HARDENING_KERNEL_RECONNECT_INCOMPLETE: ['retry','inspect','新启动后的原身份、管理连接或完整就绪复核尚未通过','originalRequest'],
  HARDENING_KERNEL_PREPARE_INCOMPLETE: ['retry','inspect','原内核准备尚未完成或未取得完整回执','originalRequest'],
  HARDENING_KERNEL_PREPARE_FAILED: ['retry','inspect','原内核准备执行未完成，先核实际结果','originalRequest'],
  HARDENING_KERNEL_STEP_TIMEOUT: ['retry','inspect','原内核维护步骤超时，不据此认定远端已停止','originalRequest'],
  HARDENING_KERNEL_CHILD_PENDING: ['retry','wait','原内核维护子进程仍待确认，保持原请求等待','originalRequest'],
  HARDENING_KERNEL_PREPARATION_ABORTED: ['retry','inspect','原内核准备已撤销，仍需核回退与再次准备条件','originalRequest'],
  HARDENING_KERNEL_INSTALLED_BOOT_REQUIRED: ['retry','wait','已安装内核与当前启动不一致，等待原维护流程核验','originalRequest'],
  HARDENING_KERNEL_JOURNAL_CONFLICT: ['needs-maintenance','blocked','内核持久回执与原请求或身份不一致','originalRequest'],
  HARDENING_KERNEL_PLAN_CHANGED: ['needs-maintenance','blocked','内核候选计划与原请求绑定的计划不一致','evidence'],
  HARDENING_KERNEL_PACKAGE_PLAN_CHANGED: ['needs-maintenance','blocked','官方包候选或完整包计划与原准备计划不一致','packages'],
  HARDENING_KERNEL_CACHE_CHANGED: ['needs-maintenance','blocked','原签名包缓存的内容或文件证据发生变化','packages'],
  HARDENING_KERNEL_CACHE_UNKNOWN: ['needs-maintenance','blocked','原签名包缓存证据不完整，无法确认','packages'],
  HARDENING_KERNEL_SOURCE_CHANGED: ['needs-maintenance','blocked','受信工具、软件源或原固定基线发生变化','evidence'],
  HARDENING_KERNEL_CONFIGURATION_CHANGED: ['needs-maintenance','blocked','原配置或受保护的启动基线发生变化','bootFiles'],
  HARDENING_KERNEL_BOOT_ARGUMENTS_CHANGED: ['needs-maintenance','blocked','受保护的原启动参数发生变化','bootFiles'],
  HARDENING_KERNEL_UNTRUSTED_PATH: ['needs-maintenance','blocked','维护文件路径、类型、所有者或权限不可信','evidence'],
  HARDENING_KERNEL_ORPHAN_PREPARATION: ['retry','inspect','准备记录未能匹配原请求，先核是否可以安全回退','originalRequest'],
  HARDENING_KERNEL_BOOT_UNKNOWN: ['retry','inspect','未取得可确认的原启动身份','originalRequest'],
  HARDENING_KERNEL_BOOT_CHANGED: ['retry','inspect','实际启动已变化，当前准备结果不能直接采纳','originalRequest'],
  HARDENING_KERNEL_BOOT_UNCONFIRMED: ['retry','inspect','尚未确认同一请求的新启动与完整内核证据','originalRequest'],
  HARDENING_KERNEL_REBOOT_UNCONFIRMED: ['retry','inspect','尚未确认原唯一重启意图的远端回执','originalRequest'],
  HARDENING_KERNEL_BOOT_MISMATCH: ['retry','inspect','实际启动未匹配原目标内核，需核原回退结果','originalRequest'],
  HARDENING_KERNEL_ROLLBACK_INCOMPLETE: ['retry','inspect','原内核回退尚未取得完整核验结果','originalRequest'],
  HARDENING_KERNEL_ROLLBACK_BOOT_UNCONFIRMED: ['retry','inspect','回退后的原启动尚未确认','originalRequest'],
  HARDENING_KERNEL_PACKAGE_INVENTORY_UNKNOWN: ['needs-maintenance','blocked','未取得完整可核的软件包清单','packages'],
  HARDENING_KERNEL_PACKAGE_SOURCE_UNKNOWN: ['needs-maintenance','blocked','软件包的官方来源或签名证据未确认','packages'],
  HARDENING_KERNEL_PACKAGE_FORMAT_UNSUPPORTED: ['needs-maintenance','blocked','软件包格式或内容不在固定支持范围','packages'],
  HARDENING_KERNEL_PACKAGE_PAYLOAD_INCOMPLETE: ['needs-maintenance','blocked','签名包的文件或模块内容证据不完整','modules'],
  HARDENING_KERNEL_MODULES_UNKNOWN: ['needs-maintenance','blocked','未取得候选模块的完整文件清单和证据','modules'],
  HARDENING_KERNEL_TOOLS_REQUIRED: ['needs-maintenance','blocked','缺少受支持且可信的内核维护工具','evidence'],
  HARDENING_KERNEL_CLOCK_UNREADY: ['retry','wait','宿主时间同步尚未就绪，维护暂缓','resources'],
  HARDENING_KERNEL_DNS_UNREADY: ['retry','wait','宿主原 DNS 解析尚未就绪，维护暂缓','resources'],
  HARDENING_KERNEL_INCUS_UNREADY: ['retry','wait','宿主 Incus 实际就绪检查尚未通过','resources'],
  HARDENING_KERNEL_INCUS_IDENTITY_UNKNOWN: ['needs-maintenance','blocked','原 Incus 身份或客户清单无法确认','evidence'],
  HARDENING_KERNEL_DISK_LOW: ['retry','wait','原根分区或维护空间不足，不清理客户数据','resources'],
  HARDENING_KERNEL_PROCESS_QUERY_INCOMPLETE: ['retry','inspect','未取得原维护进程的完整状态','originalRequest'],
  HARDENING_KERNEL_OTHER_JOURNAL_UNKNOWN: ['needs-maintenance','blocked','其他持久维护记录无法确认，未启动新写入','owner'],
  HARDENING_KERNEL_BRANCH_UNSUPPORTED: ['needs-maintenance','blocked','当前系统分支不在已验收内核维护范围','native'],
  HARDENING_KERNEL_FLAVOR_AMBIGUOUS: ['needs-maintenance','blocked','无法唯一确认当前内核类型','evidence'],
  HARDENING_KERNEL_VERSION_UNSUPPORTED: ['needs-maintenance','blocked','内核版本格式或范围不受支持','native'],
  HARDENING_KERNEL_BOOT_LAYOUT_UNSUPPORTED: ['needs-maintenance','blocked','当前引导布局不在固定内核维护范围','native'],
  HARDENING_KERNEL_SERIES_CHANGE_REQUIRED: ['needs-maintenance','blocked','候选需要跨内核系列变更，不属于受限补丁维护','native'],
  HARDENING_KERNEL_PACKAGE_DOWNGRADE_REFUSED: ['needs-maintenance','blocked','候选需要降级软件包，当前维护拒绝','packages'],
  HARDENING_KERNEL_RUNNING_PACKAGE_MISMATCH: ['needs-maintenance','blocked','当前启动内核与登记的已安装包不一致','evidence'],
  HARDENING_KERNEL_ARCHIVE_CONFLICT: ['needs-maintenance','blocked','原维护归档与当前记录冲突','originalRequest'],
  HARDENING_KERNEL_BACKUP_CHANGED: ['needs-maintenance','blocked','原回退备份的内容、权限或完整性发生变化','bootFiles'],
  HARDENING_KERNEL_STAGING_CHANGED: ['needs-maintenance','blocked','原内核暂存文件的内容或权限发生变化','evidence'],
  HARDENING_KERNEL_COPY_CHANGED: ['needs-maintenance','blocked','原受信文件复制结果与固定证据不一致','evidence'],
  HARDENING_KERNEL_BOOT_GENERATOR_UNSUPPORTED: ['needs-maintenance','blocked','当前引导生成工具不在固定支持范围','native'],
  HARDENING_KERNEL_PREPARE_STATE_UNKNOWN: ['retry','inspect','原内核准备阶段未能确认','originalRequest']
})
/** Only structured database codes qualify as contention. A remote error text
 * cannot turn an identity or integrity failure into an automatic retry. */
export function hardeningContention(error: unknown): boolean {
  const pending: unknown[] = [error]
  for (let depth = 0; pending.length && depth < 12; depth++) {
    const value = pending.shift()
    if (!value || typeof value !== 'object') continue
    const row = value as Record<string, unknown>
    if ([row.code, row.originalCode, row.sqlState].some(code =>
      ['55P03', '40P01', '40001', 'P2034', 'P2024'].includes(String(code)))) return true
    for (const key of ['meta', 'cause', 'driverAdapterError']) if (row[key]) pending.push(row[key])
  }
  return false
}
export function hardeningFailure(error: unknown): HardeningCheck {
  if (hardeningContention(error)) return { status: 'retry', reason: 'HARDENING_BUSY' }
  const raw = error instanceof Error ? error.message : ''
  const code = (error as { code?: unknown } | null)?.code
  const message = typeof code === 'string' && /^[A-Z_]{1,100}$/.test(code) ? code : raw
  // The restricted gateway already distinguishes the original host pin
  // from a missing SSH reply. Preserve that distinction in the durable receipt.
  if (message === 'GATEWAY_DNS_HOST_IDENTITY_CHANGED') return { status: 'needs-maintenance', reason: 'HARDENING_IDENTITY_CHANGED' }
  if (message === 'GATEWAY_DNS_MANAGEMENT_AUTH_REQUIRED') return { status: 'needs-maintenance', reason: 'SSH_AUTH_FAILED' }
  if (message === 'GATEWAY_DNS_HOST_IDENTITY_UNCONFIRMED') return { status: 'retry', reason: 'HARDENING_SSH_IDENTITY_PENDING' }
  if (['GATEWAY_DNS_HOST_UNREACHABLE', 'GATEWAY_RECOVERY_HOST_UNREACHABLE'].includes(message)) return { status: 'retry', reason: 'HARDENING_OFFLINE' }
  if (message === 'GATEWAY_RECOVERY_BUSY') return { status: 'retry', reason: 'HARDENING_REMOTE_BUSY' }
  const privilegeReasons = ['CUSTOMER_PRIVILEGE_FORBIDDEN', 'CUSTOMER_ISOLATION_UNSAFE']
  const privilegeReason = privilegeReasons.find(reason => reason === code) || privilegeReasons.find(reason => reason === message)
  if (privilegeReason) return { status: 'needs-maintenance', reason: privilegeReason }
  if (Object.hasOwn(maintenanceDiagnostics, message)) return { status: maintenanceDiagnostics[message]![0], reason: message }
  const reasons = ['HARDENING_IDENTITY_MISSING', 'HARDENING_IDENTITY_CHANGED', 'HARDENING_ADMIN_REQUIRED', 'SSH_AUTH_FAILED',
    'HARDENING_DISABLED', 'HARDENING_GUEST_RUNTIME_UNSAFE', 'HARDENING_GUEST_NOT_RUNNING', 'HARDENING_APPARMOR_REQUIRED',
    'HARDENING_PROBE_UNSUPPORTED', 'HARDENING_RETRY_EXHAUSTED', 'ALPINE_SSH_INSTANCE_IDENTITY_CHANGED', 'ALPINE_SSH_PASSWORD_UNAVAILABLE',
    'ALPINE_SSH_ADMIN_REQUIRED', 'SSH_HOST_KEY_CHANGED', 'ALPINE_SSH_UNSUPPORTED', 'HARDENING_GATEWAY_PROTOCOL_REQUIRED',
    'HARDENING_ARCH_UNSUPPORTED', 'HARDENING_VM_RUNTIME_UNVERIFIED', 'HARDENING_FILESYSTEM_READONLY',
    'HARDENING_APPARMOR_KERNEL_UNSUPPORTED', 'HARDENING_APPARMOR_BOOT_DISABLED', 'HARDENING_JOURNAL_CONFLICT',
    'HARDENING_RECIPE_UNSUPPORTED','HARDENING_BOOT_LAYOUT_UNSUPPORTED','HARDENING_CONTROL_PLANE_TARGET',
    'HARDENING_APPARMOR_TOOLS_REQUIRED','HARDENING_CUSTOMER_BOOT_RECOVERY_UNVERIFIED','HARDENING_RECONNECT_TIMEOUT',
    'HARDENING_PREPARATION_RETRY_EXHAUSTED','HARDENING_NATIVE_ACCEPTANCE_REQUIRED']
  if (reasons.includes(message)) return { status: 'needs-maintenance', reason: message }
  return { status: 'retry', reason: ['GUEST_NETWORK_PROTECTION_PENDING', 'HARDENING_BUSY', 'HARDENING_OFFLINE', 'HARDENING_RECOVERY_HELD',
    'HARDENING_HOST_QUARANTINED', 'HARDENING_PUBLIC_IP_PENDING', 'HARDENING_INSTALL_PENDING', 'HARDENING_MAINTENANCE_PENDING', 'HARDENING_GUEST_NETWORK_PENDING',
    'ALPINE_SSH_INSTANCE_BUSY', 'ALPINE_SSH_TARGET_NOT_READY', 'ALPINE_SSH_RECOVERY_HELD',
    'ALPINE_SSH_UPDATE_FAILED', 'ALPINE_SSH_VERIFICATION_FAILED', 'HOST_SECURITY_MAINTENANCE', 'HARDENING_MEMORY_LOW', 'HARDENING_MEMORY_PRESSURE',
    'HARDENING_DISK_LOW', 'HARDENING_PACKAGE_BUSY', 'SSH_CONNECT_FAILED', 'SSH_DISCONNECTED', 'SSH_COMMAND_TIMEOUT',
    'SSH_COMMAND_FAILED', 'ALPINE_SSH_PATCH_REQUIRED', 'HARDENING_REMOTE_BUSY', 'HARDENING_ONBOARDING_PENDING',
    'HARDENING_SSH_IDENTITY_PENDING','HARDENING_PREPARE_FAILED','HARDENING_PREPARE_INCOMPLETE','HARDENING_RECONNECT_INCOMPLETE','HARDENING_REMOTE_RESULT_UNKNOWN','HARDENING_BATCH_PAUSED','HARDENING_REQUEST_EXPIRED'].includes(message) ? message : 'HARDENING_CHECK_FAILED' }
}
/** Only actual update/verification failures consume the write budget. A busy,
 * offline or unknown probe must not reset an exhausted budget or use it up. */
export function hardeningUpdateBudget(previous: Partial<HardeningState>): number {
  const count = previous.updateAttempts
  if (previous.error === 'HARDENING_RETRY_EXHAUSTED') return Math.max(6, Number.isSafeInteger(count) && count! >= 0 ? Math.min(count!, 1000000) : 6)
  return Number.isSafeInteger(count) && count! >= 0 ? Math.min(count!, 1000000) : 0
}
export function hardeningNeedsReadOnlyRecovery(previous: Partial<HardeningState>): boolean {
  return Boolean(previous.leaseToken) || ['SSH_COMMAND_TIMEOUT', 'SSH_DISCONNECTED', 'SSH_COMMAND_FAILED', 'HARDENING_CHECK_FAILED',
    'ALPINE_SSH_UPDATE_FAILED', 'ALPINE_SSH_VERIFICATION_FAILED', 'HARDENING_REMOTE_BUSY', 'HARDENING_SSH_IDENTITY_PENDING', 'HARDENING_OFFLINE'].some(reason => reason === previous.error ||
      (Array.isArray(previous.instances) && previous.instances.some(row => row && typeof row === 'object' && row.ssh?.reason === reason)))
}
export function hardeningPhaseLabel(phase: HardeningPhase): string {
  return { authority: '授权与原身份', inventory: '客户清单与任务冲突', runtime: '客户实际隔离',
    'host-inspection': '宿主检查与补丁', 'customer-ssh': '客户 SSH 检查与补丁', receipt: '最终身份与归属复核', finished: '验证完成' }[phase]
}
export function hardeningDiagnostic(reason: string, phase: HardeningPhase, instanceId?: number): HardeningDiagnostic {
  const check = hardeningFailure(new Error(reason))
  const waiting = ['GUEST_NETWORK_PROTECTION_PENDING', 'HARDENING_BUSY', 'HARDENING_OFFLINE', 'HARDENING_RECOVERY_HELD', 'ALPINE_SSH_INSTANCE_BUSY',
    'HARDENING_HOST_QUARANTINED', 'HARDENING_PUBLIC_IP_PENDING', 'HARDENING_INSTALL_PENDING', 'HARDENING_MAINTENANCE_PENDING', 'HARDENING_GUEST_NETWORK_PENDING', 'HARDENING_BATCH_PAUSED',
    'ALPINE_SSH_TARGET_NOT_READY', 'ALPINE_SSH_RECOVERY_HELD', 'HARDENING_MEMORY_LOW', 'HARDENING_MEMORY_PRESSURE',
    'HARDENING_DISK_LOW', 'HARDENING_PACKAGE_BUSY', 'SSH_CONNECT_FAILED', 'SSH_DISCONNECTED', 'HARDENING_SSH_IDENTITY_PENDING'].includes(check.reason || '')
  const maintenance = Object.hasOwn(maintenanceDiagnostics, check.reason!) ? maintenanceDiagnostics[check.reason!] : undefined
  const action = maintenance?.[1] || (check.status === 'needs-maintenance' ? 'blocked' : waiting ? 'wait' : 'inspect')
  return { phase, reason: check.reason!, ...(instanceId ? { instanceId } : {}), action,
    ...(maintenance ? { nextActionKey: maintenance[3] } : {}),
    nextAction: maintenance ? maintenanceNextActions[maintenance[3]] : check.reason === 'HARDENING_NATIVE_ACCEPTANCE_REQUIRED' ?
      '当前版本尚未放行此系统与架构的自动启动维护；完成该方案的独立启动及原客户恢复验收并安装修复版后，队列自动重新判断。当前未下发准备或重启，空闲宿主仍不可售' :
      check.reason === 'HARDENING_BOOT_LAYOUT_UNSUPPORTED' ? '当前引导布局没有可执行的固定维护方案；保留原配置，安装支持该布局的修复版后自动重新判断' :
      action === 'blocked' ? '保留原身份与客户状态；只读复核阻断条件，未通过前不继续更新' :
      action === 'wait' ? '按退避时间复核当前条件，恢复后沿原身份自动继续' :
        '先只读核原身份、实际补丁及监听状态，确认后再决定是否续接；不凭超时重做更新' }
}
export function hardeningSchedule(checks: HardeningCheck[], attempts: number, now = Date.now()) {
  const status = checks.some(check => check.status === 'retry') ? 'retry' as const :
    checks.some(check => check.status === 'needs-maintenance') ? 'needs-maintenance' as const : 'verified' as const
  const delay = status === 'retry' ? Math.min(30 * 60_000, 30_000 * 2 ** Math.min(Math.max(attempts - 1, 0), 6)) :
    status === 'needs-maintenance' ? 6 * 60 * 60_000 : 24 * 60 * 60_000
  return { status, nextCheckAt: new Date(now + delay).toISOString() }
}
export function hardeningReason(reason?: string): string {
  const reasons: Record<string, string> = {
    HARDENING_MAINTENANCE_PENDING: '正在按原维护记录完成防护准备、必要重启和恢复核验；自动继续，无需重新对接',
    HARDENING_GUEST_NETWORK_PENDING: '等待宿主 Agent 的有效客户网络防护回执；系统自动修复并复核，无需重做加固',
    GUEST_NETWORK_PROTECTION_PENDING: '宿主客户网络防护尚未就绪，Agent自动修复后继续验收；未修改客户密码或重做补丁',
    HARDENING_APPARMOR_REQUIRED: '宿主未启用 AppArmor，需验证内核支持并安排维护',
    HARDENING_ONBOARDING_PENDING: '接入安全检查尚未全部通过，系统将自动复核；宿主暂不可售',
    HARDENING_APPARMOR_KERNEL_UNSUPPORTED: '未取得当前内核 AppArmor 支持证据，重启不能代替内核支持检查',
    HARDENING_REMOTE_BUSY: '原远端更新任务仍在运行，保持同请求等待并只读核验',
    HARDENING_JOURNAL_CONFLICT: '远端维修回执或原配置已变化，停止更新并保留原身份',
    HARDENING_APPARMOR_BOOT_DISABLED: '当前启动参数禁用了 AppArmor，需验证引导配置与回退后再准备维护',
    HARDENING_PROBE_UNSUPPORTED: '宿主缺少经过验证的检查工具或系统，不自动安装或升级',
    HARDENING_GATEWAY_PROTOCOL_REQUIRED: '原网关组件尚不支持当前检查协议，等待经原受信升级流程更新组件',
    HARDENING_RETRY_EXHAUSTED: '自动重试连续六次仍未通过，已停止更新；检查原通道和失败步骤后安排维护',
    HARDENING_PREPARATION_RETRY_EXHAUSTED: '防护准备已安全回退两次仍未通过，已停止重新准备；保留原回执和具体失败步骤继续复核',
    HARDENING_GUEST_RUNTIME_UNSAFE: '客户实际 UID/GID 映射或 Seccomp 未通过检查',
    HARDENING_GUEST_NOT_RUNNING: '客户未运行，保留原状态；运行后再核实际隔离和 SSH',
    CUSTOMER_PRIVILEGE_FORBIDDEN: '客户配置启用了特权，转换需要安排维护',
    CUSTOMER_ISOLATION_UNSAFE: '客户有效配置含不符合隔离政策的设置，保留原运行实例',
    HARDENING_IDENTITY_MISSING: '缺少原宿主受信身份或管理路径',
    HARDENING_IDENTITY_CHANGED: '宿主身份或绑定发生变化，原任务结果未采纳',
    HARDENING_ADMIN_REQUIRED: '原接入管理员当前授权无效', HARDENING_DISABLED: '自动加固已关闭',
    ALPINE_SSH_INSTANCE_IDENTITY_CHANGED: '客户与原登记身份不一致，未重新信任',
    ALPINE_SSH_PASSWORD_UNAVAILABLE: '原客户密码不可用，未重置密码',
    ALPINE_SSH_ADMIN_REQUIRED: '当前管理员授权无效', SSH_HOST_KEY_CHANGED: '管理 SSH 身份与原记录不符',
    ALPINE_SSH_UNSUPPORTED: '当前 Alpine 分支或 OpenSSH 配置不在已验证补丁范围',
    HARDENING_READ_ONLY_RECOVERY: '正在自动复核原接入任务',
    HARDENING_BUSY: '有关任务仍在执行，稍后自动继续', HARDENING_OFFLINE: '宿主管理通道暂未就绪',
    HARDENING_HOST_QUARANTINED: '宿主故障隔离尚未通过恢复核验，等待原恢复流程自动继续',
    HARDENING_PUBLIC_IP_PENDING: '宿主公网 IP 同步保护尚未解除，等待原身份与入口核验后自动继续',
    HARDENING_INSTALL_PENDING: '宿主安装尚未完成，等待安装核验后自动继续',
    ALPINE_SSH_INSTANCE_BUSY: '客户有未完成操作，稍后自动继续',
    ALPINE_SSH_TARGET_NOT_READY: '客户原密码连接或管理状态尚未就绪',
    ALPINE_SSH_UPDATE_FAILED: '官方 SSH 补丁或服务重载未完成，将重新核验后续接',
    ALPINE_SSH_PATCH_REQUIRED: '只读复核确认客户补丁或监听仍未就绪，将沿原身份重新检查后续接',
    HARDENING_RECOVERY_HELD: '平台恢复保护正在生效，解除后自动继续',
    ALPINE_SSH_RECOVERY_HELD: '平台恢复保护正在生效，解除后自动继续',
    ALPINE_SSH_VERIFICATION_FAILED: '原连接或新密码登录尚未通过验证',
    HARDENING_CHECK_FAILED: '未取得有效检查回执，稍后重新检查',
    HARDENING_SSH_IDENTITY_PENDING: 'SSH 身份回执不完整，将自动复核原身份',
    HARDENING_ARCH_UNSUPPORTED: '目标宿主架构不在 AMD64/ARM64 支持范围，未下发更新',
    HARDENING_VM_RUNTIME_UNVERIFIED: '客户为虚拟机，实际 QEMU 防护检查尚未支持，未记为已加固',
    HARDENING_FILESYSTEM_READONLY: '宿主根文件系统为只读，未执行补丁更新',
    HARDENING_MEMORY_LOW: '宿主可用内存不足，推迟更新并保留自动续接',
    HARDENING_MEMORY_PRESSURE: '宿主正在承受内存回收压力，推迟更新并保留自动续接',
    HARDENING_DISK_LOW: '宿主根分区空间或 inode 不足，未清理客户数据，稍后复核',
    HARDENING_PACKAGE_BUSY: '宿主包管理器仍在执行或持锁，等待结束后重新检查',
    HARDENING_RECIPE_UNSUPPORTED: '当前系统与架构尚无通过启动验收的自动维护方案',
    HARDENING_NATIVE_ACCEPTANCE_REQUIRED: '自动维护尚未启动：当前系统与架构的固定方案尚未完成独立启动及原客户恢复验收',
    HARDENING_BOOT_LAYOUT_UNSUPPORTED: '实际引导配置不符合已验证方案，保留原配置并记录差异',
    HARDENING_CONTROL_PLANE_TARGET: '目标承载主控或网关，须先验证独立受信恢复通道',
    HARDENING_APPARMOR_TOOLS_REQUIRED: '防护依赖尚未准备完成，将核对原维护记录和官方包后续接',
    HARDENING_CUSTOMER_BOOT_RECOVERY_UNVERIFIED: '原客户身份、持久属性或恢复条件未通过，保留原实例并复核',
    HARDENING_RECONNECT_TIMEOUT: '未在维护期限内确认重连，保留回执继续核原启动身份，不重复重启',
    HARDENING_PREPARE_FAILED: '防护准备未完成，按原任务核对实际结果后继续',
    HARDENING_PREPARE_INCOMPLETE: '防护准备中断，将按原配置与回执续接',
    HARDENING_RECONNECT_INCOMPLETE: '重启后的管理通道、防护或客户恢复尚未全部通过，继续沿原身份验收',
    HARDENING_REMOTE_RESULT_UNKNOWN: '远端回执未明确，继续查询原请求结果',
    HARDENING_BATCH_PAUSED: '前一台维护尚未验收，自动等待后再处理下一台',
    HARDENING_REQUEST_EXPIRED: '本次受限请求已过期，复核原任务后自动续接',
    SSH_CONNECT_FAILED: '原受信 SSH 管理通道暂无法连接，稍后重连检查',
    SSH_DISCONNECTED: '原管理连接中断，先检查实际执行结果后续接',
    SSH_COMMAND_TIMEOUT: '管理操作等待超时，先检查远端实际结果，不视为进程已停止',
    SSH_AUTH_FAILED: '原管理密钥认证未通过，保留原身份并重新检查',
    SSH_COMMAND_FAILED: '受限管理命令未取得有效结果，将先只读复核'
  }
  if (reason && Object.hasOwn(maintenanceDiagnostics, reason)) return maintenanceDiagnostics[reason]![2]
  return Object.hasOwn(reasons, reason || '') ? reasons[reason || '']! : (reason ? '未取得受支持的诊断结果，等待只读复核' : '检查通过')
}
