import type { HostMaintenanceInstructionTask, Log } from '@prisma/client'
import { hardeningFailure } from './security-hardening.js'
import { INCUS_COMPAT_FAILURE_REASONS } from './host-provisioning-tools.js'

export const HOST_INSTRUCTION_LOG_MODULE = 'host-maintenance'
export const HOST_INSTRUCTION_LOG_ACTIONS = ['instruction_blocked', 'instruction_retry', 'instruction_resumed']
const reasons = new Set(['HOST_MAINTENANCE_INSTRUCTION_STALE', 'HOST_MAINTENANCE_INSTRUCTION_CANCELED',
  'HOST_MAINTENANCE_INSTRUCTION_RETRY', 'HOST_MAINTENANCE_INSTRUCTION_BLOCKED', 'HOST_INCUS_COMPATIBILITY_BASELINE_REQUIRED', ...INCUS_COMPAT_FAILURE_REASONS])
const states = new Set(['pending', 'processing', 'completed', 'blocked'])
type Task = Pick<HostMaintenanceInstructionTask, 'status' | 'attempts' | 'requestedAt' | 'startedAt' | 'nextAttemptAt' | 'error'>
type Event = Pick<Log, 'action' | 'content' | 'createdAt'>

export function hostInstructionFailureReason(error: unknown): string {
  const message = error instanceof Error ? error.message : ''
  return reasons.has(message) ? message : hardeningFailure(error).reason || 'HARDENING_CHECK_FAILED'
}

export const hostInstructionLogPrefix = (hostId: number) => `宿主 #${hostId}；`
export function hostInstructionLogContent(hostId: number, kind: 'blocked' | 'retry' | 'resumed', attempts: number, reason: string | null): string {
  return hostInstructionLogPrefix(hostId) + (kind === 'blocked' ? `维护检查已暂停；第 ${attempts} 次` :
    kind === 'retry' ? `管理员重新排队检查；原失败次数：${attempts}` : `新的认证心跳已核验，检查自动续接；原失败次数：${attempts}`) +
    `；原因：${hostInstructionFailureReason(new Error(reason || ''))}`
}

const date = (value: unknown) => {
  if (value instanceof Date) return Number.isFinite(value.getTime()) ? value.toISOString() : null
  return typeof value === 'string' && value.length <= 32 && Number.isFinite(Date.parse(value)) ? new Date(value).toISOString() : null
}
const count = (value: unknown) => typeof value === 'number' && Number.isSafeInteger(value) && value >= 0 && value <= 6 ? value : null

/** Public status and bounded durable history contain no instruction or credential. */
export function hostInstructionPublicView(task: Task | null, events: Event[], hostId: number, observedAt: string) {
  const history = events.slice(0, 6).flatMap(event => {
    const at = date(event.createdAt)
    if (!at || !HOST_INSTRUCTION_LOG_ACTIONS.includes(event.action) || !event.content.startsWith(hostInstructionLogPrefix(hostId)) || event.content.length > 1600) return []
    const matched = event.content.match(/；原因：([A-Z_]{1,100})$/)
    const attempt = event.content.match(/(?:第 ([0-6]) 次|原失败次数：([0-6]))/)
    return [{ kind: event.action === 'instruction_blocked' ? 'blocked' as const : event.action === 'instruction_retry' ? 'retry' as const : 'resumed' as const, at,
      attempts: attempt ? Number(attempt[1] || attempt[2]) : null,
      reason: matched ? hostInstructionFailureReason(new Error(matched[1])) : 'HARDENING_CHECK_FAILED' }]
  })
  if (!task && !history.length) return null
  return { status: task ? states.has(task.status) ? task.status : 'unknown' : 'none', observedAt,
    attempts: task ? count(task.attempts) : null, requestedAt: date(task?.requestedAt), startedAt: date(task?.startedAt),
    nextAttemptAt: date(task?.nextAttemptAt), reason: task?.error ? hostInstructionFailureReason(new Error(task.error)) : null, history }
}
