import type { Prisma, RestoreTask } from '@prisma/client'
import { createHash } from 'node:crypto'
import { prisma } from './prisma.js'
import { HOST_TASK_CLAIM_LOCK_NAMESPACE, INSTANCE_OPERATION_LOCK_NAMESPACE, tryAdvisoryTransactionLock } from './advisory-locks.js'
import { assertRestoreBinding, loadAuthorizedRestore, restoreAttempt, restoreWorkflowBusy, RestoreAuthorizationError } from './restore-task-authorization.js'
import { recoveryHeld } from '../services/platform-backup-core.js'
import type { RestoreInstanceIdentity } from '../lib/incus/restore-identity.js'

export const RESTORE_CONTINUATION_LIMIT = 6
const CONTINUATION_BACKOFF = [5000, 15000, 30000, 60000, 120000, 300000]
export type RestoreRecoveryStage = 'stopping' | 'importing' | 'replacing' | 'renaming' | 'starting'
export type RestoreRecoveryState = { version: 1; stage: RestoreRecoveryStage; original: RestoreInstanceIdentity;
  restored?: RestoreInstanceIdentity; operation?: string; operationTarget?: string; intentHash?: string;
  continuation?: { attempts: number; nextAttemptAt?: string; exhausted?: boolean; reasonCode?: string };
  backups: Array<{ id: number; incusName: string }>; snapshots: Array<{ id: number; incusName: string }> }

export class RestoreContinuationError extends Error {
  constructor(readonly code: string, message: string, readonly retryable = false) { super(message) }
}
const record = (value: unknown): value is Record<string, unknown> => Boolean(value && typeof value === 'object' && !Array.isArray(value))
const uuid = (value: unknown): value is string => typeof value === 'string' && /^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$/i.test(value)
const instant = (value: unknown): value is string => typeof value === 'string' && value.length <= 64 &&
  /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?(?:Z|[+-]\d{2}:\d{2})$/.test(value) && Number.isFinite(Date.parse(value))
const identity = (value: unknown): value is RestoreInstanceIdentity => record(value) && uuid(value.uuid) &&
  ['container', 'virtual-machine'].includes(String(value.type)) && typeof value.pool === 'string' && /^[a-zA-Z0-9][a-zA-Z0-9_.-]*$/.test(value.pool) &&
  typeof value.configurationHash === 'string' && /^[a-f0-9]{64}$/.test(value.configurationHash) &&
  (value.createdAt === undefined || instant(value.createdAt))
function manifest(value: unknown): boolean {
  return Array.isArray(value) && value.length <= 10000 && value.every(row => record(row) && Number.isSafeInteger(row.id) && Number(row.id) > 0 &&
    typeof row.incusName === 'string' && row.incusName.length > 0 && row.incusName.length <= 1024 && !/[\r\n]/.test(row.incusName)) &&
    new Set(value.map(row => row.id)).size === value.length && new Set(value.map(row => row.incusName)).size === value.length
}

/** New receipts additionally bind their original source columns. This is a
 * consistency checksum, not a seal against a privileged DB administrator. */
export function restoreIntentHash(task: RestoreTask): string {
  return createHash('sha256').update(JSON.stringify([task.id, task.attemptId, task.startedAt?.toISOString(), task.identityHash,
    task.userId, task.actorSid, task.actorIat, task.ownerId, task.hostId, task.instanceId, task.backupId,
    task.originalIncusId, task.originalInstanceName, task.tempInstanceName])).digest('hex')
}

/** Old JSON is evidence, not a hint from which to invent a new restore attempt. */
export function readRestoreRecoveryState(task: RestoreTask): RestoreRecoveryState {
  const state = task.recoveryState
  if (!uuid(task.attemptId) || !task.startedAt || !Number.isFinite(task.startedAt.getTime()) || !task.actorSid || task.actorSid.length > 256 ||
    !Number.isSafeInteger(task.actorIat) || Number(task.actorIat) <= 0 ||
    !task.identityHash || !/^[a-f0-9]{64}$/.test(task.identityHash) || !task.ownerId || !task.backupId ||
    !/^[a-zA-Z0-9][a-zA-Z0-9_.-]*$/.test(task.originalIncusId) || !/^restore-[a-f0-9]{32}$/.test(task.tempInstanceName ?? '') ||
    !record(state) || state.version !== 1 || !['stopping', 'importing', 'replacing', 'renaming', 'starting'].includes(String(state.stage)) ||
    !identity(state.original) || !manifest(state.backups) || !manifest(state.snapshots) ||
    !(state.backups as Array<{ id: number }>).some(row => row.id === task.backupId)) {
    throw new RestoreContinuationError('RESTORE_STATE_UNVERIFIED', '原恢复批次、原实例身份或备份/快照清单不完整，不能自动续接')
  }
  if (state.intentHash !== undefined && (typeof state.intentHash !== 'string' || !/^[a-f0-9]{64}$/.test(state.intentHash) || state.intentHash !== restoreIntentHash(task))) {
    throw new RestoreContinuationError('RESTORE_INTENT_UNVERIFIED', '原恢复回执与批次、时间、操作者会话或目标列不一致，禁止改变来源后续接')
  }
  if (state.restored !== undefined && (!identity(state.restored) || state.restored.uuid === state.original.uuid ||
    state.restored.type !== state.original.type || state.restored.pool !== state.original.pool ||
    state.restored.configurationHash !== state.original.configurationHash) ||
    ['replacing', 'renaming', 'starting'].includes(String(state.stage)) && !identity(state.restored)) {
    throw new RestoreContinuationError('RESTORE_COPY_UNVERIFIED', '原恢复副本 UUID、磁盘或配置回执缺失/不一致，不能按名称认领副本')
  }
  if (state.stage === 'stopping' && (state.operation !== undefined || state.restored !== undefined) ||
    state.operation !== undefined && (typeof state.operation !== 'string' || !/^\/1\.0\/operations\/[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$/i.test(state.operation)) ||
    state.operationTarget !== undefined && (!state.operation || state.operationTarget !== `/1.0/instances/${encodeURIComponent(task.tempInstanceName!)}`)) {
    throw new RestoreContinuationError('RESTORE_OPERATION_UNVERIFIED', '原导入操作地址或目标关联回执无效，不能重新导入或认领同名实例')
  }
  const continuation = state.continuation
  if (continuation !== undefined && (!record(continuation) || !Number.isSafeInteger(continuation.attempts) || Number(continuation.attempts) < 0 ||
    Number(continuation.attempts) > RESTORE_CONTINUATION_LIMIT || continuation.nextAttemptAt !== undefined && (!instant(continuation.nextAttemptAt) ||
      Date.parse(continuation.nextAttemptAt) > Date.now() + CONTINUATION_BACKOFF[CONTINUATION_BACKOFF.length - 1]) ||
    continuation.exhausted !== undefined && typeof continuation.exhausted !== 'boolean' ||
    continuation.reasonCode !== undefined && (typeof continuation.reasonCode !== 'string' || !/^[A-Z_]{1,80}$/.test(continuation.reasonCode)))) {
    throw new RestoreContinuationError('RESTORE_RETRY_STATE_UNVERIFIED', '原续接次数或退避回执无效，自动续接已停止')
  }
  return state as unknown as RestoreRecoveryState
}

export function restoreContinuationDelay(attempts: number): number {
  return CONTINUATION_BACKOFF[Math.max(0, Math.min(CONTINUATION_BACKOFF.length - 1, attempts - 1))]
}
export function restoreContinuationDue(state: RestoreRecoveryState, now = Date.now()): boolean {
  const saved = state.continuation
  return !saved?.exhausted && (saved?.attempts ?? 0) < RESTORE_CONTINUATION_LIMIT &&
    (!saved?.nextAttemptAt || Date.parse(saved.nextAttemptAt) <= now)
}

/** Include the original actor/session and every target column, not just the attempt UUID. */
export function restoreTaskFence(task: RestoreTask) {
  return { ...restoreAttempt(task), instanceId: task.instanceId, hostId: task.hostId, userId: task.userId, ownerId: task.ownerId,
    backupId: task.backupId, actorSid: task.actorSid, actorIat: task.actorIat, originalIncusId: task.originalIncusId,
    originalInstanceName: task.originalInstanceName, tempInstanceName: task.tempInstanceName }
}

/** Commit each remote intent before I/O; revalidate the original request at every boundary. */
export async function restoreStep<T>(task: RestoreTask, work: (tx: Prisma.TransactionClient) => Promise<T>, timeout = 20000, check = () => {}) {
  check()
  return prisma.$transaction(async tx => {
    await tx.$executeRaw`SET LOCAL lock_timeout = '3s'`
    check()
    if (recoveryHeld()) throw new RestoreAuthorizationError('平台恢复保护中，恢复任务已保留')
    if (!await tryAdvisoryTransactionLock(tx, HOST_TASK_CLAIM_LOCK_NAMESPACE, task.hostId) ||
      !await tryAdvisoryTransactionLock(tx, INSTANCE_OPERATION_LOCK_NAMESPACE, task.instanceId)) throw new RestoreAuthorizationError('实例正在执行其他操作')
    if (!await tx.restoreTask.findFirst({ where: restoreTaskFence(task) })) throw new RestoreAuthorizationError('恢复批次或原操作授权已变化')
    const current = await loadAuthorizedRestore(tx, task, { sid: task.actorSid ?? undefined, iat: task.actorIat ?? undefined })
    assertRestoreBinding(task, current)
    if (await restoreWorkflowBusy(tx, current.instance, task.id) ||
      await tx.restoreTask.count({ where: { hostId: task.hostId, id: { not: task.id }, status: 'PROCESSING' } }) ||
      await tx.instanceTask.count({ where: { hostId: task.hostId, status: 'PROCESSING' } }) ||
      await tx.backupUploadTask.count({ where: { hostId: task.hostId, status: 'PROCESSING' } })) {
      throw new RestoreAuthorizationError('恢复批次已变化或实例存在未决操作')
    }
    check()
    return work(tx)
  }, { maxWait: 5000, timeout })
}

export async function assertRestoreManifest(tx: Prisma.TransactionClient, task: RestoreTask, state: RestoreRecoveryState) {
  const backups = await tx.backup.findMany({ where: { instanceId: task.instanceId, status: { not: 'deleted' } }, select: { id: true, incusName: true } })
  const snapshots = await tx.snapshot.findMany({ where: { instanceId: task.instanceId }, select: { id: true, incusName: true } })
  for (const [current, saved] of [[backups, state.backups], [snapshots, state.snapshots]]) {
    if (current.length !== saved.length || current.some(row => !saved.some(old => old.id === row.id && old.incusName === row.incusName))) {
      throw new RestoreAuthorizationError('恢复开始后的备份或快照清单已变化，已保留副本及门禁')
    }
  }
}

/** Persist a receipt from an already accepted import even if stop/revocation
 * arrived meanwhile. This CAS does not authorize I/O or change lifecycle gates. */
export async function captureRestoreOperation(task: RestoreTask, state: RestoreRecoveryState, operation: string): Promise<RestoreRecoveryState> {
  if (state.stage !== 'importing' || !/^\/1\.0\/operations\/[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$/i.test(operation)) {
    throw new RestoreContinuationError('RESTORE_OPERATION_UNVERIFIED', '原导入操作回执地址无效')
  }
  const changed = { ...state, operation, operationTarget: `/1.0/instances/${encodeURIComponent(task.tempInstanceName!)}` }
  const result = await prisma.restoreTask.updateMany({
    where: { ...restoreTaskFence(task), recoveryState: { equals: state as Prisma.InputJsonValue } },
    data: { recoveryState: changed as Prisma.InputJsonValue }
  })
  if (result.count !== 1) throw new RestoreAuthorizationError('恢复批次或原状态已变化，导入回执未写入')
  return changed
}

export async function saveRestoreState(task: RestoreTask, state: RestoreRecoveryState, previous?: RestoreRecoveryState, check = () => {}) {
  await restoreStep(task, async tx => {
    await assertRestoreManifest(tx, task, state)
    const result = await tx.restoreTask.updateMany({ where: { ...restoreTaskFence(task),
      ...(previous ? { recoveryState: { equals: previous as Prisma.InputJsonValue } } : {}) }, data: {
      recoveryState: state as Prisma.InputJsonValue, progress: state.stage } })
    if (result.count !== 1) throw new RestoreAuthorizationError('恢复批次已变化')
  }, 20000, check)
}
