import { Prisma, type RestoreTask } from '@prisma/client'
/**
 * 恢复任务队列调度器
 * 确保同一台宿主机同一时间只有一个恢复任务在执行
 */

import { prisma } from '../db/prisma.js'
import { randomUUID } from 'node:crypto'
import { RestoreAuthorizationError, loadAuthorizedRestore, assertRestoreBinding, restoreWorkflowBusy, restoreAttempt } from '../db/restore-task-authorization.js'
import { restoreStep, saveRestoreState, captureRestoreOperation, assertRestoreManifest, readRestoreRecoveryState, restoreTaskFence, restoreIntentHash,
    restoreContinuationDue, restoreContinuationDelay, RESTORE_CONTINUATION_LIMIT, RestoreContinuationError, type RestoreRecoveryState } from '../db/restore-task-steps.js'
import { readRestoreIdentity, verifyRestoredCopy, requireRestoreTargetAbsent, deleteOriginalForRestore, restoreInstancePath,
    probeRestoreInstance, readRestoreImportReceipt, requireNoRestoreOperations, RestoreIdentityError, RestoreOperationPendingError } from '../lib/incus/restore-identity.js'
import { recoveryHeld } from '../services/platform-backup-core.js'
import { IncusApiError, IncusTransportError, IncusClient } from '../lib/incus/incus-client.js'
import { createOperationBudget, type OperationBudget } from '../lib/operation-budget.js'
import { budgetIncusClient } from '../lib/incus/budget-client.js'
import { getBackupExportStream } from '../lib/incus/incus-backups.js'
import {
    restoreFromStream,
    stopInstanceForRestore,
    renameInstance
} from '../lib/incus/incus-restore.js'
import { startInstance } from '../lib/incus/incus-instances.js'
import { sendNotification } from '../lib/notifier.js'
import { createLog } from '../db/logs.js'
import { collectTrafficForInstanceWithClient } from '../services/instance-traffic-collector.js'
import { Readable } from 'stream'
import {
    HOST_TASK_CLAIM_LOCK_NAMESPACE,
    INSTANCE_OPERATION_LOCK_NAMESPACE,
    tryAdvisoryTransactionLock
} from '../db/advisory-locks.js'
import { createWorkerDbBackoff } from './db-failure-backoff.js'
import { WorkerActivity } from './worker-activity.js'

// 恢复任务超时时间 (10 分钟)
const RESTORE_TIMEOUT = 10 * 60 * 1000

// Worker 轮询间隔 (5 秒)
const POLL_INTERVAL = 5000

// 超时检查间隔 (1 分钟)
const TIMEOUT_CHECK_INTERVAL = 60000

let workerInterval: ReturnType<typeof setInterval> | null = null
let timeoutCheckInterval: ReturnType<typeof setInterval> | null = null
const runningRestoreTaskIds = new Set<number>()
// Reuse the worker's managed polling only. No per-task timer or fresh attempt is created.
const RESTORE_CONTINUATION_TIMEOUT = 90000
const RESTORE_CONTINUATION_BATCH = 16
const RESTORE_CONTINUATION_CONCURRENCY = 2
const continuationBudgets = new Map<number, OperationBudget>()
let continuationCursor = 0
let queueBusy = false
const dbBackoff = createWorkerDbBackoff('RestoreWorker')
const activity = new WorkerActivity()
let stopping = false

/**
 * 服务启动时清理僵尸任务
 * 保留未决任务的 PROCESSING 门禁，等待核对远端状态
 */
export async function cleanupStaleTasks(): Promise<void> {
    if (stopping || recoveryHeld()) return
    // Single backend: a restart loses execution, not the pending remote intent.
    // Keep PROCESSING and the original receipts/counters for bounded reconciliation.
    // Do not erase a precise manual diagnosis or re-arm an exhausted attempt.
    const result = await prisma.restoreTask.updateMany({
        where: {
            status: 'PROCESSING',
            id: { notIn: [...runningRestoreTaskIds] },
            OR: [{ progress: null }, { progress: { not: 'manual_intervention' } }]
        },
        data: {
            progress: 'manual_intervention',
            error: '系统重启，远端恢复状态待核对；已保留原实例、临时副本及操作门禁',
            finishedAt: null
        }
    })
    if (result.count > 0) {
        console.log(`[RestoreWorker] 清理了 ${result.count} 个僵尸任务`)
    }
}

/**
 * 运行时检查并清理超时的任务
 * 每分钟检查一次，将中断的超时任务标记为需核对，保留 PROCESSING 门禁
 */
export async function cleanupTimeoutTasks(): Promise<void> {
    if (stopping || recoveryHeld() || dbBackoff.shouldSkip()) return
    const timeoutThreshold = new Date(Date.now() - RESTORE_TIMEOUT)

    const timedOutTasks = await prisma.restoreTask.findMany({
        where: {
            status: 'PROCESSING',
            OR: [{ startedAt: { lt: timeoutThreshold } }, { startedAt: null }]
        },
        select: { id: true }
    })
    const timedOutTaskIds = timedOutTasks
        .map(task => task.id)
        .filter(taskId => !runningRestoreTaskIds.has(taskId))

    if (timedOutTaskIds.length === 0) {
        return
    }

    const result = await prisma.restoreTask.updateMany({
        where: {
            id: { in: timedOutTaskIds },
            status: 'PROCESSING',
            OR: [{ progress: null }, { progress: { not: 'manual_intervention' } }]
        },
        data: {
            progress: 'manual_intervention',
            error: '任务执行中断，远端状态待核对；已保留副本及操作门禁',
            finishedAt: null
        }
    })

    if (result.count > 0) {
        console.log(`[RestoreWorker] 清理了 ${result.count} 个超时任务`)
    }
}

/**
 * 检查队列并执行任务
 */
async function processQueue(): Promise<void> {
    if (recoveryHeld()) {
        for (const budget of continuationBudgets.values()) budget.close(new RestoreContinuationError('RESTORE_PAUSED', '平台恢复保护中，原恢复任务已保留', true))
        return
    }
    if (stopping || queueBusy || dbBackoff.shouldSkip()) return
    queueBusy = true
    try {
        await reconcileProcessingTasks()
        if (stopping || recoveryHeld()) return
        // 1. 获取所有有 PENDING 任务的宿主机 ID (去重)
        const hostsWithPendingTasks = await prisma.restoreTask.groupBy({
            by: ['hostId'],
            where: { status: 'PENDING' }
        })

        for (const group of hostsWithPendingTasks) {
            if (stopping || recoveryHeld()) break
            const hostId = group.hostId

            // 使用事务原子操作：检查锁 + 获取任务 + 标记为 PROCESSING
            const claimedTask = await claimNextTask(hostId)

            if (claimedTask && !stopping && !recoveryHeld()) {
                // 执行任务 (不 await，让它异步跑)
                executeRestoreTask(claimedTask.id).catch(err => {
                    console.error(`[RestoreWorker] Task ${claimedTask.id} execution error:`, err)
                })
            }
        }
    } catch (error) {
        console.error('[RestoreWorker] Queue processing error:', error)
        dbBackoff.arm(error)
    } finally { queueBusy = false }
}

/**
 * 原子操作：获取并锁定下一个任务
 * 使用事务确保检查锁和获取任务是原子的，防止竞态条件
 */
export async function claimNextTask(hostId: number) {
        if (stopping || recoveryHeld()) return null
        return await prisma.$transaction(async (tx) => {
            await tx.$executeRaw`SET LOCAL lock_timeout = '3s'`
            if (stopping || recoveryHeld()) return null
            const locked = await tryAdvisoryTransactionLock(tx, HOST_TASK_CLAIM_LOCK_NAMESPACE, hostId)
            if (!locked) return null

            // 1. 检查是否有正在执行的恢复任务
            const runningRestoreTask = await tx.restoreTask.findFirst({
                where: { hostId, status: 'PROCESSING' }
            })
            if (runningRestoreTask) return null

            // 2. 检查是否有正在执行的上传任务（共享锁）
            const runningUploadTask = await tx.backupUploadTask.findFirst({
                where: { hostId, status: 'PROCESSING' }
            })
            if (runningUploadTask) return null

            // 3. 检查是否有正在执行的实例任务（共享锁）
            const runningInstanceTask = await tx.instanceTask.findFirst({
                where: { hostId, status: 'PROCESSING' }
            })
            if (runningInstanceTask) return null

            // 4. 获取最早的 PENDING 任务
            const taskToRun = await tx.restoreTask.findFirst({
                where: { hostId, status: 'PENDING' },
                orderBy: [{ createdAt: 'asc' }, { id: 'asc' }]
            })
            if (!taskToRun) return null

            const instanceOperationLocked = await tryAdvisoryTransactionLock(tx, INSTANCE_OPERATION_LOCK_NAMESPACE, taskToRun.instanceId)
            if (!instanceOperationLocked) return null
            try {
                const current = await loadAuthorizedRestore(tx, taskToRun, { sid: taskToRun.actorSid ?? undefined, iat: taskToRun.actorIat ?? undefined })
                assertRestoreBinding(taskToRun, current)
                if (await restoreWorkflowBusy(tx, current.instance, taskToRun.id) || stopping || recoveryHeld()) return null
            } catch (error) {
                // Cleanup/billing owns the current guest. Retain this queued
                // restore without aborting the worker's remaining hosts.
                if (error instanceof Error && error.message === 'INSTANCE_BOOT_BLOCKED') return null
                if (!(error instanceof RestoreAuthorizationError)) throw error
                await tx.restoreTask.updateMany({ where: { id: taskToRun.id, status: 'PENDING' },
                    data: { status: 'FAILED', progress: 'authorization_failed', error: error.message, finishedAt: new Date() } })
                return null
            }

            // 5. 原子标记为 PROCESSING
            const claimedTask = await tx.restoreTask.updateMany({
                where: { id: taskToRun.id, status: 'PENDING' },
                data: { status: 'PROCESSING', startedAt: new Date(), attemptId: randomUUID(),
                    progress: 'preparing', error: null, finishedAt: null }
            })

            return claimedTask.count === 1 ? tx.restoreTask.findUnique({ where: { id: taskToRun.id } }) : null
        })
}


/**
 * 执行单个恢复任务
 * 工作流: 停止原实例 -> 恢复到临时实例 -> 删除原实例 -> 重命名 -> 启动
 * 注意：任务已在 claimNextTask 中标记为 PROCESSING
 */
export async function executeRestoreTask(taskId: number): Promise<void> {
    if (stopping || recoveryHeld()) return
    return activity.run(() => executeRestoreTaskInternal(taskId))
}

async function executeRestoreTaskInternal(taskId: number): Promise<void> {
    const startTime = Date.now()

    // 获取任务信息（已在事务中标记为 PROCESSING）
    const task = await prisma.restoreTask.findUnique({
        where: { id: taskId }
    })

    if (!task || task.status !== 'PROCESSING' || runningRestoreTaskIds.has(taskId)) return
    if (stopping || recoveryHeld() || task.recoveryState || task.progress === 'manual_intervention') return
    runningRestoreTaskIds.add(taskId)

    console.log(`[RestoreWorker] 开始执行任务 ${taskId}`)

    let client: IncusClient | null = null
    let state: RestoreRecoveryState | undefined
    const budget = createOperationBudget(RESTORE_TIMEOUT)
    const checkIO = () => { assertRestoreIoAllowed(); budget.remaining() }
    try {
        if (!task.attemptId || !task.startedAt) throw new RestoreAuthorizationError('恢复执行身份缺失，请重新提交')
        const authorized = await prisma.$transaction(async tx => {
            await tx.$executeRaw`SET LOCAL lock_timeout = '3s'`
            if (!await tryAdvisoryTransactionLock(tx, INSTANCE_OPERATION_LOCK_NAMESPACE, task.instanceId)) return null
            const currentAttempt = await tx.restoreTask.findFirst({ where: restoreAttempt(task) })
            if (!currentAttempt || restoreIntentHash(currentAttempt) !== restoreIntentHash(task)) return null
            let current: Awaited<ReturnType<typeof loadAuthorizedRestore>>
            try { current = await loadAuthorizedRestore(tx, task, { sid: task.actorSid ?? undefined, iat: task.actorIat ?? undefined }) }
            catch (error) {
                if (error instanceof Error && error.message === 'INSTANCE_BOOT_BLOCKED') return null
                throw error
            }
            assertRestoreBinding(task, current)
            if (await restoreWorkflowBusy(tx, current.instance, task.id) || stopping || recoveryHeld()) return null
            return current
        })
        if (!authorized) {
            await prisma.restoreTask.updateMany({ where: { ...restoreTaskFence(task), recoveryState: { equals: Prisma.DbNull }, progress: 'preparing' },
                data: { status: 'PENDING', startedAt: null, progress: null } })
            return
        }
        const { host, instance, backup } = authorized
        // Carry the validated TLS snapshot; the shared pool must not reselect a changed host.
        checkIO()
        client = new IncusClient(host)
        client = guardedRestoreClient(client, budget, checkIO)
        await client.connect()
        const connectedClient = client

        const checkTimeout = () => {
            if (Date.now() - startTime > RESTORE_TIMEOUT) {
                throw new Error('恢复操作超时 (10 分钟)')
            }
        }

        const original = await readRestoreIdentity(client, task.originalIncusId)
        await requireRestoreTargetAbsent(client, task.tempInstanceName!)
        const resources = await restoreStep(task, async tx => ({
            backups: await tx.backup.findMany({ where: { instanceId: task.instanceId, status: { not: 'deleted' } }, select: { id: true, incusName: true } }),
            snapshots: await tx.snapshot.findMany({ where: { instanceId: task.instanceId }, select: { id: true, incusName: true } })
        }), 20000, checkIO)
        state = { version: 1, stage: 'stopping', original, ...resources, intentHash: restoreIntentHash(task) }
        await saveRestoreState(task, state, undefined, checkIO)
        // 3. 停止原实例。原UUID/设备清单已持久保存；补采复用同一固定连接。
        console.log(`[RestoreWorker] Task ${taskId}: 停止原实例 ${task.originalIncusId}`)
        if (instance.status === 'running') {
            const collectResult = await collectTrafficForInstanceWithClient({ instanceId: instance.id, userId: instance.userId,
                incusId: task.originalIncusId, client, currentUsage: instance.monthlyTrafficUsed })
            if (!collectResult.success) throw new Error(`恢复前流量采集失败: ${collectResult.error}`)
        }
        await readRestoreIdentity(client, task.originalIncusId, original)
        await saveRestoreState(task, state, undefined, checkIO)
        await restoreStep(task, async tx => {
            const client = connectedClient.withMaintenanceDatabase(tx)
            await readRestoreIdentity(client!, task.originalIncusId, original)
            await stopInstanceForRestore(client!, task.originalIncusId)
        }, 150000, checkIO)
        checkTimeout()
        await readRestoreIdentity(client, task.originalIncusId, original, true)
        // Restore on the original remote root pool, never today's package default.
        const storagePool = original.pool
        console.log(`[RestoreWorker] Task ${taskId}: 使用存储池 ${storagePool}`)

        // 5. 获取备份流并恢复到临时实例
        state.stage = 'importing'
        await requireRestoreTargetAbsent(client, task.tempInstanceName!)
        await saveRestoreState(task, state, undefined, checkIO)
        console.log(`[RestoreWorker] Task ${taskId}: 恢复到临时实例 ${task.tempInstanceName}`)
        checkIO()
        const { stream } = await getBackupExportStream(
            client,
            task.originalIncusId,
            backup.incusName,
            { timeoutMs: budget.remaining(), signal: budget.signal }
        )
        const nodeStream = Readable.fromWeb(stream as import('stream/web').ReadableStream)

        try {
            checkIO()
            await restoreFromStream({
                client,
                backupStream: nodeStream,
                targetName: task.tempInstanceName!,
                poolName: storagePool,
                timeoutMs: budget.remaining(), signal: budget.signal,
                onOperation: async operation => { state = await captureRestoreOperation(task, state!, operation) }
            })
        } finally { nodeStream.destroy() }
        checkTimeout()

        // Keep original backups until the stopped replacement passes identity/device checks.
        state.restored = await verifyRestoredCopy(client, task.tempInstanceName!, original)
        state.stage = 'replacing'
        await saveRestoreState(task, state, undefined, checkIO)
        // 7. 删除原实例本体，保留按原名称绑定的独占IPv4/IPv6转发。
        console.log(`[RestoreWorker] Task ${taskId}: 删除原实例 ${task.originalIncusId}`)
        await restoreStep(task, async tx => {
            const client = connectedClient.withMaintenanceDatabase(tx)
            await assertRestoreManifest(tx, task, state!)
            await deleteOriginalForRestore(client!, task.originalIncusId, original, task.tempInstanceName!, state!.restored!)
        }, 270000, checkIO)
        checkTimeout()

        // 8. 重命名临时实例为原名
        state.stage = 'renaming'
        await saveRestoreState(task, state, undefined, checkIO)
        console.log(`[RestoreWorker] Task ${taskId}: 重命名 ${task.tempInstanceName} -> ${task.originalIncusId}`)
        await restoreStep(task, async tx => {
            const client = connectedClient.withMaintenanceDatabase(tx)
            await requireRestoreTargetAbsent(client!, task.originalIncusId)
            await readRestoreIdentity(client!, task.tempInstanceName!, state!.restored!, true)
            await renameInstance(client!, task.tempInstanceName!, task.originalIncusId)
            await readRestoreIdentity(client!, task.originalIncusId, state!.restored!, true)
            await requireRestoreTargetAbsent(client!, task.tempInstanceName!)
        }, 270000, checkIO)

        // 9. 启动恢复后的实例
        state.stage = 'starting'
        await saveRestoreState(task, state, undefined, checkIO)
        console.log(`[RestoreWorker] Task ${taskId}: 启动实例`)
        await restoreStep(task, async tx => {
            const client = connectedClient.withMaintenanceDatabase(tx)
            await readRestoreIdentity(client!, task.originalIncusId, state!.restored!, true)
            await startInstance(client!.withBillingInstance(task.instanceId), task.originalIncusId)
            await readRestoreIdentity(client!, task.originalIncusId, state!.restored!)
            const started = await client!.request<{ status?: string }>('GET', `${restoreInstancePath(task.originalIncusId)}/state`, null, 30000)
            if (started.status !== 'Running') throw new Error('恢复后实例未确认运行，已保留副本及操作门禁')
        }, 240000, checkIO)

        // The first execution and restart continuation share exactly one completion transaction.
        await completeRestoreAttempt(task, state, client, backup, checkIO)

        console.log(`[RestoreWorker] Task ${taskId}: 恢复完成`)

        // 发送通知
        checkIO()
        await sendNotification(task.userId, 'backup_restored', {
            instanceName: task.originalInstanceName,
            backupName: backup?.name || '未知',
            hostName: host.name
        })

        checkIO()
        await createLog(
            task.userId,
            'backup',
            'backup.restore',
            `Successfully restored instance "${task.originalInstanceName}" from backup "${backup?.name}"`,
            'success',
            { instanceId: task.instanceId }
        )

    } catch (err) {
        const reason = continuationFailure(err)
        const errorMessage = `${reason.code}: ${reason.message}`
        console.error(`[RestoreWorker] Task ${taskId} failed:`, errorMessage)
        // Unknown or incomplete operations never delete a copy by name. Preserve
        // PROCESSING so deletion/transfer/rebuild/automatic policies stay fenced.
        const saved = await prisma.restoreTask.findFirst({ where: restoreAttempt(task) })
        const manualInterventionReason = saved?.recoveryState
            ? `已保留临时实例 ${task.tempInstanceName} 及现有副本，需要人工介入核对恢复步骤；操作门禁保持` : null

        const failResult = await prisma.restoreTask.updateMany({
            where: restoreTaskFence(task),
            data: {
                status: manualInterventionReason ? 'PROCESSING' : 'FAILED',
                ...(manualInterventionReason
                    ? {
                        progress: 'manual_intervention',
                        error: `${errorMessage}; ${manualInterventionReason}`
                    }
                    : { error: errorMessage, progress: 'preparation_failed' }),
                finishedAt: manualInterventionReason ? null : new Date()
            }
        })
        if (failResult.count === 0) {
            console.warn(`[RestoreWorker] Task ${taskId}: 已不处于 PROCESSING，跳过失败状态覆盖`)
            return
        }

        await createLog(
            task.userId,
            'backup',
            'backup.restore',
            `Failed to restore instance "${task.originalInstanceName}": ${errorMessage}`,
            'failed',
            { instanceId: task.instanceId }
        )
    } finally {
        budget.close()
        try { await client?.close() } finally { runningRestoreTaskIds.delete(taskId) }
    }
}

function assertRestoreIoAllowed(): void {
    if (stopping || recoveryHeld()) throw new RestoreContinuationError('RESTORE_PAUSED', '服务停止或平台恢复保护中，原恢复任务已保留', true)
}

/** Keep both the fixed TLS transport and the final stop/recovery check. Scoped
 * transaction clients inherit this request wrapper, including operation polls. */
function guardedRestoreClient(client: IncusClient, budget: OperationBudget, check: () => void): IncusClient {
    const bounded = budgetIncusClient(client, budget), dispatch = bounded.request
    bounded.request = function(this: IncusClient, ...args: Parameters<IncusClient['request']>) {
        check()
        const [method, path, body, timeout, signal, conditions] = args
        return dispatch.call(this, method, path, body, timeout, signal, { ...conditions,
            onDispatch: async () => { check(); await conditions?.onDispatch?.(); check() } })
    } as IncusClient['request']
    bounded.beginMaintenanceAccess = async function(this: IncusClient, method: string) {
        check()
        const release = await client.beginMaintenanceAccess.call(this, method)
        try { check(); return release } catch (error) { release(); throw error }
    }
    return bounded
}

async function completeRestoreAttempt(task: RestoreTask, state: RestoreRecoveryState, client: IncusClient,
    backup: { name: string }, check: () => void): Promise<void> {
    await restoreStep(task, async tx => {
        const unchanged = await tx.restoreTask.findFirst({ where: { ...restoreTaskFence(task), recoveryState: { equals: state as Prisma.InputJsonValue } } })
        if (!unchanged || !state.restored) throw new RestoreAuthorizationError('恢复批次或副本回执已变化，结果事务回滚')
        const scoped = client.withMaintenanceDatabase(tx)
        await requireRestoreTargetAbsent(scoped, task.tempInstanceName!)
        await readRestoreIdentity(scoped, task.originalIncusId, state.restored)
        const running = await scoped.request<{ status?: string }>('GET', `${restoreInstancePath(task.originalIncusId)}/state`, null, 30000)
        if (running.status !== 'Running') throw new RestoreContinuationError('RESTORE_START_UNCONFIRMED', '恢复副本尚未确认运行，不能完成任务', true)
        const current = await tx.instance.findUniqueOrThrow({ where: { id: task.instanceId } })
        const imported = await scoped.request<{ created_at: string; config: Record<string, string> }>('GET', restoreInstancePath(task.originalIncusId))
        if (imported.config?.['volatile.uuid'] !== state.restored.uuid || !Number.isFinite(Date.parse(imported.created_at))) {
            throw new RestoreIdentityError('RESTORE_CURRENT_IDENTITY_MISSING')
        }
        await assertRestoreManifest(tx, task, state)
        const finalIdentity = await readRestoreIdentity(scoped, task.originalIncusId, state.restored)
        if (finalIdentity.createdAt !== imported.created_at) throw new RestoreIdentityError('RESTORE_CURRENT_IDENTITY_CHANGED')
        check()
        // Replace only the old guest's baseline and the originally captured
        // backup/snapshot manifest. Usage, money, paid dates and network bindings
        // are not reset; all other current snapshottedSpecs leaves are retained.
        await tx.trafficSnapshot.deleteMany({ where: { instanceId: task.instanceId } })
        await tx.backup.updateMany({ where: { instanceId: task.instanceId, OR: state!.backups }, data: { status: 'deleted' } })
        await tx.snapshot.deleteMany({ where: { instanceId: task.instanceId, OR: state!.snapshots } })
        const instanceUpdateResult = await tx.instance.updateMany({
            where: { id: task.instanceId, status: { not: 'deleted' } },
            data: {
                snapshottedSpecs: { ...(current.snapshottedSpecs as Prisma.JsonObject || {}),
                    recoveryIdentity: { uuid: state.restored.uuid, createdAt: imported.created_at, project: 'default' } },
                name: `${task.originalInstanceName} | restored:${backup.name || 'unknown'}`,
                storagePoolName: state.original.pool,
                restoredFrom: { backupId: task.backupId, backupName: backup.name, restoredAt: new Date().toISOString() }
            }
        })
        if (instanceUpdateResult.count !== 1) throw new RestoreAuthorizationError('实例已删除，恢复结果不再写入')
        const completeResult = await tx.restoreTask.updateMany({
            where: { ...restoreTaskFence(task), recoveryState: { equals: state as Prisma.InputJsonValue } },
            data: { status: 'COMPLETED', progress: 'completed', error: null, finishedAt: new Date() }
        })
        if (completeResult.count !== 1) throw new RestoreAuthorizationError('恢复批次已变化，结果事务回滚')
    }, 90000, check)
}

function continuationFailure(error: unknown): RestoreContinuationError {
    if (error instanceof RestoreContinuationError) return error
    if (error instanceof RestoreOperationPendingError) return new RestoreContinuationError('RESTORE_OPERATION_PENDING', '宿主仍有涉及原实例/副本或无法排除的未决操作，不重复远端动作', true)
    if (error instanceof RestoreIdentityError) return new RestoreContinuationError(error.code, error.message)
    if (String((error as { code?: unknown })?.code) === 'INSTANCE_EXPIRED' || error instanceof Error && error.message === 'INSTANCE_BOOT_BLOCKED') {
        return new RestoreContinuationError('RESTORE_BOOT_BLOCKED', '当前实例已到期、封停或进入删除/交付清理保护，禁止继续恢复启动')
    }
    if (String((error as { code?: unknown })?.code) === 'HOST_SECURITY_MAINTENANCE') {
        return new RestoreContinuationError('RESTORE_HOST_MAINTENANCE', '原宿主仍在安全维护保护中，本次不执行恢复动作', true)
    }
    let cause: unknown = error
    for (let depth = 0; depth < 4; depth++) {
        if (cause instanceof IncusTransportError) {
            return new RestoreContinuationError('RESTORE_RESPONSE_UNVERIFIED', '宿主返回的错误不是已验证的原生 Incus 回执；缺失及操作结果均未确认，禁止凭此继续恢复动作',
                [408, 429, 500, 502, 503, 504].includes(cause.statusCode))
        }
        if (['INCUS_CERTIFICATE_MISMATCH', 'INCUS_FINGERPRINT_MISMATCH', 'INCUS_SERVER_IDENTITY_REQUIRED'].includes(String((cause as { code?: unknown })?.code))) {
            return new RestoreContinuationError('RESTORE_IDENTITY_UNVERIFIED', '原宿主 TLS 身份校验失败，禁止后续恢复动作')
        }
        if (!(cause instanceof Error)) break
        cause = cause.cause
    }
    if (['CUSTOMER_ISOLATION_UNSAFE', 'CUSTOMER_PRIVILEGE_FORBIDDEN',
        'INCUS_CERTIFICATE_MISMATCH', 'INCUS_FINGERPRINT_MISMATCH', 'INCUS_SERVER_IDENTITY_REQUIRED'].includes(String((error as { code?: unknown })?.code))) {
        return new RestoreContinuationError('RESTORE_IDENTITY_UNVERIFIED', '原实例/副本身份、配置、隔离或宿主 TLS 回执未通过，禁止后续写入')
    }
    if (error instanceof RestoreAuthorizationError) {
        if (['实例正在执行其他操作', '恢复批次已变化或实例存在未决操作'].includes(error.message)) {
            return new RestoreContinuationError('RESTORE_WORKFLOW_BUSY', '实例或宿主仍有其他待处理任务/锁，本次未执行新恢复动作', true)
        }
        return new RestoreContinuationError('RESTORE_AUTHORITY_CHANGED', '原操作者会话、权限、归属、宿主、备份绑定或清单已失效/变化，禁止继续原批次')
    }
    if (error instanceof IncusApiError && error.statusCode === 404) {
        return new RestoreContinuationError('RESTORE_RECEIPT_UNAVAILABLE', '原操作回执或必需的实例路径缺失；404 不能代替原导入/身份成功证据')
    }
    if (error instanceof IncusApiError && [401, 403].includes(error.statusCode)) {
        return new RestoreContinuationError('RESTORE_REMOTE_FORBIDDEN', '原宿主拒绝管理请求，禁止继续恢复动作')
    }
    return new RestoreContinuationError('RESTORE_OUTCOME_UNCONFIRMED', '远端动作、管理连接或本地提交未确认；下次仅核对原批次回执，不清除操作门禁', true)
}

/** Diagnostics are CAS-only and never grant customer mutation authority. Even
 * revoked actors retain the original PROCESSING intent and all surviving copies. */
async function diagnoseContinuation(task: RestoreTask, state: RestoreRecoveryState | undefined, error: unknown, admitted: boolean): Promise<void> {
    const reason = continuationFailure(error)
    const priorAttempts = state?.continuation?.attempts ?? 0
    const attempts = Math.min(RESTORE_CONTINUATION_LIMIT, priorAttempts + (!admitted && reason.code !== 'RESTORE_PAUSED' ? 1 : 0))
    const exhausted = !reason.retryable || attempts >= RESTORE_CONTINUATION_LIMIT
    const next = state ? { ...state, continuation: { attempts, exhausted, reasonCode: reason.code,
        ...(!exhausted ? { nextAttemptAt: new Date(Date.now() + restoreContinuationDelay(attempts)).toISOString() } : {}) } } : undefined
    const copy = /^restore-[a-f0-9]{32}$/.test(task.tempInstanceName ?? '') ? ` ${task.tempInstanceName}` : ''
    const message = `${reason.code}: 宿主 #${task.hostId}、实例 #${task.instanceId}、恢复阶段 ${state?.stage ?? '原状态未验证'}：${reason.message}；` +
        `自动续接 ${attempts}/${RESTORE_CONTINUATION_LIMIT}${exhausted ? '，已停止自动核对' : '，已退避等待核对'}；` +
        `已保留临时实例${copy}及所有现存副本，PROCESSING 操作门禁保持；需要人工介入时请核对原 UUID、原操作回执、备份清单与原授权，不要按名称删除副本或清状态`
    await prisma.restoreTask.updateMany({
        where: { ...restoreTaskFence(task), recoveryState: { equals: (state ?? task.recoveryState ?? Prisma.DbNull) as Prisma.InputJsonValue } },
        data: { status: 'PROCESSING', progress: 'manual_intervention', error: message, finishedAt: null,
            ...(next ? { recoveryState: next as Prisma.InputJsonValue } : {}) }
    })
    dbBackoff.arm(error)
}

/** Read bounded keyset pages so permanently manual tasks do not starve other
 * hosts. Each admitted attempt persists its count/backoff before connecting. */
async function reconcileProcessingTasks(): Promise<void> {
    if (stopping || recoveryHeld() || continuingRestoreTaskIds.size >= RESTORE_CONTINUATION_CONCURRENCY) return
    const tasks = await prisma.restoreTask.findMany({
        where: { status: 'PROCESSING', id: { gt: continuationCursor, notIn: [...runningRestoreTaskIds] } },
        orderBy: { id: 'asc' }, take: RESTORE_CONTINUATION_BATCH
    })
    if (tasks.length === 0) { continuationCursor = 0; return }
    for (const task of tasks) {
        if (stopping || recoveryHeld() || continuingRestoreTaskIds.size >= RESTORE_CONTINUATION_CONCURRENCY) break
        // Advance only over rows actually examined, not an unprocessed page tail.
        continuationCursor = task.id
        if (!task.recoveryState && task.progress !== 'manual_intervention' || restoreEvidenceAlreadyRejected(task)) continue
        try {
            const saved = readRestoreRecoveryState(task)
            if (!restoreContinuationDue(saved) && !needsExhaustionDiagnosis(saved)) continue
        } catch { /* Diagnose unverifiable original evidence once, without remote I/O. */ }
        void reconcileRestoreTask(task.id).catch(() => { console.error(`[RestoreWorker] Task ${task.id}: 续接诊断未提交，原门禁保持`) })
    }
}

function restoreEvidenceAlreadyRejected(task: RestoreTask): boolean {
    return task.progress === 'manual_intervention' && /^RESTORE_(STATE|COPY|OPERATION|RETRY_STATE|INTENT)_UNVERIFIED:/.test(task.error ?? '')
}
function needsExhaustionDiagnosis(state: RestoreRecoveryState): boolean {
    return (state.continuation?.attempts ?? 0) >= RESTORE_CONTINUATION_LIMIT && !state.continuation?.exhausted
}

const continuingRestoreTaskIds = new Set<number>()
export async function reconcileRestoreTask(taskId: number): Promise<void> {
    if (stopping || recoveryHeld() || dbBackoff.shouldSkip() || runningRestoreTaskIds.has(taskId) ||
        continuingRestoreTaskIds.size >= RESTORE_CONTINUATION_CONCURRENCY) return
    runningRestoreTaskIds.add(taskId)
    continuingRestoreTaskIds.add(taskId)
    try { await activity.run(() => reconcileRestoreTaskInternal(taskId)) }
    catch (error) { dbBackoff.arm(error); throw error }
    finally { continuingRestoreTaskIds.delete(taskId); runningRestoreTaskIds.delete(taskId) }
}

async function reconcileRestoreTaskInternal(taskId: number): Promise<void> {
    const task = await prisma.restoreTask.findUnique({ where: { id: taskId } })
    if (!task || task.status !== 'PROCESSING' || !task.recoveryState && task.progress !== 'manual_intervention') return
    let state: RestoreRecoveryState | undefined, client: IncusClient | undefined, budget: OperationBudget | undefined
    let admitted = false
    try {
        assertRestoreIoAllowed()
        // Invalid legacy evidence is diagnosed once, not reinterpreted each tick.
        if (restoreEvidenceAlreadyRejected(task)) return
        state = readRestoreRecoveryState(task)
        if (!restoreContinuationDue(state)) {
            if (needsExhaustionDiagnosis(state)) {
                await diagnoseContinuation(task, state, new RestoreContinuationError('RESTORE_RETRY_EXHAUSTED', '原批次续接预算已耗尽，不能再次接纳自动动作'), true)
            }
            return
        }
        const previous = state
        const next: RestoreRecoveryState = { ...previous, intentHash: previous.intentHash ?? restoreIntentHash(task), continuation: { attempts: (previous.continuation?.attempts ?? 0) + 1,
            nextAttemptAt: new Date(Date.now() + restoreContinuationDelay((previous.continuation?.attempts ?? 0) + 1)).toISOString() } }
        const authorized = await restoreStep(task, async tx => {
            const current = await loadAuthorizedRestore(tx, task, { sid: task.actorSid ?? undefined, iat: task.actorIat ?? undefined })
            assertRestoreBinding(task, current)
            await assertRestoreManifest(tx, task, previous)
            const result = await tx.restoreTask.updateMany({ where: { ...restoreTaskFence(task), recoveryState: { equals: previous as Prisma.InputJsonValue } },
                data: { recoveryState: next as Prisma.InputJsonValue, progress: next.stage, error: null, finishedAt: null } })
            if (result.count !== 1) throw new RestoreAuthorizationError('恢复批次或原状态已变化')
            return current
        }, 20000, assertRestoreIoAllowed)
        state = next
        admitted = true
        budget = createOperationBudget(RESTORE_CONTINUATION_TIMEOUT)
        continuationBudgets.set(taskId, budget)
        const ownedBudget = budget
        const check = () => { assertRestoreIoAllowed(); ownedBudget.remaining() }
        check()
        client = guardedRestoreClient(new IncusClient(authorized.host), ownedBudget, check)
        await client.connect()
        const step = <T>(work: (scoped: IncusClient, tx: Prisma.TransactionClient) => Promise<T>) => restoreStep(task, async tx => {
            if (!await tx.restoreTask.findFirst({ where: { ...restoreTaskFence(task), recoveryState: { equals: state! as Prisma.InputJsonValue } } })) {
                throw new RestoreAuthorizationError('恢复批次或原状态已变化')
            }
            await assertRestoreManifest(tx, task, state!)
            return work(client!.withMaintenanceDatabase(tx), tx)
        }, Math.min(100000, ownedBudget.remaining() + 5000), check)
        const advance = async (patch: Partial<RestoreRecoveryState>) => {
            const old = state!, changed = { ...old, ...patch }
            await saveRestoreState(task, changed, old, check)
            state = changed
        }
        const tempName = task.tempInstanceName!
        const mayImport = state.stage === 'stopping'
        if (state.stage === 'stopping') {
            const original = await step(async scoped => {
                const source = await probeRestoreInstance(scoped, task.originalIncusId, state!.original)
                await requireRestoreTargetAbsent(scoped, tempName)
                if (!source) throw new RestoreContinuationError('RESTORE_ORIGINAL_ABSENT', '停止阶段缺少原 UUID 实例，尚无本批次删除回执')
                return source
            })
            if (['Starting', 'Stopping'].includes(original.status)) throw new RestoreContinuationError('RESTORE_SOURCE_BUSY', '原实例仍在切换运行状态，仅退避核对，不重复停止', true)
            if (!['Running', 'Frozen', 'Stopped'].includes(original.status)) throw new RestoreIdentityError('原实例状态无法安全续接停止步骤')
            if (original.status !== 'Stopped') {
                if (authorized.instance.status === 'running') {
                    check()
                    const collected = await collectTrafficForInstanceWithClient({ instanceId: task.instanceId, userId: authorized.instance.userId,
                        incusId: task.originalIncusId, client, currentUsage: authorized.instance.monthlyTrafficUsed })
                    if (!collected.success) throw new RestoreContinuationError('RESTORE_TRAFFIC_UNCONFIRMED', '原实例停止前流量采集未提交，禁止导入/替换', true)
                }
                await step(async scoped => {
                    await requireNoRestoreOperations(scoped, [task.originalIncusId, tempName])
                    await readRestoreIdentity(scoped, task.originalIncusId, state!.original)
                    await stopInstanceForRestore(scoped, task.originalIncusId, ownedBudget.remaining())
                    await readRestoreIdentity(scoped, task.originalIncusId, state!.original, true)
                })
            }
            await advance({ stage: 'importing' })
        }
        if (state.stage === 'importing') {
            if (mayImport) {
                // Only a stopping intent in this same admission may send the
                // FIRST import. A restarted importing intent never sends POST.
                await step(async scoped => {
                    await readRestoreIdentity(scoped, task.originalIncusId, state!.original, true)
                    await requireRestoreTargetAbsent(scoped, tempName)
                    await requireNoRestoreOperations(scoped, [task.originalIncusId, tempName])
                })
                check()
                const { stream } = await getBackupExportStream(client, task.originalIncusId, authorized.backup.incusName,
                    { timeoutMs: ownedBudget.remaining(), signal: ownedBudget.signal })
                const nodeStream = Readable.fromWeb(stream as import('stream/web').ReadableStream)
                try {
                    await step(async scoped => {
                        await readRestoreIdentity(scoped, task.originalIncusId, state!.original, true)
                        await requireRestoreTargetAbsent(scoped, tempName)
                    })
                    check()
                    await restoreFromStream({ client, backupStream: nodeStream, targetName: tempName, poolName: state.original.pool,
                        timeoutMs: ownedBudget.remaining(), signal: ownedBudget.signal,
                        onOperation: async operation => { state = await captureRestoreOperation(task, state!, operation) } })
                } finally { nodeStream.destroy() }
            } else {
                if (!state.operation) throw new RestoreContinuationError('RESTORE_IMPORT_RECEIPT_MISSING', '导入已可能送出但原 operation URL 未保存，绝不重发导入或按名称认领副本')
                const receipt = await step(async scoped => {
                    const source = await probeRestoreInstance(scoped, task.originalIncusId, state!.original)
                    const target = await probeRestoreInstance(scoped, tempName, state!.restored)
                    if (!source && !target) throw new RestoreContinuationError('RESTORE_BOTH_COPIES_ABSENT', '原实例与恢复副本均已缺失，不能补造恢复成功')
                    if (!source) throw new RestoreContinuationError('RESTORE_ORIGINAL_ABSENT', '导入阶段缺少原 UUID 实例，尚无本批次删除回执')
                    if (source.status !== 'Stopped') throw new RestoreIdentityError('导入阶段原 UUID 实例未确认停止')
                    return readRestoreImportReceipt(scoped, state!.operation!, tempName)
                })
                if (!receipt.complete) throw new RestoreContinuationError('RESTORE_IMPORT_PENDING', '原导入操作仍在运行，仅核对其原回执，不重新导入', true)
                // Persist the native association before admitting a previously
                // unrecorded imported UUID. A same name/config alone never wins.
                await advance({ operationTarget: receipt.target })
            }
            const restored = await step(scoped => state!.restored
                ? readRestoreIdentity(scoped, tempName, state!.restored, true)
                : verifyRestoredCopy(scoped, tempName, state!.original))
            await advance({ stage: 'replacing', restored })
        }
        if (state.stage === 'replacing') {
            await step(async scoped => {
                const target = await probeRestoreInstance(scoped, tempName, state!.restored)
                const source = await probeRestoreInstance(scoped, task.originalIncusId, state!.original)
                if (!source && !target) throw new RestoreContinuationError('RESTORE_BOTH_COPIES_ABSENT', '原实例与已记录恢复副本均缺失，不能补造恢复成功')
                if (!target) throw new RestoreContinuationError('RESTORE_COPY_ABSENT', '已记录 UUID 的临时恢复副本缺失，保留原实例，禁止删除')
                if (target.status !== 'Stopped') throw new RestoreIdentityError('已记录恢复副本未确认停止，禁止替换')
                if (source) {
                    await requireNoRestoreOperations(scoped, [task.originalIncusId, tempName])
                    await deleteOriginalForRestore(scoped, task.originalIncusId, state!.original, tempName, state!.restored!)
                }
                // Exact original absence + the stored stopped copy safely
                // converges a lost DELETE reply without sending DELETE again.
                await requireRestoreTargetAbsent(scoped, task.originalIncusId)
                await readRestoreIdentity(scoped, tempName, state!.restored, true)
            })
            await advance({ stage: 'renaming' })
        }
        if (state.stage === 'renaming') {
            await step(async scoped => {
                const source = await probeRestoreInstance(scoped, task.originalIncusId)
                const target = await probeRestoreInstance(scoped, tempName)
                if (!source && !target) throw new RestoreContinuationError('RESTORE_BOTH_COPIES_ABSENT', '原名和临时名均不存在，已记录恢复副本缺失')
                if (source) {
                    if (target) throw new RestoreContinuationError('RESTORE_NAME_OCCUPIED', '原名和临时名均被占用，禁止删除或覆盖任何副本')
                    await readRestoreIdentity(scoped, task.originalIncusId, state!.restored, true)
                    await requireRestoreTargetAbsent(scoped, tempName)
                } else {
                    await requireNoRestoreOperations(scoped, [task.originalIncusId, tempName])
                    await requireRestoreTargetAbsent(scoped, task.originalIncusId)
                    await readRestoreIdentity(scoped, tempName, state!.restored, true)
                    await renameInstance(scoped, tempName, task.originalIncusId)
                    await readRestoreIdentity(scoped, task.originalIncusId, state!.restored, true)
                    await requireRestoreTargetAbsent(scoped, tempName)
                }
            })
            await advance({ stage: 'starting' })
        }
        if (state.stage === 'starting') {
            await step(async scoped => {
                const source = await probeRestoreInstance(scoped, task.originalIncusId, state!.restored)
                const target = await probeRestoreInstance(scoped, tempName)
                if (!source && !target) throw new RestoreContinuationError('RESTORE_BOTH_COPIES_ABSENT', '已记录恢复副本在原名和临时名均不存在')
                if (!source || target) throw new RestoreContinuationError('RESTORE_RENAME_UNCONFIRMED', '已记录 UUID 的恢复副本尚未唯一位于原名，禁止启动或删副本')
                if (source.status === 'Stopped') {
                    await requireNoRestoreOperations(scoped, [task.originalIncusId, tempName])
                    await readRestoreIdentity(scoped, task.originalIncusId, state!.restored, true)
                    await startInstance(scoped.withBillingInstance(task.instanceId), task.originalIncusId)
                } else if (source.status !== 'Running') {
                    throw new RestoreContinuationError('RESTORE_START_UNCONFIRMED', '恢复副本仍在切换运行状态，仅退避核对，不重复启动', true)
                }
                await readRestoreIdentity(scoped, task.originalIncusId, state!.restored)
                const running = await scoped.request<{ status?: string }>('GET', `${restoreInstancePath(task.originalIncusId)}/state`, null, 30000)
                if (running.status !== 'Running') throw new RestoreContinuationError('RESTORE_START_UNCONFIRMED', '恢复副本尚未确认运行，不能完成任务', true)
            })
            await completeRestoreAttempt(task, state, client, authorized.backup, check)
        }
        check()
        await sendNotification(task.userId, 'backup_restored', { instanceName: task.originalInstanceName, backupName: authorized.backup.name, hostName: authorized.host.name })
        check()
        await createLog(task.userId, 'backup', 'backup.restore', '原实例备份恢复已按原持久批次核验完成', 'success', { instanceId: task.instanceId })
    } catch (error) {
        await diagnoseContinuation(task, state, error, admitted)
    } finally {
        budget?.close()
        continuationBudgets.delete(taskId)
        // This transport belongs solely to this bounded continuation, never to
        // the shared Incus pool. Drain/cancel it before releasing local ownership.
        await client?.agent?.destroy()
    }
}

/**
 * 启动恢复任务 Worker
 */
export function startRestoreWorker(): void {
    if (workerInterval) {
        console.warn('[RestoreWorker] Worker 已在运行')
        return
    }
    stopping = false
    console.log('[RestoreWorker] 启动恢复任务调度器')
    workerInterval = setInterval(() => {
        activity.run(processQueue).catch(err => {
            console.error('[RestoreWorker] 队列处理错误:', err)
            dbBackoff.arm(err)
        })
    }, POLL_INTERVAL)

    // 启动超时检查定时器
    if (!timeoutCheckInterval) {
        timeoutCheckInterval = setInterval(() => {
            activity.run(cleanupTimeoutTasks).catch(err => {
                console.error('[RestoreWorker] 超时检查错误:', err)
                dbBackoff.arm(err)
            })
        }, TIMEOUT_CHECK_INTERVAL)
        console.log('[RestoreWorker] 启动超时任务检查器')
    }
}

/**
 * 停止恢复任务 Worker
 */
export async function stopRestoreWorker(): Promise<void> {
    stopping = true
    for (const budget of continuationBudgets.values()) budget.close(new RestoreContinuationError('RESTORE_PAUSED', '服务停止中，原恢复任务已保留', true))
    if (workerInterval) {
        clearInterval(workerInterval)
        workerInterval = null
        console.log('[RestoreWorker] 恢复任务调度器已停止')
    }
    if (timeoutCheckInterval) {
        clearInterval(timeoutCheckInterval)
        timeoutCheckInterval = null
        console.log('[RestoreWorker] 超时任务检查器已停止')
    }
    await activity.drain()
}

/**
 * 检查实例是否有正在进行的恢复任务
 */
export async function hasActiveRestoreTask(instanceId: number): Promise<{ id: number } | null> {
    return prisma.restoreTask.findFirst({
        where: {
            instanceId,
            status: { in: ['PENDING', 'PROCESSING'] }
        },
        select: { id: true }
    })
}

/**
 * 获取任务在队列中的位置
 * 考虑共享锁：上传任务和恢复任务互斥
 */
export async function getQueuePosition(taskId: number): Promise<number> {
    const task = await prisma.restoreTask.findUnique({
        where: { id: taskId },
        select: { hostId: true, createdAt: true, status: true }
    })

    if (!task || task.status !== 'PENDING') return 0

    // 检查是否有正在执行的恢复任务
    const processingRestoreTask = await prisma.restoreTask.findFirst({
        where: {
            hostId: task.hostId,
            status: 'PROCESSING'
        },
        orderBy: { createdAt: 'asc' }
    })

    // 检查是否有正在执行的上传任务（共享锁）
    const processingUploadTask = await prisma.backupUploadTask.findFirst({
        where: {
            hostId: task.hostId,
            status: 'PROCESSING'
        },
        orderBy: { createdAt: 'asc' }
    })

    // 如果有 PROCESSING 任务（恢复或上传），且创建时间早于当前任务，则位置+1
    const hasProcessingTask =
        (processingRestoreTask && processingRestoreTask.createdAt < task.createdAt) ||
        (processingUploadTask && processingUploadTask.createdAt < task.createdAt)
    const processingCount = hasProcessingTask ? 1 : 0

    // 统计创建时间更早的 PENDING 恢复任务数量
    const pendingCount = await prisma.restoreTask.count({
        where: {
            hostId: task.hostId,
            status: 'PENDING',
            createdAt: { lt: task.createdAt }
        }
    })

    return processingCount + pendingCount + 1
}
