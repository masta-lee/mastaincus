import { assertNoPendingSnapshotOperations, } from './snapshot-operation-guards.js'
/**
 * 实例转移相关数据库操作
 */

import { prisma } from './prisma.js'
import { Prisma } from '@prisma/client'
import type { TransferStatus } from '@prisma/client'
import { INSTANCE_OPERATION_LOCK_NAMESPACE, TRANSFER_CREATE_LOCK_NAMESPACE, USER_BALANCE_LOCK_NAMESPACE, advisoryTransactionLock, tryAdvisoryTransactionLock } from './advisory-locks.js'
import { assertNoPendingProxySiteOperations } from './proxy-site-operation-guards.js'
import { transferHostIdentity } from '../lib/transfer-host-identity.js'
import { authorizeUserWrite, type WriteActor } from './user-write-authorization.js'
import { claimOperationVerificationRequirement } from '../lib/operation-verification.js'
import { isTransactionConflict } from '../lib/transaction-conflict.js'
import { recoveryHeld } from '../services/platform-backup-core.js'
import { closeInstanceUserSessions } from '../lib/terminal-proxy.js'
import { revokeTerminalTicketsForInstance } from '../lib/action-ticket.js'

// 事务隔离级别配置
const TRANSFER_TRANSACTION_OPTIONS = {
    isolationLevel: Prisma.TransactionIsolationLevel.Serializable,
    timeout: 10000,
} as const

const TRANSFER_CREATE_LOCK_RETRY_LIMIT = 20
const TRANSFER_CREATE_LOCK_RETRY_DELAY_MS = 100
const TRANSFER_LIST_MAX_PAGE_SIZE = 100
const TRANSFER_LIST_SEARCH_MAX_LENGTH = 128
const TRANSFER_STATUSES = new Set<TransferStatus>(['pending', 'processing', 'accepted', 'rejected', 'cancelled'])

function sleep(ms: number): Promise<void> {
    return new Promise(resolve => setTimeout(resolve, ms))
}

function clampTransferListPagination(page: number | undefined, pageSize: number | undefined): {
    page: number
    pageSize: number
} {
    return {
        page: Number.isInteger(page) && page !== undefined && page > 0 ? page : 1,
        pageSize: Number.isInteger(pageSize) && pageSize !== undefined
            ? Math.min(Math.max(pageSize, 1), TRANSFER_LIST_MAX_PAGE_SIZE)
            : 20
    }
}

function normalizeTransferStatus(status: TransferStatus | string | undefined): TransferStatus | undefined {
    return TRANSFER_STATUSES.has(status as TransferStatus)
        ? status as TransferStatus
        : undefined
}

function normalizeTransferSearch(search: string | undefined): string | undefined {
    const trimmed = search?.trim()
    return trimmed ? trimmed.slice(0, TRANSFER_LIST_SEARCH_MAX_LENGTH) : undefined
}

/**
 * 清理卡住的 processing 状态转移（服务启动时调用）
 * 将所有 processing 状态回滚为 pending，让用户可以重新操作
 */
export async function cleanupStaleTransfers(): Promise<number> {
    const result = await prisma.instanceTransfer.updateMany({
        where: { status: 'processing', cleanupState: { equals: Prisma.DbNull } },
        data: { status: 'pending' }
    })
    return result.count
}

/**
 * 清理超时的 processing 状态转移（运行时定期检查）
 * 将超过 30 分钟仍在 processing 状态的转移回滚为 pending
 * 使用 updatedAt 字段跟踪状态变更时间，避免旧的转移请求刚开始处理就被错误清理
 */
export async function cleanupTimeoutTransfers(): Promise<number> {
    const result = await prisma.instanceTransfer.updateMany({
        where: {
            status: 'processing',
            cleanupState: { equals: Prisma.DbNull },
            updatedAt: {
                lt: new Date(Date.now() - 30 * 60 * 1000) // 30分钟
            }
        },
        data: { status: 'pending' }
    })
    return result.count
}

// 转移快照信息类型
export interface TransferSnapshot {
    packageId: number | null
    packageName: string | null
    hostId: number
    hostName: string
    hostLocation: string | null
    hostCountryCode: string
    originalName: string
    cpu: number
    memory: number
    disk: number
    networkMode: string
    portMappingsCount: number
    snapshotsCount: number
    backupsCount: number
    ipv4: string | null
    ipv6: string | null
    dedicatedIpv4?: boolean
    initiatedByAdminId?: number
}

export async function hasActiveTransferWorkflow(instanceId: number, db: Pick<Prisma.TransactionClient, 'instanceTask' | 'restoreTask' | 'backupUploadTask'> = prisma): Promise<boolean> {
    const where = { instanceId, status: { in: ['PENDING', 'PROCESSING'] as ('PENDING' | 'PROCESSING')[] } }
    const counts = await Promise.all([
        db.instanceTask.count({ where }), db.restoreTask.count({ where }), db.backupUploadTask.count({ where })
    ])
    return counts.some(count => count > 0)
}

// 创建转移请求（带手续费扣除，事务安全）
export async function createTransferWithFee(data: {
    instanceId: number
    fromUserId: number
    toUserId: number
    snapshot: TransferSnapshot
    remark?: string
    fee: number
    instanceName: string
    adminActorId?: number
    actor: WriteActor
    expectedIncusId: string
    expectedHostIdentity: string
}): Promise<{ transferId: number; feeDeducted: boolean }> {
    if (!Number.isFinite(data.fee) || data.fee < 0) throw new Error('TRANSFER_FEE_CHANGED')
    for (let attempt = 0; attempt < TRANSFER_CREATE_LOCK_RETRY_LIMIT; attempt++) {
        const result = await prisma.$transaction(async (tx) => {
            if (!await tryAdvisoryTransactionLock(tx, INSTANCE_OPERATION_LOCK_NAMESPACE, data.instanceId)) return null
            const locked = await tryAdvisoryTransactionLock(tx, TRANSFER_CREATE_LOCK_NAMESPACE, data.instanceId)
            if (!locked) return null

            await tx.$queryRaw`SELECT id FROM instances WHERE id = ${data.instanceId} FOR UPDATE`
            await assertNoPendingSnapshotOperations(tx, data.instanceId)
            await assertNoPendingProxySiteOperations(tx, data.instanceId)
            const current = await tx.instance.findUnique({ where: { id: data.instanceId }, include: { host: true } })
            if (!current || current.userId !== data.fromUserId) throw new Error('TRANSFER_SOURCE_CHANGED')
            await tx.$queryRaw`SELECT id FROM hosts WHERE id = ${current.hostId} FOR SHARE`
            current.host = await tx.host.findUniqueOrThrow({ where: { id: current.hostId } })
            if (current.incusId !== data.expectedIncusId || transferHostIdentity(current.host) !== data.expectedHostIdentity) {
                throw new Error('TRANSFER_SOURCE_CHANGED')
            }
            const accountIds = [...new Set([data.actor.id, data.fromUserId, data.toUserId])].sort((a, b) => a - b)
            await tx.$queryRaw(Prisma.sql`SELECT id FROM users WHERE id IN (${Prisma.join(accountIds)}) ORDER BY id FOR UPDATE`)
            if (data.actor.id !== (data.adminActorId ?? data.fromUserId) || !await authorizeUserWrite(tx, data.actor.id, data.actor)) {
                throw new Error('AUTHENTICATION_STATE_CHANGED')
            }
            if (!['running', 'stopped'].includes(current.status) || current.provisioningCleanupPending || current.deletionBillingPending) {
                throw new Error('TRANSFER_INVALID_STATUS')
            }
            if (current.host.transferEnabled === false) throw new Error('TRANSFER_HOST_DISABLED')
            if (current.dedicatedIpv4 && (!current.dedicatedNetworkReady || current.host.publicIpSyncBlocked || current.host.poolFaulted)) {
                throw new Error('TRANSFER_INVALID_STATUS')
            }
            if (await hasActiveTransferWorkflow(data.instanceId, tx)) {
                throw new Error('TRANSFER_INSTANCE_BUSY')
            }
            const source = await tx.user.findUnique({ where: { id: data.fromUserId }, select: { status: true } })
            if (!source || source.status !== 'active') throw new Error('TRANSFER_SOURCE_CHANGED')
            const recipient = await tx.user.findUnique({ where: { id: data.toUserId }, select: { status: true, role: true } })
            if (!recipient || recipient.status !== 'active') throw new Error('TRANSFER_TO_BANNED')
            if (data.fromUserId === data.toUserId) throw new Error('TRANSFER_TO_SELF')
            if (data.adminActorId !== undefined) {
                const actor = await tx.user.findUnique({ where: { id: data.adminActorId }, select: { role: true, status: true } })
                if (actor?.role !== 'admin' || actor.status !== 'active') throw new Error('FORBIDDEN')
                if (recipient.role !== 'user') throw new Error('TRANSFER_TARGET_UNAVAILABLE')
            }
            await tx.$queryRaw`SELECT id FROM system_configs WHERE key = 'transfer_fee' FOR SHARE`
            const feeConfig = await tx.systemConfig.findUnique({ where: { key: 'transfer_fee' }, select: { value: true } })
            const feeValue = Number.parseFloat(feeConfig?.value ?? '0')
            if (data.fee !== (Number.isFinite(feeValue) ? feeValue : 0)) throw new Error('TRANSFER_FEE_CHANGED')

            // 0. 在事务内检查是否已有 pending/processing 转移
            const existingTransfer = await tx.instanceTransfer.findFirst({
                where: {
                    instanceId: data.instanceId,
                    status: { in: ['pending', 'processing'] }
                }
            })
            if (existingTransfer) {
                throw new Error('TRANSFER_ALREADY_PENDING')
            }

            const verification = await claimOperationVerificationRequirement(data.actor.id, 'transfer_instance', data.instanceId, data.actor, tx)
            if (!verification.verified) throw new Error('VERIFICATION_REQUIRED')

            // 1. 如果有手续费，先扣费
            if (data.fee > 0) {
                const balanceLocked = await tryAdvisoryTransactionLock(tx, USER_BALANCE_LOCK_NAMESPACE, data.fromUserId)
                if (!balanceLocked) {
                    throw new Error('BALANCE_CONFLICT')
                }

                const user = await tx.user.findUnique({
                    where: { id: data.fromUserId },
                    select: { balance: true }
                })

                if (!user) {
                    throw new Error('USER_NOT_FOUND')
                }

                const balanceBefore = Number(user.balance)
                if (balanceBefore < data.fee) {
                    throw new Error('INSUFFICIENT_BALANCE')
                }

                const balanceUpdateResult = await tx.user.updateMany({
                    where: {
                        id: data.fromUserId,
                        balance: { gte: data.fee }
                    },
                    data: { balance: { decrement: data.fee } }
                })

                if (balanceUpdateResult.count === 0) {
                    throw new Error('INSUFFICIENT_BALANCE')
                }

                const updatedUser = await tx.user.findUnique({
                    where: { id: data.fromUserId },
                    select: { balance: true }
                })
                if (!updatedUser) {
                    throw new Error('USER_NOT_FOUND')
                }
                const balanceAfter = Number(updatedUser.balance)

                await tx.balanceLog.create({
                    data: {
                        userId: data.fromUserId,
                        type: 'transfer_fee',
                        amount: -data.fee,
                        balanceBefore,
                        balanceAfter,
                        instanceId: data.instanceId,
                        remark: `转移实例 "${data.instanceName}" 手续费`
                    }
                })
            }

            const transfer = await tx.instanceTransfer.create({
                data: {
                    instanceId: data.instanceId,
                    fromUserId: data.fromUserId,
                    toUserId: data.toUserId,
                    snapshot: data.snapshot as any,
                    remark: data.remark,
                    fee: data.fee > 0 ? data.fee : null,
                    status: 'pending'
                }
            })

            return { transferId: transfer.id, feeDeducted: data.fee > 0 }
        })

        if (result) {
            return result
        }

        await sleep(TRANSFER_CREATE_LOCK_RETRY_DELAY_MS * (attempt + 1))
    }

    throw new Error('TRANSFER_ALREADY_PENDING')
}

// 创建转移请求（不带手续费，保持向后兼容）
export async function createTransfer(data: {
    instanceId: number
    fromUserId: number
    toUserId: number
    snapshot: TransferSnapshot
    remark?: string
    fee?: number
}): Promise<number> {
    for (let attempt = 0; attempt < TRANSFER_CREATE_LOCK_RETRY_LIMIT; attempt++) {
        const transferId = await prisma.$transaction(async (tx) => {
            if (!await tryAdvisoryTransactionLock(tx, INSTANCE_OPERATION_LOCK_NAMESPACE, data.instanceId)) return null
            const locked = await tryAdvisoryTransactionLock(tx, TRANSFER_CREATE_LOCK_NAMESPACE, data.instanceId)
            if (!locked) return null
            await tx.$queryRaw`SELECT id FROM instances WHERE id = ${data.instanceId} FOR UPDATE`
            await assertNoPendingSnapshotOperations(tx, data.instanceId)
            await assertNoPendingProxySiteOperations(tx, data.instanceId)

            const existingTransfer = await tx.instanceTransfer.findFirst({
                where: {
                    instanceId: data.instanceId,
                    status: { in: ['pending', 'processing'] }
                }
            })
            if (existingTransfer) {
                throw new Error('TRANSFER_ALREADY_PENDING')
            }

            const transfer = await tx.instanceTransfer.create({
                data: {
                    instanceId: data.instanceId,
                    fromUserId: data.fromUserId,
                    toUserId: data.toUserId,
                    snapshot: data.snapshot as any,
                    remark: data.remark,
                    fee: data.fee,
                    status: 'pending'
                }
            })

            return transfer.id
        })

        if (transferId !== null) {
            return transferId
        }

        await sleep(TRANSFER_CREATE_LOCK_RETRY_DELAY_MS * (attempt + 1))
    }

    throw new Error('TRANSFER_ALREADY_PENDING')
}

// 检查实例是否有待处理的转移（包括 pending 和 processing 状态）
export async function hasPendingTransfer(instanceId: number): Promise<boolean> {
    const count = await prisma.instanceTransfer.count({
        where: {
            instanceId,
            status: { in: ['pending', 'processing'] }
        }
    })
    return count > 0
}

// 获取实例的待处理转移（包括 pending 和 processing 状态）
export async function getPendingTransferByInstanceId(instanceId: number) {
    return prisma.instanceTransfer.findFirst({
        where: {
            instanceId,
            status: { in: ['pending', 'processing'] }
        },
        include: {
            fromUser: {
                select: { id: true, username: true, email: true, avatarStyle: true, avatarBadgeId: true }
            },
            toUser: {
                select: { id: true, username: true, email: true, avatarStyle: true, avatarBadgeId: true }
            }
        }
    })
}

// 获取转移详情
export async function getTransferById(id: number) {
    return prisma.instanceTransfer.findUnique({
        where: { id },
        include: {
            instance: {
                select: {
                    id: true,
                    name: true,
                    status: true,
                    image: true
                }
            },
            fromUser: {
                select: { id: true, username: true, email: true, avatarStyle: true, avatarBadgeId: true }
            },
            toUser: {
                select: { id: true, username: true, email: true, avatarStyle: true, avatarBadgeId: true }
            }
        }
    })
}

// 获取转移详情（包含手续费字段）
export async function getTransferByIdWithFee(id: number) {
    const transfer = await prisma.instanceTransfer.findUnique({
        where: { id },
        select: {
            id: true,
            instanceId: true,
            fromUserId: true,
            toUserId: true,
            status: true,
            snapshot: true,
            remark: true,
            rejectReason: true,
            fee: true,
            createdAt: true,
            updatedAt: true,
            acceptedAt: true,
            rejectedAt: true,
            cancelledAt: true,
            instance: {
                select: {
                    id: true,
                    name: true,
                    status: true,
                    image: true
                }
            },
            fromUser: {
                select: { id: true, username: true, email: true, avatarStyle: true, avatarBadgeId: true }
            },
            toUser: {
                select: { id: true, username: true, email: true, avatarStyle: true, avatarBadgeId: true }
            }
        }
    })
    return transfer
}

// 退还转移手续费（事务安全）
export async function refundTransferFee(data: {
    transferId: number
    fromUserId: number
    fee: number
    instanceId: number
    instanceName: string
    reason: 'rejected' | 'cancelled'
}): Promise<{ success: boolean; error?: string }> {
    try {
        await prisma.$transaction(async (tx) => {
            const balanceLocked = await tryAdvisoryTransactionLock(tx, USER_BALANCE_LOCK_NAMESPACE, data.fromUserId)
            if (!balanceLocked) {
                throw new Error('BALANCE_CONFLICT')
            }

            // 1. 获取当前余额
            const user = await tx.user.findUnique({
                where: { id: data.fromUserId },
                select: { balance: true }
            })
            
            if (!user) {
                throw new Error('USER_NOT_FOUND')
            }
            
            const balanceBefore = Number(user.balance)
            
            // 2. 更新余额
            const updatedUser = await tx.user.update({
                where: { id: data.fromUserId },
                data: { balance: { increment: data.fee } },
                select: { balance: true }
            })
            const balanceAfter = Number(updatedUser.balance)
            
            // 3. 创建退款日志
            const remarkMap = {
                rejected: `转移实例 "${data.instanceName}" 被拒绝，退还手续费`,
                cancelled: `取消转移实例 "${data.instanceName}"，退还手续费`
            }
            
            await tx.balanceLog.create({
                data: {
                    userId: data.fromUserId,
                    type: 'transfer_refund',
                    amount: data.fee,
                    balanceBefore,
                    balanceAfter,
                    instanceId: data.instanceId,
                    remark: remarkMap[data.reason]
                }
            })
        })
        
        return { success: true }
    } catch (error) {
        return {
            success: false,
            error: error instanceof Error ? error.message : '退款失败'
        }
    }
}

// 获取用户发起的转移列表
export async function getTransfersSent(userId: number, options: {
    page: number
    pageSize: number
    status?: TransferStatus | string
    search?: string
}) {
    const { page, pageSize } = clampTransferListPagination(options.page, options.pageSize)
    const status = normalizeTransferStatus(options.status)
    const searchTerm = normalizeTransferSearch(options.search)
    const where: any = { fromUserId: userId }
    if (status) {
        where.status = status
    }

    // 搜索条件
    if (searchTerm) {
        where.OR = [
            { instance: { name: { contains: searchTerm, mode: 'insensitive' } } },
            { toUser: { username: { contains: searchTerm, mode: 'insensitive' } } },
            { remark: { contains: searchTerm, mode: 'insensitive' } }
        ]
    }

    const [items, total] = await Promise.all([
        prisma.instanceTransfer.findMany({
            where,
            include: {
                instance: {
                    select: { id: true, name: true, status: true, image: true }
                },
                toUser: {
                    select: { id: true, username: true, email: true, avatarStyle: true, avatarBadgeId: true }
                }
            },
            orderBy: { createdAt: 'desc' },
            skip: (page - 1) * pageSize,
            take: pageSize
        }),
        prisma.instanceTransfer.count({ where })
    ])

    return {
        items,
        total,
        page,
        pageSize,
        totalPages: Math.ceil(total / pageSize)
    }
}

// 获取用户收到的转移列表
export async function getTransfersReceived(userId: number, options: {
    page: number
    pageSize: number
    status?: TransferStatus | string
    search?: string
}) {
    const { page, pageSize } = clampTransferListPagination(options.page, options.pageSize)
    const status = normalizeTransferStatus(options.status)
    const searchTerm = normalizeTransferSearch(options.search)
    const where: any = { toUserId: userId }
    if (status) {
        where.status = status
    }

    // 搜索条件
    if (searchTerm) {
        where.OR = [
            { instance: { name: { contains: searchTerm, mode: 'insensitive' } } },
            { fromUser: { username: { contains: searchTerm, mode: 'insensitive' } } },
            { remark: { contains: searchTerm, mode: 'insensitive' } }
        ]
    }

    const [items, total] = await Promise.all([
        prisma.instanceTransfer.findMany({
            where,
            include: {
                instance: {
                    select: { id: true, name: true, status: true, image: true }
                },
                fromUser: {
                    select: { id: true, username: true, email: true, avatarStyle: true, avatarBadgeId: true }
                }
            },
            orderBy: { createdAt: 'desc' },
            skip: (page - 1) * pageSize,
            take: pageSize
        }),
        prisma.instanceTransfer.count({ where })
    ])

    return {
        items,
        total,
        page,
        pageSize,
        totalPages: Math.ceil(total / pageSize)
    }
}

// 获取用户待处理的接收数量（仅 pending 状态，processing 不显示为待接收）
export async function getPendingReceivedCount(userId: number): Promise<number> {
    return prisma.instanceTransfer.count({
        where: {
            toUserId: userId,
            status: 'pending'  // 仅计算 pending，processing 表示正在处理中
        }
    })
}

// 更新转移状态为已接受
export async function acceptTransfer(id: number): Promise<void> {
    await prisma.instanceTransfer.update({
        where: { id },
        data: {
            status: 'accepted',
            acceptedAt: new Date()
        }
    })
}

// 更新转移状态为已拒绝
export async function rejectTransfer(id: number, reason?: string): Promise<void> {
    await prisma.instanceTransfer.update({
        where: { id },
        data: {
            status: 'rejected',
            rejectedAt: new Date(),
            rejectReason: reason
        }
    })
}

// 更新转移状态为已取消
export async function cancelTransfer(id: number): Promise<void> {
    await prisma.instanceTransfer.update({
        where: { id },
        data: {
            status: 'cancelled',
            cancelledAt: new Date()
        }
    })
}

// 执行转移（事务操作）
// 注意：不再更新实例配额，因为不再限制用户的实例配额
// 安全改进：显式指定 Serializable 隔离级别，确保操作一致性
export async function executeTransfer(
    transferId: number,
    instanceId: number,
    fromUserId: number,
    toUserId: number,
    newInstanceName: string,
    newIncusId: string,
    expectedIncusId?: string,
    attemptId?: string,
    actor?: WriteActor
): Promise<void> {
    // Finalization has database effects only. Each retry obtains a fresh snapshot
    // and rechecks the durable attempt, ownership, authorization and resource fences.
    for (let attempt = 0; ; attempt++) {
        try {
            await prisma.$transaction(async (tx) => {
                await advisoryTransactionLock(tx, INSTANCE_OPERATION_LOCK_NAMESPACE, instanceId)
                await tx.$queryRaw`SELECT id FROM instances WHERE id = ${instanceId} FOR UPDATE`
                await assertNoPendingSnapshotOperations(tx, instanceId)
                await assertNoPendingProxySiteOperations(tx, instanceId)
                const source = await tx.instance.findUniqueOrThrow({ where: { id: instanceId }, select: { hostId: true } })
                await tx.$queryRaw`SELECT id FROM hosts WHERE id = ${source.hostId} FOR SHARE`
                await tx.$queryRaw`SELECT id FROM instance_transfers WHERE id = ${transferId} FOR UPDATE`
                // 获取转移记录，获取 fee 和 fromUserId
                const transfer = await tx.instanceTransfer.findUnique({
                    where: { id: transferId },
                    select: { fee: true, fromUserId: true, toUserId: true, instanceId: true, status: true, cleanupState: true }
                })
                const current = await tx.instance.findUnique({ where: { id: instanceId }, include: { host: true } })
                // A lost response after commit may be acknowledged only for this exact
                // authorized plan and completed target; never write or bill it again.
                const receipt = transfer?.cleanupState as Record<string, unknown> | null
                if (transfer?.status === 'accepted' && transfer.instanceId === instanceId &&
                    transfer.fromUserId === fromUserId && transfer.toUserId === toUserId &&
                    receipt?.stage === 'finalize' && receipt.attemptId === attemptId && attemptId &&
                    receipt.oldIncusId === expectedIncusId && receipt.newIncusId === newIncusId && receipt.newName === newInstanceName &&
                    receipt.sourceOwnerId === fromUserId && receipt.targetOwnerId === toUserId &&
                    current?.userId === toUserId && current.incusId === newIncusId && current.name === newInstanceName &&
                    receipt.hostId === current.hostId && receipt.hostIdentity === transferHostIdentity(current.host)) {
                  if (!actor || ![fromUserId, toUserId].includes(actor.id) || !await authorizeUserWrite(tx, actor.id, actor, true)) throw new Error('FORBIDDEN')
                  return
                }
                if (!transfer || transfer.status !== 'processing' || transfer.instanceId !== instanceId ||
                    transfer.fromUserId !== fromUserId || transfer.toUserId !== toUserId || !current || current.userId !== fromUserId ||
                    (expectedIncusId !== undefined && current.incusId !== expectedIncusId)) throw new Error('TRANSFER_SOURCE_CHANGED')
                if (transfer.cleanupState === null ||
                    ((transfer.cleanupState as any).stage !== 'finalize' || (transfer.cleanupState as any).newIncusId !== newIncusId ||
                    (transfer.cleanupState as any).newName !== newInstanceName || (transfer.cleanupState as any).oldIncusId !== current.incusId ||
                    (transfer.cleanupState as any).sourceOwnerId !== fromUserId || (transfer.cleanupState as any).targetOwnerId !== toUserId ||
                    (transfer.cleanupState as any).hostId !== current.hostId || (transfer.cleanupState as any).dedicated !== current.dedicatedIpv4 ||
                    (transfer.cleanupState as any).hostIdentity !== transferHostIdentity(current.host) ||
                    !(transfer.cleanupState as any).remoteUuid || !attemptId || (transfer.cleanupState as any).attemptId !== attemptId)) {
                    throw new Error('TRANSFER_CLEANUP_PENDING')
                }
                const parties = [...new Set([fromUserId, toUserId])].sort((a, b) => a - b)
                await tx.$queryRaw(Prisma.sql`SELECT id FROM users WHERE id IN (${Prisma.join(parties)}) ORDER BY id FOR UPDATE`)
                if (!actor || !parties.includes(actor.id) || !await authorizeUserWrite(tx, actor.id, actor, true)) throw new Error('FORBIDDEN')
                const recipient = await tx.user.findUnique({ where: { id: toUserId }, select: { status: true } })
                if (!recipient || recipient.status !== 'active') throw new Error('TRANSFER_TO_BANNED')
                if ((await tx.user.findUnique({ where: { id: fromUserId }, select: { status: true } }))?.status !== 'active') throw new Error('TRANSFER_SOURCE_CHANGED')
                if (!current.host.transferEnabled) throw new Error('TRANSFER_HOST_DISABLED')
                if (!['running', 'stopped'].includes(current.status) || current.provisioningCleanupPending || current.deletionBillingPending ||
                    (current.dedicatedIpv4 && (!current.dedicatedNetworkReady || current.host.publicIpSyncBlocked || current.host.poolFaulted || newIncusId !== current.incusId)) ||
                    (!current.dedicatedIpv4 && current.status !== 'stopped')) {
                    throw new Error('TRANSFER_INVALID_STATUS')
                }
                if (await hasActiveTransferWorkflow(instanceId, tx)) {
                    throw new Error('TRANSFER_INSTANCE_BUSY')
                }
                if (await tx.proxySite.count({ where: { instanceId } }) || await tx.snapshot.count({ where: { instanceId } }) ||
                    await tx.backup.count({ where: { instanceId, status: { not: 'deleted' } } }) ||
                    !current.dedicatedIpv4 && await tx.portMapping.count({ where: { instanceId } })) throw new Error('TRANSFER_CLEANUP_RESOURCES_CHANGED')

                // 注意：不再更新实例配额，实例转移只更新实例的所有者、名称和 Incus ID

                if (recoveryHeld()) throw new Error('PLATFORM_RECOVERY_HELD')
                // 更新实例所有者、名称和 Incus ID；新所有者需自行确认并重新开启自动续费
                await tx.instance.update({
                    where: { id: instanceId },
                    data: {
                        userId: toUserId,
                        name: newInstanceName,
                        incusId: newIncusId,
                        autoRenew: false,
                        displayOrder: 0
                    }
                })

                // 更新转移状态
                const now = new Date()
                await tx.instanceTransfer.update({
                    where: { id: transferId },
                    data: {
                        status: 'accepted',
                        acceptedAt: now
                    }
                })

                // 如果有手续费，创建计费记录（用于收入统计和记录展示）
                if (transfer?.fee && Number(transfer.fee) > 0) {
                    await tx.instanceBillingRecord.create({
                        data: {
                            instanceId,
                            userId: transfer.fromUserId,  // 发起方支付手续费
                            type: 'transfer_fee',
                            amount: transfer.fee,
                            months: 0,  // 手续费不涉及月数
                            periodStart: now,
                            periodEnd: now,
                            remark: `转移实例手续费`
                        }
                    })
                }
            }, TRANSFER_TRANSACTION_OPTIONS)
            revokeTerminalTicketsForInstance(instanceId, fromUserId)
            closeInstanceUserSessions(instanceId, fromUserId, 'Instance ownership transferred')
            return
        } catch (error) {
            if (!isTransactionConflict(error)) throw error
            if (attempt >= 3) throw new Error('TRANSFER_DATABASE_RETRY_PENDING')
            await sleep(50 * 2 ** attempt)
        }
    }
}
