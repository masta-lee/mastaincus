import { generateRandomIPv6 } from '../lib/ip-calculator.js'
import { DEDICATED_BANDWIDTH } from './dedicated-delivery.js'
import { customerIpv6View } from '../lib/host-public-ipv6.js'
import { applyCustomerInstanceView } from '../lib/customer-instance-view.js'
import { IncusClient } from '../lib/incus/incus-client.js'
/**
 * 一机一卖的多台订单：购物车结算与「直接付款」共用的唯一下单路径。
 *
 * 规则（已与产品确认）：
 *   - 整单全有或全无：任何一台预占不到，整单回滚、一分钱不扣，逐行回报缺口。
 *   - 先付先得：加购不占库存，占库存的只有这里的事务。
 *   - 事务里只做数据库操作；IP 预留、cloud-init、存储池、Incus 开通全部在提交之后逐台执行。
 *   - 按 poolPriceId 升序预占，所有事务加锁顺序一致，跨商品订单不会互相死锁。
 *   - 账单仍然每台一条 newPurchase（月费 + 初装费），退租、退款、续费、到期全部沿用。
 */
import { Prisma } from '@prisma/client'
import { customAlphabet } from 'nanoid'
import { createHash, randomUUID } from 'node:crypto'
import { advisoryTransactionLock, advisoryTransactionLockString, IP_ADDRESS_ALLOCATION_LOCK_NAMESPACE, USER_BALANCE_LOCK_NAMESPACE } from '../db/advisory-locks.js'
import { lockHostGroups } from './host-groups.js'
import * as db from '../db/index.js'
import { prisma } from '../db/prisma.js'
import { createLog } from '../db/logs.js'
import { calculateCreateBilling } from '../db/billing-operations.js'
import { getPlanById } from '../db/package-plans.js'
import { getSystemConfigNumber } from '../db/system-config.js'
import { isImageCompatibleWithMemory } from '../db/images.js'
import { officialImageAvailable } from '../lib/official-image-availability.js'
import { validateCommandsOwnership, mergeCommandContents, getImageDistroFromAlias } from '../db/custom-init-commands.js'
import { ErrorCode, type ErrorCodeType } from '../lib/errors.js'
import { generateIncusConfig, generateRandomPassword } from '../lib/incus-config-generator.js'
import { encryptSensitiveData, decryptSensitiveData, validateName } from '../lib/security.js'
import { createInstanceAsync, compensateFailedInstanceCreation } from '../routes/instances.js'
import { notifyAdminPoolOrderPurchase } from '../lib/admin-alerts.js'
import { poolInventory, resolvePoolProduct } from './host-pool-prices.js'
import { authorizeUserWrite, lockAdministrativeUserMutation, type WriteSession } from '../db/user-write-authorization.js'

const shortId = customAlphabet('abcdefghijklmnopqrstuvwxyz0123456789', 8)

const DEFAULT_MAX_INSTANCES = 100
const NETWORK_MODES = ['nat', 'nat_ipv6', 'nat_ipv6_nat', 'ipv6_only', 'ipv6_nat'] as const
type NetworkMode = typeof NETWORK_MODES[number]

export interface PoolOrderItemInput {
  poolPriceId: number
  quantity: number
  namePrefix: string
  image: string
  customInitCommandIds?: number[]
}

export interface PoolOrderInput {
  requestId: string
  turnstileToken?: string
  items: PoolOrderItemInput[]
  /** SSH 密钥可选：缺省即「仅密码」下单，密码由系统生成并在响应里返回。 */
  sshKeyId?: number | null
  /** 前端按购物车展示价算出的整单总额（分），用于拦住「加购后改价」。 */
  expectedTotal: number
}

export interface PoolOrderResult {
  batchId: string
  /** 实际扣款总额（分） */
  total: number
  instances: Array<{
    id: number
    name: string
    incusId: string
    host: string | null
    status: string
    refunded: boolean
    refundPending: boolean
    refundedToBalance?: boolean
    sshPort: number | null
    rootPassword: string | null
    publicIpUpdating: boolean
    publicIpv6Addresses?: string[]
    publicIpv6Status?: string
  }>
}

export class PoolOrderError extends Error {
  constructor(
    public readonly code: ErrorCodeType,
    message: string,
    public readonly details: Record<string, unknown> = {}
  ) {
    super(message)
    this.name = 'PoolOrderError'
  }
}

/** 池子的系统架构由机型决定：E2 是 x86，ARM 各核心是 aarch64。与前端的推导保持一致。 */
function architectureOfPreset(preset: string): 'x86_64' | 'aarch64' {
  return preset.startsWith('ARM') ? 'aarch64' : 'x86_64'
}

function roundMoney(value: number): number {
  return Math.round(value * 100) / 100
}

interface PlannedInstance {
  name: string
  incusId: string
  rootPassword: string
  sshPort: number | null
  configPayload: Record<string, string>
  extraShellCommands?: string
}

export interface ResolvedItem {
  imageId: number
  imageSnapshot: { architecture: string; instanceType: string; icon: string }
  commandSnapshot: Array<{ id: number; userId: number; name: string; command: string; distros: string; enabled: boolean }>
  input: PoolOrderItemInput
  product: NonNullable<Awaited<ReturnType<typeof resolvePoolProduct>>>
  pkg: NonNullable<Awaited<ReturnType<typeof db.getPackageById>>>
  plan: NonNullable<Awaited<ReturnType<typeof getPlanById>>>
  billing: ReturnType<typeof calculateCreateBilling>
  networkMode: NetworkMode
  planned: PlannedInstance[]
}

/** 名字：一台时就是客户填的名字，多台时「前缀-01」起编号。 */
function buildInstanceNames(prefix: string, quantity: number): string[] {
  if (quantity === 1) return [prefix]
  const width = Math.max(2, String(quantity).length)
  return Array.from({ length: quantity }, (_, index) => `${prefix}-${String(index + 1).padStart(width, '0')}`)
}

/**
 * 事务之前的全部校验与定价。失败即抛错，此时还没有锁任何机器。
 */
export async function prepareOrder(userId: number, input: PoolOrderInput, sshKey: string): Promise<{ items: ResolvedItem[]; totalYuan: number; totalCount: number }> {
  if (!Array.isArray(input.items) || input.items.length === 0) {
    throw new PoolOrderError(ErrorCode.POOL_ORDER_INVALID, '订单为空')
  }

  const maxInstances = Math.max(1, Math.min(100, Math.floor(await getSystemConfigNumber('pool_order_max_instances', DEFAULT_MAX_INSTANCES))))
  const totalCount = input.items.reduce((sum, item) => sum + item.quantity, 0)
  if (input.items.some(item => !Number.isInteger(item.quantity) || item.quantity < 1)) {
    throw new PoolOrderError(ErrorCode.POOL_ORDER_INVALID, '数量必须是正整数')
  }
  if (totalCount > maxInstances) {
    throw new PoolOrderError(ErrorCode.POOL_ORDER_TOO_LARGE, `一次最多购买 ${maxInstances} 台`, { max: maxInstances, requested: totalCount })
  }

  const seenNames = new Set<string>()
  const items: ResolvedItem[] = []
  let totalYuan = 0

  // 同一商品多行按 poolPriceId 排序，预占时加锁顺序才一致。
  const sortedInputs = [...input.items].sort((left, right) => left.poolPriceId - right.poolPriceId)

  for (const item of sortedInputs) {
    const product = await resolvePoolProduct(item.poolPriceId)
    if (!product) throw new PoolOrderError(ErrorCode.PACKAGE_UNAVAILABLE, `商品 #${item.poolPriceId} 不存在或已下架`, { poolPriceId: item.poolPriceId })

    const [pkg, plan] = await Promise.all([db.getPackageById(product.packageId), getPlanById(product.planId)])
    if (!pkg || !pkg.active || !plan || !plan.isActive) {
      throw new PoolOrderError(ErrorCode.PACKAGE_UNAVAILABLE, `商品 #${item.poolPriceId} 不可购买`, { poolPriceId: item.poolPriceId })
    }

    // 名字：格式校验沿用单台路径，同一单内不得重名。
    const names = buildInstanceNames(item.namePrefix.trim(), item.quantity)
    for (const name of names) {
      const validation = validateName(name, 'Instance name', 2, 64)
      if (!validation.valid) throw new PoolOrderError(ErrorCode.INVALID_NAME, validation.message || '实例名称不合法', { name })
      if (seenNames.has(name)) throw new PoolOrderError(ErrorCode.POOL_ORDER_INVALID, `实例名称重复：${name}`, { name })
      seenNames.add(name)
    }

    // 镜像：必须存在、可见、容器镜像、架构与机型一致、与配额内存兼容。
    const image = await prisma.systemImage.findUnique({ where: { remoteAlias: item.image } })
    if (!image || image.hidden) throw new PoolOrderError(ErrorCode.IMAGE_NOT_FOUND, `镜像不可用：${item.image}`, { poolPriceId: item.poolPriceId })
    if (await officialImageAvailable(item.image, image.architecture, 'container') === false) {
      throw new PoolOrderError(ErrorCode.IMAGE_NOT_FOUND, '所选镜像已被官方源下架，请刷新并重新选择', { poolPriceId: item.poolPriceId })
    }
    if (image.instanceType === 'vm') throw new PoolOrderError(ErrorCode.IMAGE_TYPE_MISMATCH, `镜像 ${item.image} 只支持虚拟机`, { poolPriceId: item.poolPriceId })
    const architecture = architectureOfPreset(product.price.resourcePreset)
    if (image.architecture !== architecture) {
      throw new PoolOrderError(ErrorCode.IMAGE_TYPE_MISMATCH, `镜像 ${item.image} 的架构 ${image.architecture} 与机型 ${product.price.resourcePreset} 不匹配`, { poolPriceId: item.poolPriceId })
    }
    if (!await isImageCompatibleWithMemory(item.image, plan.memory)) {
      throw new PoolOrderError(ErrorCode.IMAGE_MEMORY_INCOMPATIBLE, `镜像 ${item.image} 不适用于该内存配额`, { poolPriceId: item.poolPriceId })
    }

    // 自定义初始化命令：归属与发行版兼容性沿用现有校验。
    let extraShellCommands: string | undefined
    let commandSnapshot: ResolvedItem['commandSnapshot'] = []
    if (item.customInitCommandIds && item.customInitCommandIds.length > 0) {
      const validation = await validateCommandsOwnership(item.customInitCommandIds, userId)
      if (!validation.valid) throw new PoolOrderError(ErrorCode.INVALID_PARAMS, '自定义初始化命令不可用', { poolPriceId: item.poolPriceId })
      commandSnapshot = validation.commands.map(cmd => ({ id: cmd.id, userId: cmd.userId, name: cmd.name, command: cmd.command,
        distros: JSON.stringify(cmd.distros), enabled: cmd.enabled })).sort((a, b) => a.id - b.id)
      const distro = getImageDistroFromAlias(item.image)
      const compatible = validation.commands.filter(cmd => cmd.distros.includes('all') || cmd.distros.includes(distro))
      if (compatible.length > 0) extraShellCommands = mergeCommandContents(compatible)
    }

    const networkMode = (NETWORK_MODES as readonly string[]).includes(pkg.network_mode || '')
      ? (pkg.network_mode as NetworkMode)
      : 'nat'

    // Pool products charge the configured setup fee once; renewals use only the monthly price.
    const monthlyPrice = Number(product.price.monthlyPrice) / 100
    const setupFee = Number(product.price.setupFee) / 100
    const billing = {
      ...calculateCreateBilling(plan),
      price: monthlyPrice,
      setupFee,
      totalPrice: roundMoney(monthlyPrice + setupFee)
    }
    totalYuan = roundMoney(totalYuan + billing.totalPrice * item.quantity)

    const planned: PlannedInstance[] = names.map(name => {
      const rootPassword = generateRandomPassword(16)
      const { configPayload, metaData } = generateIncusConfig({
        instanceName: name,
        imageAlias: item.image,
        rootPassword,
        sshKey,
        networkMode,
        type: 'container',
        extraShellCommands
      })
      return { name, incusId: `u${userId}-${shortId()}`, rootPassword, sshPort: metaData.sshPort, configPayload, extraShellCommands }
    })

    items.push({ imageId: image.id, imageSnapshot: { architecture: image.architecture, instanceType: image.instanceType, icon: image.icon },
      commandSnapshot, input: item, product, pkg, plan, billing, networkMode, planned })
  }

  const totalCents = Math.round(totalYuan * 100)
  if (totalCents !== input.expectedTotal) {
    throw new PoolOrderError(ErrorCode.POOL_PRICE_CHANGED, '价格已变动，请确认新的合计', { expectedTotal: input.expectedTotal, total: totalCents })
  }

  return { items, totalYuan, totalCount }
}

/**
 * 缺货回包：事务已回滚之后，按分配器同一套就绪判据算出每个商品的可售台数，
 * 让购物车能把数量上限改成真实余量，而不只是知道「有一行不够」。
 */
async function buildShortages(items: ResolvedItem[]): Promise<Array<{ poolPriceId: number; requested: number; available: number }>> {
  const pools = await poolInventory({ readyOnly: true })
  const requested = new Map<number, { item: ResolvedItem; quantity: number }>()
  for (const item of items) {
    const existing = requested.get(item.product.price.id)
    requested.set(item.product.price.id, { item, quantity: (existing?.quantity ?? 0) + item.input.quantity })
  }
  return [...requested.values()].map(({ item, quantity }) => {
    const price = item.product.price
    const pool = pools.find(row => row.machineGroupId === price.machineGroupId && row.resourcePreset === price.resourcePreset && row.regionGroupId === price.regionGroupId && row.diskGiB === price.diskGiB)
    return { poolPriceId: price.id, requested: quantity, available: pool?.idle ?? 0 }
  }).filter(row => row.requested > row.available)
}

export interface CreatedInstance {
  instanceId: number
  host: NonNullable<Awaited<ReturnType<typeof db.selectAndReserveHostWithLock>>>
  item: ResolvedItem
  planned: PlannedInstance
}

export function poolOrderHash(input: PoolOrderInput): string {
  return createHash('sha256').update(JSON.stringify({
    items: input.items.map(item => ({ poolPriceId: item.poolPriceId, quantity: item.quantity, namePrefix: item.namePrefix.trim(), image: item.image,
      customInitCommandIds: item.customInitCommandIds ?? [] })), sshKeyId: input.sshKeyId ?? null, expectedTotal: input.expectedTotal
  })).digest('hex')
}

export async function getPoolOrderResult(userId: number, batchId: string, client: Prisma.TransactionClient = prisma): Promise<PoolOrderResult | null> {
  const order = await client.poolOrder.findFirst({ where: { id: batchId, userId } })
  if (!order) return null
  const instances = await client.instance.findMany({ where: { purchaseBatchId: batchId, userId }, orderBy: { id: 'asc' }, include: {
    host: { select: { natPublicIp: true, publicIpSyncBlocked: true, publicIpSync: true } },
    portMappings: { where: { protocol: 'tcp' }, select: { privatePort: true, publicPort: true } }
  } })
  const refunds = await client.instanceBillingRecord.findMany({ where: { userId, instanceId: { in: instances.map(instance => instance.id) }, type: 'refund' }, select: { instanceId: true, amount: true, remark: true } })
  const failedIds = new Set(instances.filter(instance => instance.status === 'error' || (instance.snapshottedSpecs as { poolProvision?: { phase?: string } } | null)?.poolProvision?.phase === 'failed').map(instance => instance.id))
  const externalRefunds = await client.checkoutRefund.findMany({ where: { orderId: batchId, instanceId: { in: instances.map(instance => instance.id) } } })
  const ledgerIds = externalRefunds.flatMap(refund => {
    const id = refund.status === 'refunded' ? /^balance-log:([1-9]\d*)$/.exec(refund.resolution || '')?.[1] : undefined
    return id && Number.isSafeInteger(Number(id)) && Number(id) <= 2147483647 ? [Number(id)] : []
  })
  const walletReceipts = ledgerIds.length ? await client.balanceLog.findMany({ where: {
    id: { in: ledgerIds }, userId, orderId: batchId, type: 'refund'
  }, select: { id: true, instanceId: true, amount: true, balanceBefore: true, balanceAfter: true } }) : []
  const creditedInstances = new Set(externalRefunds.filter(refund => ['provisioning_failed','fulfillment_failed'].includes(refund.reason) && walletReceipts.some(ledger =>
    refund.resolution === `balance-log:${ledger.id}` && ledger.instanceId === refund.instanceId &&
    Math.round(Number(ledger.amount) * 100) === refund.amountCents &&
    ledger.balanceAfter.minus(ledger.balanceBefore).equals(ledger.amount))).map(refund => refund.instanceId))
  const pendingExternal = new Set(externalRefunds.filter(refund => refund.status === 'pending').map(refund => refund.instanceId))
  const refunded = new Set(refunds.filter(refund => refund.remark?.includes('实例创建失败自动退款') && !pendingExternal.has(refund.instanceId)).map(refund => refund.instanceId))
  const purchases = await client.instanceBillingRecord.findMany({ where: { userId, instanceId: { in: instances.map(instance => instance.id) }, type: 'newPurchase' }, select: { instanceId: true, amount: true } })
  const paid = new Set(purchases.filter(purchase => Number(purchase.amount) > 0).map(purchase => purchase.instanceId))
  for (const purchase of purchases) {
    const returned = refunds.filter(refund => refund.instanceId === purchase.instanceId).reduce((sum, refund) => sum + Math.abs(Number(refund.amount)), 0)
    if (failedIds.has(purchase.instanceId) && !pendingExternal.has(purchase.instanceId) && returned >= Number(purchase.amount)) refunded.add(purchase.instanceId)
  }
  return { batchId, total: Number(order.totalCents), instances: instances.map(instance => {
    const failedCreation = (instance.snapshottedSpecs as { poolProvision?: { phase?: string } } | null)?.poolProvision?.phase === 'failed'
    const address: Record<string, any> = { nat_public_ip: instance.host.natPublicIp }
    applyCustomerInstanceView(address, { dedicated_ipv4: instance.dedicatedIpv4, dedicated_network_ready: instance.dedicatedNetworkReady,
      public_ip_sync_blocked: instance.host.publicIpSyncBlocked, public_ip_sync: instance.host.publicIpSync,
      dedicated_ipv6: instance.dedicatedIpv6, host_id: instance.hostId, incus_id: instance.incusId }, false)
    const ready = address.dedicatedNetworkReady && ['running', 'stopped'].includes(instance.status)
    const ipv6 = instance.dedicatedIpv4 ? { addresses: address.publicIpv6Addresses, status: address.publicIpv6Status }
      : customerIpv6View(instance.dedicatedIpv6, { hostId: instance.hostId, instanceName: instance.incusId, networkReady: instance.dedicatedNetworkReady })
    return { id: instance.id, name: instance.name, incusId: instance.incusId, status: failedCreation ? 'error' : instance.status, refunded: refunded.has(instance.id),
      refundedToBalance: refunded.has(instance.id) && creditedInstances.has(instance.id),
      refundPending: (failedCreation || instance.status === 'error') && (pendingExternal.has(instance.id) || (paid.has(instance.id) && !refunded.has(instance.id))),
      host: ready ? address.ipv4 ?? instance.host.natPublicIp : null, sshPort: ready ? 22 : null, publicIpUpdating: address.publicIpUpdating,
      publicIpv6Addresses: ['running', 'stopped'].includes(instance.status) ? ipv6?.addresses ?? [] : [], publicIpv6Status: ipv6?.status ?? 'none',
      rootPassword: ready && instance.rootPassword ? decryptSensitiveData(instance.rootPassword) : null }
  }) }
}

export interface AdminPoolOrderOptions { actorId: number; billing: 'free' | 'paid'; chargeFirstMonth: boolean }

async function authorizeCheckout(tx: Prisma.TransactionClient, userId: number, session: WriteSession | undefined, admin?: AdminPoolOrderOptions) {
  if (admin) {
    try {
      const target = await lockAdministrativeUserMutation(tx, userId, { id: admin.actorId, ...session })
      if (target.status === 'active') return
    } catch (error) {
      if (!(error instanceof Error) || !['ADMIN_ACTOR_FORBIDDEN', 'USER_NOT_FOUND'].includes(error.message)) throw error
    }
  } else if (await authorizeUserWrite(tx, userId, session)) return
  throw new PoolOrderError(ErrorCode.FORBIDDEN, '当前登录状态或账号权限已变更，请重新登录')
}

export async function placePoolOrder(userId: number, username: string, input: PoolOrderInput, adminOptions?: AdminPoolOrderOptions, session?: WriteSession): Promise<PoolOrderResult> {
  if (adminOptions) {
    const actor = await prisma.user.findUnique({ where: { id: adminOptions.actorId }, select: { role: true, status: true } })
    if (!actor || actor.role !== 'admin' || actor.status !== 'active') throw new PoolOrderError(ErrorCode.FORBIDDEN, '管理员权限不足')
  }
  const requestHash = adminOptions ? createHash('sha256').update(JSON.stringify({ input: poolOrderHash(input), adminOptions })).digest('hex') : poolOrderHash(input)
  const existingOrder = await prisma.poolOrder.findUnique({ where: { id: input.requestId } })
  if (existingOrder) {
    await prisma.$transaction(async tx => {
      await advisoryTransactionLock(tx, USER_BALANCE_LOCK_NAMESPACE, userId)
      await authorizeCheckout(tx, userId, session, adminOptions)
    })
    if (existingOrder.userId !== userId || existingOrder.requestHash !== requestHash) throw new PoolOrderError(ErrorCode.POOL_ORDER_INVALID, '结算请求已用于另一张订单')
    return (await getPoolOrderResult(userId, input.requestId))!
  }

  // SSH 密钥可选：不传则只按系统生成的密码开通（客户从响应里拿到 rootPassword）。
  let sshKey = ''
  if (input.sshKeyId !== undefined && input.sshKeyId !== null) {
    const keyRecord = await db.getSSHKeyById(input.sshKeyId)
    if (!keyRecord || keyRecord.user_id !== userId) {
      throw new PoolOrderError(ErrorCode.SSH_KEY_NOT_OWNED, 'SSH 密钥不存在或不属于当前用户')
    }
    sshKey = keyRecord.public_key
  }

  const { items, totalYuan: quotedTotal, totalCount } = await prepareOrder(userId, input, sshKey)
  const waiveCharge = adminOptions && (adminOptions.billing === 'free' || !adminOptions.chargeFirstMonth)
  const totalYuan = waiveCharge ? 0 : quotedTotal
  const totalCents = Math.round(totalYuan * 100)
  const batchId = input.requestId
  const now = new Date()

  let created: CreatedInstance[] | null
  try {
    created = await prisma.$transaction(async tx => {
      await advisoryTransactionLock(tx, USER_BALANCE_LOCK_NAMESPACE, userId)
      // Pricing and account mutations keep the same lock order, then authorization
      // is rechecked before both a new debit and an existing receipt are returned.
      await lockHostGroups(tx)
      await authorizeCheckout(tx, userId, session, adminOptions)
      if (await tx.checkoutOrder.count({ where: { id: batchId } })) throw new PoolOrderError(ErrorCode.POOL_ORDER_INVALID, '请在原购买订单中继续付款')
      const previous = await tx.poolOrder.findUnique({ where: { id: batchId } })
      if (previous) {
        if (previous.userId !== userId || previous.requestHash !== requestHash) throw new PoolOrderError(ErrorCode.POOL_ORDER_INVALID, '结算请求冲突')
        return null
      }
      await validatePreparedOrder(tx, userId, input, sshKey, items)
      await tx.poolOrder.create({ data: { id: batchId, userId, requestHash, totalCents } })
      // 先扣款再预占：预占失败整单回滚时扣款一并撤销；带余额条件的原子更新防止并发下单用旧余额覆盖。
      const walletUpdate = await tx.user.updateMany({
        where: { id: userId, balance: { gte: totalYuan } },
        data: { balance: { decrement: totalYuan } }
      })
      if (walletUpdate.count !== 1) throw new PoolOrderError(ErrorCode.BALANCE_INSUFFICIENT, '余额不足')

      const updatedUser = await tx.user.findUnique({ where: { id: userId }, select: { balance: true } })
      if (!updatedUser) throw new PoolOrderError(ErrorCode.USER_NOT_FOUND, '用户不存在')
      const balanceAfter = Number(updatedUser.balance)
      const balanceLog = await tx.balanceLog.create({
        data: {
          userId,
          type: 'consume',
          amount: -totalYuan,
          balanceBefore: roundMoney(balanceAfter + totalYuan),
          balanceAfter,
          remark: `购买实例订单 ${batchId}：${totalCount} 台`
        }
      })

      const results: CreatedInstance[] = []
      for (const item of items) {
        const price = item.product.price
        for (let index = 0; index < item.planned.length; index++) {
          const planned = item.planned[index]
          const lockedHost = await db.selectAndReserveHostWithLock(tx, {
            cpu: item.plan.cpu,
            memory: item.plan.memory,
            disk: item.plan.disk,
            portCount: 0,
            packageId: item.pkg.id,
            networkMode: item.networkMode,
            poolImageId: item.imageId,
            poolMachineGroupId: price.machineGroupId,
            poolRegionGroupId: price.regionGroupId,
            poolResourcePreset: price.resourcePreset,
            poolDiskGiB: price.diskGiB
          })
          if (!lockedHost) {
            throw new PoolOrderError(ErrorCode.POOL_STOCK_SHORT, '库存不足', {
              shortages: [{ poolPriceId: price.id, requested: item.input.quantity, available: index }]
            })
          }

          const instance = await materializePoolInstance(tx, { userId, batchId, sshKey, item, planned, lockedHost,
            adminOptions, waiveCharge: !!waiveCharge, balanceLogId: balanceLog.id, now })
          results.push({ instanceId: instance.id, host: lockedHost, item, planned })
        }
      }
      return results
    }, {
      isolationLevel: Prisma.TransactionIsolationLevel.ReadCommitted,
      timeout: 120000
    })
  } catch (error) {
    if (error instanceof PoolOrderError && error.code === ErrorCode.POOL_STOCK_SHORT) {
      const shortages = await buildShortages(items).catch(() => null)
      if (shortages && shortages.length > 0) {
        throw new PoolOrderError(error.code, error.message, { shortages })
      }
    }
    throw error
  }

  if (created === null) return (await getPoolOrderResult(userId, batchId))!

  // 管理员告警：池订单扣款（余额支付）
  void notifyAdminPoolOrderPurchase({
    userId,
    batchId,
    totalCount,
    totalYuan,
    namePrefix: input.items[0]?.namePrefix || null,
    image: input.items[0]?.image || null
  }).catch(err => console.warn('[PoolOrder] 管理员扣款告警发送失败:', err))

  // 事务之后逐台完成 IP 预留、cloud-init、存储池并入队开通。
  // Preparation failures enter the same immediate, idempotent compensation as ordinary purchases.
  for (const entry of created) {
    try {
      await startProvisioning(userId, sshKey, entry)
    } catch (error) {
      await compensateFailedInstanceCreation({ instanceId: entry.instanceId, host: entry.host, userId,
        resources: { cpu: entry.item.plan.cpu, memory: entry.item.plan.memory, disk: entry.item.plan.disk },
        networkMode: entry.item.networkMode, portLimit: entry.item.plan.portLimit, instanceName: entry.planned.incusId,
        errorMessage: error instanceof Error ? error.message : 'Provisioning preparation failed'
      }).catch(compensationError => console.error('[PoolOrder] Preparation compensation pending', entry.instanceId, compensationError))
    }
  }

  await createLog(
    adminOptions?.actorId ?? userId,
    'instance',
    adminOptions ? 'admin.instance.create' : 'instance.pool_order',
    `Pool order ${batchId}: ${totalCount} instance(s), ¥${totalYuan.toFixed(2)} for ${username}${adminOptions ? ` (${adminOptions.billing}, charge=${!waiveCharge})` : ''}`,
    'success'
  ).catch(() => console.error('[PoolOrder] Audit log unavailable'))

  return (await getPoolOrderResult(userId, batchId))!
}

/** 与单台路径的「阶段六」一致：IP 预留 → 带静态地址重生成 cloud-init → 存储池 → 异步开通。 */
export async function startProvisioning(userId: number, sshKey: string, entry: CreatedInstance): Promise<void> {
  const { instanceId, host, item, planned } = entry
  const hostWithIpv6 = host as typeof host & {
    ipv6_subnet?: string | null
    ipv6_gateway?: string | null
    ipv6_parent_interface?: string | null
  }
  // Pool products currently use PayIncus NAT delivery; do not invent an independent IPv6 address.
  const preparation = await prisma.$transaction(async tx => {
    await tx.$queryRaw`SELECT id FROM instances WHERE id = ${instanceId} FOR UPDATE`
    const current = await tx.instance.findUniqueOrThrow({ where: { id: instanceId } })
    if ((current.snapshottedSpecs as { poolProvision?: { phase?: string } } | null)?.poolProvision?.phase === 'creating') return null
    if (current.status !== 'creating' || current.provisioningCleanupPending || current.hostId !== host.id || current.userId !== userId || current.incusId !== planned.incusId) {
      throw new Error('Pool preparation was cancelled or replaced')
    }
    const ipv4 = current.ipv4 || await db.allocateAndReserveNatIpv4(host.id, instanceId, tx)
    if (!ipv4) throw new Error('NAT IPv4 allocation failed')
    const reserved = { ipv4, ipv6: null as string | null }
    const previousIpv6 = await tx.ipAddress.findFirst({ where: { instanceId, hostId: host.id, type: 'inet6' }, select: { address: true } })
    if (previousIpv6) reserved.ipv6 = previousIpv6.address
    if (hostWithIpv6.ipv6_subnet && !reserved.ipv6) {
      for (let attempt = 0; attempt < 20; attempt++) {
        const candidate = generateRandomIPv6(hostWithIpv6.ipv6_subnet)
        // The same address can be selected on two hosts with overlapping
        // subnets. Keep the check and reservation in the shared address lane.
        await advisoryTransactionLockString(tx, IP_ADDRESS_ALLOCATION_LOCK_NAMESPACE, candidate)
        if (await db.isIpAddressExists(candidate, tx)) continue
        await tx.ipAddress.create({ data: { address: candidate, type: 'inet6', isPrimary: true, device: 'eth1', hostId: host.id, instanceId } })
        reserved.ipv6 = candidate
        break
      }
      if (!reserved.ipv6) throw new Error('IPv6 address allocation failed')
    }
    const networkMode = reserved.ipv6 ? 'nat_ipv6' as const : item.networkMode
    const storagePool = await db.resolveStoragePoolForNewInstance(host.id, { packageId: item.pkg.id, client: tx })
    if (!storagePool) throw new Error('System storage pool is unavailable')
    await tx.instance.update({ where: { id: instanceId }, data: { networkMode, storagePoolName: storagePool } })
    return { reserved, networkMode, storagePool }
    })
  if (!preparation) return
  const { reserved, networkMode, storagePool } = preparation

  // 与单台路径一致：拿到静态地址后重新生成带 network-config 的 cloud-init
  let configPayload = planned.configPayload
  if (reserved.ipv4 || reserved.ipv6) {
    const regenerated = generateIncusConfig({
      instanceName: planned.name,
      imageAlias: item.input.image,
      rootPassword: planned.rootPassword,
      sshKey,
      networkMode,
      type: 'container',
      network: {
        ipAddress: `${reserved.ipv4}/22`,
        gateway: '10.10.0.1',
        dns: reserved.ipv4 ? ['10.10.0.1'] : undefined,
        ipv6Address: reserved.ipv6 ? `${reserved.ipv6}/128` : undefined,
        ipv6Gateway: reserved.ipv6 ? 'fe80::1' : undefined
      },
      extraShellCommands: planned.extraShellCommands
    })
    configPayload = regenerated.configPayload
  }

  void createInstanceAsync(instanceId, host, {
    name: planned.incusId,
    image: item.input.image,
    cpu: item.plan.cpu,
    memory: item.plan.memory,
    disk: item.plan.disk,
    swapEnabled: false,
    swapSize: item.plan.swapSize,
    cloudInitConfig: configPayload,
    networkMode,
    nested: Boolean(item.pkg.nested),
    privileged: Boolean(item.pkg.privileged),
    portLimit: 0,
    instanceType: 'container',
    sshPort: planned.sshPort,
    storagePool,
    ipv4Address: reserved.ipv4,
    ipv6Address: reserved.ipv6,
    ipv6Gateway: hostWithIpv6.ipv6_gateway || null,
    hostInterface: hostWithIpv6.ipv6_parent_interface || 'eth0',
    limitsIngress: DEDICATED_BANDWIDTH,
    limitsEgress: DEDICATED_BANDWIDTH
  }, userId, {
    cpu: item.plan.cpu,
    memory: item.plan.memory,
    disk: item.plan.disk,
  }).catch(error => {
    console.error(`[PoolOrder] 实例 ${instanceId} 开通失败:`, error instanceof Error ? error.message : error)
  })
}

export async function validatePreparedOrder(tx: Prisma.TransactionClient, userId: number, input: PoolOrderInput, sshKey: string, items: ResolvedItem[], accepted = false) {
      // Price changes, group edits and checkout use the same lock order.
      // Keep the validated credentials and image definitions unchanged until the
      // order commits; preparation may have happened before a long balance wait.
      if (input.sshKeyId != null) {
        await tx.$queryRaw`SELECT id FROM ssh_keys WHERE id = ${input.sshKeyId} FOR SHARE`
        const key = await tx.sshKey.findUnique({ where: { id: input.sshKeyId } })
        if (!key || key.userId !== userId || key.publicKey !== sshKey) {
          throw new PoolOrderError(ErrorCode.SSH_KEY_NOT_OWNED, 'SSH密钥已变更，请重新选择')
        }
      }
      const imageIds = [...new Set(items.map(item => item.imageId))].sort((a, b) => a - b)
      await tx.$queryRaw`SELECT id FROM system_images WHERE id IN (${Prisma.join(imageIds)}) ORDER BY id FOR SHARE`
      const commandIds = [...new Set(items.flatMap(item => item.commandSnapshot.map(command => command.id)))].sort((a, b) => a - b)
      if (commandIds.length) await tx.$queryRaw`SELECT id FROM custom_init_commands WHERE id IN (${Prisma.join(commandIds)}) ORDER BY id FOR SHARE`
      for (const item of items) {
        const price = await tx.hostPoolPrice.findUnique({ where: { id: item.product.price.id } })
        if (!price?.active || price.shadowPlanId !== item.plan.id) throw new PoolOrderError(ErrorCode.PACKAGE_UNAVAILABLE, '商品已下架')
        if (!accepted && (Number(price.monthlyPrice) !== Number(item.product.price.monthlyPrice) || Number(price.setupFee) !== Number(item.product.price.setupFee))) {
          throw new PoolOrderError(ErrorCode.POOL_PRICE_CHANGED, '价格已变动，请刷新购物车')
        }
        const plan = await tx.packagePlan.findUnique({ where: { id: item.plan.id }, include: { package: true } })
        if (!plan?.isActive || !plan.package.active) throw new PoolOrderError(ErrorCode.PACKAGE_UNAVAILABLE, '商品已下架')
        if (!accepted && plan.updatedAt.getTime() !== item.plan.updatedAt.getTime()) throw new PoolOrderError(ErrorCode.POOL_PRICE_CHANGED, '商品配置已变动，请刷新购物车')
        const image = await tx.systemImage.findFirst({ where: { remoteAlias: item.input.image, hidden: false } })
        if (!image) throw new PoolOrderError(ErrorCode.IMAGE_NOT_FOUND, '镜像已下架')
        if (image.id !== item.imageId || image.architecture !== item.imageSnapshot.architecture ||
          image.instanceType !== item.imageSnapshot.instanceType || image.icon !== item.imageSnapshot.icon) {
          throw new PoolOrderError(ErrorCode.IMAGE_TYPE_MISMATCH, '镜像配置已变更，请重新选择')
        }
        if (item.commandSnapshot.length) {
          const commands = await tx.customInitCommand.findMany({ where: { id: { in: item.commandSnapshot.map(command => command.id) } },
            select: { id: true, userId: true, name: true, command: true, distros: true, enabled: true }, orderBy: { id: 'asc' } })
          const unchanged = commands.length === item.commandSnapshot.length && commands.every((command, index) => {
            const prepared = item.commandSnapshot[index]
            return command.id === prepared.id && command.userId === userId && command.enabled && command.name === prepared.name &&
              command.command === prepared.command && JSON.stringify(JSON.parse(command.distros)) === prepared.distros
          })
          if (!unchanged) throw new PoolOrderError(ErrorCode.INVALID_PARAMS, '初始化命令已变更，请重新选择')
        }
      }
}
export async function materializePoolInstance(tx: Prisma.TransactionClient, args: {
  userId: number; batchId: string; sshKey: string; item: ResolvedItem; planned: ResolvedItem['planned'][number];
  lockedHost: CreatedInstance['host']; adminOptions?: AdminPoolOrderOptions; waiveCharge: boolean; balanceLogId: number | null; now: Date
}) {
  const { userId, batchId, sshKey, item, planned, lockedHost, adminOptions, waiveCharge, balanceLogId, now } = args
  const price = item.product.price
          const monthlyTrafficLimit = null
          const bandwidthLimit = DEDICATED_BANDWIDTH

          const instance = await tx.instance.create({
            data: {
              incusId: planned.incusId,
              name: planned.name,
              userId,
              hostId: lockedHost.id,
              packageId: item.pkg.id,
              packagePlanId: adminOptions?.billing === 'free' ? null : item.plan.id,
              image: item.input.image,
              cpu: item.plan.cpu,
              memory: item.plan.memory,
              disk: item.plan.disk,
              networkMode: item.networkMode,
              snapshottedSpecs: {
                packageId: item.pkg.id,
                packageName: item.pkg.name,
                cpuMax: item.pkg.cpu_max,
                memoryMax: item.pkg.memory_max,
                diskMax: item.pkg.disk_max,
                networkMode: item.networkMode,
                portLimit: 0,
                nested: Boolean(item.pkg.nested),
                privileged: Boolean(item.pkg.privileged),
                sshPublicKey: sshKey || null,
                nodeSelectors: [],
                billingMode: 'package',
                packagePlanId: adminOptions?.billing === 'free' ? null : item.plan.id,
                poolPriceId: price.id,
                purchaseBatchId: batchId,
                poolProvision: { version: 1, phase: 'prepared' },
                // Commit the identity with the purchase, before any remote work.
                // A backup of prepared must still recognize its later guest.
                managedCleanup: { attempt: randomUUID(), endpointHash: createHash('sha256').update(IncusClient.normalizeUrl(lockedHost.url)).digest('hex') },
                createdAt: now.toISOString()
              } as Prisma.InputJsonValue,
              sshPort: planned.sshPort,
              rootPassword: encryptSensitiveData(planned.rootPassword),
              status: 'creating',
              dedicatedIpv4: true,
              monthlyTrafficLimit,
              portLimit: 0,
              snapshotLimit: item.plan.snapshotLimit,
              backupLimit: item.plan.backupLimit,
              siteLimit: item.plan.siteLimit,
              swapEnabled: false,
              swapSize: item.plan.swapSize,
              limitsIngress: bandwidthLimit,
              limitsEgress: bandwidthLimit,
              expiresAt: adminOptions?.billing === 'free' ? null : item.billing.expiresAt,
              billingPrice: adminOptions?.billing === 'free' ? null : item.billing.price,
              billingCycle: item.billing.billingCycle,
              poolPriceId: price.id,
              purchaseBatchId: batchId,
              autoRenew: false
            }
          })

          await tx.instanceBillingRecord.create({
            data: {
              instanceId: instance.id,
              userId,
              type: 'newPurchase',
              amount: waiveCharge ? 0 : item.billing.totalPrice,
              months: item.billing.billingCycle,
              periodStart: now,
              periodEnd: item.billing.expiresAt,
              balanceLogId,
              purchaseBatchId: batchId,
              remark: item.billing.setupFee > 0
                ? `新开通 ${item.billing.billingCycle} 个月，含初装费 ¥${item.billing.setupFee.toFixed(2)}（订单 ${batchId}）`
                : `新开通 ${item.billing.billingCycle} 个月（订单 ${batchId}）`
            }
          })

          if (!waiveCharge) await db.processHostingIncome(lockedHost.id, item.billing.totalPrice, instance.id, 'purchase', tx)
  return instance
}
