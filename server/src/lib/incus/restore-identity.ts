import { createHash } from 'node:crypto'
import { IncusApiError, type IncusClient } from './incus-client.js'
import type { IncusInstance } from '../../types/incus.js'
import { assertCustomerProfiles } from './customer-isolation.js'

export type RestoreInstanceIdentity = { uuid: string; type: string; pool: string; configurationHash: string; createdAt?:string }
export class RestoreIdentityError extends Error {
  constructor(message: string, readonly code = 'RESTORE_IDENTITY_UNVERIFIED') { super(message) }
}
const UUID_PATTERN = /^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$/i
const restoreTimestamp = (value: unknown): value is string => typeof value === 'string' && value.length <= 64 &&
  /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?(?:Z|[+-]\d{2}:\d{2})$/.test(value) && Number.isFinite(Date.parse(value))
export type RestoreObservation = { identity: RestoreInstanceIdentity; status: IncusInstance['status'] }
export class RestoreOperationPendingError extends Error {
  readonly code = 'RESTORE_OPERATION_PENDING'
}
/** The boot coordinator may compare its temporary autostart change separately.
 * Ordinary restore identity always protects every original boot setting. */
export function restoreConfigurationHash(remote:Parameters<typeof assertCustomerProfiles>[1],ignoreAutostart=false):string {
  const config=remote.expanded_config??remote.config??{},devices=remote.expanded_devices??remote.devices
  const protectedConfig=Object.fromEntries(Object.entries(config).filter(([key])=>
    (!ignoreAutostart||key!=='boot.autostart')&&(/^(limits\.|security\.|boot\.|environment\.|raw\.|linux\.|nvidia\.)/.test(key)||
    /^volatile\..+\.(hwaddr|last_state\.(ip_addresses|hwaddr))$/.test(key)||/^volatile\.(idmap|last_state\.idmap)/.test(key))))
  return createHash('sha256').update(JSON.stringify(canonical([devices,protectedConfig]))).digest('hex')
}
const safeName = (name: string) => /^[a-zA-Z0-9][a-zA-Z0-9_.-]*$/.test(name)
export function restoreInstancePath(name: string) {
  if (!safeName(name)) throw new Error('恢复实例名称无效')
  return `/1.0/instances/${encodeURIComponent(name)}`
}
function canonical(value: unknown): unknown {
  if (Array.isArray(value)) return value.map(canonical)
  if (value && typeof value === 'object') return Object.fromEntries(Object.entries(value).sort(([a], [b]) => a.localeCompare(b, 'en')).map(([k, v]) => [k, canonical(v)]))
  return value
}

/** Hash device and runtime network/resource identity without persisting guest configuration or secrets. */
async function readRestoreObservation(client: IncusClient, name: string, expected?: RestoreInstanceIdentity, stopped = false): Promise<RestoreObservation> {
  const remote = await client.request<IncusInstance>('GET', restoreInstancePath(name), null, 30000)
  if (!remote || typeof remote !== 'object' || Array.isArray(remote)) throw new RestoreIdentityError('恢复实例原生回执格式无效')
  await assertCustomerProfiles(client, remote)
  const config = remote.expanded_config ?? remote.config ?? {}
  const uuid = config['volatile.uuid'] ?? remote.config?.['volatile.uuid']
  const devices = remote.expanded_devices ?? remote.devices
  const roots = Object.values(devices ?? {}).filter(device => device.type === 'disk' && device.path === '/')
  if (remote.name !== name || !['container', 'virtual-machine'].includes(remote.type) ||
    !uuid || !UUID_PATTERN.test(uuid) || !devices || roots.length !== 1 ||
    !['Running', 'Stopped', 'Frozen', 'Starting', 'Stopping', 'Error'].includes(remote.status) ||
    typeof roots[0].pool !== 'string' || !safeName(roots[0].pool) || stopped && remote.status !== 'Stopped') {
    throw new RestoreIdentityError('恢复实例UUID、设备、存储池或停止状态未确认')
  }
  // UUID and generated start-time metadata change after import. Network addresses,
  // MACs, idmaps, explicit devices, resource limits and security settings may not.
  const createdAt=(remote as IncusInstance & {created_at?:string}).created_at
  if (createdAt !== undefined && !restoreTimestamp(createdAt)) throw new RestoreIdentityError('恢复实例创建时间回执无效')
  const identity = { uuid, type: remote.type, pool: roots[0].pool, ...(createdAt?{createdAt}:{}),
    configurationHash: restoreConfigurationHash(remote) }
  if (expected && (identity.uuid !== expected.uuid || identity.type !== expected.type || identity.pool !== expected.pool ||
    identity.configurationHash !== expected.configurationHash || expected.createdAt !== undefined && identity.createdAt !== expected.createdAt)) {
    throw new RestoreIdentityError('恢复实例身份或网络/磁盘配置已变化，已停止后续操作')
  }
  return { identity, status: remote.status }
}

export async function readRestoreIdentity(client: IncusClient, name: string, expected?: RestoreInstanceIdentity, stopped = false) {
  return (await readRestoreObservation(client, name, expected, stopped)).identity
}

/** Only a native 404 for the exact instance path proves absence. A state/profile
 * 404, an HTTP proxy error or text mentioning not found is not absence proof. */
export async function probeRestoreInstance(client: IncusClient, name: string, expected?: RestoreInstanceIdentity): Promise<RestoreObservation | null> {
  try { return await readRestoreObservation(client, name, expected) }
  catch (error) {
    if (error instanceof IncusApiError && error.nativeResponse === true && error.statusCode === 404 && error.path === restoreInstancePath(name)) return null
    throw error
  }
}

/** A saved import URL alone, or a same-name/configuration guest, cannot prove
 * import completion. Require the native receipt's exact id and target resource. */
export async function readRestoreImportReceipt(client: IncusClient, operation: string, tempName: string) {
  const id = operation.slice('/1.0/operations/'.length), target = restoreInstancePath(tempName)
  if (!operation.startsWith('/1.0/operations/') || !UUID_PATTERN.test(id)) throw new RestoreIdentityError('原恢复导入操作地址无效')
  const receipt = await client.request<{ id?: unknown; class?: unknown; status?: unknown; status_code?: unknown;
    created_at?: unknown; updated_at?: unknown; resources?: { instances?: unknown }; err?: unknown; error?: unknown }>('GET', operation, null, 8000)
  const paths = receipt?.resources?.instances
  if (receipt?.id !== id || receipt.class !== 'task' || !Array.isArray(paths) || paths.length !== 1 || paths[0] !== target ||
    !restoreTimestamp(receipt.created_at) || !restoreTimestamp(receipt.updated_at) ||
    Date.parse(receipt.updated_at) < Date.parse(receipt.created_at)) {
    throw new RestoreIdentityError('原恢复导入回执缺少精确操作与目标关联，不能认领同名副本', 'RESTORE_IMPORT_RECEIPT_INVALID')
  }
  if (receipt.status === 'Success' && receipt.status_code === 200 && !receipt.err && !receipt.error) return { target, complete: true }
  if (['Pending', 'Running', 'Cancelling'].includes(String(receipt.status)) && typeof receipt.status_code === 'number' &&
    receipt.status_code >= 100 && receipt.status_code < 200) return { target, complete: false }
  if (receipt.status === 'Failure' && receipt.status_code === 400 || receipt.status === 'Cancelled' && receipt.status_code === 401) {
    throw new RestoreIdentityError('原恢复导入操作已失败或取消，已保留所有副本及门禁', 'RESTORE_IMPORT_FAILED')
  }
  throw new RestoreIdentityError('原恢复导入回执状态无效，已保留所有副本及门禁', 'RESTORE_IMPORT_RECEIPT_INVALID')
}

/** Before retrying a stored idempotent stop/delete/rename/start intent, prove
 * that no earlier native operation still touches either protected name. Unknown
 * operation metadata is never permission to issue another mutation. */
export async function requireNoRestoreOperations(client: IncusClient, names: string[]): Promise<void> {
  const paths = names.map(restoreInstancePath)
  const groups = await client.request<unknown>('GET', '/1.0/operations?recursion=1', null, 8000)
  if (!groups || typeof groups !== 'object' || Array.isArray(groups)) throw new RestoreIdentityError('宿主原生操作清单无法核验')
  for (const entries of Object.values(groups)) {
    if (!Array.isArray(entries)) throw new RestoreIdentityError('宿主原生操作清单格式无效')
    for (const entry of entries) {
      if (!entry || typeof entry !== 'object' || typeof entry.id !== 'string' || !UUID_PATTERN.test(entry.id) || !Number.isSafeInteger(entry.status_code)) {
        throw new RestoreIdentityError('宿主原生操作身份或状态无效')
      }
      if (entry.status === 'Success' && entry.status_code === 200 || entry.status === 'Failure' && entry.status_code === 400 ||
        entry.status === 'Cancelled' && entry.status_code === 401) continue
      if (!['Pending', 'Running', 'Cancelling'].includes(entry.status) || entry.status_code < 100 || entry.status_code >= 200) {
        throw new RestoreIdentityError('宿主原生操作状态无法核验')
      }
      const resources = entry.resources?.instances
      if (!Array.isArray(resources) || resources.length === 0) {
        throw new RestoreOperationPendingError('原实例或恢复副本仍可能有未决操作，仅退避核对，不重复动作')
      }
      if (resources.some(path => typeof path !== 'string' || !/^\/1\.0\/instances\/[a-zA-Z0-9][a-zA-Z0-9_.-]*$/.test(path))) {
        throw new RestoreIdentityError('宿主未决操作的实例资源路径无法核验，不能将其视作无关操作')
      }
      if (resources.some(path => paths.includes(path))) {
        throw new RestoreOperationPendingError('原实例或恢复副本仍可能有未决操作，仅退避核对，不重复动作')
      }
    }
  }
}

export async function requireRestoreTargetAbsent(client: IncusClient, name: string) {
  const path = restoreInstancePath(name)
  try { await client.request('GET', path, null, 30000) }
  catch (error) {
    if (error instanceof IncusApiError && error.nativeResponse === true && error.statusCode === 404 && error.path === path) return
    throw error
  }
  throw new RestoreIdentityError('恢复目标名称已被占用，保留现有实例')
}

export async function verifyRestoredCopy(client: IncusClient, name: string, source: RestoreInstanceIdentity) {
  const target = await readRestoreIdentity(client, name, undefined, true)
  if (target.uuid === source.uuid || target.type !== source.type || target.pool !== source.pool || target.configurationHash !== source.configurationHash) {
    throw new RestoreIdentityError('恢复副本的UUID、磁盘、设备或网络配置与原实例不一致，原实例已保留')
  }
  return target
}

/** Replacement keeps the original instance name and its IPv4/IPv6 forwards.
 * Ordinary deletion also removes those forwards and must never be used here. */
export async function deleteOriginalForRestore(client: IncusClient, originalName: string, original: RestoreInstanceIdentity,
  tempName: string, restored: RestoreInstanceIdentity) {
  await readRestoreIdentity(client, tempName, restored, true)
  await readRestoreIdentity(client, originalName, original, true)
  const path = restoreInstancePath(originalName)
  await client.request('DELETE', path, null, 120000)
  await requireRestoreTargetAbsent(client, originalName)
  await readRestoreIdentity(client, tempName, restored, true)
}
