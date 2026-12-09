import { createHash } from 'node:crypto'
import { constants } from 'node:fs'
import { lstat, open, readFile } from 'node:fs/promises'
import { fileURLToPath } from 'node:url'
import { dirname } from 'node:path'
import { gatewayCommand, gatewayConfigured } from './onboarding-ssh.js'
import { gatewayKernelReconciliationCurrent } from './gateway-dns-channel.js'

const source = () => JSON.stringify([process.env.ONBOARDING_GATEWAY_HOST, process.env.ONBOARDING_GATEWAY_PORT, process.env.ONBOARDING_GATEWAY_KEY_PATH, process.env.ONBOARDING_GATEWAY_FINGERPRINT, process.env.ONBOARDING_WG_ENDPOINT])
let current: { source: string; at: number; capable: boolean } | undefined
let probing: Promise<boolean> | undefined

async function protectedHash(path: string, limit: number): Promise<string> {
  for (let parent = dirname(path); ; parent = dirname(parent)) {
    const info = await lstat(parent)
    if (!info.isDirectory() || info.isSymbolicLink() || info.uid !== 0 || info.mode & 0o022) throw Error('HARDENING_KERNEL_CHANNEL_UPGRADE_REQUIRED')
    if (parent === '/') break
  }
  const handle = await open(path, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK)
  try {
    const info = await handle.stat()
    if (!info.isFile() || info.uid !== 0 || info.nlink !== 1 || info.mode & 0o022 || info.size < 1 || info.size > limit) throw Error('HARDENING_KERNEL_CHANNEL_UPGRADE_REQUIRED')
    const data = await handle.readFile(), after = await handle.stat()
    if (info.ino !== after.ino || info.size !== after.size || info.mtimeMs !== after.mtimeMs || info.ctimeMs !== after.ctimeMs) throw Error('HARDENING_KERNEL_CHANNEL_UPGRADE_REQUIRED')
    return createHash('sha256').update(data).digest('hex')
  } finally { await handle.close() }
}
async function capable(signal?: AbortSignal): Promise<boolean> {
  if (!gatewayConfigured()) return false
  const coordinator = await readFile(fileURLToPath(new URL('../../../scripts/onboarding-gateway.py', import.meta.url)))
  if (!coordinator.length || coordinator.length > 131072) return false
  const expected = createHash('sha256').update(coordinator).digest('hex')
  if (['127.0.0.1','localhost','::1'].includes(process.env.ONBOARDING_GATEWAY_HOST || '')) {
    if (await protectedHash('/usr/local/sbin/incudal-onboarding-gateway', 131072) !== expected) return false
    for (const [name, limit] of [['host-security-maintenance.py', 65536], ['host-kernel-maintenance.py', 131072], ['host-kernel-reconciliation.py', 65536]] as const) {
      const input = await readFile(fileURLToPath(new URL('../../templates/' + name, import.meta.url)))
      if (await protectedHash('/usr/local/libexec/incudal-onboarding-dns/' + name, limit) !== createHash('sha256').update(input).digest('hex')) return false
    }
    return true
  }
  const bounded = signal ? AbortSignal.any([signal, AbortSignal.timeout(5000)]) : AbortSignal.timeout(5000)
  const gateway = await gatewayCommand('status', undefined, bounded)
  return gateway.maintenanceCoordinationVersion === 2 && gateway.maintenanceCoordinatorHash === expected && await gatewayKernelReconciliationCurrent(gateway)
}
export const hostMaintenanceCoordinationDependencies = { capable }
export function currentHostMaintenanceCoordination(): boolean {
  return Boolean(current?.source === source() && current.capable && Date.now() - current.at < 10_000)
}
export async function refreshHostMaintenanceCoordination(signal?: AbortSignal): Promise<boolean> {
  if (signal?.aborted) return false
  if (current?.source === source() && Date.now() - current.at < 5000) return current.capable
  if (probing) return probing
  const identity = source()
  probing = (async () => {
    let result = false
    try { result = await hostMaintenanceCoordinationDependencies.capable(signal) } catch { /* fail closed */ }
    if (identity === source() && !signal?.aborted) current = { source: identity, at: Date.now(), capable: result }
    return result && identity === source() && !signal?.aborted
  })()
  try { return await probing } finally { probing = undefined }
}
