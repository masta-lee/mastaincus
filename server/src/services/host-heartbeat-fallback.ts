import { X509Certificate } from 'node:crypto'
import { constants } from 'node:fs'
import { lstat, open } from 'node:fs/promises'
import { dirname } from 'node:path'
import { isIPv4 } from 'node:net'
import { prisma } from '../db/prisma.js'
import type { HostAgentRecord } from '../lib/host-agent-credentials.js'
import { recoveryHeld } from './platform-backup-core.js'

const path = '/opt/incudal/server/certs/heartbeat-relay.pub'
const uuid = /^[a-f0-9]{8}-(?:[a-f0-9]{4}-){3}[a-f0-9]{12}$/
type Material = { version: 1; platformId: string; url: string; certificate: string; certificateSha256: string; network: string; gatewayPublicKey: string }
const ipv4 = (ip: string) => ip.split('.').reduce((result, octet) => result * 256 + Number(octet), 0)

export function readHeartbeatFallbackMaterial(input: unknown, platformId: string, now = Date.now()): Material | null {
  if (!input || typeof input !== 'object' || Array.isArray(input)) return null
  const value = input as Material
  if (Object.keys(value).sort().join(',') !== 'certificate,certificateSha256,gatewayPublicKey,network,platformId,url,version' ||
      value.version !== 1 || !uuid.test(platformId) || value.platformId !== platformId || typeof value.url !== 'string' ||
      typeof value.certificate !== 'string' || value.certificate.length > 8192 || typeof value.certificateSha256 !== 'string' ||
      !/^[a-f0-9]{64}$/.test(value.certificateSha256) || typeof value.gatewayPublicKey !== 'string' ||
      !/^[A-Za-z0-9+/]{43}=$/.test(value.gatewayPublicKey) || !Buffer.from(value.gatewayPublicKey, 'base64').some(v => v !== 0)) return null
  try {
    const endpoint = new URL(value.url), address = endpoint.hostname, network = value.network.split('/'), prefix = Number(network[1])
    if (value.url !== `https://${address}:9444` || !isIPv4(address) || !address.startsWith('10.') || !isIPv4(network[0]) ||
        !network[0].startsWith('10.') || network.length !== 2 || !Number.isInteger(prefix) || prefix < 16 || prefix > 30 ||
        ((ipv4(address) & (0xffffffff << (32 - prefix))) >>> 0) !== ipv4(network[0])) return null
    const certificate = new X509Certificate(value.certificate)
    if (certificate.fingerprint256.toLowerCase().replaceAll(':', '') !== value.certificateSha256 || certificate.checkIP(address) !== address ||
        Date.parse(certificate.validFrom) > now || Date.parse(certificate.validTo) <= now + 60_000) return null
    return value
  } catch { return null }
}

let cached: { at: number; value: Material | null } | undefined
async function preparedMaterial(): Promise<Material | null> {
  if (cached && Date.now() - cached.at < 5000) return cached.value
  let value: Material | null = null
  try {
    for (let parent = dirname(path); ; parent = dirname(parent)) {
      const stat = await lstat(parent)
      if (!stat.isDirectory() || stat.isSymbolicLink() || stat.uid !== 0 || (stat.mode & 0o022)) return null
      if (parent === '/') break
    }
    const handle = await open(path, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK)
    try {
      const before = await handle.stat()
      if (!before.isFile() || before.uid !== 0 || before.nlink !== 1 || (before.mode & 0o022) || before.size > 16384) return null
      const data = await handle.readFile('utf8'), after = await handle.stat()
      if (before.ino !== after.ino || before.size !== after.size || before.mtimeMs !== after.mtimeMs || before.ctimeMs !== after.ctimeMs) return null
      value = readHeartbeatFallbackMaterial(JSON.parse(data), process.env.GATEWAY_PLATFORM_ID || '')
    } finally { await handle.close() }
  } catch { /* Missing/old material is waiting-channel; no alternate address. */ }
  cached = { at: Date.now(), value }
  return value
}

/** Prepared by the verified local gateway installer, never by heartbeat input.
 * Response MAC binds this public TLS material to the current Agent and node. */
export async function hostHeartbeatFallback(agent: HostAgentRecord) {
  if (recoveryHeld() || !agent.enabled || agent.status === 'disabled' || !Array.isArray(agent.capabilities) ||
      !agent.capabilities.includes('heartbeat-fallback-v1') || !['127.0.0.1', 'localhost', '::1'].includes(process.env.ONBOARDING_GATEWAY_HOST || '')) return null
  const material = await preparedMaterial()
  if (!material) return null
  const host = await prisma.host.findUnique({ where: { id: agent.hostId }, include: { onboardingNode: true } }), node = host?.onboardingNode
  if (!host?.singleTenant || host.status !== 'online' || host.installPending || host.poolFaulted || !node || node.deletedAt || node.status !== 'succeeded' ||
      !isIPv4(node.managementIp || '') || host.managementSshHost !== node.managementIp || !node.nodePublicKey || !node.sshFingerprint) return null
  const [network, prefix] = material.network.split('/'), address = node.managementIp!
  if (((ipv4(address) & (0xffffffff << (32 - Number(prefix)))) >>> 0) !== ipv4(network) || material.url === `https://${address}:9444`) return null
  return { version: 1, agentId: agent.agentId, nodeId: node.id, platformId: material.platformId, gatewayPublicKey: material.gatewayPublicKey,
    url: material.url, certificate: material.certificate, certificateSha256: material.certificateSha256, issuedAt: Date.now(), expiresAt: Date.now() + 24 * 3600_000 }
}
