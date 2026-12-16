import { decryptSensitiveDataStrict, encryptSensitiveData } from './security.js'
import { isOnboardingPublicIPv4 } from './host-onboarding.js'
import { normalizeIpv6, orderedPublicIpv6, publicIpv6 } from './host-public-ipv6.js'

export type HostAddressObservation = {
  version: 1; hostId: number; nodeId: string; serverFingerprint: string; checkedAt: string; signedAt: number
  ipv4: string | null; ipv4State: 'observed' | 'unconfirmed'; ipv4CheckedAt: string | null; ipv4Failures: number; firstIpv4FailureAt: string | null
  ipv6: string[]; ipv6Known: boolean; vnicId: string | null; mac: string | null; privateIp: string | null
}
export type HostAddressReport = { version: 1; nodeId: string; reportedAt: string; ipv4ProbeFailed: boolean;
  vnics: Array<{ vnicId: string; mac: string; privateIp: string; ipv6: string[] }> | null }
const nodeId = /^[a-f0-9]{8}-(?:[a-f0-9]{4}-){3}[a-f0-9]{12}$/
export function hostAddressReport(value: unknown, signedAt: number, receivedAt: number): HostAddressReport | null {
  const row = value as HostAddressReport | null
  if (!row || row.version !== 1 || typeof row.nodeId !== 'string' || !nodeId.test(row.nodeId) || typeof row.reportedAt !== 'string' ||
      !Number.isFinite(Date.parse(row.reportedAt)) || Math.abs(Date.parse(row.reportedAt) - receivedAt) > 90000 ||
      !Number.isSafeInteger(signedAt) || Math.abs(signedAt - receivedAt) > 90000 || typeof row.ipv4ProbeFailed !== 'boolean' ||
      (row.vnics !== null && (!Array.isArray(row.vnics) || !row.vnics.length || row.vnics.length > 8))) return null
  let count = 0
  const vnics = row.vnics?.map(vnic => {
    if (!vnic || typeof vnic.vnicId !== 'string' || !/^ocid1\.vnic\.oc1\.[a-z0-9-]*\.[a-z0-9]{16,}$/.test(vnic.vnicId) ||
        typeof vnic.mac !== 'string' || !/^(?:[a-f0-9]{2}:){5}[a-f0-9]{2}$/i.test(vnic.mac) || typeof vnic.privateIp !== 'string' ||
        !Array.isArray(vnic.ipv6) || vnic.ipv6.length > 256) throw new Error('invalid metadata')
    const normalized = vnic.ipv6.map(normalizeIpv6)
    if (normalized.some(address => !address) || new Set(normalized).size !== normalized.length || (count += normalized.length) > 256) throw new Error('invalid metadata')
    return { vnicId: vnic.vnicId, mac: vnic.mac.toLowerCase(), privateIp: vnic.privateIp, ipv6: orderedPublicIpv6(normalized) }
  }) ?? null
  return { version: 1, nodeId: row.nodeId, reportedAt: row.reportedAt, ipv4ProbeFailed: row.ipv4ProbeFailed, vnics }
}
/** Minted only after HMAC/nonce authentication and current host/Agent locks.
 * A failed IPv4 probe is unconfirmed connectivity, never a cloud deletion fact. */
export const sealHostAddressObservation = (value: HostAddressObservation) => encryptSensitiveData(JSON.stringify(value))
export function retainedHostAddressObservation(value: unknown): { addressObservation?: string } {
  const receipt = (value as { addressObservation?: unknown } | null)?.addressObservation
  return typeof receipt === 'string' ? { addressObservation: receipt } : {}
}
export function hostAddressObservation(value: unknown, hostId?: number, serverFingerprint?: string | null): HostAddressObservation | null {
  const sealed = (value as { addressObservation?: unknown } | null)?.addressObservation
  if (typeof sealed !== 'string') return null
  let row: HostAddressObservation
  try { row = JSON.parse(decryptSensitiveDataStrict(sealed) ?? '') } catch { return null }
  if (!row || row.version !== 1 || !Number.isSafeInteger(row.hostId) || row.hostId < 1 || (hostId !== undefined && row.hostId !== hostId) ||
      !nodeId.test(row.nodeId) || typeof row.serverFingerprint !== 'string' || (serverFingerprint !== undefined && row.serverFingerprint !== serverFingerprint) ||
      !Number.isFinite(Date.parse(row.checkedAt)) || Date.parse(row.checkedAt) > Date.now() + 30000 || !Number.isSafeInteger(row.signedAt) ||
      !['observed', 'unconfirmed'].includes(row.ipv4State) || (row.ipv4 !== null && !isOnboardingPublicIPv4(row.ipv4)) ||
      !Number.isInteger(row.ipv4Failures) || row.ipv4Failures < 0 || row.ipv4Failures > 100 || typeof row.ipv6Known !== 'boolean' ||
      !Array.isArray(row.ipv6) || row.ipv6.length > 256 || orderedPublicIpv6(row.ipv6).length !== row.ipv6.length) return null
  return { ...row, ipv6: orderedPublicIpv6(row.ipv6) }
}
export function publicAddressSource(value: string): string | null {
  const ip = value.replace(/^::ffff:/i, '')
  return isOnboardingPublicIPv4(ip) ? ip : publicIpv6(ip)
}
