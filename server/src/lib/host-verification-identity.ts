import { X509Certificate } from 'node:crypto'

export class HostVerificationIdentityError extends Error {
  readonly code = 'HOST_TLS_IDENTITY_REQUIRED'
  constructor() { super('HOST_TLS_IDENTITY_REQUIRED') }
}

/** Verify the independently registered identity before reading client keys or
 * opening a first-use transport. Never obtain trust from that same TLS peer.
 */
export function registeredHostVerificationTls(input: { url: string; serverCertificate: string | null; serverFingerprint: string | null }) {
  let url: URL, certificate: X509Certificate
  try {
    url = new URL(input.url)
    if (url.protocol !== 'https:' || url.username || url.password || !input.serverCertificate || input.serverCertificate.length > 32768 || !input.serverFingerprint) throw new HostVerificationIdentityError()
    certificate = new X509Certificate(input.serverCertificate)
    if (certificate.fingerprint256 !== input.serverFingerprint) throw new HostVerificationIdentityError()
  } catch { throw new HostVerificationIdentityError() }
  const fingerprint = certificate.fingerprint256
  return {
    ca: input.serverCertificate!,
    rejectUnauthorized: true as const,
    checkServerIdentity: (_hostname: string, peer: { fingerprint256?: string }): Error | undefined =>
      peer.fingerprint256 === fingerprint ? undefined : new HostVerificationIdentityError()
  }
}
