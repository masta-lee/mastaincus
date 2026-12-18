import { closeSync, constants, fstatSync, lstatSync, openSync, readSync } from 'node:fs'
import { basename, dirname, join, relative, resolve, sep } from 'node:path'
import { fileURLToPath } from 'node:url'

const MAX_CERTIFICATE_BYTES = 64 * 1024
const moduleCertificateDir = resolve(dirname(fileURLToPath(import.meta.url)), '../../../certs')
type CertificateKind = 'cert' | 'key'
export class CertificatePathError extends Error { constructor() { super('INCUS_CERTIFICATE_PATH_INVALID') } }
const installDir = () => process.env.INCUDAL_INSTALL_DIR || process.env.INSTALL_DIR || '/opt/incudal'
function trustedCandidates(kind: CertificateKind): string[] {
  const filename = kind === 'cert' ? 'client.crt' : 'client.key'
  return Array.from(new Set([kind === 'cert' ? process.env.PANEL_CRT_PATH : process.env.PANEL_KEY_PATH,
    join(installDir(), 'server/certs', filename), join(moduleCertificateDir, filename), join('/opt/incudal/server/certs', filename)]
    .filter((path): path is string => Boolean(path))))
}
function kindForPath(filePath: string): CertificateKind {
  if (process.env.PANEL_CRT_PATH && resolve(filePath) === resolve(process.env.PANEL_CRT_PATH) || basename(filePath) === 'client.crt') return 'cert'
  if (process.env.PANEL_KEY_PATH && resolve(filePath) === resolve(process.env.PANEL_KEY_PATH) || basename(filePath) === 'client.key') return 'key'
  throw new CertificatePathError()
}
function assertTrustedPath(filePath: string, kind: CertificateKind) {
  const absolute = resolve(filePath)
  if (trustedCandidates(kind).some(candidate => resolve(candidate) === absolute)) return
  const parts = relative(resolve(installDir()), absolute).split(sep)
  if (parts.length === 5 && parts[0] === 'releases' && /^[a-zA-Z0-9][a-zA-Z0-9._-]{0,128}$/.test(parts[1]) &&
      parts[2] === 'server' && parts[3] === 'certs' && parts[4] === (kind === 'cert' ? 'client.crt' : 'client.key')) return
  throw new CertificatePathError()
}
function regularCertificate(filePath: string): boolean {
  let stat: ReturnType<typeof lstatSync>
  try { stat = lstatSync(filePath) }
  catch (error) { if ((error as NodeJS.ErrnoException).code === 'ENOENT') return false; throw new CertificatePathError() }
  if (!stat.isFile() || stat.isSymbolicLink() || stat.nlink !== 1 || stat.size > MAX_CERTIFICATE_BYTES ||
      process.platform !== 'win32' && (Boolean(stat.mode & 0o022) || ![0, process.getuid!()].includes(stat.uid))) throw new CertificatePathError()
  return true
}
export function resolveCertificatePath(filePath: string | null): string | null {
  if (!filePath) return null
  const kind = kindForPath(filePath)
  assertTrustedPath(filePath, kind) // Never stat or open a caller-selected arbitrary path.
  if (regularCertificate(filePath)) return filePath
  return trustedCandidates(kind).find(regularCertificate) ?? filePath
}
export function resolveCertificatePair(certPath: string | null, keyPath: string | null): { certPath: string | null; keyPath: string | null } {
  return { certPath: resolveCertificatePath(certPath), keyPath: resolveCertificatePath(keyPath) }
}
export function panelCertificatePaths(): { certPath: string; keyPath: string } {
  const cert = trustedCandidates('cert'), key = trustedCandidates('key')
  return { certPath: process.env.PANEL_CRT_PATH || cert.find(regularCertificate) || cert[0],
    keyPath: process.env.PANEL_KEY_PATH || key.find(regularCertificate) || key[0] }
}
export function readCertificateFile(filePath: string): Buffer {
  const path = resolveCertificatePath(filePath)
  if (!path) throw new CertificatePathError()
  const fd = openSync(path, constants.O_RDONLY | (constants.O_NOFOLLOW || 0) | (constants.O_NONBLOCK || 0))
  try {
    const stat = fstatSync(fd)
    if (!stat.isFile() || stat.nlink !== 1 || stat.size > MAX_CERTIFICATE_BYTES ||
        process.platform !== 'win32' && (Boolean(stat.mode & 0o022) || ![0, process.getuid!()].includes(stat.uid))) throw new CertificatePathError()
    const buffer = Buffer.alloc(MAX_CERTIFICATE_BYTES + 1)
    let length = 0
    while (length < buffer.length) {
      const bytes = readSync(fd, buffer, length, buffer.length - length, null)
      if (!bytes) break
      length += bytes
    }
    if (length > MAX_CERTIFICATE_BYTES) throw new CertificatePathError()
    return buffer.subarray(0, length)
  } finally { closeSync(fd) }
}
