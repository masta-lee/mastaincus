import { mkdtempSync, mkdirSync, rmSync, writeFileSync, symlinkSync, chmodSync } from 'fs'
import { join } from 'path'
import { tmpdir } from 'os'
import assert from 'assert'
import { resolveCertificatePair, resolveCertificatePath, readCertificateFile, CertificatePathError } from '../src/lib/incus/certificate-paths.js'

const tmpRoot = mkdtempSync(join(tmpdir(), 'payincus-cert-paths-'))
const previousInstallDir = process.env.INCUDAL_INSTALL_DIR
const previousPanelCert = process.env.PANEL_CRT_PATH
const previousPanelKey = process.env.PANEL_KEY_PATH

try {
  const stableCertDir = join(tmpRoot, 'server/certs')
  mkdirSync(stableCertDir, { recursive: true })
  const stableCert = join(stableCertDir, 'client.crt')
  const stableKey = join(stableCertDir, 'client.key')
  writeFileSync(stableCert, 'cert')
  writeFileSync(stableKey, 'key')
  process.env.INCUDAL_INSTALL_DIR = tmpRoot
  delete process.env.PANEL_CRT_PATH
  delete process.env.PANEL_KEY_PATH

  const oldReleaseCert = join(tmpRoot, 'releases/v0.6.16/server/certs/client.crt')
  const oldReleaseKey = join(tmpRoot, 'releases/v0.6.16/server/certs/client.key')
  const resolvedPair = resolveCertificatePair(oldReleaseCert, oldReleaseKey)
  assert.strictEqual(resolvedPair.certPath, stableCert)
  assert.strictEqual(resolvedPair.keyPath, stableKey)

  const explicitCert = join(tmpRoot, 'explicit-client.crt')
  writeFileSync(explicitCert, 'explicit-cert')
  process.env.PANEL_CRT_PATH = explicitCert
  assert.strictEqual(resolveCertificatePath(oldReleaseCert), explicitCert)

  assert.strictEqual(resolveCertificatePath(null), null)
  assert.strictEqual(resolveCertificatePath(stableCert), stableCert)
  assert.deepEqual(readCertificateFile(stableCert), Buffer.from('cert'))
  const untrusted = join(tmpRoot, 'outside', 'client.crt')
  mkdirSync(join(tmpRoot, 'outside'))
  writeFileSync(untrusted, 'must-not-be-read')
  for (const path of [untrusted, join(tmpRoot, 'outside', 'private.txt'), '/dev/zero', '/dev/random']) {
    assert.throws(() => resolveCertificatePath(path), CertificatePathError, 'arbitrary files/devices never reach a file read')
  }
  const oversized = join(tmpRoot, 'oversized.crt')
  writeFileSync(oversized, Buffer.alloc(65537))
  process.env.PANEL_CRT_PATH = oversized
  assert.throws(() => readCertificateFile(oversized), CertificatePathError, 'configured paths still have a strict byte budget')
  if (process.platform !== 'win32') {
    const linked = join(tmpRoot, 'linked.crt')
    symlinkSync(stableCert, linked); process.env.PANEL_CRT_PATH = linked
    assert.throws(() => readCertificateFile(linked), CertificatePathError)
    process.env.PANEL_CRT_PATH = '/dev/zero'
    assert.throws(() => readCertificateFile('/dev/zero'), CertificatePathError, 'a configured device cannot allocate or block')
    process.env.PANEL_CRT_PATH = stableCert; chmodSync(stableCert, 0o666)
    assert.throws(() => readCertificateFile(stableCert), CertificatePathError);chmodSync(stableCert, 0o644)
  }
  console.log('incus certificate path checks passed')
} finally {
  if (previousInstallDir === undefined) delete process.env.INCUDAL_INSTALL_DIR
  else process.env.INCUDAL_INSTALL_DIR = previousInstallDir
  if (previousPanelCert === undefined) delete process.env.PANEL_CRT_PATH
  else process.env.PANEL_CRT_PATH = previousPanelCert
  if (previousPanelKey === undefined) delete process.env.PANEL_KEY_PATH
  else process.env.PANEL_KEY_PATH = previousPanelKey
  rmSync(tmpRoot, { recursive: true, force: true })
}
