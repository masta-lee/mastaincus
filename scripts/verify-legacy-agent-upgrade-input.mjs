import assert from 'node:assert/strict'
import { readFileSync, lstatSync } from 'node:fs'
import { createHash } from 'node:crypto'
import { resolve } from 'node:path'
import { pathToFileURL } from 'node:url'
import { verifyAgentPackage, verifyAgentUpgradeSupervisor } from './agent-package-signature.mjs'

export function verifyLegacyUpgradeInputs(oldBinaryPath, oldPublisherPath, previewDirectory, sourceCommit, architecture) {
  assert.match(sourceCommit, /^[a-f0-9]{40}$/)
  assert.ok(['amd64', 'arm64'].includes(architecture))
  const read = (path, limit = 64 * 1024 * 1024) => {
    const info = lstatSync(path)
    assert.ok(info.isFile() && !info.isSymbolicLink() && info.nlink === 1 && info.size > 0 && info.size <= limit)
    return readFileSync(path)
  }
  const hash = bytes => createHash('sha256').update(bytes).digest('hex')
  const oldPublisher = JSON.parse(read(oldPublisherPath, 256 * 1024))
  const originalSources = { 'v1.0.17': 'f2e0f1837e774164d6ec031ab9709d109d87a127', 'v1.0.18': 'fbe4d68acccea5b2ab9494de313a47b2385345ea',
    'v1.0.19': 'a34594709d38a5f7d24f10c462bd4ac2d3bd06ef',
    'v1.0.20': '795c2be2452ee9fe83c1d1ad10c0990ecd428ebd',
    'v1.0.21': '39b7d90e69bfecdae3c0ba04fed3a091e7505345',
    'v1.0.22': '3e1f45f9644e0850b347bb7539e4791575304043',
    'v1.0.23': '771fbbca85f76ebe1ad390aee1e419ad2f1a2ee4',
    'v1.0.24': '272580cb85ee18bad8dec424eb56adf5322d6023',
    'v1.0.25': '34d55aee1485eb8506df378fa32c1f5d33b430d4' }
  assert.ok(Object.hasOwn(originalSources, oldPublisher.version))
  assert.equal(oldPublisher.sourceCommit, originalSources[oldPublisher.version])
  const oldBinary = read(oldBinaryPath), old = oldPublisher.files?.['linux-' + architecture]
  assert.ok(old && old.binarySha256 === hash(oldBinary))
  assert.ok(verifyAgentPackage(oldBinary, oldPublisher.version, architecture, old.signature), 'original published Agent signature required')
  const preview = JSON.parse(read(resolve(previewDirectory, 'manifest.json'), 256 * 1024))
  assert.equal(preview.version, readFileSync(new URL('../agent/VERSION', import.meta.url), 'utf8').trim())
  assert.equal(preview.sourceCommit, sourceCommit)
  assert.deepEqual(Object.keys(preview.files).sort(), ['linux-amd64', 'linux-arm64', 'supervisor-linux-amd64', 'supervisor-linux-arm64'])
  for (const arch of ['amd64', 'arm64']) for (const supervisor of [false, true]) {
    const key = (supervisor ? 'supervisor-' : '') + 'linux-' + arch
    const file = preview.files[key]
    const name = (supervisor ? 'incudal-agent-upgrade-supervisor-linux-' : 'incudal-agent-linux-') + arch
    assert.equal(file.name, name)
    assert.equal(file.architecture, arch)
    assert.equal(file.gzip, false)
    const bytes = read(resolve(previewDirectory, name))
    assert.equal(file.sha256, hash(bytes)); assert.equal(file.binarySha256, file.sha256); assert.equal(file.size, bytes.length)
    assert.ok((supervisor ? verifyAgentUpgradeSupervisor : verifyAgentPackage)(bytes, preview.version, arch, file.signature), 'candidate purpose-separated publisher signature required')
  }
  return { oldVersion: oldPublisher.version, oldSourceCommit: oldPublisher.sourceCommit, oldSha256: hash(oldBinary),
    version: preview.version, sourceCommit, architecture, candidateSha256: preview.files['linux-' + architecture].sha256,
    supervisorSha256: preview.files['supervisor-linux-' + architecture].sha256 }
}

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) {
  console.log(JSON.stringify(verifyLegacyUpgradeInputs(...process.argv.slice(2))))
}
