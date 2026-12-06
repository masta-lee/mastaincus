import { createHash, createPrivateKey, createPublicKey, sign, verify } from 'node:crypto'
import { readFile, writeFile } from 'node:fs/promises'
import { execFileSync } from 'node:child_process'
import { resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'

export const AGENT_PUBLISHER_PUBLIC_KEY = 'y6C9aLon6OtgHPp5KPVDpxoNha95YptW03o4Dp2djQA='
export const AGENT_PACKAGE_PROTOCOL = 'payincus/agent-package/v1'
export const AGENT_UPGRADE_SUPERVISOR_PROTOCOL = 'payincus/agent-upgrade-supervisor/v1'
const releaseVersionPattern = /^v?(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(?:-([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?$/

export function isAgentReleaseVersion(version) {
  if (typeof version !== 'string' || version.length > 128) return false
  const matched = releaseVersionPattern.exec(version)
  return !!matched && (!matched[4] || matched[4].split('.').every(part => !/^0[0-9]+$/.test(part)))
}

export function isAgentElf(binary, architecture) {
  return Buffer.isBuffer(binary) && binary.length >= 64 && binary.length <= 64 * 1024 * 1024 &&
    ['amd64', 'arm64'].includes(architecture) && binary.subarray(0, 7).toString('hex') === '7f454c46020101' &&
    [2, 3].includes(binary.readUInt16LE(16)) && binary.readUInt16LE(18) === (architecture === 'amd64' ? 62 : 183)
}

function packageMessage(protocol, version, architecture, binary) {
  if (!isAgentReleaseVersion(version) || !['amd64', 'arm64'].includes(architecture) || !Buffer.isBuffer(binary)) {
    throw Error('Agent publisher version, architecture or bytes are invalid')
  }
  // The digest is of the raw ELF, not a gzip transport. No trailing newline.
  return Buffer.from(`${protocol}\n${version.replace(/^v/, '')}\nlinux-${architecture}\n${createHash('sha256').update(binary).digest('hex')}`, 'utf8')
}

export const signatureMessage = (version, architecture, binary) => packageMessage(AGENT_PACKAGE_PROTOCOL, version, architecture, binary)
export const supervisorSignatureMessage = (version, architecture, binary) => packageMessage(AGENT_UPGRADE_SUPERVISOR_PROTOCOL, version, architecture, binary)

function verifyPackage(binary, version, architecture, signature, message) {
  if (!isAgentElf(binary, architecture) || !isAgentReleaseVersion(version) || typeof signature !== 'string' || !/^[A-Za-z0-9+/]{86}==$/.test(signature)) return false
  const key = createPublicKey({ format: 'der', type: 'spki', key: Buffer.concat([Buffer.from('302a300506032b6570032100', 'hex'), Buffer.from(AGENT_PUBLISHER_PUBLIC_KEY, 'base64')]) })
  return verify(null, message(version, architecture, binary), key, Buffer.from(signature, 'base64'))
}
export const verifyAgentPackage = (binary, version, architecture, signature) => verifyPackage(binary, version, architecture, signature, signatureMessage)
export const verifyAgentUpgradeSupervisor = (binary, version, architecture, signature) => verifyPackage(binary, version, architecture, signature, supervisorSignatureMessage)

export async function signAgentDistribution(directory, version, sourceCommit, privateKey) {
  if (!isAgentReleaseVersion(version) || !/^[a-f0-9]{40}$/.test(sourceCommit)) throw Error('Agent release version/sourceCommit invalid')
  if (privateKey.asymmetricKeyType !== 'ed25519' || createPublicKey(privateKey).export({ format: 'der', type: 'spki' }).subarray(12).toString('base64') !== AGENT_PUBLISHER_PUBLIC_KEY) throw Error('Agent publisher identity mismatch')
  const manifest = { version, sourceCommit, files: {} }
  for (const architecture of ['amd64', 'arm64']) {
    for (const supervisor of [false, true]) {
      const name = supervisor ? `incudal-agent-upgrade-supervisor-linux-${architecture}` : `incudal-agent-linux-${architecture}`
      const binary = await readFile(resolve(directory, name))
      if (!isAgentElf(binary, architecture)) throw Error('Agent or upgrade supervisor ELF architecture mismatch')
      const message = supervisor ? supervisorSignatureMessage : signatureMessage
      const verifier = supervisor ? verifyAgentUpgradeSupervisor : verifyAgentPackage
      const signature = sign(null, message(version, architecture, binary), privateKey).toString('base64')
      if (!verifier(binary, version, architecture, signature)) throw Error('Agent publisher verification failed')
      // Unique flat keys keep the installer's existing compact manifest parser
      // unambiguous. Never duplicate linux-amd64/linux-arm64 in another map.
      manifest.files[`${supervisor ? 'supervisor-' : ''}linux-${architecture}`] = {
        architecture, binarySha256: createHash('sha256').update(binary).digest('hex'), signature
      }
    }
  }
  return manifest
}

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) {
  const directory = process.argv[2], keyPath = process.env.AGENT_PACKAGE_SIGNING_KEY_PATH
  if (!directory || !keyPath) throw Error('Agent output directory and publisher signing key are required')
  const repositoryRoot = fileURLToPath(new URL('../', import.meta.url))
  const version = (await readFile(resolve(repositoryRoot, 'agent/VERSION'), 'utf8')).trim()
  const sourceCommit = execFileSync('git', ['rev-parse', 'HEAD'], { cwd: repositoryRoot, encoding: 'utf8' }).trim()
  const manifest = await signAgentDistribution(resolve(directory), version, sourceCommit, createPrivateKey(await readFile(keyPath)))
  await writeFile(resolve(directory, 'publisher-manifest.json'), JSON.stringify(manifest))
  console.log('Signed both Agent architectures and independent upgrade supervisors with retained publisher identity')
}
