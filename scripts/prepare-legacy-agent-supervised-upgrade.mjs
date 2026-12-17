#!/usr/bin/env node
// Maintainer root-only helper for bootstrapping a verified legacy v1.0.17 host
// into the supervised self-upgrade protocol. It never contacts any remote host
// by itself; run it locally as root on a target host after installing the signed
// companion with INCUDAL_AGENT_SUPERVISOR_ONLY=1.
import { createHash } from 'node:crypto'
import { execFileSync } from 'node:child_process'
import { lstatSync, mkdirSync, openSync, closeSync, fstatSync, readFileSync, rmSync, writeSync } from 'node:fs'
import { join, resolve } from 'node:path'
import { pathToFileURL } from 'node:url'
import { verifyAgentPackage } from './agent-package-signature.mjs'

export const EMPTY_LOCK_PROOF_PROTOCOL = 'payincus/agent-empty-upgrade-lock/v1'
export function buildBootstrapPreparePayload(input) {
  const currentVersion = input.currentVersion || 'v1.0.17'
  if (!['v1.0.17','v1.0.18','v1.0.19','v1.0.20','v1.0.21','v1.0.22','v1.0.23','v1.0.24','v1.0.25'].includes(currentVersion)) throw new Error('BOOTSTRAP_REQUEST_INVALID')
  if (!/^v[0-9]+\.[0-9]+\.[0-9]+(?:-[0-9A-Za-z.-]+)?$/.test(input.targetVersion || '') ||
    !/^https:\/\/[^/@\s]+(?:\/[^\s]*)?$/.test(input.url || '') || !/^[a-f0-9]{64}$/.test(input.expectedCurrentSha256 || '') ||
    !/^[a-f0-9]{64}$/.test(input.targetSha256 || '') || !['amd64', 'arm64'].includes(input.architecture) ||
    typeof input.targetSignature !== 'string' || !/^[A-Za-z0-9+/]{86}==$/.test(input.targetSignature)) {
    throw new Error('BOOTSTRAP_REQUEST_INVALID')
  }
  const payload = {
    currentVersion,
    expectedCurrentSha256: input.expectedCurrentSha256,
    instruction: {
      available: true, version: input.targetVersion, architecture: input.architecture, url: input.url,
      sha256: input.targetSha256, signature: input.targetSignature, gzip: Boolean(input.gzip),
      ...(Number.isSafeInteger(input.size) && input.size > 0 ? { size: input.size } : {})
    }
  }
  if (input.emptyLockProof) {
    if (currentVersion !== 'v1.0.17') throw new Error('EMPTY_LOCK_PROOF_UNSUPPORTED_VERSION')
    const p = input.emptyLockProof
    if (p.protocol !== EMPTY_LOCK_PROOF_PROTOCOL || !Number.isSafeInteger(p.inode) || p.inode <= 0 ||
      !Number.isSafeInteger(p.mode) || (p.mode & 0o600) !== 0o600 || (p.mode & 0o022) !== 0 ||
      !p.currentProcess || p.currentProcess.sha256 !== input.expectedCurrentSha256 ||
      typeof p.currentSignature !== 'string' || !/^[A-Za-z0-9+/]{86}==$/.test(p.currentSignature)) {
      throw new Error('EMPTY_LOCK_PROOF_INVALID')
    }
    payload.emptyLockProof = p
  }
  return payload
}

function readRunningAgentIdentity(binaryPath) {
  const show = execFileSync('/bin/systemctl', ['show', 'incudal-agent', '--property=MainPID,ActiveState,SubState'], { encoding: 'utf8' })
  const props = Object.fromEntries(show.trim().split(/\r?\n/).map(line => line.split('=', 2)))
  const pid = Number(props.MainPID)
  if (!Number.isSafeInteger(pid) || pid <= 1 || props.ActiveState !== 'active' || props.SubState !== 'running') throw new Error('AGENT_SERVICE_NOT_RUNNING')
  const stat = readFileSync(`/proc/${pid}/stat`, 'utf8')
  const fields = stat.slice(stat.lastIndexOf(')') + 1).trim().split(/\s+/)
  const bootId = readFileSync('/proc/sys/kernel/random/boot_id', 'utf8').trim()
  const exeStat = lstatSync(binaryPath), liveStat = readFileSync(`/proc/${pid}/exe`)
  if (!exeStat.isFile() || exeStat.nlink !== 1) throw new Error('AGENT_BINARY_NOT_PRIVATE_REGULAR')
  const sha256 = createHash('sha256').update(liveStat).digest('hex')
  if (createHash('sha256').update(readFileSync(binaryPath)).digest('hex') !== sha256) throw new Error('AGENT_RUNNING_INODE_MISMATCH')
  return { pid, startId: `${bootId}:${fields[19]}`, sha256 }
}

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) {
  if (process.platform !== 'linux' || typeof process.getuid !== 'function' || process.getuid() !== 0) {
    throw new Error('Run locally on the target Linux host as root after installing the signed companion.')
  }
  const [manifestPath, currentPublisherPath, panelUrl] = process.argv.slice(2)
  if (!manifestPath || !panelUrl) {
    throw new Error('Usage: prepare-legacy-agent-supervised-upgrade.mjs <target-manifest.json> <v1.0.17-publisher-manifest.json|none> <https://panel>')
  }
  const probe = JSON.parse(execFileSync('/usr/local/libexec/incudal-agent-upgrade-supervisor', ['--probe'], { encoding: 'utf8' }))
  if (!probe.ready || probe.protocol !== 'payincus/agent-upgrade-supervisor/v1') throw new Error('SUPERVISOR_NOT_READY')
  const arch = probe.architecture
  const manifest = JSON.parse(readFileSync(manifestPath, 'utf8'))
  const file = manifest.files?.[`linux-${arch}`], helper = manifest.files?.[`supervisor-linux-${arch}`]
  if (!file || !helper || helper.sha256 !== probe.sha256) throw new Error('TARGET_SUPERVISOR_MISMATCH')
  const currentProcess = readRunningAgentIdentity('/usr/local/bin/incudal-agent')
  let currentVersion = 'v1.0.17'
  if (currentPublisherPath && currentPublisherPath !== 'none') {
    const publisherFile = lstatSync(currentPublisherPath)
    if (!publisherFile.isFile() || publisherFile.isSymbolicLink() || publisherFile.nlink !== 1 || publisherFile.uid !== 0 ||
        publisherFile.mode & 0o022 || publisherFile.size > 256*1024) throw new Error('ORIGINAL_PUBLISHER_UNTRUSTED')
    const publisher = JSON.parse(readFileSync(currentPublisherPath,'utf8'))
    const sources = {'v1.0.17':'f2e0f1837e774164d6ec031ab9709d109d87a127','v1.0.18':'fbe4d68acccea5b2ab9494de313a47b2385345ea',
      'v1.0.19':'a34594709d38a5f7d24f10c462bd4ac2d3bd06ef',
      'v1.0.20':'795c2be2452ee9fe83c1d1ad10c0990ecd428ebd',
      'v1.0.21':'39b7d90e69bfecdae3c0ba04fed3a091e7505345',
      'v1.0.22':'3e1f45f9644e0850b347bb7539e4791575304043',
      'v1.0.23':'771fbbca85f76ebe1ad390aee1e419ad2f1a2ee4',
      'v1.0.24':'272580cb85ee18bad8dec424eb56adf5322d6023',
      'v1.0.25':'34d55aee1485eb8506df378fa32c1f5d33b430d4'}
    const original = publisher.files?.[`linux-${arch}`]
    if (!Object.hasOwn(sources,publisher.version) || publisher.sourceCommit !== sources[publisher.version] || !original ||
        original.binarySha256 !== currentProcess.sha256 || !verifyAgentPackage(readFileSync(`/proc/${currentProcess.pid}/exe`),publisher.version,arch,original.signature))
      throw new Error('ORIGINAL_PUBLISHER_IDENTITY_MISMATCH')
    currentVersion = publisher.version
  }
  const lockPath = '/run/incudal-agent-upgrade.lock'
  let emptyLockProof
  try {
    const lock = lstatSync(lockPath)
    if (lock.isFile() && lock.size === 0) {
      if (!currentPublisherPath || currentPublisherPath === 'none') throw new Error('EMPTY_LOCK_NEEDS_V1_0_17_PUBLISHER_MANIFEST')
      const oldPublisher = JSON.parse(readFileSync(currentPublisherPath, 'utf8')).files?.[`linux-${arch}`]
      if (!oldPublisher || oldPublisher.binarySha256 !== currentProcess.sha256) throw new Error('ORIGINAL_V1_0_17_DIGEST_MISMATCH')
      emptyLockProof = { protocol: EMPTY_LOCK_PROOF_PROTOCOL, device: lock.dev, inode: lock.ino, mode: lock.mode & 0o777,
        gid: lock.gid, currentProcess, currentSignature: oldPublisher.signature }
    }
  } catch (error) { if (error?.code !== 'ENOENT') throw error }
  const payload = buildBootstrapPreparePayload({
    currentVersion,
    targetVersion: manifest.version, architecture: arch, expectedCurrentSha256: currentProcess.sha256,
    url: `${panelUrl.replace(/\/+$/, '')}/api/agent/binary/${encodeURIComponent(file.name)}?v=${encodeURIComponent(manifest.version)}&sha256=${encodeURIComponent(file.sha256)}`,
    targetSha256: file.sha256, targetSignature: file.signature, gzip: file.gzip, size: file.size, emptyLockProof
  })
  const dir = '/var/lib/incudal-agent/upgrade'
  mkdirSync(dir, { recursive: true, mode: 0o700 })
  const directory = lstatSync(dir)
  if (!directory.isDirectory() || directory.isSymbolicLink() || directory.uid !== 0 || (directory.mode & 0o777) !== 0o700) throw new Error('BOOTSTRAP_STATE_DIRECTORY_UNTRUSTED')
  const staged = join(dir, `.bootstrap-prepare-${process.pid}.json`)
  const fd = openSync(staged, 'wx', 0o600)
  let identity
  try { writeSync(fd, JSON.stringify(payload, null, 2) + '\n'); identity = fstatSync(fd) } finally { closeSync(fd) }
  try { execFileSync('/usr/local/libexec/incudal-agent-upgrade-supervisor', ['--prepare', staged], { stdio: 'inherit' }) }
  finally {
    try { const current = lstatSync(staged); if (current.dev === identity.dev && current.ino === identity.ino && current.isFile() && !current.isSymbolicLink()) rmSync(staged) }
    catch (error) { if (error?.code !== 'ENOENT') throw error }
  }
}
