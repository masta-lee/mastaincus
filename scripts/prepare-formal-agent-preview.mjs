// Keep immutable published Agent provenance when only the panel has changed.
import assert from 'node:assert/strict'
import { mkdtemp, readFile, writeFile, lstat, rm } from 'node:fs/promises'
import { resolve, join } from 'node:path'
import { tmpdir } from 'node:os'
import { execFileSync } from 'node:child_process'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { preparePreviewAgent } from './prepare-preview-agent.mjs'

const repositoryRoot = fileURLToPath(new URL('../', import.meta.url))
const git = args => execFileSync('git', args, { cwd: repositoryRoot, encoding: 'utf8',
  timeout: 60000, maxBuffer: 8 * 1024 * 1024 }).trim()
const retainedSources = Object.freeze({ 'v1.0.24': '272580cb85ee18bad8dec424eb56adf5322d6023',
  'v1.0.25': '34d55aee1485eb8506df378fa32c1f5d33b430d4',
  'v1.0.26': '36703efd2be965226f2045c159ff614a8a434880' })
export const formalAgentBuildInputs = Object.freeze(['agent', 'scripts/agent-package-signature.mjs',
  'scripts/prepare-incus-compat.mjs', 'scripts/download-ci-artifact.mjs',
  'scripts/build-incus-sysinfo-compat.py', 'scripts/incus-security-modules.py',
  'scripts/incus-native-memory.go', 'scripts/incus-raft-memory.go', 'scripts/incus-memory-default.go',
  '.github/workflows/incus-sysinfo-compat.yml', '.github/workflows/agent-release.yml'])

export function verifyFormalAgentPublisherSource(version, publisherSource, validationSource, readGit = git) {
  assert.match(version, /^v[0-9]+\.[0-9]+\.[0-9]+$/)
  assert.match(publisherSource, /^[a-f0-9]{40}$/)
  assert.match(validationSource, /^[a-f0-9]{40}$/)
  assert.match(readGit(['config', '--get-all', 'remote.origin.url']), /^https:\/\/github\.com\/masta-lee\/mastaincus(?:\.git)?$/,
    'formal Agent provenance requires the exact maintained repository')
  const tag = 'refs/tags/agent-' + version
  const refs = readGit(['ls-remote', 'origin', tag, tag + '^{}']).split(/\r?\n/).map(line => line.split(/\s+/))
  assert.ok(refs.length >= 1 && refs.length <= 2 && refs.every(([sha, ref, extra]) =>
    /^[a-f0-9]{40}$/.test(sha || '') && [tag, tag + '^{}'].includes(ref) && extra === undefined))
  assert.equal(new Set(refs.map(([, ref]) => ref)).size, refs.length)
  assert.ok(refs.some(([, ref]) => ref === tag), 'published Agent tag is required')
  const tagSource = (refs.find(([, ref]) => ref === tag + '^{}') || refs.find(([, ref]) => ref === tag))[0]
  assert.equal(tagSource, publisherSource, 'publisher provenance must match the immutable Agent tag')
  if (retainedSources[version]) assert.equal(publisherSource, retainedSources[version], 'retained Agent tag must not move')
  if (publisherSource === validationSource) return { sourceCommit: publisherSource, validationSourceCommit: validationSource, reusedPublishedAgent: false }
  assert.equal(retainedSources[version], publisherSource, 'only an explicitly retained published Agent source may be reused')
  try { readGit(['cat-file', '-e', publisherSource + '^{commit}']) }
  catch { readGit(['fetch', '--no-tags', '--depth=1', 'origin', publisherSource]) }
  for (const path of formalAgentBuildInputs) {
    const original = readGit(['rev-parse', publisherSource + ':' + path])
    const current = readGit(['rev-parse', validationSource + ':' + path])
    assert.match(original, /^[a-f0-9]{40}$/)
    assert.equal(current, original, 'published Agent build input changed: ' + path)
  }
  return { sourceCommit: publisherSource, validationSourceCommit: validationSource, reusedPublishedAgent: true,
    unchangedBuildInputs: formalAgentBuildInputs.length }
}

export async function prepareFormalAgentPreview(input, output) {
  assert.ok(input && output)
  const version = (await readFile(new URL('../agent/VERSION', import.meta.url), 'utf8')).trim()
  const validationSource = git(['rev-parse', 'HEAD'])
  const publisherPath = resolve(input, 'publisher-manifest.json'), publisherInfo = await lstat(publisherPath)
  assert.ok(publisherInfo.isFile() && !publisherInfo.isSymbolicLink() && publisherInfo.nlink === 1 && publisherInfo.size > 0 && publisherInfo.size <= 256 * 1024)
  const publisherBytes = await readFile(publisherPath), publisher = JSON.parse(publisherBytes)
  assert.equal(publisher.version, version)
  const proof = verifyFormalAgentPublisherSource(version, publisher.sourceCommit, validationSource)
  const mapped = await mkdtemp(join(tmpdir(), 'formal-agent-preview-'))
  try {
    const names = [['publisher-manifest.json', 'publisher-manifest.json']]
    for (const [arch, releaseArch] of [['amd64', 'x86_64'], ['arm64', 'aarch64']]) {
      names.push([`incudal-agent-${releaseArch}-${version}`, `incudal-agent-linux-${arch}`])
      names.push([`incudal-agent-upgrade-supervisor-${releaseArch}-${version}`, `incudal-agent-upgrade-supervisor-linux-${arch}`])
    }
    for (const [source, target] of names) {
      const path = resolve(input, source), info = await lstat(path)
      assert.ok(info.isFile() && !info.isSymbolicLink() && info.nlink === 1 && info.size > 0 && info.size <= 64 * 1024 * 1024)
      await writeFile(resolve(mapped, target), source === 'publisher-manifest.json' ? publisherBytes : await readFile(path), { flag: 'wx', mode: 0o600 })
    }
    await preparePreviewAgent(mapped, resolve(output), { version, sourceCommit: proof.sourceCommit })
    console.log(JSON.stringify({ version, ...proof }))
    return proof
  } finally {
    await rm(mapped, { recursive: true })
  }
}

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) {
  await prepareFormalAgentPreview(...process.argv.slice(2))
}
