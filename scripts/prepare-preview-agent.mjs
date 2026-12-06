import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { readFile, writeFile, mkdir } from 'node:fs/promises'
import { resolve } from 'node:path'
import { execFileSync } from 'node:child_process'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { isAgentElf, isAgentReleaseVersion, verifyAgentPackage, verifyAgentUpgradeSupervisor } from './agent-package-signature.mjs'

export async function preparePreviewAgent(input, output, { version, sourceCommit }) {
  assert.ok(isAgentReleaseVersion(version))
  assert.match(sourceCommit, /^[a-f0-9]{40}$/)
  const manifest = { version, sourceCommit, generatedAt: new Date().toISOString(), files: {} }
  const publisher = JSON.parse(await readFile(resolve(input, 'publisher-manifest.json'), 'utf8'))
  assert.equal(publisher.version, version)
  assert.equal(publisher.sourceCommit, sourceCommit)
  assert.deepEqual(Object.keys(publisher.files).sort(), ['linux-amd64', 'linux-arm64', 'supervisor-linux-amd64', 'supervisor-linux-arm64'])
  const verified = []
  for (const architecture of ['amd64', 'arm64']) {
    for (const supervisor of [false, true]) {
      const platform = `${supervisor ? 'supervisor-' : ''}linux-${architecture}`
      const name = supervisor ? `incudal-agent-upgrade-supervisor-linux-${architecture}` : `incudal-agent-linux-${architecture}`
      const data = await readFile(resolve(input, name)), signed = publisher.files[platform]
      const sha256 = createHash('sha256').update(data).digest('hex')
      assert.ok(isAgentElf(data, architecture), 'preview Agent/supervisor must be a raw ELF for the exact architecture')
      assert.equal(signed.architecture, architecture)
      assert.equal(signed.binarySha256, sha256)
      assert.ok((supervisor ? verifyAgentUpgradeSupervisor : verifyAgentPackage)(data, version, architecture, signed.signature),
        'preview Agent/supervisor publisher signature must match its exact purpose and bytes')
      manifest.files[platform] = { name, sha256, size: data.length, gzip: false, architecture, binarySha256: sha256, signature: signed.signature }
      verified.push({ name, data })
    }
  }
  // Verify the complete bundle before copying anything. Publish the bytes that
  // were actually verified, not a second mutable read of a source file.
  await mkdir(output, { recursive: true })
  for (const { name, data } of verified) await writeFile(resolve(output, name), data, { mode: 0o644 })
  await writeFile(resolve(output, 'manifest.json'), JSON.stringify(manifest, null, 2))
  return manifest
}

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) {
  const [input, output] = process.argv.slice(2)
  assert.ok(input && output)
  const repositoryRoot = fileURLToPath(new URL('../', import.meta.url))
  const sourceCommit = execFileSync('git', ['rev-parse', 'HEAD'], { cwd: repositoryRoot, encoding: 'utf8' }).trim()
  const version = (await readFile(resolve(repositoryRoot, 'agent/VERSION'), 'utf8')).trim()
  await preparePreviewAgent(input, output, { version, sourceCommit })
  console.log(`Prepared same-source preview Agent and independent supervisors ${version} ${sourceCommit}`)
}
