// Normalize immutable published Agent assets for the same-source native proof.
import assert from 'node:assert/strict'
import { mkdtemp, readFile, writeFile, lstat, rm } from 'node:fs/promises'
import { resolve, join } from 'node:path'
import { tmpdir } from 'node:os'
import { execFileSync } from 'node:child_process'
import { preparePreviewAgent } from './prepare-preview-agent.mjs'

const [input, output] = process.argv.slice(2)
assert.ok(input && output)
const version = (await readFile(new URL('../agent/VERSION', import.meta.url), 'utf8')).trim()
assert.match(version, /^v[0-9]+\.[0-9]+\.[0-9]+$/)
const sourceCommit = execFileSync('git', ['rev-parse', 'HEAD'], { encoding: 'utf8' }).trim()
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
    await writeFile(resolve(mapped, target), await readFile(path), { flag: 'wx', mode: 0o600 })
  }
  await preparePreviewAgent(mapped, resolve(output), { version, sourceCommit })
  console.log(`Verified published Agent input ${version} ${sourceCommit}`)
} finally {
  await rm(mapped, { recursive: true })
}
