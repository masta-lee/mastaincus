import assert from 'node:assert/strict'
import { createHash, generateKeyPairSync, sign } from 'node:crypto'
import { mkdtemp, rm, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { readFileSync } from 'node:fs'
import ts from 'typescript'

process.env.NODE_ENV = 'test'
process.env.DATABASE_URL = 'postgresql://fixture:fixture@127.0.0.1:1/agent_supervision_pool_test'
process.env.JWT_SECRET = 'fixture-secret-only-not-production-material-0000'
process.env.ENCRYPTION_KEY = '0'.repeat(64)
const { closePrismaDatabase } = await import('../src/db/prisma.js')
const source = readFileSync(new URL('../src/routes/agent.ts', import.meta.url), 'utf8')

// Use a fresh ephemeral test key inside an isolated module transform. The real
// publisher private key is never accessed or embedded anywhere in tests.
const { publicKey, privateKey } = generateKeyPairSync('ed25519')
const rawPublic = publicKey.export({ format: 'der', type: 'spki' }).subarray(12).toString('base64')
const ast = ts.createSourceFile('agent.ts', source, ts.ScriptTarget.Latest, true, ts.ScriptKind.TS)
const pick = (name: string) => {
  const node = ast.statements.find(item => ts.isFunctionDeclaration(item) && item.name?.text === name)
  assert.ok(node, name); return node.getText(ast)
}
const snippet = ['isRecord', 'sanitizeShortString', 'isSha256', 'normalizeAgentBinaryVersion', 'hashLocalFile',
  'verifyAgentPublisherDigest', 'verifyAgentPublisher', 'verifyAgentSupervisorDigest', 'verifyAgentSupervisorPublisher',
  'normalizeLocalAgentManifest', 'hasVerifiedUpgradeSupervisor', 'buildAgentUpgradeInstruction'].map(pick).join('\n')
const transpiled = ts.transpileModule(snippet, { compilerOptions: { target: ts.ScriptTarget.ES2022 } }).outputText
  .replace(/Buffer\.from\('[A-Za-z0-9+/=]+','base64'\)/, `Buffer.from('${rawPublic}','base64')`)
const elf = (arch: 'amd64' | 'arm64', tag: string) => {
  const buf = Buffer.alloc(64); buf.write('\x7fELF', 0, 'binary'); buf.writeUInt16LE(arch === 'amd64' ? 62 : 183, 18); buf.write(tag, 24); return buf
}
const sha = (buf: Buffer) => createHash('sha256').update(buf).digest('hex')
const signPurpose = (purpose: string, version: string, arch: string, binary: Buffer) =>
  sign(null, Buffer.from(`${purpose}\n${version.replace(/^v/, '')}\nlinux-${arch}\n${sha(binary)}`), privateKey).toString('base64')

const scratch = await mkdtemp(join(tmpdir(), 'payincus-agent-route-'))
const replacements: Array<() => void> = []
function replace(holder: any, key: string, next: any) {
  const previous = holder[key]; holder[key] = next; replacements.push(() => { holder[key] = previous })
}
try {
  const version = 'v1.0.17'
  const rawFiles: Record<string, any> = {}
  for (const arch of ['amd64', 'arm64'] as const) {
    const agentBin = elf(arch, `agent-${arch}`), helperBin = elf(arch, `supervisor-${arch}`)
    await writeFile(join(scratch, `incudal-agent-linux-${arch}`), agentBin)
    await writeFile(join(scratch, `incudal-agent-upgrade-supervisor-linux-${arch}`), helperBin)
    rawFiles[`linux-${arch}`] = { name: `incudal-agent-linux-${arch}`, sha256: sha(agentBin), gzip: false,
      signature: signPurpose('payincus/agent-package/v1', version, arch, agentBin) }
    rawFiles[`supervisor-linux-${arch}`] = { name: `incudal-agent-upgrade-supervisor-linux-${arch}`, sha256: sha(helperBin), gzip: false,
      signature: signPurpose('payincus/agent-upgrade-supervisor/v1', version, arch, helperBin) }
  }
  let manifest: any = null
  const api = new Function('createHash', 'createPublicKey', 'verifySignature', 'existsSync', 'statSync', 'readFileSync', 'gunzipSync', 'join',
    'agentBinaryNamePattern', 'agentSupervisorBinaryNamePattern', 'agentBinaryDownloadLimitBytes', 'shouldUpgradeAgent', 'derivePanelUrl', 'readAgentUpgradeManifest',
    `const agentPublisherKey=createPublicKey({format:'der',type:'spki',key:Buffer.concat([Buffer.from('302a300506032b6570032100','hex'),Buffer.from('${rawPublic}','base64')])});\n${transpiled}\nreturn {normalizeLocalAgentManifest,hasVerifiedUpgradeSupervisor,buildAgentUpgradeInstruction}`)(
    createHash, (await import('node:crypto')).createPublicKey, (await import('node:crypto')).verify,
    (await import('node:fs')).existsSync, (await import('node:fs')).statSync, readFileSync, (await import('node:zlib')).gunzipSync, join,
    /^incudal-agent-linux-(amd64|arm64)(?:\.gz)?$/, /^incudal-agent-upgrade-supervisor-linux-(amd64|arm64)$/, 64 * 1024 * 1024,
    (current: string | null, latest: string) => current !== latest, () => 'https://panel.fixture.invalid', async () => manifest
  )
  manifest = api.normalizeLocalAgentManifest({ version, files: rawFiles }, scratch)
  assert.ok(manifest?.files['supervisor-linux-amd64'] && manifest?.files['supervisor-linux-arm64'])
  const wrongPurpose = structuredClone(rawFiles)
  wrongPurpose['supervisor-linux-amd64'].signature = rawFiles['linux-amd64'].signature
  assert.equal(api.normalizeLocalAgentManifest({ version, files: wrongPurpose }, scratch), null, 'package signature cannot certify the supervisor')
  const partial = structuredClone(rawFiles); delete partial['supervisor-linux-arm64']
  assert.equal(api.normalizeLocalAgentManifest({ version, files: partial }, scratch), null, 'single-architecture supervisor bundle fails closed')

  const verifiedRuntime = { goos: 'linux', goarch: 'amd64', agentUpgradeSupervisor: {
    protocol: 'payincus/agent-upgrade-supervisor/v1', verified: true, sha256: rawFiles['supervisor-linux-amd64'].sha256
  } }
  for (const runtime of [{ goos: 'linux', goarch: 'amd64' }, { ...verifiedRuntime, agentUpgradeSupervisor: { ...verifiedRuntime.agentUpgradeSupervisor, verified: false, sha256: '0'.repeat(64) } }]) {
    assert.equal((await api.buildAgentUpgradeInstruction({}, { version: 'v1.0.16', runtime })).available, false, 'legacy or unverified agents receive no bare upgrade instruction')
  }
  const instruction = await api.buildAgentUpgradeInstruction({}, { version: 'v1.0.16', runtime: verifiedRuntime })
  assert.equal(instruction.available, true)
  assert.equal(instruction.sha256, rawFiles['linux-amd64'].sha256)
  manifest = api.normalizeLocalAgentManifest({ version, files: { 'linux-amd64': rawFiles['linux-amd64'], 'linux-arm64': rawFiles['linux-arm64'] } }, scratch)
  assert.equal((await api.buildAgentUpgradeInstruction({}, { version: 'v1.0.16', runtime: verifiedRuntime })).available, false,
    'release metadata without verified supervisor companions cannot trigger upgrades')

  assert.ok(source.includes("code: 'AGENT_UPGRADE_SUPERVISOR_REQUIRED'") && source.includes("code: 'AGENT_UPGRADE_TARGET_UNAVAILABLE'"))
  console.log('PASS controller Agent upgrade preflight: dedicated supervisor Ed25519 purpose, complete dual-arch requirement, legacy/unverified refusal and target gating; ephemeral test key only')
} finally {
  for (const restore of replacements.reverse()) restore()
  await rm(scratch, { recursive: true, force: true })
  await closePrismaDatabase()
}
