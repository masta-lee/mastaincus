import assert from 'node:assert/strict'
import { createHash, generateKeyPairSync, sign } from 'node:crypto'
import { mkdtemp, mkdir, readFile, readdir, rm, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { verifyAgentUpgradeSupervisor as fixedPublisherVerifier } from './agent-package-signature.mjs'

const publisher = generateKeyPairSync('ed25519')
const key = publisher.publicKey.export({ format: 'der', type: 'spki' }).subarray(12).toString('base64')
const source = await readFile(new URL('./agent-package-signature.mjs', import.meta.url), 'utf8')
const fixedKey = source.match(/export const AGENT_PUBLISHER_PUBLIC_KEY = '([^']+)'/)?.[1]
assert.ok(fixedKey && source.split(fixedKey).length === 2)
const moduleURL = value => 'data:text/javascript;base64,' + Buffer.from(value).toString('base64')
// Substitute only the independently provisioned pin in this in-memory test
// module. No actual publisher private key is read, created or printed.
const testModuleURL = moduleURL(source.replace(fixedKey, key))
const crypto = await import(testModuleURL)
const previewSource = await readFile(new URL('./prepare-preview-agent.mjs', import.meta.url), 'utf8')
const { preparePreviewAgent } = await import(moduleURL(previewSource.replace("'./agent-package-signature.mjs'", JSON.stringify(testModuleURL))))
const version = 'v1.0.18', sourceCommit = 'a'.repeat(40)
const hash = binary => createHash('sha256').update(binary).digest('hex')
function elf(architecture, label) {
  const binary = Buffer.concat([Buffer.alloc(64), Buffer.from(label)])
  Buffer.from('7f454c46020101', 'hex').copy(binary)
  binary.writeUInt16LE(2, 16)
  binary.writeUInt16LE(architecture === 'amd64' ? 62 : 183, 18)
  return binary
}
for (const architecture of ['amd64', 'arm64']) {
  const binary = elf(architecture, `supervisor crypto fixture ${architecture}`)
  const message = crypto.supervisorSignatureMessage(version, architecture, binary)
  assert.equal(message.toString('utf8'), `payincus/agent-upgrade-supervisor/v1\n1.0.18\nlinux-${architecture}\n${hash(binary)}`)
  assert.notEqual(message.at(-1), 10, 'the dedicated purpose has no trailing newline')
  const signature = sign(null, message, publisher.privateKey).toString('base64')
  assert.ok(crypto.verifyAgentUpgradeSupervisor(binary, version, architecture, signature))
  assert.ok(crypto.verifyAgentUpgradeSupervisor(binary, version.slice(1), architecture, signature))
  assert.equal(fixedPublisherVerifier(binary, version, architecture, signature), false, 'a test signing key must not authorize production helpers')
  const agentSignature = sign(null, crypto.signatureMessage(version, architecture, binary), publisher.privateKey).toString('base64')
  assert.equal(crypto.verifyAgentUpgradeSupervisor(binary, version, architecture, agentSignature), false, 'agent-package/v1 cannot authorize a supervisor')
  assert.equal(crypto.verifyAgentPackage(binary, version, architecture, signature), false, 'supervisor purpose cannot authorize an Agent')
  const changed = Buffer.from(binary); changed[63] ^= 1
  for (const args of [
    [changed, version, architecture, signature], [binary, 'v9.0.0', architecture, signature],
    [binary, version, architecture === 'amd64' ? 'arm64' : 'amd64', signature],
    [binary, version, architecture, undefined], [binary, version, architecture, 'A'.repeat(86) + '=='],
    [Buffer.from('not ELF'), version, architecture, signature], [binary.subarray(0, 19), version, architecture, signature],
    [binary, 'v01.0.18', architecture, signature], [binary, 'v1.0.18-01', architecture, signature],
    [binary, version, 'amd64\nmalicious-purpose', signature], [binary, null, architecture, signature]
  ]) assert.equal(crypto.verifyAgentUpgradeSupervisor(...args), false)
  for (const bad of ['v1.0.18\nlinux-arm64', 'v1.0.18-', 'v1.0.18-a..b', 'v1.0.18-01', 'v01.0.18']) {
    assert.throws(() => crypto.supervisorSignatureMessage(bad, architecture, binary))
  }
}

const work = await mkdtemp(join(tmpdir(), 'payincus-agent-package-'))
try {
  const input = join(work, 'input'); await mkdir(input)
  for (const architecture of ['amd64', 'arm64']) for (const supervisor of [false, true]) {
    await writeFile(join(input, `incudal-agent-${supervisor ? 'upgrade-supervisor-' : ''}linux-${architecture}`), elf(architecture, `${architecture}/${supervisor}`))
  }
  const manifest = await crypto.signAgentDistribution(input, version, sourceCommit, publisher.privateKey)
  assert.deepEqual(Object.keys(manifest.files).sort(), ['linux-amd64', 'linux-arm64', 'supervisor-linux-amd64', 'supervisor-linux-arm64'])
  await assert.rejects(crypto.signAgentDistribution(input, version, 'short-source', publisher.privateKey))
  await assert.rejects(crypto.signAgentDistribution(input, version, sourceCommit, generateKeyPairSync('ed25519').privateKey), /identity mismatch/)
  await writeFile(join(input, 'publisher-manifest.json'), JSON.stringify(manifest))
  const output = join(work, 'valid')
  const preview = await preparePreviewAgent(input, output, { version, sourceCommit })
  assert.equal(preview.sourceCommit, sourceCommit)
  assert.equal(preview.version, version)
  assert.deepEqual((await readdir(output)).sort(), ['incudal-agent-linux-amd64', 'incudal-agent-linux-arm64',
    'incudal-agent-upgrade-supervisor-linux-amd64', 'incudal-agent-upgrade-supervisor-linux-arm64', 'manifest.json'])
  for (const [platform, file] of Object.entries(preview.files)) {
    const bytes = await readFile(join(output, file.name))
    assert.equal(file.sha256, hash(bytes)); assert.equal(file.binarySha256, hash(bytes))
    assert.equal(file.size, bytes.length); assert.equal(file.gzip, false)
    assert.deepEqual({ architecture: file.architecture, binarySha256: file.binarySha256, signature: file.signature }, manifest.files[platform])
  }
  let control = 0
  for (const corrupt of [
    value => { value.version = 'v9.0.0' }, value => { value.sourceCommit = 'b'.repeat(40) },
    value => { delete value.files['supervisor-linux-amd64'] },
    value => { value.files['supervisor-linux-arm64'].architecture = 'amd64' },
    value => { value.files['supervisor-linux-amd64'].binarySha256 = '0'.repeat(64) },
    value => { value.files['supervisor-linux-amd64'].signature = manifest.files['linux-amd64'].signature },
    value => { value.files['supervisor-linux-amd64'].signature = 'A'.repeat(86) + '==' }
  ]) {
    const changed = structuredClone(manifest); corrupt(changed)
    await writeFile(join(input, 'publisher-manifest.json'), JSON.stringify(changed))
    const rejectedOutput = join(work, 'rejected-' + control++)
    await assert.rejects(preparePreviewAgent(input, rejectedOutput, { version, sourceCommit }))
    await assert.rejects(readdir(rejectedOutput), { code: 'ENOENT' }, 'bad companion/source cannot publish a partial preview')
  }
  await writeFile(join(input, 'publisher-manifest.json'), JSON.stringify(manifest))
  const helperPath = join(input, 'incudal-agent-upgrade-supervisor-linux-amd64')
  await writeFile(helperPath, elf('arm64', 'wrong raw ELF'))
  await assert.rejects(crypto.signAgentDistribution(input, version, sourceCommit, publisher.privateKey), /ELF architecture/)
  await assert.rejects(preparePreviewAgent(input, join(work, 'wrong-arch'), { version, sourceCommit }))
  await rm(helperPath)
  await assert.rejects(crypto.signAgentDistribution(input, version, sourceCommit, publisher.privateKey), { code: 'ENOENT' })
  await assert.rejects(preparePreviewAgent(input, join(work, 'missing-helper'), { version, sourceCommit }), { code: 'ENOENT' })
} finally { await rm(work, { recursive: true, force: true }) }

const installer = await readFile(new URL('../server/templates/agent-install.sh', import.meta.url), 'utf8')
const supervisorUnit = installer.split('<<EOF_SUPERVISOR_SERVICE\n')[1]?.split('\nEOF_SUPERVISOR_SERVICE')[0]
assert.ok(supervisorUnit)
for (const directive of ['Type=oneshot', 'User=root', 'ExecStart=$SUPERVISOR_BIN --run', 'Restart=no', 'TimeoutStartSec=360s', 'RuntimeMaxSec=360s']) assert.ok(supervisorUnit.includes(directive))
assert.ok(!/PartOf=|BindsTo=|Restart=(?!no)|\[Install\]|incudal-agent\.service/.test(supervisorUnit), 'supervisor cannot restart automatically or die with the original agent')
assert.ok(installer.includes('SUPERVISOR_BIN="${INCUDAL_AGENT_SUPERVISOR_BIN:-/usr/local/libexec/incudal-agent-upgrade-supervisor}"'))
assert.ok(installer.includes('SUPERVISOR_STATE_DIR="${INCUDAL_AGENT_UPGRADE_STATE_DIR:-/var/lib/incudal-agent/upgrade}"'))
const order = ['\nverify_supervisor_publisher_signature\n', '\ninstall_upgrade_supervisor\n', '\nfetch_agent_install_config\n'].map(value => installer.indexOf(value))
assert.ok(order.every(index => index >= 0) && order[0] < order[1] && order[1] < order[2], 'helper verification/readiness must precede one-time token consumption')
assert.ok(installer.includes('flock -n 9') && installer.includes('incudal-agent-upgrade-flock-v1\\ncreator_pid=%s\\n') && installer.includes('ln "$lock_tmp" "$UPGRADE_LOCK_FILE"'))
assert.ok(installer.includes('"$SUPERVISOR_STATE_DIR/active.json"') && !installer.includes('rm -f "$UPGRADE_LOCK_FILE"'))
assert.ok(installer.includes('"${STAGED_BIN}" -config "${STAGED_CONFIG}" -once') && installer.includes('rollback_agent_install()'))
assert.ok(installer.split('agent_service() {')[1]?.split('preflight_target_parent()')[0].includes('} 8>&- 9>&-'), 'Agent service children must not inherit either installer flock')
assert.ok(installer.includes('SUPERVISOR_ONLY="${INCUDAL_AGENT_SUPERVISOR_ONLY:-0}"') && installer.includes('acquire_supervisor_install_lock 9') && installer.includes('acquire_supervisor_install_lock 8'))
assert.ok(installer.indexOf('acquire_install_lock\n') < installer.indexOf('acquire_supervisor_install_lock 8\n'), 'ordinary installer follows upgrade -> install lock order')
assert.ok(installer.includes('INCUDAL_AGENT_SUPERVISOR_INSTALL_LOCK_FILE') && installer.includes('incudal-agent-supervisor-install-flock-v1\\ncreator_pid=%s\\n'))
const build = await readFile(new URL('../agent/scripts/build-release.sh', import.meta.url), 'utf8')
assert.ok(build.includes('./cmd/incudal-agent-upgrade-supervisor') && build.includes('build_one amd64') && build.includes('build_one arm64'))
for (const architecture of ['amd64', 'arm64']) assert.equal((build.match(new RegExp('"supervisor-linux-' + architecture + '"\\s*:', 'g')) || []).length, 1)
const workflow = await readFile(new URL('../.github/workflows/agent-release.yml', import.meta.url), 'utf8')
for (const architecture of ['x86_64', 'aarch64']) {
  assert.ok(workflow.includes(`agent/release/incudal-agent-upgrade-supervisor-${architecture}-`))
  assert.ok(workflow.includes(`agent-release/incudal-agent-upgrade-supervisor-${architecture}-`))
}
assert.ok(workflow.includes('overwrite_files: false') && workflow.includes('check-agent-release-state.mjs'))
console.log('PASS independent Agent supervisor purpose/version/architecture/raw-hash signatures, complete four-file publisher/preview bundles, sourceCommit checks and fixed one-shot installation contract')
