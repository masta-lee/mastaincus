import assert from 'node:assert/strict'
import { generateKeyPairSync, sign, createHash } from 'node:crypto'
import { readFile, writeFile, mkdtemp, rm } from 'node:fs/promises'
import { existsSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { spawnSync } from 'node:child_process'
import { panelMessage, verifyPanelDigest } from './panel-package-signature.mjs'

const { publicKey, privateKey } = generateKeyPairSync('ed25519')
const key = publicKey.export({ format: 'der', type: 'spki' }).subarray(12).toString('base64')
const payload = Buffer.from('isolated publisher package fixture')
const digest = createHash('sha256').update(payload).digest('hex')
for (const version of ['v1.8.15', 'preview-abc1234']) for (const architecture of ['amd64', 'arm64']) {
  const signature = sign(null, panelMessage(version, architecture, digest), privateKey).toString('base64')
  assert.ok(verifyPanelDigest(version, architecture, digest, signature, key))
  assert.equal(verifyPanelDigest(version, architecture, digest, signature), false)
  for (const changes of [['v2.0.0', architecture, digest], [version, architecture, '0'.repeat(64)], [version, architecture === 'amd64' ? 'arm64' : 'amd64', digest]]) assert.equal(verifyPanelDigest(...changes, signature, key), false)
}
const bash = process.platform === 'win32' ? 'C:/Program Files/Git/bin/bash.exe' : '/bin/bash'
if (existsSync(bash)) {
  const folder = await mkdtemp(join(tmpdir(), 'publisher-install-'))
  try {
    const panel = await readFile(new URL('./install-panel.sh', import.meta.url), 'utf8')
    const agent = await readFile(new URL('../server/templates/agent-install.sh', import.meta.url), 'utf8')
    const fixed = 'y6C9aLon6OtgHPp5KPVDpxoNha95YptW03o4Dp2djQA='
    const extract = (source, name, next) => {
      const start = source.indexOf(name + '() {'), end = source.indexOf(next, start)
      assert.ok(start >= 0 && end > start)
      const code = source.slice(start, end); assert.ok(code.includes(fixed) && code.includes('openssl pkeyutl'))
      // Only the test publisher pin is substituted. Execute the actual product
      // shell/hash/OpenSSL code with no cryptographic or subprocess mocks.
      return code.replaceAll(fixed, key)
    }
    const panelCode = extract(panel, 'verify_release_publisher', '# ========================== 扫描手动放置')
    const agentCode = extract(agent, 'verify_publisher_signature', 'download_manifest()')
    assert.ok(agentCode.includes('verify_supervisor_publisher_signature()') && agentCode.includes('verify_supervisor_elf()'))
    const script = join(folder, 'verify.sh')
    await writeFile(script, `#!/bin/bash\nset -eu\nerror(){ printf 'rejected\\n' >&2; }\nfail(){ exit 1; }\nsha256_file(){ sha256sum "$1" | awk '{print $1}'; }\nverify_sha256(){ [[ "$(sha256_file "$1")" == "$2" ]]; }\n${panelCode}\n${agentCode}\nif [[ "$1" == panel ]]; then verify_release_publisher "$2"; else DRY_RUN=0; STAGED_BIN="$2"; BINARY_VERSION="$3"; ARCH="$4"; BINARY_SIGNATURE=$(cat "$2.sig"); if [[ "$1" == supervisor ]]; then STAGED_SUPERVISOR="$2"; SUPERVISOR_EXPECTED_SHA256=$(sha256_file "$2"); SUPERVISOR_SIGNATURE="$BINARY_SIGNATURE"; verify_supervisor_publisher_signature; else verify_publisher_signature; fi; fi\n`)
    const shellPath = value => value.replaceAll('\\', '/').replace(/^([A-Za-z]):/, (_, drive) => '/' + drive.toLowerCase())
    const verify = (...args) => spawnSync(bash, [shellPath(script), ...args.map(shellPath)], { encoding: 'utf8', timeout: 15000 })
    for (const architecture of ['amd64', 'arm64']) for (const kind of ['panel', 'agent', 'supervisor']) {
      const version = kind === 'panel' ? 'preview-abc1234' : kind === 'agent' ? 'v1.0.17' : 'v1.0.18'
      const file = join(folder, kind === 'panel' ? `incudal-${version}-linux-${architecture}.tar.gz` : `${kind}-${architecture}`)
      const bytes = kind === 'supervisor' ? Buffer.concat([Buffer.alloc(64), payload]) : payload
      if (kind === 'supervisor') {
        Buffer.from('7f454c46020101', 'hex').copy(bytes)
        bytes.writeUInt16LE(2, 16); bytes.writeUInt16LE(architecture === 'amd64' ? 62 : 183, 18)
      }
      const fileDigest = createHash('sha256').update(bytes).digest('hex')
      const protocol = kind === 'supervisor' ? 'payincus/agent-upgrade-supervisor/v1' : 'payincus/agent-package/v1'
      const message = kind === 'panel' ? panelMessage(version, architecture, fileDigest) : Buffer.from(`${protocol}\n${version.slice(1)}\nlinux-${architecture}\n${fileDigest}`)
      const signature = sign(null, message, privateKey).toString('base64')
      await writeFile(file, bytes); await writeFile(file + '.sig', signature + '\n')
      const valid = verify(kind, file, version, architecture)
      assert.equal(valid.status, 0, `${kind} ${architecture}: ${valid.error?.code || ''} ${valid.stderr || ''}`)
      const changed = Buffer.from(bytes); changed[changed.length - 1] ^= 1
      await writeFile(file, changed)
      assert.notEqual(verify(kind, file, version, architecture).status, 0)
      await writeFile(file, bytes); await writeFile(file + '.sig', 'A'.repeat(86) + '==\n')
      assert.notEqual(verify(kind, file, version, architecture).status, 0)
      await writeFile(file + '.sig', signature + '\n')
      if (kind !== 'panel') {
        assert.notEqual(verify(kind, file, 'v9.0.0', architecture).status, 0)
        assert.notEqual(verify(kind, file, version, architecture === 'amd64' ? 'arm64' : 'amd64').status, 0)
        if (kind === 'supervisor') {
          const agentPurpose = Buffer.from(`payincus/agent-package/v1\n${version.slice(1)}\nlinux-${architecture}\n${fileDigest}`)
          await writeFile(file + '.sig', sign(null, agentPurpose, privateKey).toString('base64') + '\n')
          assert.notEqual(verify(kind, file, version, architecture).status, 0, 'agent package signatures must not authorize helpers')
        }
      } else {
        const wrong = join(folder, `incudal-v9.0.0-linux-${architecture}.tar.gz`)
        await writeFile(wrong, bytes); await writeFile(wrong + '.sig', signature + '\n')
        assert.notEqual(verify(kind, wrong).status, 0)
      }
    }
    console.log(`PASS actual ${process.platform === 'win32' ? 'Git Bash' : 'Linux Bash'}/OpenSSL installer crypto: panel/Agent/independent supervisor, both architectures, changed bytes, bad signatures, wrong purpose/version/architecture`)
  } finally { await rm(folder, { recursive: true, force: true }) }
} else console.log('Native Bash/OpenSSL required for actual installer signature execution')
console.log('PASS publisher package signature cryptographic boundaries; native root/service/first-upgrade acceptance remains separate')
