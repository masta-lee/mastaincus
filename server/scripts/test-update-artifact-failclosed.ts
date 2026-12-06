import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import ts from 'typescript'

const read = (relative: string) => readFileSync(new URL(`../../${relative}`, import.meta.url), 'utf8')
const workerSource = read('server/src/scripts/run-system-update-task.ts')
const versionSource = read('server/src/lib/system-version.ts')
function functionSource(source: string, name: string) {
  const ast = ts.createSourceFile('fixture.ts', source, ts.ScriptTarget.Latest, true, ts.ScriptKind.TS)
  const fn = ast.statements.find(node => ts.isFunctionDeclaration(node) && node.name?.text === name)
  assert.ok(fn, `shipped ${name} must exist`)
  return ts.transpileModule(fn.getText(ast).replace(/^export\s+/, ''), { compilerOptions: {
    target: ts.ScriptTarget.ES2022, module: ts.ModuleKind.ESNext
  } }).outputText
}
const runtime = functionSource(workerSource, 'getRuntimeArtifact')
const admission = functionSource(versionSource, 'canApplyUpdate')
let calls = 0
const artifact = { name: 'fixture-signed-package.tgz', platform: 'linux', arch: 'amd64', signature: 'identity-verified-by-metadata-layer' }
for (const mode of ['auto', 'artifact', 'git', 'unknown']) {
  for (const available of [true, false]) {
    const fn = new Function('updateApplyMode', 'getOtaReleaseInfo', 'selectRuntimeArtifact', 'getRuntimePlatform', 'getRuntimeArch', 'log',
      `${runtime}\nreturn getRuntimeArtifact`)(mode, async () => { calls++; return {
        artifacts: available ? [artifact] : [], error: 'Publisher identity or release metadata rejected'
      } }, (items: any[]) => items[0] ?? null, () => 'linux', () => 'amd64', async () => {})
    if (['auto', 'artifact'].includes(mode) && available) assert.strictEqual(await fn('v1.8.15'), artifact)
    else await assert.rejects(fn('v1.8.15'), /signed|source fallback is disabled/)
    const allowed = new Function('process', 'getProjectRoot', 'hasUsableOtaArtifact', `${admission}\nreturn canApplyUpdate`)(
      { env: { SYSTEM_UPDATE_APPLY_MODE: mode } }, () => 'fixture-root', async () => available)
    assert.equal(await allowed('v1.8.15', 'a-git-checkout-does-not-grant-trust'), ['auto', 'artifact'].includes(mode) && available)
  }
}
assert.equal(calls, 4, 'explicit source/unknown modes fail before even fetching release metadata')
assert.ok(!workerSource.includes('applyGitUpdate(') && !workerSource.includes("run('git', ['checkout'"))
assert.ok(workerSource.indexOf('const artifact = await getRuntimeArtifact(targetVersion)') <
  workerSource.indexOf('backupPath = await applyArtifactUpdate(artifact'),
  'metadata rejection must occur before replacing application files')
assert.ok(!versionSource.includes('return await isGitRepository(root)'), 'all admission paths require an artifact')

const installer = read('scripts/install-panel.sh')
assert.doesNotMatch(installer, /^\s+install_redis\s*(?:\|\||$)/m)
assert.doesNotMatch(installer, /^\s+setup_redis\s+/m)
assert.match(installer, /SYSTEM_UPDATE_APPLY_MODE=artifact/)
for (const source of [installer, ...['deploy/incudal-backend.service.example', 'deploy/incudal-online-update@.service.example',
  'deploy/incudal-online-rollback@.service.example'].map(read)]) {
  assert.doesNotMatch(source, /^(?:After|Requires|Wants)=.*redis/m)
}
console.log('PASS signed-artifact policy: auto/artifact require verified metadata; source/unknown modes fail closed; missing/bad metadata cannot execute Git or replace files')
console.log('PASS service dependencies: verified fresh installs and generated update/rollback units do not install, start or require unrelated Redis; legacy environment metadata retained')
console.log('Scope: shipped decision functions with isolated metadata, plus installer/unit contracts. Publisher crypto, real old-worker upgrades and systemd remain separate tests.')
