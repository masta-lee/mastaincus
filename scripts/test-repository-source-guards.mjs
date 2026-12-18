import assert from 'node:assert/strict'
import { buildBootstrapPreparePayload } from './prepare-legacy-agent-supervised-upgrade.mjs'
import { hasCompletedRepositoryStartup, hasRecordedRepositoryStartup } from './repository-startup-execution-evidence.mjs'
import { formalAgentBuildInputs, verifyFormalAgentPublisherSource } from './prepare-formal-agent-preview.mjs'
import { readFileSync, existsSync, mkdtempSync, mkdirSync, writeFileSync, readdirSync, realpathSync, lstatSync, rmSync } from 'node:fs'
import { resolve, basename, sep } from 'node:path'
import { fileURLToPath } from 'node:url'
import { runInNewContext } from 'node:vm'
import { createHash } from 'node:crypto'
import { tmpdir } from 'node:os'
import { spawnSync } from 'node:child_process'
import { createRequire } from 'node:module'

const root = fileURLToPath(new URL('../', import.meta.url))
const read = path => readFileSync(resolve(root, path), 'utf8')
assert.ok(Buffer.byteLength(read('server/package.json')) <= 65536,
  'server package metadata must fit the original protected server-version reader used by fresh installs and old workers')
const repository = 'masta-lee/mastaincus'
const retiredRepository = 'mastalee928/payincus'
for (const path of ['README.md', 'scripts/install-panel.sh', 'scripts/init-env.sh', 'deploy/incudal-online-task.sh.example', 'server/src/lib/system-version.ts', 'server/src/routes/agent.ts', 'docs/fork-release.md']) {
  const content = read(path)
  assert.ok(content.includes(repository), `${path} must use the maintained repository`)
  assert.ok(!/VipMaxxxx\/payincus/i.test(content), `${path} must not direct installations or updates to the upstream repository`)
}
// Run the actual dependency-free repository selectors with isolated env data.
// Existing persisted defaults must migrate; explicit forks keep precedence.
function selectedRepository(path, name, env) {
  const declaration = read(path).match(new RegExp(`^function ${name}\\(\\): string \\{[\\s\\S]*?^\\}`, 'm'))?.[0]
  assert.ok(declaration, `${name} must retain a testable source selector`)
  return runInNewContext(`(${declaration.replace('(): string', '()')})()`, {
    process: { env: Object.freeze({ ...env }) }, defaultAgentReleaseRepository: repository
  }, { timeout: 1000 })
}
for (const [env, expected] of [
  [{}, repository],
  [{ SYSTEM_UPDATE_RELEASE_REPOSITORY: retiredRepository }, repository],
  [{ SYSTEM_UPDATE_RELEASE_REPOSITORY: `  ${retiredRepository.toUpperCase()}  ` }, repository],
  [{ GITHUB_REPO: retiredRepository }, repository],
  [{ SYSTEM_UPDATE_RELEASE_REPOSITORY: 'custom/panel', GITHUB_REPO: retiredRepository }, 'custom/panel'],
  [{ SYSTEM_UPDATE_RELEASE_REPOSITORY: '  ', GITHUB_REPO: 'custom/panel' }, 'custom/panel'],
  [{ SYSTEM_UPDATE_RELEASE_REPOSITORY: `${retiredRepository}-fork` }, `${retiredRepository}-fork`]
]) assert.equal(selectedRepository('server/src/lib/system-version.ts', 'getReleaseRepository', env), expected)
for (const [env, expected] of [
  [{}, repository],
  [{ INCUDAL_AGENT_RELEASE_REPOSITORY: retiredRepository }, repository],
  [{ INCUDAL_AGENT_RELEASE_REPOSITORY: ` ${retiredRepository.toUpperCase()} ` }, repository],
  [{ GITHUB_REPOSITORY: retiredRepository }, repository],
  [{ INCUDAL_AGENT_RELEASE_REPOSITORY: 'custom/agent', GITHUB_REPOSITORY: retiredRepository }, 'custom/agent'],
  [{ GITHUB_REPOSITORY: 'custom/agent' }, 'custom/agent'],
  [{ INCUDAL_AGENT_RELEASE_REPOSITORY: 'https://untrusted.invalid/source' }, repository],
  [{ INCUDAL_AGENT_RELEASE_REPOSITORY: `${retiredRepository}-fork` }, `${retiredRepository}-fork`]
]) assert.equal(selectedRepository('server/src/routes/agent.ts', 'getAgentReleaseRepository', env), expected)
const rootHelper = read('deploy/incudal-online-task.sh.example')
assert.ok(rootHelper.includes('verify_manifest\n  verify_git_control\n') &&
  rootHelper.includes('if [[ "$status" -eq 0 ]]; then\n    verify_git_control migrate-retired-origin\n    write_manifest'),
  'root OTA must preserve the original seal during work and migrate its exact retired Git origin only after success')
assert.ok(rootHelper.includes('config --local --get-all remote.origin.url') && rootHelper.includes('Git origin URL rewriting is forbidden'),
  'root OTA must verify the unique raw origin rather than accepting a rewritten custom URL')
assert.ok(rootHelper.includes('executable Git configuration is forbidden for root OTA') &&
  rootHelper.indexOf('executable Git configuration is forbidden for root OTA') < rootHelper.indexOf('remote set-url origin'),
  'origin migration must retain the root Git executable-configuration gate')
const taskPostflight = rootHelper.match(/if \[\[ "\$status" -eq 0 \]\]; then[\s\S]*?\n  fi\n  return "\$status"/)?.[0]
assert.ok(taskPostflight && taskPostflight.indexOf('write_manifest') < taskPostflight.indexOf('/usr/bin/env -i') &&
  taskPostflight.includes("== 0:0:755:1") && taskPostflight.includes('untrusted repository startup parent') &&
  taskPostflight.includes('/usr/bin/env -i PATH=/usr/sbin:/usr/bin:/sbin:/bin LC_ALL=C /usr/bin/bash "$repository_startup"'),
  'successful root postflight must normalize a restored old helper after sealing the migrated origin, with protected paths and a clean environment')
for (const path of ['scripts/apply-verified-owner-candidate.mjs', 'scripts/smoke-legacy-online-upgrade.mjs']) {
  assert.match(read(path), /process\.env\.SYSTEM_UPDATE_RELEASE_REPOSITORY\s*=\s*'masta-lee\/mastaincus'/,
    `${path} must send the original worker to the replacement repository`)
}
const readme = read('README.md')
assert.ok(!/https:\/\/(?:[a-z]+\.)?payincus\.com|t\.me\/Payincus/.test(readme), 'README links must belong to this project')
for (const match of readme.matchAll(/\]\(([^)]+)\)|href="([^"]+)"/g)) {
  const link = match[1] || match[2]
  if (/^(https?:|#)/.test(link)) continue
  assert.ok(existsSync(resolve(root, link.split('#')[0])), `README target must exist: ${link}`)
}
assert.match(read('LICENSE'), /Copyright \(c\) 2026, VipMaxxxx/, 'original copyright must be retained')
const workflow = read('.github/workflows/release.yml')
for (const path of ['probe-management-gateway.py', 'probe-onboarding-resources.py', 'ensure-host-swap.py', 'configure-oci-node-network.sh', 'onboarding-gateway.py', 'gateway-domain-control.py', 'upgrade-onboarding-gateway.py', 'install-onboarding-gateway.sh', 'setup-onboarding-control.py', 'refresh-onboarding-gateway.sh', 'install-panel.sh']) {
  assert.ok(workflow.includes(`cp scripts/${path} release/scripts/`), `release must include ${path}`)
}
assert.ok(workflow.includes('cp scripts/prepare-legacy-agent-supervised-upgrade.mjs scripts/agent-package-signature.mjs release/scripts/') &&
  read('scripts/check-release-runtime-files.py').includes("'scripts/prepare-legacy-agent-supervised-upgrade.mjs'"),
  'signed panel archives must retain the legacy Agent bootstrap helper and publisher verifier')
assert.ok(workflow.includes('fresh-install:'), 'publication must depend on fresh installation checks')
assert.ok(workflow.includes('- fresh-install'), 'Release must wait for fresh installation checks')
assert.ok(workflow.includes("if: always() && startsWith(github.ref, 'refs/tags/v') && needs.build.result == 'success' && needs.fresh-install.result == 'success' && needs.legacy-upgrade.result == 'success' && needs.legacy-agent-upgrade.result == 'success'"),
  'formal publication must survive the intentionally skipped preview-agent dependency but reject any failed build/install/upgrade gate')
assert.match(read('.github/workflows/ci.yml'), /^  workflow_dispatch:$/m,
  'candidate branches require a manual CI entry without publishing their Agent VERSION on main')
assert.match(read('.github/workflows/alpine-ssh-security.yml'), /^  workflow_dispatch:$/m,
  'the original Alpine SSH matrix must be executable for a fixed candidate before main publication')
assert.ok(workflow.includes('  legacy-agent-upgrade:') && workflow.includes('      - legacy-agent-upgrade') &&
  workflow.includes("native_agent_source='${{ github.sha }}'") &&
  workflow.includes('require(\'./preview-agent/manifest.json\').sourceCommit') &&
  workflow.includes('--source-commit "$native_agent_source"') &&
  workflow.includes('baseline_version: [v1.0.17, v1.0.18, v1.0.19, v1.0.20, v1.0.21, v1.0.22, v1.0.23, v1.0.24, v1.0.25]') &&
  workflow.includes('arch: [amd64, arm64]') &&
  workflow.includes('scenario: [normal, empty-lock, bad-response-mac]') &&
  workflow.includes('- baseline_version: v1.0.18\n            scenario: empty-lock') &&
  workflow.includes('- baseline_version: v1.0.19\n            scenario: empty-lock') &&
  workflow.includes('- baseline_version: v1.0.20\n            scenario: empty-lock') &&
  workflow.includes('- baseline_version: v1.0.21\n            scenario: empty-lock') &&
  workflow.includes('- baseline_version: v1.0.22\n            scenario: empty-lock') &&
  workflow.includes('- baseline_version: v1.0.23\n            scenario: empty-lock') &&
  workflow.includes('case "$baseline_version" in v1.0.17|v1.0.18|v1.0.19|v1.0.20|v1.0.21|v1.0.22|v1.0.23|v1.0.24|v1.0.25)') &&
  workflow.includes('gh release download "agent-${baseline_version}"'),
  'native Agent proof preserves the verified published target source, current candidate source, nine original releases and Agent17-only empty-lock migration with newer-Agent empty-lock refusal')
const retainedAgentSource = '272580cb85ee18bad8dec424eb56adf5322d6023'
const panelValidationSource = 'a'.repeat(40)
function formalAgentGit(options = {}) {
  const calls = []
  const execute = args => {
    calls.push(args)
    if (args[0] === 'config') return options.origin || 'https://github.com/masta-lee/mastaincus.git'
    if (args[0] === 'ls-remote') {
      const tag = args[2], source = options.tagSource || options.publisherSource || retainedAgentSource
      return options.annotated ? 'd'.repeat(40) + '\t' + tag + '\n' + source + '\t' + tag + '^{}' : source + '\t' + tag
    }
    if (args[0] === 'cat-file') { if (options.missingObject) throw Error('missing object'); return '' }
    if (args[0] === 'fetch') { assert.deepEqual(args, ['fetch', '--no-tags', '--depth=1', 'origin', options.publisherSource || retainedAgentSource]); if (options.failedFetch) throw Error('read failed'); return '' }
    assert.equal(args[0], 'rev-parse')
    const [source, path] = args[1].split(':')
    assert.ok(formalAgentBuildInputs.includes(path))
    return options.invalidHash ? 'not-a-blob' : path === options.changedInput && source === panelValidationSource ? 'b'.repeat(40) : 'c'.repeat(40)
  }
  return { calls, execute }
}
for (const options of [{}, { annotated: true }, { missingObject: true }]) {
  const fake = formalAgentGit(options)
  const result = verifyFormalAgentPublisherSource('v1.0.24', retainedAgentSource, panelValidationSource, fake.execute)
  assert.equal(result.sourceCommit, retainedAgentSource, 'immutable publisher provenance must not be relabelled as the panel source')
  assert.equal(result.validationSourceCommit, panelValidationSource)
  assert.equal(result.reusedPublishedAgent, true)
  assert.equal(result.unchangedBuildInputs, formalAgentBuildInputs.length)
  assert.equal(fake.calls.filter(args => args[0] === 'fetch').length, options.missingObject ? 1 : 0)
}
for (const path of formalAgentBuildInputs) {
  assert.throws(() => verifyFormalAgentPublisherSource('v1.0.24', retainedAgentSource, panelValidationSource,
    formalAgentGit({ changedInput: path }).execute), /published Agent build input changed/)
}
for (const origin of ['https://untrusted.example/repo', 'https://github.com/masta-lee/mastaincus.git\nhttps://untrusted.example/repo']) {
  assert.throws(() => verifyFormalAgentPublisherSource('v1.0.24', retainedAgentSource, panelValidationSource,
    formalAgentGit({ origin }).execute), /exact maintained repository/)
}
assert.throws(() => verifyFormalAgentPublisherSource('v1.0.24', retainedAgentSource, panelValidationSource,
  formalAgentGit({ tagSource: 'b'.repeat(40) }).execute), /immutable Agent tag/)
assert.throws(() => verifyFormalAgentPublisherSource('v1.0.24', panelValidationSource, panelValidationSource,
  formalAgentGit({ tagSource: panelValidationSource }).execute), /retained Agent tag must not move/)
assert.throws(() => verifyFormalAgentPublisherSource('v1.0.27', retainedAgentSource, panelValidationSource,
  formalAgentGit().execute), /explicitly retained/)
assert.throws(() => verifyFormalAgentPublisherSource('v1.0.24', retainedAgentSource, panelValidationSource,
  formalAgentGit({ invalidHash: true }).execute))
assert.throws(() => verifyFormalAgentPublisherSource('v1.0.24', retainedAgentSource, panelValidationSource,
  formalAgentGit({ missingObject: true, failedFetch: true }).execute), /read failed/)
assert.equal(verifyFormalAgentPublisherSource('v1.0.27', panelValidationSource, panelValidationSource,
  formalAgentGit({ tagSource: panelValidationSource }).execute).reusedPublishedAgent, false)
const retainedAgent25Source = '34d55aee1485eb8506df378fa32c1f5d33b430d4'
for (const options of [{}, { annotated: true }, { missingObject: true }]) {
  const fake = formalAgentGit({ ...options, publisherSource: retainedAgent25Source })
  const proof = verifyFormalAgentPublisherSource('v1.0.25', retainedAgent25Source, panelValidationSource, fake.execute)
  assert.equal(proof.sourceCommit, retainedAgent25Source)
  assert.equal(proof.validationSourceCommit, panelValidationSource)
  assert.equal(proof.reusedPublishedAgent, true)
  assert.equal(proof.unchangedBuildInputs, formalAgentBuildInputs.length)
}
for (const path of formalAgentBuildInputs) assert.throws(() =>
  verifyFormalAgentPublisherSource('v1.0.25', retainedAgent25Source, panelValidationSource,
    formalAgentGit({ publisherSource: retainedAgent25Source, changedInput: path }).execute), /published Agent build input changed/)
assert.throws(() => verifyFormalAgentPublisherSource('v1.0.25', retainedAgent25Source, panelValidationSource,
  formalAgentGit({ tagSource: 'b'.repeat(40) }).execute), /immutable Agent tag/)
assert.throws(() => verifyFormalAgentPublisherSource('v1.0.25', panelValidationSource, panelValidationSource,
  formalAgentGit({ tagSource: panelValidationSource }).execute), /retained Agent tag must not move/)
const retainedAgent26Source = '36703efd2be965226f2045c159ff614a8a434880'
for (const options of [{}, { annotated: true }, { missingObject: true }]) {
  const fake=formalAgentGit({...options,publisherSource:retainedAgent26Source})
  const proof=verifyFormalAgentPublisherSource('v1.0.26',retainedAgent26Source,panelValidationSource,fake.execute)
  assert.equal(proof.sourceCommit,retainedAgent26Source);assert.equal(proof.validationSourceCommit,panelValidationSource)
  assert.equal(proof.reusedPublishedAgent,true);assert.equal(proof.unchangedBuildInputs,formalAgentBuildInputs.length)
}
for (const path of formalAgentBuildInputs) assert.throws(() =>
  verifyFormalAgentPublisherSource('v1.0.26',retainedAgent26Source,panelValidationSource,
    formalAgentGit({publisherSource:retainedAgent26Source,changedInput:path}).execute),/published Agent build input changed/)
assert.throws(()=>verifyFormalAgentPublisherSource('v1.0.26',retainedAgent26Source,panelValidationSource,
  formalAgentGit({tagSource:'b'.repeat(40)}).execute),/immutable Agent tag/)
assert.throws(()=>verifyFormalAgentPublisherSource('v1.0.26',panelValidationSource,panelValidationSource,
  formalAgentGit({tagSource:panelValidationSource}).execute),/retained Agent tag must not move/)
console.log('Formal Agent provenance passed: immutable tag, unchanged Go/compatibility inputs, truthful source and rejection controls')
const nativeAgentMatrix = workflow.slice(workflow.indexOf('  legacy-agent-upgrade:'), workflow.indexOf('  fresh-install:'))
const excludedEmptyLockVersions = [...nativeAgentMatrix.matchAll(/- baseline_version: (v1\.0\.\d+)\r?\n            scenario: empty-lock/g)].map(match => match[1])
assert.deepEqual(excludedEmptyLockVersions, ['v1.0.18', 'v1.0.19', 'v1.0.20', 'v1.0.21', 'v1.0.22', 'v1.0.23'])
assert.equal(9 * 2 * 3 - excludedEmptyLockVersions.length * 2, 42, 'retain every original Agent case and add Agent25 cases including empty-lock refusal')
const nativeAgent = read('scripts/smoke-legacy-agent-supervised-upgrade.py')
const nativeInputs = read('scripts/verify-legacy-agent-upgrade-input.mjs')
assert.ok(nativeAgent.includes("verified['oldVersion'] in ['v1.0.24','v1.0.25']") && nativeAgent.includes('EMPTY_LOCK_PROOF_UNSUPPORTED_VERSION') &&
  nativeAgent.includes('rejected-unverified-empty-lock') && nativeAgent.includes("assert not new_seen.is_set()"), 'Agent24/25 unknown empty-lock fixture proves refusal, original runtime and zero candidate launch')
assert.ok(nativeInputs.includes("'v1.0.17': 'f2e0f1837e774164d6ec031ab9709d109d87a127'") &&
  nativeInputs.includes("'v1.0.18': 'fbe4d68acccea5b2ab9494de313a47b2385345ea'") &&
  nativeInputs.includes("'v1.0.19': 'a34594709d38a5f7d24f10c462bd4ac2d3bd06ef'") &&
  nativeInputs.includes("'v1.0.20': '795c2be2452ee9fe83c1d1ad10c0990ecd428ebd'") &&
  nativeInputs.includes("'v1.0.21': '39b7d90e69bfecdae3c0ba04fed3a091e7505345'") &&
  nativeInputs.includes("'v1.0.22': '3e1f45f9644e0850b347bb7539e4791575304043'") &&
  nativeInputs.includes("'v1.0.23': '771fbbca85f76ebe1ad390aee1e419ad2f1a2ee4'") &&
  nativeInputs.includes("'v1.0.24': '272580cb85ee18bad8dec424eb56adf5322d6023'") &&
  nativeInputs.includes("'v1.0.25': '34d55aee1485eb8506df378fa32c1f5d33b430d4'") &&
  nativeInputs.includes('oldPublisher.sourceCommit, originalSources[oldPublisher.version]') &&
  nativeInputs.includes('verifyAgentPackage(oldBinary') && nativeInputs.includes('verifyAgentUpgradeSupervisor') &&
  nativeInputs.includes('preview.sourceCommit, sourceCommit'), 'old and candidate ELF must use retained publisher/source identity')
const bootstrapInput = { targetVersion: read('agent/VERSION').trim(), url: 'https://panel.example/api/agent/binary/verified',
  architecture: 'amd64', expectedCurrentSha256: '1'.repeat(64), targetSha256: '2'.repeat(64), targetSignature: 'A'.repeat(86) + '==', size: 1024 }
for (const currentVersion of ['v1.0.17', 'v1.0.18', 'v1.0.19', 'v1.0.20', 'v1.0.21', 'v1.0.22', 'v1.0.23', 'v1.0.24', 'v1.0.25']) {
  const payload = buildBootstrapPreparePayload({ ...bootstrapInput, currentVersion })
  assert.equal(payload.currentVersion, currentVersion)
  assert.equal(payload.expectedCurrentSha256, bootstrapInput.expectedCurrentSha256)
  assert.equal(payload.instruction.sha256, bootstrapInput.targetSha256)
  assert.equal(payload.instruction.signature, bootstrapInput.targetSignature)
  if (currentVersion !== 'v1.0.17') assert.throws(() => buildBootstrapPreparePayload({ ...bootstrapInput, currentVersion, emptyLockProof: {} }), /EMPTY_LOCK_PROOF_UNSUPPORTED_VERSION/)
}
for (const currentVersion of ['v1.0.16', 'v1.0.26', 'v1.0.22\n', '1.0.22']) {
  assert.throws(() => buildBootstrapPreparePayload({ ...bootstrapInput, currentVersion }), /BOOTSTRAP_REQUEST_INVALID/)
}
assert.throws(() => buildBootstrapPreparePayload({ ...bootstrapInput, currentVersion: 'v1.0.17', emptyLockProof: {} }), /EMPTY_LOCK_PROOF_INVALID/)
console.log('Agent bootstrap passed: nine exact supported releases, unknown version rejection and Agent17-only empty-lock migration')
assert.ok(nativeAgent.includes("phase = 'disposable-parent-preparation'") &&
  nativeAgent.includes('stat.S_ISDIR(before.st_mode) and before.st_uid == 0 and before.st_gid == 0') &&
  nativeAgent.includes('protected_mode = mode & ~0o022') && nativeAgent.includes('after.st_ino == before.st_ino'),
  'native fixture must prepare only root-owned real parents in the proven empty hosted VM, preserving their inode and strict installer checks')
assert.ok(read('scripts/smoke-legacy-online-upgrade.sh').includes('INCUDAL_DOWNLOAD_SYSTEM_IMAGES=later'),
  'the v1.8.15 original installer must use its normal supported image defer choice before the old nginx answer')
assert.ok(nativeAgent.includes("os.environ.get('RUNNER_ENVIRONMENT') == 'github-hosted'") &&
  nativeAgent.includes("assert process_identity() == old_identity") && nativeAgent.includes("result['authenticatedHealth']") &&
  nativeAgent.includes("args.case == 'bad-response-mac'") && nativeAgent.includes('os.geteuid() == 0') &&
  nativeAgent.includes("b'payincus/agent-response/v1\\n'"), 'native upgrade proof retains old process through supervisor-only, actual HMAC health and real systemd terminal gates')
const legacyJob = workflow.slice(workflow.indexOf('  legacy-upgrade:'), workflow.indexOf('  # ===== 首装与旧版升级验证成功后才发布 Release'))
const legacyMatrix = legacyJob.slice(0, legacyJob.indexOf('    permissions:'))
const upgradeCases = legacyMatrix.split(/^          - arch: /m).slice(1).map(block => ({
  arch: block.split('\n')[0].trim(),
  baseline: block.match(/^            baseline_version: (v1\.8\.(?:14|15|16|17|18|19|20|21|22|23|24|25|26|27))$/m)?.[1],
  scenario: block.match(/^            scenario: (clean|migrated-atomic|rollback)$/m)?.[1],
  installer: block.includes('            installer_source: current') ? 'current' : 'legacy'
}))
assert.equal(upgradeCases.length, 92, 'retain every original case and add current v27 workers and installation')
for (const baseline of ['v1.8.14', 'v1.8.15', 'v1.8.16', 'v1.8.17', 'v1.8.18', 'v1.8.19', 'v1.8.20', 'v1.8.21', 'v1.8.22', 'v1.8.23', 'v1.8.24', 'v1.8.25', 'v1.8.26', 'v1.8.27']) for (const arch of ['amd64', 'arm64']) {
  const actual = upgradeCases.filter(item => item.baseline === baseline && item.arch === arch).map(item => item.scenario + ':' + item.installer).sort()
  const expected = ['clean:legacy', 'migrated-atomic:legacy', 'rollback:legacy', ...(baseline === 'v1.8.14' ? ['clean:current', 'rollback:current'] : ['v1.8.26','v1.8.27'].includes(baseline) ? ['clean:current'] : [])].sort()
  assert.deepEqual(actual, expected, baseline + '/' + arch + ': original worker, committed migration and late rollback remain mandatory')
}
assert.ok(read('scripts/smoke-legacy-online-upgrade.sh').includes('stage=actual-installed-cli-update') &&
  read('scripts/smoke-legacy-online-upgrade.sh').includes('PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin') &&
  read('scripts/smoke-legacy-online-upgrade.sh').includes('smoke-current-cli-online-update.mjs') &&
  read('scripts/smoke-current-cli-online-update.mjs').includes("[app + '/scripts/apply-online-update.sh', baselineVersion]") &&
  read('scripts/smoke-current-cli-online-update.mjs').includes("task?.status, 'success'") &&
  read('scripts/smoke-current-cli-online-update.mjs').includes("original.get(path)"),
  'v18, v19, v20, v21, v22 and v23 baselines must exercise the installed candidate CLI against a real signed release with ordinary PATH and preserved identity')

const cliDrill = read('scripts/smoke-current-cli-online-update.mjs')
const originalPanelDrill = read('scripts/smoke-legacy-online-upgrade.sh')
for (const binding of ['incudal-v1.8.27-linux-amd64.tar.gz:09f39446bce62a5f94ef42091d934e63d60da37368b5dc4ca8a92262af87ca81',
  'incudal-v1.8.27-linux-arm64.tar.gz:dcdfb77ca71b2ae466c1e6a70a17e1c8acfe499d3e5428e871ce8d79c539feaa',
  'incudal-v1.8.27-linux-*.tar.gz) test -s "$old.sig"', '$UPGRADE_DRILL_BASELINE_VERSION == v1.8.27']) {
  assert.ok(originalPanelDrill.includes(binding), 'v27 original baseline keeps exact published digest, signature and actual installed CLI: '+binding)
}
const cliSourcesDeclaration = cliDrill.match(/^const originalCliSources = Object\.freeze\(\{[\s\S]*?^\}\)/m)?.[0]
assert.ok(cliSourcesDeclaration && cliDrill.includes('Object.hasOwn(originalCliSources, baselineVersion)') &&
  cliDrill.includes('[baselineSource.slice(0, 12), baselineSource].includes(published.gitCommit)'), 'actual CLI targets must retain exact published versions and source commits')
assert.deepEqual(JSON.parse(JSON.stringify(runInNewContext(cliSourcesDeclaration + '\noriginalCliSources', {}, { timeout: 1000 }))), {
  'v1.8.18': '39b7d90e69bfecdae3c0ba04fed3a091e7505345',
  'v1.8.19': '3e1f45f9644e0850b347bb7539e4791575304043',
  'v1.8.20': '771fbbca85f76ebe1ad390aee1e419ad2f1a2ee4',
  'v1.8.21': '272580cb85ee18bad8dec424eb56adf5322d6023',
  'v1.8.22': '81d8b275d87796224ebbd33c4c9a249ce9e53d49',
  'v1.8.23': '3e2d714108b669428d46250abe4b4714466e0de6',
  'v1.8.24': '34d55aee1485eb8506df378fa32c1f5d33b430d4',
  'v1.8.25': '254f5d8c950c9f6cf13313d53c7025aa23c3afdc',
  'v1.8.26': 'c8e15ecae3c77fe206f444621542b9548b68dc44',
  'v1.8.27': '36703efd2be965226f2045c159ff614a8a434880'
})
// Execute the actual origins fixture in a private directory. A runner token is
// opaque HTTP Bearer data, including long JWT/base64 forms; never truncate it
// or turn header/config delimiters into writable dotenv records.
const originsSource = read('scripts/smoke-legacy-online-upgrade.sh').replace(/\r\n/g, '\n')
const originsMarker = "python3 - <<'PY'\nfrom pathlib import Path\nimport os\nimport re\np=Path('/opt/incudal/.env')"
const originsStart = originsSource.indexOf(originsMarker)
assert.ok(originsStart >= 0 && originsSource.indexOf(originsMarker, originsStart + 1) === -1)
const originsEnd = originsSource.indexOf('\nPY\nsystemctl daemon-reload', originsStart)
assert.ok(originsEnd > originsStart)
const originsBody = originsSource.slice(originsStart + "python3 - <<'PY'\n".length, originsEnd)
const runnerFixtureParent = realpathSync(tmpdir())
const runnerFixture = mkdtempSync(resolve(runnerFixtureParent, 'incudal-runner-token-'))
const parseRunnerEnv = createRequire(resolve(root, 'server/package.json'))('dotenv').parse
try {
  const envPath = resolve(runnerFixture, '.env')
  const originalEnv = 'SYSTEM_UPDATE_RELEASE_TOKEN=\nINCUDAL_AGENT_RELEASE_TOKEN=retained-fixture\nJWT_SECRET=retained-identity\n'
  const body = originsBody.replaceAll('/opt/incudal', runnerFixture.split(sep).join('/'))
  assert.notEqual(body, originsBody)
  for (const [valid, token] of [
    [true, 'ghs_' + 'a'.repeat(40)], [true, 'github_pat_' + 'b'.repeat(100)],
    [true, 'v1.' + 'a'.repeat(300) + '.' + 'b'.repeat(200)], [true, 'header.payload.signature'],
    [true, 'opaque+base64/with_~padding=='],
    [false, ''], [false, 'invalid space'], [false, 'invalid\nrecord'],
    [false, 'invalid\r\nheader'], [false, '"invalid-quote"'], [false, 'invalid`execution'],
    [false, 'invalid${substitution}']
  ]) {
    writeFileSync(envPath, originalEnv)
    const result = spawnSync(process.platform === 'win32' ? 'python' : 'python3', ['-I', '-'], {
      input: body, encoding: 'utf8', windowsHide: true,
      env: { ...process.env, INCUDAL_AGENT_RELEASE_TOKEN: token }, timeout: 10000
    })
    assert.equal(result.error, undefined)
    if (valid) {
      assert.equal(result.status, 0, 'the actual origins fixture must preserve a valid opaque runner credential')
      const actual = parseRunnerEnv(readFileSync(envPath))
      assert.equal(actual.SYSTEM_UPDATE_RELEASE_TOKEN, token)
      assert.equal(actual.INCUDAL_AGENT_RELEASE_TOKEN, 'retained-fixture')
      assert.equal(actual.JWT_SECRET, 'retained-identity')
    } else {
      assert.notEqual(result.status, 0, 'invalid header/config data must fail before writing the fixture')
      assert.equal(readFileSync(envPath, 'utf8'), originalEnv)
    }
  }
  console.log('PASS actual origins fixture: opaque short/long/JWT/base64 credentials preserved; missing/header/config injection rejected before writing')
} finally {
  const actual = realpathSync(runnerFixture)
  assert.equal(actual, runnerFixture)
  assert.equal(resolve(actual, '..'), runnerFixtureParent)
  assert.ok(basename(actual).startsWith('incudal-runner-token-'))
  rmSync(actual, { recursive: true, force: true })
}
const cliTrace = cliDrill.match(/const releaseTrace = `([\s\S]*?)`\r?\nconst tracedNodeOptions/)?.[1]
assert.ok(cliTrace, 'actual CLI transport diagnostics must remain independently verifiable')
for (const failure of [null, Object.assign(new Error('DO_NOT_EMIT_MESSAGE'), { code: 'ECONNRESET' }),
  Object.assign(new Error('DO_NOT_EMIT_MESSAGE'), { code: 'DO_NOT_EMIT_CODE' })]) {
  const calls = [], messages = []
  const response = Object.freeze({ status: 403, body: 'DO_NOT_EMIT_BODY' })
  const signal = new AbortController().signal
  const options = Object.freeze({ headers: Object.freeze({ authorization: 'DO_NOT_EMIT_TOKEN' }), signal })
  const input = 'https://api.github.com/repos/masta-lee/mastaincus/releases/tags/v1.8.18'
  const scope = { URL, console: { error: message => messages.push(message) }, fetch: async (...args) => {
    calls.push(args); if (failure) throw failure; return response
  } }
  runInNewContext(cliTrace, scope, { timeout: 1000 })
  if (failure) await assert.rejects(scope.fetch(input, options), error => error === failure)
  else assert.equal(await scope.fetch(input, options), response)
  assert.equal(calls.length, 1); assert.equal(calls[0][0], input); assert.equal(calls[0][1], options)
  assert.equal(calls[0][1].signal, signal)
  assert.equal(messages.length, 1)
  assert.ok(!messages[0].includes('DO_NOT_EMIT') && !messages[0].includes(input), 'trace cannot disclose bodies, credentials, URLs or arbitrary exception text')
  const diagnostic = JSON.parse(messages[0].slice('CLI_RELEASE_TRANSPORT '.length))
  assert.deepEqual(diagnostic, failure ? { route: 'release-metadata', errorCode: failure.code === 'ECONNRESET' ? 'ECONNRESET' : 'transport-error' } :
    { route: 'release-metadata', status: 403 })
}
const cliAppResolver = cliDrill.match(/^async function installedAppDir\([\s\S]*?^\}/m)?.[0]
assert.ok(cliAppResolver)
for (const scenario of ['atomic', 'flat', 'denied', 'loop', 'outside', 'flat-link']) {
  const calls = []
  const refusal = Object.assign(new Error('controlled path refusal'), { code: scenario === 'denied' ? 'EACCES' : 'ELOOP' })
  const resolver = runInNewContext('(' + cliAppResolver + ')', { assert, realpath: async path => {
    calls.push(path)
    if (path === '/opt/incudal/current') {
      if (scenario === 'denied' || scenario === 'loop') throw refusal
      if (scenario === 'atomic') return '/opt/incudal/releases/original'
      if (scenario === 'outside') return '/outside/original'
      throw Object.assign(new Error('controlled missing atomic alias'), { code: 'ENOENT' })
    }
    assert.equal(path, '/opt/incudal')
    return scenario === 'flat-link' ? '/outside/original' : path
  } }, { timeout: 1000 })
  if (scenario === 'atomic' || scenario === 'flat') assert.equal(await resolver(), scenario === 'atomic' ? '/opt/incudal/releases/original' : '/opt/incudal')
  else await assert.rejects(resolver())
  assert.deepEqual(calls, ['flat', 'flat-link'].includes(scenario) ? ['/opt/incudal/current', '/opt/incudal'] : ['/opt/incudal/current'])
}
assert.ok(read('scripts/smoke-legacy-online-upgrade.sh').includes('( $scenario == clean || $scenario == migrated-atomic )') &&
  cliDrill.includes("['clean', 'migrated-atomic']") && cliDrill.includes("readFile((await installedAppDir()) + '/version.json'"),
  'the actual installed CLI must run on both original layouts and verify the running release metadata without widening path trust')

// Execute the actual workflow shell with local subprocess controls. Neither gh
// nor sleep reaches the network, while checksum verification uses real coreutils.
const legacyDownloadStep = workflow.match(/      - name: 下载并校验原发行基线包[\s\S]*?        run: \|\r?\n([\s\S]*?)      - name: 原worker升级至新包/)?.[1]
assert.ok(legacyDownloadStep, 'the original release download step must remain independently executable')
const legacyDownloadShell = legacyDownloadStep.split(/\r?\n/).map(line => line.replace(/^          /, '')).join('\n')
const bashExecutable = process.platform === 'win32'
  ? [resolve(process.env.ProgramFiles || 'C:/Program Files', 'Git/bin/bash.exe'),
      resolve(process.env.ProgramFiles || 'C:/Program Files', 'Git/usr/bin/bash.exe')].find(existsSync)
  : '/usr/bin/bash'
assert.ok(bashExecutable && existsSync(bashExecutable), 'download subprocess controls require the existing native Bash toolchain')
const legacyShellPath = value => value.replaceAll('\\', '/').replace(/^([A-Za-z]):/, (_, drive) => '/' + drive.toLowerCase())
const mockGh = String.raw`#!/usr/bin/env bash
set -euo pipefail
if [[ "$#" -eq 1 && "$1" == --legacy-fixture-probe ]]; then exit 0; fi
expected_args=11
[[ "$CI_LEGACY_FIXTURE_VERSION" == v1.8.14 ]] || expected_args=13
[[ "$#" -eq "$expected_args" && "$1" == release && "$2" == download && "$3" == "$CI_LEGACY_FIXTURE_VERSION" ]]
[[ "$4" == --repo && "$5" == masta-lee/mastaincus && "$6" == --pattern && "$7" == "$CI_LEGACY_FIXTURE_ARCHIVE" ]]
[[ "$8" == --pattern && "$9" == "$CI_LEGACY_FIXTURE_ARCHIVE.sha256" ]]
shift 9
if [[ "$CI_LEGACY_FIXTURE_VERSION" != v1.8.14 ]]; then
  [[ "$1" == --pattern && "$2" == "$CI_LEGACY_FIXTURE_ARCHIVE.sig" ]]
  shift 2
fi
[[ "$1" == --dir ]]
download_dir="$2"
[[ "$download_dir" == "$RUNNER_TEMP"/incudal-legacy-download.*/attempt-* ]]
count=0
if [[ -f "$CI_LEGACY_FIXTURE_ROOT/calls" ]]; then read -r count < "$CI_LEGACY_FIXTURE_ROOT/calls"; fi
count=$((count + 1))
printf '%s\n' "$count" > "$CI_LEGACY_FIXTURE_ROOT/calls"
printf '%s\n' "$download_dir" >> "$CI_LEGACY_FIXTURE_ROOT/directories"
if [[ "$CI_LEGACY_FIXTURE_MODE" == continuous || ( "$CI_LEGACY_FIXTURE_MODE" == transient && "$count" -eq 1 ) ]]; then
  printf 'partial download\n' > "$download_dir/$CI_LEGACY_FIXTURE_ARCHIVE"
  printf 'release not found\n' >&2
  exit 1
fi
printf 'retained-original-%s-%s\n' "$CI_LEGACY_FIXTURE_VERSION" "$CI_LEGACY_FIXTURE_ARCH" > "$download_dir/$CI_LEGACY_FIXTURE_ARCHIVE"
(cd "$download_dir" && sha256sum --binary "$CI_LEGACY_FIXTURE_ARCHIVE" > "$CI_LEGACY_FIXTURE_ARCHIVE.sha256")
if [[ "$CI_LEGACY_FIXTURE_VERSION" != v1.8.14 && "$CI_LEGACY_FIXTURE_MODE" != missing-signature ]]; then
  printf 'controlled-signature-input\n' > "$download_dir/$CI_LEGACY_FIXTURE_ARCHIVE.sig"
fi
if [[ "$CI_LEGACY_FIXTURE_MODE" == bad-checksum ]]; then
  printf 'corrupted bytes\n' >> "$download_dir/$CI_LEGACY_FIXTURE_ARCHIVE"
fi
`
const mockSleep = String.raw`#!/usr/bin/env bash
set -euo pipefail
[[ "$#" -eq 1 && ( "$1" == 2 || "$1" == 4 ) ]]
printf '%s\n' "$1" >> "$CI_LEGACY_FIXTURE_ROOT/waits"
`
const checksumControl = String.raw`#!/usr/bin/env bash
set -euo pipefail
if [[ "$1" == --check ]]; then printf 'check\n' >> "$CI_LEGACY_FIXTURE_ROOT/checks"; fi
exec /usr/bin/sha256sum "$@"
`
for (const baselineVersion of ['v1.8.14', 'v1.8.15', 'v1.8.16', 'v1.8.17', 'v1.8.18', 'v1.8.19', 'v1.8.20', 'v1.8.21', 'v1.8.22', 'v1.8.23', 'v1.8.24']) for (const arch of ['amd64', 'arm64']) for (const mode of ['transient', 'continuous', 'bad-checksum', ...(baselineVersion !== 'v1.8.14' ? ['missing-signature'] : [])]) {
  const fixtureParent = realpathSync(tmpdir())
  const fixtureRoot = mkdtempSync(resolve(fixtureParent, 'mastaincus-legacy-download-control-'))
  const fixtureIdentity = realpathSync(fixtureRoot)
  assert.ok(fixtureIdentity.startsWith(fixtureParent + sep) && basename(fixtureIdentity).startsWith('mastaincus-legacy-download-control-'))
  try {
    const bin = resolve(fixtureRoot, 'bin'), runnerTemp = resolve(fixtureRoot, 'runner-temp')
    mkdirSync(bin); mkdirSync(runnerTemp)
    mkdirSync(resolve(runnerTemp, 'kept'))
    writeFileSync(resolve(runnerTemp, 'kept/sentinel'), 'unrelated temporary data')
    for (const [name, content] of [['gh', mockGh], ['sleep', mockSleep], ['sha256sum', checksumControl]]) {
      writeFileSync(resolve(bin, name), content, { mode: 0o755 })
    }
    const archive = 'incudal-' + baselineVersion + '-linux-' + arch + '.tar.gz'
    const fixtureEnv = { ...process.env, GITHUB_REPOSITORY: repository,
      RUNNER_TEMP: legacyShellPath(runnerTemp), CI_LEGACY_FIXTURE_BIN: legacyShellPath(bin),
      CI_LEGACY_FIXTURE_ROOT: legacyShellPath(fixtureRoot), CI_LEGACY_FIXTURE_ARCHIVE: archive,
      CI_LEGACY_FIXTURE_VERSION: baselineVersion, CI_LEGACY_FIXTURE_ARCH: arch, CI_LEGACY_FIXTURE_MODE: mode }
    for (const key of ['GH_TOKEN', 'GITHUB_TOKEN', 'GH_ENTERPRISE_TOKEN', 'GITHUB_ENTERPRISE_TOKEN']) delete fixtureEnv[key]
    const script = 'export PATH="$CI_LEGACY_FIXTURE_BIN:$PATH"\ngh --legacy-fixture-probe\n' +
      legacyDownloadShell.replaceAll('${{ matrix.arch }}', arch).replaceAll('${{ matrix.baseline_version }}', baselineVersion)
    const result = spawnSync(bashExecutable, ['--noprofile', '--norc', '-e', '-c', script],
      { cwd: fixtureRoot, env: fixtureEnv, encoding: 'utf8', timeout: 30_000 })
    assert.equal(result.error, undefined, arch + '/' + mode + ' must complete its actual subprocess')
    assert.ok(existsSync(resolve(fixtureRoot, 'calls')), arch + '/' + mode + ' must reach the controlled gh: ' + result.stderr + result.stdout)
    const readLines = name => existsSync(resolve(fixtureRoot, name))
      ? readFileSync(resolve(fixtureRoot, name), 'utf8').trim().split(/\r?\n/) : []
    const calls = Number(readFileSync(resolve(fixtureRoot, 'calls'), 'utf8').trim())
    assert.equal(calls, mode === 'transient' ? 2 : mode === 'continuous' ? 3 : 1, arch + '/' + mode + ' must retain its finite download bound')
    assert.deepEqual(readLines('waits'), mode === 'transient' ? ['2'] : mode === 'continuous' ? ['2', '4'] : [])
    assert.equal(new Set(readLines('directories')).size, calls, 'every retry must use a new private directory')
    assert.equal(readLines('checks').length, mode === 'continuous' ? 0 : 1, 'only a successful download reaches one real checksum check')
    const oldArtifact = resolve(fixtureRoot, 'old-artifact')
    if (mode === 'transient') {
      assert.equal(result.status, 0, result.stderr)
      const expected = 'retained-original-' + baselineVersion + '-' + arch + '\n'
      assert.equal(readFileSync(resolve(oldArtifact, archive), 'utf8'), expected, 'partial download bytes must not escape into the upgrade input')
      assert.equal(readFileSync(resolve(oldArtifact, archive + '.sha256'), 'utf8'),
        createHash('sha256').update(expected).digest('hex') + ' *' + archive + '\n')
      assert.deepEqual(readdirSync(oldArtifact).sort(), [archive, archive + '.sha256', ...(baselineVersion !== 'v1.8.14' ? [archive + '.sig'] : [])].sort(), 'only complete original archive, checksum and required original signature may reach the worker')
      if (baselineVersion !== 'v1.8.14') assert.equal(readFileSync(resolve(oldArtifact, archive + '.sig'), 'utf8'), 'controlled-signature-input\n')
    } else {
      assert.notEqual(result.status, 0, 'exhaustion and bad checksums must fail the actual workflow')
      assert.equal(existsSync(oldArtifact), false, 'failed input must never be handed to the original worker')
      if (mode === 'bad-checksum') assert.match(result.stdout, /FAILED/, 'the real checksum tool must reject corrupted bytes')
    }
    assert.equal(readFileSync(resolve(runnerTemp, 'kept/sentinel'), 'utf8'), 'unrelated temporary data')
    assert.deepEqual(readdirSync(runnerTemp), ['kept'], 'download cleanup must preserve unrelated temporary paths')
  } finally {
    assert.equal(realpathSync(fixtureRoot), fixtureIdentity, 'fixture cleanup must retain its exact temporary root')
    assert.ok(lstatSync(fixtureRoot).isDirectory() && !lstatSync(fixtureRoot).isSymbolicLink())
    rmSync(fixtureRoot, { recursive: true, force: false })
  }
}
console.log('Original release download subprocess controls passed: both architectures, finite retry, real checksum refusal and private cleanup')

const installer = read('scripts/install-panel.sh')
const currentHelper = readFileSync(resolve(root, 'deploy/incudal-online-task.sh.example'))
const preBatchHelper = readFileSync(resolve(root, 'scripts/fixtures/recovery-pre-batch-root-helper.sh'))
const preBatchHelperSha = '5ab311eb30e4eff76c6f1fd96939f73bc7315fce9b695a5c10c517d7be4dcf23'
assert.equal(createHash('sha256').update(preBatchHelper).digest('hex'), preBatchHelperSha, 'retain every original pre-batch helper byte')
const previousHelper = Buffer.from(preBatchHelper.toString('utf8')
  .replace(/^verify_shared_env_alias\(\) \{\n[\s\S]*?^\}\n\n/m, '')
  .replace('    [[ "$target" == "$app_dir/"* ]] || verify_shared_env_alias "$link" "$target" "$app_dir" ||\n      fail "release symlink escapes the sealed tree"',
    '    [[ "$target" == "$app_dir/"* ]] || fail "release symlink escapes the sealed tree"'))
const previousHelperSha = '2c2407c17f6997c01e3997fbb040fb302c66a3854346746b08891e9822f1e820'
assert.equal(createHash('sha256').update(previousHelper).digest('hex'), previousHelperSha,
  'retained preceding helper must reconstruct the complete original bytes')
const pinnedHelpers = installer.match(/PINNED_STARTUP_HELPERS = frozenset\(\{([\s\S]*?)\}\)/)?.[1]
assert.ok(pinnedHelpers, 'startup normalization must retain independent complete helper content pins')
assert.deepEqual([...pinnedHelpers.matchAll(/'([a-f0-9]{64})'/g)].map(match => match[1]).sort(), [
  createHash('sha256').update(currentHelper).digest('hex'),
  preBatchHelperSha,
  previousHelperSha,
  '15fd9cac0a7af20a2a8499b10637c7d3696c99ef1abe81eacce728134011219a'
].sort(), 'startup pins must retain the exact current, pre-batch, preceding and original helper identities')
assert.ok(installer.includes('if source.sha not in PINNED_STARTUP_HELPERS:') &&
  installer.includes('if source.sha != source_digest(manifest.raw): refuse()') &&
  installer.includes('if not retained_secure and installed.raw not in (source.raw, converted): refuse()') &&
  installer.includes('if runtime() != (app, current): refuse()') &&
  rootHelper.includes('  verify_manifest\n  verify_git_control\n'),
  'known exact helpers may normalize during the pre-seal startup transition; unknown helpers, installed bytes, identity and actual root task seals remain guarded')
assert.ok(installer.includes("CURRENT_SECURE_HELPER = '" + createHash('sha256').update(readFileSync(resolve(root, 'deploy/incudal-online-task.sh.example'))).digest('hex') + "'") &&
  installer.includes("PREVIOUS_SECURE_HELPER = '" + previousHelperSha + "'") &&
  installer.includes("PRE_BATCH_SECURE_HELPER = '" + preBatchHelperSha + "'") &&
  installer.includes('SECURE_HELPERS = frozenset({CURRENT_SECURE_HELPER, PRE_BATCH_SECURE_HELPER, PREVIOUS_SECURE_HELPER})') &&
  installer.includes('source.sha == LEGACY_HELPER and installed.sha in SECURE_HELPERS') &&
  installer.includes("secure = hold(HELPERS + '/database-secure-task'") &&
  installer.includes('secure.sha != installed.sha or secure.raw != installed.raw'),
  'a retained security launcher after legacy rollback must require an exact current or preceding pin, exact legacy source and protected matching secure copy')
assert.ok(installer.includes("RECOVERY_A241_HELPER = '9a12a1a9b680ba2b86d6d232f24962aae1dea7bee6c3a93af6f4292f3007e77c'") &&
  installer.includes('retained_secure = retained_secure or (source.sha == RECOVERY_A241_HELPER and installed.sha in (CURRENT_SECURE_HELPER, PRE_BATCH_SECURE_HELPER))') &&
  installer.includes('SECURE_HELPER_ORDER[installed.sha] > SECURE_HELPER_ORDER[source.sha]') &&
  !pinnedHelpers.includes('9a12a1a9b680ba2b86d6d232f24962aae1dea7bee6c3a93af6f4292f3007e77c') &&
  installer.indexOf('if source.sha != source_digest(manifest.raw): refuse()') < installer.indexOf('source.sha == RECOVERY_A241_HELPER'),
  'the frozen recovery helper may retain only the exact current secure copy after authenticating its original seal; it never receives a pre-seal exemption')
const originalRecoveryHelper = readFileSync(resolve(root,'scripts/fixtures/recovery-a241-root-helper.sh'))
assert.equal(originalRecoveryHelper.length,16323)
assert.equal(createHash('sha256').update(originalRecoveryHelper).digest('hex'),
  '9a12a1a9b680ba2b86d6d232f24962aae1dea7bee6c3a93af6f4292f3007e77c',
  'the recovery fixture must preserve every byte of the original a241 helper')
assert.ok(read('scripts/test-repository-startup-normalizer.py').includes("REPO / 'scripts/fixtures/recovery-a241-root-helper.sh'"),
  'native CI must always exercise frozen recovery helper retention and its refusal cases')
assert.ok(installer.includes('VERIFIED_LEGACY_DATABASE_PACKAGE=""') &&
  installer.includes('RELEASE_VERIFIED_THIS_RUN=false\n    VERIFIED_LEGACY_DATABASE_PACKAGE=""') &&
  installer.includes('database_migration_mode()') &&
  installer.includes('/usr/sbin/runuser -u "$RUN_USER" -- /usr/bin/env -i "PATH=$INSTALLER_SYSTEM_PATH" "ENV_FILE=$ENV_FILE" "HOME=$INSTALL_DIR" pnpm exec prisma migrate deploy') &&
  installer.includes('ExecStartPre=/usr/bin/env -i PATH=${INSTALLER_SYSTEM_PATH} HOME=${INSTALL_DIR} ENV_FILE=${ENV_FILE} /usr/bin/bash --noprofile --norc -c'),
  'only independently verified retained legacy archives may use their original unprivileged ORM during installation and the first startup, with fixed clean environment')
assert.ok(installer.includes("git_query(['config', '--local', '--get-regexp', dangerous]") &&
  installer.includes("git_query(['config', '--get-regexp', global_dangerous]") &&
  installer.includes("git_query(['remote', 'get-url', 'origin']) != raw") &&
  rootHelper.includes("config --local --get-regexp"),
  'metadata-only normalization must tolerate protected global LFS filters while rejecting repository execution settings, global includes/core settings and URL rewriting; root task execution keeps its own gate')
const backupInstaller = read('scripts/install-platform-backup.sh')
const legacyDrill = read('scripts/smoke-legacy-online-upgrade.sh')
const legacyStagingShell = legacyDrill.match(/^cp "\$old" "\$old\.sha256" \/tmp\/incudal\/\r?\ncase "\$\(basename "\$old"\)" in\r?\n[\s\S]*?^esac$/m)?.[0]
assert.ok(legacyStagingShell, 'the original archive/signature handoff must remain independently executable')
for (const version of ['v1.8.14', 'v1.8.15', 'v1.8.16', 'v1.8.17', 'v1.8.18', 'v1.8.19', 'v1.8.20', 'v1.8.21', 'v1.8.22', 'v1.8.23', 'v1.8.24']) for (const arch of ['amd64', 'arm64']) for (const missingSignature of [false, true]) {
  const parent = realpathSync(tmpdir()), fixture = mkdtempSync(resolve(parent, 'mastaincus-legacy-staging-'))
  const identity = realpathSync(fixture)
  assert.ok(identity.startsWith(parent + sep) && basename(identity).startsWith('mastaincus-legacy-staging-'))
  try {
    const archive = 'incudal-' + version + '-linux-' + arch + '.tar.gz'
    const old = resolve(fixture, archive), stage = resolve(fixture, 'stage')
    mkdirSync(stage)
    writeFileSync(old, 'controlled original archive\n')
    writeFileSync(old + '.sha256', 'controlled original checksum\n')
    if (!missingSignature) writeFileSync(old + '.sig', 'controlled original signature\n')
    // Only the destination changes; execute the actual handoff with real cp,
    // basename and test. Signature verification remains in the old installer.
    const script = 'set -euo pipefail\nold="$CI_LEGACY_STAGING_OLD"\n' +
      legacyStagingShell.replaceAll('/tmp/incudal/', '"$CI_LEGACY_STAGING_DEST/"')
    const result = spawnSync(bashExecutable, ['--noprofile', '--norc', '-c', script], {
      cwd: fixture, env: { ...process.env, CI_LEGACY_STAGING_OLD: legacyShellPath(old),
        CI_LEGACY_STAGING_DEST: legacyShellPath(stage) }, encoding: 'utf8', timeout: 10_000
    })
    assert.equal(result.error, undefined)
    if (missingSignature && version !== 'v1.8.14') {
      assert.notEqual(result.status, 0, version + '/' + arch + ': missing original signature must reject handoff')
      assert.equal(existsSync(resolve(stage, archive + '.sig')), false)
    } else {
      assert.equal(result.status, 0, result.stderr)
      assert.equal(readFileSync(resolve(stage, archive), 'utf8'), 'controlled original archive\n')
      assert.equal(readFileSync(resolve(stage, archive + '.sha256'), 'utf8'), 'controlled original checksum\n')
      if (version !== 'v1.8.14') assert.equal(readFileSync(resolve(stage, archive + '.sig'), 'utf8'), 'controlled original signature\n')
    }
  } finally {
    assert.equal(realpathSync(fixture), identity)
    assert.ok(lstatSync(fixture).isDirectory() && !lstatSync(fixture).isSymbolicLink())
    rmSync(fixture, { recursive: true, force: false })
  }
}
console.log('Original release staging passed: both architectures, all ten baselines, unchanged signatures and missing-signature rejection')
for (const [name, digest] of [
  ['incudal-v1.8.14-linux-amd64.tar.gz', '9cfd05408aa6ddd0ec0d7872099c2a0b550d96bce2beb2a063f220f55dd85ee4'],
  ['incudal-v1.8.14-linux-arm64.tar.gz', '03bfb27d636d628048761a44e3bdca8f5d55b1f33183e2466465dfdd98657eaf'],
  ['incudal-v1.8.15-linux-amd64.tar.gz', '1696199293c2281840fd1739d78ddf3aef73a71e48613b4f515ac967aa84f4e4'],
  ['incudal-v1.8.15-linux-arm64.tar.gz', '6e78bc023e5d40e862d125d4e6107e12573a7ac8cdad1201fd6f835739f34f41'],
  ['incudal-v1.8.16-linux-amd64.tar.gz', 'e1a007ded99d78d89bc6d9fa080a7a9b1bcd94b33513ab59cf163644f6a2ad84'],
  ['incudal-v1.8.16-linux-arm64.tar.gz', '37d1680b0a01b3c1fb44d672d5daaa1200ddf73cc3c97fc4045a9e7336d2699f'],
  ['incudal-v1.8.17-linux-amd64.tar.gz', '2e3107aa07827d824623b50ac70cf5242f64252cf5702ccea7721a32db93ef43'],
  ['incudal-v1.8.17-linux-arm64.tar.gz', 'a0d3c4f271665d9b087189a3228de563052caa76f0f5721532e498ec76d9c959'],
  ['incudal-v1.8.18-linux-amd64.tar.gz', '19275b5ea1df0bfe4dbaa0cfec4f6a517e5b28aa2e725141a88e20b1830f71f1'],
  ['incudal-v1.8.18-linux-arm64.tar.gz', '3731d9310eae9f242975f4df8d6cca1ceed9e8c08200ecaa6dc148902d583ae9'],
  ['incudal-v1.8.19-linux-amd64.tar.gz', 'bcd9f96649bb3f71bbe58925d243a86a9b3c0713a5af412bf9c699db5201acf4'],
  ['incudal-v1.8.19-linux-arm64.tar.gz', '9b0265d31718f6ce522c48f818e02e765b39d54ac0bf9eb107854bdef202ab4d'],
  ['incudal-v1.8.20-linux-amd64.tar.gz', '1ee11bc284c36e722efa955e3293af939c0477daf2f9965dc60746071fe70702'],
  ['incudal-v1.8.20-linux-arm64.tar.gz', '33da3e1c09fa428470c66b33a1c175960d0e9cfe23980a0c61efc2a935cbb6ef'],
  ['incudal-v1.8.21-linux-amd64.tar.gz', '7936e1f2bc7c486a922b9d24d174663220f7fd14e7d99787eea3a5b6d94388b0'],
  ['incudal-v1.8.21-linux-arm64.tar.gz', '9c6ec2a4fd6a5f62752af05e123a643cd5bd4a48458f1084ffb9112f8be5ded1'],
  ['incudal-v1.8.22-linux-amd64.tar.gz', 'bec5571d2b594b37038aae8ea932b5c504dd74c1938bba7f5897049cb3267b6b'],
  ['incudal-v1.8.22-linux-arm64.tar.gz', 'a222059f7ab407c8f7541b64e559ded95d5f8306fbc9bbf37211d16f3817d952'],
  ['incudal-v1.8.23-linux-amd64.tar.gz', '274d7cb51157e3da96e37153ef5e54023d9f26c383aa8c637561098e3fb15a42'],
  ['incudal-v1.8.23-linux-arm64.tar.gz', '3ad1c7fae3107baeabcd24ea9733e3cb9251d5a8028eeae2feb104ae0ae00074'],
  ['incudal-v1.8.24-linux-amd64.tar.gz', 'f52c47643dd5cf8abb6e451b878144506034df8a129f0b6671d5953b55ceb52b'],
  ['incudal-v1.8.24-linux-arm64.tar.gz', 'a6164061b2673758cf5359f522c50229d18f2bca26530c7fcf86eab157d3ccaa']
]) assert.ok(legacyDrill.includes(name + ':' + digest), 'retain independent original signed upgrade archive identity: ' + name)
assert.ok(legacyDrill.includes('test -s "$old.sig"; cp "$old.sig" /tmp/incudal/') &&
  legacyDownloadShell.includes('legacy_patterns+=(--pattern "$legacy_archive.sig")') &&
  legacyDownloadShell.includes('test -s "$legacy_attempt_dir/$legacy_archive.sig"'),
  'the original signed v1.8.15/v1.8.16 installers must receive their unmodified independent signature, with missing signatures rejected before handoff')
const originalNormalizerCases = read('scripts/test-repository-startup-normalizer.py')
assert.ok(originalNormalizerCases.includes("identity == (20681, 'c2a63020a260a24eeae8a1cd583c422a4918e3cd2365e62df8dd339989ed9ea4')") &&
  originalNormalizerCases.includes("original == CURRENT") && originalNormalizerCases.includes("original-v15-current-older-launcher-refused") &&
  originalNormalizerCases.includes("(15127, HISTORICAL_HELPER)"), 'original archive tests must retain historical identities and add exact v15 current cases without relaxing the production normalizer')
assert.ok(legacyDrill.includes('stage=original-installed-backend') && legacyDrill.includes('stage=original-archive-normalizer-controls') &&
  legacyDrill.includes('stage=original-database-ownership-controls'), 'pre-upgrade failures must identify the exact original preparation check')
const legacyWorkerDrill = read('scripts/smoke-legacy-online-upgrade.mjs')
assert.ok(installer.includes('ExecStartPost=+/usr/bin/env -i PATH=/usr/sbin:/usr/bin:/sbin:/bin LC_ALL=C /usr/bin/bash /usr/local/libexec/incudal/incudal-repository-source-startup') &&
  backupInstaller.includes('/usr/bin/env -i PATH=/usr/sbin:/usr/bin:/sbin:/bin LC_ALL=C HOME=/var/cache/incudal-ota /usr/bin/bash "$repository_installer" --install-repository-startup-guard'),
  'new installations and original-worker updates must keep repository correction across old startup hooks')
for (const path of ['deploy/incudal-online-update@.service.example', 'deploy/incudal-online-rollback@.service.example']) {
  assert.ok(/^After=.*\bincudal-backend\.service$/m.test(read(path)), `${path} must wait for the backend startup helper before admitting an update`)
}
assert.ok(legacyDrill.includes('stage=current-installer-restart') &&
  legacyWorkerDrill.includes('await verifyRootLauncherGitGate()') &&
  legacyWorkerDrill.includes("helper.toString('utf8').match(/^verify_git_control"),
  'legacy regression must exercise a real normal restart and the exact shipped root launcher Git gate')
assert.ok(legacyWorkerDrill.includes("'incudal-online-update@1.service'") &&
  legacyWorkerDrill.includes("'incudal-online-rollback@1.service'") &&
  !legacyWorkerDrill.includes("'incudal-online-update@.service'"),
  'systemd ordering regression must query real service instances rather than invalid template names')
assert.ok(workflow.includes('bash scripts/test-repository-startup-toolchain.sh') &&
  legacyDrill.includes('scripts/test-repository-startup-normalizer.py" "$old"') &&
  read('scripts/run-tests.mjs').includes("['test:repository-startup-normalizer', 'requires native Linux root;"),
  'actual Linux normalizer transition and refusal checks must run for both new and original package paths and remain explicitly classified')
const nodeFixture = read('scripts/test-repository-startup-toolchain.sh')
assert.ok(nodeFixture.includes('$(node -p process.execPath)') &&
  nodeFixture.includes('install -o root -g root -m 0755') &&
  nodeFixture.includes('== "$source_sha"') && nodeFixture.includes(' --node "$node_dir/node"') &&
  legacyDrill.indexOf('systemctl is-active --quiet incudal-backend') < legacyDrill.indexOf('scripts/test-repository-startup-normalizer.py" "$old"'),
  'pre-install native fixtures must use the declared build Node; genuine installed-worker regression must retain its actual system interpreter')
assert.ok(legacyDrill.includes('stage=actual-root-postflight-rollback') &&
  legacyDrill.includes('"incudal-online-rollback@${root_rollback_task}.service"') &&
  legacyDrill.includes('"incudal-online-update@${root_rollback_task}.service"') &&
  legacyWorkerDrill.includes('root-rollback-prepare') && legacyWorkerDrill.includes('root-rollback-wait') &&
  legacyWorkerDrill.includes('root duplicate task must preserve the completed rollback'),
  'rollback regression must use the real root units and admit the next duplicate worker without an extra backend restart')
const rollbackStage=legacyDrill.slice(legacyDrill.indexOf('stage=actual-root-postflight-rollback'))
assert.match(rollbackStage,/start_startup_observer startup-preflight-observation\.jsonl\s+stop_startup_observer\s+node[^\n]+root-rollback-prepare/,
  'preflight must consume its own finished observer before preparation can lose the execution tuple')
assert.ok(rollbackStage.indexOf('root-rollback-prepare')<rollbackStage.indexOf('start_startup_observer startup-observation.jsonl') &&
  rollbackStage.indexOf('start_startup_observer startup-observation.jsonl')<rollbackStage.indexOf('systemctl restart --no-block incudal-backend') &&
  legacyWorkerDrill.includes("mode==='root-rollback-prepare'?'startup-preflight-observation.jsonl':'startup-observation.jsonl'"),
  'the real rollback must retain a separate native observation without overwriting completed preflight evidence')
const migrationDiagnostics = read('.github/workflows/repository-migration-diagnostics.yml')
const currentRollbackTrace = read('scripts/test-repository-current-rollback-native-trace.py')
const diagnosticInputs = ['current_startup', 'rollback_startup', 'current_rollback_startup', 'current_counter_control', 'f141_arm_legacy_rollback']
const diagnosticGates = [...migrationDiagnostics.matchAll(/^  ([a-z0-9-]+):\r?\n    if: (.+)$/gm)]
assert.equal(diagnosticGates.length, 5, 'every destructive diagnostic VM must have an explicit exclusive gate')
function evaluateDiagnosticGate(condition, inputs, repository = 'masta-lee/mastaincus') {
  const prefix = "github.repository == 'masta-lee/mastaincus' && "
  assert.ok(condition.startsWith(prefix), 'diagnostics must reject other repositories')
  const expression = condition.slice(prefix.length)
  const tokens = expression.match(/inputs\.[a-z0-9_]+|&&|\|\||!|\(|\)/g) || []
  assert.equal(tokens.join(''), expression.replace(/\s+/g, ''), 'diagnostic gates contain only reviewed boolean inputs and operators')
  for (const token of tokens) {
    if (token.startsWith('inputs.')) assert.ok(diagnosticInputs.includes(token.slice(7)), 'unknown diagnostic input')
  }
  return repository === 'masta-lee/mastaincus' && Boolean(Function('inputs', 'return (' + expression + ')')(inputs))
}
for (let mask = 0; mask < 32; mask++) {
  const flags = Object.freeze(Object.assign(Object.create(null), Object.fromEntries(diagnosticInputs.map((name, index) => [name, Boolean(mask & (1 << index))]))))
  const enabled = diagnosticGates.filter(([, , gate]) => evaluateDiagnosticGate(gate, flags)).map(([, name]) => name)
  const choices = Object.values(flags).filter(Boolean).length
  assert.equal(enabled.length, choices <= 1 ? 1 : 0, 'one explicit diagnostic choice may start one VM; conflicting choices start none')
  if (flags.f141_arm_legacy_rollback && choices === 1) assert.deepEqual(enabled, ['fixed-f141-arm-legacy-rollback'])
  assert.equal(diagnosticGates.filter(([, , gate]) => evaluateDiagnosticGate(gate, flags, 'another/repository')).length, 0)
}
const f141Diagnostic = migrationDiagnostics.slice(migrationDiagnostics.indexOf('  fixed-f141-arm-legacy-rollback:'))
assert.ok(f141Diagnostic.includes('runs-on: ubuntu-24.04-arm') &&
  f141Diagnostic.includes("run-id: '47134301023'") && f141Diagnostic.includes("artifact-ids: '15739516970'") &&
  f141Diagnostic.includes('220497185') && f141Diagnostic.includes('3b95802b7c60ce1efcc479b6481f47bb6bc617c757bdbb2cd8949109f2d109ee') &&
  f141Diagnostic.includes("const source='f14182a1652f98fb6460c9bc33dd2a20552e6b11'") &&
  f141Diagnostic.includes('ed3877b83c74661e85a5bf9da762b7bb26c9cce5') &&
  f141Diagnostic.includes('03bfb27d636d628048761a44e3bdca8f5d55b1f33183e2466465dfdd98657eaf') &&
  f141Diagnostic.includes('UPGRADE_DRILL_INSTALLER_SOURCE=legacy UPGRADE_DRILL_STARTUP_DIAGNOSTICS=true') &&
  f141Diagnostic.includes('original_status=$?') &&
  f141Diagnostic.includes('exit "$original_status"') && f141Diagnostic.includes('path: diagnostic-results/*.json') &&
  f141Diagnostic.includes('len(snapshots)<=16') && f141Diagnostic.includes('len(body.encode())<=1024*1024') &&
  !f141Diagnostic.includes('RUN_DB_CHECKS=0'),
  'the ARM reproducer keeps the fixed failed-preview input, original publisher and baseline, original failure and bounded public receipts')
assert.ok(legacyWorkerDrill.includes("process.env.UPGRADE_DRILL_STARTUP_DIAGNOSTICS==='true'") &&
  legacyWorkerDrill.includes("phase:'repository-startup-execution-snapshot'") &&
  legacyWorkerDrill.includes("assert.ok(completed,'actual root startup correction must complete through the loaded backend unit')"),
  'native receipt logging must preserve the actual completion assertion')
assert.ok(legacyWorkerDrill.includes("'--expected-sha256',hash(candidateStartup),'--expected-bytes',String(candidateStartup.length)") &&
  legacyDrill.includes('tar -xOf "$candidate" ./scripts/install-panel.sh') &&
  legacyDrill.includes('--expected-sha256 "$startup_observer_sha" --expected-bytes "$startup_observer_bytes"') &&
  currentRollbackTrace.includes("sys.argv[1:2] == ['--snapshot']") &&
  currentRollbackTrace.includes("sys.argv[1:2] in (['--observe'], ['--observe-installed'])"),
  'normal startup observations must bind complete helper bytes to the signed candidate instead of assuming the historical diagnostic version')
const startupBody = read('scripts/install-panel.sh').split("<<'INCUDAL_REPOSITORY_SOURCE_SCRIPT'\n")[1].split('\nINCUDAL_REPOSITORY_SOURCE_SCRIPT')[0]+'\n'
const pinControls = spawnSync(process.platform==='win32'?'python':'python3', ['-I','-B','-c', String.raw`
import json,sys
data=json.load(sys.stdin);namespace={'__name__':'pin_guard'}
exec(compile(data['source'],'<startup-observation-guard>','exec'),namespace)
old=(namespace['EXPECTED'],namespace['EXPECTED_BYTES']);current=(data['sha256'],data['bytes'])
assert old!=current
count=0
for mode in ('--snapshot','--observe','--observe-installed'):
    sys.argv=['guard',mode]
    assert namespace['observed_normalizer_pin'](mode)==old;count+=1
    sys.argv=['guard',mode,'--expected-sha256',current[0],'--expected-bytes',str(current[1])]
    assert namespace['observed_normalizer_pin'](mode)==current;count+=1
    for damage in ([mode,'--expected-sha256','G'*64,'--expected-bytes','10'],
                   [mode,'--expected-sha256',current[0],'--expected-bytes','0'],
                   [mode,'--expected-sha256',current[0],'--expected-bytes','1048577'],
                   [mode,'--expected-sha256',current[0],'--expected-bytes','013763'],
                   [mode,'--expected-sha256',current[0]],
                   [mode,'--expected-sha256',current[0],'--expected-bytes',str(current[1]),'extra']):
        sys.argv=['guard',*damage]
        try:namespace['observed_normalizer_pin'](mode)
        except ValueError:count+=1
        else:raise AssertionError('invalid observation pin accepted')
helper={'sha256':current[0],'bytes':current[1],'uid':0,'gid':0,'mode':'0o755','links':1,'dev':1,'ino':2,'mtimeNs':3,'ctimeNs':4}
namespace['verify_observed_normalizer'](helper,current);count+=1
for field,value in [('sha256',old[0]),('bytes',old[1]),('uid',1),('gid',1),('mode','0o777'),('links',2)]:
    try:namespace['verify_observed_normalizer']({**helper,field:value},current)
    except ValueError:count+=1
    else:raise AssertionError('changed normalizer accepted')
namespace['verify_observed_normalizer_identity'](helper,{**helper,'ctimeNs':5},current);count+=1
for field,value in [('sha256',old[0]),('bytes',old[1]),('uid',1),('gid',1),('mode','0o777'),('links',2),('dev',2),('ino',3)]:
    try:namespace['verify_observed_normalizer_identity'](helper,{**helper,field:value},current)
    except ValueError:count+=1
    else:raise AssertionError('changed normalizer identity accepted')
for field,value in [('dev',None),('ino',None),('dev',True),('ino',-1)]:
    try:namespace['verify_observed_normalizer_identity']({**helper,field:value},{**helper,field:value},current)
    except ValueError:count+=1
    else:raise AssertionError('invalid normalizer identity accepted')
print('startup observation pin controls passed:',count)
`], {input:JSON.stringify({source:currentRollbackTrace,sha256:createHash('sha256').update(startupBody).digest('hex'),bytes:Buffer.byteLength(startupBody)}),encoding:'utf8',timeout:30000})
assert.equal(pinControls.status,0,pinControls.stderr||pinControls.stdout||pinControls.error?.message)
assert.match(pinControls.stdout,/startup observation pin controls passed: 44/)
assert.ok(migrationDiagnostics.includes("ref: '4a3d7c84aa66c2d2508344bfb8b0a6dd0bc54c78'") &&
  migrationDiagnostics.includes("artifact-ids: '15161578442'") &&
  migrationDiagnostics.includes('61dc194460d7f73953cca4ea9749cfec75c9d2972c40955c96e6474804d7af33') &&
  migrationDiagnostics.includes('UPGRADE_DRILL_INSTALLER_SOURCE=current') &&
  migrationDiagnostics.includes("reproducer_script='reproduction-source/scripts/smoke-legacy-online-upgrade.sh'") &&
  migrationDiagnostics.includes("reproducer_script='scripts/smoke-legacy-online-upgrade.sh'") &&
  migrationDiagnostics.includes('healthyCounterHarnessControl') &&
  migrationDiagnostics.includes('exit "$original_status"') &&
  migrationDiagnostics.includes("ref: 'c56f4fefc2f5f5c5b1e9048aa8c77305fa51336d'"),
  'current rollback diagnostics must pin their original 4a package/reproducer and retain the independent c56 historical probe')
assert.ok(currentRollbackTrace.includes("SOURCE_COMMIT = '4a3d7c84aa66c2d2508344bfb8b0a6dd0bc54c78'") &&
  currentRollbackTrace.includes("EXPECTED = '09cef9b5c92ea649d8ef03e97553a789313ff68897108322aeb3295d891ada83'") &&
  currentRollbackTrace.includes("os.environ.get('RUNNER_ENVIRONMENT') != 'github-hosted'") &&
  currentRollbackTrace.includes("record(TARGET, required=True)") &&
  currentRollbackTrace.includes("stopped.get('MainPID') != 0") &&
  currentRollbackTrace.includes("os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK"),
  'diagnostics must reject local/production execution and authenticate the exact protected installed normalizer before tracing it')
assert.ok(currentRollbackTrace.includes("reply.get('type') != 'a(sasbttttuii)'") &&
  currentRollbackTrace.includes("values['ExecStartPre'] = native_exec_metadata('ExecStartPre')") &&
  currentRollbackTrace.includes("values['ExecStartPost'] = native_exec_metadata('ExecStartPost')") &&
  !currentRollbackTrace.includes("'--property=ActiveState,SubState,Result,ExecMainStatus,MainPID,InvocationID,ExecStartPre,ExecStartPost'"),
  'native D-Bus tuples must preserve every execution command and numeric status instead of overwriting repeated formatted properties')
assert.ok(currentRollbackTrace.includes('def observe_startup():') &&
  currentRollbackTrace.includes("'repositoryStartupExactCommand': executable == '/usr/bin/env'") &&
  currentRollbackTrace.includes("'stableInvocation': stable") &&
  currentRollbackTrace.includes('ExecMainStartTimestampMonotonic') &&
  currentRollbackTrace.includes("'executionSuccessDetermined': False") &&
  legacyDrill.includes('UPGRADE_DRILL_STARTUP_OBSERVE') &&
  legacyDrill.includes('trap stop_startup_observer EXIT') &&
  migrationDiagnostics.includes('UPGRADE_DRILL_STARTUP_OBSERVE="$fixture_control"') &&
  legacyWorkerDrill.includes('actual root startup correction must complete through the loaded backend unit'),
  'optional disposable-runner observation must bind native tuples to the invocation, stop its own child and retain the strict actual-startup assertion')
const executionUnit = {
  ActiveState: 'active', SubState: 'running', Result: 'success', InvocationID: 'a'.repeat(32), MainPID: 7,
  ExecMainStartTimestampMonotonic: 10, ActiveEnterTimestampMonotonic: 30,
  FragmentPath: [{path: '/etc/systemd/system/incudal-backend.service', sha256: 'b'.repeat(64),
    bytes: 100, uid: 0, gid: 0, mode: '0o644', links: 1}], DropInPaths: [],
  ExecStartPost: [{repositoryStartupExactCommand: true, ignoreErrors: false,
    source: 'native-systemd-dbus-execution-tuple', argumentsSha256: 'c'.repeat(64),
    exitCode: 1, exitStatus: 0, pid: 9, startRealtimeUsec: 100, stopRealtimeUsec: 110,
    startMonotonicUsec: 20, stopMonotonicUsec: 25}]
}
const executionNormalizer = {sha256: 'd'.repeat(64), bytes: 100, uid: 0, gid: 0, mode: '0o755', links: 1}
const completedSnapshot = {unit: executionUnit, normalizer: executionNormalizer}
assert.equal(hasCompletedRepositoryStartup(completedSnapshot), true)
const clockAdjustedSnapshot = structuredClone(completedSnapshot)
clockAdjustedSnapshot.unit.ExecStartPost[0].stopRealtimeUsec = 90
assert.equal(hasCompletedRepositoryStartup(clockAdjustedSnapshot), true,
  'normal wall-clock correction must retain successful monotonic startup execution')
for (const [field, value] of [['exitCode', 0], ['exitStatus', 7], ['pid', 0], ['ignoreErrors', true],
  ['startMonotonicUsec', 0], ['stopMonotonicUsec', 31], ['repositoryStartupExactCommand', false]]) {
  const invalid = structuredClone(completedSnapshot)
  invalid.unit.ExecStartPost[0][field] = value
  assert.equal(hasCompletedRepositoryStartup(invalid), false, `invalid execution ${field} must fail`)
}
const resetSnapshot = structuredClone(completedSnapshot)
for (const field of ['exitCode', 'exitStatus', 'pid', 'startRealtimeUsec', 'stopRealtimeUsec',
  'startMonotonicUsec', 'stopMonotonicUsec']) resetSnapshot.unit.ExecStartPost[0][field] = 0
const recordedExecution = [
  {phase: 'current-startup-observer-ready', readonly: true, normalizer: executionNormalizer},
  {phase: 'current-startup-observer-snapshot', stableInvocation: true, unit: executionUnit},
  {phase: 'current-startup-observer-finished', readonly: true, snapshots: 1, normalizer: executionNormalizer}
]
assert.equal(hasCompletedRepositoryStartup(resetSnapshot), false, 'reset fields alone never prove execution')
assert.equal(hasRecordedRepositoryStartup(resetSnapshot, recordedExecution), true)
assert.equal(hasRecordedRepositoryStartup(resetSnapshot, []), false)
assert.equal(hasRecordedRepositoryStartup(resetSnapshot, recordedExecution.slice(0, -1)), false)
for (const change of [
  value => {value.unit.InvocationID = 'e'.repeat(32)},
  value => {value.unit.MainPID = 8},
  value => {value.unit.ExecMainStartTimestampMonotonic = 11},
  value => {value.unit.FragmentPath[0].sha256 = 'e'.repeat(64)},
  value => {value.unit.ExecStartPost[0].argumentsSha256 = 'e'.repeat(64)},
  value => {value.unit.ExecStartPost[0].exitStatus = 7},
  value => {value.unit.ExecStartPost[0].source = 'unknown-source'},
  value => {value.unit.FragmentPath = []},
  value => {value.normalizer.mode = '0o777'},
  value => {value.unit.ActiveState = 'inactive'}
]) {
  const invalid = structuredClone(resetSnapshot)
  change(invalid)
  assert.equal(hasRecordedRepositoryStartup(invalid, recordedExecution), false, 'stale or changed execution evidence must fail')
}
const unstableExecution = structuredClone(recordedExecution)
unstableExecution[1].stableInvocation = false
assert.equal(hasRecordedRepositoryStartup(resetSnapshot, unstableExecution), false)
const beforeActiveSnapshot = structuredClone(resetSnapshot)
beforeActiveSnapshot.unit.NRestarts = 0
const beforeActive = structuredClone(executionUnit)
Object.assign(beforeActive, {ActiveState: 'activating', SubState: 'start-post', ActiveEnterTimestampMonotonic: 5, NRestarts: 0})
const beforeActiveReports = [
  {phase: 'current-startup-observer-ready', readonly: true, normalizer: executionNormalizer},
  {phase: 'current-startup-observer-snapshot', stableInvocation: true, ordinal: 1,
    realtimeMicroseconds: 120, monotonicNanoseconds: 32000, unit: beforeActive},
  {phase: 'current-startup-observer-snapshot', stableInvocation: true, ordinal: 2,
    realtimeMicroseconds: 140, monotonicNanoseconds: 34000, unit: beforeActiveSnapshot.unit},
  {phase: 'current-startup-observer-manager-reload', realtimeMicroseconds: 130, messageSha256: 'e'.repeat(64)},
  {phase: 'current-startup-observer-finished', readonly: true, snapshots: 2, normalizer: executionNormalizer}
]
assert.equal(hasCompletedRepositoryStartup({unit: beforeActive}), false, 'a pre-activation exit alone cannot prove active startup')
assert.equal(hasRecordedRepositoryStartup(beforeActiveSnapshot, beforeActiveReports), true,
  'a native successful exit before activation requires a later exact active invocation and intervening recorded reload')
for (const mutate of [
  (s, r) => {r.splice(3, 1)},
  (s, r) => {r[1].unit.InvocationID = 'f'.repeat(32)},
  (s, r) => {r[1].unit.MainPID = 8},
  (s, r) => {r[1].unit.ExecStartPost[0].pid = 0},
  (s, r) => {r[1].unit.ExecStartPost[0].exitStatus = 7},
  (s, r) => {r[1].unit.ExecStartPost[0].stopMonotonicUsec = 31},
  (s, r) => {r[1].unit.ExecStartPost[0].source = 'unknown-source'},
  (s, r) => {r[1].unit.NRestarts = 1},
  (s, r) => {r[1].unit.SubState = 'start-pre'},
  (s, r) => {r[2].stableInvocation = false},
  (s, r) => {r[2].unit.ActiveState = 'activating'},
  (s, r) => {r[2].unit.MainPID = 8},
  (s, r) => {r[2].unit.ActiveEnterTimestampMonotonic = 31},
  (s, r) => {r[2].unit.FragmentPath[0].sha256 = 'f'.repeat(64)},
  (s, r) => {r[2].unit.ExecStartPost[0].argumentsSha256 = 'f'.repeat(64)},
  (s, r) => {r[3].realtimeMicroseconds = 119},
  (s, r) => {r[3].realtimeMicroseconds = 141},
]) {
  const invalidSnapshot = structuredClone(beforeActiveSnapshot), invalidReports = structuredClone(beforeActiveReports)
  mutate(invalidSnapshot, invalidReports)
  assert.equal(hasRecordedRepositoryStartup(invalidSnapshot, invalidReports), false,
    'an unmatched, unsuccessful, stale or unobserved pre-activation exit cannot complete startup evidence')
}
const partialSnapshot = structuredClone(completedSnapshot)
partialSnapshot.unit.NRestarts = 0
partialSnapshot.unit.ExecStartPost[0].startRealtimeUsec = 0
partialSnapshot.unit.ExecStartPost[0].startMonotonicUsec = 0
const beforePartial = structuredClone(resetSnapshot)
Object.assign(beforePartial.unit, {NRestarts: 0, ActiveState: 'activating', SubState: 'start-pre',
  MainPID: 0, ExecMainStartTimestampMonotonic: 0, ActiveEnterTimestampMonotonic: 5})
const partialReports = [
  {phase: 'current-startup-observer-ready', readonly: true, normalizer: executionNormalizer},
  {phase: 'current-startup-observer-snapshot', stableInvocation: true, ordinal: 1,
    realtimeMicroseconds: 90, monotonicNanoseconds: 5000, unit: beforePartial.unit},
  {phase: 'current-startup-observer-snapshot', stableInvocation: true, ordinal: 2,
    realtimeMicroseconds: 120, monotonicNanoseconds: 26000, unit: partialSnapshot.unit},
  {phase: 'current-startup-observer-manager-reload', realtimeMicroseconds: 100, messageSha256: 'e'.repeat(64)},
  {phase: 'current-startup-observer-finished', readonly: true, snapshots: 2, normalizer: executionNormalizer}
]
assert.equal(hasCompletedRepositoryStartup(partialSnapshot), false, 'partial start timestamps alone cannot prove startup')
assert.equal(hasRecordedRepositoryStartup(partialSnapshot, partialReports), true,
  'a native successful post-start exit requires the same invocation reset and an observed intervening reload')
for (const mutate of [
  (s, r) => {r.splice(1, 1); r.at(-1).snapshots = 1},
  (s, r) => {r.splice(3, 1)},
  (s, r) => {r[1].unit.InvocationID = 'f'.repeat(32)},
  (s, r) => {r[1].stableInvocation = false},
  (s, r) => {r[1].unit.ExecStartPost[0].pid = 10},
  (s, r) => {r[1].unit.NRestarts = 1},
  (s, r) => {r[1].unit.FragmentPath[0].sha256 = 'f'.repeat(64)},
  (s, r) => {r[1].unit.ExecStartPost[0].argumentsSha256 = 'f'.repeat(64)},
  (s, r) => {r[2].stableInvocation = false},
  (s, r) => {r[2].realtimeMicroseconds = 109},
  (s, r) => {r[2].monotonicNanoseconds = 24000},
  (s, r) => {r[2].ordinal = 1},
  (s, r) => {r[3].realtimeMicroseconds = 89},
  (s, r) => {r[3].realtimeMicroseconds = 111},
  (s, r) => {r[3].messageSha256 = 'unknown'},
  (s, r) => {s.unit.ExecStartPost[0].exitStatus = 7},
  (s, r) => {s.unit.ExecStartPost[0].pid = 0},
  (s, r) => {s.unit.ExecStartPost[0].startMonotonicUsec = 1},
  (s, r) => {s.unit.ExecStartPost[0].stopMonotonicUsec = 31},
  (s, r) => {s.unit.ExecStartPost[0].stopRealtimeUsec = 109}
]) {
  const invalidSnapshot = structuredClone(partialSnapshot), invalidReports = structuredClone(partialReports)
  mutate(invalidSnapshot, invalidReports)
  assert.equal(hasRecordedRepositoryStartup(invalidSnapshot, invalidReports), false,
    'missing, stale, unsuccessful or incoherent partial startup evidence must fail')
}
assert.ok(legacyWorkerDrill.includes('hasCompletedRepositoryStartup(snapshot)') &&
  legacyWorkerDrill.includes('hasRecordedRepositoryStartup(snapshot,reports)') &&
  legacyWorkerDrill.includes('fileFlags.O_NOFOLLOW') &&
  legacyDrill.indexOf('systemctl start "incudal-online-rollback@${root_rollback_task}.service"') <
    legacyDrill.indexOf('stop_startup_observer\n  node "$repo/scripts/smoke-legacy-online-upgrade.mjs" root-rollback-wait'),
  'root rollback must stop the read-only observer before validating its protected completed proof and original startup identity')
assert.match(legacyDrill, /\(\s*\n\s*umask 077\s*\n\s*exec [^\n]+"\$startup_observer_mode" \\\n\s*--expected-sha256 "\$startup_observer_sha" --expected-bytes "\$startup_observer_bytes" > "\$startup_observer_output"\s*\n\s*\) &/,
  'the observer proof must be created after its private umask takes effect, inside the subshell')
assert.ok(legacyDrill.includes('start_startup_observer startup-legacy-upgrade-observation.jsonl --observe-installed') &&
  legacyDrill.includes('start_startup_observer startup-legacy-retry-observation.jsonl') &&
  currentRollbackTrace.includes("required=mode == '--observe'") &&
  currentRollbackTrace.includes("'phase': 'current-startup-observer-await-install'") &&
  currentRollbackTrace.includes('if stopped or time.monotonic() - start > 300:') &&
  legacyDrill.includes('[[ $observer_status -eq 0 ]]'),
  'the original old worker must be observed before guard installation within the existing deadline and a failed observer cannot pass')
assert.match(legacyDrill,/stop_startup_observer\s+\[\[ \$scenario == rollback[^\n]+\]\]\s+node[^\n]+rolled-back/,
  'legacy rollback must finish its own native proof before validating the recovered original invocation')
assert.match(legacyDrill,/start_startup_observer startup-post-upgrade-observation\.jsonl\s+systemctl restart incudal-backend\s+stop_startup_observer/,
  'post-upgrade verification must observe its actual restart and retain a separate finished proof')
assert.ok(legacyWorkerDrill.includes("if(mode==='rolled-back'||legacyRetryBefore)observation='startup-legacy-upgrade-observation.jsonl'") &&
  legacyWorkerDrill.includes("if(mode==='after')observation='startup-post-upgrade-observation.jsonl'") &&
  legacyWorkerDrill.includes('assert.equal(pending.expectedNormalizerSha256,hash(candidateStartup))') &&
  legacyWorkerDrill.includes('assert.equal(pending.expectedNormalizerBytes,candidateStartup.length)') &&
  f141Diagnostic.includes('UPGRADE_DRILL_STARTUP_RELOAD_CONTROL=true') &&
  legacyWorkerDrill.includes("assert.equal(nativeCompleted,false,'the unchanged native unit reload must reproduce the strict execution-tuple rejection')"),
  'the fixed ARM diagnostic must reproduce a rejected native tuple and require the existing invocation-bound proof without restarting')
const fixtureBudget = legacyDrill.match(/reset_healthy_fixture_start_budget\(\) \{[\s\S]*?^\}/m)?.[0]
assert.ok(fixtureBudget && fixtureBudget.indexOf('systemctl is-active --quiet incudal-backend') < fixtureBudget.indexOf('systemctl reset-failed') &&
  fixtureBudget.includes('"$fixture_pid_after" == "$fixture_pid_before"') &&
  fixtureBudget.includes('"$fixture_limits_after" == "$fixture_limits_before"') &&
  [...legacyDrill.matchAll(/^[ \t]*reset_healthy_fixture_start_budget$/mg)].length === 2,
  'only healthy scenario boundaries may clear fixture restart counters; PID and real production limits must remain unchanged')
const faultAndRetry = legacyDrill.slice(legacyDrill.indexOf('if NODE_EXTRA_CA_CERTS='), legacyDrill.indexOf('stage=post-upgrade-verification'))
assert.ok(!faultAndRetry.includes('reset_healthy_fixture_start_budget') && !faultAndRetry.includes('reset-failed'),
  'the real fault and retry scenario must retain its uninterrupted original service restart protection')
assert.ok(legacyWorkerDrill.includes("const initialLegacyBefore=mode==='before'") &&
  legacyWorkerDrill.includes('startupInfo||initialLegacyBefore') &&
  legacyWorkerDrill.includes('startupInfo.nlink===1') &&
  legacyWorkerDrill.includes('equals(candidateStartup)'),
  'missing/invalid startup guards cannot pass current-install or post-candidate verification; exact signed startup bytes are mandatory')
assert.ok(legacyWorkerDrill.includes('assert.match(output,/^Job=(?:0)?$/m)') &&
  legacyWorkerDrill.includes('assert.match(output,/^Result=success$/m)') &&
  legacyWorkerDrill.includes('assert.match(output,/^ExecMainStatus=0$/m)'),
  'completed oneshots must retain successful natural exits and reject active jobs while accepting systemctl empty or zero no-job representations')
assert.ok(read('scripts/check-release-runtime-files.py').includes("'scripts/install-panel.sh'"),
  'the startup hook installer must be compared against its actual package bytes')
assert.ok(installer.includes('configure_host_pool_gateway'), 'installer must configure the management gateway')
assert.ok(installer.includes('--configure-host-pool'), 'existing installations need an explicit gateway setup entry')
assert.ok(installer.includes('python3 openssh-client openssh-server wireguard-tools'), 'installer must install gateway dependencies')
const gatewayInstaller = read('scripts/install-onboarding-gateway.sh')
const keyMode = gatewayInstaller.indexOf('chmod 600 "$app_key_path"')
const keyRead = gatewayInstaller.indexOf('app_public_key=$(ssh-keygen -y -f "$app_key_path")')
assert.ok(keyMode >= 0 && keyRead > keyMode, 'gateway installer must restrict the application key before OpenSSH reads it')
assert.ok(!existsSync(resolve(root, 'docs-site/docs/public/CNAME')), 'do not claim an upstream domain')
console.log('Repository source, retired-default migration and fresh installation guards passed')
