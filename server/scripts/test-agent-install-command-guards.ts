import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { dirname, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { execFileSync } from 'node:child_process'

const __filename = fileURLToPath(import.meta.url)
const __dirname = dirname(__filename)

const agentRouteSource = readFileSync(resolve(__dirname, '../src/routes/agent.ts'), 'utf8')
const installScriptSource = readFileSync(resolve(__dirname, '../templates/agent-install.sh'), 'utf8')
const hostAgentCredentialsSource = readFileSync(resolve(__dirname, '../src/lib/host-agent-credentials.ts'), 'utf8')
const agentBuildReleaseScriptSource = readFileSync(resolve(__dirname, '../../agent/scripts/build-release.sh'), 'utf8')
const agentReleaseWorkflowSource = readFileSync(resolve(__dirname, '../../.github/workflows/agent-release.yml'), 'utf8')
const legacyCloudFixtures = JSON.parse(readFileSync(resolve(__dirname, '../../scripts/fixtures/legacy-cloud-roots.json'), 'utf8'))
const legacyCloudStep = agentReleaseWorkflowSource.split('      - name: Recover the original signed cloud Python split without changing world')[1]?.split('  incus-compat:')[0] || ''
assert.ok(legacyCloudStep.includes('20261117_13:00/rootfs.tar.xz') && legacyCloudStep.includes('46cfc12d85bc6dd3a2df384f9b1d39ba89528e3d31cbc812265eca23bf2f0a55'), 'the original retired source and digest remain a separate first choice')
assert.ok(legacyCloudStep.includes(`https://github.com/masta-lee/mastaincus/releases/download/${legacyCloudFixtures.releaseTag}/`) && legacyCloudFixtures.releaseTag.startsWith('fixtures-'), 'the retained official roots use the fixed repository fixture source without matching platform version tags')
for (const architecture of ['amd64', 'arm64']) {
  assert.ok(legacyCloudStep.includes(legacyCloudFixtures.files[architecture].sha256), `the ${architecture} retained root remains pinned to its exact original bytes`)
}
const legacyHashCheck = legacyCloudStep.indexOf('sha256sum -c -')
assert.ok(legacyHashCheck > legacyCloudStep.indexOf('fixtures-legacy-cloud-python31410r1') && legacyHashCheck < legacyCloudStep.indexOf('sudo tar -xJf'), 'every selected source must pass its checksum before privileged extraction')
assert.ok(legacyCloudStep.includes("TestNativeSecurityOldPythonSplit|TestSecurityPythonOldGroupRequiresCompleteAlignedPlan") && !legacyCloudStep.includes('continue-on-error'), 'retained fixtures still execute the complete original world and signed Python split tests')
const agentPublication = agentReleaseWorkflowSource.split('\n  release-agent:\n')[1] || ''
assert.ok(agentPublication.includes('      - legacy-repositories') && agentPublication.includes("needs.legacy-repositories.result == 'success'"), 'both real legacy repository/Python recovery jobs must succeed before Agent publication')
assert.ok(agentReleaseWorkflowSource.includes('overwrite_files: false') && agentReleaseWorkflowSource.includes("if: steps.existing.outputs.exists != 'true'"), 'stable Agent assets must not be overwritten by a later main push')
execFileSync(process.execPath, [resolve(__dirname, '../../scripts/test-agent-release-state.mjs')], { stdio: 'inherit' })
const onlineUpdateUnitSource = readFileSync(resolve(__dirname, '../../deploy/incudal-online-update@.service.example'), 'utf8')
const onlineRollbackUnitSource = readFileSync(resolve(__dirname, '../../deploy/incudal-online-rollback@.service.example'), 'utf8')
const onlineTaskHelperSource = readFileSync(resolve(__dirname, '../../deploy/incudal-online-task.sh.example'), 'utf8')
const retiredReleaseRepository = 'retired-release-repository'
assert.ok(installScriptSource.includes("--proto '=https'") && installScriptSource.includes('Agent installation credential response is invalid') && !installScriptSource.includes('. "${INSTALL_CONFIG_PATH}"'), 'Agent credential response is bounded HTTPS data, never shell code')

for (const [name, source, mode] of [
  ['update', onlineUpdateUnitSource, 'update'],
  ['rollback', onlineRollbackUnitSource, 'rollback']
] as const) {
  assert.ok(
    source.includes('User=root') &&
      source.includes(`ExecStart=/usr/local/libexec/incudal/incudal-online-task ${mode} %i`) &&
      !source.includes('/opt/incudal/current/server/dist/scripts/'),
    `root ${name} unit must enter through the fixed root-owned helper`
  )
}
assert.ok(
  onlineTaskHelperSource.includes('verify_manifest') &&
    onlineTaskHelperSource.includes('release file set or digest differs from trusted manifest') &&
    onlineTaskHelperSource.includes('release integrity verification failed'),
  'root OTA helper must verify the sealed release manifest before executing a worker'
)

assert.ok(
  agentRouteSource.includes("const defaultAgentReleaseRepository = 'masta-lee/mastaincus'"),
  'Agent release proxy must default to the current repository'
)
assert.ok(
  !agentRouteSource.includes(retiredReleaseRepository),
  'Agent release proxy must not default to the retired repository'
)
assert.ok(
  agentRouteSource.includes('const maxAgentInstallUrlLength = 2048'),
  'Agent install URL inputs must be bounded before command generation'
)
assert.ok(
  agentRouteSource.includes('function normalizeAgentBinaryUrl'),
  'Agent custom binary URLs must be normalized and protocol validated'
)
assert.ok(
  agentRouteSource.includes("parsed.protocol !== 'http:' && parsed.protocol !== 'https:'"),
  'Agent install URLs must reject non-HTTP(S) protocols'
)
assert.ok(
  agentRouteSource.includes("code: 'INVALID_AGENT_BASE_URL'"),
  'admin Agent install-command must reject invalid explicit baseUrl instead of silently falling back'
)
assert.ok(
  agentRouteSource.includes("code: 'INVALID_AGENT_BINARY_URL'"),
  'admin Agent install-command must reject invalid custom binaryUrl'
)
assert.ok(
  agentRouteSource.includes('if (binaryUrl && !isSha256(request.body.binarySha256))'),
  'admin Agent install-command must require sha256 only for a validated custom binary URL'
)
assert.ok(
  agentRouteSource.includes('binaryUrl,'),
  'Agent install command must use the normalized custom binary URL'
)
assert.ok(
  installScriptSource.includes('fail "INCUDAL_AGENT_BINARY_SHA256 is required when INCUDAL_AGENT_BINARY_URL is set"'),
  'Agent install script must refuse custom binary downloads without sha256'
)
assert.ok(
  installScriptSource.includes('verify_sha256 "${target}.download" "${expected_sha256}"'),
  'Agent install script must verify custom and manifest binary checksums before install'
)
assert.ok(
  /manifest_value\(\)[\s\S]*compact="\$\(tr -d '\\n\\r' < "\$\{manifest_path\}"\)"[\s\S]*sed -nE[\s\S]*\$\{platform\}[\s\S]*\$\{key\}/.test(installScriptSource),
  'Agent install script must parse compact single-line Agent manifests served by the panel'
)
assert.ok(
  installScriptSource.includes('MANIFEST_URL="$(append_query_param "${MANIFEST_URL}" "v" "${BINARY_CACHE_BUSTER}")"') &&
    installScriptSource.includes('BINARY_URL="$(append_query_param "${BINARY_URL}" "cache_bust" "${BINARY_CACHE_BUSTER}")"') &&
    !installScriptSource.includes('BINARY_URL="$(append_query_param "${BINARY_URL}" "v" "${BINARY_CACHE_BUSTER}")"'),
  'Agent install script must not use the binary proxy reserved v query parameter for cache busting'
)
assert.ok(
  installScriptSource.includes('download_binary_once "${fallback_url}" "${target}" "${expected_sha256}"'),
  'Agent install script fallback binary downloads must keep the same sha256 verification requirement'
)
assert.ok(
  installScriptSource.includes('HEARTBEAT_INTERVAL="${INCUDAL_HEARTBEAT_INTERVAL_SECONDS:-60}"') &&
    installScriptSource.includes('normalize_heartbeat_interval') &&
    installScriptSource.includes('[ "${value}" -ge 30 ]') &&
    installScriptSource.includes('CPUQuota=20%') &&
    installScriptSource.includes('MemoryMax=256M') &&
    installScriptSource.includes('TasksMax=128') &&
    installScriptSource.includes('LogRateLimitIntervalSec=30s') &&
    installScriptSource.includes('LogRateLimitBurst=120'),
  'Agent install script must install conservative heartbeat defaults plus systemd CPU, memory, task, and journal rate limits'
)
assert.ok(
  agentRouteSource.includes('interface AgentBinaryQuery') &&
    agentRouteSource.includes('Querystring: AgentBinaryQuery'),
  'Agent binary proxy must type and read version/checksum query parameters'
)
assert.ok(
  agentRouteSource.includes('function normalizeAgentBinaryVersion') &&
    agentRouteSource.includes("code: 'AGENT_BINARY_QUERY_INCOMPLETE'"),
  'Agent binary proxy must reject incomplete or malformed version/checksum query parameters'
)
assert.ok(
  agentRouteSource.includes('const requestedVersion = typeof request.query?.v') &&
    agentRouteSource.includes('const requestedSha256 = typeof request.query?.sha256'),
  'Agent binary proxy must honor the version and sha256 carried by upgrade URLs'
)
assert.ok(
  agentRouteSource.includes('expectedSha256 = file.sha256.toLowerCase()') &&
    agentRouteSource.includes('expectedSha256'),
  'Agent binary proxy must only fall back to latest manifest sha256 when no exact query is supplied'
)
assert.ok(
  agentRouteSource.includes('const agentReleaseFetchTimeoutMs = 15 * 1000'),
  'Agent release GitHub requests must use a bounded timeout'
)
assert.equal(
  (agentRouteSource.match(/signal: AbortSignal\.timeout\(agentReleaseFetchTimeoutMs\)/g) ?? []).length,
  2,
  'the GitHub retry helper and the binary download path must be the only bounded-timeout fetch sites'
)
assert.ok(
  agentRouteSource.includes("fetchGitHubWithRetry(url, 'application/vnd.github+json', 'agent release metadata')") &&
    agentRouteSource.includes("fetchGitHubWithRetry(downloadUrl, 'application/octet-stream', 'agent release asset checksum')"),
  'Agent release metadata and checksum fetches must go through the bounded GitHub retry helper'
)
assert.ok(
  agentRouteSource.includes('function getLocalAgentReleaseDir') &&
    agentRouteSource.includes('INCUDAL_AGENT_RELEASE_DIR') &&
    agentRouteSource.includes('readLocalAgentUpgradeManifest') &&
    agentRouteSource.includes('Local Agent release binary sha256 mismatch'),
  'Agent release proxy must support a checksum-verified local release directory before falling back to GitHub releases'
)
assert.ok(
  agentRouteSource.includes('const agentBinaryNamePattern = /^incudal-agent-linux-(amd64|arm64)(?:\\.gz)?$/'),
  'Agent binary proxy must accept gzip local release artifacts referenced by the manifest'
)
assert.ok(
  agentBuildReleaseScriptSource.includes('build_one amd64') &&
    agentBuildReleaseScriptSource.includes('build_one arm64') &&
    agentBuildReleaseScriptSource.includes('incudal-agent-linux-amd64') &&
    agentBuildReleaseScriptSource.includes('incudal-agent-linux-arm64'),
  'Agent release build script must produce linux-amd64 and linux-arm64 binaries'
)
assert.ok(
  agentReleaseWorkflowSource.includes('cp agent/dist/incudal-agent-linux-amd64 "agent/release/incudal-agent-x86_64-${VERSION}"') &&
    agentReleaseWorkflowSource.includes('cp agent/dist/incudal-agent-linux-arm64 "agent/release/incudal-agent-aarch64-${VERSION}"'),
  'Agent release workflow must rename local build outputs to the release asset names expected by the panel proxy'
)
const supervisorUnit = installScriptSource.split('<<EOF_SUPERVISOR_SERVICE\n')[1]?.split('\nEOF_SUPERVISOR_SERVICE')[0]
assert.ok(supervisorUnit, 'Agent installer must stage the independent fixed supervisor unit')
for (const directive of ['Type=oneshot', 'User=root', 'ExecStart=$SUPERVISOR_BIN --run', 'Restart=no', 'TimeoutStartSec=360s', 'RuntimeMaxSec=360s']) {
  assert.ok(supervisorUnit.includes(directive), `supervisor unit must retain ${directive}`)
}
assert.ok(!/PartOf=|BindsTo=|\[Install\]|Restart=always|incudal-agent\.service/.test(supervisorUnit), 'old Agent shutdown cannot kill/restart or automatically reschedule its independent supervisor')
assert.ok(installScriptSource.includes('payincus/agent-upgrade-supervisor/v1\\n%s\\nlinux-%s\\n%s') &&
  installScriptSource.includes('verify_supervisor_elf "$binary"'), 'helper requires a separate retained publisher purpose and the exact raw ELF architecture')
const helperVerification = installScriptSource.indexOf('\nverify_supervisor_publisher_signature\n')
const helperInstallation = installScriptSource.indexOf('\ninstall_upgrade_supervisor\n')
const tokenConsumption = installScriptSource.indexOf('\nfetch_agent_install_config\n')
assert.ok(helperVerification >= 0 && helperInstallation > helperVerification && tokenConsumption > helperInstallation,
  'signed helper verification, installation and --probe readiness must precede one-time install-token consumption')
assert.ok(installScriptSource.includes('flock -n 9') && installScriptSource.includes('ln "$lock_tmp" "$UPGRADE_LOCK_FILE"') &&
  installScriptSource.includes('incudal-agent-upgrade-flock-v1\\ncreator_pid=%s\\n') && !installScriptSource.includes('rm -f "$UPGRADE_LOCK_FILE"'),
  'installation must hold the original compatible kernel lock without claiming empty/unknown legacy owners or replacing/unlinking its inode')
for (const architecture of ['amd64', 'arm64']) {
  assert.ok(agentBuildReleaseScriptSource.includes(`"supervisor-linux-${architecture}":`), `distribution must carry a unique ${architecture} supervisor manifest key`)
}
assert.ok(agentBuildReleaseScriptSource.includes('./cmd/incudal-agent-upgrade-supervisor'), 'build the independently installed companion, not a candidate-as-supervisor')
for (const architecture of ['x86_64', 'aarch64']) {
  assert.ok(agentReleaseWorkflowSource.includes(`agent/release/incudal-agent-upgrade-supervisor-${architecture}-`) &&
    agentReleaseWorkflowSource.includes(`agent-release/incudal-agent-upgrade-supervisor-${architecture}-`),
    `signed ${architecture} supervisor must be staged, uploaded and published with the next complete release`)
}

assert.ok(
  agentReleaseWorkflowSource.includes('tag_name: agent-${{ needs.version.outputs.version }}') &&
    agentReleaseWorkflowSource.includes('agent-release/incudal-agent-x86_64-${{ needs.version.outputs.version }}') &&
    agentReleaseWorkflowSource.includes('agent-release/incudal-agent-aarch64-${{ needs.version.outputs.version }}'),
  'Agent release workflow must publish agent-v* releases with both expected architecture assets'
)

assert.ok(
  hostAgentCredentialsSource.includes("const agentInstallTokenPrefix = 'ait_'") &&
    hostAgentCredentialsSource.includes('const agentInstallTokenTtlMs = 30 * 60 * 1000'),
  'Agent install tokens must use a distinct prefix and bounded 30-minute TTL'
)
assert.ok(
  hostAgentCredentialsSource.includes("return createHash('sha256').update(token).digest('hex')") &&
    hostAgentCredentialsSource.includes('installTokenHash: hashAgentInstallToken(installToken)'),
  'Agent install tokens must be hashed before persistence'
)
assert.ok(
  hostAgentCredentialsSource.includes('where: { installTokenHash: tokenHash }') &&
    hostAgentCredentialsSource.includes('installTokenUsedAt: null') &&
    hostAgentCredentialsSource.includes('installTokenExpiresAt: { gte: new Date() }') &&
    hostAgentCredentialsSource.includes('if (updated.count !== 1)'),
  'Agent install-token consumption must be conditional on unused and unexpired state'
)
assert.ok(
  hostAgentCredentialsSource.includes('installTokenHash: null') &&
    hostAgentCredentialsSource.includes('installTokenExpiresAt: null') &&
    hostAgentCredentialsSource.includes('installTokenUsedAt: new Date()'),
  'Agent install-token consumption must clear the token hash and mark used-at'
)

const releaseWorkflowSource = readFileSync(resolve(__dirname, '../../.github/workflows/release.yml'), 'utf8')
const installPanelSource = readFileSync(resolve(__dirname, '../../scripts/install-panel.sh'), 'utf8')
const initEnvSource = readFileSync(resolve(__dirname, '../../scripts/init-env.sh'), 'utf8')

assert.ok(
  agentRouteSource.includes('async function fetchGitHubWithRetry(') &&
    agentRouteSource.includes("headers.get('x-ratelimit-remaining') === '0'") &&
    agentRouteSource.includes("headers?.get('retry-after')") &&
    agentRouteSource.includes('isRetryableGitHubResponse(response.status, response.headers)'),
  'Agent release GitHub requests must retry rate limits with Retry-After-aware backoff instead of failing on the first 403'
)
assert.ok(
  agentRouteSource.includes('INCUDAL_AGENT_RELEASE_TOKEN 提高限额') &&
    agentRouteSource.includes('serving stale Agent release manifest'),
  'Agent release fetch failures must hint at the token and keep serving a stale manifest while GitHub is unavailable'
)
assert.ok(
  releaseWorkflowSource.includes('INCUDAL_AGENT_RELEASE_TOKEN=${{ github.token }}') &&
    installPanelSource.includes('set_env_if_missing "INCUDAL_AGENT_RELEASE_TOKEN" "${INCUDAL_AGENT_RELEASE_TOKEN:-}"') &&
    initEnvSource.includes('set_env_if_missing "INCUDAL_AGENT_RELEASE_TOKEN" "${INCUDAL_AGENT_RELEASE_TOKEN:-}"'),
  'fresh-install verification must install the panel with an authenticated GitHub token so the Agent release lookup is not rate limited'
)

console.log('agent install command guard tests passed')
