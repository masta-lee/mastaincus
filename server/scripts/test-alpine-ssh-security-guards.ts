import assert from 'node:assert/strict'
import { readFileSync, mkdtempSync, writeFileSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { spawnSync } from 'node:child_process'
import { generateContainerConfig } from '../src/lib/incus-config-container.js'
import { generateVmConfig } from '../src/lib/incus-config-vm.js'
import { alpineSshSecurityScript, assertAlpineSshSecurityInspection } from '../src/lib/alpine-ssh-security.js'
import { alpinePythonPackagePreparation } from '../src/lib/alpine-python-init.js'

for (const branch of ['3.19', '3.20', '3.21', '3.22', '3.23', '3.24', '3.25']) {
  for (const generate of [generateContainerConfig, generateVmConfig]) {
    const data = generate({ instanceName: 'alpine-ssh-guard', imageAlias: `images:alpine/${branch}/cloud`, rootPassword: 'isolated-existing-password' }).configPayload['user.user-data']
    assert.ok(data.includes('alpine_ssh_security_update install') && data.includes('alpine_ssh_minimum'), 'both initializers install and verify the official patch')
    assert.ok(data.includes('PasswordAuthentication yes') && data.includes('ssh_pwauth: true'))
    assert.ok(!data.includes('--allow-untrusted') && !data.includes('s/https:/http:/'))
    assert.ok(!data.includes('echo "PasswordAuthentication no"') && !data.includes('PasswordAuthentication no/'))
    assert.ok(data.includes('prepare_alpine_python_packages') && data.includes('python3-ndbm'), 'fresh Alpine container and VM align Python before split-package dependency installation')
    // Both generators retain Alpine password login and verify parsed policy.
    if (generate === generateVmConfig) assert.ok(data.includes('passwordauthentication yes$'))
  }
}
for (const [release, expected] of [
  ['3.25.0', 0], ['3.25.1', 0], ['3.25.10', 0], ['3.25.0_alpha1', 1], ['3.25.0_rc1', 1],
  ['edge', 1], ['3.25', 1], ['3.25.01', 1], ['3.25.1\nedge', 1], ['3.25.1;exit 0', 1],
] as const) {
  const quoted = "'" + release.replaceAll("'", "'\"'\"'") + "'"
  const run = spawnSync(process.platform === 'win32' ? 'C:/Program Files/Git/bin/bash.exe' : '/bin/sh', ['-s'], {
    input: alpineSshSecurityScript + '\nalpine_ssh_stable_release 3.25 ' + quoted + '\n',
    encoding: 'utf8', windowsHide: true, timeout: 10000,
  })
  assert.equal(run.status, expected, 'stable 3.25 is supported without accepting development or malformed releases: ' + release)
}
assert.ok(!alpineSshSecurityScript.includes('/alpine/edge/'), 'all supported stable releases use their original signed branch')
for (const mode of ['clean', 'partial', 'repair-failed', 'no-python']) {
  const shell = spawnSync(process.platform === 'win32' ? 'C:/Program Files/Git/bin/bash.exe' : '/bin/sh', [], {
    input: `set -eu\n${alpinePythonPackagePreparation}\n` + `
trace=''
apk() {
  if [ "$1" = info ]; then [ '${mode}' != no-python ] && [ "$3" = python3 ]; return; fi
  trace="$trace $5"
  if [ "$5" = upgrade ]; then [ '${mode}' = clean ]; else [ '${mode}' != repair-failed ]; fi
}
if prepare_alpine_python_packages; then result=ok; else result=failed; fi
printf '%s|%s' "$result" "$trace"
`, encoding: 'utf8', windowsHide: true
  })
  assert.equal(shell.status, 0, shell.stderr)
  const expected = mode === 'clean' ? 'ok| upgrade' : mode === 'partial' ? 'ok| upgrade fix' : mode === 'repair-failed' ? 'failed| upgrade fix' : 'ok|'
  assert.equal(shell.stdout, expected)
}
assert.doesNotThrow(() => assertAlpineSshSecurityInspection('INCUDAL_SSH_NOT_ALPINE\n'))
assert.doesNotThrow(() => assertAlpineSshSecurityInspection('INCUDAL_ALPINE_SSH_FIXED\n'))
for (const output of ['', 'apk unavailable', 'prefix INCUDAL_ALPINE_SSH_FIXED', 'INCUDAL_ALPINE_SSH_UNPATCHED']) {
  assert.throws(() => assertAlpineSshSecurityInspection(output))
}
assert.ok(alpineSshSecurityScript.includes('--repositories-file') && alpineSshSecurityScript.includes('openssh-server~'))
const solverFixture = mkdtempSync(join(tmpdir(), 'incudal-ssh-targeted-solver-'))
try {
  const fixturePath = process.platform === 'win32'
    ? solverFixture.replaceAll('\\', '/').replace(/^([A-Za-z]):/, (_, drive) => '/' + drive.toLowerCase())
    : solverFixture
  writeFileSync(join(solverFixture, 'apk'), `#!/bin/sh
printf '%s\\n' "$*" >> "$SOLVER_TRACE"
case " $* " in
  *' add '*) [ "$SOLVER_CASE" != add-failed ] || exit 73 ;;
  *' upgrade '*) [ "$SOLVER_CASE" != upgrade-failed ] || exit 74 ;;
  *) exit 95 ;;
esac
`, { mode: 0o755 })
  const atoms = ['openssh-server~10.0_p1', 'openssh-server-common~10.0_p1', 'openssh-keygen~10.0_p1']
  for (const [scenario, requested, expectedStatus, expectedCalls] of [
    ['ok', atoms, 0, 2], ['add-failed', atoms, 73, 1], ['upgrade-failed', atoms, 74, 2],
    ['empty', [], 1, 0], ['unknown', ['busybox~1.37'], 1, 0], ['invalid-series', ['openssh-server~10.0_p1;unsafe'], 1, 0]
  ] as const) {
    const trace = join(solverFixture, scenario + '.trace')
    const run = spawnSync(process.platform === 'win32' ? 'C:/Program Files/Git/bin/bash.exe' : '/bin/sh',
      ['-s', '--', ...requested], { input: alpineSshSecurityScript + '\nalpine_ssh_targeted_upgrade /tmp/ssh-signed-repositories "$@"\n',
        env: { ...process.env, PATH: fixturePath + (process.platform === 'win32' ? ';' : ':') + process.env.PATH,
          SOLVER_TRACE: fixturePath + '/' + scenario + '.trace', SOLVER_CASE: scenario },
        encoding: 'utf8', windowsHide: true, timeout: 10000 })
    assert.equal(run.status, expectedStatus, run.stdout + run.stderr)
    const calls = expectedCalls ? readFileSync(trace, 'utf8').trim().split('\n') : []
    assert.equal(calls.length, expectedCalls)
    if (calls[0]) assert.equal(calls[0], '--repositories-file /tmp/ssh-signed-repositories add --no-cache ' + atoms.join(' '))
    if (calls[1]) assert.equal(calls[1], '--repositories-file /tmp/ssh-signed-repositories upgrade --no-cache openssh-server openssh-server-common openssh-keygen')
    assert.ok(calls.every(call => !call.includes('--upgrade') && !call.includes('--available')))
  }
} finally {
  assert.equal(resolve(solverFixture).startsWith(resolve(tmpdir()) + (process.platform === 'win32' ? '\\' : '/')), true)
  rmSync(solverFixture, { recursive: true, force: true })
}
assert.ok(alpineSshSecurityScript.includes('rc-service sshd reload') && !alpineSshSecurityScript.includes('sshd restart'))
assert.ok(alpineSshSecurityScript.includes('/proc/$alpine_ssh_pid/maps') && alpineSshSecurityScript.includes('(deleted)') && alpineSshSecurityScript.includes('/proc/$alpine_ssh_pid/ns/pid') && alpineSshSecurityScript.includes('/proc/$alpine_ssh_pid/root'), 'listener receipt verifies same-root executable library mappings as well as the installed binary')
assert.ok(alpineSshSecurityScript.includes('flock -w 2 9'),'allow bounded acquisition after BusyBox watchdog exits, without releasing a live inherited lock')
assert.ok(alpineSshSecurityScript.includes('cmp -s') && !alpineSshSecurityScript.includes('chpasswd') && !/^\s*ssh-keygen\b/m.test(alpineSshSecurityScript))
const delivery = readFileSync(new URL('../src/services/dedicated-delivery.ts', import.meta.url), 'utf8')
assert.ok(delivery.indexOf('assertAlpineSshSecurityInspection(result.stdout)') < delivery.indexOf('await checkSshLogin(publicIp'))
const hostRoute = readFileSync(new URL('../src/routes/hosts.ts', import.meta.url), 'utf8')
assert.ok(hostRoute.includes("script.replace('# INJECT_ALPINE_SSH_SECURITY', () => securityScript)"))
// Exercise the same public tsx API and real preflight import as the native
// entry without requiring Docker. Node's raw register(tsx/esm) is rejected.
const nativeSource=readFileSync(new URL('../../scripts/test-alpine-ssh-native.mjs',import.meta.url),'utf8')
const revisionStart = nativeSource.indexOf('function assertPatchedRevision(')
const revisionEnd = nativeSource.indexOf('const branch =', revisionStart)
assert.ok(revisionStart >= 0 && revisionEnd > revisionStart)
const assertPatchedRevision = new Function('assert', nativeSource.slice(revisionStart, revisionEnd) + '; return assertPatchedRevision')(assert)
for (const [installed, minimum, comparison] of [
  ['10.0_p1-r11', '10.0_p1-r11', '='], ['10.0_p1-r12', '10.0_p1-r11', '>'],
  ['10.2_p1-r2', '10.2_p1-r1', '>'], ['9.6_p1-r4', '9.6_p1-r3', '>'],
  ['10.6_p2-r0', '10.6_p2-r0', '='], ['10.6_p2-r1', '10.6_p2-r0', '>']
]) assert.doesNotThrow(() => assertPatchedRevision(installed, minimum, comparison))
for (const [installed, minimum, comparison] of [
  ['10.0_p1-r10', '10.0_p1-r11', '<'], ['10.0_p1-r11', '10.0_p1-r11', ''],
  ['10.0_p1-r12', '10.0_p1-r11', 'invalid'], ['10.2_p1-r2', '10.0_p1-r11', '>'],
  ['10.0_p1-r12-extra', '10.0_p1-r11', '>'], ['10.0_p1-r12', 'invalid', '>']
]) assert.throws(() => assertPatchedRevision(installed, minimum, comparison))
assert.ok(nativeSource.includes("'apk', 'version', '-t', installedRevision, fixedRevision"),
  'the native check compares actual APK revisions without accepting a different series or lowering the original security minimum')
const accountChangeStart = nativeSource.indexOf('function accountChanges(')
const accountChangeEnd = nativeSource.indexOf('const accountSnapshot =', accountChangeStart)
assert.ok(accountChangeStart >= 0 && accountChangeEnd > accountChangeStart)
const accountChanges = new Function('assert', nativeSource.slice(accountChangeStart, accountChangeEnd) + '; return accountChanges')(assert)
const beforeAccounts = { passwd: 'root:x:0:0:root:/root:/bin/sh\n', shadow: 'root:PRIVATE_OLD_HASH:1:0:99999:7:::\n', group: 'root:x:0:\n' }
const afterAccounts = { ...beforeAccounts, shadow: 'root:PRIVATE_NEW_HASH:2:0:99999:7:::\n', group: beforeAccounts.group + 'sshd:x:22:\n' }
// Diagnostics identify changed fields without publishing either account row.
const changes = accountChanges(beforeAccounts, afterAccounts)
assert.deepEqual(changes, [
  { file: 'shadow', account: 'root', added: false, removed: false, changedFields: [1, 2] },
  { file: 'group', account: 'sshd', added: true, removed: false, changedFields: [] }
])
assert.ok(!JSON.stringify(changes).includes('PRIVATE'))
assert.deepEqual(accountChanges(beforeAccounts, beforeAccounts), [])
const nativeBootstrap=nativeSource.split("assert.equal(process.platform, 'linux'")[0]
const bootstrap=spawnSync(process.execPath,['--input-type=module','--eval',nativeBootstrap+
  '\nassert.ok(alpineSshPreflightScript.includes("MemAvailable"));assert.equal(readAlpineSshPreflight("INCUDAL_SSH_PREFLIGHT aarch64 262144 0 262144 1024 0 0").status,"verified")'],
  {cwd:new URL('../../scripts/',import.meta.url),encoding:'utf8',windowsHide:true})
assert.equal(bootstrap.status,0,bootstrap.stdout+bootstrap.stderr)
console.log('PASS Alpine SSH guards: signed same-branch patch, password policy, missing inspection refusal, reload and identity preservation')
