import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { createHash, randomUUID } from 'node:crypto'
import { setTimeout as delay } from 'node:timers/promises'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { createRequire } from 'node:module'
import { readFileSync } from 'node:fs'
import ssh2 from '../server/node_modules/ssh2/lib/index.js'
const requireFromServer = createRequire(new URL('../server/package.json', import.meta.url))
const { tsImport } = await import(pathToFileURL(requireFromServer.resolve('tsx/esm/api')).href)
const { alpineSshPreflightScript, readAlpineSshPreflight } = await tsImport('../server/src/lib/alpine-ssh-preflight.ts', import.meta.url)
const { Client } = ssh2
const root = fileURLToPath(new URL('..', import.meta.url)).replace(/\/$/, '')

assert.equal(process.platform, 'linux', 'Native Alpine test requires disposable Linux and Docker')
const baselines = {
  '3.19': ['9.6_p1-r2', '9.6_p1-r3'], '3.20': ['9.7_p1-r5', '9.7_p1-r6'],
  '3.21': ['9.9_p2-r0', '9.9_p2-r1'], '3.22': ['10.0_p1-r10', '10.0_p1-r11'],
  '3.23': ['10.2_p1-r0', '10.2_p1-r1'], '3.24': ['10.3_p1-r1', '10.3_p1-r2'],
  '3.25': ['10.6_p2-r0', '10.6_p2-r0']
}
function assertPatchedRevision(installed, minimum, comparison) {
  assert.match(installed, /^[0-9][0-9A-Za-z._]*-r[0-9]+$/)
  assert.match(minimum, /^[0-9][0-9A-Za-z._]*-r[0-9]+$/)
  assert.equal(installed.replace(/-r[0-9]+$/, ''), minimum.replace(/-r[0-9]+$/, ''),
    'the signed update must remain in the verified Alpine OpenSSH package series')
  assert.ok(comparison === '=' || comparison === '>',
    'the installed revision must contain the required security fix')
}
const branch = process.argv[2] || '3.22'
assert.ok(baselines[branch], 'Test branch needs a verified official patch baseline')
const [oldRevision, fixedRevision] = baselines[branch]
const name = `incudal-alpine-ssh-${randomUUID().slice(0, 8)}`
const docker = (args, input) => execFileSync('docker', args, { input, encoding: 'utf8', timeout: 120000, maxBuffer: 4 * 1024 * 1024 })
const password = 'Native-Alpine-Original-Password-Only-2026!'
let connection, echoStream, sftp, file, pump, pumpError, pumping = true, echoClosed = false, transferClosed = false
let accountBaseline, nativePhase = 'prepare'
function accountChanges(before, after) {
  const result = []
  for (const file of ['passwd', 'shadow', 'group']) {
    const rows = text => new Map(text.trim().split('\n').filter(Boolean).map(line => {
      const fields = line.split(':')
      assert.match(fields[0], /^[a-z_][a-z0-9_-]{0,31}$/)
      return [fields[0], fields]
    }))
    const oldRows = rows(before[file]), newRows = rows(after[file])
    for (const account of new Set([...oldRows.keys(), ...newRows.keys()])) {
      const old = oldRows.get(account), current = newRows.get(account)
      if (JSON.stringify(old) === JSON.stringify(current)) continue
      result.push({ file, account, added: !old, removed: !current,
        changedFields: old && current ? Array.from({ length: Math.max(old.length, current.length) }, (_, index) => index)
          .filter(index => old[index] !== current[index]) : [] })
    }
  }
  return result
}
const accountSnapshot = () => Object.fromEntries(['passwd', 'shadow', 'group']
  .map(file => [file, docker(['exec', name, 'cat', '/etc/' + file])]))
const received = []
const sent = []
const blocks = []
try {
  docker(['run', '-d', '--name', name, '-p', '127.0.0.1::2222', '-v', `${root}/server/templates/alpine-ssh-security.sh:/opt/alpine-ssh-security.sh:ro`, '-v', `${root}/server/templates/host-ssh-admission.py:/opt/host-ssh-admission.py:ro`, `alpine:${branch}`, 'sleep', '600'])
  const preflight = docker(['exec','-i',name,'sh','-s'],alpineSshPreflightScript)
  const actualArchitecture=docker(['exec',name,'uname','-m']).trim()
  assert.ok(['x86_64','aarch64'].includes(actualArchitecture))
  assert.match(preflight,new RegExp(`^INCUDAL_SSH_PREFLIGHT ${actualArchitecture} `))
  const preflightResult=readAlpineSshPreflight(preflight)
  assert.ok(['verified','retry'].includes(preflightResult.status),'actual BusyBox preflight must parse; capacity is measured, not assumed')
  const limited=name+'-low-memory'
  try{
    docker(['run','-d','--name',limited,'--memory','64m',`alpine:${branch}`,'sleep','60'])
    assert.equal(readAlpineSshPreflight(docker(['exec','-i',limited,'sh','-s'],alpineSshPreflightScript)).reason,'HARDENING_MEMORY_LOW',
      'real cgroup headroom rejects a low-memory customer without changing its password or resource limit')
  }finally{docker(['rm','-f',limited])}
  // Retired CDN objects are retained byte-for-byte for deterministic regression
  // tests. Hash-check before copying; apk still checks Alpine's trusted signature.
  const archived = JSON.parse(readFileSync(new URL('./fixtures/alpine-ssh/manifest.json', import.meta.url), 'utf8'))[`${branch}:${actualArchitecture}`]
  assert.ok(archived, 'Exact signed baseline must be archived for this tested branch and architecture')
  assert.equal(archived.architecture, actualArchitecture)
  {
    assert.equal(archived.version, oldRevision)
    docker(['exec', name, 'mkdir', '-p', '/opt/old-ssh'])
    for (const packageName of ['openssh-server', 'openssh-server-common', 'openssh-keygen']) {
      const entry = archived.packages[packageName]
      const path = fileURLToPath(new URL(`./fixtures/alpine-ssh/${branch}/${actualArchitecture}/${packageName}.apk`, import.meta.url))
      const data = readFileSync(path)
      assert.equal(data.length, entry.size)
      assert.equal(createHash('sha256').update(data).digest('hex'), entry.sha256)
      docker(['cp', path, `${name}:/opt/old-ssh/${packageName}.apk`])
    }
  }
  // The old revision must still pass the branch's original package trust keys.
  docker(['exec', '-i', name, 'sh', '-s'], `set -eu
apk add --no-cache openrc openssh-server-common-openrc ca-certificates util-linux python3
mkdir -p /opt/old-ssh
for package in openssh-server openssh-server-common openssh-keygen; do
  [ ! -s "/opt/old-ssh/$package.apk" ] || continue
  echo "Missing verified archived baseline: $package" >&2
  exit 1
done
apk add --no-cache /opt/old-ssh/openssh-server.apk /opt/old-ssh/openssh-server-common.apk /opt/old-ssh/openssh-keygen.apk
## Legacy OpenRC expects boot to create its state and exclusive-lock directories.
## This disposable container has no init; do not fabricate a started sshd state.
for state in exclusive started starting stopping inactive wasinactive failed hotplugged scheduled options daemons; do
  mkdir -p "/run/openrc/$state"
done
touch /run/openrc/softlevel
# Docker has no boot runlevel or service-managed networking/cgroups.
printf '%s\\n' 'rc_depend_strict="NO"' 'rc_sys="docker"' 'rc_cgroup_mode="none"' >> /etc/rc.conf
printf '%s\\n' 'root:${password}' | chpasswd
cat > /etc/ssh/sshd_config <<'CONF'
Port 2222
PermitRootLogin yes
PasswordAuthentication yes
PubkeyAuthentication yes
UsePAM no
Subsystem sftp internal-sftp
CONF
ssh-keygen -A
echo 'sshd_disable_keygen="yes"' >> /etc/conf.d/sshd
echo 'rc_need="!net"' >> /etc/conf.d/sshd
if ! rc-service sshd start; then
  ls -ld /run/openrc /run/openrc/exclusive >&2
  rc-service sshd status >&2 || true
  exit 1
fi
`)
  const mapping = docker(['port', name, '2222/tcp']).trim()
  const port = Number(mapping.split(':').at(-1))
  const fingerprint = docker(['exec', name, 'ssh-keygen', '-lf', '/etc/ssh/ssh_host_ed25519_key.pub', '-E', 'sha256']).match(/SHA256:[A-Za-z0-9+/]+/)[0]
  const connect = (candidate, username = 'root') => new Promise((resolve, reject) => {
    const client = new Client()
    client.on('error', error => { client.destroy(); reject(error) })
    client.once('ready', () => resolve(client))
    client.connect({ host: '127.0.0.1', port, username, password: candidate, readyTimeout: 8000,
      algorithms: { serverHostKey: ['ssh-ed25519'] },
      hostVerifier: key => `SHA256:${createHash('sha256').update(key).digest('base64').replace(/=+$/, '')}` === fingerprint })
  })
  connection = await connect(password)
  accountBaseline = accountSnapshot()
  echoStream = await new Promise((resolve, reject) => connection.exec('cat', (error, stream) => error ? reject(error) : resolve(stream)))
  echoStream.on('data', data => received.push(data))
  echoStream.on('close', () => { echoClosed = true })
  sftp = await new Promise((resolve, reject) => connection.sftp((error, value) => error ? reject(error) : resolve(value)))
  sftp.on('close', () => { transferClosed = true })
  file = await new Promise((resolve, reject) => sftp.open('/root/continuous-transfer', 'w', (error, handle) => error ? reject(error) : resolve(handle)))
  pump = (async () => {
    let position = 0
    while (pumping) {
      const token = Buffer.from(`session-${blocks.length}\n`); sent.push(token); echoStream.write(token)
      const block = Buffer.alloc(32768, blocks.length % 251); blocks.push(block)
      await new Promise((resolve, reject) => sftp.write(file, block, 0, block.length, position, error => error ? reject(error) : resolve()))
      position += block.length
      await delay(10)
    }
  })().catch(error => { pumpError = error; pumping = false })
  // Run package update asynchronously so real SSH/SFTP traffic continues.
  nativePhase = 'patch'
  const { execFile } = await import('node:child_process')
  const firstUpdateMarker = oldRevision === fixedRevision ? 'INCUDAL_ALPINE_SSH_ALREADY_FIXED' : 'INCUDAL_ALPINE_SSH_PATCH_INSTALLED'
  await new Promise((resolve, reject) => execFile('docker', ['exec', name, 'sh', '-c', '. /opt/alpine-ssh-security.sh; alpine_ssh_security_update update'], { timeout: 90000 }, (error, stdout) => {
    if (error) { reject(error); return }
    try { assert.match(stdout, new RegExp('^' + firstUpdateMarker + '$', 'm')); resolve() } catch (error) { reject(error) }
  }))
  const fixed = docker(['exec', name, 'apk', 'info', '-v']).split('\n').find(x => /^openssh-server-[0-9]/.test(x))
  assert.match(fixed, /^openssh-server-[0-9][0-9A-Za-z._]*-r[0-9]+$/)
  const installedRevision = fixed.slice('openssh-server-'.length)
  // Official signed repositories can ship later revision-only backports.
  // The archived vulnerable input remains exact; the output must satisfy the
  // same series and security minimum rather than equal the first fixed build.
  assertPatchedRevision(installedRevision, fixedRevision,
    docker(['exec', name, 'apk', 'version', '-t', installedRevision, fixedRevision]).trim())
  const newConnection = await connect(password); newConnection.end()
  // Replaced libcrypto with an unchanged sshd executable must trigger reexec.
  nativePhase = 'library-reload'
  const crypto = docker(['exec', name, 'sh', '-c', 'awk \'$2 ~ /x/ && $6 ~ /libcrypto/ { print $6; exit }\' /proc/$(cat /run/sshd.pid)/maps']).trim()
  assert.match(crypto, /^\/(?:usr\/)?lib\/libcrypto\.so\.[0-9]+$/)
  docker(['exec', name, 'sh', '-c', 'set -e; file="$1"; cp -p "$file" "$file.security-test"; mv "$file.security-test" "$file"', 'sh', crypto])
  assert.equal(docker(['exec', name, 'sh', '-c', '. /opt/alpine-ssh-security.sh; if alpine_ssh_listener_current; then echo stale-wrongly-current; else echo stale-detected; fi']).trim(), 'stale-detected')
  await new Promise((resolve, reject) => execFile('docker', ['exec', name, 'sh', '-c', '. /opt/alpine-ssh-security.sh; alpine_ssh_security_update update'], { timeout: 90000 }, (error, stdout) => {
    if (error) { reject(error); return }
    try { assert.match(stdout, /^INCUDAL_ALPINE_SSH_ALREADY_FIXED$/m); resolve() } catch (error) { reject(error) }
  }))
  docker(['exec', name, 'sh', '-c', '. /opt/alpine-ssh-security.sh; alpine_ssh_listener_current'])
  const libraryReloaded = await connect(password); libraryReloaded.end()
  nativePhase = 'ssh-admission'
  const enrollmentId = randomUUID()
  const normalizedPolicy = output => output.trim().split('\n').map(line => line.replace(/^\S+/, key => key.toLowerCase())).sort()
  const policyBefore = normalizedPolicy(docker(['exec', name, 'sshd', '-T']))
  assert.ok(policyBefore.includes('logingracetime 120') || policyBefore.includes('logingracetime 30'),
    'the native vendor default is either the old 120 seconds or the reviewed 30 seconds')
  const admission = docker(['exec', '-i', name, 'sh', '-s'], `set -eu
printf '%s' '${enrollmentId}' > /etc/incudal-onboarding-id
mkdir -p '/root/.incudal-onboarding/${enrollmentId}'
chmod 700 /root/.incudal-onboarding '/root/.incudal-onboarding/${enrollmentId}'
python3 -I -B -c 'import runpy,sys; scope=runpy.run_path("/opt/host-ssh-admission.py",run_name="incudal-native-admission"); print("INCUDAL_SSH_ADMISSION:"+scope["main"](sys.argv[1]))' '${enrollmentId}'
`)
  assert.match(admission, /^INCUDAL_SSH_ADMISSION:ready$/m)
  const policyAfter = normalizedPolicy(docker(['exec', name, 'sshd', '-T']))
  assert.deepEqual(policyAfter, policyBefore.map(line => line === 'logingracetime 120' ? 'logingracetime 30' : line).sort(),
    'only the unconfigured authentication waiting time may change')
  const admissionConnection = await connect(password); admissionConnection.end()
  assert.ok(!echoClosed && !transferClosed, 'default repair preserves the original SSH and SFTP channels')
  assert.match(docker(['exec', name, 'python3', '-I', '-B', '/opt/host-ssh-admission.py', enrollmentId]), /^INCUDAL_SSH_ADMISSION:ready$/m)
  for (const candidate of ['wrong-original-password', 'x'.repeat(300), 'x'.repeat(1024), '']) {
    await assert.rejects(connect(candidate), 'invalid credentials must be refused after patch')
  }
  await assert.rejects(connect(password, 'incudal-nonexistent-user'))
  await delay(100)
  pumping = false; await pump
  if (pumpError) throw pumpError
  assert.ok(!echoClosed && !transferClosed && blocks.length > 3, 'original SSH and SFTP sessions survive the update')
  echoStream.end()
  await new Promise(resolve => echoStream.once('close', resolve))
  assert.deepEqual(Buffer.concat(received), Buffer.concat(sent), 'continuous SSH byte stream preserved')
  await new Promise((resolve, reject) => sftp.close(file, error => error ? reject(error) : resolve()))
  const expected = createHash('sha256').update(Buffer.concat(blocks)).digest('hex')
  assert.equal(docker(['exec', name, 'sha256sum', '/root/continuous-transfer']).split(' ')[0], expected, 'active SFTP file remains byte-exact')
  const again = docker(['exec', name, 'sh', '-c', '. /opt/alpine-ssh-security.sh; alpine_ssh_security_update update'])
  assert.match(again, /^INCUDAL_ALPINE_SSH_ALREADY_FIXED$/m)
  nativePhase = 'lock-recovery'
  const locks = docker(['exec','-i',name,'sh','-s'],`set -eu
. /opt/alpine-ssh-security.sh
# Real BusyBox timeout watcher may still hold the inherited gate after the
# command returns. Acquisition waits for its actual exit, never force-unlocks.
(exec 9>>/run/incudal-alpine-ssh-security.flock; flock -w 2 9; busybox timeout 20 true)
alpine_ssh_security_update update
# A live inherited lock must survive the death of its original shell.
mkdir -m 700 /run/incudal-alpine-ssh-security.lock
sh -c 'exec 9>>/run/incudal-alpine-ssh-security.flock; flock -w 2 9; IFS=" " read -r p rest < /proc/self/stat; t=$(sed "s/.*) //" /proc/$p/stat); set -- $t; shift 19; t=$1; printf "v2 %s %s %s\\n" "$(cat /proc/sys/kernel/random/boot_id)" "$p" "$t" > /run/incudal-alpine-ssh-security.lock/owner; chmod 600 /run/incudal-alpine-ssh-security.lock/owner; sleep 5 & echo ready > /tmp/incudal-lock-ready; wait' &
owner=$!
while [ ! -f /tmp/incudal-lock-ready ]; do sleep 0.05; done
kill -KILL "$owner"; wait "$owner" 2>/dev/null || true
if alpine_ssh_security_update update; then echo 'live descendant lock accepted'; exit 1; fi
sleep 5
# An incomplete baseline remains blocked even after the descendant exits.
if alpine_ssh_security_update update; then echo 'missing baseline accepted'; exit 1; fi
# Remove only this test's two known fixture files.
rm /run/incudal-alpine-ssh-security.lock/owner /tmp/incudal-lock-ready
rmdir /run/incudal-alpine-ssh-security.lock
mkdir -m 700 /run/incudal-alpine-ssh-security.lock
if alpine_ssh_security_update update; then echo 'unowned legacy lock accepted'; exit 1; fi
rmdir /run/incudal-alpine-ssh-security.lock
alpine_ssh_security_update update
`)
  assert.match(locks,/^INCUDAL_ALPINE_SSH_ALREADY_FIXED$/m)
  // A killed reload after package install must recover on the next update,
  // rather than accepting the new package while serving the deleted old binary.
  nativePhase = 'interrupted-reload'
  const recovery = docker(['exec', '-i', name, 'sh', '-s'], `set -eu
. /opt/alpine-ssh-security.sh
apk add --no-cache /opt/old-ssh/openssh-server.apk /opt/old-ssh/openssh-server-common.apk /opt/old-ssh/openssh-keygen.apk
env sshd_disable_keygen=yes rc-service sshd reload
sleep 1
cp -p /usr/sbin/sshd /usr/sbin/sshd.incudal-reload-fixture
mv /usr/sbin/sshd.incudal-reload-fixture /usr/sbin/sshd
mkdir /tmp/fail-reload-bin
cat > /tmp/fail-reload-bin/rc-service <<'FAIL'
#!/bin/sh
case "$2" in reload) exit 1 ;; *) exec /sbin/rc-service "$@" ;; esac
FAIL
chmod 755 /tmp/fail-reload-bin/rc-service
original_path=$PATH
PATH=/tmp/fail-reload-bin:$PATH
if alpine_ssh_security_update update; then echo 'failed reload was incorrectly accepted'; exit 1; fi
alpine_ssh_assert_fixed
PATH=$original_path
alpine_ssh_security_update update
alpine_ssh_listener_current
`)
  assert.match(recovery, /^INCUDAL_ALPINE_SSH_ALREADY_FIXED$/m)
  const recovered = await connect(password); recovered.end()
  console.log(`PASS native Alpine ${branch} ${docker(['exec', name, 'apk', '--print-arch']).trim()}: signed ${oldRevision}→${installedRevision} patch (minimum ${fixedRevision}); original password/new login; incorrect/long/empty/unknown-user refused; live SSH/SFTP ${blocks.length * 32768} bytes preserved; idempotent check; failed reload recovered with installed patch`)
} catch (error) {
  try {
    if (accountBaseline) console.error('ALPINE_SSH_NATIVE_DIAGNOSTIC ' + JSON.stringify({
      branch, phase: nativePhase, accountChanges: accountChanges(accountBaseline, accountSnapshot()),
      rawAccountDataPrinted: false, originalFailurePreserved: true
    }))
  } catch {} // Diagnostic failures preserve the original test error.
  throw error
} finally {
  pumping = false
  if (pump) await pump.catch(() => {})
  connection?.destroy()
  try { docker(['rm', '-f', name]) } catch {}
}
