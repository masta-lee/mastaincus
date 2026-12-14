import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { createHash, randomUUID, X509Certificate } from 'node:crypto'
import { readFileSync } from 'node:fs'
import { prisma, closePrismaDatabase } from '../src/db/prisma.js'
import { createInstanceAsync } from '../src/routes/instances.js'
import { generateIncusConfig } from '../src/lib/incus-config-generator.js'
import { getHostById } from '../src/db/hosts.js'
import { getIncusClient, closeAllClients } from '../src/lib/incus/incus-pool.js'
import { execWithOutput } from '../src/lib/incus/incus-instances.js'
import { checkSshLogin } from '../src/lib/dedicated-ssh.js'
import { failPoolProvision } from '../src/services/pool-provisioning.js'
import { syncHostPublicIp } from '../src/services/host-public-ip-sync.js'
import { verifyPublicSshIdentity } from '../src/lib/host-public-ip.js'
import { encryptSensitiveData, decryptSensitiveData } from '../src/lib/security.js'
import { createInstanceTask } from '../src/db/instance-tasks.js'
import { executeTask, reconcileInterruptedRebuilds } from '../src/workers/instanceTaskWorker.js'
import { IncusClient, IncusApiError } from '../src/lib/incus/incus-client.js'
import { HostMaintenanceError } from '../src/lib/host-maintenance-gate.js'
import { transferHostIdentity } from '../src/lib/transfer-host-identity.js'
import { assertRebuildBootReady } from '../src/lib/instance-rebuild-state.js'
import { acceptGuestProtectionStatus } from '../src/lib/guest-network-protection.js'
import { acceptHostProvisioningStatus } from '../src/lib/host-provisioning-tools.js'
import { instanceSshFingerprints, dedicatedIpv6InstallScript } from '../src/lib/incus/dedicated-ipv6.js'
import { reconcilePoolInstanceDns } from '../src/services/pool-resource-reconciliation.js'
import { prepareEmptyPoolDisk, prunePoolDiskImageCache } from '../src/services/pool-disk-preparation.js'
import { pruneIsolatedPoolImageVolumes } from '../src/lib/pool-disk-isolation-remote.js'
import { waitForNativePoolPreparation } from './lib/native-pool-readiness.js'
import { requestInstanceDeletion, processInstanceDeletion, instanceDeletionResult } from '../src/services/instance-deletion.js'
import { processPoolCleanup, readPoolCleanup } from '../src/services/host-pool-cleanup.js'
import { advisoryTransactionLock, USER_BALANCE_LOCK_NAMESPACE } from '../src/db/advisory-locks.js'
import { poolCapacityReady } from '../src/lib/pool-stock.js'
import { presetQuota } from '../src/lib/onboarding-resources.js'

assert.equal(process.env.GITHUB_ACTIONS, 'true')
assert.equal(process.env.RUNNER_ENVIRONMENT, 'github-hosted')
assert.equal(process.platform, 'linux')
const database = new URL(process.env.DATABASE_URL!)
assert.equal(database.hostname, '127.0.0.1')
assert.ok(database.pathname.endsWith('_pool_test'))
const cert = readFileSync('/var/lib/incus/server.crt', 'utf8')
const user = await prisma.user.create({ data: { username: `native-${randomUUID()}`, role: 'admin', balance: 100, passwordHash: 'unusable-native-fixture' } })
const batch = await prisma.hostOnboardingBatch.create({ data: { id: randomUUID(), createdById: user.id, name: 'native-pool', accountLabel: 'disposable', defaults: {} } })
const resourcePreset = process.arch === 'arm64' ? 'ARM1C' : 'E2'
const quota = presetQuota(resourcePreset)
const host = await prisma.host.create({ data: { userId: user.id, name: 'native-incus', url: 'https://127.0.0.1:18443',
  certPath: process.env.INCUDAL_PROVISIONING_CERT!, keyPath: process.env.INCUDAL_PROVISIONING_KEY!,
  serverCertificate: cert, serverFingerprint: new X509Certificate(cert).fingerprint256,
  singleTenant: true, status: 'online', isInstalled: true, instanceType: 'container', architecture: process.arch === 'arm64' ? 'aarch64' : 'x86_64',
  resourcePreset,
  cpuAllowanceMax: quota.cpuAllowanceMax, memoryMax: Math.max(1024, quota.memoryMax), customerDiskGiB: 4, storageSize: 12,
  natPublicIp: '11.0.0.99', natBindIp: '11.0.0.99', natPortStart: 1, natPortEnd: 65535,
  portProtocol: 'tcp_udp', portProtocolRevision: 1, portProtocolApplied: 'tcp_udp', portProtocolAppliedRevision: 1,
  onboardingNode: { create: { batchId: batch.id, name: 'native-pool-node', publicIp: '11.0.0.99', managementIp: '10.253.240.2',
    sshPort: 22, sshFingerprint: 'SHA256:' + createHash('sha256').update(Buffer.from(readFileSync('/etc/ssh/ssh_host_ed25519_key.pub', 'utf8').split(/\s+/)[1], 'base64')).digest('base64').replace(/=+$/, ''),
    status: 'succeeded', step: 'done', credentialsExpireAt: new Date(0) } },
  agent: { create: { agentId: randomUUID(), secretHash: 'unused-native', secretEncrypted: 'unused-native', enabled: true } },
  storagePools: { create: { name: 'payincus-pool', driver: 'btrfs', purpose: 'instance_data' } }
} })
assert.equal(poolCapacityReady(host), true, 'native host fixture must meet the original architecture and capacity checks')
let refreshTimer: ReturnType<typeof setInterval> | undefined
let refreshing = false
let nativeRefundBuyerId: number | undefined, nativeRefundPackageId: number | undefined
const updateRealReceipts = async () => {
  if (refreshing) return
  refreshing = true
  try {
    const report = JSON.parse(readFileSync(process.env.INCUDAL_POOL_GUARD_REPORT!, 'utf8'))
    const now = Date.now()
    const guest = acceptGuestProtectionStatus(report.guestProtectionStatus, now, now)
    const tools = acceptHostProvisioningStatus(report.hostProvisioningStatus, now, now)
    if (!guest?.applied || !tools?.ready || !tools.diskTools) return
    await prisma.hostAgent.update({ where: { hostId: host.id }, data: { version: 'native-current', lastSeenAt: new Date(now),
      capabilities: ['guest-network-protection-v1', 'host-provisioning-tools-v1', 'ingress-port-protocol-v1', 'dedicated-ipv6-v1'],
      lastReport: { guestProtectionStatus: guest, hostProvisioningStatus: tools } } })
  } finally { refreshing = false }
}

try {
  const transport = await getIncusClient((await getHostById(host.id))!)
  const verifyNativeSsh = async (name: string, password: string) => {
    try {
      await checkSshLogin('11.0.0.99', password, await instanceSshFingerprints(transport, name))
    } catch (error) {
      // Capture the guest and NAT state before disposable-runner cleanup. A
      // completed task must not hide a later service or forwarding regression.
      for (const command of [
        ['incus', ['exec', name, '--', 'sh', '-c', 'systemctl status ssh.service payincus-image-bootstrap.service cloud-final.service systemd-networkd.service --no-pager; journalctl -u ssh.service -u payincus-image-bootstrap.service -u systemd-networkd.service -b --no-pager -n 75; ip -4 addr; ip -4 route; ss -lntp; ls -l /var/lib/incudal; true']],
        ['sh', ['-c', 'incus network forward list incusbr0 --format=json; ip -4 route; ip neigh show; nft list ruleset; timeout 6 ssh-keyscan -T 3 11.0.0.99 2>&1; true']]
      ] as const) {
        try {
          const output = execFileSync(command[0], [...command[1]], { encoding: 'utf8', timeout: 15000, maxBuffer: 131072 })
          console.log(output.replaceAll(password, '[redacted]').replace(/(password|passwd|secret|token)[^\n]*/gi, '[redacted line]'))
        } catch { console.log('Native post-rebuild SSH diagnostics unavailable') }
      }
      throw error
    }
  }
  for (let attempt = 0; attempt < 40; attempt++) {
    await updateRealReceipts()
    if ((await prisma.hostAgent.findUniqueOrThrow({ where: { hostId: host.id } })).lastSeenAt) break
    await new Promise(resolve => setTimeout(resolve, 1000))
  }
  refreshTimer = setInterval(() => { void updateRealReceipts().catch(() => undefined) }, 1000)
  assert.equal(await waitForNativePoolPreparation(() => prepareEmptyPoolDisk(host.id)),true,'old empty pool converts automatically on both architectures')
  const node = await prisma.hostOnboardingNode.findUniqueOrThrow({ where: { hostId: host.id } })
  let addressVerifications = 0
  const ipDependencies = {
    peers: async () => [{ nodeId: node.id, managementIp: node.managementIp!, publicIp: '11.0.0.99', endpoint: '11.0.0.99:51820',
      lastHandshakeAt: Math.floor(Date.now() / 1000), connected: true }],
    connect: async () => transport,
    fingerprints: async () => { throw new Error('IP patrol must not probe an unfinished customer SSH') },
    verify: async (...args: Parameters<typeof verifyPublicSshIdentity>) => { addressVerifications++; return verifyPublicSshIdentity(...args) }
  }
  assert.equal((await syncHostPublicIp(host.id, {}, ipDependencies)).blocked, false)
  for (const [index, image] of ['alpine/3.24/cloud', 'alpine/3.21/tinycloud', 'debian/14/cloud', 'ubuntu/24.04/cloud', 'rockylinux/9/cloud', 'almalinux/9/cloud', 'centos/9-Stream/cloud'].entries()) {
    if (process.env.INCUDAL_NATIVE_IMAGE && image !== process.env.INCUDAL_NATIVE_IMAGE) continue
    const name = `native-delivery-${index}`, password = randomUUID() + '-Aa1!', ip = `10.10.1.${100 + index}`
    const generated = generateIncusConfig({ instanceName: name, imageAlias: `images:${image}`, rootPassword: password,
      type: 'container', networkMode: 'nat', network: { ipAddress: `${ip}/22`, gateway: '10.10.0.1', dns: ['10.10.0.1'] } })
    const order = await prisma.poolOrder.create({ data: { id: randomUUID(), userId: user.id, requestHash: name, totalCents: 0 } })
    const instance = await prisma.instance.create({ data: { userId: user.id, hostId: host.id, incusId: name, name,
      image: `images:${image}`, status: 'creating', networkMode: 'nat', cpu: 100, memory: 1024, disk: 4096, portLimit: 0, dedicatedIpv4: true, purchaseBatchId: order.id,
      rootPassword: encryptSensitiveData(password), expiresAt: new Date(Date.now() + 86400000) } })
    await prisma.host.update({ where: { id: host.id }, data: { cpuUsed: 100, memoryUsed: 1024, diskUsed: 4096 } })
    await prisma.instanceBillingRecord.create({ data: { userId: user.id, instanceId: instance.id, type: 'newPurchase', amount: 0,
      months: 1, periodStart: new Date(), periodEnd: new Date(Date.now() + 86400000) } })
    const beforeVerification = addressVerifications
    // Real IP patrol after the paid pool claim but before the new guest is
    // deliverable. This reproduced the owner's #33 failure in v1.8.9.
    assert.equal((await syncHostPublicIp(host.id, {}, ipDependencies)).blocked, false)
    assert.equal(addressVerifications, beforeVerification)
    const patrolDuringCreation = (async () => {
      await new Promise(resolve => setTimeout(resolve, 5000))
      const current = await prisma.instance.findUniqueOrThrow({ where: { id: instance.id } })
      if (current.status === 'creating') {
        assert.equal((await syncHostPublicIp(host.id, {}, ipDependencies)).blocked, false)
      }
    })()
    const diagnostics = setInterval(() => {
      try {
        const output = execFileSync('incus', ['exec', name, '--', 'sh', '-c',
          'cloud-init status --long; cloud-init schema --system; cat /var/lib/cloud/instance/scripts/runcmd; grep -E \"runcmd|scripts-user|ERROR|failed|WARN\" /var/log/cloud-init.log | tail -n 20; grep -E \"INCUDAL_INIT|INCUDAL_SETUP|error|Error|not found|Missing|failed|apt|Get:|Hit:|sshd|Permission\" /var/log/cloud-init-output.log | tail -n 45; tail -n 15 /var/log/cloud-init-output.log; ls -l /etc/ssl/cert.pem /etc/ssl/certs/ca-certificates.crt /var/lib/incudal /usr/local/bin/incudal-required-init.sh /usr/local/bin/incus-setup.sh; cat /var/lib/incudal/ssh-setup-failed /var/lib/incudal/initialization-failed; head -n 25 /var/lib/incudal/sshd-effective-config; /usr/sbin/sshd -t; /usr/sbin/sshd -T -C user=root,host=localhost,addr=127.0.0.1 | grep -E \"^(passwordauthentication|permitrootlogin) \"; date -u; ps | head -n 16; ps -C dnf -C yum -o pid,ppid,stat,etimes,wchan:24 2>/dev/null || true; for logfile in /var/log/dnf.log /var/log/dnf.librepo.log; do [ ! -f "$logfile" ] || tail -n 25 "$logfile"; done; cat /etc/resolv.conf; cat /sys/class/net/eth0/mtu; python3 -c \"import ssl,urllib.request; print(ssl.get_default_verify_paths()); print(urllib.request.urlopen(\\\"https://dl-cdn.alpinelinux.org/alpine/v3.24/main/\\\", timeout=3).status)\"'],
          { encoding: 'utf8', timeout: 5000, maxBuffer: 32768 })
        console.log(output.replaceAll(password, '[redacted]').replace(/(password|passwd|secret|token)[^\n]*/gi, '[redacted line]'))
      } catch { console.log('Native init diagnostic is not yet available') }
    }, 30000)
    try {
    await createInstanceAsync(instance.id, (await getHostById(host.id))!, { name, image: `images:${image}`, cpu: 100, memory: 1024,
      disk: 4096, storagePool: 'payincus-pool', cloudInitConfig: generated.configPayload, networkMode: 'nat', ipv4Address: ip, autoRemotePort: false }, user.id,
    { cpu: 100, memory: 1024, disk: 4096 })
    } catch (error) {
      try {
        const output = execFileSync('incus', ['exec', name, '--', 'sh', '-c',
          'cloud-init status --long; cat /var/lib/cloud/data/result.json; tail -n 70 /var/log/cloud-init-output.log; ls -l /var/lib/incudal /usr/local/bin/incudal-required-init.sh'],
          { encoding: 'utf8', timeout: 10000, maxBuffer: 65536 })
        console.log(output.replaceAll(password, '[redacted]').replace(/(password|passwd|secret|token)[^\n]*/gi, '[redacted line]'))
      } catch { console.log('Native initialization diagnostics unavailable after cleanup') }
      throw error
    } finally { clearInterval(diagnostics); await patrolDuringCreation }
    assert.equal((await prisma.instance.findUniqueOrThrow({ where: { id: instance.id } })).status, 'running')
    assert.equal((await prisma.instance.findUniqueOrThrow({ where: { id: instance.id } })).dedicatedNetworkReady, true)
    let verified = false
    const sshDeadline = Date.now() + 180000
    for (let attempt = 0; Date.now() < sshDeadline; attempt++) {
      try {
        const inspection = await execWithOutput(transport, name, ['sh', '-c',
          'test -f /var/lib/incudal/initialization-ready && for key in /etc/ssh/ssh_host_*_key.pub; do ssh-keygen -lf "$key" -E sha256; done'], {}, 10000)
        assert.equal((inspection.metadata as { return?: number }).return, 0)
        const pins = inspection.stdout.match(/SHA256:[A-Za-z0-9+/]+/g) || []
        assert.ok(pins.length)
        await checkSshLogin('11.0.0.99', password, pins)
        verified = true
        break
      } catch (error) {
        if (attempt % 5 === 0) console.log(`Native ${image} SSH verification attempt ${attempt}: ${error instanceof Error ? error.message.replaceAll(password, '[redacted]') : 'unverified'}`)
        await new Promise(resolve => setTimeout(resolve, 3000))
      }
    }
    assert.equal(verified, true, `${image}: generated initialization and real password SSH`)
    await prunePoolDiskImageCache(host.id)
    const cachedVolumes = await transport.request<Array<{type:string}>>('GET','/1.0/storage-pools/payincus-pool/volumes?recursion=1&all-projects=true')
    assert.ok(!cachedVolumes.some(volume => volume.type === 'image'), 'optimized image cache cannot reserve customer disk capacity')
    const pinnedKeys = await instanceSshFingerprints(transport, name)
    execFileSync('/tmp/incudal-resource-tests', ['-test.run', '^TestNativeGuestResourceVisibility$', '-test.v'],
      {env:{...process.env,INCUDAL_NATIVE_VISIBILITY_GUEST:name},stdio:'inherit',timeout:40000})
    execFileSync('incus',['file','push','/tmp/incudal-resource-tests',name+'/root/incudal-resource-tests'],{timeout:10000})
    execFileSync('incus',['exec',name,'--','env','INCUDAL_GUEST_SYSINFO_TEST=1','/root/incudal-resource-tests','-test.run','^TestGuestSysinfoLimit$','-test.v'],{stdio:'inherit',timeout:15000})
    const resourceMemory = await execWithOutput(transport, name, ['sh', '-c', 'head -n 1 /proc/meminfo; cat /sys/fs/cgroup/memory.max'], {}, 5000)
    assert.equal((resourceMemory.metadata as {return?:number}).return,0)
    const disk = await execWithOutput(transport, name, ['/bin/sh', '-c', 'stat -f -c "%S %b" /'], {}, 5000)
    assert.equal((disk.metadata as {return?:number}).return,0)
    const [blockSize, blocks] = disk.stdout.trim().split(/\s+/).map(BigInt)
    assert.equal(blockSize * blocks, 4n * 1024n ** 3n, 'guest sees its 4GiB filesystem, not the 12GiB pool')
    assert.match(resourceMemory.stdout,/^MemTotal:\s+1048576 kB/m,'LXCFS must show the 1024 MiB guest rather than host physical memory')
    assert.match(resourceMemory.stdout,/\b1073741824\b/,'cgroup hard limit must be exactly 1024 MiB')
    const scanned = await execWithOutput(transport, name, ['sh', '-c',
      'set -eu; directory=$(mktemp -d); trap \'rm -f "$directory/keys"; rmdir "$directory"\' EXIT; ssh-keyscan -T 4 127.0.0.1 > "$directory/keys" 2>/dev/null; ssh-keygen -lf "$directory/keys" -E sha256'], {}, 15000)
    assert.equal((scanned.metadata as { return?: number }).return, 0)
    const scannedKeys = scanned.stdout.match(/SHA256:[A-Za-z0-9+/]+/g) || []
    assert.ok(scannedKeys.length && scannedKeys.every(key => pinnedKeys.includes(key)), `${image}: every OpenSSH host key is pinned, including newly supported algorithms`)
    const probeTools = await execWithOutput(transport, name, ['sh', '-c', 'set -e; for tool in ssh ssh-keyscan ssh-keygen timeout; do command -v "$tool"; done; command -v curl || command -v python3'], {}, 5000)
    assert.equal((probeTools.metadata as { return?: number }).return, 0, `${image}: IPv4-only controller guest IPv6 probe tools are installed`)
    if (image === 'alpine/3.21/tinycloud') {
      const command = async (script: string, timeout = 15000) => {
        const result = await execWithOutput(transport, name, ['/bin/sh', '-c', `set -e\n${script}`], {}, timeout)
        const diagnostics = `${result.stdout}\n${result.stderr}`.replaceAll(password, '[redacted]')
          .replace(/(password|passwd|secret|token)[^\n]*/gi, '[redacted line]').slice(-4096)
        assert.equal((result.metadata as { return?: number }).return, 0,
          `${image}: native guest command failed\n${diagnostics}`)
        return result.stdout
      }
      await command('command -v resolvconf; test ! -L /etc/runlevels/default/dhcpcd; grep -q "^nameserver " /etc/resolv.conf')
      const initialization = await command('stat -c %Y /var/lib/incudal/initialization-ready')
      // Reproduce the old generator's extra global DHCP client in this
      // disposable guest, then exercise automatic repair without a reboot.
      await command("printf '\\n# rc-update add dhcpcd default\\n' >> /usr/local/bin/incudal-required-init.sh; rc-update add dhcpcd default; apk del openresolv")
      execFileSync('incus', ['restart', name, '--force'], { timeout: 30000 })
      let leaseReady = false
      for (let attempt = 0; attempt < 40; attempt++) {
        try {
          await command('grep -q "^nameserver " /run/dhcpcd/hook-state/resolv.conf/eth0.dhcp; test -s /run/dhcpcd/pid; test -s /run/dhcpcd/eth0.pid')
          leaseReady = true; break
        } catch { await new Promise(resolve => setTimeout(resolve, 1500)) }
      }
      assert.equal(leaseReady, true, 'old duplicate DHCP processes and lease exist')
      await command(': > /etc/resolv.conf')
      const oldBoot = await command('cat /proc/sys/kernel/random/boot_id')
      assert.equal(await reconcilePoolInstanceDns(instance.id),true,'normal pool maintenance repairs DNS on IPv4-only hosts')
      await command('set -x; command -v resolvconf; test ! -L /etc/runlevels/default/dhcpcd; grep -q "^nameserver " /etc/resolv.conf; timeout 8 nslookup dl-cdn.alpinelinux.org')
      assert.equal(await command('cat /proc/sys/kernel/random/boot_id'), oldBoot, 'DNS repair does not reboot the guest')
      // A customer-managed symlink must remain a symlink during reconciliation.
      await command('cp /etc/resolv.conf /etc/customer-resolver; rm /etc/resolv.conf; ln -s /etc/customer-resolver /etc/resolv.conf')
      assert.equal(await reconcilePoolInstanceDns(instance.id),true)
      await command('test "$(readlink /etc/resolv.conf)" = /etc/customer-resolver; cmp /etc/resolv.conf /etc/customer-resolver; rm /etc/resolv.conf; mv /etc/customer-resolver /etc/resolv.conf')
      for (let round = 0; round < 2; round++) {
        execFileSync('incus', ['stop', name, '--force'], { timeout: 30000 })
        execFileSync('incus', ['start', name], { timeout: 30000 })
        // Allow late router advertisements, which triggered the old overwrite.
        await new Promise(resolve => setTimeout(resolve, 45000))
        await command('test ! -e /run/dhcpcd/pid; test -s /run/dhcpcd/eth0.pid; grep -q "^nameserver " /etc/resolv.conf; timeout 8 nslookup dl-cdn.alpinelinux.org')
      }
      assert.equal(await command('stat -c %Y /var/lib/incudal/initialization-ready'), initialization)
      assert.deepEqual(await instanceSshFingerprints(transport, name), pinnedKeys)
      await checkSshLogin('11.0.0.99', password, pinnedKeys)
      console.log('PASS real Alpine Tiny Cloud: duplicate DHCP/DNS repair, two subsequent boots, original credentials retained')
    }
    if (image === 'debian/14/cloud') {
      const install = () => execWithOutput(transport, name, ['sh', '-c', dedicatedIpv6InstallScript(null, [])], {}, 20000)
      const configured = await install()
      assert.equal((configured.metadata as { return?: number }).return, 0, 'initial IPv6 service installation')
      // Inject the legacy link after the early repair check, at final unit
      // publication. This deterministically exercises the cloud-final race
      // that left both target links behind on the real Debian image.
      const raced = await execWithOutput(transport, name, ['sh', '-c', `
systemctl() {
  if [ "$1" = cat ] && [ "$2" = cloud-final.service ]; then
    mkdir -p /etc/systemd/system/multi-user.target.wants
    ln -s /etc/systemd/system/payincus-ipv6.service /etc/systemd/system/multi-user.target.wants/payincus-ipv6.service
  fi
  command systemctl "$@"
}
${dedicatedIpv6InstallScript(null, [])}
test ! -e /etc/systemd/system/multi-user.target.wants/payincus-ipv6.service
test -L /etc/systemd/system/cloud-init.target.wants/payincus-ipv6.service
`], {}, 20000)
      assert.equal((raced.metadata as { return?: number }).return, 0, 'final IPv6 publication removes the legacy link created after the early check')
      const baseline = await execWithOutput(transport, name, ['sh', '-c', 'stat -c %Y /var/lib/incudal/initialization-ready'], {}, 5000)
      // Reproduce the shipped old cycle on this disposable guest. Debian's new
      // cloud-final is ordered after multi-user.target, so its boot job is dropped.
      const legacy = await execWithOutput(transport, name, ['sh', '-c',
        'systemctl disable payincus-ipv6.service; sed -i s/WantedBy=cloud-init.target/WantedBy=multi-user.target/ /etc/systemd/system/payincus-ipv6.service; systemctl daemon-reload; systemctl enable payincus-ipv6.service'], {}, 10000)
      assert.equal((legacy.metadata as { return?: number }).return, 0)
      execFileSync('incus', ['restart', name, '--force'], { timeout: 30000 })
      let repaired = false
      for (let attempt = 0; attempt < 40; attempt++) {
        try {
          const repair = await install()
          if ((repair.metadata as { return?: number }).return === 0) { repaired = true; break }
        } catch { /* Guest management comes back after the restart. */ }
        await new Promise(resolve => setTimeout(resolve, 1500))
      }
      assert.equal(repaired, true, 'old circular IPv6 unit automatically repairs and finishes cloud-init after reboot')
      execFileSync('incus', ['restart', name, '--force'], { timeout: 30000 })
      let booted = false
      for (let attempt = 0; attempt < 40; attempt++) {
        try {
          const state = await execWithOutput(transport, name, ['sh', '-c',
            'test -f /var/lib/cloud/instance/boot-finished && systemctl is-active --quiet payincus-ipv6.service && test ! -e /etc/systemd/system/multi-user.target.wants/payincus-ipv6.service && stat -c %Y /var/lib/incudal/initialization-ready'], {}, 6000)
          if ((state.metadata as { return?: number }).return === 0) {
            assert.equal(state.stdout, baseline.stdout, 'recovery must not rerun customer initialization')
            booted = true; break
          }
        } catch { /* Wait for the real second boot. */ }
        await new Promise(resolve => setTimeout(resolve, 1500))
      }
      if (!booted) {
        // Capture fixed service/ordering evidence before the disposable guest
        // is removed. Do not print cloud-init user-data, password or key files.
        const diagnostic = await execWithOutput(transport, name, ['sh', '-c',
          'systemctl show payincus-ipv6.service cloud-final.service cloud-init-main.service cloud-init.target multi-user.target -p Id -p ActiveState -p SubState -p Result -p After -p Before -p Wants -p Requires; systemctl list-jobs --no-pager; journalctl -b -u payincus-ipv6.service -u cloud-final.service --no-pager -n 45; ls -l /etc/systemd/system/cloud-init.target.wants/payincus-ipv6.service /etc/systemd/system/multi-user.target.wants/payincus-ipv6.service; test -f /var/lib/cloud/instance/boot-finished; true'], {}, 15000)
          .catch(() => null)
        if (diagnostic) console.error('Native Debian IPv6 boot diagnostics', diagnostic.stdout.replaceAll(password, '[redacted]'))
      }
      assert.equal(booted, true, 'new IPv6 service boots without a cloud-final ordering cycle')
      assert.deepEqual(await instanceSshFingerprints(transport, name), pinnedKeys, 'host keys are preserved across repair and reboot')
      await checkSshLogin('11.0.0.99', password, pinnedKeys)
      console.log('PASS real Debian reboot: old IPv6/cloud-init cycle repaired, next boot completes, original initialization/password/keys retained')
    }
    if (image === 'alpine/3.24/cloud') {
      // Native Incus failure (not a mocked response) followed by fresh owner
      // consent must unlock and successfully rebuild the same paid instance.
      execFileSync('incus', ['stop', name, '--force'], { timeout: 30000 })
      await prisma.instance.update({ where: { id: instance.id }, data: { status: 'stopped' } })
      const missingAlias = `native-missing-${randomUUID()}`
      const availableAlias = `images:${image}${process.arch === 'arm64' ? '/arm64' : ''}`
      const fixtureImages: Array<{ id: number }> = []
      for (const remoteAlias of [missingAlias, availableAlias]) {
        const seeded = await prisma.systemImage.findUnique({ where: { remoteAlias } })
        if (seeded) { assert.equal(seeded.architecture, host.architecture); assert.equal(seeded.hidden, false); continue }
        fixtureImages.push(await prisma.systemImage.create({ data: {
          name: remoteAlias, remoteAlias, icon: image.startsWith('debian/') ? 'debian' : 'alpine', architecture: host.architecture, instanceType: 'container'
        } }))
      }
      const requestNativeOperation = async (taskType: 'rebuild' | 'stop' | 'start' | 'restart', imageAlias?: string) => {
        const admitted = await createInstanceTask({ instanceId: instance.id, hostId: host.id, userId: user.id, taskType, imageAlias,
          sensitiveAuthorization: { actor: { id: user.id, sid: 'native-acceptance', iat: Math.floor(Date.now() / 1000) }, entry: 'host',
            expectedOwnerId: user.id, expectedIncusId: name, expectedHostIdentity: transferHostIdentity(await prisma.host.findUniqueOrThrow({ where: { id: host.id } })) } })
        const claimed = await prisma.instanceTask.update({ where: { id: admitted.id }, data: { status: 'PROCESSING', startedAt: new Date() } })
        await executeTask(claimed.id, claimed)
        return prisma.instanceTask.findUniqueOrThrow({ where: { id: claimed.id } })
      }
      try {
        const failed = await requestNativeOperation('rebuild', missingAlias)
        assert.equal(failed.status, 'FAILED', failed.error || '')
        assert.equal((failed.replacementState as any).targetPhase, 'rebuild_failed')
        await assert.rejects(assertRebuildBootReady(prisma, instance.id), /重新选择镜像重装/)
        assert.equal(JSON.parse(execFileSync('incus', ['query', `/1.0/instances/${name}/state`], { encoding: 'utf8' })).status, 'Stopped')
        const originalDispatch=IncusClient.prototype.beginMaintenanceAccess
        let localRefusal=false
        IncusClient.prototype.beginMaintenanceAccess=async function(method:string){
          const pending=await prisma.instanceTask.findFirst({where:{instanceId:instance.id,status:'PROCESSING'},orderBy:{id:'desc'}})
          if(!localRefusal&&method==='POST'&&(pending?.replacementState as any)?.targetPhase==='rebuild_prepared'){
            localRefusal=true;throw new HostMaintenanceError()
          }
          return originalDispatch.call(this,method)
        }
        let waiting
        try{waiting=await requestNativeOperation('rebuild',availableAlias)}finally{IncusClient.prototype.beginMaintenanceAccess=originalDispatch}
        assert.equal(localRefusal,true)
        assert.equal((waiting.replacementState as any).targetPhase,'rebuild_prepared')
        assert.equal(waiting.progress,'rebuild_reconciling')
        await prisma.instanceTask.update({where:{id:waiting.id},data:{replacementState:{...(waiting.replacementState as any),rebuildNextAt:'2000-01-01T00:00:00.000Z'}}})
        await reconcileInterruptedRebuilds()
        const retry=await prisma.instanceTask.findUniqueOrThrow({where:{id:waiting.id}})
        assert.equal(retry.status, 'COMPLETED', retry.error || '')
        const recovered = await prisma.instance.findUniqueOrThrow({ where: { id: instance.id } })
        assert.equal(recovered.status, 'running'); assert.equal(recovered.expiresAt?.getTime(), instance.expiresAt?.getTime())
        assert.equal(recovered.purchaseBatchId, instance.purchaseBatchId)
        const rebuiltDisk = await execWithOutput(transport,name,['stat','-f','-c','%S %b','/'],{},5000)
        assert.equal((rebuiltDisk.metadata as {return?:number}).return,0)
        const [rebuiltBlock,rebuiltBlocks]=rebuiltDisk.stdout.trim().split(/\s+/).map(BigInt)
        assert.equal(rebuiltBlock*rebuiltBlocks,4n*1024n**3n,'rebuild must keep the independent filesystem size')
        await verifyNativeSsh(name, decryptSensitiveData(recovered.rootPassword!))
        console.log('PASS native post-rebuild password SSH before stop/start')
        console.log('PASS native rebuild: genuine missing image failure is terminal, stopped retained, fresh consent rebuild succeeds with real password SSH and unchanged paid term')
      } finally { await prisma.systemImage.deleteMany({ where: { id: { in: fixtureImages.map(row => row.id) } } }) }
    }
    if (image === 'alpine/3.24/cloud') {
      // Use the real, fully verified guest and an isolated paid customer ledger.
      // No third-party payment or production account participates in this test.
      const buyer = await prisma.user.create({ data: { username: `native-refund-${randomUUID()}`, balance: 100, passwordHash: 'unusable-native-refund-fixture' } })
      nativeRefundBuyerId = buyer.id
      const pkg = await prisma.package.create({ data: { userId: user.id, name: `native-refund-${randomUUID()}`, cpuMax: 100, memoryMax: 1024, diskMax: 4096 } })
      nativeRefundPackageId = pkg.id
      const plan = await prisma.packagePlan.create({ data: { packageId: pkg.id, name: 'native-refund', cpu: 100, memory: 1024, disk: 4096,
        price: 1000, trafficLimit: 1000000n, portLimit: 0, snapshotLimit: 0, backupLimit: 0, siteLimit: 0 } })
      const now = new Date(), expiresAt = new Date(now.getTime() + 12 * 60 * 60 * 1000)
      await prisma.$transaction(async tx => {
        await advisoryTransactionLock(tx, USER_BALANCE_LOCK_NAMESPACE, buyer.id)
        const paid = await tx.user.update({ where: { id: buyer.id }, data: { balance: { decrement: 30 } } })
        const payment = await tx.balanceLog.create({ data: { userId: buyer.id, instanceId: instance.id, type: 'consume', amount: -30,
          balanceBefore: paid.balance.plus(30), balanceAfter: paid.balance, remark: 'Isolated native paid service and setup fee' } })
        await tx.instanceBillingRecord.create({ data: { userId: buyer.id, instanceId: instance.id, type: 'newPurchase', amount: 30,
          months: 1, periodStart: now, periodEnd: expiresAt, balanceLogId: payment.id, remark: '新开通 1 个月，含初装费 ¥20.00（原生隔离验收）' } })
        await tx.instance.update({ where: { id: instance.id }, data: { userId: buyer.id, packageId: pkg.id, packagePlanId: plan.id,
          billingPrice: 10, billingCycle: 1, expiresAt, version: { increment: 1 } } })
      })
      const beforeWallet = (await prisma.user.findUniqueOrThrow({ where: { id: buyer.id } })).balance
      const target = await prisma.instance.findUniqueOrThrow({ where: { id: instance.id } })
      let deletion = await requestInstanceDeletion(target, { id: user.id, sid: 'native-ticket-wallet', iat: Math.floor(Date.now() / 1000) + 1 },
        { mode: 'admin', adminRefundType: 'daily', reason: 'Native ticket wallet refund' })
      const deletionDeadline = Date.now() + 180000
      while (deletion.pending && Date.now() < deletionDeadline) {
        await new Promise(resolve => setTimeout(resolve, 1000))
        await processInstanceDeletion(instance.id)
        deletion = await instanceDeletionResult(instance.id)
      }
      assert.equal(deletion.success, true, 'native guest deletion must complete through its normal durable retries')
      assert.equal(deletion.refundAmount, 0.16); assert.equal(deletion.refundPending, false)
      await assert.rejects(() => transport.request('GET', `/1.0/instances/${name}`), error => error instanceof IncusApiError && error.statusCode === 404)
      assert.equal((await prisma.user.findUniqueOrThrow({ where: { id: buyer.id } })).balance.minus(beforeWallet).toFixed(2), '0.16')
      assert.equal(await prisma.instanceBillingRecord.count({ where: { instanceId: instance.id, type: 'refund' } }), 1)
      assert.equal(await prisma.checkoutRefund.count({ where: { instanceId: instance.id } }), 0)
      await processInstanceDeletion(instance.id)
      assert.equal((await prisma.user.findUniqueOrThrow({ where: { id: buyer.id } })).balance.minus(beforeWallet).toFixed(2), '0.16', 'native deletion cannot credit the wallet twice')
      // Await the original automatic empty-host check before the existing resale
      // test, so that no background inspection races with its new guest.
      const cleanupDeadline = Date.now() + 180000
      let recoveredHost = await prisma.host.findUniqueOrThrow({ where: { id: host.id } })
      while (recoveredHost.poolFaulted && Date.now() < cleanupDeadline) {
        await processPoolCleanup(host.id)
        recoveredHost = await prisma.host.findUniqueOrThrow({ where: { id: host.id } })
        const cleanup = readPoolCleanup(recoveredHost.poolCleanup)
        assert.notEqual(cleanup?.status, 'blocked', 'native host recovery blocked: ' + JSON.stringify(cleanup))
        if (recoveredHost.poolFaulted) await new Promise(resolve => setTimeout(resolve, 1000))
      }
      assert.equal(recoveredHost.poolFaulted, false, 'confirmed deletion restores the original healthy single-tenant host: ' + JSON.stringify(readPoolCleanup(recoveredHost.poolCleanup)))
      console.log(`PASS native ${process.arch} ticket wallet refund: real guest absent, setup excluded, truncated 0.16 credited once, no external refund and original host healthy`)
    } else {
      await prisma.instance.update({ where: { id: instance.id }, data: { status: 'error' } })
      await failPoolProvision(instance.id, (await getHostById(host.id))!, 'native completed pool lifecycle cleanup')
    }
    assert.equal((await prisma.instance.findUniqueOrThrow({ where: { id: instance.id } })).status, 'deleted')
    assert.equal((await prisma.host.findUniqueOrThrow({ where: { id: host.id } })).diskUsed, 0)
    if(image==='alpine/3.24/cloud'){
      // Reuse the just-released pool with a different quota; no prior size leaks.
      // The product minimum is 10GiB. A cached Btrfs image cannot reliably
      // shrink below its allocated chunks to the former, unsupported 1GiB.
      execFileSync('incus',['init',`images:${image}`,'native-disk-resale','-s','payincus-pool','-d','root,size=10GiB'],{timeout:60000})
      execFileSync('incus',['start','native-disk-resale'],{timeout:30000})
      execFileSync('incus',['snapshot','create','native-disk-resale','before-image-prune'],{timeout:30000})
      await pruneIsolatedPoolImageVolumes(transport,'payincus-pool')
      assert.equal((await transport.request<unknown[]>('GET','/1.0/instances/native-disk-resale/snapshots?recursion=1')).length,1,'image cache pruning retains customer snapshots')
      const actual=execFileSync('incus',['exec','native-disk-resale','--','stat','-f','-c','%S %b','/'],{encoding:'utf8',timeout:10000}).trim().split(/\s+/).map(BigInt)
      assert.equal(actual[0]*actual[1],10n*1024n**3n)
      execFileSync('incus',['file','push','--mode=0700','/tmp/incudal-disk-full-test','native-disk-resale/root/incudal-disk-full-test'],{timeout:10000})
      const full=await execWithOutput(transport,'native-disk-resale',['/root/incudal-disk-full-test','disposable-10gib-volume'],{},30000)
      assert.equal((full.metadata as {return?:number}).return,0,'writing beyond the private device cannot consume the whole pool')
      assert.equal(full.stdout.trim(),'PRIVATE_DEVICE_CAPACITY_ENFORCED')
      execFileSync('incus',['delete','native-disk-resale','--force'],{timeout:30000})
      console.log('PASS real isolated-volume disk-full enforcement and resale with a new 10GiB size')
    }
    console.log(`PASS native ${process.arch} ${image}: current create entry, original password SSH, complete cleanup`)
  }
} finally {
  clearInterval(refreshTimer)
  while (refreshing) await new Promise(resolve => setTimeout(resolve, 10))
  await closeAllClients()
  await prisma.instance.deleteMany({ where: { hostId: host.id } })
  if (nativeRefundPackageId) await prisma.package.delete({ where: { id: nativeRefundPackageId } })
  if (nativeRefundBuyerId) await prisma.user.delete({ where: { id: nativeRefundBuyerId } })
  await prisma.host.delete({ where: { id: host.id } })
  await prisma.hostOnboardingBatch.delete({ where: { id: batch.id } })
  await prisma.user.delete({ where: { id: user.id } })
  await closePrismaDatabase()
}
// Route imports own process-level interval caches; the disposable smoke has
// awaited all DB/transport cleanup and must not wait for those application timers.
console.log('PASS native provisioning and database/transport cleanup completed')
process.exit(0)
