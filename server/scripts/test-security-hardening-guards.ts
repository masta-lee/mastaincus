import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { spawnSync } from 'node:child_process'
import { hardeningFailure, hardeningSchedule, hardeningReason, hardeningUpdateBudget, hardeningDiagnostic, hardeningNeedsReadOnlyRecovery } from '../src/lib/security-hardening.js'
import { safeCustomerRuntime, validateHostSecurityRuntime, hardeningPreflightCheck } from '../src/services/host-security-inspection.js'
import { readAlpineSshPreflight } from '../src/lib/alpine-ssh-preflight.js'
import { hardeningPublicView } from '../src/lib/hardening-view.js'
import { hostMaintenanceBlocked, hostRebootMaintenanceBlocked } from '../src/lib/host-maintenance-gate.js'
import { hardeningIdentityHash, hardeningReceiptMatches } from '../src/lib/hardening-identity.js'
import { hardeningJournalReadyForRetry, SSH_JOURNAL_POLICY_REVISION, hardeningReceiptRenewalDue, SECURITY_HARDENING_REVISION, hardeningListenerPolicyInspectionDue } from '../src/lib/security-hardening.js'
import { customerBootIdentity, customerBootRecoveryAction, nextMaintenanceAction, readHostMaintenanceIntent, automaticMaintenanceRecipeAllowed, hardeningAcceptanceReadyForRetry } from '../src/lib/host-maintenance-plan.js'
import { maintenanceWireOperation, maintenanceWireExpiry } from '../src/services/host-maintenance-channel.js'
import { legacyApkWorldEligible, legacyApkWorldPermit, LEGACY_APK_WORLD_CAPABILITY } from '../src/services/legacy-apk-world.js'
import { acceptHostProvisioningStatus } from '../src/lib/host-provisioning-tools.js'
const legacyHost = { singleTenant: true, status: 'online', installPending: false, createdAt: new Date('2026-11-23T00:00:00Z') }
const legacyNode = { id: '11111111-1111-4111-8111-111111111111', hostId: 1, createdAt: legacyHost.createdAt }
assert.equal(legacyApkWorldEligible(legacyHost, legacyNode, 1), true)
for (const change of [{ singleTenant: false }, { status: 'offline' }, { installPending: true }, { createdAt: new Date('2026-11-25T00:00:00Z') }]) assert.equal(legacyApkWorldEligible({ ...legacyHost, ...change }, legacyNode, 1), false)
for (const node of [null, { ...legacyNode, id: 'unregistered' }, { ...legacyNode, hostId: 2 }, { ...legacyNode, createdAt: new Date('2026-11-25T00:00:00Z') }]) assert.equal(legacyApkWorldEligible(legacyHost, node, 1), false)
for (const legacyWorld of ['retry', 'checked', 'unknown']) {
  const timestamp = Date.now()
  const accepted = acceptHostProvisioningStatus({ version: 1, ready: true, checkedAt: new Date(timestamp).toISOString(), legacyWorld }, timestamp, timestamp)
  assert.equal(accepted?.ready, true, 'constraint migration status must never revoke ready host inventory')
  assert.equal((accepted as { legacyWorld?: string })?.legacyWorld, legacyWorld === 'unknown' ? undefined : legacyWorld)
}
await assert.doesNotReject(async () => {
  const timestamp = Date.now()
  assert.equal(await legacyApkWorldPermit({ lastReport: { signedAt: timestamp, hostProvisioningStatus: { version: 1, ready: true, checkedAt: new Date(timestamp).toISOString(), legacyWorld: 'checked' } } } as never, [LEGACY_APK_WORLD_CAPABILITY]), null, 'verified completed migration does not open another database transaction')
})
const check = { instanceId: 1, pid: 100, uidMap: '0 1000000 1000000000', gidMap: '0 1000000 1000000000', seccomp: 2, apparmor: 'incus-fixture (enforce)' }
assert.ok(safeCustomerRuntime(check))
for (const delta of [{ uidMap: '0 0 4294967295' }, { gidMap: '0 0 65536' }, { uidMap: 'invalid' }, { uidMap: null },
  { uidMap: '1 1000000 65536' }, { seccomp: 0 }, { seccomp: null }]) assert.equal(safeCustomerRuntime({ ...check, ...delta }), false)
const preflight = { architecture: 'aarch64', bootId: '11111111-1111-4111-8111-111111111111', pageSize: 65536,
  memoryAvailableKiB: 262144, memoryPressure: 0, rootAvailableBytes: 268435456, rootAvailableInodes: 1024,
  rootReadonly: false, packageBusy: false, apparmorKernelSupport:true,apparmorBootDisabled:false,apparmorActive:true,bootloader:'grub' as const }
const report = { apparmor: true, alpine: true, fixed: true, branch: '3.22', guests: [check], preflight }
assert.deepEqual(validateHostSecurityRuntime(report, [{ instanceId: 1, pid: 100 }]), report)
for(const [architecture,pages] of [['x86_64',[4096]],['aarch64',[4096,16384,65536]]] as const)for(const pageSize of pages){
  const actual={...report,preflight:{...preflight,architecture,pageSize}}
  assert.deepEqual(validateHostSecurityRuntime(actual,[{instanceId:1,pid:100}]).preflight,actual.preflight)
  assert.equal(hardeningPreflightCheck(actual.preflight).status,'verified','target architecture/page size does not inherit the controller architecture')
}
for (const value of [{ ...report, apparmor: 'true' }, { ...report, guests: [] }, { ...report, guests: [{ ...check, pid: 101 }] },
  { ...report, branch: 'shell value' }, { ...report, guests: [{ ...check, seccomp: '2' }] }]) {
  assert.throws(() => validateHostSecurityRuntime(value, [{ instanceId: 1, pid: 100 }]), /UNSUPPORTED/)
}
const now = 1000000
const renewalReceipt={revision:SECURITY_HARDENING_REVISION,status:'verified' as const,phase:'finished' as const,nextCheckAt:new Date(now+3600000).toISOString()}
assert.equal(hardeningReceiptRenewalDue(renewalReceipt,now),true)
assert.equal(hardeningReceiptRenewalDue({...renewalReceipt,nextCheckAt:new Date(now+7*3600000).toISOString()},now),false)
assert.equal(hardeningReceiptRenewalDue({...renewalReceipt,nextCheckAt:new Date(now).toISOString()},now),false,'expired receipt cannot remain trusted during renewal')
assert.equal(hardeningReceiptRenewalDue({...renewalReceipt,leaseToken:'existing',leaseUntil:new Date(now+1000).toISOString()},now),false)
assert.equal(hardeningReceiptRenewalDue({...renewalReceipt,leaseToken:'existing',leaseUntil:new Date(now-1).toISOString()},now),true)
assert.equal(hardeningReceiptRenewalDue({...renewalReceipt,status:'retry'},now),false)
assert.equal(hardeningListenerPolicyInspectionDue({...renewalReceipt,nextCheckAt:new Date(now+86400000).toISOString(),journalPolicyRevision:'completed-ssh-policy-v1'},now),true)
assert.equal(hardeningListenerPolicyInspectionDue({...renewalReceipt,journalPolicyRevision:SSH_JOURNAL_POLICY_REVISION},now),false)
for(const change of [{status:'retry' as const},{phase:'receipt' as const},{nextCheckAt:new Date(now).toISOString()},{leaseToken:'live',leaseUntil:new Date(now+1000).toISOString()}])
  assert.equal(hardeningListenerPolicyInspectionDue({...renewalReceipt,...change},now),false,'policy inspection cannot renew expired or unfinished authority')
assert.equal(hardeningJournalReadyForRetry({status:'needs-maintenance',error:'HARDENING_JOURNAL_CONFLICT'}),true)
assert.equal(hardeningJournalReadyForRetry({status:'needs-maintenance',error:'HARDENING_JOURNAL_CONFLICT',journalPolicyRevision:SSH_JOURNAL_POLICY_REVISION}),false)
assert.equal(hardeningJournalReadyForRetry({status:'needs-maintenance',error:'HARDENING_IDENTITY_CHANGED'}),false)
assert.equal(hardeningJournalReadyForRetry({status:'verified',error:'HARDENING_JOURNAL_CONFLICT'}),false)
const deadlineOperation={action:'reboot' as const,deadline:new Date(now+1000).toISOString()} as Parameters<typeof maintenanceWireExpiry>[0]
assert.equal(maintenanceWireExpiry(deadlineOperation,now),now+1000,'the wire deadline cannot extend the durable reboot deadline')
assert.throws(()=>maintenanceWireExpiry(deadlineOperation,now+1000),/REQUEST_EXPIRED/)
for(const deadline of [undefined,'invalid'])assert.throws(()=>maintenanceWireExpiry({...deadlineOperation,deadline},now),/REQUEST_EXPIRED/)
assert.equal(maintenanceWireExpiry({...deadlineOperation,action:'prepare'},now),now+1000)
assert.throws(()=>maintenanceWireExpiry({...deadlineOperation,action:'prepare'},now+1000),/REQUEST_EXPIRED/)
for(const deadline of [undefined,'invalid'])assert.throws(()=>maintenanceWireExpiry({...deadlineOperation,action:'prepare',deadline},now),/REQUEST_EXPIRED/)
for(const action of ['status','rollback','restore-customers'] as const)
  assert.equal(maintenanceWireExpiry({...deadlineOperation,action},now+2000),now+61000,'late discovery/rollback/customer restoration remains available')
assert.equal(hardeningSchedule([{ status: 'verified' }, { status: 'not-applicable' }], 1, now).status, 'verified')
assert.equal(hardeningSchedule([{ status: 'needs-maintenance' }, { status: 'retry' }], 1, now).status, 'retry')
assert.equal(hardeningSchedule([{ status: 'needs-maintenance' }], 1, now).status, 'needs-maintenance')
assert.equal(Date.parse(hardeningSchedule([{ status: 'retry' }], 1, now).nextCheckAt) - now, 30000)
assert.equal(Date.parse(hardeningSchedule([{ status: 'retry' }], 1000000, now).nextCheckAt) - now, 1800000)
for (const code of ['CUSTOMER_PRIVILEGE_FORBIDDEN', 'CUSTOMER_ISOLATION_UNSAFE']) {
  assert.equal(hardeningFailure(Object.assign(new Error('unsafe private config'), { code })).status, 'needs-maintenance')
  assert.equal(hardeningFailure(new Error(code)).status, 'needs-maintenance')
}
assert.equal(hardeningFailure(new Error('HARDENING_IDENTITY_CHANGED')).status, 'needs-maintenance')
assert.deepEqual(hardeningFailure(new Error('SSH_AUTH_FAILED')), { status: 'needs-maintenance', reason: 'SSH_AUTH_FAILED' }, 'a genuine rejected key is not a transient transport failure')
for (const [code, status, reason] of [['GATEWAY_DNS_HOST_IDENTITY_CHANGED', 'needs-maintenance', 'HARDENING_IDENTITY_CHANGED'],
  ['GATEWAY_DNS_HOST_IDENTITY_UNCONFIRMED', 'retry', 'HARDENING_SSH_IDENTITY_PENDING'],
  ['GATEWAY_DNS_HOST_UNREACHABLE', 'retry', 'HARDENING_OFFLINE'], ['GATEWAY_RECOVERY_HOST_UNREACHABLE', 'retry', 'HARDENING_OFFLINE'],
  ['GATEWAY_RECOVERY_BUSY', 'retry', 'HARDENING_REMOTE_BUSY'],
  ['GATEWAY_DNS_MANAGEMENT_AUTH_REQUIRED', 'needs-maintenance', 'SSH_AUTH_FAILED']] as const) {
  assert.deepEqual(hardeningFailure(Object.assign(new Error('private remote details'), { code })), { status, reason })
  assert.deepEqual(hardeningFailure(new Error(code)), { status, reason })
}
assert.deepEqual(hardeningFailure(new Error('secret connection payload')), { status: 'retry', reason: 'HARDENING_CHECK_FAILED' })
assert.equal(hardeningFailure(Object.assign(new Error('private description'), { code: 'SSH_HOST_KEY_CHANGED' })).status, 'needs-maintenance')
assert.ok(!hardeningReason('secret connection payload').includes('secret'))
assert.equal(hardeningPreflightCheck(preflight).status,'verified')
for (const [delta,reason] of [[{ architecture: 'riscv64' },'HARDENING_ARCH_UNSUPPORTED'], [{ memoryAvailableKiB: 1 },'HARDENING_MEMORY_LOW'],
  [{ memoryPressure: 5 },'HARDENING_MEMORY_PRESSURE'], [{ rootAvailableBytes: 0 },'HARDENING_DISK_LOW'],
  [{ rootReadonly: true },'HARDENING_FILESYSTEM_READONLY'], [{ packageBusy: true },'HARDENING_PACKAGE_BUSY']] as const) {
  assert.equal(hardeningPreflightCheck({ ...preflight, ...delta }).reason,reason)
}
for (const delta of [{ preflight: undefined }, { preflight: { ...preflight, bootId: 'different' } },
  { preflight: { ...preflight, memoryAvailableKiB: NaN } }, { preflight: { ...preflight, rootReadonly: 'false' } }]) {
  assert.throws(() => validateHostSecurityRuntime({ ...report, ...delta },[{ instanceId: 1, pid: 100 }]),/UNSUPPORTED/)
}
assert.equal(hardeningUpdateBudget({ updateAttempts: 6, error: 'HARDENING_BUSY' }),6)
assert.equal(hardeningUpdateBudget({ updateAttempts: -1 }),0)
assert.equal(hardeningDiagnostic('SSH_COMMAND_TIMEOUT','host-inspection').action,'inspect')
assert.equal(hardeningDiagnostic('HARDENING_MEMORY_LOW','host-inspection').action,'wait')
for(const reason of ['HARDENING_HOST_QUARANTINED','HARDENING_PUBLIC_IP_PENDING','HARDENING_INSTALL_PENDING']) {
  assert.equal(hardeningFailure(new Error(reason)).reason,reason)
  assert.equal(hardeningDiagnostic(reason,'authority').action,'wait')
  assert.ok(!hardeningReason(reason).includes('管理通道暂未就绪'),'online fences have distinct explanations')
}
assert.equal(hardeningDiagnostic('secret payload','inventory').reason,'HARDENING_CHECK_FAILED')
assert.equal(hardeningFailure(new Error('HARDENING_NATIVE_ACCEPTANCE_REQUIRED')).status,'needs-maintenance')
assert.equal(hardeningPublicView({diagnostic:{phase:'host-inspection',reason:'HARDENING_NATIVE_ACCEPTANCE_REQUIRED'}}).diagnostic?.reason,
  'HARDENING_NATIVE_ACCEPTANCE_REQUIRED','the specific activation failure survives public redaction')
assert.match(hardeningDiagnostic('HARDENING_NATIVE_ACCEPTANCE_REQUIRED','host-inspection').nextAction,/尚未放行.*自动启动维护/)
assert.match(hardeningReason('HARDENING_NATIVE_ACCEPTANCE_REQUIRED'),/自动维护尚未启动/)
assert.equal(hardeningNeedsReadOnlyRecovery({ leaseToken:'expired-original-lease' }),true)
assert.equal(hardeningNeedsReadOnlyRecovery({ error:'SSH_COMMAND_TIMEOUT' }),true)
assert.equal(hardeningNeedsReadOnlyRecovery({ error:'HARDENING_SSH_IDENTITY_PENDING' }),true)
assert.equal(hardeningNeedsReadOnlyRecovery({ error:'HARDENING_OFFLINE' }),true, 'a lost SSH reply must inspect before another package write')
assert.equal(hardeningNeedsReadOnlyRecovery({ instances:[{ instanceId:1,isolation:{status:'verified'},ssh:{status:'retry',reason:'ALPINE_SSH_UPDATE_FAILED'} }] }),true)
assert.equal(hardeningNeedsReadOnlyRecovery({ error:'HARDENING_BUSY' }),false)
assert.equal(hardeningNeedsReadOnlyRecovery({ instances:'malformed' } as never),false)
const identityTarget={url:'https://127.0.0.1:8443',serverCertificate:null,serverFingerprint:null,managementSshHost:null,managementSshPort:null,managementSshUser:null,onboardingNode:null}
assert.equal(hardeningReceiptMatches({...identityTarget,securityHardening:null}),true)
assert.equal(hardeningReceiptMatches({...identityTarget,securityHardening:{identityHash:hardeningIdentityHash(identityTarget)}}),true)
assert.equal(hardeningReceiptMatches({...identityTarget,url:'https://127.0.0.2:8443',securityHardening:{identityHash:hardeningIdentityHash(identityTarget)}}),false)
for(const phase of ['prepared','reboot-intent','waiting-boot','restoring','blocked','unknown'])assert.equal(hostMaintenanceBlocked({maintenance:{revision:'host-maintenance-v1',phase,requestId:preflight.bootId}}),true)
assert.equal(hostMaintenanceBlocked({maintenance:{revision:'host-maintenance-v1',phase:'verified',requestId:preflight.bootId}}),true,'an incomplete terminal receipt never releases stock')
assert.equal(hostMaintenanceBlocked({maintenance:'malformed'}),true)
const baseline={id:1,hostId:2,userId:3,incusId:'original-customer',uuid:preflight.bootId,attempt:preflight.bootId,state:'running' as const,identityHash:''}
baseline.identityHash=customerBootIdentity(baseline)
const latest={...baseline,status:'running',deletionIntent:null,cleanupPending:false,pendingOperation:false,expired:false,remoteState:'Stopped'}
assert.equal(customerBootRecoveryAction(baseline,latest),'start')
for(const delta of [{deletionIntent:{}},{pendingOperation:true},{expired:true},{status:'deleted'},{status:'suspended'}]) {
  assert.equal(customerBootRecoveryAction(baseline,{...latest,...delta}),'keep')
  assert.equal(customerBootRecoveryAction(baseline,{...latest,...delta,remoteState:'Running'}),'stop')
}
assert.equal(customerBootRecoveryAction(baseline,{...latest,status:'stopped'}),'keep')
assert.equal(customerBootRecoveryAction({...baseline,state:'stopped'},latest),'keep')
assert.equal(customerBootRecoveryAction({...baseline,state:'suspended'},{...latest,remoteState:'Stopped'}),'keep')
assert.equal(customerBootRecoveryAction({...baseline,state:'suspended'},{...latest,remoteState:'Frozen'}),'stop')
assert.equal(customerBootRecoveryAction(baseline,{...latest,userId:4}),'blocked')
const intent=readHostMaintenanceIntent({revision:'host-maintenance-v1',requestId:preflight.bootId,bootId:preflight.bootId,
  identityHash:'a'.repeat(64),prepareHash:'b'.repeat(64),recipe:'alpine-apparmor-extlinux-v1',architecture:'aarch64',phase:'prepared',rebootIssued:false,
  startedAt:new Date(now).toISOString(),deadline:new Date(now+120000).toISOString(),customers:[baseline],secret:'private raw payload'})
assert.ok(!JSON.stringify(intent).includes('private raw'))
const modernKeys = ['A', 'B', 'C', 'D'].map(letter => 'SHA256:' + letter.repeat(43))
const bootReceipt = { configurationHash: 'a'.repeat(64), guardedHash: 'b'.repeat(64), networkHash: 'c'.repeat(64),
  autostart: 'true', fingerprints: modernKeys }
assert.deepEqual(readHostMaintenanceIntent({ ...intent, customers: [{ ...baseline, boot: bootReceipt }] }).customers[0].boot?.fingerprints,
  modernKeys, 'modern OpenSSH fourth host key remains bound through maintenance')
assert.throws(() => readHostMaintenanceIntent({ ...intent, customers: [{ ...baseline, boot: { ...bootReceipt, fingerprints: Array(33).fill(modernKeys[0]) } }] }), /HARDENING_JOURNAL_CONFLICT/)
const proof={identityHash:intent.identityHash,prepareHash:intent.prepareHash,bootId:intent.bootId,remotePhase:'prepared',recoveryHeld:false}
assert.equal(nextMaintenanceAction(intent,proof,now),'reboot')
assert.equal(nextMaintenanceAction({...intent,rebootIssued:true,phase:'reboot-intent'},proof,now),'reboot','resume only the same request when remote journal proves it is still prepared')
assert.equal(nextMaintenanceAction(intent,{...proof,remotePhase:'reboot-intent'},now),'wait')
assert.equal(nextMaintenanceAction({...intent,rebootIssued:true,phase:'waiting-boot'},{...proof,bootId:'different',remotePhase:'reboot-intent'},now),'restore')
assert.equal(nextMaintenanceAction(intent,{...proof,bootId:'different'},now),'blocked')
assert.equal(nextMaintenanceAction(intent,{...proof,recoveryHeld:true},now),'wait')
assert.equal(nextMaintenanceAction(intent,proof,now+120001),'rollback')
assert.equal(nextMaintenanceAction(intent,{...proof,remotePhase:'reboot-intent'},now+120001),'blocked')
assert.equal(nextMaintenanceAction(intent,{...proof,remotePhase:'rolled-back'},now),'aborted')
assert.equal(automaticMaintenanceRecipeAllowed(intent.recipe,'aarch64'),false,'native evidence is required before activation')
assert.equal(automaticMaintenanceRecipeAllowed('alpine-apparmor-grub-v1','x86_64'),true,'accepted native Alpine/GRUB AMD64 recipe is available')
assert.equal(automaticMaintenanceRecipeAllowed('alpine-apparmor-grub-v1','aarch64'),true,'independent ARM64 boot, customer recovery and replay acceptance activates ARM64 GRUB')
assert.equal(automaticMaintenanceRecipeAllowed('alpine-apparmor-extlinux-v1','x86_64'),false,'GRUB acceptance never activates Extlinux')
assert.equal(automaticMaintenanceRecipeAllowed('alpine-apparmor-extlinux-v1','aarch64'),false,'ARM GRUB acceptance never activates Extlinux')
const acceptanceWait = { status: 'needs-maintenance', diagnostic: { reason: 'HARDENING_NATIVE_ACCEPTANCE_REQUIRED' },
  environment: { bootloader: 'grub', architecture: 'aarch64' } }
assert.equal(hardeningAcceptanceReadyForRetry(acceptanceWait), true)
assert.equal(hardeningAcceptanceReadyForRetry({ ...acceptanceWait, environment: { bootloader: 'extlinux', architecture: 'aarch64' } }), false)
assert.equal(hardeningAcceptanceReadyForRetry({ ...acceptanceWait, diagnostic: { reason: 'HARDENING_IDENTITY_CHANGED' } }), false)
assert.equal(hardeningAcceptanceReadyForRetry({ ...acceptanceWait, maintenance: { phase: 'waiting-boot' } }), false)
const wire=maintenanceWireOperation({...intent,action:'reboot'},preflight.bootId,now+59000)
assert.deepEqual(Object.keys(wire).sort(),['action','architecture','bootId','customers','expiresAt','identityHash','nodeId','prepareHash','recipe','requestId'])
assert.equal(hostMaintenanceBlocked({maintenance:{...intent,phase:'verified',rebootIssued:true}}),false)
assert.equal(hostRebootMaintenanceBlocked({maintenance:{...intent,phase:'verified',rebootIssued:true},incusCompat:{phase:'pending'}}),false)
assert.equal(hostMaintenanceBlocked({maintenance:{...intent,phase:'verified',rebootIssued:true},incusCompat:{phase:'pending'}}),true,'compatibility still blocks this host but not unrelated inspections')
assert.equal(hostMaintenanceBlocked({maintenance:{...intent,phase:'verified',rebootIssued:false}}),true)
for (const delta of [{identityHash:[intent.identityHash]},{prepareHash:[intent.prepareHash]},{architecture:['aarch64']},{phase:['verified']}]) {
  assert.throws(()=>readHostMaintenanceIntent({...intent,...delta}),/HARDENING_JOURNAL_CONFLICT/)
  assert.equal(hostMaintenanceBlocked({maintenance:{...intent,phase:'verified',rebootIssued:true,...delta}}),true,'array coercion cannot turn malformed legacy data into terminal proof')
}
for(const delta of [{uuid:[baseline.uuid]},{attempt:[baseline.attempt]},{identityHash:[baseline.identityHash]},{state:['running']}]) {
  assert.throws(()=>readHostMaintenanceIntent({...intent,customers:[{...baseline,...delta}]}),/HARDENING_JOURNAL_CONFLICT/)
}
const kernelIntent = {...intent,recipe:'alpine-kernel-patch-v1',customers:[],expectedPlanHash:'c'.repeat(64)}
assert.equal(hostMaintenanceBlocked({maintenance:{...kernelIntent,phase:'verified',rebootIssued:true}}),false)
assert.equal(hostMaintenanceBlocked({maintenance:{...kernelIntent,phase:'aborted',rebootIssued:false}}),false)
for (const delta of [{expectedPlanHash:null},{customers:[baseline]},{extra:'unknown'},{architecture:[]},{phase:'unknown'}]) {
  assert.equal(hostMaintenanceBlocked({maintenance:{...kernelIntent,phase:'verified',rebootIssued:true,...delta}}),true,'incomplete or unrecognized kernel terminals never release stock')
}
assert.equal(hostMaintenanceBlocked({maintenance:{...intent,recipe:'unknown-recipe',phase:'verified',rebootIssued:true}}),true)
assert.equal(nextMaintenanceAction({...intent,rebootIssued:true,phase:'blocked'},{...proof,bootId:'new',remotePhase:'reboot-intent'},now+120001),'restore','late proven boot allows verification, never another reboot')
for (const value of [null,'malformed',[],{instances:'private-token'},{instances:[null,4,{instanceId:'secret'}]},
  {host:[],diagnostic:{phase:'secret-phase',reason:'secret-raw',action:'private'},environment:{architecture:'private-key',memoryAvailableKiB:'secret'}}]) {
  const view=hardeningPublicView(value)
  assert.equal(view.status,'pending')
  assert.doesNotMatch(JSON.stringify(view),/private-token|secret-raw|secret-phase|private-key/)
}
assert.equal(hardeningPublicView({revision:'old',status:'verified',phase:'finished',nextCheckAt:new Date(Date.now()+60000).toISOString()}).status,'pending')
const blockedView=hardeningPublicView({status:'retry',diagnostic:{phase:'runtime',reason:'HARDENING_APPARMOR_REQUIRED'},
  maintenance:{...intent,phase:'blocked',error:'HARDENING_IDENTITY_CHANGED'}})
assert.equal(blockedView.status,'needs-maintenance')
assert.equal(blockedView.diagnostic?.reason,'HARDENING_IDENTITY_CHANGED','the maintenance failure must not be hidden by the earlier initial probe')
assert.equal(blockedView.diagnostic?.phase,'host-inspection')
assert.equal(readAlpineSshPreflight('INCUDAL_SSH_PREFLIGHT aarch64 262144 0.00 262144 1024 0 0\n').status,'verified')
assert.equal(readAlpineSshPreflight('INCUDAL_SSH_PREFLIGHT x86_64 131071 none 262144 1024 0 0\n').reason,'HARDENING_MEMORY_LOW')
assert.equal(readAlpineSshPreflight('INCUDAL_SSH_PREFLIGHT aarch64 262144 5.00 262144 1024 0 0\n').reason,'HARDENING_MEMORY_PRESSURE')
assert.equal(readAlpineSshPreflight('INCUDAL_SSH_PREFLIGHT aarch64 262144 0.00 262144 1024 0 1\n').reason,'HARDENING_PACKAGE_BUSY')
assert.equal(readAlpineSshPreflight('INCUDAL_SSH_PREFLIGHT x86_64 262144 none 262144 dynamic 0 0\n').status,'verified')
assert.equal(readAlpineSshPreflight('INCUDAL_SSH_PREFLIGHT x86_64 262144 none 262144 0 0 0\n').reason,'HARDENING_DISK_LOW')
assert.equal(readAlpineSshPreflight('INCUDAL_SSH_PREFLIGHT aarch64 262144 none 0 dynamic 0 0\n').reason,'HARDENING_DISK_LOW')
assert.throws(() => readAlpineSshPreflight('INCUDAL_SSH_PREFLIGHT aarch64 NaN 0.00 0 0 0 0\n'),/UNSUPPORTED/)
const source = (file: string) => readFileSync(file, 'utf8').replace(/\r\n/g, '\n')
const host = source('src/services/host-security-inspection.ts')
assert.ok(host.includes('fingerprint === process.env.ONBOARDING_GATEWAY_FINGERPRINT') && host.includes('await allowed()'))
assert.ok(host.includes('`security-hardening ${node.id}`') && !host.includes('/root/.ssh/incudal-host-management'))
const gateway = source('../scripts/onboarding-gateway.py')
assert.ok(gateway.includes("request['managementIp'] != str(address)") && gateway.includes("request['nodePublicKey'] != peer"))
assert.ok(gateway.includes("alpine_ssh_security_update update") && gateway.includes("all(safe(guest)") && gateway.includes("fresh = invoke('id -u', 15)"))
assert.doesNotMatch(host, /rc-service incus|reboot|security\.privileged.*true|--allow-untrusted|chpasswd/)
for (const path of ['src/services/host-security-maintenance.ts', 'src/services/host-kernel-maintenance.ts']) {
  const maintenance = source(path)
  const locks = maintenance.split('\n').filter(line => /SELECT id FROM hosts .*FOR /.test(line))
  assert.ok(locks.length > 0 && locks.every(line => line.includes('FOR NO KEY UPDATE')),
    'bounded non-key maintenance must permit current signed Agent liveness while holding mutation authority')
}
assert.ok(source('src/services/host-security-maintenance.ts').includes('SELECT id FROM instances WHERE id=${customer.id} FOR UPDATE'),
  'customer lifecycle serialization remains exclusive')
assert.ok(source('src/lib/host-agent-credentials.ts').includes('SELECT id FROM hosts WHERE id = ${hostId} FOR UPDATE'),
  'credential rotation still excludes maintenance and obsolete Agent reports')
const queue = source('src/services/security-hardening-queue.ts')
assert.ok(queue.includes('INSTANCE_OPERATION_LOCK_NAMESPACE') && queue.includes('hasActiveTransferWorkflow') && queue.includes('assertNoPendingSnapshotOperations'))
assert.ok(queue.includes('saved.uuid !== uuid') && queue.includes('saved.endpointHash !== managedCleanupEndpointHash(client)'))
assert.ok(queue.includes('currentState(host.securityHardening).leaseToken !== leaseToken'))
assert.ok(queue.includes('take: 50') && queue.includes('state.nextCheckAt'))
// Injected PG probes exercise host/customer permits. The default-only AppArmor
// prepare branch also needs a source guard against issuing a second boot plan.
assert.ok(queue.includes('const inspectOnly = Boolean(active)') && queue.includes('options.inspectOnly === true || renewal'))
assert.ok(queue.includes('!inspectOnly && !exhausted'), 'forced inspection never grants host package-update authority')
const scheduledClaims = queue.slice(queue.indexOf('export async function processSecurityHardeningQueue')).split('\n').filter(line => line.includes('await hardenExistingHost('))
assert.ok(scheduledClaims.length > 0 && scheduledClaims.every(line => /\{\s*inspectOnly\s*\}/.test(line)), 'every queue claim retains the pass-wide read-only fence')
const maintenancePrepares = queue.split('\n').filter(line => line.includes('await prepareAutomaticHostMaintenance('))
assert.ok(maintenancePrepares.length > 0 && maintenancePrepares.every(line => line.includes('!inspectOnly&&deps===securityHardeningDependencies')), 'a fenced pass cannot prepare another AppArmor transaction')
assert.ok(queue.includes("if(!inspectOnly&&state.status==='verified'&&kernelInspectionDue(state)"), 'a fenced pass cannot invoke the kernel checker')
const recovery=source('src/services/onboarding-auto-recovery.ts')
assert.ok(recovery.includes("status: 'failed', step: 'hardening'") && recovery.includes('FOR UPDATE SKIP LOCKED'))
assert.ok(recovery.includes('host.managementSshHost !== node.managementIp') && recovery.includes('hardeningIdentityHash(host)') && recovery.includes('guestProtectionReady(host.agent)'))
assert.ok(recovery.includes('tx.instance.count') && recovery.includes('tx.checkoutReservation.count') && recovery.includes('hostUnfinishedCreationWhere'))
assert.doesNotMatch(recovery, /tx\.host\.update|tx\.instance\.update|credentialsEncrypted:\s*null|poolFaulted:\s*false|publicIpSyncBlocked:\s*false/)
assert.ok(queue.includes("enrollment && result.status === 'retry'") && queue.includes('Date.now() + 60000'), 'only current empty enrollment caps temporary retry scheduling')
assert.ok(source('src/services/host-security-maintenance.ts').includes('pg_try_advisory_xact_lock(4128,1)'), 'global maintenance admission cannot block or fail unrelated enrollment')
const onboarding=source('src/workers/hostOnboardingWorker.ts')
assert.ok(onboarding.includes("checkpoint('hardening')") && onboarding.includes('finishSecureOnboarding'))
assert.ok(onboarding.includes("if (node.step === 'hardening'") && onboarding.includes('hardeningResume'))
assert.ok(queue.includes('state.updateAttempts! >= 6') && queue.includes('state.error = \'HARDENING_RETRY_EXHAUSTED\''))
assert.doesNotMatch(queue, /restartInstance\(|stopInstance\(|deleteInstance\(|prisma\.instance\.update/)
const app = source('src/app.ts')
assert.ok(app.indexOf('startSecurityHardeningWorker()', app.indexOf('await initPrismaDatabase')) > app.indexOf('await initPrismaDatabase'))
for (const script of ['install-onboarding-gateway.sh', 'refresh-onboarding-gateway.sh']) assert.ok(source('../scripts/' + script).includes('/usr/local/libexec/incudal-onboarding-dns/alpine-ssh-security.sh'))
assert.ok(source('src/services/gateway-dns-channel.ts').includes("'alpine-ssh-security.sh'"))
const channelUnit = spawnSync(process.execPath, ['--import', 'tsx', 'scripts/test-gateway-dns-channel.ts'], {
  encoding: 'utf8', windowsHide: true, timeout: 60_000,
  env: { ...process.env, GATEWAY_CHANNEL_UNIT_ONLY: '1', DATABASE_URL: 'postgresql://127.0.0.1:1/gateway_channel_unit_test' },
})
assert.equal(channelUnit.status, 0, channelUnit.stdout + channelUnit.stderr)
for (const args of [['../scripts/test-onboarding-gateway.py', 'MaintenanceCapabilityTests'],
  ['../scripts/test-upgrade-onboarding-gateway.py']]) {
  const helperGuard = spawnSync(process.platform === 'win32' ? 'python' : 'python3', args,
    { encoding: 'utf8', windowsHide: true, timeout: 60_000 })
  assert.equal(helperGuard.status, 0, helperGuard.stdout + helperGuard.stderr)
}
const python = spawnSync(process.platform === 'win32' ? 'python' : 'python3', ['../scripts/test-host-security-hardening.py'], { encoding: 'utf8', windowsHide: true })
assert.equal(python.status, 0, python.stdout + python.stderr)
const maintenancePython=spawnSync(process.platform==='win32'?'python':'python3',['../scripts/test-host-maintenance-plan.py'],{encoding:'utf8',windowsHide:true})
assert.equal(maintenancePython.status,0,maintenancePython.stdout+maintenancePython.stderr)
console.log('PASS automatic hardening: runtime UID/GID/Seccomp, exact reports, redaction, retry schedule, original pins, no host/guest restart or privilege conversion, durable lease and lifecycle gates')
