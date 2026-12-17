import assert from 'node:assert/strict'
import { randomInt, randomUUID } from 'node:crypto'
import Fastify from 'fastify'

const url=new URL(process.env.DATABASE_URL||'')
assert.equal(url.hostname,'127.0.0.1')
assert.ok(url.pathname.endsWith('_pool_test'))
// Imported process-local cache sweepers are not work this isolated test owns.
// Unref only timers installed during imports; remote/transaction waits retain
// their normal handles, and failures still end naturally with a nonzero exit.
const originalSetInterval=globalThis.setInterval
globalThis.setInterval=((...args:Parameters<typeof setInterval>)=>originalSetInterval(...args).unref()) as typeof setInterval
const {prisma,closePrismaDatabase}=await import('../src/db/prisma.js')
const {prepareAutomaticHostMaintenance,resumeAutomaticHostMaintenance}=await import('../src/services/host-security-maintenance.js')
const {onboardingFailureCode}=await import('../src/lib/onboarding-retry.js')
const {hardeningFailure}=await import('../src/lib/security-hardening.js')
const {hostMaintenanceDependencies}=await import('../src/services/host-security-maintenance.js')
const {hardeningIdentityHash}=await import('../src/lib/hardening-identity.js')
const {hostMaintenanceBlocked}=await import('../src/lib/host-maintenance-gate.js')
const {beginHostMutation,withHostMaintenanceLane}=await import('../src/lib/host-operation-lane.js')
const {maintenanceWireOperation}=await import('../src/services/host-maintenance-channel.js')
const {SECURITY_HARDENING_ENABLED_KEY,SECURITY_HARDENING_REVISION}=await import('../src/lib/security-hardening.js')
const {createAgentBodyHash,createAgentSignature,generateAgentId,generateAgentSecret,hashAgentSecret}=await import('../src/lib/agent-auth.js')
const {encryptSensitiveData}=await import('../src/lib/security.js')
const {default:agentRoutes}=await import('../src/routes/agent.js')
globalThis.setInterval=originalSetInterval
const prefix='maintenance-'+randomUUID().slice(0,8),recipe=process.env.MAINTENANCE_TEST_BOOTLOADER==='grub'?'alpine-apparmor-grub-v1':'alpine-apparmor-extlinux-v1'
const policy=await prisma.systemConfig.findUnique({where:{key:SECURITY_HARDENING_ENABLED_KEY}})
const admin=await prisma.user.create({data:{username:prefix,passwordHash:'fixture',role:'admin'}})
const batch=await prisma.hostOnboardingBatch.create({data:{id:randomUUID(),name:prefix,accountLabel:prefix,createdById:admin.id,defaults:{}}})
const hosts:number[]=[]
const app=Fastify(),originalFetch=globalThis.fetch
let registeredAgentRoutes=false
let held=false,losePrepare=false,loseReboot=false,loseRollback=false,loseRestore=false,failBeforeDispatch=false,mutateInventory=false,reportApparmor=true,dependencyInstall=false,foreignOperation=false
let invalidOperations:unknown=undefined
let commands:string[]=[],reboots=0,currentBoot=randomUUID(),remotePhase='prepared'
const originalBoot=currentBoot,prepareHash='d'.repeat(64)
const preflight=(architecture:string)=>({architecture,bootId:currentBoot,pageSize:architecture==='aarch64'?65536:4096,
  memoryAvailableKiB:262144,memoryPressure:0,rootAvailableBytes:268435456,rootAvailableInodes:1024,rootReadonly:false,packageBusy:false,
  apparmorKernelSupport:true,apparmorBootDisabled:true,apparmorActive:false,bootloader:process.env.MAINTENANCE_TEST_BOOTLOADER==='grub'?'grub' as const:'extlinux' as const})
async function create(architecture:'x86_64'|'aarch64') {
  const ip=`10.253.212.${randomInt(24,220)}`
  let publicIp=''
  do {publicIp=`198.18.${randomInt(1,254)}.${randomInt(1,254)}`}
  while(await prisma.hostOnboardingNode.findFirst({where:{publicIp,deletedAt:null},select:{id:true}}))
  const host=await prisma.host.create({data:{userId:admin.id,name:prefix+hosts.length,url:`https://${ip}:8443`,singleTenant:true,
    isInstalled:true,status:'online',serverCertificate:'fixture-original-cert',serverFingerprint:'fixture-original-pin',
    managementSshHost:ip,managementSshPort:22,managementSshUser:'root',onboardingNode:{create:{batchId:batch.id,name:prefix+hosts.length,
      publicIp,managementIp:ip,sshPort:22,sshFingerprint:'SHA256:fixture-original',nodePublicKey:'A'.repeat(43)+'=',
      status:'succeeded',credentialsExpireAt:new Date(0)}}},include:{onboardingNode:{include:{batch:true}}}})
  hosts.push(host.id)
  await prisma.host.update({where:{id:host.id},data:{securityHardening:{revision:SECURITY_HARDENING_REVISION,status:'needs-maintenance',
    identityHash:hardeningIdentityHash(host),environment:preflight(architecture)}}})
  await prisma.hostAgent.create({data:{hostId:host.id,agentId:randomUUID(),secretHash:'fixture',secretEncrypted:'fixture',enabled:true,lastSeenAt:new Date()}})
  return host
}
// Derive both ends from one instant so the exact 20-minute journal limit
// is independent of a clock tick between constructing the fixture fields.
const expiredWindow=(minutesAgo:number)=>{
  const deadline=Date.now()-minutesAgo*60000
  return {startedAt:new Date(deadline-20*60000).toISOString(),deadline:new Date(deadline).toISOString()}
}
const state=async(id:number)=>(await prisma.host.findUniqueOrThrow({where:{id}})).securityHardening as any
const deps={...hostMaintenanceDependencies,managementNetwork:async()=>{},held:()=>held,accepted:(name:string,arch:string)=>name===recipe&&['x86_64','aarch64'].includes(arch),invalidate:async()=>{},
  command:async(target:any,operation:any)=>{
    const wire=maintenanceWireOperation(operation,target.onboardingNode.id,Date.now()+59000)
    assert.deepEqual(Object.keys(wire).sort(),['action','architecture','bootId','customers','expiresAt','identityHash','nodeId','prepareHash','recipe','requestId'])
    commands.push(operation.action)
    if(operation.action==='prepare'){
      if(losePrepare){losePrepare=false;throw Error('simulated lost preparation reply')}
      if(dependencyInstall){dependencyInstall=false;remotePhase='preparing'}else if(remotePhase==='preparing')remotePhase='prepared'
    } else if(operation.action==='reboot'){
      if(failBeforeDispatch){failBeforeDispatch=false;throw Error('simulated stopped before remote dispatch')}
      if(remotePhase==='prepared'){remotePhase='reboot-intent';reboots++}
      if(loseReboot){loseReboot=false;throw Error('simulated lost reboot reply')}
    } else if(operation.action==='rollback'){
      assert.equal(currentBoot,wire.bootId);assert.ok(['prepared','preparing'].includes(remotePhase))
      remotePhase='rolled-back'
      if(loseRollback){loseRollback=false;throw Error('simulated lost rollback reply')}
    } else if(operation.action==='restore-customers'){
      assert.notEqual(currentBoot,wire.bootId)
      assert.ok(['reboot-intent','customers-restored'].includes(remotePhase))
      remotePhase='customers-restored'
      if(loseRestore){loseRestore=false;throw Error('simulated lost completion reply')}
    }
    return {nodeId:wire.nodeId,requestId:wire.requestId,identityHash:wire.identityHash,prepareHash,originalBootId:wire.bootId,
      bootId:currentBoot,architecture:wire.architecture,recipe,phase:remotePhase} as any
  },connect:async()=>({request:async(method:string,path:string)=>{
    assert.equal(method,'GET','empty-host maintenance makes no customer Incus mutation')
    if(path.startsWith('/1.0/operations'))return invalidOperations!==undefined?invalidOperations:
      foreignOperation&&new URL(path,'https://incus.invalid').searchParams.get('all-projects')==='true'?
      {pending:[{status:'Pending',resources:{images:['/1.0/images/foreign?project=other']}}]}:{}
    assert.match(path,/instances/)
    return mutateInventory?[{name:'unknown-customer'}]:[]
  }} as any),inspect:async(target:any,_guests:any,allowUpdate:boolean,allowed:()=>Promise<void>)=>{
    assert.equal(allowUpdate,false,'reconnect inspection never reapplies an SSH update')
    await allowed()
    const s=await state(target.id)
    return {preflight:{...preflight(s.maintenance.architecture),apparmorActive:true},apparmor:reportApparmor,alpine:true,fixed:true,
      branch:'3.22',guests:[],hostSshUpdated:false}
  }}
async function reset(hostId:number,architecture:'x86_64'|'aarch64') {
  currentBoot=originalBoot;remotePhase='prepared';commands=[];reboots=0
  const host=await prisma.host.findUniqueOrThrow({where:{id:hostId},include:{onboardingNode:{include:{batch:true}}}})
  await prisma.host.update({where:{id:hostId},data:{securityHardening:{revision:SECURITY_HARDENING_REVISION,status:'needs-maintenance',
    identityHash:hardeningIdentityHash(host),environment:preflight(architecture)}}})
}
async function arrive(hostId:number){currentBoot=randomUUID();await prisma.hostAgent.update({where:{hostId},data:{lastSeenAt:new Date(),lastReport:{metrics:{bootId:currentBoot}}}})}
try {
  await prisma.systemConfig.upsert({where:{key:SECURITY_HARDENING_ENABLED_KEY},update:{value:'true'},create:{key:SECURITY_HARDENING_ENABLED_KEY,value:'true'}})
  const arm=await create('aarch64'),amd=await create('x86_64')
  const healthyBeforeContention={...await state(arm.id),status:'verified',nextCheckAt:new Date(Date.now()+86400000).toISOString()}
  await prisma.host.update({where:{id:arm.id},data:{securityHardening:healthyBeforeContention}})
  await prisma.$transaction(async tx => {
    await tx.$queryRaw`SELECT pg_advisory_xact_lock(4128,1)::text`
    await prepareAutomaticHostMaintenance(arm.id,deps)
    assert.deepEqual(await state(arm.id),healthyBeforeContention,'unrelated lane contention cannot shorten a healthy admission receipt or change stock')
    await assert.rejects(prepareAutomaticHostMaintenance(amd.id,deps),/HARDENING_BATCH_PAUSED/)
    assert.equal((await state(amd.id)).diagnostic.reason,'HARDENING_BATCH_PAUSED')
    assert.equal((await state(amd.id)).maintenance,undefined)
    assert.equal(commands.length,0);assert.equal(reboots,0)
    let observed:unknown
    try { await prisma.$transaction(async contender => {
      await contender.$executeRaw`SET LOCAL lock_timeout='100ms'`
      await contender.$queryRaw`SELECT pg_advisory_xact_lock(4128,1)::text`
    },{maxWait:1000,timeout:2000}) } catch(error) { observed=error }
    assert.ok(observed,'real PostgreSQL lock timeout must be exercised')
    assert.deepEqual(hardeningFailure(observed),{status:'retry',reason:'HARDENING_BUSY'})
    assert.equal(onboardingFailureCode(observed,'hardening'),'HARDENING_BUSY')
    assert.equal(onboardingFailureCode(observed,'checking'),'ONBOARDING_DATABASE_BUSY')
  },{maxWait:1000,timeout:8000})
  await reset(amd.id,'x86_64');await reset(arm.id,'aarch64')
  console.log('PASS real held maintenance lane causes bounded retry, no remote action; PostgreSQL lock timeout retains automatic onboarding')
  const blocked=await create('aarch64'),enrolled=await create('x86_64')
  await reset(blocked.id,'aarch64');await reset(enrolled.id,'x86_64')
  await prisma.host.update({where:{id:blocked.id},data:{securityHardening:{...await state(blocked.id),maintenance:{phase:'prepared'}}}})
  const leaseToken=randomUUID()
  const enrolledNode=await prisma.hostOnboardingNode.update({where:{hostId:enrolled.id},data:{status:'running',step:'hardening',
    leaseToken,leaseUntil:new Date(Date.now()+60000)}})
  await prepareAutomaticHostMaintenance(enrolled.id,deps,{nodeId:enrolledNode.id,leaseToken})
  assert.ok((await state(enrolled.id)).maintenance,'an original onboarding lease can use its own empty-host lane')
  await prisma.host.update({where:{id:blocked.id},data:{securityHardening:{...await state(blocked.id),maintenance:null}}})
  await prisma.host.update({where:{id:enrolled.id},data:{securityHardening:{...await state(enrolled.id),maintenance:null}}})
  console.log('PASS original-lease empty enrollment advances while another host has a nonterminal maintenance intent')
  const release=beginHostMutation(arm.id)
  await assert.rejects(prepareAutomaticHostMaintenance(arm.id,deps),/HARDENING_BUSY/)
  assert.equal((await state(arm.id)).maintenance,undefined,'active API work blocks maintenance registration')
  assert.equal((await state(arm.id)).diagnostic.reason,'HARDENING_BUSY','pre-intent failure is durable and visible')
  release();release()
  for(const reason of ['HARDENING_KERNEL_MANAGEMENT_PORT_UNPINNED','HARDENING_KERNEL_UDP_PATH_UNVERIFIED']) {
    await reset(arm.id,'aarch64');const before=await state(arm.id),count=commands.length
    await assert.rejects(prepareAutomaticHostMaintenance(arm.id,{...deps,managementNetwork:async()=>{throw Error(reason)}}),new RegExp(reason))
    const after=await state(arm.id)
    assert.equal(after.maintenance,undefined,'failed network admission cannot claim an AppArmor reboot')
    assert.equal(after.identityHash,before.identityHash);assert.deepEqual(after.environment,before.environment)
    assert.equal(commands.length,count,'failed admission does not dispatch a remote maintenance action')
    assert.equal(reboots,0)
  }
  await reset(arm.id,'aarch64')
  const healthy={...await state(arm.id),status:'verified'}
  await prisma.host.update({where:{id:arm.id},data:{securityHardening:healthy}})
  await prepareAutomaticHostMaintenance(arm.id,{...deps,managementNetwork:async()=>{assert.fail('healthy receipt must not start a reboot or query new admission')}})
  assert.deepEqual(await state(arm.id),healthy,'existing healthy stock is unchanged')
  await reset(arm.id,'aarch64')
  foreignOperation=true
  await prepareAutomaticHostMaintenance(arm.id,deps)
  assert.equal((await state(arm.id)).maintenance.error,'HARDENING_BUSY','an operation in another project prohibits remote preparation and persists its wait reason')
  assert.equal(commands.length,0);assert.equal(reboots,0)
  foreignOperation=false;await reset(arm.id,'aarch64')
  for(const malformed of [[],null,{running:null},{success:[{status:['Success']}]},{future:[{}]}]){
    invalidOperations=malformed
    await prepareAutomaticHostMaintenance(arm.id,deps)
    assert.equal((await state(arm.id)).maintenance.error,'HARDENING_BUSY','malformed responses cannot authorize remote maintenance')
    assert.equal(commands.length,0);assert.equal(reboots,0)
    await reset(arm.id,'aarch64')
  }
  invalidOperations=undefined
  await withHostMaintenanceLane(arm.id,async()=>{
    assert.throws(()=>beginHostMutation(arm.id),/安全维护/)
    await assert.rejects(withHostMaintenanceLane(arm.id,async()=>{}),/HARDENING_BUSY/)
  })
  await prepareAutomaticHostMaintenance(arm.id,{...deps,accepted:()=>false})
  assert.equal(commands.length,0);assert.equal((await state(arm.id)).maintenance,undefined,'unvalidated recipes stay inactive')
  assert.equal((await state(arm.id)).diagnostic.reason,'HARDENING_NATIVE_ACCEPTANCE_REQUIRED','a disabled recipe is reported instead of silently returning')
  assert.equal((await state(arm.id)).diagnostic.action,'blocked')
  assert.equal(await prisma.log.count({where:{module:'host',action:'host.security_hardening',content:{contains:`#${arm.id} 自动维护未启动`}}}),1)
  await prepareAutomaticHostMaintenance(arm.id,{...deps,accepted:()=>false})
  assert.equal(await prisma.log.count({where:{module:'host',action:'host.security_hardening',content:{contains:`#${arm.id} 自动维护未启动`}}}),1,'unchanged activation failures do not flood logs')
  await reset(arm.id,'aarch64')
  const unsafeReceipt={...await state(arm.id),diagnostic:{phase:'runtime',reason:'CUSTOMER_PRIVILEGE_FORBIDDEN',action:'blocked'},
    instances:[{instanceId:1,isolation:{status:'needs-maintenance',reason:'CUSTOMER_PRIVILEGE_FORBIDDEN'},ssh:{status:'needs-maintenance',reason:'CUSTOMER_PRIVILEGE_FORBIDDEN'}}]}
  await prisma.host.update({where:{id:arm.id},data:{securityHardening:unsafeReceipt}})
  await prepareAutomaticHostMaintenance(arm.id,{...deps,accepted:()=>false})
  assert.deepEqual(await state(arm.id),unsafeReceipt,'actual privilege failure must not be hidden by a missing boot recipe')
  await reset(arm.id,'aarch64')
  const notStoppedReceipt={...await state(arm.id),instances:[{instanceId:1,isolation:{status:'needs-maintenance',reason:'HARDENING_GUEST_NOT_RUNNING'},
    ssh:{status:'needs-maintenance',reason:'HARDENING_GUEST_NOT_RUNNING'}}]}
  await prisma.host.update({where:{id:arm.id},data:{securityHardening:notStoppedReceipt}})
  await prepareAutomaticHostMaintenance(arm.id,deps)
  assert.deepEqual(await state(arm.id),notStoppedReceipt,'a missing or foreign stopped customer receipt grants no maintenance authority')
  await reset(arm.id,'aarch64')
  const failedSshReceipt={...await state(arm.id),diagnostic:{phase:'host-inspection',reason:'ALPINE_SSH_PATCH_REQUIRED',action:'inspect'},
    host:{preflight:{status:'verified'},apparmor:{status:'needs-maintenance',reason:'HARDENING_APPARMOR_REQUIRED'},
      ssh:{status:'retry',reason:'ALPINE_SSH_PATCH_REQUIRED'}}}
  await prisma.host.update({where:{id:arm.id},data:{securityHardening:failedSshReceipt}})
  await prepareAutomaticHostMaintenance(arm.id,{...deps,accepted:()=>false})
  assert.deepEqual(await state(arm.id),failedSshReceipt,'actual host SSH failure must remain the primary diagnosis')
  await reset(arm.id,'aarch64')
  const resourceReceipt={...failedSshReceipt,diagnostic:{phase:'host-inspection',reason:'HARDENING_MEMORY_LOW',action:'wait'},
    host:{...failedSshReceipt.host,preflight:{status:'retry',reason:'HARDENING_MEMORY_LOW'},ssh:{status:'verified'}}}
  await prisma.host.update({where:{id:arm.id},data:{securityHardening:resourceReceipt}})
  await prepareAutomaticHostMaintenance(arm.id,deps)
  assert.deepEqual(await state(arm.id),resourceReceipt,'resource failures retain their exact reason and retry schedule')
  await reset(arm.id,'aarch64')
  for(const [delta,reason] of [[{status:'offline'},'HARDENING_OFFLINE'],[{poolFaulted:true},'HARDENING_HOST_QUARANTINED'],
    [{publicIpSyncBlocked:true},'HARDENING_PUBLIC_IP_PENDING'],[{installPending:true},'HARDENING_INSTALL_PENDING']] as const) {
    await prisma.host.update({where:{id:arm.id},data:delta})
    await assert.rejects(prepareAutomaticHostMaintenance(arm.id,deps),new RegExp(reason))
    assert.equal(commands.length,0,'current host gates prohibit all remote preparation')
    assert.equal((await state(arm.id)).maintenance,undefined)
    await prisma.host.update({where:{id:arm.id},data:{status:'online',poolFaulted:false,publicIpSyncBlocked:false,installPending:false}})
    await reset(arm.id,'aarch64')
  }
  losePrepare=true
  const prepareNow=Date.now
  let prepareOffset=0
  Date.now=()=>prepareNow()+prepareOffset
  try {
    await prepareAutomaticHostMaintenance(arm.id,{...deps,connect:async()=>{
      const client=await deps.connect()
      return {...client,request:async(...args:Parameters<typeof client.request>)=>{
        const result=await client.request(...args)
        if(String(args[1]).startsWith('/1.0/instances?'))prepareOffset=21*60000
        return result
      }} as typeof client
    }})
    assert.ok(!commands.includes('prepare'),'a slow initial baseline cannot dispatch preparation after its durable deadline')
    assert.equal(reboots,0)
  } finally {Date.now=prepareNow}
  await reset(arm.id,'aarch64');losePrepare=true
  await prepareAutomaticHostMaintenance(arm.id,deps)
  assert.equal((await state(arm.id)).maintenance.prepareHash,'0'.repeat(64));assert.equal(reboots,0)
  failBeforeDispatch=true
  await resumeAutomaticHostMaintenance(arm.id,deps)
  const requestId=(await state(arm.id)).maintenance.requestId
  assert.equal((await state(arm.id)).maintenance.phase,'reboot-intent');assert.equal(remotePhase,'prepared');assert.equal(reboots,0)
  loseReboot=true
  await resumeAutomaticHostMaintenance(arm.id,deps)
  assert.equal(reboots,1,'persisted intent safely closes a crash-before-dispatch window')
  assert.equal((await state(arm.id)).maintenance.requestId,requestId)
  await resumeAutomaticHostMaintenance(arm.id,deps);await resumeAutomaticHostMaintenance(arm.id,deps)
  assert.equal(reboots,1,'a committed remote reboot barrier prevents repeated execution after lost replies')
  await assert.rejects(prepareAutomaticHostMaintenance(amd.id,deps),/BATCH_PAUSED/)
  assert.equal((await state(amd.id)).maintenance,undefined)
  held=true;await arrive(arm.id);const beforeHeld=commands.length
  await resumeAutomaticHostMaintenance(arm.id,deps);assert.equal(commands.length,beforeHeld,'restore protection prevents remote calls');held=false
  await prisma.hostAgent.update({where:{hostId:arm.id},data:{lastSeenAt:new Date(0)}})
  await resumeAutomaticHostMaintenance(arm.id,deps)
  assert.equal((await state(arm.id)).maintenance.error,'HARDENING_RECONNECT_INCOMPLETE')
  assert.equal(hostMaintenanceBlocked(await state(arm.id)),true)
  await prisma.hostAgent.update({where:{hostId:arm.id},data:{lastSeenAt:new Date()}})
  await prisma.hostAgent.update({where:{hostId:arm.id},data:{lastReport:{metrics:{bootId:originalBoot}}}})
  await resumeAutomaticHostMaintenance(arm.id,deps)
  assert.equal((await state(arm.id)).maintenance.error,'HARDENING_RECONNECT_INCOMPLETE','a fresh heartbeat from the old boot is insufficient')
  await prisma.hostAgent.update({where:{hostId:arm.id},data:{lastReport:{metrics:{bootId:currentBoot}}}})
  mutateInventory=true;await resumeAutomaticHostMaintenance(arm.id,deps);mutateInventory=false
  assert.equal((await state(arm.id)).maintenance.phase,'blocked','unknown remote customers cannot be treated as empty')
  await reset(arm.id,'aarch64');await prepareAutomaticHostMaintenance(arm.id,deps);await arrive(arm.id)
  const intent=(await state(arm.id)).maintenance
  await prisma.host.update({where:{id:arm.id},data:{securityHardening:{...await state(arm.id),maintenance:{...intent,
    phase:'blocked',...expiredWindow(1),error:'HARDENING_RECONNECT_TIMEOUT'}}}})
  await resumeAutomaticHostMaintenance(arm.id,deps)
  assert.equal((await state(arm.id)).maintenance.phase,'verified','late original-identity boot gets read-only verification')
  assert.equal((await state(arm.id)).maintenance.error,undefined);assert.equal(reboots,1)
  await reset(amd.id,'x86_64');await prepareAutomaticHostMaintenance(amd.id,deps)
  assert.equal((await state(amd.id)).maintenance.architecture,'x86_64');assert.equal((await state(amd.id)).maintenance.phase,'waiting-boot')
  for(const [delta,reason] of [[{poolFaulted:true},'HARDENING_HOST_QUARANTINED'],[{publicIpSyncBlocked:true},'HARDENING_PUBLIC_IP_PENDING'],
    [{installPending:true},'HARDENING_INSTALL_PENDING']] as const) {
    const count:number=commands.length
    await prisma.host.update({where:{id:amd.id},data:delta})
    await resumeAutomaticHostMaintenance(amd.id,deps)
    assert.equal(commands.length,count,'resume must reacquire current host gates')
    assert.equal((await state(amd.id)).maintenance.error,reason)
    await prisma.host.update({where:{id:amd.id},data:{poolFaulted:false,publicIpSyncBlocked:false,installPending:false}})
  }
  await arrive(amd.id);reportApparmor=false
  await resumeAutomaticHostMaintenance(amd.id,deps);assert.equal((await state(amd.id)).maintenance.error,'HARDENING_RECONNECT_INCOMPLETE')
  reportApparmor=true;loseRestore=true;await resumeAutomaticHostMaintenance(amd.id,deps)
  assert.equal(remotePhase,'customers-restored','empty hosts also complete the independent remote journal')
  assert.notEqual((await state(amd.id)).maintenance.phase,'verified','a lost completion receipt cannot mark the host verified')
  assert.equal(hostMaintenanceBlocked(await state(amd.id)),true)
  const beforeRestoreRetry=reboots
  await resumeAutomaticHostMaintenance(amd.id,deps)
  assert.equal((await state(amd.id)).maintenance.phase,'verified')
  assert.equal(reboots,beforeRestoreRetry,'completion retry never reboots')
  await reset(amd.id,'x86_64');dependencyInstall=true
  await prepareAutomaticHostMaintenance(amd.id,deps)
  assert.deepEqual(commands,['prepare'],'dependency transaction yields instead of issuing a second bounded write in one call')
  assert.ok(Date.parse((await state(amd.id)).nextCheckAt) - Date.now() <= 1000, 'successful preparation has no fixed 30s backoff')
  assert.equal((await state(amd.id)).maintenance.prepareHash,prepareHash)
  assert.equal(reboots,0)
  await resumeAutomaticHostMaintenance(amd.id,deps)
  assert.equal(reboots,1);assert.equal((await state(amd.id)).maintenance.phase,'waiting-boot')
  await arrive(amd.id);await resumeAutomaticHostMaintenance(amd.id,deps)
  assert.equal((await state(amd.id)).maintenance.phase,'verified')
  await reset(amd.id,'x86_64');dependencyInstall=true
  await prepareAutomaticHostMaintenance(amd.id,deps)
  const continuationNow=Date.now
  let continuationOffset=0
  commands=[];Date.now=()=>continuationNow()+continuationOffset
  try {
    await resumeAutomaticHostMaintenance(amd.id,{...deps,connect:async()=>{
      const client=await deps.connect()
      return {...client,request:async(...args:Parameters<typeof client.request>)=>{
        const result=await client.request(...args)
        if(String(args[1]).startsWith('/1.0/instances?'))continuationOffset=21*60000
        return result
      }} as typeof client
    }})
    assert.deepEqual(commands,['status'],'a slow continuation baseline cannot dispatch another preparation after expiry')
    assert.equal(reboots,0);assert.equal(remotePhase,'preparing')
    await resumeAutomaticHostMaintenance(amd.id,deps)
    assert.deepEqual(commands,['status','status','rollback'],'expired partial preparation still permits exact rollback')
    assert.equal((await state(amd.id)).maintenance.phase,'aborted')
  } finally {Date.now=continuationNow}
  // Real READ COMMITTED race: the initial include sees the old node while a
  // writer holds its newer management address; authorization must re-read all
  // identity fields after acquiring the node lock, before remote dispatch.
  await reset(amd.id,'x86_64')
  let nodeLocked!:()=>void,releaseNode!:()=>void
  const nodeReady=new Promise<void>(resolve=>{nodeLocked=resolve}),nodeGate=new Promise<void>(resolve=>{releaseNode=resolve})
  const writer=prisma.$transaction(async tx=>{
    await tx.hostOnboardingNode.update({where:{hostId:amd.id},data:{managementIp:'10.253.212.250'}})
    nodeLocked();await nodeGate
  },{timeout:10000})
  await nodeReady
  const attempted=assert.rejects(prepareAutomaticHostMaintenance(amd.id,deps),/HARDENING_IDENTITY_CHANGED/)
  try {
    let waiting=false
    for(let i=0;i<60;i++) {
      const rows=await prisma.$queryRaw<Array<{waiting:boolean}>>`SELECT EXISTS(SELECT 1 FROM pg_stat_activity WHERE datname=current_database() AND wait_event_type='Lock' AND query LIKE '%host_onboarding_nodes%FOR SHARE%') AS waiting`
      if(rows[0]?.waiting){waiting=true;break}
      await new Promise(resolve=>setTimeout(resolve,20))
    }
    assert.ok(waiting,'observed actual authorization node-row lock wait')
  }finally{releaseNode()}
  await writer;await attempted
  assert.equal(commands.length,0,'changed current node identity prevents preparation and reboot dispatch')
  assert.equal((await state(amd.id)).maintenance,undefined)
  await prisma.hostOnboardingNode.update({where:{hostId:amd.id},data:{managementIp:amd.managementSshHost}})
  await reset(amd.id,'x86_64');losePrepare=true;await prepareAutomaticHostMaintenance(amd.id,deps)
  const expired=(await state(amd.id)).maintenance
  await prisma.host.update({where:{id:amd.id},data:{securityHardening:{...await state(amd.id),maintenance:{...expired,
    ...expiredWindow(1)}}}})
  commands=[]
  loseRollback=true;await resumeAutomaticHostMaintenance(amd.id,deps)
  assert.deepEqual(commands,['status','rollback'],'expired unknown preparation is only discovered and rolled back, never replayed')
  assert.equal(remotePhase,'rolled-back');assert.equal(reboots,0)
  await resumeAutomaticHostMaintenance(amd.id,deps)
  assert.equal((await state(amd.id)).maintenance.phase,'aborted','lost rollback reply resumes from the same remote journal')
  assert.equal(hostMaintenanceBlocked(await state(amd.id)),false)
  await reset(amd.id,'x86_64');losePrepare=true;await prepareAutomaticHostMaintenance(amd.id,deps)
  const undispatched=(await state(amd.id)).maintenance
  await prisma.host.update({where:{id:amd.id},data:{securityHardening:{...await state(amd.id),maintenance:{...undispatched,
    ...expiredWindow(1)}}}})
  const absentDeps={...deps,command:async(target:any,operation:any)=>{
    assert.equal(operation.action,'status','an expired absent journal cannot start preparation')
    return {...await deps.command(target,operation),prepareHash:'0'.repeat(64),phase:'absent'} as any
  }}
  await resumeAutomaticHostMaintenance(amd.id,absentDeps)
  assert.equal((await state(amd.id)).maintenance.phase,'aborted')
  assert.equal(reboots,0)
  await prepareAutomaticHostMaintenance(amd.id,deps)
  assert.equal((await state(amd.id)).maintenance.phase,'aborted','retry waits beyond every old wire-request lifetime')
  const exhausted=(await state(amd.id)).maintenance
  await prisma.host.update({where:{id:amd.id},data:{securityHardening:{...await state(amd.id),maintenance:{...exhausted,preparationRetries:2}}}})
  const beforeExhausted=commands.length
  await prepareAutomaticHostMaintenance(amd.id,deps)
  assert.equal(commands.length,beforeExhausted,'exhausted preparation grants no remote write')
  assert.equal((await state(amd.id)).diagnostic.reason,'HARDENING_PREPARATION_RETRY_EXHAUSTED')
  assert.equal((await state(amd.id)).diagnostic.action,'blocked')
  await prisma.host.update({where:{id:amd.id},data:{securityHardening:{...await state(amd.id),maintenance:exhausted}}})
  const aborted=(await state(amd.id)).maintenance
  await prisma.host.update({where:{id:amd.id},data:{securityHardening:{...await state(amd.id),maintenance:{...aborted,
    ...expiredWindow(3)}}}})
  const retryDeps={...deps,command:async(target:any,operation:any)=>{
    if(operation.action==='status'&&operation.prepareHash==='0'.repeat(64))return {...await deps.command(target,operation),prepareHash:'0'.repeat(64),phase:'absent'} as any
    return deps.command(target,operation)
  }}
  await prepareAutomaticHostMaintenance(amd.id,retryDeps)
  assert.equal((await state(amd.id)).maintenance.preparationRetries,1)
  assert.equal((await state(amd.id)).maintenance.requestId,aborted.requestId,'retry retains original authority and customer baseline')
  assert.equal(reboots,1)
  await arrive(amd.id);await resumeAutomaticHostMaintenance(amd.id,deps)
  assert.equal((await state(amd.id)).maintenance.phase,'verified')
  await reset(amd.id,'x86_64')
  const realNow=Date.now
  let clockOffset=0,inventoryReads=0
  Date.now=()=>realNow()+clockOffset
  try {
    await prepareAutomaticHostMaintenance(amd.id,{...deps,connect:async(...args:Parameters<typeof deps.connect>)=>{
      const client=await deps.connect(...args)
      return {...client,request:async(...requestArgs:Parameters<typeof client.request>)=>{
        const result=await client.request(...requestArgs)
        if(String(requestArgs[1]).startsWith('/1.0/instances?')&&++inventoryReads===3)clockOffset=21*60000
        return result
      }} as typeof client
    }})
    assert.equal(reboots,0,'expiry during final remote baseline check prohibits dispatch')
    assert.equal((await state(amd.id)).maintenance.error,'HARDENING_REQUEST_EXPIRED')
    assert.equal(remotePhase,'prepared','the remote reboot barrier was never crossed')
    await resumeAutomaticHostMaintenance(amd.id,deps)
    assert.equal((await state(amd.id)).maintenance.phase,'aborted','expired undispatched intent rolls back its exact original preparation')
  } finally {Date.now=realNow}
  await reset(amd.id,'x86_64')
  const secret=generateAgentSecret()
  const heartbeatAgent=await prisma.hostAgent.update({where:{hostId:amd.id},data:{agentId:generateAgentId(),
    secretHash:hashAgentSecret(secret),secretEncrypted:encryptSensitiveData(secret),lastSeenAt:null}})
  for(const name of ['authenticate','authenticateAdmin'])app.decorate(name,async(request:any)=>{
    request.user={id:admin.id,sid:prefix,iat:Math.floor(Date.now()/1000)+1}
  })
  globalThis.fetch=async()=>new Response(JSON.stringify({tag_name:'agent-v1.0.3',assets:[]}),{
    status:200,headers:{'content-type':'application/json'}})
  await app.register(agentRoutes,{prefix:'/agent'});registeredAgentRoutes=true
  let prepared!:()=>void,releasePreparation!:()=>void
  const preparing=new Promise<void>(resolve=>{prepared=resolve}),gate=new Promise<void>(resolve=>{releasePreparation=resolve})
  const waitingPrepare=prepareAutomaticHostMaintenance(amd.id,{...deps,command:async(target:any,operation:any)=>{
    if(operation.action==='prepare'){prepared();await gate}
    return deps.command(target,operation)
  }})
  let heartbeat:Promise<unknown>|undefined,preparationTimer:ReturnType<typeof setTimeout>|undefined,heartbeatTimer:ReturnType<typeof setTimeout>|undefined
  try{
    await Promise.race([preparing,waitingPrepare.then(()=>{throw Error('HARDENING_MAINTENANCE_TEST_PREPARE_NOT_REACHED')}),
      new Promise<never>((_,reject)=>{preparationTimer=setTimeout(()=>reject(Error('HARDENING_MAINTENANCE_TEST_PREPARE_TIMEOUT')),15000)})])
    clearTimeout(preparationTimer)
    const payload={version:'maintenance-lock-fixture',runtime:{goos:'linux',goarch:'amd64'},
      metrics:{heartbeatIntervalSeconds:30,bootId:currentBoot}}
    const timestamp=String(Date.now()),nonce=randomUUID(),bodyHash=createAgentBodyHash(payload)
    heartbeat=app.inject({method:'POST',url:'/agent/heartbeat',payload,headers:{
      'x-incudal-agent-id':heartbeatAgent.agentId,'x-incudal-timestamp':timestamp,'x-incudal-nonce':nonce,
      'x-incudal-body-sha256':bodyHash,'x-incudal-signature':createAgentSignature(secret,{method:'POST',path:'/agent/heartbeat',timestamp,nonce,bodyHash})
    }}).then(response=>{
      if(response.statusCode!==200)assert.fail('HARDENING_MAINTENANCE_TEST_HEARTBEAT_'+
        (/^AGENT_[A-Z_]+$/.test(response.json().code||'')?response.json().code:'REJECTED'))
      assert.equal(response.json().ok,true)
    })
    await Promise.race([heartbeat,new Promise<never>((_,reject)=>{
      heartbeatTimer=setTimeout(()=>reject(Error('HARDENING_MAINTENANCE_TEST_HEARTBEAT_LOCKED')),1500)
    })])
    const live=await prisma.hostAgent.findUniqueOrThrow({where:{hostId:amd.id}})
    assert.equal(live.agentId,heartbeatAgent.agentId);assert.equal(live.secretHash,heartbeatAgent.secretHash)
    assert.ok(live.lastSeenAt);assert.equal(reboots,0)
  }finally{
    clearTimeout(preparationTimer);clearTimeout(heartbeatTimer);releasePreparation()
    await waitingPrepare;await heartbeat?.catch(()=>{})
  }
  await arrive(amd.id);await resumeAutomaticHostMaintenance(amd.id,deps)
  assert.equal((await state(amd.id)).maintenance.phase,'verified')
  await reset(amd.id,'x86_64');failBeforeDispatch=true;await prepareAutomaticHostMaintenance(amd.id,deps)
  await prisma.user.update({where:{id:admin.id},data:{role:'user'}})
  const revoked=commands.length;await resumeAutomaticHostMaintenance(amd.id,deps)
  assert.equal(commands.length,revoked);assert.equal((await state(amd.id)).maintenance.error,'HARDENING_ADMIN_REQUIRED')
  await prisma.user.update({where:{id:admin.id},data:{role:'admin'}})
  await prisma.systemConfig.update({where:{key:SECURITY_HARDENING_ENABLED_KEY},data:{value:'false'}})
  await resumeAutomaticHostMaintenance(amd.id,deps);assert.equal(commands.length,revoked)
  await prisma.systemConfig.update({where:{key:SECURITY_HARDENING_ENABLED_KEY},data:{value:'true'}})
  await prisma.host.update({where:{id:amd.id},data:{serverFingerprint:'fixture-changed-pin'}})
  await resumeAutomaticHostMaintenance(amd.id,deps);assert.equal(commands.length,revoked)
  assert.equal((await state(amd.id)).maintenance.phase,'blocked')
  const after=await prisma.host.findUniqueOrThrow({where:{id:arm.id}})
  for(const key of ['url','userId','managementSshHost','managementSshPort','managementSshUser','serverCertificate','serverFingerprint'] as const)assert.equal(after[key],arm[key],key+' preserved')
  console.log('PASS isolated PostgreSQL maintenance: AMD64/ARM64, exact protocol, lost prepare/reboot replies, crash-before-dispatch, single reboot, durable global fence, late boot, stale Agent/unknown inventory, restore hold, revoked actor/policy/pin and unchanged host identity; no native reboot acceptance')
  console.log('PASS actual HMAC liveness during the original AppArmor maintenance preparation; current Agent credentials and original boot recovery retained')
}finally{
  globalThis.fetch=originalFetch
  if(registeredAgentRoutes)await app.close()
  await prisma.host.deleteMany({where:{id:{in:hosts}}})
  await prisma.hostOnboardingBatch.delete({where:{id:batch.id}})
  await prisma.user.delete({where:{id:admin.id}})
  if(policy)await prisma.systemConfig.update({where:{key:policy.key},data:{value:policy.value}})
  else await prisma.systemConfig.deleteMany({where:{key:SECURITY_HARDENING_ENABLED_KEY}})
  await closePrismaDatabase()
}
