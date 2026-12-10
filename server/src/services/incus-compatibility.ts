import { randomUUID } from 'node:crypto'
import { incusOperationsIdle } from '../lib/incus/incus-operations.js'
import { Prisma } from '@prisma/client'
import { prisma } from '../db/prisma.js'
import { getIncusClient } from '../lib/incus/incus-pool.js'
import { getHostById } from '../db/hosts.js'
import { registeredGuestIdentity } from '../lib/registered-guest-identity.js'
import { transferHostIdentity } from '../lib/transfer-host-identity.js'
import { INSTANCE_OPERATION_LOCK_NAMESPACE, tryAdvisoryTransactionLock } from '../db/advisory-locks.js'
import { hostMaintenanceBlocked, hostRebootMaintenanceBlocked } from '../lib/host-maintenance-gate.js'
import { hostServiceSecurityPermit, hostServiceIncusContinuation, readHostServiceObservation } from './host-service-security.js'
import { withHostMaintenanceLane } from '../lib/host-operation-lane.js'
import { lockCurrentHostAgent, type HostAgentRecord } from '../lib/host-agent-credentials.js'
import { recoveryHeld } from './platform-backup-core.js'
import { refreshHostMaintenanceCoordination } from './host-maintenance-coordination.js'
import { INCUS_COMPAT_BASELINE_CAPABILITY, INCUS_COMPAT_FAILURE_REASONS, LEGACY_KERNEL_TERMINAL_REASON, readHostIncusVerified } from '../lib/host-provisioning-tools.js'
import { completeLegacyVerifiedHostKernelMaintenance } from './host-kernel-maintenance.js'
const record=(v:unknown):Record<string,any>=>v&&typeof v==='object'&&!Array.isArray(v)?v as Record<string,any>:{}
type Fence={version:1;requestId:string;hostIdentity:string;phase:'prepared'|'verified';binaryHash:string;instances:Array<{id:number;name:string;uuid:string;state:string}>}
export type MaintenanceInstructionAuthority = (tx: Prisma.TransactionClient) => Promise<void>

/** A durable host fence prevents new writes before the Agent's graceful daemon
 * reload. Existing paid guests stay running; deadlines and stop/delete intent
 * are handled by the normal expiry capability rather than being waived. */
export async function incusCompatibilityPermit(agent:HostAgentRecord, authority?:MaintenanceInstructionAuthority) {
 if(recoveryHeld()||!Array.isArray(agent.capabilities)||!agent.capabilities.includes('incus-sysinfo-compat-v1'))return null
 if(agent.capabilities.includes('maintenance-coordination-v2')&&!await refreshHostMaintenanceCoordination())return null
 const wireReport=record(record(agent.lastReport).hostProvisioningStatus)
 let report=wireReport
 if(!['needed','pending','verified'].includes(report.incusCompat))return null
 if(!/^[a-f0-9]{64}$/.test(report.compatHash||''))return null
 await completeLegacyVerifiedHostKernelMaintenance(agent,authority)
 const original=await prisma.host.findUniqueOrThrow({where:{id:agent.hostId}})
 if(!original.singleTenant||original.status!=='online'||original.installPending||original.poolFaulted)return null
 const saved=record(original.securityHardening),existing=record(saved.incusCompat) as Fence
 // A pending original service writer needs its same-target permission. It
 // does not authorize a different target while another owner is still busy.
 if(record(existing).purpose==='host-service-security'&&(!wireReport.compatError||wireReport.compatError==='HOST_INCUS_COMPATIBILITY_WAITING_AUTHORITY'||
  wireReport.compatError==='HOST_MAINTENANCE_COORDINATION_PENDING'&&existing.binaryHash===wireReport.compatHash&&existing.requestId===wireReport.compatRequest))return hostServiceSecurityPermit(agent,authority)
 // A healthy daemon alone cannot release another persistent maintenance owner.
 // The legacy exception requires the original kernel's complete acknowledgement
 // above; busy, unknown and conflicting journals must wait for a new observation.
 if(wireReport.compatError===LEGACY_KERNEL_TERMINAL_REASON){
  if(record(record(saved.maintenance).finalization).status!=='released'||record(saved.maintenance).phase!=='verified')throw Error(LEGACY_KERNEL_TERMINAL_REASON)
 }else if(INCUS_COMPAT_FAILURE_REASONS.includes(wireReport.compatError)&&wireReport.compatError!=='HOST_INCUS_COMPATIBILITY_WAITING_AUTHORITY'&&
  !hostServiceIncusContinuation(agent,record(existing),wireReport))throw Error(wireReport.compatError)
 const verified=agent.capabilities.includes(INCUS_COMPAT_BASELINE_CAPABILITY)?readHostIncusVerified(wireReport.compatVerified):null
 const finishOriginal=Boolean(verified?.phase==='verified'&&existing.version===1&&existing.phase==='prepared'&&wireReport.incusCompat==='needed'&&
  existing.binaryHash!==wireReport.compatHash&&wireReport.compatRequest===existing.requestId&&verified.requestId===existing.requestId&&verified.binaryHash===existing.binaryHash&&
  verified.hostIdentity===existing.hostIdentity&&existing.hostIdentity===transferHostIdentity(original))
 const supersedeUnapplied=Boolean(verified&&existing.version===1&&existing.phase==='prepared'&&record(existing).purpose!=='host-service-security'&&wireReport.incusCompat==='needed'&&
  existing.binaryHash!==wireReport.compatHash&&wireReport.compatRequest===existing.requestId&&verified.requestId===existing.requestId&&verified.binaryHash!==existing.binaryHash&&
  verified.hostIdentity===existing.hostIdentity&&existing.hostIdentity===transferHostIdentity(original))
 if(finishOriginal&&verified)report={...wireReport,incusCompat:'verified',compatRequest:verified.requestId,compatHash:verified.binaryHash}
 if(existing.version===1&&existing.phase==='prepared'&&wireReport.incusCompat==='needed'&&
  existing.binaryHash!==wireReport.compatHash&&!finishOriginal&&!supersedeUnapplied)throw Error('HOST_INCUS_COMPATIBILITY_BASELINE_REQUIRED')
 const service=readHostServiceObservation(report.serviceSecurity)
 if(record(existing).purpose==='host-service-security'||service?.state==='activation-required'&&service.pending.length&&wireReport.incusCompat==='verified')return hostServiceSecurityPermit(agent,authority)
 if(hostMaintenanceBlocked(original.securityHardening)&&existing.version!==1)return null
 // A repeated acknowledgement has no maintenance work. Taking the exclusive
 // lane on every heartbeat can refuse a customer mutation between its checks.
 if(existing.version===1&&existing.phase==='verified'&&report.incusCompat==='verified'&&
  report.compatRequest===existing.requestId&&report.compatHash===existing.binaryHash&&
  existing.hostIdentity===transferHostIdentity(original))return null
 const rows=await prisma.instance.findMany({where:{hostId:agent.hostId,status:{not:'deleted'}},orderBy:{id:'asc'}})
 const reactivateOriginal=existing.version===1&&existing.phase==='verified'&&report.incusCompat==='needed'&&report.compatRequest===existing.requestId&&
  existing.hostIdentity===transferHostIdentity(original)&&existing.binaryHash===report.compatHash
 const resumeOriginal=existing.version===1&&(existing.phase==='prepared'&&['pending','needed'].includes(report.incusCompat)||reactivateOriginal)&&
  report.compatRequest===existing.requestId&&existing.hostIdentity===transferHostIdentity(original)&&existing.binaryHash===report.compatHash
 let priorMatches=resumeOriginal
 if(resumeOriginal)for(const row of rows){const previous=existing.instances.find(i=>i.id===row.id&&i.name===row.incusId),identity=await registeredGuestIdentity(prisma,row,original),state=row.status==='running'?'Running':'Stopped';if(!previous||identity.uuid!==previous.uuid||!(state===previous.state||previous.state==='Running'&&state==='Stopped')){priorMatches=false;break}}
 const replies=new Map<string,unknown>()
 // Network waits precede all row locks. The short transaction below rechecks
 // current guests, tasks and identity against this exact pinned read snapshot.
 if(!resumeOriginal||!priorMatches&&reactivateOriginal){
  const target=await getHostById(agent.hostId);if(!target)throw Error('COMPAT_HOST_MISSING')
  const remote=await getIncusClient(target,prisma,5000)
  for(const row of rows){const path=`/1.0/instances/${encodeURIComponent(row.incusId)}`;replies.set(path,await remote.request<unknown>('GET',path,null,5000))}
  if(report.incusCompat!=='verified'||finishOriginal){const path='/1.0/operations?recursion=1&all-projects=true';replies.set(path,await remote.request<unknown>('GET',path,null,5000))}
 }
 const connect=async()=>({request:async<T>(_method:string,path:string,_body?:unknown,_timeout?:number):Promise<T>=>{if(!replies.has(path))throw Error('COMPAT_CURRENT_REMOTE_SNAPSHOT_MISSING');return replies.get(path) as T}})
 return withHostMaintenanceLane(agent.hostId,()=>prisma.$transaction(async tx=>{
  await tx.$executeRaw`SET LOCAL lock_timeout='2s'`
  for(const row of rows){if(!await tryAdvisoryTransactionLock(tx,INSTANCE_OPERATION_LOCK_NAMESPACE,row.id))return null;await tx.$queryRaw`SELECT id FROM instances WHERE id=${row.id} FOR UPDATE`}
  await lockCurrentHostAgent(tx,agent,'host')
  await authority?.(tx)
  const writeHost = async (args: Parameters<typeof tx.host.update>[0]) => { await authority?.(tx); return tx.host.update(args) }
  const host=await tx.host.findUniqueOrThrow({where:{id:agent.hostId}}),state=record(host.securityHardening),fence=record(state.incusCompat) as Fence
  if(recoveryHeld()||!host.singleTenant||host.status!=='online'||host.poolFaulted||host.installPending||hostRebootMaintenanceBlocked(host.securityHardening)||transferHostIdentity(host)!==transferHostIdentity(original))return null
  if(fence.version===1 && report.incusCompat==='verified' && report.compatRequest===fence.requestId &&
    fence.hostIdentity===transferHostIdentity(host) && fence.binaryHash===report.compatHash){
    const client=await connect()
    // The owner's newer stop/expiry/delete intent can legitimately change the
    // old baseline while the daemon reload is finishing. Verify current
    // bindings instead of retaining an obsolete state fence forever.
    const current=await tx.instance.findMany({where:{hostId:host.id,status:{not:'deleted'}}})
    if(finishOriginal&&verified&&(verified.guests.length!==current.length||current.some(row=>{
     const observed=verified.guests.find(guest=>guest.name===row.incusId)
     return !observed||observed.state!==(row.status==='running'?'Running':row.status==='stopped'?'Stopped':null)
    })))return null
    const nextInstances:Fence['instances']=[]
    for(const row of current){const saved=fence.instances.find(i=>i.id===row.id&&i.name===row.incusId);if(!saved)return null;const identity=await registeredGuestIdentity(tx,row,host);if(identity.uuid!==saved.uuid||finishOriginal&&verified?.guests.find(guest=>guest.name===row.incusId)?.uuid!==saved.uuid)return null;const remote=await client.request<{config?:Record<string,string>;status?:string}>('GET',`/1.0/instances/${encodeURIComponent(row.incusId)}`,null,5000);if(remote.config?.['volatile.uuid']!==saved.uuid)return null;if(finishOriginal){const state=row.status==='running'?'Running':'Stopped';if(remote.status!==state)return null;nextInstances.push({id:row.id,name:row.incusId,uuid:saved.uuid,state})}}
    if(finishOriginal){
     if(JSON.stringify(fence)!==JSON.stringify(existing)||!readHostIncusVerified(wireReport.compatVerified)||
      await tx.instanceTask.count({where:{status:{in:['PENDING','PROCESSING']},OR:[{hostId:host.id},{targetHostId:host.id},{replacementState:{path:['sourceHostId'],equals:host.id}}]}})||
      await tx.restoreTask.count({where:{hostId:host.id,status:{in:['PENDING','PROCESSING']}}})||
      await tx.backupUploadTask.count({where:{hostId:host.id,status:{in:['PENDING','PROCESSING']}}})||await tx.checkoutReservation.count({where:{hostId:host.id}}))return null
     const ops=await client.request<Record<string,unknown[]>>('GET','/1.0/operations?recursion=1&all-projects=true',null,5000)
     if(!incusOperationsIdle(ops))return null
     const history=Array.isArray(state.incusCompatHistory)?state.incusCompatHistory.slice(-7):[]
     history.push({at:new Date().toISOString(),reason:'completed-previous-generation',fence:{...fence,phase:'verified'},preparedFence:fence})
     const next:Fence={...fence,phase:'prepared',binaryHash:wireReport.compatHash,instances:nextInstances}
     // Keep the live stock fence throughout the generation change. The old
     // completion and new permission are published atomically, with no green gap.
     await writeHost({where:{id:host.id},data:{securityHardening:{...state,incusCompatHistory:history,incusCompat:next} as Prisma.InputJsonValue}})
     return {requestId:next.requestId,hostIdentity:next.hostIdentity,binaryHash:next.binaryHash,guests:next.instances.map(i=>({name:i.name,uuid:i.uuid,state:i.state})),expiresAt:new Date(Date.now()+240000).toISOString()}
    }
    await writeHost({where:{id:host.id},data:{securityHardening:{...state,incusCompat:{...fence,phase:'verified'}} as Prisma.InputJsonValue}})
    return null
  }
  if(recoveryHeld()||transferHostIdentity(host)!==transferHostIdentity(original)||
   await tx.instanceTask.count({where:{status:{in:['PENDING','PROCESSING']},OR:[{hostId:host.id},{targetHostId:host.id},{replacementState:{path:['sourceHostId'],equals:host.id}}]}})||
   await tx.restoreTask.count({where:{hostId:host.id,status:{in:['PENDING','PROCESSING']}}})||
   await tx.backupUploadTask.count({where:{hostId:host.id,status:{in:['PENDING','PROCESSING']}}})||
   await tx.checkoutReservation.count({where:{hostId:host.id}}))return null
  const occupants=await tx.instance.findMany({where:{hostId:host.id,status:{not:'deleted'}},orderBy:{id:'asc'}})
  if(occupants.length!==rows.length||occupants.some((i,n)=>i.id!==rows[n].id||i.incusId!==rows[n].incusId||i.userId!==rows[n].userId||!['running','stopped'].includes(i.status)))return null
  if(fence.version===1&&report.incusCompat==='pending'&&report.compatRequest!==fence.requestId)return null
  const reactivate=fence.version===1&&fence.phase==='verified'&&report.incusCompat==='needed'&&report.compatRequest===fence.requestId&&
   fence.hostIdentity===transferHostIdentity(host)&&fence.binaryHash===report.compatHash
  if(fence.version===1&&(fence.phase==='prepared'&&['pending','needed'].includes(report.incusCompat)||reactivate)&&report.compatRequest===fence.requestId&&fence.hostIdentity===transferHostIdentity(host)&&fence.binaryHash===report.compatHash){
   // The daemon may be down after an interrupted reload. Waiting for its API
   // before returning the original permit would deadlock Agent recovery. The
   // authenticated Agent validates the saved daemon/guest journal locally;
   // keep the durable host fence until its verified receipt and remote check.
   const current=[]
   let priorGuestsMatch=true
   for(const row of occupants){const previous=fence.instances.find(i=>i.id===row.id&&i.name===row.incusId),identity=await registeredGuestIdentity(tx,row,host),state=row.status==='running'?'Running':'Stopped';if(!previous||identity.uuid!==previous.uuid||!(state===previous.state||previous.state==='Running'&&state==='Stopped')){priorGuestsMatch=false;break}current.push({...previous,state})}
   if(priorGuestsMatch){
    if(reactivate)await writeHost({where:{id:host.id},data:{securityHardening:{...state,incusCompat:{...fence,phase:'prepared',instances:current}} as Prisma.InputJsonValue}})
    return {requestId:fence.requestId,hostIdentity:fence.hostIdentity,binaryHash:fence.binaryHash,guests:current.map(i=>({name:i.name,uuid:i.uuid,state:i.state})),expiresAt:new Date(Date.now()+240000).toISOString()}
   }
   // A completed fence can outlive deletion, resale or a legitimate rebuild.
   // Establish the new current baseline through the original pinned API below;
   // an interrupted prepared fence never accepts new customer authority.
   if(!reactivate)return null
  }
  const client=await connect()
  const instances=[]
  for(const row of occupants){const identity=await registeredGuestIdentity(tx,row,host);if(!identity.uuid)return null;const remote=await client.request<{config?:Record<string,string>;status?:string}>('GET',`/1.0/instances/${encodeURIComponent(row.incusId)}`,null,5000);if(remote.config?.['volatile.uuid']!==identity.uuid||remote.status!==(row.status==='running'?'Running':'Stopped'))return null;instances.push({id:row.id,name:row.incusId,uuid:identity.uuid,state:remote.status})}
  if(supersedeUnapplied&&verified){
   // The old prepared candidate is not called verified. A locked, terminal
   // local receipt proves its different installed baseline; pinned current API
   // and exact customer bindings independently authorize only the new target.
   if(JSON.stringify(fence)!==JSON.stringify(existing)||verified.binaryHash===fence.binaryHash||
    verified.guests.length!==instances.length||fence.instances.length!==instances.length||instances.some(instance=>{
     const prior=fence.instances.find(row=>row.id===instance.id&&row.name===instance.name),observed=verified.guests.find(row=>row.name===instance.name)
     return !prior||!observed||prior.uuid!==instance.uuid||observed.uuid!==instance.uuid||observed.state!==instance.state||
      prior.state!==instance.state&&!(prior.state==='Running'&&instance.state==='Stopped')
    }))return null
   const ops=await client.request<Record<string,unknown[]>>('GET','/1.0/operations?recursion=1&all-projects=true',null,5000)
   if(!incusOperationsIdle(ops))return null
   const history=Array.isArray(state.incusCompatHistory)?state.incusCompatHistory.slice(-7):[]
   history.push({at:new Date().toISOString(),reason:verified.phase==='rolled-back'?'superseded-rolled-back':'superseded-unapplied',fence})
   const next:Fence={...fence,phase:'prepared',binaryHash:report.compatHash,instances}
   await writeHost({where:{id:host.id},data:{securityHardening:{...state,incusCompatHistory:history,incusCompat:next} as Prisma.InputJsonValue}})
   return {requestId:next.requestId,hostIdentity:next.hostIdentity,binaryHash:next.binaryHash,guests:instances.map(i=>({name:i.name,uuid:i.uuid,state:i.state})),expiresAt:new Date(Date.now()+240000).toISOString()}
  }
  if(fence.version===1){
   if(fence.hostIdentity!==transferHostIdentity(host))return null
   if(fence.phase==='verified'&&report.incusCompat==='needed'&&report.compatRequest===fence.requestId&&!hostMaintenanceBlocked(state)){
    const ops=await client.request<Record<string,unknown[]>>('GET','/1.0/operations?recursion=1&all-projects=true',null,5000)
    if(!incusOperationsIdle(ops))return null
    const next:Fence={...fence,phase:'prepared',binaryHash:report.compatHash,instances}
    const history=Array.isArray(state.incusCompatHistory)?state.incusCompatHistory.slice(-7):[]
    history.push({at:new Date().toISOString(),fence})
    await writeHost({where:{id:host.id},data:{securityHardening:{...state,incusCompatHistory:history,incusCompat:next} as Prisma.InputJsonValue}})
    return {requestId:next.requestId,hostIdentity:next.hostIdentity,binaryHash:next.binaryHash,guests:next.instances.map(i=>({name:i.name,uuid:i.uuid,state:i.state})),expiresAt:new Date(Date.now()+240000).toISOString()}
   }
   if(fence.binaryHash!==report.compatHash)return null
   if(instances.some(i=>!fence.instances.some(old=>old.id===i.id&&old.name===i.name&&old.uuid===i.uuid&&(old.state===i.state||old.state==='Running'&&i.state==='Stopped'))))return null
   if(JSON.stringify(fence.instances)!==JSON.stringify(instances)){fence.instances=instances;await writeHost({where:{id:host.id},data:{securityHardening:{...state,incusCompat:fence} as Prisma.InputJsonValue}})}
   if(report.incusCompat==='verified'&&report.compatRequest===fence.requestId){await writeHost({where:{id:host.id},data:{securityHardening:{...state,incusCompat:{...fence,phase:'verified'}} as Prisma.InputJsonValue}});return null}
   if(fence.phase==='verified')return null
   return {requestId:fence.requestId,hostIdentity:fence.hostIdentity,binaryHash:fence.binaryHash,guests:fence.instances.map(i=>({name:i.name,uuid:i.uuid,state:i.state})),expiresAt:new Date(Date.now()+240000).toISOString()}
  }
  if(report.incusCompat!=='needed'||hostMaintenanceBlocked(host.securityHardening))return null
  const ops=await client.request<Record<string,unknown[]>>('GET','/1.0/operations?recursion=1&all-projects=true',null,5000)
  if(!incusOperationsIdle(ops))return null
  const next:Fence={version:1,requestId:randomUUID(),hostIdentity:transferHostIdentity(host),phase:'prepared',binaryHash:report.compatHash,instances}
  await writeHost({where:{id:host.id},data:{securityHardening:{...state,incusCompat:next} as Prisma.InputJsonValue}})
  return {requestId:next.requestId,hostIdentity:next.hostIdentity,binaryHash:next.binaryHash,guests:next.instances.map(i=>({name:i.name,uuid:i.uuid,state:i.state})),expiresAt:new Date(Date.now()+240000).toISOString()}
 },{maxWait:2000,timeout:8000}))
}
