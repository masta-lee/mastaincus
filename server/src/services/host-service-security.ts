import { Prisma } from '@prisma/client'
import { prisma } from '../db/prisma.js'
import { incusOperationsIdle } from '../lib/incus/incus-operations.js'
import { getIncusClient } from '../lib/incus/incus-pool.js'
import { transferHostIdentity } from '../lib/transfer-host-identity.js'
import { withHostMaintenanceLane } from '../lib/host-operation-lane.js'
import { lockCurrentHostAgent, type HostAgentRecord } from '../lib/host-agent-credentials.js'
import { hostRebootMaintenanceBlocked } from '../lib/host-maintenance-gate.js'
import { recoveryHeld } from './platform-backup-core.js'
import type { MaintenanceInstructionAuthority } from './incus-compatibility.js'
import { refreshHostMaintenanceCoordination } from './host-maintenance-coordination.js'
import { INCUS_COMPAT_BASELINE_CAPABILITY, readHostIncusVerified } from '../lib/host-provisioning-tools.js'

export const HOST_SERVICE_SECURITY_CAPABILITY = 'host-service-security-v1'
const record=(v:unknown):Record<string,unknown>=>v&&typeof v==='object'&&!Array.isArray(v)?v as Record<string,unknown>:{}
const hash=/^[a-f0-9]{64}$/,uuid=/^[a-f0-9]{8}-(?:[a-f0-9]{4}-){3}[a-f0-9]{12}$/
export function readHostServiceObservation(value:unknown,now=Date.now()) {
 const r=record(value),at=typeof r.checkedAt==='string'?Date.parse(r.checkedAt):NaN
 if(r.version!==1||typeof r.state!=='string'||!['checked','activation-required','waiting','retry','unknown'].includes(r.state)||
  !Array.isArray(r.pending)||r.pending.length>4||new Set(r.pending).size!==r.pending.length||r.pending.some(v=>typeof v!=='string'||!['lxcfs','clock','dns','packages'].includes(v))||
  typeof r.nextCheckAt!=='string'||!Number.isFinite(Date.parse(r.nextCheckAt))||r.reason!==undefined&&(typeof r.reason!=='string'||!/^HOST_[A-Z_]{1,80}$/.test(r.reason))||
  typeof r.observationHash!=='string'||!hash.test(r.observationHash)||!Number.isFinite(at)||at>now+5000||now-at>90000)return null
 return {version:1 as const,state:r.state,pending:r.pending as string[],checkedAt:new Date(at).toISOString(),nextCheckAt:r.nextCheckAt,observationHash:r.observationHash,
  appliedObservationHash:typeof r.appliedObservationHash==='string'&&hash.test(r.appliedObservationHash)?r.appliedObservationHash:null,
  originalObservationHash:r.state!=='checked'&&typeof r.originalObservationHash==='string'&&hash.test(r.originalObservationHash)?r.originalObservationHash:null}
}

/** This renews only the same already-running Incus reload inside a service
 * writer. It does not authorize planning or replaying unknown service steps. */
export function hostServiceIncusContinuation(agent:HostAgentRecord,fence:Record<string,unknown>,report:Record<string,unknown>,observation=readHostServiceObservation(report.serviceSecurity)) {
 return Array.isArray(agent.capabilities)&&agent.capabilities.includes(INCUS_COMPAT_BASELINE_CAPABILITY)&&
  fence.version===1&&fence.purpose==='host-service-security'&&fence.phase==='prepared'&&report.incusCompat==='pending'&&
  report.compatRequest===fence.requestId&&report.compatHash===fence.binaryHash&&observation?.originalObservationHash===fence.observationHash&&
  typeof fence.observationHash==='string'&&hash.test(fence.observationHash)&&
  (!report.compatError||report.compatError==='HOST_MAINTENANCE_COORDINATION_PENDING'||report.compatError==='HOST_INCUS_COMPATIBILITY_WAITING_AUTHORITY')
}

/** Only an explicit new-capability service observation can claim this purpose;
 * old Incus permits remain distinct. Calls execute in the bounded background. */
export async function hostServiceSecurityPermit(agent:HostAgentRecord, authority?:MaintenanceInstructionAuthority) {
 if(recoveryHeld()||!Array.isArray(agent.capabilities)||!agent.capabilities.includes(HOST_SERVICE_SECURITY_CAPABILITY))return null
 if(!agent.capabilities.includes('maintenance-coordination-v2')||!await refreshHostMaintenanceCoordination())return null
 const report=record(record(agent.lastReport).hostProvisioningStatus),observation=readHostServiceObservation(report.serviceSecurity)
 const original=await prisma.host.findUnique({where:{id:agent.hostId}})
 if(!original||!original.singleTenant||original.status!=='online'||original.poolFaulted||original.installPending||hostRebootMaintenanceBlocked(original.securityHardening))return null
 const state=record(original.securityHardening),saved=record(state.incusCompat)
 const prior=agent.capabilities.includes(INCUS_COMPAT_BASELINE_CAPABILITY)?readHostIncusVerified(report.compatVerified):null
 const advance=Boolean(saved.purpose==='host-service-security'&&saved.phase==='prepared'&&report.incusCompat==='needed'&&saved.binaryHash!==report.compatHash&&
  prior?.phase==='verified'&&prior.requestId===saved.requestId&&prior.hostIdentity===saved.hostIdentity&&prior.binaryHash===saved.binaryHash&&!prior.guests.length&&
  observation?.state==='checked'&&!observation.pending.length&&observation.appliedObservationHash===saved.observationHash&&
  (!report.compatError||report.compatError==='HOST_INCUS_COMPATIBILITY_WAITING_AUTHORITY'))
 if(saved.purpose==='host-service-security'&&!observation)return null
 if(!observation||typeof report.compatRequest!=='string'||!uuid.test(report.compatRequest)||typeof report.compatHash!=='string'||!hash.test(report.compatHash))return null
 if(saved.purpose!=='host-service-security'&&(observation.state!=='activation-required'||!observation.pending.length||report.incusCompat!=='verified'||saved.phase!=='verified'))return null
 if(saved.requestId!==report.compatRequest||!advance&&saved.binaryHash!==report.compatHash||saved.hostIdentity!==transferHostIdentity(original))return null
 const continuation=hostServiceIncusContinuation(agent,saved,report,observation)
 return withHostMaintenanceLane(agent.hostId,async()=>{
  // All-projects read stays outside the atomic claim transaction. Current DB
  // occupation is checked again under the same maintenance lane before writes.
  // The daemon may be between exit and restart during its original reload.
  // As in the Incus continuation path, renew its existing empty-host authority
  // without making an unreachable daemon a permanent recovery deadlock.
  if(!continuation){
   const client=await getIncusClient(original,prisma,5000)
   const inventory=await client.request<unknown[]>('GET','/1.0/instances?recursion=1&all-projects=true',null,5000)
   const ops=await client.request<unknown>('GET','/1.0/operations?recursion=1&all-projects=true',null,5000)
   if(!Array.isArray(inventory)||inventory.length||!incusOperationsIdle(ops))return null
  }
  return prisma.$transaction(async tx=>{
   await tx.$executeRaw`SET LOCAL lock_timeout='2s'`
   await lockCurrentHostAgent(tx,agent,'host')
   await authority?.(tx)
   const writeHost = async (args: Parameters<typeof tx.host.update>[0]) => { await authority?.(tx); return tx.host.update(args) }
   const host=await tx.host.findUniqueOrThrow({where:{id:agent.hostId}}),current=record(host.securityHardening),fence=record(current.incusCompat)
   const actual=await tx.hostAgent.findUniqueOrThrow({where:{id:agent.id}}),latest=record(record(actual.lastReport).hostProvisioningStatus),fresh=readHostServiceObservation(latest.serviceSecurity)
   if(!fresh||fresh.observationHash!==observation.observationHash||recoveryHeld()||!host.singleTenant||host.status!=='online'||host.poolFaulted||host.installPending||hostRebootMaintenanceBlocked(host.securityHardening)||transferHostIdentity(host)!==transferHostIdentity(original)||
    fence.requestId!==report.compatRequest||!advance&&fence.binaryHash!==report.compatHash||latest.compatHash!==report.compatHash||latest.compatRequest!==report.compatRequest||
    await tx.instance.count({where:{hostId:host.id,status:{not:'deleted'}}})||await tx.instanceTask.count({where:{status:{in:['PENDING','PROCESSING']},OR:[{hostId:host.id},{targetHostId:host.id},{replacementState:{path:['sourceHostId'],equals:host.id}}]}})||
    await tx.restoreTask.count({where:{hostId:host.id,status:{in:['PENDING','PROCESSING']}}})||await tx.backupUploadTask.count({where:{hostId:host.id,status:{in:['PENDING','PROCESSING']}}})||await tx.checkoutReservation.count({where:{hostId:host.id}}))return null
   if(fence.purpose==='host-service-security'&&fence.phase==='prepared') {
    if(advance){
     const proof=readHostIncusVerified(latest.compatVerified)
     if(!Array.isArray(actual.capabilities)||!actual.capabilities.includes(INCUS_COMPAT_BASELINE_CAPABILITY)||JSON.stringify(fence)!==JSON.stringify(saved)||!proof||proof.phase!=='verified'||proof.requestId!==fence.requestId||proof.hostIdentity!==fence.hostIdentity||proof.binaryHash!==fence.binaryHash||proof.guests.length||
      fresh.state!=='checked'||fresh.pending.length||fresh.appliedObservationHash!==fence.observationHash||latest.incusCompat!=='needed'||
      latest.compatError&&latest.compatError!=='HOST_INCUS_COMPATIBILITY_WAITING_AUTHORITY')return null
     const history=Array.isArray(current.incusCompatHistory)?current.incusCompatHistory.slice(-7):[]
     history.push({at:new Date().toISOString(),reason:'completed-service-previous-generation',fence:{...fence,phase:'verified',purpose:'incus-compat'},preparedFence:fence})
     const next={version:1,requestId:String(fence.requestId),hostIdentity:String(fence.hostIdentity),binaryHash:String(report.compatHash),phase:'prepared',purpose:'incus-compat',instances:[]}
     await writeHost({where:{id:host.id},data:{securityHardening:{...current,incusCompatHistory:history,incusCompat:next} as Prisma.InputJsonValue}})
     return {requestId:next.requestId,hostIdentity:next.hostIdentity,binaryHash:next.binaryHash,guests:[],expiresAt:new Date(Date.now()+240000).toISOString(),purpose:'incus-compat'}
    }
    if(fresh.state==='checked'&&!fresh.pending.length&&latest.incusCompat==='verified'&&fresh.appliedObservationHash===fence.observationHash){
     await writeHost({where:{id:host.id},data:{securityHardening:{...current,incusCompat:{...fence,phase:'verified',purpose:'incus-compat'}} as Prisma.InputJsonValue}})
     return null
    }
    const resume=hostServiceIncusContinuation(actual,fence,latest,fresh)
    if(continuation!==resume||resume&&JSON.stringify(fence)!==JSON.stringify(saved)||fence.observationHash!==fresh.observationHash&&!resume)return null
   } else {
    if(fence.phase!=='verified'||fresh.state!=='activation-required'||!fresh.pending.length||latest.incusCompat!=='verified')return null
    await writeHost({where:{id:host.id},data:{securityHardening:{...current,incusCompat:{...fence,phase:'prepared',purpose:'host-service-security',observationHash:fresh.observationHash,instances:[]}} as Prisma.InputJsonValue}})
   }
   return {requestId:String(fence.requestId),hostIdentity:String(fence.hostIdentity),binaryHash:String(fence.binaryHash),guests:[],expiresAt:new Date(Date.now()+120000).toISOString(),purpose:'host-service-security',observationHash:fence.purpose==='host-service-security'?String(fence.observationHash):fresh.observationHash}
  },{maxWait:2000,timeout:5000})
 })
}
