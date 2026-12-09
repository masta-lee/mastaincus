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
  appliedObservationHash:typeof r.appliedObservationHash==='string'&&hash.test(r.appliedObservationHash)?r.appliedObservationHash:null}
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
 if(saved.purpose==='host-service-security'&&!observation)return null
 if(!observation||typeof report.compatRequest!=='string'||!uuid.test(report.compatRequest)||typeof report.compatHash!=='string'||!hash.test(report.compatHash))return null
 if(saved.purpose!=='host-service-security'&&(observation.state!=='activation-required'||!observation.pending.length||report.incusCompat!=='verified'||saved.phase!=='verified'))return null
 if(saved.requestId!==report.compatRequest||saved.binaryHash!==report.compatHash||saved.hostIdentity!==transferHostIdentity(original))return null
 return withHostMaintenanceLane(agent.hostId,async()=>{
  // All-projects read stays outside the atomic claim transaction. Current DB
  // occupation is checked again under the same maintenance lane before writes.
  const client=await getIncusClient(original,prisma,5000)
  const inventory=await client.request<unknown[]>('GET','/1.0/instances?recursion=1&all-projects=true',null,5000)
  const ops=await client.request<unknown>('GET','/1.0/operations?recursion=1&all-projects=true',null,5000)
  if(!Array.isArray(inventory)||inventory.length||!incusOperationsIdle(ops))return null
  return prisma.$transaction(async tx=>{
   await tx.$executeRaw`SET LOCAL lock_timeout='2s'`
   await lockCurrentHostAgent(tx,agent,'host')
   await authority?.(tx)
   const writeHost = async (args: Parameters<typeof tx.host.update>[0]) => { await authority?.(tx); return tx.host.update(args) }
   const host=await tx.host.findUniqueOrThrow({where:{id:agent.hostId}}),current=record(host.securityHardening),fence=record(current.incusCompat)
   const actual=await tx.hostAgent.findUniqueOrThrow({where:{id:agent.id}}),latest=record(record(actual.lastReport).hostProvisioningStatus),fresh=readHostServiceObservation(latest.serviceSecurity)
   if(!fresh||fresh.observationHash!==observation.observationHash||recoveryHeld()||!host.singleTenant||host.status!=='online'||host.poolFaulted||host.installPending||hostRebootMaintenanceBlocked(host.securityHardening)||transferHostIdentity(host)!==transferHostIdentity(original)||
    fence.requestId!==report.compatRequest||fence.binaryHash!==report.compatHash||latest.compatHash!==report.compatHash||latest.compatRequest!==report.compatRequest||
    await tx.instance.count({where:{hostId:host.id,status:{not:'deleted'}}})||await tx.instanceTask.count({where:{status:{in:['PENDING','PROCESSING']},OR:[{hostId:host.id},{targetHostId:host.id},{replacementState:{path:['sourceHostId'],equals:host.id}}]}})||
    await tx.restoreTask.count({where:{hostId:host.id,status:{in:['PENDING','PROCESSING']}}})||await tx.backupUploadTask.count({where:{hostId:host.id,status:{in:['PENDING','PROCESSING']}}})||await tx.checkoutReservation.count({where:{hostId:host.id}}))return null
   if(fence.purpose==='host-service-security'&&fence.phase==='prepared') {
    if(fresh.state==='checked'&&!fresh.pending.length&&latest.incusCompat==='verified'&&fresh.appliedObservationHash===fence.observationHash){
     await writeHost({where:{id:host.id},data:{securityHardening:{...current,incusCompat:{...fence,phase:'verified',purpose:'incus-compat'}} as Prisma.InputJsonValue}})
     return null
    }
    if(fence.observationHash!==fresh.observationHash)return null
   } else {
    if(fence.phase!=='verified'||fresh.state!=='activation-required'||!fresh.pending.length||latest.incusCompat!=='verified')return null
    await writeHost({where:{id:host.id},data:{securityHardening:{...current,incusCompat:{...fence,phase:'prepared',purpose:'host-service-security',observationHash:fresh.observationHash,instances:[]}} as Prisma.InputJsonValue}})
   }
   return {requestId:String(fence.requestId),hostIdentity:String(fence.hostIdentity),guests:[],expiresAt:new Date(Date.now()+120000).toISOString(),purpose:'host-service-security',observationHash:fresh.observationHash}
  },{maxWait:2000,timeout:5000})
 })
}
