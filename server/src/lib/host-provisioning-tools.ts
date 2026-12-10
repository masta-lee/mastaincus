import type { Prisma } from '@prisma/client'
export const HOST_PROVISIONING_CAPABILITY='host-provisioning-tools-v1'
export const HOST_PROVISIONING_MAX_AGE_MS=180000
export const INCUS_COMPAT_BASELINE_CAPABILITY='incus-compat-baseline-v1'
export const LEGACY_KERNEL_TERMINAL_REASON='HOST_MAINTENANCE_LEGACY_TERMINAL_UNCONFIRMED'
export const INCUS_COMPAT_FAILURE_REASONS=[LEGACY_KERNEL_TERMINAL_REASON,'HOST_MAINTENANCE_JOURNAL_UNKNOWN','HOST_MAINTENANCE_JOURNAL_CONFLICT',
 'HOST_MAINTENANCE_COORDINATION_PENDING','HOST_INCUS_COMPATIBILITY_WAITING_AUTHORITY','HOST_INCUS_COMPATIBILITY_CHECK_FAILED'] as const
const compatErrors=new Set<string>(INCUS_COMPAT_FAILURE_REASONS)
const hash=/^[a-f0-9]{64}$/,uuid=/^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/

/** Authenticated observation of the installed generation, never the new target. */
export function readHostIncusVerified(value:unknown,now=Date.now()) {
 if(!value||typeof value!=='object'||Array.isArray(value))return null
 const r=value as Record<string,unknown>,keys=['version','phase','requestId','hostIdentity','binaryHash','checkedAt','guests']
 const at=typeof r.checkedAt==='string'?Date.parse(r.checkedAt):NaN
 if(Object.keys(r).length!==keys.length||keys.some(key=>!(key in r))||r.version!==1||r.phase!=='verified'&&r.phase!=='rolled-back'||typeof r.requestId!=='string'||!uuid.test(r.requestId)||
  typeof r.hostIdentity!=='string'||!hash.test(r.hostIdentity)||typeof r.binaryHash!=='string'||!hash.test(r.binaryHash)||
  !Number.isFinite(at)||at>now+5000||now-at>=90000||!Array.isArray(r.guests)||r.guests.length>1)return null
 const guests:Array<{name:string;uuid:string;state:'Running'|'Stopped'}>=[]
 for(const value of r.guests){
  if(!value||typeof value!=='object'||Array.isArray(value))return null
  const g=value as Record<string,unknown>
  if(Object.keys(g).length!==3||typeof g.name!=='string'||!/^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$/.test(g.name)||
   typeof g.uuid!=='string'||!uuid.test(g.uuid)||g.state!=='Running'&&g.state!=='Stopped')return null
  guests.push({name:g.name,uuid:g.uuid,state:g.state})
 }
 return {version:1 as const,phase:r.phase,requestId:r.requestId,hostIdentity:r.hostIdentity,binaryHash:r.binaryHash,checkedAt:new Date(at).toISOString(),guests}
}
export function acceptHostServiceSecurity(v:unknown,signedAt:number,receivedAt:number){
 if(!v||typeof v!=='object'||Array.isArray(v))return null
 const r=v as Record<string,unknown>,at=typeof r.checkedAt==='string'?Date.parse(r.checkedAt):NaN,age=signedAt-at
 if(r.version!==1||typeof r.state!=='string'||!['checked','activation-required','waiting','retry','unknown'].includes(r.state)||
  !Array.isArray(r.pending)||r.pending.length>4||new Set(r.pending).size!==r.pending.length||r.pending.some(v=>typeof v!=='string'||!['lxcfs','clock','dns','packages'].includes(v))||
  typeof r.nextCheckAt!=='string'||!Number.isFinite(Date.parse(r.nextCheckAt))||typeof r.observationHash!=='string'||!/^[a-f0-9]{64}$/.test(r.observationHash)||
  !Number.isFinite(at)||age< -5000||age>=90000||Math.abs(signedAt-receivedAt)>60000)return null
 return {version:1,state:r.state,pending:r.pending,checkedAt:new Date(Math.min(at,receivedAt-Math.max(0,age))).toISOString(),nextCheckAt:r.nextCheckAt,observationHash:r.observationHash,
  ...(typeof r.appliedObservationHash==='string'&&/^[a-f0-9]{64}$/.test(r.appliedObservationHash)?{appliedObservationHash:r.appliedObservationHash}:{}),
  ...(r.state!=='checked'&&typeof r.originalObservationHash==='string'&&/^[a-f0-9]{64}$/.test(r.originalObservationHash)?{originalObservationHash:r.originalObservationHash}:{})}
}
export function acceptHostProvisioningStatus(v:unknown,signedAt:number,receivedAt:number){
 if(!v||typeof v!=='object'||Array.isArray(v)||!Number.isSafeInteger(signedAt)||!Number.isSafeInteger(receivedAt))return null
 const r=v as Record<string,unknown>,at=typeof r.checkedAt==='string'?Date.parse(r.checkedAt):NaN
 if(r.version!==1||typeof r.ready!=='boolean'||!Number.isFinite(at))return null
 const age=signedAt-at,valid=Number.isSafeInteger(signedAt)&&Math.abs(receivedAt-signedAt)<=60000&&age>=-5000&&age<HOST_PROVISIONING_MAX_AGE_MS
 const verified=valid?readHostIncusVerified(r.compatVerified,signedAt):null
 return {version:1,ready:r.ready&&valid,checkedAt:new Date(receivedAt-Math.max(0,Number.isFinite(age)?age:0)).toISOString(),
  ...(valid&&['needed','pending','verified'].includes(String(r.incusCompat))&&typeof r.compatHash==='string'&&/^[a-f0-9]{64}$/.test(r.compatHash)?{incusCompat:r.incusCompat,compatHash:r.compatHash,...(typeof r.compatRequest==='string'&&/^[a-f0-9-]{36}$/.test(r.compatRequest)?{compatRequest:r.compatRequest}:{})}:{}),
  ...(verified?{compatVerified:{...verified,checkedAt:new Date(receivedAt-Math.max(0,signedAt-Date.parse(verified.checkedAt))).toISOString()}}:{}),
  ...(valid&&typeof r.compatError==='string'&&compatErrors.has(r.compatError)?{compatError:r.compatError}:{}),
  ...(valid&&acceptHostServiceSecurity(r.serviceSecurity,signedAt,receivedAt)?{serviceSecurity:acceptHostServiceSecurity(r.serviceSecurity,signedAt,receivedAt)}:{}),
  ...(valid&&r.ready&&r.diskTools===true?{diskTools:true}:{}),
  ...(valid&&['pending','retry','checked','activation-required','verification-pending'].includes(String(r.securityPackages))?{securityPackages:r.securityPackages}:{}),
  ...(valid&&['retry','checked'].includes(String(r.legacyWorld))?{legacyWorld:r.legacyWorld}:{}),
  ...(!r.ready||!valid?{error:valid?'HOST_PROVISIONING_TOOLS_PENDING':'HOST_PROVISIONING_CLOCK_INVALID'}:{})}
}
export function hostProvisioningToolsReadyWhere(now=new Date()):Prisma.HostAgentWhereInput {
 return {enabled:true,lastSeenAt:{gt:new Date(now.getTime()-180000),lte:new Date(now.getTime()+5000)},capabilities:{array_contains:[HOST_PROVISIONING_CAPABILITY]},AND:[
  {lastReport:{path:['hostProvisioningStatus','version'],equals:1}},
  {lastReport:{path:['hostProvisioningStatus','ready'],equals:true}},
  {lastReport:{path:['hostProvisioningStatus','checkedAt'],gt:new Date(now.getTime()-180000).toISOString()}},
  {lastReport:{path:['hostProvisioningStatus','checkedAt'],lte:new Date(now.getTime()+5000).toISOString()}}
 ]}
}
export function hostProvisioningToolsReady(agent:{enabled:boolean;lastSeenAt:Date|null;capabilities:unknown;lastReport:unknown}|null|undefined,now=Date.now()):boolean{
 const v=(agent?.lastReport as {hostProvisioningStatus?:unknown}|null)?.hostProvisioningStatus
 const r=v as {version?:number;ready?:boolean;checkedAt?:string}|null,at=Date.parse(r?.checkedAt||'')
 return !!(agent?.enabled&&agent.lastSeenAt&&now-agent.lastSeenAt.getTime()<180000&&agent.lastSeenAt.getTime()<=now+5000&&
  Array.isArray(agent.capabilities)&&agent.capabilities.includes(HOST_PROVISIONING_CAPABILITY)&&r?.version===1&&r.ready===true&&at<=now+5000&&now-at<180000)
}
