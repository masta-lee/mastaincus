import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { execFileSync } from 'node:child_process'
import { fileURLToPath } from 'node:url'
import type { HostKernelRecoveryOperation } from '../src/services/host-kernel-maintenance-channel.js'
import { readHostKernelReconciliationReceipt, readHostKernelIntent, HOST_KERNEL_MAINTENANCE_RECIPE } from '../src/lib/host-kernel-maintenance-plan.js'
import { HOST_MAINTENANCE_REVISION } from '../src/lib/host-maintenance-plan.js'
import { acceptHostServiceSecurity } from '../src/lib/host-provisioning-tools.js'
process.env.DATABASE_URL ||= 'postgresql://fixture:fixture@127.0.0.1:1/maintenance_protocol_pool_test'
const { hostRebootMaintenanceBlocked } = await import('../src/lib/host-maintenance-gate.js')
const { hostKernelReconciliationCommand, hostKernelWireOperation, hostKernelWireExpiry } = await import('../src/services/host-kernel-maintenance-channel.js')
const { readGatewayKernelReconciliationCapability } = await import('../src/services/onboarding-ssh.js')
const { readHostServiceObservation } = await import('../src/services/host-service-security.js')
const hash='a'.repeat(64),zero='0'.repeat(64),nodeId=randomUUID(),requestId=randomUUID(),bootId=randomUUID(),currentBoot=randomUUID(),now=Date.now()
const plan={status:'available' as const,branch:'3.24',flavor:'linux-virt',bootloader:'grub',runningRelease:'6.18.58-0-virt',installedVersion:'6.18.58-r0',candidateVersion:'6.18.66-r0',candidateRelease:'6.18.66-0-virt',planHash:hash,reason:null}
const kernel={version:1,nodeId,requestId,identityHash:hash,originalBootId:bootId,bootId:currentBoot,architecture:'x86_64',recipe:HOST_KERNEL_MAINTENANCE_RECIPE,prepareHash:hash,phase:'activated',plan}
const recovery={version:1,kernel,proofHash:hash}
let controls=0
const equal=(a:unknown,b:unknown,message?:string)=>{controls++;assert.deepEqual(a,b,message)}
equal(readHostKernelReconciliationReceipt(recovery),recovery)
for(const delta of [{version:true},{proofHash:zero.slice(1)},{kernel:{...kernel,phase:'prepared'}},{kernel:{...kernel,bootId}},{extra:1}]){controls++;assert.throws(()=>readHostKernelReconciliationReceipt({...recovery,...delta}))}
const intent={revision:HOST_MAINTENANCE_REVISION,requestId,identityHash:hash,bootId,prepareHash:hash,recipe:HOST_KERNEL_MAINTENANCE_RECIPE,architecture:'x86_64',phase:'verified',rebootIssued:true,startedAt:new Date(now-1000).toISOString(),deadline:new Date(now+1199000).toISOString(),customers:[],expectedPlanHash:hash}
const finalization={version:1,bootId:currentBoot,proofHash:hash,checkedAt:new Date(now).toISOString(),status:'pending'}
equal(hostRebootMaintenanceBlocked({maintenance:readHostKernelIntent({...intent,finalization})}),true)
equal(hostRebootMaintenanceBlocked({maintenance:readHostKernelIntent({...intent,phase:'restoring',finalization})}),true,'pending new writer also blocks an original v1 phase reader')
equal(hostRebootMaintenanceBlocked({maintenance:readHostKernelIntent({...intent,finalization:{...finalization,status:'released'}})}),false)
equal(hostRebootMaintenanceBlocked({maintenance:intent}),false,'legacy terminal remains compatible')
for(const delta of [{version:true},{status:['pending']},{bootId},{proofHash:'A'.repeat(64)},{checkedAt:'invalid'},{extra:1}]){controls++;assert.throws(()=>readHostKernelIntent({...intent,finalization:{...finalization,...delta}}));equal(hostRebootMaintenanceBlocked({maintenance:{...intent,finalization:{...finalization,...delta}}}),true)}
const operation:HostKernelRecoveryOperation={action:'reconcile',requestId,identityHash:hash,bootId,prepareHash:hash,recipe:HOST_KERNEL_MAINTENANCE_RECIPE,architecture:'x86_64',expectedPlanHash:hash,customers:[],deadline:new Date(now-1000).toISOString()}
equal(hostKernelWireExpiry(operation,now),now+59000,'recovery reads do not resurrect expired preparation rights')
equal(hostKernelWireOperation(operation,nodeId,now+59000).action,'reconcile')
for(const value of [{kernelReconciliationVersion:true,kernelReconciliationModuleHash:hash},{kernelReconciliationVersion:1,kernelReconciliationModuleHash:'A'.repeat(64)},{kernelReconciliationVersion:1}]){controls++;assert.throws(()=>readGatewayKernelReconciliationCapability(value))}
equal(readGatewayKernelReconciliationCapability({kernelReconciliationVersion:1,kernelReconciliationModuleHash:hash}),{kernelReconciliationVersion:1,kernelReconciliationModuleHash:hash})
let exchanges=0
const dependencies={command:async()=>({} as any),capable:async()=>true,reconciliationCapable:async()=>true,exchange:async()=>{exchanges++;return recovery}}
equal(await hostKernelReconciliationCommand({onboardingNode:{id:nodeId}} as any,operation,dependencies),recovery)
controls++;await assert.rejects(hostKernelReconciliationCommand({onboardingNode:{id:nodeId}} as any,operation,{...dependencies,reconciliationCapable:async()=>false}),/CHANNEL_UPGRADE_REQUIRED/)
equal(exchanges,1,'unknown reconciliation capability sends no operation')
for(const change of [{nodeId:randomUUID()},{requestId:randomUUID()},{identityHash:zero},{prepareHash:zero},{bootId},{plan:{...plan,planHash:zero}}]){controls++;await assert.rejects(hostKernelReconciliationCommand({onboardingNode:{id:nodeId}} as any,operation,{...dependencies,exchange:async()=>({...recovery,kernel:{...kernel,...change}})}),/RESULT_UNKNOWN/)}
const observation={version:1,state:'activation-required',pending:['lxcfs'],checkedAt:new Date(now).toISOString(),nextCheckAt:new Date(now+60000).toISOString(),observationHash:hash}
equal(readHostServiceObservation(observation,now)?.observationHash,hash)
equal(readHostServiceObservation({...observation,state:'unknown',observationHash:zero,originalObservationHash:hash},now)?.originalObservationHash,hash)
equal(readHostServiceObservation({...observation,state:'checked',originalObservationHash:hash},now)?.originalObservationHash,null,'checked is not original-writer continuation')
equal(readHostServiceObservation({...observation,originalObservationHash:'invalid'},now)?.originalObservationHash,null)
for(const delta of [{state:['checked']},{pending:['other']},{pending:['lxcfs','lxcfs']},{checkedAt:new Date(now-91000).toISOString()},{observationHash:'bad'}])equal(readHostServiceObservation({...observation,...delta},now),null)
equal(acceptHostServiceSecurity(observation,now,now)?.checkedAt,new Date(now).toISOString())
equal(acceptHostServiceSecurity({...observation,state:'unknown',observationHash:zero,originalObservationHash:hash},now,now)?.originalObservationHash,hash)
equal(acceptHostServiceSecurity({...observation,state:'checked',originalObservationHash:hash},now,now)?.originalObservationHash,undefined)
equal(acceptHostServiceSecurity({...observation,checkedAt:new Date(now-91000).toISOString()},now,now),null)
console.log(`PASS ${controls} strict maintenance reconciliation/finalization/capability/service observation controls; no root/host or real network used`)
execFileSync(process.platform==='win32'?'python':'python3',['-I','-B',fileURLToPath(new URL('../../scripts/test-host-kernel-reconciliation.py',import.meta.url))],{stdio:'inherit',timeout:120000})
execFileSync(process.platform==='win32'?'python':'python3',['-I','-B',fileURLToPath(new URL('../../scripts/test-heartbeat-relay.py',import.meta.url))],{stdio:'inherit',timeout:120000,windowsHide:true,
  env:{...process.env,...(process.platform==='win32'?{REVIEW_OPENSSL:'C:/Program Files/Git/usr/bin/openssl.exe'}:{})}})
await(await import('../src/db/prisma.js')).closePrismaDatabase()
