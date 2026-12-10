import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { createRequire } from 'node:module'
import ts from 'typescript'
import { SECURITY_HARDENING_REVISION, hardeningDiagnostic, hardeningFailure, hardeningPhaseLabel, hardeningReason } from '../src/lib/security-hardening.js'
import { HOST_MAINTENANCE_REVISION, readHostMaintenanceIntent } from '../src/lib/host-maintenance-plan.js'
import { HOST_KERNEL_MAINTENANCE_RECIPE, HOST_KERNEL_STATE_REVISION, readHostKernelInspection, readHostKernelIntent } from '../src/lib/host-kernel-maintenance-plan.js'
import { hostInstructionPublicView, hostInstructionLogContent, hostInstructionFailureReason } from '../src/lib/host-maintenance-instruction-diagnostics.js'
import { INCUS_COMPAT_FAILURE_REASONS } from '../src/lib/host-provisioning-tools.js'
import { zhCN, en, zhTW } from '../../client/src/locales/security-hardening.js'

// Evaluate the actual pure gate/view bodies, excluding imports and DB-only
// entry points. No Prisma client, PG, server or remote adapter is constructed.
const source = (path: string) => readFileSync(new URL(path, import.meta.url), 'utf8').replace(/\r\n/g, '\n')
function javascript(input: string): string {
  const parsed = ts.createSourceFile('subject.ts', input, ts.ScriptTarget.Latest, true, ts.ScriptKind.TS)
  const stripped = ts.factory.updateSourceFile(parsed, parsed.statements.filter(statement => !ts.isImportDeclaration(statement)))
  return ts.transpileModule(ts.createPrinter().printFile(stripped), { compilerOptions: {
    target: ts.ScriptTarget.ES2022, module: ts.ModuleKind.CommonJS
  } }).outputText
}
const gateSource = source('../src/lib/host-maintenance-gate.ts')
const gateStart = gateSource.indexOf('const object ='), gateEnd = gateSource.indexOf('export class HostMaintenanceError')
assert.ok(gateStart >= 0 && gateEnd > gateStart)
const gate = new Function('exports','readHostMaintenanceIntent','HOST_KERNEL_MAINTENANCE_RECIPE','readHostKernelIntent',
  javascript(gateSource.slice(gateStart,gateEnd)) + ';return {hostMaintenanceBlocked,hostRebootMaintenanceBlocked}')(
  {},readHostMaintenanceIntent,HOST_KERNEL_MAINTENANCE_RECIPE,readHostKernelIntent) as Pick<typeof import('../src/lib/host-maintenance-gate.js'),'hostMaintenanceBlocked'|'hostRebootMaintenanceBlocked'>
const hardeningPublicView = new Function('exports','SECURITY_HARDENING_REVISION','hardeningFailure','hardeningDiagnostic','hardeningPhaseLabel',
  'hostMaintenanceBlocked','readHostMaintenanceIntent','HOST_KERNEL_MAINTENANCE_RECIPE','HOST_KERNEL_STATE_REVISION','readHostKernelIntent','readHostKernelInspection',
  javascript(source('../src/lib/hardening-view.ts')) + ';return hardeningPublicView')(
  {},SECURITY_HARDENING_REVISION,hardeningFailure,hardeningDiagnostic,hardeningPhaseLabel,gate.hostMaintenanceBlocked,
  readHostMaintenanceIntent,HOST_KERNEL_MAINTENANCE_RECIPE,HOST_KERNEL_STATE_REVISION,readHostKernelIntent,readHostKernelInspection) as typeof import('../src/lib/hardening-view.js').hardeningPublicView

let cases = 0
function test(name: string, run: () => void) { try { run(); cases++ } catch (error) { console.error(name); throw error } }
async function asyncTest(name: string, run: () => Promise<void>) { try { await run(); cases++ } catch (error) { console.error(name); throw error } }
const now = Date.now(), at = new Date(now).toISOString(), deadline = new Date(now + 20 * 60_000).toISOString()
const id = '11111111-1111-4111-8111-111111111111', hash = 'a'.repeat(64), prepareHash = 'b'.repeat(64)
const intent = { revision:HOST_MAINTENANCE_REVISION,requestId:id,identityHash:hash,bootId:id,prepareHash,
  recipe:'alpine-apparmor-grub-v1',architecture:'x86_64',phase:'prepared',rebootIssued:false,startedAt:at,deadline,customers:[],
  history:[{phase:'prepared',at}] }
const kernelIntent = { ...intent,recipe:HOST_KERNEL_MAINTENANCE_RECIPE,expectedPlanHash:hash }
const receipt = { revision:SECURITY_HARDENING_REVISION,status:'verified',phase:'finished',checkedAt:at,
  nextCheckAt:new Date(now + 24 * 3600_000).toISOString() }
const plan = { status:'available',branch:'3.24',flavor:'linux-virt',bootloader:'grub',runningRelease:'6.18.58-0-virt',
  installedVersion:'6.18.58-r0',candidateVersion:'6.18.66-r0',candidateRelease:'6.18.66-0-virt',planHash:hash,reason:null }
const kernel = { revision:HOST_KERNEL_STATE_REVISION,identityHash:hash,status:'maintaining',checkedAt:at,nextCheckAt:deadline,plan,reason:null }
const compatibility = { version:1,requestId:id,hostIdentity:hash,phase:'prepared',binaryHash:prepareHash,instances:[] }

for (const phase of ['prepared','waiting-boot','restoring']) test(`${phase}: actual maintenance error`, () => {
  const maintenance = { ...kernelIntent,phase,rebootIssued:phase !== 'prepared',error:'HARDENING_KERNEL_PREPARE_CHANGED',
    history:[{phase:'prepared',at},{phase,at,reason:'HARDENING_KERNEL_PREPARE_CHANGED'}] }
  const saved = { ...receipt,maintenance,kernel,diagnostic:{phase:'runtime',reason:'HARDENING_APPARMOR_REQUIRED',instanceId:1} }
  const before = JSON.stringify(saved), view = hardeningPublicView(saved)
  assert.equal(view.status,'needs-maintenance')
  assert.equal(view.diagnostic?.reason,'HARDENING_KERNEL_PREPARE_CHANGED')
  assert.equal(view.diagnostic?.kind,'failure')
  assert.equal(view.diagnostic?.source,'maintenance')
  assert.equal(view.diagnostic?.instanceId,null,'an old guest diagnostic must not be attached to host maintenance')
  assert.equal(view.diagnostic?.nextActionKey,'reconcile')
  assert.equal(view.maintenance?.phase,phase)
  assert.equal(view.maintenance?.deadline,deadline)
  assert.equal(view.maintenance?.rebootIssued,phase !== 'prepared')
  assert.equal(view.maintenance?.history.length,2,'kernel history is parsed with its original recipe')
  assert.equal(view.maintenance?.history[1]?.reason,'HARDENING_KERNEL_PREPARE_CHANGED')
  assert.equal(gate.hostMaintenanceBlocked(saved),true)
  assert.equal(view.maintenanceBlocked,true)
  assert.equal(JSON.stringify(saved),before,'diagnosis never edits the original phase, hash, history, error or reboot authority')
})
for (const phase of ['prepared','waiting-boot','restoring']) test(`${phase}: normal waiting`, () => {
  const saved = { ...receipt,maintenance:{...intent,phase,rebootIssued:phase !== 'prepared'},diagnostic:{phase:'runtime',reason:'HARDENING_APPARMOR_REQUIRED'} }
  const view = hardeningPublicView(saved)
  assert.equal(view.status,'pending')
  assert.equal(view.diagnostic?.reason,'HARDENING_MAINTENANCE_PENDING')
  assert.equal(view.diagnostic?.action,'wait')
  assert.equal(view.diagnostic?.kind,'waiting')
  assert.equal(view.diagnostic?.nextActionKey,phase === 'prepared'?'maintenancePrepared':phase === 'restoring'?'maintenanceRestoring':'maintenanceBoot')
  assert.equal(gate.hostMaintenanceBlocked(saved),true)
})
test('kernel reason survives restoring without maintenance.error', () => {
  const view = hardeningPublicView({...receipt,maintenance:{...kernelIntent,phase:'restoring',rebootIssued:true},
    kernel:{...kernel,reason:'HARDENING_KERNEL_PACKAGE_INVENTORY_CHANGED'}})
  assert.equal(view.status,'needs-maintenance')
  assert.equal(view.diagnostic?.source,'kernel')
  assert.equal(view.diagnostic?.reason,'HARDENING_KERNEL_PACKAGE_INVENTORY_CHANGED')
  assert.equal(view.maintenance?.reason,null)
  assert.equal(view.kernel?.reason,'HARDENING_KERNEL_PACKAGE_INVENTORY_CHANGED')
})
test('compatibility prepared waits and never clears the gate', () => {
  const saved = {...receipt,incusCompat:compatibility}, view = hardeningPublicView(saved)
  assert.equal(view.status,'pending')
  assert.equal(view.diagnostic?.source,'compatibility')
  assert.equal(view.diagnostic?.kind,'waiting')
  assert.equal(view.diagnostic?.nextActionKey,'compatibilityWait')
  assert.equal(view.compatibility?.phase,'prepared')
  assert.equal(gate.hostMaintenanceBlocked(saved),true)
})
for (const field of ['error','reason']) test(`compatibility ${field} precedes old check and normal maintenance`, () => {
  const view = hardeningPublicView({...receipt,maintenance:intent,kernel:{...kernel,status:'waiting-empty',reason:'HARDENING_KERNEL_HOST_OCCUPIED'},
    incusCompat:{...compatibility,[field]:'HARDENING_MAINTENANCE_OWNER_CONFLICT'},diagnostic:{phase:'runtime',reason:'HARDENING_APPARMOR_REQUIRED'}})
  assert.equal(view.diagnostic?.source,'compatibility')
  assert.equal(view.diagnostic?.reason,'HARDENING_MAINTENANCE_OWNER_CONFLICT')
  assert.equal(view.diagnostic?.kind,'failure')
  assert.equal(view.status,'needs-maintenance')
})
test('current failed maintenance precedes compatibility failure', () => {
  const view = hardeningPublicView({...receipt,maintenance:{...kernelIntent,error:'HARDENING_KERNEL_MODULES_CHANGED'},
    incusCompat:{...compatibility,error:'HARDENING_MAINTENANCE_OWNER_CONFLICT'}})
  assert.equal(view.diagnostic?.reason,'HARDENING_KERNEL_MODULES_CHANGED')
  assert.equal(view.diagnostic?.source,'maintenance')
})
for (const phase of ['blocked','failed','future']) test(`compatibility ${phase} never has a null diagnostic`, () => {
  const view = hardeningPublicView({...receipt,incusCompat:{...compatibility,phase,error:'HARDENING_MAINTENANCE_OWNER_CONFLICT'}})
  assert.equal(view.compatibility?.phase,'blocked')
  assert.equal(view.diagnostic?.reason,'HARDENING_MAINTENANCE_OWNER_CONFLICT')
  assert.equal(view.diagnostic?.kind,'failure')
  assert.equal(view.status,'needs-maintenance')
})
for (const delta of [{expectedPlanHash:null},{customers:[{}]},{extra:'private-sentinel'},{history:[{phase:'future',at}]},
  {error:'private-sentinel'},{phase:['verified']},{recipe:'unknown-recipe'},{prepareHash:[]},{rebootIssued:false}]) test('invalid kernel terminal remains blocked', () => {
  const saved = {...receipt,maintenance:{...kernelIntent,phase:'verified',rebootIssued:true,...delta}}, before=JSON.stringify(saved)
  const view = hardeningPublicView(saved)
  assert.equal(view.status,'needs-maintenance')
  assert.equal(view.maintenance?.phase,'blocked')
  assert.ok(view.diagnostic)
  assert.equal(gate.hostMaintenanceBlocked(saved),true)
  assert.doesNotMatch(JSON.stringify(view),/private-sentinel/)
  assert.equal(JSON.stringify(saved),before)
})
for (const maintenance of ['private-sentinel',[],{}, {phase:'verified',recipe:'unknown-recipe'}]) test('unknown maintenance structure stays blocked', () => {
  const saved = {...receipt,maintenance}, view=hardeningPublicView(saved)
  assert.equal(view.status,'needs-maintenance')
  assert.equal(view.maintenance?.phase,'blocked')
  assert.ok(view.diagnostic)
  assert.equal(gate.hostMaintenanceBlocked(saved),true)
  assert.doesNotMatch(JSON.stringify(view),/private-sentinel/)
})
for (const legacy of [intent,kernelIntent]) test('valid terminal retains durable history and original healthy behavior', () => {
  const maintenance = {...legacy,phase:'verified',rebootIssued:true,history:[{phase:'prepared',at},{phase:'restoring',at,reason:'HARDENING_KERNEL_PREPARE_CHANGED'},{phase:'verified',at}]}
  const saved = {...receipt,maintenance}, before=JSON.stringify(saved), view=hardeningPublicView(saved)
  assert.equal(view.status,'verified')
  assert.equal(view.diagnostic,null)
  assert.equal(view.maintenance?.history.length,3)
  assert.equal(view.maintenance?.history[1]?.reason,'HARDENING_KERNEL_PREPARE_CHANGED')
  assert.equal(view.maintenance?.deadline,deadline)
  assert.equal(view.maintenance?.rebootIssued,true)
  assert.equal(gate.hostMaintenanceBlocked(saved),false)
  assert.equal(JSON.stringify(saved),before)
})
test('safe aborted history remains, without resurrecting a reboot', () => {
  const saved={...receipt,maintenance:{...kernelIntent,phase:'aborted',history:[{phase:'aborted',at,reason:'HARDENING_KERNEL_PREPARATION_ABORTED'}]}}
  const view=hardeningPublicView(saved)
  assert.equal(view.status,'verified')
  assert.equal(view.maintenance?.history[0]?.reason,'HARDENING_KERNEL_PREPARATION_ABORTED')
  assert.equal(view.maintenance?.rebootIssued,false)
  assert.equal(gate.hostMaintenanceBlocked(saved),false)
})
const finalization = {version:1,bootId:'22222222-2222-4222-8222-222222222222',proofHash:'c'.repeat(64),checkedAt:at,status:'pending'}
for(const withReason of [false,true]) test('verified with strict pending finalization is normal waiting, not complete',()=>{
  const maintenance={...kernelIntent,phase:'verified',rebootIssued:true,finalization,
    ...(withReason?{error:'HARDENING_KERNEL_RECONCILIATION_REQUIRED'}:{})}
  const saved={...receipt,maintenance,kernel:{...kernel,status:'activated',reason:withReason?'HARDENING_KERNEL_RECONCILIATION_REQUIRED':null}},before=JSON.stringify(saved)
  const view=hardeningPublicView(saved)
  assert.equal(view.status,'pending')
  assert.equal(view.maintenance?.phase,'verified','the original local verification stage is preserved')
  assert.equal(view.maintenance?.finalization?.status,'pending')
  assert.equal(view.maintenance?.finalization?.checkedAt,at)
  assert.equal(view.diagnostic?.reason,'HARDENING_KERNEL_RECONCILIATION_REQUIRED')
  assert.equal(view.diagnostic?.action,'wait')
  assert.equal(view.diagnostic?.kind,'waiting')
  assert.equal(view.diagnostic?.nextActionKey,'maintenanceFinalizing')
  assert.equal(gate.hostMaintenanceBlocked(saved),true)
  assert.equal(JSON.stringify(saved),before)
  assert.ok(!JSON.stringify(view).includes(finalization.proofHash),'root proof and identity are not public diagnostic text')
})
test('pending finalization cannot hide a real failed reconciliation',()=>{
  const saved={...receipt,maintenance:{...kernelIntent,phase:'verified',rebootIssued:true,finalization,error:'HARDENING_KERNEL_RECONCILIATION_INVALID'}}
  const view=hardeningPublicView(saved)
  assert.equal(view.status,'needs-maintenance')
  assert.equal(view.diagnostic?.reason,'HARDENING_KERNEL_RECONCILIATION_INVALID')
  assert.equal(view.diagnostic?.kind,'failure')
  assert.equal(gate.hostMaintenanceBlocked(saved),true)
})
test('released finalization preserves original healthy receipt behavior',()=>{
  const saved={...receipt,maintenance:{...kernelIntent,phase:'verified',rebootIssued:true,finalization:{...finalization,status:'released'}}}
  const view=hardeningPublicView(saved)
  assert.equal(view.status,'verified')
  assert.equal(view.diagnostic,null)
  assert.equal(view.maintenance?.finalization?.status,'released')
  assert.equal(gate.hostMaintenanceBlocked(saved),false)
})
for(const delta of [{version:2},{status:['pending']},{status:'future'},{proofHash:'private-sentinel'},{bootId:id},{extra:'private-sentinel'}]) test('invalid finalization never releases a terminal intent',()=>{
  const saved={...receipt,maintenance:{...kernelIntent,phase:'verified',rebootIssued:true,finalization:{...finalization,...delta}}},view=hardeningPublicView(saved)
  assert.equal(view.status,'needs-maintenance')
  assert.equal(view.maintenance?.phase,'blocked')
  assert.ok(view.diagnostic)
  assert.equal(gate.hostMaintenanceBlocked(saved),true)
  assert.doesNotMatch(JSON.stringify(view),/private-sentinel/)
})
test('blocked maintenance without a recorded error is still diagnosable', () => {
  const view=hardeningPublicView({...receipt,maintenance:{...intent,phase:'blocked'}})
  assert.equal(view.status,'needs-maintenance')
  assert.equal(view.diagnostic?.kind,'failure')
  assert.equal(view.diagnostic?.reason,'HARDENING_REMOTE_RESULT_UNKNOWN')
})
for (const untrusted of ['HARDENING_PRIVATE_SENTINEL','HARDENING_KERNEL_PREPARE_CHANGED private-sentinel','private-sentinel','constructor','toString','__proto__']) test('fixed error whitelist redacts arbitrary values', () => {
  assert.deepEqual(hardeningFailure(new Error(untrusted)),{status:'retry',reason:'HARDENING_CHECK_FAILED'})
  assert.equal(hardeningDiagnostic(untrusted,'host-inspection').reason,'HARDENING_CHECK_FAILED')
  assert.equal(typeof hardeningReason(untrusted),'string')
  assert.doesNotMatch(hardeningReason(untrusted),/private-sentinel|PRIVATE_SENTINEL/)
  const saved={...receipt,maintenance:{...intent,error:untrusted,history:[{phase:'prepared',at,reason:untrusted}]},
    diagnostic:{phase:'runtime',reason:untrusted,action:'private-sentinel',nextActionKey:'private-sentinel'}}
  assert.doesNotMatch(JSON.stringify(hardeningPublicView(saved)),/private-sentinel|PRIVATE_SENTINEL/)
})
for (const privilege of ['CUSTOMER_PRIVILEGE_FORBIDDEN','CUSTOMER_ISOLATION_UNSAFE']) test('privilege failure cannot expose an unrelated error.code', () => {
  assert.deepEqual(hardeningFailure(Object.assign(new Error(privilege),{code:'private-sentinel'})),{status:'needs-maintenance',reason:privilege})
  assert.deepEqual(hardeningFailure(Object.assign(new Error('private-sentinel'),{code:privilege})),{status:'needs-maintenance',reason:privilege})
})
test('a fixed privilege error.code retains original precedence over another fixed message',()=>{
  assert.equal(hardeningFailure(Object.assign(new Error('CUSTOMER_PRIVILEGE_FORBIDDEN'),{code:'CUSTOMER_ISOLATION_UNSAFE'})).reason,'CUSTOMER_ISOLATION_UNSAFE')
})
for (const [code,action,status] of [
  ['HARDENING_MAINTENANCE_WRITE_DEFERRED','wait','retry'],['HARDENING_KERNEL_HOST_OCCUPIED','wait','retry'],
  ['HARDENING_KERNEL_STEP_TIMEOUT','inspect','retry'],['HARDENING_KERNEL_BOOT_MISMATCH','inspect','retry'],
  ['HARDENING_KERNEL_RECONCILIATION_REQUIRED','blocked','needs-maintenance'],['HARDENING_KERNEL_RECONCILIATION_INVALID','blocked','needs-maintenance']
]) test('known codes distinguish waiting, retry inspection and blocking', () => {
  assert.equal(hardeningDiagnostic(code!,'host-inspection').action,action)
  assert.equal(hardeningFailure(new Error(code)).status,status)
})
test('original ordinary and unknown public views remain compatible', () => {
  assert.equal(hardeningPublicView(receipt).status,'verified')
  assert.equal(hardeningPublicView({...receipt,revision:'old'}).status,'pending')
  for(const input of [null,[],{instances:'private-sentinel'},{diagnostic:{phase:'private-sentinel',reason:'private-sentinel'}}]) {
    const view=hardeningPublicView(input)
    assert.equal(view.status,'pending')
    assert.doesNotMatch(JSON.stringify(view),/private-sentinel/)
  }
  assert.equal(hardeningPublicView({status:'retry',diagnostic:{phase:'runtime',reason:'HARDENING_GUEST_RUNTIME_UNSAFE',instanceId:1}}).diagnostic?.instanceId,1)
})
console.log(`Maintenance diagnosis, original gates and redaction: ${cases} cases passed`)

function leaves(value: unknown, prefix=''): string[] {
  return value && typeof value === 'object' ? Object.entries(value).flatMap(([key,item]) => leaves(item,prefix?`${prefix}.${key}`:key)) : [prefix]
}
const locales: Record<string,typeof zhCN>={zhCN,en,zhTW}
const fixedCodes=[...source('../src/lib/security-hardening.ts').matchAll(/\b(HARDENING_(?:KERNEL|MAINTENANCE)_[A-Z_]+):\s*\[/g)].map(match=>match[1]!)
assert.ok(fixedCodes.length>=7)
for(const [name,messages] of Object.entries(locales)) test(`${name}: every fixed diagnostic and next action is translated`, () => {
  assert.deepEqual(leaves(messages).sort(),leaves(zhCN).sort())
  for(const code of fixedCodes) {
    const diagnosis=hardeningDiagnostic(code,'host-inspection')
    assert.equal(diagnosis.reason,code)
    assert.ok((messages.reasons as Record<string,string>)[code],`${name} missing ${code}`)
    assert.ok(diagnosis.nextActionKey && (messages.nextActions as Record<string,string>)[diagnosis.nextActionKey],`${name} missing next action for ${code}`)
  }
  for(const key of ['heartbeatTitle','readinessTitle','contextUnconfirmed','hardeningTitle','resultUnconfirmed','lastResult','waitingTitle','failureTitle','rebootIssued','kernelTitle','compatibilityTitle'])
    assert.ok((messages as unknown as Record<string,string>)[key],`${name} missing ${key}`)
  for(const reason of [...INCUS_COMPAT_FAILURE_REASONS,'HOST_INCUS_COMPATIBILITY_BASELINE_REQUIRED']){
    assert.equal(hostInstructionFailureReason(Error(reason)),reason)
    assert.ok((messages.instructionReasons as Record<string,string>)[reason],`${name} missing instruction reason ${reason}`)
  }
})
console.log(`Three-language diagnostic contract: ${fixedCodes.length} fixed codes and all field/next-action keys passed`)

test('instruction snapshots expose only safe status and keep exact-host durable history',()=>{
  const task={status:'blocked',attempts:6,requestedAt:new Date(at),startedAt:null,nextAttemptAt:new Date(at),error:'HARDENING_KERNEL_CHANNEL_UPGRADE_REQUIRED',
    credentialHash:'private-sentinel',instruction:{secret:'private-sentinel'},leaseToken:'private-sentinel'}
  const events=[{action:'instruction_blocked',content:hostInstructionLogContent(93,'blocked',6,task.error),createdAt:new Date(at)},
    {action:'instruction_retry',content:hostInstructionLogContent(930,'retry',6,task.error),createdAt:new Date(at)}]
  const view=hostInstructionPublicView(task,events,93,at)!
  assert.equal(view.status,'blocked');assert.equal(view.attempts,6);assert.equal(view.history.length,1)
  assert.equal(view.reason,task.error);assert.doesNotMatch(JSON.stringify(view),/private-sentinel|credentialHash|instruction"|leaseToken/)
  assert.equal(hostInstructionPublicView(null,events,93,at)?.status,'none')
  assert.equal(hostInstructionPublicView(null,[],93,at),null)
  assert.equal(hostInstructionFailureReason(Error('https://private-sentinel/?token=private-sentinel')),'HARDENING_CHECK_FAILED')
})

// Run the real setup helpers and Vue computed/watch behavior without a DOM or
// a server. Timers and the one existing administrative read are controlled.
const clientRequire=createRequire(new URL('../../client/package.json',import.meta.url)),vue=clientRequire('vue')
const component=source('../../client/src/components/host/HostHardeningDetails.vue')
const script=component.match(/<script setup[^>]*>([\s\S]*?)<\/script>/)?.[1]
assert.ok(script)
function controller(initial=hardeningPublicView({...receipt,maintenance:kernelIntent}), extra: Record<string,unknown>={}) {
  const props=vue.reactive({hostId:93,hostName:'local-fixture',initial,...extra}),auth=vue.reactive({token:'fixture-only',user:{id:1,role:'admin'}}),route=vue.reactive({fullPath:'/admin/local-fixture'})
  const authSnapshot={aligned:true,current:()=>true},deactivated:Array<()=>void>=[],unmounted:Array<()=>void>=[]
  let closes=0,timers=0
  let read=async (_hostId:number)=>({hostId:93,...initial})
  let retry=async (hostId:number)=>({hostId,queued:true}),writes=0
  const scope=vue.effectScope()
  const context=scope.run(()=>new Function('exports','computed','nextTick','onMounted','onBeforeUnmount','onDeactivated','ref','watch','useI18n','useRoute','useAuthStore',
    'useDialogFocus','api','defineProps','defineEmits','window','setTimeout','clearTimeout',javascript(script!) +
    ';return {report,failed,loading,now,heartbeatState,inventoryState,recordedInventory,recordedHostStatus,heartbeatDiagnostics,duration,count,correlation,nextAction,current,refresh,close,instructionQueue,instructionState,retrying,retryFailed,retryInstruction}')(
    {},vue.computed,vue.nextTick,()=>{},(fn:()=>void)=>unmounted.push(fn),(fn:()=>void)=>deactivated.push(fn),vue.ref,vue.watch,
    ()=>({t:(key:string)=>key.split('.').slice(1).reduce((value:any,part:string)=>value?.[part],zhCN) || key,
      te:(key:string)=>typeof key.split('.').slice(1).reduce((value:any,part:string)=>value?.[part],zhCN)==='string',locale:vue.ref('zh-CN')}),
    ()=>route,()=>Object.assign(auth,{captureAuthentication:()=>authSnapshot}),()=>{}, {hostOnboarding:{securityHardening:(hostId:number)=>read(hostId),retryMaintenanceInstruction:(hostId:number)=>{writes++;return retry(hostId)}}},
    ()=>props,()=>()=>{closes++},{addEventListener:()=>{},removeEventListener:()=>{}},()=>++timers,()=>{}))
  context.now.value=now
  return {context,props,auth,route,authSnapshot,deactivated,setRead:(fn:typeof read)=>{read=fn},setRetry:(fn:typeof retry)=>{retry=fn},writes:()=>writes,closes:()=>closes,timers:()=>timers,
    dispose:()=>{unmounted.forEach(fn=>fn());scope.stop()}}
}
await asyncTest('actual setup: retry is single, retains failed reads and cannot update a changed route',async()=>{
  const blocked=hostInstructionPublicView({status:'blocked',attempts:6,requestedAt:new Date(at),startedAt:null,nextAttemptAt:new Date(at),error:'HOST_MAINTENANCE_INSTRUCTION_BLOCKED'},[],93,at)
  const initial={...hardeningPublicView(receipt),instructionQueue:blocked} as any
  const app=controller(initial)
  let release!:(value:{hostId:number;queued:boolean})=>void
  app.setRetry(()=>new Promise(resolve=>{release=resolve}))
  const first=app.context.retryInstruction();await app.context.retryInstruction()
  assert.equal(app.writes(),1);assert.equal(app.context.retrying.value,true)
  release({hostId:93,queued:true});await first;assert.equal(app.context.retrying.value,false)
  app.setRetry(async()=>{throw Error('private-sentinel')});await app.context.retryInstruction()
  assert.equal(app.context.retryFailed.value,true);assert.equal(app.context.report.value.instructionQueue.attempts,6)
  app.dispose()
  const changed=controller(initial)
  changed.setRetry(()=>new Promise(resolve=>{release=resolve}))
  const pending=changed.context.retryInstruction();changed.route.fullPath='/admin/another-host'
  const polls=changed.timers();release({hostId:93,queued:true});await pending
  assert.equal(changed.timers(),polls);assert.equal(changed.context.current(),false)
  changed.dispose()
})
test('actual setup: absent context is unknown, never inferred from a hardening receipt',()=>{
  const app=controller(hardeningPublicView(receipt))
  assert.equal(app.context.heartbeatState.value,'unknown')
  assert.equal(app.context.inventoryState.value,'unknown')
  assert.equal(app.context.report.value.status,'verified')
  app.dispose()
})
const diagnosticRound={startedAt:at,channel:'fallback',attempts:1,totalMs:0,attemptDetails:[{attempt:1,channel:'fallback',startedAt:at,statusCode:200,connectionReused:false,requestId:'a'.repeat(16),timings:{dnsMs:0,tcpMs:0,tlsMs:0,firstByteMs:0,readMs:0,totalMs:0}}]}
test('actual setup: fixed heartbeat timings retain zeros and prior failures',()=>{
  const app=controller({...hardeningPublicView(receipt),heartbeatDiagnostics:{version:1,consecutiveFailures:0,last:diagnosticRound,lastFailure:{...diagnosticRound,failureStage:'dns',failureCode:'timeout'},lastServer:{version:1,requestId:'b'.repeat(16),timings:{signature:0,heartbeatCommit:2}}}} as any)
  assert.equal(app.context.heartbeatDiagnostics.value.last.totalMs,0)
  assert.equal(app.context.heartbeatDiagnostics.value.lastFailure.failureStage,'dns')
  assert.equal(app.context.duration(0),'0 ms')
  assert.equal(app.context.count(0,3),'0')
  assert.equal(app.context.correlation('private-sentinel'),'—')
  app.dispose()
})
test('actual setup: unknown heartbeat fields never render as raw diagnostics',()=>{
  const app=controller({...hardeningPublicView(receipt),heartbeatDiagnostics:{version:1,consecutiveFailures:0,last:{...diagnosticRound,failureStage:'private-sentinel'},lastServer:{version:1,requestId:'b'.repeat(16),timings:{secret:1}}}} as any)
  assert.equal(app.context.heartbeatDiagnostics.value,null)
  app.props.initial=undefined
  assert.equal(app.context.duration(NaN),'—')
  assert.equal(app.context.count(-1,3),'—')
  app.dispose()
})
test('actual setup: heartbeat, host maintenance and stock remain independent',()=>{
  const app=controller(hardeningPublicView({...receipt,maintenance:{...kernelIntent,error:'HARDENING_KERNEL_PREPARE_CHANGED'}}),
    {heartbeat:{lastSeenAt:at,status:'maintenance',observedAt:at},readiness:{stock:'assigned',observedAt:at}})
  assert.equal(app.context.heartbeatState.value,'received')
  assert.equal(app.context.recordedHostStatus.value,'maintenance')
  assert.equal(app.context.inventoryState.value,'assigned')
  assert.equal(app.context.report.value.status,'needs-maintenance')
  assert.equal(app.context.nextAction(),zhCN.nextActions.reconcile)
  app.dispose()
})
test('actual setup: pending finalization has a specific waiting next action',()=>{
  const app=controller(hardeningPublicView({...receipt,maintenance:{...kernelIntent,phase:'verified',rebootIssued:true,finalization}}))
  assert.equal(app.context.report.value.status,'pending')
  assert.equal(app.context.report.value.maintenance.phase,'verified')
  assert.equal(app.context.nextAction(),zhCN.nextActions.maintenanceFinalizing)
  app.dispose()
})
test('actual setup: stale snapshots retain values but are unconfirmed',()=>{
  const old=new Date(now-91_000).toISOString(),app=controller(undefined,{heartbeat:{lastSeenAt:at,status:'online',observedAt:old},readiness:{stock:'available',observedAt:old}})
  assert.equal(app.context.heartbeatState.value,'unknown')
  assert.equal(app.context.inventoryState.value,'unknown')
  assert.equal(app.context.recordedInventory.value,'available')
  app.props.heartbeat={lastSeenAt:new Date(now-181_000).toISOString(),status:'online',observedAt:at}
  assert.equal(app.context.heartbeatState.value,'interrupted')
  app.props.heartbeat={lastSeenAt:null,status:'online',observedAt:at}
  assert.equal(app.context.heartbeatState.value,'not-seen')
  app.props.heartbeat={lastSeenAt:new Date(now+5000).toISOString(),status:'online',observedAt:at}
  assert.equal(app.context.heartbeatState.value,'unknown')
  app.dispose()
})
await asyncTest('actual setup: failed read retains the previous diagnostic and recovers',async()=>{
  const app=controller(),old=app.context.report.value
  app.setRead(async()=>{throw Error('private-sentinel')})
  await app.context.refresh()
  assert.equal(app.context.report.value,old)
  assert.equal(app.context.failed.value,true)
  app.setRead(async()=>({hostId:93,...hardeningPublicView({...receipt,maintenance:{...kernelIntent,error:'HARDENING_KERNEL_MODULES_CHANGED'}})}))
  await app.context.refresh()
  assert.equal(app.context.failed.value,false)
  assert.equal(app.context.report.value.diagnostic.reason,'HARDENING_KERNEL_MODULES_CHANGED')
  app.dispose()
})
await asyncTest('actual setup: wrong host result cannot replace retained data',async()=>{
  const app=controller(),old=app.context.report.value
  app.setRead(async()=>({hostId:94,...hardeningPublicView(receipt)}))
  await app.context.refresh()
  assert.equal(app.context.report.value,old)
  assert.equal(app.context.failed.value,true)
  app.dispose()
})
await asyncTest('actual setup: only the newest read can update this dialog',async()=>{
  const app=controller()
  let finish!:(value:any)=>void
  app.setRead(()=>new Promise(resolve=>{finish=resolve}))
  const old=app.context.refresh()
  app.setRead(async()=>({hostId:93,...hardeningPublicView({...receipt,maintenance:{...kernelIntent,error:'HARDENING_KERNEL_BOOT_FILES_CHANGED'}})}))
  await app.context.refresh()
  finish({hostId:93,...hardeningPublicView(receipt)})
  await old
  assert.equal(app.context.report.value.diagnostic.reason,'HARDENING_KERNEL_BOOT_FILES_CHANGED')
  app.dispose()
})
for(const change of ['auth','token','route','target','keepalive']) await asyncTest(`actual setup: ${change} invalidates pending reads`,async()=>{
  const app=controller(),previous=app.context.report.value
  let finish!:(value:any)=>void
  app.setRead(()=>new Promise(resolve=>{finish=resolve}))
  const pending=app.context.refresh()
  if(change==='auth') { app.authSnapshot.current=()=>false;app.auth.user.role='user' }
  if(change==='token') { app.authSnapshot.current=()=>false;app.auth.token+='-changed' }
  if(change==='route') app.route.fullPath='/admin/another-local-fixture'
  if(change==='target') app.props.hostId=94
  if(change==='keepalive') app.deactivated.forEach(fn=>fn())
  assert.equal(app.context.current(),false)
  assert.ok(app.closes()>0)
  finish({hostId:93,...hardeningPublicView(receipt)})
  await pending
  assert.equal(app.context.report.value,previous)
  assert.equal(app.timers(),0)
  app.dispose()
})
test('UI keeps existing dialog, focus, 44px control and separate diagnostic sections',()=>{
  assert.ok(component.includes('useDialogFocus(dialog,()=>opened.value,close)'))
  assert.ok(component.includes('onDeactivated(close)'))
  assert.ok(component.includes('min-height:44px'))
  assert.ok(component.includes("failed?t('securityHardening.resultUnconfirmed'):label(report.status)"))
  for(const section of ['data-hardening-heartbeat','data-hardening-readiness','data-hardening-diagnostic','data-hardening-kernel','data-hardening-compatibility'])assert.ok(component.includes(section))
  assert.ok(component.includes("label(report.maintenance.rebootIssued?'issued':'not-issued','rebootStates.')"))
  assert.ok(!component.includes('getAgentStatus('),'detail adds no version/network read')
  assert.ok(!component.includes('report.value=undefined'),'read failures never clear existing results')
})
console.log(`Actual Vue helpers, read retention and session/KeepAlive isolation passed; ${cases} total pure cases`)
