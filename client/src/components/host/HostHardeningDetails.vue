<script setup lang="ts">
import { computed, nextTick, onMounted, onBeforeUnmount, onDeactivated, ref, watch } from 'vue'
import { useI18n } from 'vue-i18n'
import { useRoute } from 'vue-router'
import { useAuthStore } from '@/stores/auth'
import { useDialogFocus } from '@/composables/useDialogFocus'
import api from '@/api/admin'
import type { HardeningView, HardeningCheckView, HardeningHeartbeatContext, HardeningReadinessContext, HardeningHeartbeatRound } from '@/types/security-hardening'

const props=defineProps<{ hostId:number; hostName:string; initial?:HardeningView; heartbeat?:HardeningHeartbeatContext; readiness?:HardeningReadinessContext }>()
const emit=defineEmits<{close:[]}>()
const {t,te,locale}=useI18n(),auth=useAuthStore(),route=useRoute()
const dialog=ref<HTMLDialogElement|null>(null),opened=ref(false),report=ref(props.initial),failed=ref(false),loading=ref(false)
const retrying=ref(false),retryFailed=ref(false)
const authentication=auth.captureAuthentication(),originalRoute=route.fullPath,originalHostId=props.hostId
const now=ref(Date.now())
let alive=true,sequence=0,retrySequence=0,timer:ReturnType<typeof setTimeout>|undefined
const current=()=>alive&&props.hostId===originalHostId&&authentication.aligned&&authentication.current()&&auth.user?.role==='admin'&&route.fullPath===originalRoute
function close(){alive=false;sequence++;retrySequence++;clearTimeout(timer);opened.value=false;dialog.value?.close();emit('close')}
useDialogFocus(dialog,()=>opened.value,close)
const label=(code:string,prefix='')=>te(`securityHardening.${prefix}${code}`)?t(`securityHardening.${prefix}${code}`):t('securityHardening.unknown')
const nextAction=()=>{
  const diagnosis=report.value?.diagnostic
  if(diagnosis?.reason==='HARDENING_NATIVE_ACCEPTANCE_REQUIRED')return t('securityHardening.nativeAcceptanceNext')
  if(diagnosis?.reason==='HARDENING_BOOT_LAYOUT_UNSUPPORTED')return t('securityHardening.bootLayoutNext')
  if(diagnosis?.nextActionKey&&te(`securityHardening.nextActions.${diagnosis.nextActionKey}`))return label(diagnosis.nextActionKey,'nextActions.')
  if(diagnosis?.source==='compatibility')return label(diagnosis.action==='wait'?'compatibilityWait':'compatibilityRepair','nextActions.')
  if(diagnosis?.source==='maintenance'||diagnosis?.source==='kernel')return label(diagnosis.action==='wait'?'writeWait':'originalRequest','nextActions.')
  return label(diagnosis?.action||'')
}
const timestamp=(value:unknown)=>typeof value==='string'&&value.length<=32&&Number.isFinite(Date.parse(value))?Date.parse(value):null
const heartbeatStages=['configuration','request','dns','tcp','tls','write','first_byte','read','http_status','authentication','response_mac','response_decode','canceled','budget']
const heartbeatCodes=['invalid_fallback','invalid_request','encode_request','nonce_generation','dns_failed','transport_failed','timeout','tls_verification_failed','certificate_pin_mismatch','tls_handshake_failed','read_failed','response_too_large','http_status','authentication_rejected','rate_limited','response_mac_invalid','response_invalid','canceled','budget_exhausted']
const timingFields=['dnsMs','tcpMs','tlsMs','firstByteMs','readMs','totalMs'] as const
const serverTimingFields=['signature','nonce','protocolReport','instanceReport','heartbeatCommit','optionalInstructions','response','total']
const duration=(value:unknown)=>typeof value==='number'&&Number.isSafeInteger(value)&&value>=0&&value<=86400000?`${value} ms`:'—'
const count=(value:unknown,max:number)=>typeof value==='number'&&Number.isSafeInteger(value)&&value>=0&&value<=max?String(value):'—'
const correlation=(value:unknown)=>typeof value==='string'&&/^[a-f0-9]{16}$/.test(value)?value:'—'
function safeHeartbeatRound(value:HardeningHeartbeatRound|undefined){
  if(!value||timestamp(value.startedAt)===null||!['primary','fallback'].includes(value.channel)||count(value.attempts,3)==='—'||duration(value.totalMs)==='—'||
    value.failureStage!==undefined&&!heartbeatStages.includes(value.failureStage)||value.failureCode!==undefined&&!heartbeatCodes.includes(value.failureCode)||
    !Array.isArray(value.attemptDetails)||value.attemptDetails.length!==value.attempts)return null
  const attempts=value.attemptDetails.filter((attempt,index)=>attempt&&attempt.attempt===index+1&&['primary','fallback'].includes(attempt.channel)&&
    timestamp(attempt.startedAt)!==null&&count(attempt.statusCode,599)!=='—'&&typeof attempt.connectionReused==='boolean'&&attempt.timings&&
    timingFields.every(field=>duration(attempt.timings[field])!=='—')&&(attempt.failureStage===undefined||heartbeatStages.includes(attempt.failureStage))&&
    (attempt.failureCode===undefined||heartbeatCodes.includes(attempt.failureCode))&&(attempt.requestId===undefined||correlation(attempt.requestId)!=='—'))
  return attempts.length===value.attemptDetails.length?{startedAt:value.startedAt,channel:value.channel,attempts:value.attempts,totalMs:value.totalMs,
    failureStage:value.failureStage,failureCode:value.failureCode,attemptDetails:attempts}:null
}
const heartbeatDiagnostics=computed(()=>{
  const value=report.value?.heartbeatDiagnostics,last=safeHeartbeatRound(value?.last),lastFailure=safeHeartbeatRound(value?.lastFailure)
  if(value?.version!==1||!last||count(value.consecutiveFailures,1000000)==='—'||value.lastFailure&&!lastFailure)return null
  const server=value.lastServer,serverTimings=server?.version===1&&correlation(server.requestId)!=='—'&&server.timings&&
    Object.entries(server.timings).every(([name,ms])=>serverTimingFields.includes(name)&&duration(ms)!=='—')?server:null
  return{last,lastFailure,consecutiveFailures:value.consecutiveFailures,lastServer:serverTimings}
})
const freshContext=(observedAt?:string)=>{const at=timestamp(observedAt);return at!==null&&at<=now.value+1000&&now.value-at<=90000}
const instructionQueue=computed(()=>{
  const value=report.value?.instructionQueue
  if(!value||!['none','unknown','pending','processing','completed','blocked'].includes(value.status)||timestamp(value.observedAt)===null||
    value.attempts!==null&&count(value.attempts,6)==='—'||!Array.isArray(value.history)||value.history.length>6)return null
  const safeReason=(reason:unknown)=>typeof reason==='string'&&reason.length<=128&&
    (te(`securityHardening.reasons.${reason}`)||te(`securityHardening.instructionReasons.${reason}`))?reason:null
  return{...value,reason:safeReason(value.reason),history:value.history.flatMap(event=>event&&['blocked','retry','resumed'].includes(event.kind)&&
    timestamp(event.at)!==null&&(event.attempts===null||count(event.attempts,6)!=='—')?[{...event,reason:safeReason(event.reason)}]:[])}
})
const instructionState=computed(()=>!failed.value&&instructionQueue.value&&freshContext(instructionQueue.value.observedAt)?instructionQueue.value.status:'unknown')
const instructionReason=(code:string)=>te(`securityHardening.instructionReasons.${code}`)?label(code,'instructionReasons.'):label(code,'reasons.')
const heartbeatContext=computed(()=>!failed.value&&report.value?.heartbeat&&(!props.heartbeat||Number(timestamp(report.value.heartbeat.observedAt))>=Number(timestamp(props.heartbeat.observedAt)))?report.value.heartbeat:props.heartbeat)
const readinessContext=computed(()=>!failed.value&&report.value?.readiness&&(!props.readiness||Number(timestamp(report.value.readiness.observedAt))>=Number(timestamp(props.readiness.observedAt)))?report.value.readiness:props.readiness)
const heartbeatState=computed(()=>{
  const context=heartbeatContext.value
  if(!context||!freshContext(context.observedAt))return 'unknown'
  if(context.lastSeenAt===null)return 'not-seen'
  const seen=timestamp(context.lastSeenAt),observed=timestamp(context.observedAt)!
  if(seen===null||seen>observed+1000)return 'unknown'
  return now.value-seen<=180000?'received':'interrupted'
})
const recordedInventory=computed(()=>readinessContext.value&&['available','assigned','unavailable'].includes(readinessContext.value.stock)?readinessContext.value.stock:'unknown')
const inventoryState=computed(()=>freshContext(readinessContext.value?.observedAt)?recordedInventory.value:'unknown')
const recordedHostStatus=computed(()=>heartbeatContext.value&&['online','offline','maintenance'].includes(heartbeatContext.value.status)?heartbeatContext.value.status:'unknown')
const time=(value:string|null)=>timestamp(value)!==null?new Date(value!).toLocaleString(locale.value):'—'
const result=(value:HardeningCheckView)=>label(value.status)
async function refresh(){
  if(!current())return close()
  const generation=++sequence
  now.value=Date.now();loading.value=true
  try{
    const value=await api.hostOnboarding.securityHardening(props.hostId)
    if(!current()||generation!==sequence)return
    if(value.hostId!==props.hostId||!['pending','retry','needs-maintenance','verified'].includes(value.status)||!Array.isArray(value.instances))throw Error('Invalid status')
    report.value=value;failed.value=false
    if(value.instructionQueue?.status!=='blocked')retryFailed.value=false
  }catch{if(current()&&generation===sequence)failed.value=true}
  finally{if(current()&&generation===sequence){loading.value=false;timer=setTimeout(refresh,15000)}}
}
function refreshInstruction(){clearTimeout(timer);void refresh()}
async function retryInstruction(){
  if(!current())return close()
  if(retrying.value||instructionState.value!=='blocked')return
  const generation=++retrySequence
  sequence++;clearTimeout(timer);loading.value=false;retrying.value=true;retryFailed.value=false
  let refreshed=false
  try{
    const value=await api.hostOnboarding.retryMaintenanceInstruction(originalHostId)
    if(!current()||generation!==retrySequence)return
    if(value.hostId!==originalHostId||value.queued!==true)throw Error('Invalid retry result')
    refreshed=true;await refresh()
  }catch{if(current()&&generation===retrySequence)retryFailed.value=true}
  finally{if(current()&&generation===retrySequence){retrying.value=false;if(!refreshed){clearTimeout(timer);timer=setTimeout(refresh,15000)}else{
    await nextTick()
    if(current()&&generation===retrySequence)dialog.value?.querySelector<HTMLButtonElement>('[data-hardening-instructions] .instruction-actions button')?.focus({preventScroll:true})
  }}}
}
watch([()=>auth.token,()=>auth.user?.id,()=>auth.user?.role,()=>route.fullPath,()=>props.hostId],()=>{if(!current())close()},{flush:'sync'})
watch([()=>props.heartbeat?.observedAt,()=>props.readiness?.observedAt],()=>{now.value=Date.now()},{flush:'sync'})
function storageChanged(event:StorageEvent){if((event.key===null||event.key==='token')&&!current())close()}
onMounted(()=>{if(!current())return close();opened.value=true;dialog.value?.showModal();window.addEventListener('storage',storageChanged);void refresh()})
onDeactivated(close)
onBeforeUnmount(()=>{alive=false;sequence++;retrySequence++;clearTimeout(timer);window.removeEventListener('storage',storageChanged);dialog.value?.close()})
</script>

<template>
  <Teleport to="body">
    <dialog ref="dialog" class="hardening-details" aria-labelledby="hardening-title" @cancel.prevent="close">
      <header><h2 id="hardening-title" tabindex="0" autofocus>{{t('securityHardening.title')}}</h2><p>{{t('securityHardening.host',{name:hostName})}}</p></header>
      <p>{{t('securityHardening.automatic')}}</p>
      <p v-if="failed" class="failure" role="alert">{{t('securityHardening.loadFailed')}}</p>
      <section v-if="report && report.diagnostic" class="diagnostic" :class="{'diagnostic-failure':report.diagnostic.kind==='failure'}" data-hardening-diagnostic>
        <h3>{{t(report.diagnostic.kind==='waiting'?'securityHardening.waitingTitle':'securityHardening.failureTitle')}}</h3>
        <dl><dt>{{t('securityHardening.diagnosticSource')}}</dt><dd>{{label(report.diagnostic.source||'inspection','diagnosticSources.')}}</dd>
          <dt>{{t('securityHardening.diagnosticPhase')}}</dt><dd>{{label(report.diagnostic.phase,'phases.')}}</dd></dl>
        <h3>{{t('securityHardening.reason')}}</h3><p>{{label(report.diagnostic.reason,'reasons.')}}</p>
        <p v-if="report.diagnostic.instanceId">{{t('securityHardening.guest',{id:report.diagnostic.instanceId})}}</p>
        <h3>{{t('securityHardening.nextAction')}}</h3><p>{{nextAction()}}</p>
      </section>
      <section v-if="report?.instructionQueue" class="diagnostic" data-hardening-instructions :aria-busy="retrying">
        <h3>{{t('securityHardening.instructionTitle')}}</h3>
        <strong :class="instructionState==='blocked'?'failure':instructionState==='pending'||instructionState==='processing'?'retry':''">{{label(instructionState,'instructionStates.')}}</strong>
        <dl><dt>{{t('securityHardening.instructionAttempts')}}</dt><dd>{{instructionQueue?.attempts===null?'—':count(instructionQueue?.attempts,6)}} / 6</dd>
          <dt>{{t('securityHardening.instructionQueuedAt')}}</dt><dd>{{time(instructionQueue?.requestedAt??null)}}</dd>
          <dt>{{t('securityHardening.instructionNextAt')}}</dt><dd>{{time(instructionState==='pending'?instructionQueue?.nextAttemptAt??null:null)}}</dd></dl>
        <p v-if="instructionQueue?.reason">{{instructionReason(instructionQueue.reason)}}</p>
        <p v-if="instructionState==='unknown'">{{t('securityHardening.contextUnconfirmed')}}</p>
        <p v-if="retryFailed" class="failure" role="alert">{{t('securityHardening.instructionRetryFailed')}}</p>
        <p>{{t('securityHardening.instructionHelp')}}</p>
        <div class="instruction-actions">
          <button type="button" :disabled="retrying||loading" @click="refreshInstruction">{{t('securityHardening.instructionRefresh')}}</button>
          <button v-if="instructionQueue?.status==='blocked'" type="button" :disabled="retrying||instructionState!=='blocked'" @click="retryInstruction" data-instruction-retry>{{t(retrying?'securityHardening.instructionRetrying':'securityHardening.instructionRetry')}}</button>
        </div>
        <details v-if="instructionQueue?.history.length" class="instruction-history"><summary>{{t('securityHardening.instructionHistory')}}</summary>
          <ul class="action-history"><li v-for="(event,index) in instructionQueue.history" :key="`${event.at}-${index}`"><time>{{time(event.at)}}</time>
            <p>{{label(event.kind,'instructionHistoryKinds.')}} · {{event.attempts===null?'—':count(event.attempts,6)}} / 6</p><p v-if="event.reason">{{instructionReason(event.reason)}}</p></li></ul>
        </details>
      </section>
      <section data-hardening-heartbeat>
        <h3>{{t('securityHardening.heartbeatTitle')}}</h3><strong>{{label(heartbeatState,'heartbeatStates.')}}</strong>
        <dl><dt>{{t('securityHardening.heartbeatSeen')}}</dt><dd>{{time(heartbeatContext?.lastSeenAt??null)}}</dd>
          <dt>{{t('securityHardening.hostStatus')}}</dt><dd>{{label(recordedHostStatus,'hostStatuses.')}}</dd>
          <dt>{{t('securityHardening.observed')}}</dt><dd>{{time(heartbeatContext?.observedAt??null)}}</dd></dl>
        <p v-if="!freshContext(heartbeatContext?.observedAt)">{{t('securityHardening.contextUnconfirmed')}}</p><p>{{t('securityHardening.heartbeatHelp')}}</p>
      </section>
      <section v-if="heartbeatDiagnostics" class="heartbeat-diagnostics" data-hardening-heartbeat-diagnostics>
        <h3>{{t('securityHardening.heartbeatDiagnosticTitle')}}</h3>
        <dl><dt>{{t('securityHardening.heartbeatRound')}}</dt><dd>{{time(heartbeatDiagnostics.last.startedAt)}}</dd>
          <dt>{{t('securityHardening.heartbeatChannel')}}</dt><dd>{{label(heartbeatDiagnostics.last.channel,'heartbeatChannels.')}}</dd>
          <dt>{{t('securityHardening.heartbeatAttempts')}}</dt><dd>{{count(heartbeatDiagnostics.last.attempts,3)}} / 3</dd>
          <dt>{{t('securityHardening.heartbeatDuration')}}</dt><dd>{{duration(heartbeatDiagnostics.last.totalMs)}}</dd>
          <dt>{{t('securityHardening.heartbeatFailures')}}</dt><dd>{{count(heartbeatDiagnostics.consecutiveFailures,1000000)}}</dd></dl>
        <p v-if="heartbeatDiagnostics.last.failureStage">{{label(heartbeatDiagnostics.last.failureStage,'heartbeatStages.')}} · {{label(heartbeatDiagnostics.last.failureCode||'','heartbeatCodes.')}}</p>
        <p v-if="heartbeatDiagnostics.lastFailure">{{t('securityHardening.heartbeatLastFailure')}} {{time(heartbeatDiagnostics.lastFailure.startedAt)}} · {{label(heartbeatDiagnostics.lastFailure.failureStage||'','heartbeatStages.')}} · {{label(heartbeatDiagnostics.lastFailure.failureCode||'','heartbeatCodes.')}}</p>
        <details><summary>{{t('securityHardening.heartbeatTimingDetails')}}</summary>
          <section v-for="attempt in heartbeatDiagnostics.last.attemptDetails" :key="attempt.attempt">
            <h3>{{t('securityHardening.heartbeatAttempt',{attempt:attempt.attempt})}} · {{label(attempt.channel,'heartbeatChannels.')}}</h3>
            <dl><dt>{{t('securityHardening.heartbeatRequestId')}}</dt><dd>{{correlation(attempt.requestId)}}</dd>
              <dt>{{t('securityHardening.heartbeatHttpStatus')}}</dt><dd>{{attempt.statusCode?count(attempt.statusCode,599):'—'}}</dd>
              <template v-for="field in timingFields" :key="field"><dt>{{label(field,'heartbeatTimings.')}}</dt><dd>{{duration(attempt.timings[field])}}</dd></template></dl>
          </section>
          <section v-if="heartbeatDiagnostics.lastServer"><h3>{{t('securityHardening.heartbeatServerTimings')}}</h3>
            <dl><dt>{{t('securityHardening.heartbeatRequestId')}}</dt><dd>{{correlation(heartbeatDiagnostics.lastServer.requestId)}}</dd>
              <template v-for="(ms,phase) in heartbeatDiagnostics.lastServer.timings" :key="phase"><dt>{{label(String(phase),'heartbeatServerPhases.')}}</dt><dd>{{duration(ms)}}</dd></template></dl>
          </section>
        </details>
      </section>
      <section data-hardening-readiness>
        <h3>{{t('securityHardening.readinessTitle')}}</h3><strong>{{label(inventoryState,'readinessStates.')}}</strong>
        <dl><dt>{{t('securityHardening.recordedInventory')}}</dt><dd>{{label(recordedInventory,'readinessStates.')}}</dd>
          <dt>{{t('securityHardening.observed')}}</dt><dd>{{time(readinessContext?.observedAt??null)}}</dd></dl>
        <p v-if="!freshContext(readinessContext?.observedAt)">{{t('securityHardening.contextUnconfirmed')}}</p><p>{{t('securityHardening.readinessHelp')}}</p>
      </section>
      <section v-if="report" :aria-busy="loading">
        <h3>{{t('securityHardening.hardeningTitle')}}</h3>
        <strong class="hardening-status" :class="failed?'retry':report.status">{{failed?t('securityHardening.resultUnconfirmed'):label(report.status)}}</strong>
        <dl><template v-if="failed"><dt>{{t('securityHardening.lastResult')}}</dt><dd>{{label(report.status)}}</dd></template>
          <dt>{{t('securityHardening.phase')}}</dt><dd>{{report.phase?label(report.phase,'phases.'):'—'}}</dd>
          <dt>{{t('securityHardening.checked')}}</dt><dd>{{time(report.checkedAt)}}</dd><dt>{{t('securityHardening.next')}}</dt><dd>{{time(report.nextCheckAt)}}</dd>
          <dt>{{t('securityHardening.attempts')}}</dt><dd>{{report.updateAttempts}} / 6</dd></dl>
        <section v-if="report.maintenance" class="diagnostic">
          <h3>{{t('securityHardening.maintenanceTitle')}}</h3>
          <p>{{report.maintenance.finalization?.status==='pending'?label('pending','finalizationPhases.'):label(report.maintenance.phase,'maintenancePhases.')}}</p>
          <p v-if="report.maintenance.reason">{{label(report.maintenance.reason,'reasons.')}}</p>
          <dl><dt>{{t('securityHardening.maintenanceStarted')}}</dt><dd>{{time(report.maintenance.startedAt)}}</dd>
            <dt>{{t('securityHardening.maintenanceDeadline')}}</dt><dd>{{time(report.maintenance.deadline)}}</dd>
            <dt>{{t('securityHardening.rebootIssued')}}</dt><dd>{{label(report.maintenance.rebootIssued?'issued':'not-issued','rebootStates.')}}</dd>
            <template v-if="report.maintenance.finalization"><dt>{{t('securityHardening.originalMaintenancePhase')}}</dt><dd>{{label(report.maintenance.phase,'maintenancePhases.')}}</dd>
              <dt>{{t('securityHardening.finalizationChecked')}}</dt><dd>{{time(report.maintenance.finalization.checkedAt)}}</dd></template></dl>
          <h3 v-if="report.maintenance.history?.length">{{t('securityHardening.actionHistory')}}</h3>
          <ol v-if="report.maintenance.history?.length" class="action-history">
            <li v-for="(event,index) in report.maintenance.history" :key="index">
              <time>{{time(event.at)}}</time><p>{{label(event.phase,'maintenancePhases.')}}</p>
              <p v-if="event.reason">{{label(event.reason,'reasons.')}}</p>
            </li>
          </ol>
        </section>
        <section v-if="report.kernel" class="diagnostic" data-hardening-kernel>
          <h3>{{t('securityHardening.kernelTitle')}}</h3><p>{{label(report.kernel.status,'kernelStatuses.')}}</p>
          <p v-if="report.kernel.reason">{{label(report.kernel.reason,'reasons.')}}</p>
          <dl><dt>{{t('securityHardening.kernelRunning')}}</dt><dd>{{report.kernel.runningRelease||'—'}}</dd>
            <dt>{{t('securityHardening.kernelCandidate')}}</dt><dd>{{report.kernel.candidateRelease||'—'}}</dd>
            <dt>{{t('securityHardening.checked')}}</dt><dd>{{time(report.kernel.checkedAt)}}</dd>
            <dt>{{t('securityHardening.next')}}</dt><dd>{{time(report.kernel.nextCheckAt)}}</dd></dl>
        </section>
        <section v-if="report.compatibility" class="diagnostic" data-hardening-compatibility>
          <h3>{{t('securityHardening.compatibilityTitle')}}</h3><p>{{label(report.compatibility.phase,'compatibilityPhases.')}}</p>
          <p v-if="report.compatibility.reason">{{label(report.compatibility.reason,'reasons.')}}</p>
        </section>
        <ul v-if="report.host" class="checks">
          <li v-for="(check,key) in report.host" :key="key"><div><span>{{t(`securityHardening.${key}`)}}</span><strong :class="check.status">{{result(check)}}</strong></div><p v-if="check.reason">{{label(check.reason,'reasons.')}}</p></li>
        </ul>
        <section v-for="guest in report.instances" :key="guest.instanceId"><h3>{{t('securityHardening.guest',{id:guest.instanceId})}}</h3>
          <ul class="checks"><li v-for="key in (['isolation','ssh'] as const)" :key="key"><div><span>{{t(`securityHardening.${key}`)}}</span><strong :class="guest[key].status">{{result(guest[key])}}</strong></div><p v-if="guest[key].reason">{{label(guest[key].reason!,'reasons.')}}</p></li></ul>
        </section>
        <section v-if="report.environment"><h3>{{t('securityHardening.environment')}}</h3><dl>
          <dt>{{t('securityHardening.architecture')}}</dt><dd>{{report.environment.architecture||'—'}}</dd>
          <dt>{{t('securityHardening.pageSize')}}</dt><dd>{{report.environment.pageSize===null?'—':`${report.environment.pageSize/1024} KiB`}}</dd>
          <dt>{{t('securityHardening.memory')}}</dt><dd>{{report.environment.memoryAvailableKiB===null?'—':`${Math.floor(report.environment.memoryAvailableKiB/1024)} MiB`}}</dd>
          <dt>{{t('securityHardening.pressure')}}</dt><dd>{{report.environment.memoryPressure===null?'—':`${report.environment.memoryPressure}%`}}</dd>
          <dt>{{t('securityHardening.disk')}}</dt><dd>{{report.environment.rootAvailableBytes===null?'—':`${Math.floor(report.environment.rootAvailableBytes/1048576)} MiB`}}</dd>
          <dt>{{t('securityHardening.inodes')}}</dt><dd>{{report.environment.rootAvailableInodes??'—'}}</dd>
        </dl></section>
      </section>
      <p v-else role="status">{{t('securityHardening.pending')}}</p>
      <footer><p>{{t('securityHardening.preserve')}}</p><button type="button" @click="close">{{t('common.close')}}</button></footer>
    </dialog>
  </Teleport>
</template>

<style scoped>
.hardening-details{width:min(620px,calc(100% - 24px));max-height:calc(100dvh - 24px);margin:auto;padding:24px;border:1px solid #d4d4d4;border-radius:12px;background:#fff;color:#171717;overflow-y:auto}
.hardening-details::backdrop{background:rgb(0 0 0 / .55)}
.heartbeat-diagnostics summary{min-height:44px;display:list-item;align-content:center;cursor:pointer;font-size:14px}.heartbeat-diagnostics summary:focus-visible{outline:2px solid currentColor;outline-offset:3px}
.instruction-actions{display:flex;justify-content:flex-end;gap:8px;flex-wrap:wrap}.instruction-actions button{margin-left:0}.instruction-actions button:disabled{cursor:wait}.instruction-history summary{min-height:44px;display:list-item;align-content:center;cursor:pointer;font-size:14px}.instruction-history summary:focus-visible{outline:2px solid currentColor;outline-offset:3px}
.diagnostic+.diagnostic{margin-top:12px}.diagnostic.diagnostic-failure{border-color:#b91c1c}.diagnostic-failure>h3:first-child{color:#b91c1c}
:global(.dark .hardening-details .diagnostic.diagnostic-failure){border-color:#f87171}:global(.dark .hardening-details .diagnostic-failure>h3:first-child){color:#f87171}
.action-history{list-style:none;padding:0}.action-history li{padding:8px 0}.action-history time{color:#737373;font-size:12px;font-variant-numeric:tabular-nums}.action-history p{margin:4px 0}
h2{font-size:20px;font-weight:600;margin:0}h3{font-size:14px;font-weight:600;margin:16px 0 8px}p,dl,li{font-size:14px;line-height:1.6;overflow-wrap:anywhere}p{color:#525252;margin:8px 0}dl{display:grid;grid-template-columns:minmax(0,1fr) minmax(0,1.5fr);gap:8px 16px;margin:16px 0}dt{color:#525252}dd{margin:0;text-align:right;font-variant-numeric:tabular-nums}.checks{padding:0;list-style:none;margin:16px 0}.checks li{padding:12px 0;border-top:1px solid #e5e5e5}.checks li>div{display:flex;justify-content:space-between;gap:12px}.checks strong{font-size:13px;font-weight:500}.diagnostic{border:1px solid #d4d4d4;padding:0 16px 8px;border-radius:8px}.verified{color:#166534}.retry,.needs-maintenance{color:#92400e}.failure{color:#b91c1c}footer{border-top:1px solid #e5e5e5;padding-top:12px}button{display:block;margin-left:auto;min-height:44px;padding:8px 16px;border:1px solid #d4d4d4;border-radius:6px;background:transparent;color:inherit;font-size:14px}button:focus-visible{outline:2px solid currentColor;outline-offset:3px}
:global(.dark .hardening-details){background:#171717;color:#f5f5f5;border-color:#525252}:global(.dark .hardening-details p),:global(.dark .hardening-details dt){color:#bdbdbd}:global(.dark .hardening-details .checks li),:global(.dark .hardening-details footer){border-color:#404040}:global(.dark .hardening-details .diagnostic),:global(.dark .hardening-details button){border-color:#525252}:global(.dark .hardening-details .verified){color:#4ade80}:global(.dark .hardening-details .retry),:global(.dark .hardening-details .needs-maintenance){color:#fbbf24}:global(.dark .hardening-details .failure){color:#f87171}
:global(.dark .hardening-details .action-history time){color:#bdbdbd}
@media(max-width:480px){.hardening-details{padding:18px}dl{grid-template-columns:minmax(0,1fr) minmax(0,1.3fr);gap:8px}}
</style>
