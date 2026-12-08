<script setup lang="ts">
import { computed, nextTick, onActivated, onDeactivated, onMounted, onUnmounted, ref, useId, watch } from 'vue'
import { RouterLink } from 'vue-router'
import { useI18n } from 'vue-i18n'
import api from '@/api/admin'
import { useAuthStore } from '@/stores/auth'
import type { HostAlertDelivery, HostAlertFilter, HostAlertIncident, HostAlertResponse, HostAlertSummary } from '@/types/host-pool'

const { t, locale } = useI18n()
const auth = useAuthStore()
const panelId = `host-alerts-${useId()}`
const panel = ref<HTMLElement | null>(null)
const expanded = ref(false)
const filter = ref<HostAlertFilter>('open')
const page = ref(1)
const searchDraft = ref('')
const search = ref('')
const summary = ref<HostAlertSummary | null>(null)
const response = ref<HostAlertResponse | null>(null)
const loadedKey = ref('')
const loadedScope = ref('')
const loading = ref(false)
const error = ref<'load' | 'identity' | null>(null)
const active = ref(true)
let trigger: HTMLElement | null = null
let disposed = false, sequence = 0
let timer: ReturnType<typeof setTimeout> | undefined

function tokenIdentity(token: string | null): string {
  if (!token) return ''
  try {
    const claims = JSON.parse(atob(token.split('.')[1].replace(/-/g, '+').replace(/_/g, '/')))
    return typeof claims.sid === 'string' && claims.sid ? `${claims.id}:${claims.role}:${claims.sid}` : token
  } catch { return token }
}
const identity = computed(() => {
  if (!auth.token || !auth.user || auth.user.role !== 'admin') return ''
  try {
    const claims = JSON.parse(atob(auth.token.split('.')[1].replace(/-/g, '+').replace(/_/g, '/')))
    if (claims.id !== auth.user.id || claims.role !== auth.user.role) return ''
  } catch { /* Legacy tokens still require the current verified administrator. */ }
  return `${auth.user.id}:${auth.user.role}:${tokenIdentity(auth.token)}`
})
const queryKey = computed(() => JSON.stringify([filter.value, page.value, search.value]))
const scopeKey = computed(() => JSON.stringify([filter.value, search.value]))
const ready = computed(() => !!response.value && loadedKey.value === queryKey.value)
const scopeResult = computed(() => loadedScope.value === scopeKey.value ? response.value : null)
const pages = computed(() => Math.max(1, Math.ceil((scopeResult.value?.total ?? 0) / 20)))
const hasRecords = computed(() => ready.value && !!response.value &&
  (filter.value === 'delivery' ? response.value.deliveries : response.value.incidents).length > 0)
const showEmpty = computed(() => ready.value && !loading.value && !error.value && summary.value?.scanStatus === 'ok' && !hasRecords.value)
const canPaginate = computed(() => !!scopeResult.value && (summary.value?.scanStatus === 'ok' ||
  (filter.value === 'delivery' ? scopeResult.value.deliveries : scopeResult.value.incidents).length > 0))
const emptyKey = computed(() => filter.value === 'delivery' ? 'hostAlerts.emptyDelivery' : filter.value === 'history' ? 'hostAlerts.emptyHistory' : 'hostAlerts.emptyOpen')

const record = (value: unknown): value is Record<string, unknown> => !!value && typeof value === 'object' && !Array.isArray(value)
const count = (value: unknown): value is number => Number.isSafeInteger(value) && (value as number) >= 0
const nullableText = (value: unknown) => value === null || typeof value === 'string'
const nullableCount = (value: unknown) => value === null || count(value)
function validIncident(value: unknown): value is HostAlertIncident {
  return record(value) && count(value.id) && value.id > 0 && count(value.hostId) && value.hostId > 0 &&
    typeof value.hostName === 'string' && typeof value.hostPresent === 'boolean' && typeof value.ownerLabel === 'string' &&
    nullableText(value.regionGroup) && typeof value.status === 'string' && ['offline', 'recovering', 'recovered', 'unmonitored', 'removed'].includes(value.status) &&
    typeof value.detectedAt === 'string' && nullableText(value.lastHeartbeatAt) && nullableText(value.recoveryCandidateAt) &&
    nullableText(value.endedAt) && nullableText(value.endReason) && nullableCount(value.instanceCount)
}
function validDelivery(value: unknown): value is HostAlertDelivery {
  return record(value) && typeof value.targetKey === 'string' && count(value.channelId) && value.channelId > 0 &&
    typeof value.channelName === 'string' && typeof value.active === 'boolean' && typeof value.pending === 'boolean' &&
    count(value.noticeAttempts) && nullableText(value.noticeNextAttemptAt) && nullableText(value.lastError) &&
    count(value.boardAttempts) && nullableText(value.boardNextAttemptAt) && nullableText(value.boardError) && nullableText(value.lastSentAt)
}
function validResponse(value: unknown, expectedPage: number): value is HostAlertResponse {
  if (!record(value) || !record(value.summary)) return false
  const snapshot = value.summary
  return typeof snapshot.scanStatus === 'string' && ['pending', 'ok', 'failed'].includes(snapshot.scanStatus) && nullableText(snapshot.lastScanAt) && nullableText(snapshot.scanError) &&
    count(snapshot.unresolved) && count(snapshot.recovering) && nullableCount(snapshot.affectedInstances) &&
    count(snapshot.deliveryFailures) && nullableText(snapshot.oldestDetectedAt) && count(value.total) &&
    value.page === expectedPage && value.pageSize === 20 && Array.isArray(value.incidents) && value.incidents.length <= 20 &&
    value.incidents.every(validIncident) && Array.isArray(value.deliveries) && value.deliveries.length <= 20 && value.deliveries.every(validDelivery)
}
function invalidate() { sequence++; clearTimeout(timer); loading.value = false }
function resetIdentity() {
  invalidate()
  summary.value = null; response.value = null; loadedKey.value = ''; loadedScope.value = ''
  expanded.value = false; filter.value = 'open'; page.value = 1; searchDraft.value = ''; search.value = ''
  error.value = 'identity'
}
watch([filter, page, search], () => { invalidate(); error.value = null }, { flush: 'sync' })
watch(identity, () => { resetIdentity(); if (!disposed && active.value) void refresh() }, { flush: 'sync' })

async function refresh() {
  if (disposed || !active.value) return
  const authentication = auth.captureAuthentication()
  if (!identity.value || !authentication.aligned) { resetIdentity(); return }
  clearTimeout(timer)
  const request = ++sequence, session = identity.value, key = queryKey.value, scope = scopeKey.value
  const params = { page: page.value, filter: filter.value, ...(search.value ? { search: search.value } : {}) }
  const current = () => !disposed && active.value && request === sequence && session === identity.value &&
    key === queryKey.value && authentication.current()
  loading.value = true; error.value = null
  try {
    const result = await api.hostOnboarding.alerts(params)
    if (!current()) return
    if (!validResponse(result, params.page)) throw Error('Invalid host alert response')
    summary.value = result.summary
    const records = params.filter === 'delivery' ? result.deliveries : result.incidents
    // Failed scans retain saved incidents; delivery retry receipts can still advance independently.
    if (result.summary.scanStatus === 'ok' || records.length > 0 && (!ready.value || params.filter === 'delivery')) {
      response.value = result; loadedKey.value = key; loadedScope.value = scope
    }
    if (result.summary.scanStatus === 'ok' && page.value > Math.max(1, Math.ceil(result.total / 20))) {
      page.value = Math.max(1, Math.ceil(result.total / 20)); void refresh()
    }
  } catch { if (current()) error.value = 'load' }
  finally {
    if (current()) { loading.value = false; timer = setTimeout(() => void refresh(), 15000) }
    else if (!disposed && active.value && request === sequence && !authentication.current()) resetIdentity()
  }
}
function closePanel() { expanded.value = false; void nextTick(() => trigger?.focus()) }
function toggleFilter(next: 'open' | 'delivery', event?: Event) {
  trigger = event?.currentTarget as HTMLElement | null ?? trigger
  if (expanded.value && filter.value === next) { closePanel(); return }
  expanded.value = true; filter.value = next; page.value = 1; searchDraft.value = ''; search.value = ''
  void refresh(); void nextTick(() => panel.value?.focus())
}
function selectFilter(next: HostAlertFilter) { filter.value = next; page.value = 1; void refresh() }
function submitSearch() { search.value = searchDraft.value.trim().slice(0, 100); page.value = 1; void refresh() }
function changePage(next: number) {
  if (!scopeResult.value || !Number.isInteger(next) || next < 1 || next > pages.value) return
  page.value = next; void refresh()
}
function countText(value: number | null | undefined): string | number {
  if (error.value === 'load' || summary.value?.scanStatus === 'failed') return t('hostAlerts.readError')
  if (!summary.value || summary.value.scanStatus !== 'ok' || error.value === 'identity') return t('hostAlerts.pending')
  return value == null ? t('hostAlerts.unknown') : value
}
function date(value: string | null | undefined): string {
  if (!value) return t('hostAlerts.unknown')
  const parsed = new Date(value)
  return Number.isNaN(parsed.getTime()) ? t('hostAlerts.unknown') : parsed.toLocaleString(locale.value)
}
function onStorage(event: StorageEvent) {
  if (event.key === null || event.key === 'token' && tokenIdentity(event.oldValue) !== tokenIdentity(event.newValue)) {
    resetIdentity(); void refresh()
  }
}
onMounted(() => { window.addEventListener('storage', onStorage); void refresh() })
onDeactivated(() => { active.value = false; invalidate() })
onActivated(() => { if (!active.value) { active.value = true; void refresh() } })
onUnmounted(() => { disposed = true; active.value = false; invalidate(); window.removeEventListener('storage', onStorage) })
</script>

<template>
  <div class="host-alerts space-y-3">
    <div class="flex flex-wrap items-center justify-between gap-3">
      <div class="flex min-w-0 flex-wrap items-center gap-x-4 gap-y-2">
        <slot name="summary" />
        <div class="flex flex-wrap gap-2">
          <button type="button" class="alert-control" :aria-controls="panelId" :aria-expanded="expanded" :aria-pressed="expanded && filter === 'open'" :disabled="!identity" @click="toggleFilter('open', $event)">{{ t('hostAlerts.openButton', { count: countText(summary?.unresolved) }) }}</button>
          <button type="button" class="alert-control" :aria-controls="panelId" :aria-expanded="expanded" :aria-pressed="expanded && filter === 'delivery'" :disabled="!identity" @click="toggleFilter('delivery', $event)">{{ t('hostAlerts.deliveryButton', { count: countText(summary?.deliveryFailures) }) }}</button>
        </div>
      </div>
      <div class="flex flex-wrap items-center gap-2"><slot name="actions" /></div>
    </div>
    <div v-if="error === 'load'" class="alert-feedback alert-danger" role="alert">
      <p>{{ t('hostAlerts.loadFailed') }}</p>
      <p v-if="hasRecords" class="mt-1 text-sm">{{ t('hostAlerts.retained') }}</p>
      <button type="button" class="alert-control mt-2" :disabled="loading || !identity" @click="refresh">{{ t('hostAlerts.refresh') }}</button>
    </div>
    <p v-if="error === 'identity'" class="alert-feedback" role="status">{{ t('hostAlerts.identityUnavailable') }}</p>
    <div v-if="summary && summary.scanStatus !== 'ok'" class="alert-feedback" :class="summary.scanStatus === 'failed' ? 'alert-danger' : 'alert-pending'" :role="summary.scanStatus === 'failed' ? 'alert' : 'status'">
      <p>{{ t(summary.scanStatus === 'failed' ? 'hostAlerts.scanFailed' : 'hostAlerts.scanPending') }}</p>
      <p v-if="summary.scanError" class="mt-1 break-words">{{ t('hostAlerts.scanError') }}: {{ summary.scanError }}</p>
      <p class="mt-1 text-sm">{{ t('hostAlerts.lastScan') }}: {{ date(summary.lastScanAt) }}</p>
      <p v-if="hasRecords" class="mt-1 text-sm">{{ t('hostAlerts.retained') }}</p>
      <button type="button" class="alert-control mt-2" :disabled="loading || !identity" @click="refresh">{{ t('hostAlerts.refresh') }}</button>
    </div>
    <section v-if="expanded" :id="panelId" ref="panel" tabindex="-1" class="alert-panel" :aria-label="t('hostAlerts.title')" :aria-busy="loading" @keydown.esc.stop="closePanel">
      <div class="flex flex-wrap items-center justify-between gap-2">
        <div class="flex flex-wrap gap-2" role="group" :aria-label="t('hostAlerts.title')">
          <button v-for="value in (['open', 'history', 'delivery'] as const)" :key="value" type="button" class="alert-control" :aria-pressed="filter === value" :disabled="!identity" @click="selectFilter(value)">{{ t('hostAlerts.' + value) }}</button>
        </div>
        <button type="button" class="alert-control" @click="closePanel">{{ t('hostAlerts.close') }}</button>
      </div>
      <p class="alert-muted mt-3 text-sm">{{ t('hostAlerts.readOnly') }}</p>
      <p class="alert-muted mt-1 text-xs">{{ t('hostAlerts.globalSummary') }}</p>
      <div v-if="summary?.scanStatus === 'ok' && !error" class="alert-muted mt-2 flex flex-wrap gap-x-4 gap-y-1 text-xs">
        <span>{{ t('hostAlerts.recoveringCount', { count: countText(summary.recovering) }) }}</span>
        <span>{{ t('hostAlerts.affectedCount', { count: countText(summary.affectedInstances) }) }}</span>
        <span>{{ t('hostAlerts.oldest') }}: {{ date(summary.oldestDetectedAt) }}</span>
        <span>{{ t('hostAlerts.lastScan') }}: {{ date(summary.lastScanAt) }}</span>
      </div>
      <form class="mt-3 flex flex-wrap gap-2" @submit.prevent="submitSearch">
        <label :for="`${panelId}-search`" class="sr-only">{{ t('hostAlerts.search') }}</label>
        <input :id="`${panelId}-search`" v-model="searchDraft" type="search" maxlength="100" class="alert-input min-w-0 flex-1" :placeholder="t('hostAlerts.searchHint')" />
        <button type="submit" class="alert-control" :disabled="!identity">{{ t('hostAlerts.searchAction') }}</button>
      </form>
      <p v-if="loading" class="alert-muted mt-3 text-sm" role="status">{{ t('hostAlerts.loading') }}</p>
      <p v-if="showEmpty" class="alert-muted py-6 text-sm">{{ t(emptyKey) }}</p>
      <ul v-if="ready && response && filter !== 'delivery'" class="alert-list" role="list">
        <li v-for="incident in response.incidents" :key="incident.id" class="alert-row">
          <div class="flex min-w-0 flex-wrap items-center justify-between gap-2">
            <RouterLink v-if="incident.hostPresent" :to="`/admin/resources/hosts/${incident.hostId}`" class="alert-link" :aria-label="t('hostAlerts.viewHost', { name: incident.hostName })">{{ incident.hostName }}</RouterLink>
            <span v-else class="font-medium break-words">{{ incident.hostName }}</span>
            <span class="alert-badge" :data-state="incident.status">{{ t('hostAlerts.status.' + incident.status) }}</span>
          </div>
          <p v-if="!incident.hostPresent" class="alert-muted mt-1 text-xs">{{ t('hostAlerts.removedHost') }}</p>
          <p v-if="incident.status === 'recovering'" class="alert-pending mt-1 text-xs">{{ t('hostAlerts.recoveryHint') }}</p>
          <dl class="alert-details">
            <div><dt>{{ t('hostAlerts.owner') }}</dt><dd>{{ incident.ownerLabel || t('hostAlerts.unknown') }}</dd></div>
            <div><dt>{{ t('hostAlerts.region') }}</dt><dd>{{ incident.regionGroup || t('hostAlerts.ungrouped') }}</dd></div>
            <div><dt>{{ t('hostAlerts.instances') }}</dt><dd>{{ incident.instanceCount ?? t('hostAlerts.unknown') }}</dd></div>
            <div><dt>{{ t('hostAlerts.detected') }}</dt><dd>{{ date(incident.detectedAt) }}</dd></div>
            <div><dt>{{ t('hostAlerts.heartbeat') }}</dt><dd>{{ date(incident.lastHeartbeatAt) }}</dd></div>
            <div v-if="incident.recoveryCandidateAt"><dt>{{ t('hostAlerts.recoveryCandidate') }}</dt><dd>{{ date(incident.recoveryCandidateAt) }}</dd></div>
            <div v-if="incident.endedAt"><dt>{{ t('hostAlerts.ended') }}</dt><dd>{{ date(incident.endedAt) }}</dd></div>
            <div v-if="incident.endReason"><dt>{{ t('hostAlerts.endReason') }}</dt><dd>{{ ['recovered', 'unmonitored', 'removed'].includes(incident.endReason) ? t('hostAlerts.status.' + incident.endReason) : incident.endReason }}</dd></div>
          </dl>
        </li>
      </ul>
      <ul v-if="ready && response && filter === 'delivery'" class="alert-list" role="list">
        <li v-for="delivery in response.deliveries" :key="delivery.targetKey" class="alert-row">
          <div class="flex min-w-0 flex-wrap items-center justify-between gap-2">
            <p class="font-medium break-words">{{ t('hostAlerts.channel') }}: {{ delivery.channelName }} <span class="alert-muted text-xs">#{{ delivery.channelId }}</span></p>
            <div class="flex flex-wrap gap-2"><span class="alert-badge">{{ t(delivery.active ? 'hostAlerts.active' : 'hostAlerts.inactive') }}</span><span class="alert-badge" :data-state="delivery.pending ? 'recovering' : undefined">{{ t(delivery.pending ? 'hostAlerts.pendingDelivery' : 'hostAlerts.noPendingDelivery') }}</span></div>
          </div>
          <div class="mt-3 grid min-w-0 gap-3 sm:grid-cols-2">
            <div class="min-w-0">
              <h3 class="text-sm font-medium">{{ t('hostAlerts.notice') }}</h3>
              <dl class="alert-details"><div><dt>{{ t('hostAlerts.attempts') }}</dt><dd>{{ delivery.noticeAttempts }}</dd></div><div><dt>{{ t('hostAlerts.nextAttempt') }}</dt><dd>{{ date(delivery.noticeNextAttemptAt) }}</dd></div></dl>
              <p v-if="delivery.lastError" class="alert-danger mt-1 break-words text-xs">{{ t('hostAlerts.deliveryError') }}: {{ delivery.lastError }}</p>
            </div>
            <div class="min-w-0">
              <h3 class="text-sm font-medium">{{ t('hostAlerts.board') }}</h3>
              <dl class="alert-details"><div><dt>{{ t('hostAlerts.attempts') }}</dt><dd>{{ delivery.boardAttempts }}</dd></div><div><dt>{{ t('hostAlerts.nextAttempt') }}</dt><dd>{{ date(delivery.boardNextAttemptAt) }}</dd></div></dl>
              <p v-if="delivery.boardError" class="alert-danger mt-1 break-words text-xs">{{ t('hostAlerts.deliveryError') }}: {{ delivery.boardError }}</p>
            </div>
          </div>
          <p class="alert-muted mt-2 text-xs">{{ t('hostAlerts.lastSent') }}: {{ date(delivery.lastSentAt) }}</p>
        </li>
      </ul>
      <div v-if="canPaginate && scopeResult" class="mt-3 flex flex-wrap items-center justify-end gap-2">
        <p class="alert-muted text-xs">{{ t('hostAlerts.pagination', { page, pages, total: scopeResult.total }) }}</p>
        <button type="button" class="alert-control" :disabled="loading || page <= 1 || !identity" @click="changePage(page - 1)">{{ t('hostAlerts.previous') }}</button>
        <button type="button" class="alert-control" :disabled="loading || page >= pages || !identity" @click="changePage(page + 1)">{{ t('hostAlerts.next') }}</button>
      </div>
    </section>
  </div>
</template>

<style scoped>
.host-alerts { min-width: 0; color: var(--text-primary, #000); }
.alert-panel, .alert-feedback { min-width: 0; border: 1px solid var(--border-color, #d4d4d4); border-radius: 0.75rem; padding: 1rem; background: var(--bg-primary, #fff); }
.alert-control { min-height: 44px; max-width: 100%; padding: 0.5rem 0.75rem; border: 1px solid var(--border-color, #d4d4d4); border-radius: 0.5rem; font-size: 0.8125rem; font-weight: 500; overflow-wrap: anywhere; background: var(--bg-primary, #fff) !important; color: var(--text-primary, #000) !important; background-image: none !important; box-shadow: none !important; }
.alert-control[aria-pressed='true'] { background: var(--text-primary, #000) !important; color: var(--bg-primary, #fff) !important; border-color: var(--text-primary, #000); }
.alert-control:disabled { opacity: 0.5; cursor: not-allowed; }
.alert-control:focus-visible, .alert-input:focus-visible, .alert-link:focus-visible, .alert-panel:focus-visible { outline: 2px solid var(--text-primary, #000); outline-offset: 3px; }
.alert-input { min-height: 44px; width: 100%; border: 1px solid var(--border-color, #d4d4d4); border-radius: 0.5rem; padding: 0.5rem 0.75rem; font-size: 0.875rem; background: var(--bg-primary, #fff); color: var(--text-primary, #000); }
.alert-muted { color: var(--text-secondary, #525252); }
.alert-list { margin: 0.75rem 0 0; padding: 0; list-style: none; }
.alert-row { min-width: 0; padding: 0.875rem 0; border-bottom: 1px solid var(--border-color, #d4d4d4); overflow-wrap: anywhere; }
.alert-link { display: inline-flex; min-height: 44px; max-width: 100%; align-items: center; font-size: 0.875rem; font-weight: 600; text-decoration: underline; text-underline-offset: 3px; overflow-wrap: anywhere; color: var(--text-primary, #000); }
.alert-details { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 0.5rem 1rem; margin-top: 0.5rem; font-size: 0.75rem; }
.alert-details > div, .alert-details dd { min-width: 0; margin: 0; overflow-wrap: anywhere; }
.alert-details dt { color: var(--text-secondary, #525252); margin-bottom: 0.125rem; }
.alert-badge { display: inline-flex; max-width: 100%; border: 1px solid var(--border-color, #d4d4d4); border-radius: 0.375rem; padding: 0.25rem 0.5rem; font-size: 0.75rem; overflow-wrap: anywhere; }
.alert-danger, .alert-badge[data-state='offline'] { color: #b91c1c; }
.alert-pending, .alert-badge[data-state='recovering'] { color: #92400e; }
.alert-badge[data-state='recovered'] { color: #15803d; }
.dark .alert-danger, .dark .alert-badge[data-state='offline'] { color: #fca5a5; }
.dark .alert-pending, .dark .alert-badge[data-state='recovering'] { color: #fcd34d; }
.dark .alert-badge[data-state='recovered'] { color: #86efac; }
@media (min-width: 768px) { .alert-details { grid-template-columns: repeat(3, minmax(0, 1fr)); } }
</style>
