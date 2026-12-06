<script setup lang="ts">
import { computed, onMounted, onUnmounted, onActivated, onDeactivated, ref, watch } from 'vue'
import { useI18n } from 'vue-i18n'
import api from '@/api/admin'
import { useToast } from '@/stores/toast'
import { useAuthStore } from '@/stores/auth'
import { translateError } from '@/utils/errorHandler'
import type { AvailableSystemUpdate, SystemUpdateCheckResult, SystemUpdateTask, VersionMetadata } from '@/types/api'

const toast = useToast(), auth = useAuthStore()
const { t, locale } = useI18n()
const loading = ref(true), checking = ref(false), starting = ref(false), pageActive = ref(false)
const rollingBackTaskId = ref<number | null>(null), cancellingTaskId = ref<number | null>(null)
const version = ref<VersionMetadata | null>(null), updateCheck = ref<SystemUpdateCheckResult | null>(null)
const tasks = ref<SystemUpdateTask[]>([]), selectedTaskId = ref<number | null>(null)
const selectedTaskLogs = ref(''), logsError = ref(''), tasksError = ref(''), logsLoading = ref(false)
const taskPage = ref(1), TASKS_PER_PAGE = 7
let pollTimer: number | null = null, pollBusy = false, disposed = false, generation = 0, logSequence = 0
let logRequest: { id: number; promise: Promise<void> } | null = null
let startOperation = 0, rollbackOperation = 0, cancelOperation = 0, tasksSequence = 0, versionSequence = 0, checkSequence = 0
const sessionIdentity = computed(() => {
  if (!auth.token || !auth.user) return ''
  let identity = auth.token
  try { const data = JSON.parse(atob(auth.token.split('.')[1].replace(/-/g, '+').replace(/_/g, '/'))); if (typeof data.sid === 'string') identity = data.sid } catch { /* Legacy session identity. */ }
  return `${auth.user.id}:${auth.user.role}:${identity}`
})
function context() {
  const epoch = generation, authentication = auth.captureAuthentication()
  return () => !disposed && pageActive.value && epoch === generation && authentication.aligned && authentication.current()
}
const selectedTask = computed(() => tasks.value.find(task => task.id === selectedTaskId.value) || null)
const latestUpdate = computed<AvailableSystemUpdate | null>(() => updateCheck.value?.latest || null)
const currentVersion = computed(() => updateCheck.value?.current || version.value)
const displayLatestUpdate = computed<AvailableSystemUpdate | null>(() => {
  if (latestUpdate.value) return latestUpdate.value
  if (!currentVersion.value) return null
  return { version: currentVersion.value.version, commit: currentVersion.value.gitCommit,
    date: currentVersion.value.buildTime || currentVersion.value.deployedAt, changelog: currentVersion.value.changelog || [],
    ota: { manifestAvailable: false, manifestUrl: null, artifacts: [], error: t(updateCheck.value ? 'updateUi.noNewPackage' : 'updateUi.afterCheck') } }
})
const latestOtaArtifacts = computed(() => displayLatestUpdate.value?.ota?.artifacts || [])
const repositoryUnavailable = computed(() => updateCheck.value?.repositoryAvailable === false)
const hasRunningTask = computed(() => tasks.value.some(task => task.status === 'pending' || task.status === 'running'))
const canManageUpdates = computed(() => updateCheck.value?.canManageUpdates !== false)
const totalTaskPages = computed(() => Math.max(1, Math.ceil(tasks.value.length / TASKS_PER_PAGE)))
const paginatedTasks = computed(() => tasks.value.slice((taskPage.value - 1) * TASKS_PER_PAGE, taskPage.value * TASKS_PER_PAGE))
const updateActionLabel = computed(() => {
  if (starting.value) return t('updateUi.starting')
  if (hasRunningTask.value) return t('updateUi.runningTask')
  if (repositoryUnavailable.value) return t('updateUi.unavailable')
  if (updateCheck.value && !updateCheck.value.updateAvailable) return t('updateUi.upToDate')
  if (updateCheck.value && !canManageUpdates.value) return t('updateUi.managerOnly')
  if (!updateCheck.value) return t('updateUi.checkFirst')
  if (!latestUpdate.value?.ota?.manifestAvailable) return t('updateUi.packageRequired')
  return t('updateUi.updateLatest')
})
const updateActionDisabled = computed(() => repositoryUnavailable.value || !canManageUpdates.value || !latestUpdate.value ||
  !latestUpdate.value.ota?.manifestAvailable || !updateCheck.value?.updateAvailable || starting.value || hasRunningTask.value)
function formatDate(value: string | null | undefined): string {
  if (!value) return '-'
  const date = new Date(value)
  return Number.isNaN(date.getTime()) ? value : date.toLocaleString(locale.value)
}
function formatBytes(value: number | null | undefined): string {
  if (!value || value < 0) return '-'
  const units = ['B', 'KB', 'MB', 'GB']; let size = value, index = 0
  while (size >= 1024 && index < units.length - 1) { size /= 1024; index++ }
  return `${size.toFixed(index === 0 ? 0 : 1)} ${units[index]}`
}
function shortSha(value: string | null | undefined): string { return value ? `${value.slice(0, 12)}...` : '-' }
function statusLabel(status: SystemUpdateTask['status']): string { return t('updateUi.status.' + status) }
function statusClass(status: SystemUpdateTask['status']): string {
  if (status === 'success') return 'bg-emerald-50 text-emerald-700 border-emerald-200 dark:bg-emerald-500/10 dark:text-emerald-300 dark:border-emerald-500/30'
  if (status === 'failed') return 'bg-rose-50 text-rose-700 border-rose-200 dark:bg-rose-500/10 dark:text-rose-300 dark:border-rose-500/30'
  if (['pending', 'running', 'rolled_back'].includes(status)) return 'bg-amber-50 text-amber-700 border-amber-200 dark:bg-amber-500/10 dark:text-amber-300 dark:border-amber-500/30'
  return 'bg-gray-100 text-gray-700 border-gray-200 dark:bg-gray-800 dark:text-gray-300 dark:border-gray-700'
}
async function loadVersion() {
  const current = context(); if (!current()) return
  const sequence = ++versionSequence
  const response = await api.systemUpdate.getVersion()
  if (current() && sequence === versionSequence) version.value = response.version
}
async function loadTasks(preservePage = false) {
  const current = context(); if (!current()) return
  const sequence = ++tasksSequence
  let response
  try { response = await api.systemUpdate.listTasks() }
  catch (err) { if (current() && sequence === tasksSequence) tasksError.value = translateError(err); throw err }
  if (!current() || sequence !== tasksSequence) return
  tasks.value = response.tasks; tasksError.value = ''
  const hadSelection = Boolean(selectedTaskId.value)
  if (selectedTaskId.value && !response.tasks.some(task => task.id === selectedTaskId.value)) selectedTaskId.value = null
  if (!selectedTaskId.value && response.tasks.length) selectedTaskId.value = response.tasks[0].id
  if (preservePage && hadSelection && selectedTaskId.value) setTaskPage(taskPage.value)
  else ensureSelectedTaskVisible()
}
async function loadSelectedTaskLogs(notify = false): Promise<void> {
  const id = selectedTaskId.value
  if (!id) { selectedTaskLogs.value = ''; logsError.value = ''; return }
  if (logRequest?.id === id) return logRequest.promise
  const current = context(), sequence = ++logSequence
  if (!current()) return
  logsLoading.value = true
  const valid = () => current() && sequence === logSequence && selectedTaskId.value === id
  const request = { id, promise: Promise.resolve() as Promise<void> }
  request.promise = (async () => {
    try {
      const response = await api.systemUpdate.getTaskLogs(id)
      if (valid()) { selectedTaskLogs.value = response.logs; logsError.value = '' }
    } catch (err) {
      if (valid()) { logsError.value = translateError(err); if (notify) toast.error(t('updateUi.logsFailed')) }
    } finally {
      if (valid()) logsLoading.value = false
      if (logRequest === request) logRequest = null
    }
  })()
  logRequest = request
  return request.promise
}
async function refreshAll() {
  const current = context(); if (!current()) return
  loading.value = true
  try { await Promise.all([loadVersion(), loadTasks(true), loadUpdateCheck(false)]); if (current()) await loadSelectedTaskLogs() }
  catch (err) { if (current()) toast.error(t('updateUi.versionFailed') + ' ' + translateError(err)) }
  finally { if (current()) loading.value = false }
}
async function loadUpdateCheck(notify: boolean) {
  const current = context(); if (!current()) return
  const sequence = ++checkSequence
  const valid = () => current() && sequence === checkSequence
  checking.value = true
  try {
    const response = await api.systemUpdate.check(); if (!valid()) return
    updateCheck.value = response
    if (notify) {
      if (repositoryUnavailable.value) toast.error(response.repositoryError || t('updateUi.unavailable'))
      else toast.success(t(response.updateAvailable ? 'updateUi.discovered' : 'updateUi.alreadyLatest'))
    }
  } catch (err) { if (valid() && notify) toast.error(t('updateUi.checkFailed') + ' ' + translateError(err)) }
  finally { if (valid()) checking.value = false }
}
async function checkUpdates() { await loadUpdateCheck(true) }
async function startUpdate(targetVersion: string) {
  const current = context()
  if (!current() || !targetVersion || hasRunningTask.value || starting.value) return
  if (!window.confirm(t('updateUi.updateConfirm', { version: targetVersion })) || !current()) return
  const operation = ++startOperation
  starting.value = true
  try {
    const response = await api.systemUpdate.start(targetVersion); if (!current()) return
    selectedTaskId.value = response.task.id; toast.success(t('updateUi.updateCreated'))
    await loadTasks(); await loadSelectedTaskLogs()
  } catch (err) { if (current()) toast.error(t('updateUi.updateFailed') + ' ' + translateError(err)) }
  finally { if (operation === startOperation) starting.value = false }
}
async function rollbackTask(task: SystemUpdateTask) {
  const current = context()
  if (!current() || !task.backupPath || hasRunningTask.value || rollingBackTaskId.value !== null) return
  if (!window.confirm(t('updateUi.rollbackConfirm', { id: task.id })) || !current()) return
  const operation = ++rollbackOperation
  rollingBackTaskId.value = task.id
  try {
    await api.systemUpdate.rollback(task.id); if (!current()) return
    selectedTaskId.value = task.id; toast.success(t('updateUi.rollbackStarted'))
    await loadTasks(); await loadSelectedTaskLogs()
  } catch (err) { if (current()) toast.error(t('updateUi.rollbackFailed') + ' ' + translateError(err)) }
  finally { if (operation === rollbackOperation) rollingBackTaskId.value = null }
}
async function cancelTask(task: SystemUpdateTask) {
  const current = context()
  if (!current() || task.status !== 'pending' || cancellingTaskId.value !== null) return
  if (!window.confirm(t('updateUi.cancelConfirm', { id: task.id })) || !current()) return
  const operation = ++cancelOperation
  cancellingTaskId.value = task.id
  try {
    await api.systemUpdate.cancel(task.id); if (!current()) return
    selectedTaskId.value = task.id; toast.success(t('updateUi.cancelled'))
    await loadTasks(); await loadSelectedTaskLogs()
  } catch (err) { if (current()) toast.error(t('updateUi.cancelFailed') + ' ' + translateError(err)) }
  finally { if (operation === cancelOperation) cancellingTaskId.value = null }
}
async function selectTask(task: SystemUpdateTask) { selectedTaskId.value = task.id; ensureSelectedTaskVisible(); await loadSelectedTaskLogs(true) }
function setTaskPage(page: number) { taskPage.value = Math.min(Math.max(page, 1), totalTaskPages.value) }
function ensureSelectedTaskVisible() {
  if (!selectedTaskId.value) { setTaskPage(taskPage.value); return }
  const index = tasks.value.findIndex(task => task.id === selectedTaskId.value)
  if (index >= 0) taskPage.value = Math.floor(index / TASKS_PER_PAGE) + 1
  else setTaskPage(taskPage.value)
}
function stopPolling() { if (pollTimer !== null) { window.clearInterval(pollTimer); pollTimer = null } }
function startPolling() {
  if (pollTimer !== null || !pageActive.value || disposed) return
  pollTimer = window.setInterval(async () => {
    if (pollBusy || !pageActive.value || disposed || (!hasRunningTask.value && !selectedTask.value)) return
    const current = context(); pollBusy = true
    try { await loadTasks(true); if (current()) await loadSelectedTaskLogs() }
    catch (err) { if (current()) tasksError.value = translateError(err) }
    finally { pollBusy = false }
  }, 5000)
}
watch(selectedTaskId, () => { logSequence++; selectedTaskLogs.value = ''; logsError.value = ''; logsLoading.value = false }, { flush: 'sync' })
watch(sessionIdentity, () => {
  generation++; logSequence++; logRequest = null
  startOperation++; rollbackOperation++; cancelOperation++; tasksSequence++; versionSequence++; checkSequence++
  checking.value = false; loading.value = false
  tasks.value = []; version.value = null; updateCheck.value = null; selectedTaskId.value = null
  selectedTaskLogs.value = ''; logsError.value = ''; tasksError.value = ''; taskPage.value = 1
  starting.value = false; rollingBackTaskId.value = null; cancellingTaskId.value = null; logsLoading.value = false
  if (pageActive.value && auth.isAuthenticated) void refreshAll()
}, { flush: 'sync' })
onMounted(() => { pageActive.value = true; void refreshAll(); startPolling() })
onActivated(() => { if (!pageActive.value) { pageActive.value = true; generation++; void refreshAll(); startPolling() } })
onDeactivated(() => { pageActive.value = false; generation++; stopPolling(); loading.value = false; checking.value = false; logsLoading.value = false })
onUnmounted(() => { disposed = true; pageActive.value = false; generation++; stopPolling() })
</script>

<template>
  <div class="kawaii-page p-6 space-y-6 animate-fade-in">
    <div class="page-header">
      <div>
        <h1 class="page-title">{{ t('updateUi.title') }}</h1>
        <p class="page-description">{{ t('updateUi.description') }}</p>
      </div>
      <div class="flex flex-wrap gap-2">
        <button class="btn-secondary" :disabled="loading" @click="refreshAll">
          <svg class="h-4 w-4" :class="loading ? 'animate-spin' : ''" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5">
            <path stroke-linecap="round" stroke-linejoin="round" d="M16.023 9.348h4.992v-.001M2.985 19.644v-4.992m0 0h4.992m-4.993 0 3.181 3.183a8.25 8.25 0 0 0 13.803-3.7M4.031 9.865a8.25 8.25 0 0 1 13.803-3.7l3.181 3.182m0-4.991v4.99" />
          </svg>
          {{ t('updateUi.refresh') }}
        </button>
        <button class="btn-primary" :disabled="checking || hasRunningTask" @click="checkUpdates">
          <svg v-if="checking" class="h-4 w-4 animate-spin" fill="none" viewBox="0 0 24 24">
            <circle class="opacity-25" cx="12" cy="12" r="10" stroke="currentColor" stroke-width="4"></circle>
            <path class="opacity-75" fill="currentColor" d="M4 12a8 8 0 018-8V0C5.373 0 0 5.373 0 12h4zm2 5.291A7.962 7.962 0 014 12H0c0 3.042 1.135 5.824 3 7.938l3-2.647z"></path>
          </svg>
          <svg v-else class="h-4 w-4" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5">
            <path stroke-linecap="round" stroke-linejoin="round" d="M12 13.5V21m0 0-3.75-3.75M12 21l3.75-3.75M6.75 15a4.5 4.5 0 0 1-1.41-8.775 5.25 5.25 0 0 1 10.233-2.33 3 3 0 0 1 3.758 3.848A3.752 3.752 0 0 1 18 15h-1.5" />
          </svg>
          {{ checking ? t('updateUi.checking') : t('updateUi.check') }}
        </button>
      </div>
    </div>

    <div v-if="loading" class="flex items-center justify-center gap-2 py-16 text-sm text-themed-muted">
      <svg class="h-4 w-4 animate-spin" fill="none" viewBox="0 0 24 24">
        <circle class="opacity-25" cx="12" cy="12" r="10" stroke="currentColor" stroke-width="4"></circle>
        <path class="opacity-75" fill="currentColor" d="M4 12a8 8 0 018-8V0C5.373 0 0 5.373 0 12h4zm2 5.291A7.962 7.962 0 014 12H0c0 3.042 1.135 5.824 3 7.938l3-2.647z"></path>
      </svg>
      {{ t('common.loading') }}
    </div>

    <template v-else>
      <section class="grid gap-4 xl:grid-cols-2">
        <div class="nimbus-card rounded-xl border border-themed bg-themed-surface p-6">
          <div class="flex items-start justify-between gap-4">
            <div>
              <h2 class="text-[11px] font-medium uppercase tracking-[0.06em] text-themed-faint">{{ t('updateUi.currentVersion') }}</h2>
              <p class="mt-1 text-3xl font-bold tabular-nums text-themed">{{ currentVersion?.version || '-' }}</p>
            </div>
            <span class="inline-flex shrink-0 items-center rounded-full border border-themed bg-themed-secondary px-2.5 py-1 text-xs font-medium text-themed-muted">{{ t('updateUi.currentRunning') }}</span>
          </div>
          <dl class="mt-6 grid gap-4 text-sm sm:grid-cols-2">
            <div>
              <dt class="text-xs text-themed-muted">Git Tag</dt>
              <dd class="mt-1 font-mono text-themed">{{ currentVersion?.gitTag || '-' }}</dd>
            </div>
            <div>
              <dt class="text-xs text-themed-muted">Commit</dt>
              <dd class="mt-1 truncate font-mono text-xs text-themed">{{ currentVersion?.gitCommit || '-' }}</dd>
            </div>
            <div>
              <dt class="text-xs text-themed-muted">{{ t('updateUi.buildTime') }}</dt>
              <dd class="mt-1 text-themed">{{ formatDate(currentVersion?.buildTime) }}</dd>
            </div>
            <div>
              <dt class="text-xs text-themed-muted">{{ t('updateUi.deployedAt') }}</dt>
              <dd class="mt-1 text-themed">{{ formatDate(currentVersion?.deployedAt) }}</dd>
            </div>
          </dl>
          <div class="mt-6 border-t border-themed pt-4">
            <h3 class="text-sm font-medium text-themed">{{ t('updateUi.currentNotes') }}</h3>
            <ul v-if="currentVersion?.changelog?.length" class="mt-2 list-disc space-y-1 pl-5 text-sm text-themed-muted">
              <li v-for="item in currentVersion.changelog" :key="item">{{ item }}</li>
            </ul>
            <p v-else class="mt-2 text-sm text-themed-muted">{{ t('updateUi.noNotes') }}</p>
          </div>
        </div>

        <div class="nimbus-card rounded-xl border border-themed bg-themed-surface p-6">
          <div class="flex items-start justify-between gap-4">
            <div>
              <h2 class="text-[11px] font-medium uppercase tracking-[0.06em] text-themed-faint">{{ t('updateUi.latestVersion') }}</h2>
              <p class="mt-1 text-3xl font-bold tabular-nums text-themed">{{ displayLatestUpdate?.version || '-' }}</p>
            </div>
            <span
              class="inline-flex shrink-0 items-center rounded-full border px-2.5 py-1 text-xs font-medium"
              :class="updateCheck ? (updateCheck.updateAvailable ? 'border-blue-200 bg-blue-50 text-blue-700 dark:border-blue-500/30 dark:bg-blue-500/10 dark:text-blue-300' : 'border-emerald-200 bg-emerald-50 text-emerald-700 dark:border-emerald-500/30 dark:bg-emerald-500/10 dark:text-emerald-300') : 'border-themed bg-themed-secondary text-themed-muted'"
            >
              {{ updateCheck ? (updateCheck.updateAvailable ? t('updateUi.available') : t('updateUi.latest')) : t('updateUi.unchecked') }}
            </span>
          </div>
          <div
            v-if="repositoryUnavailable"
            class="mt-4 rounded-lg border border-amber-200 bg-amber-50 px-4 py-3 text-sm text-amber-800 dark:border-amber-500/30 dark:bg-amber-500/10 dark:text-amber-200"
          >
            {{ updateCheck?.repositoryError || t('updateUi.unavailable') }}
          </div>
          <dl class="mt-6 grid gap-4 text-sm sm:grid-cols-2">
            <div>
              <dt class="text-xs text-themed-muted">Commit</dt>
              <dd class="mt-1 truncate font-mono text-xs text-themed">{{ displayLatestUpdate?.commit || '-' }}</dd>
            </div>
            <div>
              <dt class="text-xs text-themed-muted">{{ t('updateUi.releasedAt') }}</dt>
              <dd class="mt-1 text-themed">{{ formatDate(displayLatestUpdate?.date) }}</dd>
            </div>
          </dl>
          <div class="mt-6">
            <h3 class="text-sm font-medium text-themed">{{ t('updateUi.latestNotes') }}</h3>
            <ul v-if="displayLatestUpdate?.changelog?.length" class="mt-2 list-disc space-y-1 pl-5 text-sm text-themed-muted">
              <li v-for="item in displayLatestUpdate.changelog" :key="item">{{ item }}</li>
            </ul>
            <p v-else class="mt-2 text-sm text-themed-muted">{{ t('updateUi.notesAfterCheck') }}</p>
          </div>
          <div class="mt-6 border-t border-themed pt-4">
            <div class="flex items-center justify-between gap-3">
              <h3 class="text-sm font-medium text-themed">{{ t('updateUi.packages') }}</h3>
              <span
                class="inline-flex items-center rounded-full border px-2.5 py-1 text-xs font-medium"
                :class="displayLatestUpdate?.ota?.manifestAvailable ? 'border-emerald-200 bg-emerald-50 text-emerald-700 dark:border-emerald-500/30 dark:bg-emerald-500/10 dark:text-emerald-300' : 'border-amber-200 bg-amber-50 text-amber-700 dark:border-amber-500/30 dark:bg-amber-500/10 dark:text-amber-300'"
              >
                {{ displayLatestUpdate?.ota?.manifestAvailable ? t('updateUi.manifestReady') : t('updateUi.manifestMissing') }}
              </span>
            </div>
            <div v-if="latestOtaArtifacts.length" class="mt-3 space-y-2">
              <div
                v-for="artifact in latestOtaArtifacts"
                :key="artifact.name"
                class="rounded-lg border border-themed bg-themed-secondary px-3 py-2 text-xs text-themed-muted"
              >
                <div class="font-medium text-themed">{{ artifact.name }}</div>
                <div class="mt-1 grid gap-1 sm:grid-cols-3">
                  <span>{{ artifact.platform }}/{{ artifact.arch }}</span>
                  <span class="tabular-nums">{{ formatBytes(artifact.size) }}</span>
                  <span class="font-mono">{{ shortSha(artifact.sha256) }}</span>
                </div>
              </div>
            </div>
            <p v-else class="mt-2 text-sm text-themed-muted">
              {{ displayLatestUpdate?.ota?.error || t('updateUi.afterCheck') }}
            </p>
          </div>
          <button
            class="btn-primary mt-6 w-full"
            :disabled="updateActionDisabled"
            @click="latestUpdate && startUpdate(latestUpdate.version)"
          >
            <svg v-if="starting" class="h-4 w-4 animate-spin" fill="none" viewBox="0 0 24 24">
              <circle class="opacity-25" cx="12" cy="12" r="10" stroke="currentColor" stroke-width="4"></circle>
              <path class="opacity-75" fill="currentColor" d="M4 12a8 8 0 018-8V0C5.373 0 0 5.373 0 12h4zm2 5.291A7.962 7.962 0 014 12H0c0 3.042 1.135 5.824 3 7.938l3-2.647z"></path>
            </svg>
            <svg v-else class="h-4 w-4" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5">
              <path stroke-linecap="round" stroke-linejoin="round" d="M3.75 13.5 10.5 3l-1.5 7.5h6.75L9 21l1.5-7.5H3.75Z" />
            </svg>
            {{ updateActionLabel }}
          </button>
        </div>
      </section>

      <section v-if="updateCheck?.updates?.length" class="nimbus-card rounded-xl border border-themed bg-themed-surface">
        <div class="border-b border-themed px-5 py-4">
          <h2 class="text-lg font-semibold text-themed">{{ t('updateUi.availableVersions') }}</h2>
        </div>
        <div class="divide-y divide-themed">
          <div v-for="item in updateCheck.updates" :key="item.version" class="flex flex-col gap-3 px-5 py-4 md:flex-row md:items-start md:justify-between">
            <div>
              <div class="font-mono text-base font-semibold tabular-nums text-themed">{{ item.version }}</div>
              <div class="mt-1 text-xs text-themed-muted">{{ formatDate(item.date) }} · <span class="font-mono">{{ item.commit || '-' }}</span></div>
              <span
                class="mt-2 inline-flex items-center rounded-full border px-2 py-0.5 text-[11px] font-medium"
                :class="item.ota.manifestAvailable ? 'border-emerald-200 bg-emerald-50 text-emerald-700 dark:border-emerald-500/30 dark:bg-emerald-500/10 dark:text-emerald-300' : 'border-amber-200 bg-amber-50 text-amber-700 dark:border-amber-500/30 dark:bg-amber-500/10 dark:text-amber-300'"
              >
                {{ item.ota.manifestAvailable ? t('updateUi.manifestCount', { count: item.ota.artifacts.length }) : (item.ota.error || t('updateUi.manifestMissing')) }}
              </span>
              <ul v-if="item.changelog.length" class="mt-2 list-disc space-y-1 pl-5 text-sm text-themed-muted">
                <li v-for="line in item.changelog.slice(0, 6)" :key="line">{{ line }}</li>
              </ul>
            </div>
            <button class="btn-secondary shrink-0" :disabled="starting || hasRunningTask || !item.ota.manifestAvailable" @click="startUpdate(item.version)">
              {{ t('updateUi.updateThis') }}
            </button>
          </div>
        </div>
      </section>

      <section class="grid gap-4 xl:grid-cols-[minmax(300px,440px)_1fr]">
        <div class="nimbus-card overflow-hidden rounded-xl border border-themed bg-themed-surface">
          <div class="flex items-center justify-between gap-3 border-b border-themed px-5 py-4">
            <div>
              <h2 class="text-lg font-semibold text-themed">{{ t('updateUi.tasks') }}</h2>
              <p class="mt-1 text-xs text-themed-muted">{{ t('updateUi.pageHint', { count: TASKS_PER_PAGE }) }}</p>
            </div>
            <span class="inline-flex shrink-0 items-center rounded-full border border-themed bg-themed-secondary px-2.5 py-1 text-xs font-medium tabular-nums text-themed-muted">{{ t('updateUi.recordCount', { count: tasks.length }) }}</span>
          </div>
          <div v-if="tasksError" role="alert" class="px-5 py-4 text-sm text-rose-600 dark:text-rose-400">
            <p>{{ t('updateUi.tasksFailed') }}</p><p class="mt-1 break-words text-xs">{{ tasksError }}</p>
            <button type="button" class="btn-secondary mt-3" @click="refreshAll">{{ t('common.retry') }}</button>
          </div>
          <div v-if="tasks.length === 0 && !tasksError" class="px-5 py-10 text-center text-sm text-themed-muted">{{ t('updateUi.noTasks') }}</div>
          <div v-else class="divide-y divide-themed">
            <button
              v-for="task in paginatedTasks"
              :key="task.id"
              class="nimbus-task-row block min-h-[76px] w-full border-l-2 py-3 text-left hover:bg-themed-hover"
              :class="selectedTaskId === task.id ? 'border-primary-500 bg-themed-hover pl-[18px] pr-5' : 'border-transparent px-5'"
              @click="selectTask(task)"
            >
              <div class="flex items-center justify-between gap-3">
                <span class="truncate font-mono text-sm font-medium text-themed">#{{ task.id }} {{ task.fromVersion || '-' }} -> {{ task.targetVersion }}</span>
                <span class="shrink-0 rounded-full border px-2.5 py-1 text-xs font-medium" :class="statusClass(task.status)">
                  {{ statusLabel(task.status) }}
                </span>
              </div>
              <div class="mt-1 text-xs text-themed-muted">
                {{ task.startedByUsername || '-' }} · {{ formatDate(task.createdAt) }}
              </div>
              <p v-if="task.errorMessage" class="mt-1 truncate text-xs text-rose-600 dark:text-rose-400">{{ task.errorMessage }}</p>
            </button>
          </div>
          <div class="flex min-h-[54px] items-center justify-between border-t border-themed px-5 py-3 text-xs text-themed-muted">
            <span>{{ t('updateUi.pages', { page: taskPage, pages: totalTaskPages, count: tasks.length }) }}</span>
            <div class="flex gap-2">
              <button class="btn-secondary btn-sm" :disabled="taskPage <= 1" @click="setTaskPage(taskPage - 1)">{{ t('updateUi.prev') }}</button>
              <button class="btn-secondary btn-sm" :disabled="taskPage >= totalTaskPages" @click="setTaskPage(taskPage + 1)">{{ t('updateUi.next') }}</button>
            </div>
          </div>
        </div>

        <div class="nimbus-card overflow-hidden rounded-xl border border-themed bg-themed-surface">
          <div class="flex flex-col gap-3 border-b border-themed px-5 py-4 md:flex-row md:items-center md:justify-between">
            <div>
              <h2 class="text-lg font-semibold text-themed">{{ t('updateUi.logs') }}</h2>
              <p class="mt-1 text-xs text-themed-muted">
                {{ selectedTask ? t('updateUi.taskLabel', { id: selectedTask.id, status: statusLabel(selectedTask.status) }) : t('updateUi.selectTask') }}
              </p>
            </div>
            <div class="flex gap-2">
              <button class="btn-secondary" :disabled="!selectedTask || logsLoading" @click="loadSelectedTaskLogs(true)">
                <svg class="h-4 w-4" :class="logsLoading ? 'animate-spin' : ''" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5">
                  <path stroke-linecap="round" stroke-linejoin="round" d="M16.023 9.348h4.992v-.001M2.985 19.644v-4.992m0 0h4.992m-4.993 0 3.181 3.183a8.25 8.25 0 0 0 13.803-3.7M4.031 9.865a8.25 8.25 0 0 1 13.803-3.7l3.181 3.182m0-4.991v4.99" />
                </svg>
                {{ logsLoading ? t('common.loading') : t('updateUi.refreshLogs') }}
              </button>
              <button
                class="btn-danger"
                :disabled="!selectedTask?.backupPath || hasRunningTask || rollingBackTaskId === selectedTask?.id"
                @click="selectedTask && rollbackTask(selectedTask)"
              >
                <svg v-if="rollingBackTaskId === selectedTask?.id" class="h-4 w-4 animate-spin" fill="none" viewBox="0 0 24 24">
                  <circle class="opacity-25" cx="12" cy="12" r="10" stroke="currentColor" stroke-width="4"></circle>
                  <path class="opacity-75" fill="currentColor" d="M4 12a8 8 0 018-8V0C5.373 0 0 5.373 0 12h4zm2 5.291A7.962 7.962 0 014 12H0c0 3.042 1.135 5.824 3 7.938l3-2.647z"></path>
                </svg>
                <svg v-else class="h-4 w-4" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5">
                  <path stroke-linecap="round" stroke-linejoin="round" d="M9 15 3 9m0 0 6-6M3 9h12a6 6 0 0 1 0 12h-3" />
                </svg>
                {{ rollingBackTaskId === selectedTask?.id ? t('updateUi.rollingBack') : t('updateUi.rollback') }}
              </button>
              <button
                v-if="selectedTask?.status === 'pending'"
                class="btn-secondary"
                :disabled="cancellingTaskId === selectedTask?.id"
                @click="selectedTask && cancelTask(selectedTask)"
              >
                {{ cancellingTaskId === selectedTask?.id ? t('updateUi.cancelling') : t('updateUi.cancel') }}
              </button>
            </div>
          </div>
          <div class="p-5">
            <div v-if="logsError" role="alert" class="mb-4 rounded-lg border border-rose-300 p-4 text-sm text-rose-600 dark:text-rose-400">
              <p>{{ t('updateUi.logsFailed') }}</p><p class="mt-1 break-words text-xs">{{ logsError }}</p>
              <button type="button" class="btn-secondary mt-3" :disabled="logsLoading" @click="loadSelectedTaskLogs(true)">{{ t('common.retry') }}</button>
            </div>
            <div class="overflow-hidden rounded-lg border border-white/10">
              <div class="flex items-center gap-1.5 bg-gray-900 px-4 py-2">
                <span class="ml-2 font-mono text-[11px] text-gray-500">update.log</span>
              </div>
              <pre class="min-h-[420px] max-h-[600px] overflow-auto whitespace-pre-wrap break-all bg-gray-950 p-5 font-mono text-xs leading-5 text-gray-100">{{ selectedTaskLogs || t('updateUi.noLogs') }}</pre>
            </div>
          </div>
        </div>
      </section>
    </template>
  </div>
</template>

<style scoped>
.nimbus-card,
.nimbus-task-row {
  transition: background-color 0.15s ease, border-color 0.15s ease, padding 0.15s ease;
}

@media (prefers-reduced-motion: reduce) {
  .nimbus-card,
  .nimbus-task-row {
    transition: none;
  }
}
</style>
