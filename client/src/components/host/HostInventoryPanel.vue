<script setup lang="ts">
import HostReplacementModal from './HostReplacementModal.vue'
import HostRecoveryModal from './HostRecoveryModal.vue'
import HostManagementRepairStatus from './HostManagementRepairStatus.vue'
import HostRecoveryBatchModal from './HostRecoveryBatchModal.vue'
import HostPublicIpModal from './HostPublicIpModal.vue'
import HostProtocolBatchModal from './HostProtocolBatchModal.vue'
import HostHardeningDetails from './HostHardeningDetails.vue'
import HostAlertPanel from './HostAlertPanel.vue'
import HostPoolRegionFilter from './HostPoolRegionFilter.vue'
import { computed, nextTick, onActivated, onDeactivated, onMounted, onUnmounted, ref, useId, watch } from 'vue'
import { useI18n } from 'vue-i18n'
import api from '@/api/admin'
import { useToast } from '@/stores/toast'
import { useAuthStore } from '@/stores/auth'
import { useDialogFocus } from '@/composables/useDialogFocus'
import { availableFlagCountryCodes, getLocalizedCountryName } from '@/utils/countryDisplay'
import type { HostSshConnection } from '@/types/host-pool'
import type { ManagedHost, UpdateHostGroupsRequest, HostMachineGroup, HostStockCounts, HostRegionGroup, ResourcePreset } from '@/types/api'
import { presetLabel } from '@/utils/poolCatalog'

const { t, te, locale } = useI18n()
const toast = useToast()
const auth = useAuthStore()
const chipIdle = 'inline-flex items-center gap-1.5 rounded-full border border-themed px-3 py-1 text-xs whitespace-nowrap transition-colors text-themed hover:bg-gray-50 dark:hover:bg-gray-800'
const chipOn = 'inline-flex items-center gap-1.5 rounded-full border border-transparent bg-gray-900 px-3 py-1 text-xs whitespace-nowrap text-white transition-colors dark:bg-gray-100 dark:text-gray-900'
const menuItemClass = 'flex w-full items-center justify-between gap-2 rounded-lg px-2 py-1.5 text-left text-xs text-themed transition-colors hover:bg-gray-50 dark:hover:bg-gray-800'
const syncingIpv6Host = ref<number | null>(null)
async function syncIpv6(host: ManagedHost) {
  if (syncingIpv6Host.value !== null) return
  syncingIpv6Host.value = host.id
  try { host.publicIpv6Sync = await api.hostOnboarding.syncIpv6(host.id) }
  catch { toast.error(t('ipv6Delivery.status.failed')) }
  finally { syncingIpv6Host.value = null }
}
const hosts = ref<ManagedHost[]>([])
const total = ref(0)
const page = ref(1)
const pages = computed(() => Math.max(1, Math.ceil(total.value / 20)))
const search = ref('')
const machineGroup = ref<number | ''>('')
const regionGroup = ref<number | ''>('')
const stock = ref<ManagedHost['stock'] | ''>('')
const groups = ref<HostMachineGroup[]>([])
const summary = ref<HostStockCounts>({ total: 0, available: 0, assigned: 0, unavailable: 0 })
const ungrouped = ref<HostStockCounts>({ total: 0, available: 0, assigned: 0, unavailable: 0 })
const loading = ref(true)
const failed = ref(false)
const selected = ref<number[]>([])
const compactView = ref(true)
const showGroupFilters = ref(false)
const menuHostId = ref<number | null>(null)
const hostMenuPrefix = `host-actions-${useId()}`
const hostMenuPosition = ref({ left: 0, top: 0, width: 224, maxHeight: 400, upward: false })
let hostMenuTrigger: HTMLElement | null = null
function placeHostMenu() {
  if (menuHostId.value === null || !hostMenuTrigger) return
  if (!hostMenuTrigger.isConnected) { closeHostMenu(); return }
  const bounds = hostMenuTrigger.getBoundingClientRect(), viewport = window.visualViewport
  const top = viewport?.offsetTop || 0, left = viewport?.offsetLeft || 0
  const width = viewport?.width || window.innerWidth, height = viewport?.height || window.innerHeight
  if (bounds.bottom < top || bounds.top > top + height) { closeHostMenu(); return }
  const popup = document.getElementById(`${hostMenuPrefix}-${menuHostId.value}`)
  const desired = Math.min(400, popup ? popup.scrollHeight + 2 : 360)
  const below = top + height - bounds.bottom - 14, above = bounds.top - top - 14
  const downward = below >= Math.min(desired, above), available = downward ? below : above
  const overlay = available < 176, popupWidth = Math.max(0, Math.min(224, width - 16))
  hostMenuPosition.value = {
    left: Math.max(left + 8, Math.min(bounds.right - popupWidth, left + width - popupWidth - 8)),
    top: overlay ? top + 8 : downward ? bounds.bottom + 6 : bounds.top - 6,
    width: popupWidth, maxHeight: Math.max(0, Math.min(400, height - 16, overlay ? height - 16 : available)),
    upward: !overlay && !downward,
  }
}
function closeHostMenu(restoreFocus = false) {
  const trigger = hostMenuTrigger
  menuHostId.value = null; hostMenuTrigger = null
  if (restoreFocus && trigger?.isConnected) trigger.focus({ preventScroll: true })
}
function toggleHostMenu(id: number, event: MouseEvent) {
  if (menuHostId.value === id) { closeHostMenu(true); return }
  if (!(event.currentTarget instanceof HTMLElement) || !specActive.value || disposed) return
  hostMenuTrigger = event.currentTarget; menuHostId.value = id; placeHostMenu()
  void nextTick(() => {
    if (menuHostId.value !== id) return
    placeHostMenu()
    document.getElementById(`${hostMenuPrefix}-${id}`)?.querySelector<HTMLElement>('button:not(:disabled), select:not(:disabled)')?.focus({ preventScroll: true })
  })
}
function onHostMenuScroll(event: Event) {
  const popup = menuHostId.value === null ? null : document.getElementById(`${hostMenuPrefix}-${menuHostId.value}`)
  if (popup && event.target instanceof Node && popup.contains(event.target)) return
  placeHostMenu()
}
watch([hosts, locale], () => {
  if (menuHostId.value === null) return
  if (!hosts.value.some(host => host.id === menuHostId.value)) closeHostMenu()
  else void nextTick(placeHostMenu)
})
const allSelected = computed({
  get: () => hosts.value.length > 0 && hosts.value.every(host => selected.value.includes(host.id)),
  set: (value: boolean) => { selected.value = value ? hosts.value.map(host => host.id) : [] }
})
const groupTargets = ref<ManagedHost[]>([])
const machineAction = ref<'keep' | 'set' | 'clear'>('keep')
const regionAction = ref<'keep' | 'set' | 'clear'>('keep')
const newMachineGroup = ref<number | ''>('')
const newRegionGroup = ref<number | ''>('')
const targetMachine = computed(() => machineAction.value === 'set' ? newMachineGroup.value :
  machineAction.value === 'keep' && new Set(groupTargets.value.map(host => host.machineGroupId)).size === 1 ? groupTargets.value[0]?.machineGroupId : null)
const targetRegions = computed(() => groups.value.find(group => group.id === targetMachine.value)?.regions || [])
const showGroupManager = ref(false)
const groupEditor = ref<{ kind: 'machine' | 'region'; id?: number; parentId?: number; name: string; countryCode: string } | null>(null)
const removeGroup = ref<{ kind: 'machine' | 'region'; id: number; name: string } | null>(null)
const saving = ref(false)
const sshHost = ref<ManagedHost | null>(null)
const sshConnection = ref<HostSshConnection | null>(null)
const sshLoading = ref(false)
const sshForm = ref({ host: '', port: 22, username: 'root' })
const removeHost = ref<ManagedHost | null>(null)
const replacement = ref<{ id: number; name: string } | null>(null)
const recoveryHost = ref<ManagedHost | null>(null)
const hardeningHost = ref<ManagedHost | null>(null)
const inventoryObservedAt=ref(''),hardeningObservedAt=ref('')
watch(hardeningHost,()=>{hardeningObservedAt.value=inventoryObservedAt.value})
const hardeningHeartbeat=computed(()=>hardeningHost.value?{lastSeenAt:hardeningHost.value.agentLastSeenAt,status:hardeningHost.value.status,observedAt:failed.value?'':hardeningObservedAt.value}:undefined)
const hardeningReadiness=computed(()=>hardeningHost.value?{stock:hardeningHost.value.stock,observedAt:failed.value?'':hardeningObservedAt.value}:undefined)
const recoveryTargets = ref<ManagedHost[]>([])
function openBatchRecovery(targets: ManagedHost[]) { recoveryTargets.value = targets.filter(host => host.poolFaulted) }
const publicIpHost = ref<ManagedHost | null>(null)
const protocolTargets = ref<ManagedHost[]>([])
function openBatchProtocol() {
  if (saving.value || !specAvailable.value || !auth.captureAuthentication().aligned) return
  protocolTargets.value = hosts.value.filter(host => selected.value.includes(host.id)).map(host => ({ ...host }))
}
function protocolsSubmitted(ids: number[], protocol: 'tcp' | 'tcp_udp') {
  for (const id of ids) protocolRequests.set(id, protocol)
  void refresh()
}
const protocolRequests = new Map<number, string>()
async function changeProtocol(host: ManagedHost, event: Event) {
  const protocol = (event.target as HTMLSelectElement).value as 'tcp' | 'tcp_udp'
  await applyProtocol(host, protocol)
}
async function applyProtocol(host: ManagedHost, protocol: 'tcp' | 'tcp_udp') {
  if (saving.value) return
  saving.value = true
  try {
    await api.hostOnboarding.setProtocol(host.id, protocol)
    protocolRequests.set(host.id, protocol)
    toast.success(t('hostPoolOps.protocolSubmitted'))
    await refresh()
  }
  catch { toast.error(t('hostPoolOps.protocolFailed')); await refresh() }
  finally { saving.value = false }
}
function sellReasonText(reason: string) {
  if (reason === 'ip-pending') return t('hostIpSync.status.pending')
  if (reason === 'quarantined') return t('hostPoolOps.quarantined')
  const keys: Record<string, string> = { 'no-spec': 'noSpec', 'not-single-tenant': 'notSingleTenant', 'not-ready': 'notReady', 'no-price': 'noPrice' }
  return t('hostInventory.sellReason.' + (keys[reason] || reason))
}
function protocolOffline(host: ManagedHost) {
  return !host.agentLastSeenAt || Date.parse(host.agentLastSeenAt) < Date.now() - 90000
}
function protocolChipText(host: ManagedHost) {
  return host.portProtocol?.status === 'failed'
    ? t('hostInventory.protocolFailedShort') + ' · ' + t('hostPoolOps.protocolRetry')
    : t(protocolOffline(host) ? 'hostPoolOps.protocolOffline' : 'hostPoolOps.protocolApplying')
}
function protocolChipClass(host: ManagedHost) {
  const base = 'inline-flex items-center gap-1 rounded-full border px-3 py-1 text-xs whitespace-nowrap transition-colors disabled:opacity-60 '
  return base + (host.portProtocol?.status === 'failed'
    ? 'border-red-300 bg-red-50 text-red-700 hover:bg-red-100 dark:border-red-900 dark:bg-red-950 dark:text-red-300'
    : 'border-amber-300 bg-amber-50 text-amber-700 hover:bg-amber-100 dark:border-amber-800 dark:bg-amber-950 dark:text-amber-300')
}
function protocolChipTitle(host: ManagedHost) {
  return host.portProtocol?.status === 'failed' ? t('hostPoolOps.protocolFailed') : t('hostPoolOps.protocolAutoHint')
}
async function openSsh(host: ManagedHost) {
  sshHost.value = host; sshConnection.value = null; sshLoading.value = true
  try {
    const connection = await api.hostOnboarding.getSsh(host.id)
    if (sshHost.value?.id !== host.id) return
    sshConnection.value = connection
    sshForm.value = { host: connection.host || '', port: connection.port || 22, username: connection.username || 'root' }
  } catch (error) { groupError(error) }
  finally { sshLoading.value = false }
}
async function saveSsh() {
  if (!sshHost.value || saving.value) return
  saving.value = true
  try {
    await api.hostOnboarding.setSsh(sshHost.value.id, sshForm.value)
    await openSsh(sshHost.value); toast.success(t('hostInventory.sshSaved'))
  } catch (error) { groupError(error) }
  finally { saving.value = false }
}
async function copySsh(command: string) {
  try { await navigator.clipboard.writeText(command); toast.success(t('hostInventory.sshCopied')) }
  catch { toast.error(t('hostInventory.sshCopyFailed')) }
}
async function deleteMachine() {
  if (!removeHost.value || saving.value) return
  saving.value = true
  try {
    await api.hostOnboarding.deleteHost(removeHost.value.id)
    removeHost.value = null; toast.success(t('hostInventory.deleteSuccess')); await refresh()
  } catch (error) { groupError(error) }
  finally { saving.value = false }
}
// 设置规格：机型/核心 + 磁盘档；配额按预设自动算。这是机器进入池子的前提。
const PRESETS: ResourcePreset[] = ['E2', 'ARM1C', 'ARM2C', 'ARM3C', 'ARM4C']
const DISK_TIERS = [30, 60, 90, 120]
const specTargets = ref<ManagedHost[]>([])
const specPreset = ref<ResourcePreset>('E2')
const specDisk = ref<number>(30)
const specError = ref('')
const specActive = ref(true)
const specDialog = ref<HTMLElement | null>(null)
useDialogFocus(specDialog, () => specActive.value && specTargets.value.length > 0, closeSpec)
// The Teleport form is mounted after the synchronous visibility watcher.
watch(specDialog, dialog => { if (dialog && specActive.value) dialog.querySelector<HTMLElement>('select')?.focus() }, { flush: 'post' })
let specRevision = 0
const specSession = computed(() => {
  if (!auth.user || auth.user.role !== 'admin' || !auth.token) return ''
  try {
    const claims = JSON.parse(atob(auth.token.split('.')[1].replace(/-/g, '+').replace(/_/g, '/')))
    if (claims.id !== auth.user.id || claims.role !== auth.user.role) return ''
    return `${auth.user.id}:${auth.user.role}:${claims.sid || auth.token}`
  } catch { return `${auth.user.id}:${auth.user.role}:${auth.token}` }
})
const specAvailable = computed(() => specActive.value && !!specSession.value)
watch([specTargets, specPreset, specDisk], () => { specRevision++ }, { deep: true, flush: 'sync' })
function clearSpec() {
  specTargets.value = []; specPreset.value = 'E2'; specDisk.value = 30; specError.value = ''
}
watch(specSession, clearSpec, { flush: 'sync' })
watch(specSession, () => closeHostMenu(), { flush: 'sync' })
watch(specSession, () => protocolRequests.clear(), { flush: 'sync' })
function storageSession(value: string | null) {
  try { const data = JSON.parse(atob(value!.split('.')[1].replace(/-/g, '+').replace(/_/g, '/'))); return `${data.id}:${data.role}:${data.sid || value}` } catch { return value }
}
function invalidateSpecStorage(event: StorageEvent) {
  if (event.key === null || event.key === 'token' && storageSession(event.oldValue) !== storageSession(event.newValue)) clearSpec()
}
watch([page, search, machineGroup, regionGroup, stock], clearSpec, { flush: 'sync' })
const specArchMismatch = computed(() => specTargets.value.filter(host => host.architecture !== (specPreset.value.startsWith('ARM') ? 'aarch64' : 'x86_64')))
function hasSpec(host: ManagedHost) { return !!host.resourcePreset && host.customerDiskGiB !== null && host.cpuAllowanceMax > 0 }
function openSpec(targets: ManagedHost[]) {
  if (!specAvailable.value || saving.value || !auth.captureAuthentication().aligned || targets.length < 1 || targets.length > 100 ||
    targets.some(host => !Number.isInteger(host.id) || host.id < 1 || host.id > 2147483647) || new Set(targets.map(host => host.id)).size !== targets.length) return
  specTargets.value = targets.map(host => ({ ...host }))
  specError.value = ''
  const first = targets[0]
  specPreset.value = (first?.resourcePreset as ResourcePreset | null) || (first?.architecture === 'aarch64' ? 'ARM1C' : 'E2')
  specDisk.value = first?.customerDiskGiB && DISK_TIERS.includes(first.customerDiskGiB) ? first.customerDiskGiB : 30
}
function closeSpec() { if (!saving.value) clearSpec() }
async function saveSpec() {
  if (!specAvailable.value || saving.value || !specTargets.value.length || specTargets.value.length > 100 || specArchMismatch.value.length ||
    !PRESETS.includes(specPreset.value) || !DISK_TIERS.includes(specDisk.value) ||
    specTargets.value.some(host => !Number.isInteger(host.id) || host.id < 1 || host.id > 2147483647) ||
    new Set(specTargets.value.map(host => host.id)).size !== specTargets.value.length) return
  const authentication = auth.captureAuthentication()
  if (!authentication.aligned || !authentication.current()) return
  const revision = specRevision, session = specSession.value
  const selection = JSON.stringify(selected.value)
  const current = () => specAvailable.value && revision === specRevision && session === specSession.value && authentication.current()
  const payload = { hostIds: specTargets.value.map(host => host.id), resourcePreset: specPreset.value, customerDiskGiB: specDisk.value }
  saving.value = true
  specError.value = ''
  try {
    const response = await api.hostOnboarding.updateSpec(payload)
    if (!current()) return
    if (!response || response.success !== true || response.updated !== payload.hostIds.length) throw new Error('Unconfirmed specification update')
    clearSpec()
    if (selection === JSON.stringify(selected.value)) selected.value = []
    toast.success(t('hostInventory.specSaved'))
    await refresh()
  } catch (error) { if (current()) specError.value = groupErrorMessage(error, 'hostInventory.specSaveFailed') }
  finally { saving.value = false }
}
let disposed = false
let sequence = 0
let timer: ReturnType<typeof setTimeout> | undefined

async function refresh() {
  if (disposed || !specActive.value) return
  const authentication = auth.captureAuthentication()
  clearTimeout(timer)
  const current = ++sequence
  try {
    const result = await api.hostOnboarding.inventory({ page: page.value, search: search.value.trim(),
      machineGroupId: machineGroup.value === '' ? undefined : machineGroup.value,
      regionGroupId: regionGroup.value === '' ? undefined : regionGroup.value, stock: stock.value || undefined })
    if (disposed || !specActive.value || current !== sequence || !authentication.current()) return
    hosts.value = result.hosts; total.value = result.total
    inventoryObservedAt.value=new Date().toISOString()
    if(hardeningHost.value){const latest=result.hosts.find(host=>host.id===hardeningHost.value?.id);if(latest)hardeningHost.value=latest}
    for (const host of result.hosts) {
      if (!host.portProtocol || protocolRequests.get(host.id) !== host.portProtocol.requested) continue
      if (host.portProtocol.status === 'applied') {
        toast.success(t(host.portProtocol.applied === 'tcp' ? 'hostPoolOps.udpClosed' : 'hostPoolOps.udpOpen'))
        protocolRequests.delete(host.id)
      } else if (host.portProtocol.status === 'failed') {
        toast.error(t('hostPoolOps.protocolFailed')); protocolRequests.delete(host.id)
      }
    }
    groups.value = result.groups; summary.value = result.summary; ungrouped.value = result.ungrouped
    selected.value = selected.value.filter(id => result.hosts.some(host => host.id === id))
    failed.value = false
    if (page.value > pages.value) { page.value = pages.value; void refresh() }
  } catch { if (!disposed && specActive.value && current === sequence && authentication.current()) failed.value = true }
  finally {
    if (!disposed && specActive.value && current === sequence && authentication.current()) { loading.value = false; timer = setTimeout(() => void refresh(), hosts.value.some(host => host.portProtocol?.status === 'pending') ? 3000 : 15000) }
  }
}
function filter() { page.value = 1; selected.value = []; closeHostMenu(); void refresh() }
function selectGroup(machine: number | '', region: number | '' = '') { machineGroup.value = machine; regionGroup.value = region; filter() }
function changePage(value: number) { page.value = value; selected.value = []; closeHostMenu(); void refresh() }
function openGroups(targets: ManagedHost[]) {
  groupTargets.value = targets
  machineAction.value = targets.length === 1 && targets[0].machineGroupId ? 'set' : 'keep'
  regionAction.value = targets.length === 1 && targets[0].regionGroupId ? 'set' : 'keep'
  newMachineGroup.value = targets.length === 1 ? targets[0].machineGroupId || '' : ''
  newRegionGroup.value = targets.length === 1 ? targets[0].regionGroupId || '' : ''
}
function closeGroups() { if (!saving.value) groupTargets.value = [] }
async function saveGroups() {
  if (saving.value) return
  const data: UpdateHostGroupsRequest = { hostIds: groupTargets.value.map(host => host.id) }
  if (machineAction.value !== 'keep') data.machineGroupId = machineAction.value === 'clear' ? null : Number(newMachineGroup.value)
  if (regionAction.value !== 'keep') data.regionGroupId = regionAction.value === 'clear' ? null : Number(newRegionGroup.value)
  saving.value = true
  try {
    await api.hostOnboarding.updateGroups(data)
    groupTargets.value = []; selected.value = []
    toast.success(t('hostInventory.groupsSaved'))
    await refresh()
  } catch (error) { groupError(error) }
  finally { saving.value = false }
}
function groupError(error: unknown) {
  toast.error(groupErrorMessage(error))
}
function groupErrorMessage(error: unknown, fallback = 'hostInventory.groupsFailed') {
  const data = (error as any)?.response?.data ?? error
  const code = data && typeof data === 'object' && 'code' in data ? String(data.code) : ''
  return te('hostInventory.actionErrors.' + code) ? t('hostInventory.actionErrors.' + code) : te('onboarding.errors.' + code) ? t('onboarding.errors.' + code) : t(fallback)
}
function editMachine(group?: HostMachineGroup) { groupEditor.value = { kind: 'machine', id: group?.id, name: group?.name || '', countryCode: '' } }
function editRegion(parentId: number, group?: HostRegionGroup) { groupEditor.value = { kind: 'region', parentId, id: group?.id, name: group?.name || '', countryCode: group?.countryCode || '' } }
async function saveGroupDefinition() {
  if (!groupEditor.value || saving.value) return
  saving.value = true
  try {
    const group = groupEditor.value
    if (group.kind === 'machine') {
      if (group.id) await api.hostOnboarding.renameMachineGroup(group.id, group.name.trim())
      else await api.hostOnboarding.createMachineGroup(group.name.trim())
    } else {
      const data = { name: group.name.trim(), countryCode: group.countryCode || null }
      if (group.id) await api.hostOnboarding.renameRegionGroup(group.id, data)
      else await api.hostOnboarding.createRegionGroup({ ...data, machineGroupId: group.parentId! })
    }
    groupEditor.value = null; toast.success(t('hostInventory.groupsSaved')); await refresh()
  } catch (error) { groupError(error) }
  finally { saving.value = false }
}
async function deleteGroupDefinition() {
  if (!removeGroup.value || saving.value) return
  saving.value = true
  try {
    if (removeGroup.value.kind === 'machine') await api.hostOnboarding.deleteMachineGroup(removeGroup.value.id)
    else await api.hostOnboarding.deleteRegionGroup(removeGroup.value.id)
    removeGroup.value = null; machineGroup.value = ''; regionGroup.value = ''; page.value = 1
    toast.success(t('common.deleteSuccess')); await refresh()
  } catch (error) { groupError(error) }
  finally { saving.value = false }
}
function status(host: ManagedHost) { return te(`onboarding.hostStatus.${host.status}`) ? t(`onboarding.hostStatus.${host.status}`) : host.status }
function onMenuOutsideClick(event: MouseEvent) {
  const target = event.target as Element | null
  if (target?.closest('.host-row-menu')) return
  closeHostMenu()
}
function onMenuEscape(event: KeyboardEvent) { if (event.key === 'Escape' && menuHostId.value !== null) { event.preventDefault(); closeHostMenu(true) } }
onMounted(() => {
  void refresh()
  document.addEventListener('click', onMenuOutsideClick)
  document.addEventListener('keydown', onMenuEscape)
  window.addEventListener('scroll', onHostMenuScroll, true)
  window.addEventListener('resize', placeHostMenu)
  window.visualViewport?.addEventListener('resize', placeHostMenu)
  window.visualViewport?.addEventListener('scroll', placeHostMenu)
  window.addEventListener('storage', invalidateSpecStorage)
})
onDeactivated(() => { specActive.value = false; closeHostMenu(); clearSpec(); clearTimeout(timer); sequence++ })
onActivated(() => { if (!specActive.value) { specActive.value = true; void refresh() } })
onUnmounted(() => {
  disposed = true
  closeHostMenu()
  specActive.value = false; clearSpec()
  clearTimeout(timer)
  document.removeEventListener('click', onMenuOutsideClick)
  document.removeEventListener('keydown', onMenuEscape)
  window.removeEventListener('scroll', onHostMenuScroll, true)
  window.removeEventListener('resize', placeHostMenu)
  window.visualViewport?.removeEventListener('resize', placeHostMenu)
  window.visualViewport?.removeEventListener('scroll', placeHostMenu)
  window.removeEventListener('storage', invalidateSpecStorage)
})
function findHost(name: string) { search.value = name; machineGroup.value = ''; regionGroup.value = ''; stock.value = ''; page.value = 1; void refresh() }
defineExpose({ refresh, findHost })
</script>

<template>
  <section class="space-y-4">
    <HostAlertPanel>
      <template #summary>
        <p class="text-sm text-themed">{{ t('hostInventory.stockSummary', summary) }}</p>
      </template>
      <template #actions>
        <button type="button" class="btn-secondary sm:hidden" :aria-expanded="showGroupFilters" aria-controls="pool-group-filters" @click="showGroupFilters = !showGroupFilters">{{ t('common.filter') }}</button>
        <div v-show="showGroupFilters" class="flex flex-wrap gap-2 sm:!flex">
          <button class="btn-secondary whitespace-nowrap" @click="showGroupManager = true">{{ t('hostInventory.manageGroups') }}</button>
          <button type="button" class="btn-secondary whitespace-nowrap" :disabled="loading || !hosts.some(host => host.poolFaulted)" @click="openBatchRecovery(hosts)">{{ t('hostPoolOps.recovery.batch.checkPage') }}</button>
        </div>
      </template>
    </HostAlertPanel>
    <div v-show="showGroupFilters" id="pool-group-filters" class="space-y-4 sm:!block">
      <div class="flex flex-wrap items-start gap-2">
        <span class="pt-1.5 text-xs whitespace-nowrap text-themed-muted">{{ t('hostInventory.machineGroup') }}</span>
        <div class="flex min-w-0 flex-wrap gap-1.5">
          <button type="button" :class="machineGroup === '' ? chipOn : chipIdle" @click="selectGroup('')">{{ t('hostInventory.allMachines') }}<span class="opacity-60">{{ summary.total }}</span></button>
          <button v-for="group in groups" :key="group.id" type="button" :class="machineGroup === group.id ? chipOn : chipIdle" @click="selectGroup(group.id)">{{ group.name }}<span class="opacity-60">{{ group.counts?.total || 0 }}</span></button>
          <button type="button" :class="machineGroup === 0 ? chipOn : chipIdle" @click="selectGroup(0)">{{ t('hostInventory.machineUnset') }}<span class="opacity-60">{{ ungrouped.total }}</span></button>
        </div>
      </div>
    </div>
    <form data-pool-filters class="grid grid-cols-1 gap-2 lg:grid-cols-[minmax(0,1fr)_minmax(0,1.2fr)]" @submit.prevent="filter">
      <div class="grid min-w-0 grid-cols-2 gap-2">
        <HostPoolRegionFilter :groups="groups" :machine-group="machineGroup" :model-value="regionGroup" @select="selectGroup($event.machineGroupId, $event.regionGroupId)" />
        <select v-model="stock" class="input h-11 w-full min-w-0 sm:h-10" :aria-label="t('hostInventory.stockLabel')" @change="filter"><option value="">{{ t('hostInventory.allStock') }}</option><option v-for="value in ['available', 'assigned', 'unavailable']" :key="value" :value="value">{{ t('hostInventory.stock.' + value) }}</option></select>
      </div>
      <div class="grid min-w-0 grid-cols-[minmax(0,1fr)_auto] gap-2">
        <input v-model="search" type="search" class="input h-11 w-full min-w-0 sm:h-10" maxlength="100" :aria-label="t('common.search')" :placeholder="t('hostInventory.search')" />
        <button class="btn-secondary h-11 whitespace-nowrap sm:h-10" type="submit">{{ t('common.search') }}</button>
      </div>
    </form>
    <div class="flex flex-wrap items-center justify-between gap-3">
      <label class="flex items-center gap-2 text-sm text-themed"><input v-model="allSelected" type="checkbox" :disabled="!hosts.length" />{{ t('hostInventory.selectPage') }}</label>
      <div class="flex flex-wrap items-center gap-3">
        <span class="text-xs text-themed-muted">{{ t('hostInventory.total', { count: total }) }}</span>
        <div class="inline-flex overflow-hidden rounded-lg border border-themed">
          <button type="button" class="px-2.5 py-1 text-xs transition-colors" :class="compactView ? 'bg-gray-900 text-white dark:bg-gray-100 dark:text-gray-900' : 'text-themed-muted hover:bg-gray-50 dark:hover:bg-gray-800'" @click="compactView = true">{{ t('hostInventory.viewCompact') }}</button>
          <button type="button" class="px-2.5 py-1 text-xs transition-colors" :class="!compactView ? 'bg-gray-900 text-white dark:bg-gray-100 dark:text-gray-900' : 'text-themed-muted hover:bg-gray-50 dark:hover:bg-gray-800'" @click="compactView = false">{{ t('hostInventory.viewCard') }}</button>
        </div>
      </div>
    </div>
    <div v-if="selected.length" class="flex flex-wrap items-center gap-2 rounded-xl bg-gray-900 px-3 py-2 text-white dark:bg-gray-800">
      <span class="text-sm">{{ t('hostInventory.selectedCount', { count: selected.length }) }}</span>
      <button type="button" class="btn-secondary text-xs whitespace-nowrap" @click="openGroups(hosts.filter(host => selected.includes(host.id)))">{{ t('hostInventory.batchGroups', { count: selected.length }) }}</button>
      <button type="button" class="btn-secondary text-xs whitespace-nowrap" @click="openSpec(hosts.filter(host => selected.includes(host.id)))">{{ t('hostInventory.batchSpec', { count: selected.length }) }}</button>
      <button type="button" data-batch-protocol class="btn-secondary text-xs whitespace-nowrap" :disabled="saving" @click="openBatchProtocol">{{ t('hostPoolOps.batchProtocol.action') }}</button>
      <button type="button" class="btn-secondary text-xs whitespace-nowrap" :disabled="!hosts.some(host => selected.includes(host.id) && host.poolFaulted)" @click="openBatchRecovery(hosts.filter(host => selected.includes(host.id)))">{{ t('hostPoolOps.recovery.batch.checkSelected') }}</button>
      <button type="button" class="btn-secondary text-xs whitespace-nowrap" @click="selected = []">{{ t('hostInventory.clearSelection') }}</button>
    </div>
    <p v-if="failed" class="card p-4 text-sm text-red-600 dark:text-red-400" role="alert">{{ t('hostInventory.loadFailed') }}</p>
    <div v-if="loading" class="card p-8 text-sm text-themed-muted text-center">{{ t('common.loading') }}</div>
    <div v-else-if="!hosts.length && !failed" class="card p-8 text-sm text-themed-muted text-center">{{ t('hostInventory.empty') }}</div>
    <div v-if="hosts.length" class="card divide-y divide-gray-100 dark:divide-gray-800">
      <article v-for="host in hosts" :key="host.id" class="grid grid-cols-[auto_minmax(0,1fr)] gap-x-3 gap-y-3 xl:grid-cols-[auto_minmax(13rem,1.4fr)_minmax(9rem,1fr)_minmax(8rem,1fr)_auto] xl:items-center" :class="compactView ? 'px-3 py-2.5' : 'p-4'">
        <input v-model="selected" type="checkbox" :value="host.id" class="mt-1 xl:mt-0" :aria-label="t('hostInventory.selectHost', { name: host.name })" />
        <div class="min-w-0">
          <RouterLink :to="`/admin/resources/hosts/${host.id}`" class="text-sm font-semibold text-blue-600 dark:text-blue-400 break-all">{{ host.name }}</RouterLink>
          <span class="ml-2 text-xs text-themed-muted">#{{ host.id }}</span>
          <p class="mt-1 flex flex-wrap gap-x-3 gap-y-0.5 text-xs text-themed-muted">
            <span>{{ t('hostInventory.publicIp') }}: <span class="font-mono text-themed">{{ host.publicIp || '—' }}</span></span>
            <span v-if="host.accountLabel" class="break-words">{{ t('onboarding.accountLabel') }}: <span class="text-themed">{{ host.accountLabel }}</span></span>
          </p>
          <div data-host-public-ipv6 class="mt-1 flex min-w-0 items-baseline gap-x-1 text-xs">
            <span class="shrink-0 text-themed-muted">{{ t('hostInventory.hostPublicIpv6') }}:</span>
            <div v-if="host.publicIpv6Sync?.addresses.length" class="min-w-0">
              <code v-for="address in host.publicIpv6Sync.addresses" :key="address" class="block break-all font-mono text-themed">{{ address }}</code>
            </div>
            <span v-else class="text-themed-muted">—</span>
          </div>
          <p v-if="host.publicIpSync?.supported && host.publicIpSync.status !== 'synced'" data-host-public-ip-status class="mt-1 text-xs text-amber-600 dark:text-amber-400" role="status">{{ t('hostIpSync.status.' + host.publicIpSync.status) }}<span v-if="host.publicIpSync.error"> · {{ t('hostIpSync.errors.' + host.publicIpSync.error) }}</span></p>
          <dl v-if="!compactView" class="mt-2 text-xs space-y-1">
            <div class="flex flex-wrap gap-x-2"><dt class="text-themed-muted">{{ t('hostInventory.managementIp') }}</dt><dd class="font-mono text-themed break-all">{{ host.managementAddress || '—' }}</dd></div>
          </dl>
        </div>
        <div class="col-start-2 xl:col-start-auto min-w-0">
          <div class="flex flex-wrap gap-1.5 text-xs">
            <span class="px-2 py-1 rounded bg-blue-50 text-blue-700 dark:bg-blue-950 dark:text-blue-300 break-all">{{ host.machineGroup || t('hostInventory.machineUnset') }}</span>
            <span class="px-2 py-1 rounded bg-themed-secondary text-themed break-all">{{ host.regionGroup || t('hostInventory.regionUnset') }}</span>
          </div>
          <p v-if="hasSpec(host)" class="text-xs mt-2 text-themed">{{ presetLabel(host.resourcePreset!) }} · {{ host.cpuAllowanceMax / 100 }} CPU · {{ host.memoryMax }} MiB · {{ host.customerDiskGiB }} GiB</p>
          <button v-else type="button" class="mt-2 inline-flex items-center rounded-full border border-amber-300 bg-amber-50 px-3 py-1 text-xs text-amber-700 transition-colors hover:bg-amber-100 dark:border-amber-800 dark:bg-amber-950 dark:text-amber-300" @click="openSpec([host])">{{ t('hostInventory.specMissing') }}</button>
          <p v-if="host.resourceSnapshot && !compactView" class="text-xs text-themed-muted mt-1">{{ t('hostInventory.detectedMemory', { memory: host.resourceSnapshot.probe.memoryMiB, pool: host.storageSize }) }}</p>
        </div>
        <div data-host-stock-status class="col-start-2 xl:col-start-auto flex min-w-0 flex-col items-start gap-1 [&>p]:leading-5">
          <p class="flex flex-wrap items-center gap-2 text-xs"><span class="h-2 w-2 rounded-full" :class="host.status === 'online' ? 'bg-green-500' : 'bg-gray-400'"></span><span class="text-themed">{{ host.status === 'online' ? t('hostPoolOps.managementOnline') : status(host) }}</span><span class="text-themed-muted">{{ host.architecture }}</span></p>
          <HostManagementRepairStatus :state="host.managementRepair" />
          <div class="flex flex-wrap items-center gap-1.5" aria-live="polite">
            <p v-if="host.portProtocol?.status === 'applied'" class="text-xs leading-5 text-green-600 dark:text-green-400">{{ t(host.portProtocol.applied === 'tcp' ? 'hostPoolOps.udpClosed' : 'hostPoolOps.udpOpen') }}</p>
            <button v-else type="button" :class="protocolChipClass(host)" :title="protocolChipTitle(host)" :disabled="saving" @click="applyProtocol(host, host.portProtocol?.requested || 'tcp_udp')">{{ protocolChipText(host) }}</button>
            <button v-if="host.poolFaulted" type="button" class="inline-flex items-center rounded-full border border-red-300 bg-red-50 px-3 py-1 text-xs text-red-700 transition-colors hover:bg-red-100 dark:border-red-900 dark:bg-red-950 dark:text-red-300" :title="t('hostPoolOps.quarantineHint')" @click="recoveryHost = host">{{ t('hostPoolOps.recovery.title') }}</button>
          </div>
          <p class="text-xs text-themed-muted">{{ t('hostPoolOps.assignedInstances', { count: host.instanceCount }) }}</p>
          <button type="button" data-host-hardening class="inline-flex min-h-[44px] max-w-full items-center text-left text-xs leading-5 text-themed underline underline-offset-4 xl:min-h-5" :title="t('securityHardening.detail')" @click="hardeningHost = host">{{ t('securityHardening.title') }} · {{ t('securityHardening.' + (host.securityHardening?.status || 'pending')) }}</button>
          <p class="text-xs font-medium" :class="host.stock === 'available' ? 'text-green-600 dark:text-green-400' : 'text-themed-muted'">{{ t('hostInventory.stock.' + host.stock) }}</p>
          <p v-if="host.sellReason" class="text-xs font-medium text-amber-600 dark:text-amber-400">{{ sellReasonText(host.sellReason) }}</p>
          <p v-if="host.poolFaulted && !compactView" class="text-xs text-themed-muted">{{ t('hostPoolOps.quarantineHint') }}</p>
          <template v-if="!compactView">
            <p v-for="instance in host.instances" :key="instance.id" class="text-xs text-themed break-words">{{ instance.user.username }} · {{ instance.name }} (#{{ instance.id }})</p>
          </template>
        </div>
        <div class="col-start-2 xl:col-start-auto flex flex-wrap items-start gap-2 xl:justify-end">
          <RouterLink :to="`/admin/resources/hosts/${host.id}`" class="btn-primary text-xs whitespace-nowrap">{{ t('hostInventory.manage') }}</RouterLink>
          <div class="host-row-menu relative">
            <button type="button" class="btn-secondary min-h-11 min-w-11 px-2.5 py-1 text-xs" aria-haspopup="dialog" :aria-controls="`${hostMenuPrefix}-${host.id}`" :aria-expanded="menuHostId === host.id" :aria-label="t('hostInventory.moreActions')" @click="toggleHostMenu(host.id, $event)">⋯</button>
            <Teleport to="body">
              <div v-if="menuHostId === host.id" :id="`${hostMenuPrefix}-${host.id}`" data-host-menu-popup class="host-row-menu host-actions-popup card fixed z-[100] overflow-y-auto overscroll-contain p-1 shadow-lg" role="dialog" :aria-label="t('hostInventory.moreActions')" :style="{ left: `${hostMenuPosition.left}px`, top: `${hostMenuPosition.top}px`, width: `${hostMenuPosition.width}px`, maxHeight: `${hostMenuPosition.maxHeight}px`, transform: hostMenuPosition.upward ? 'translateY(-100%)' : 'none' }">
                <button type="button" :class="menuItemClass" @click="closeHostMenu(); openGroups([host])">{{ t('hostInventory.groups') }}</button>
                <button type="button" :class="menuItemClass" @click="closeHostMenu(); openSpec([host])">{{ t('hostInventory.spec') }}</button>
                <div class="my-1 border-t border-themed"></div>
                <div class="flex items-center justify-between gap-2 px-2 py-1 text-xs text-themed-muted"><span>{{ t('hostInventory.protocol') }}</span><select :value="host.portProtocol?.requested || 'tcp_udp'" class="input w-auto py-0.5 text-xs" :disabled="saving" @change="changeProtocol(host, $event)"><option value="tcp_udp">TCP+UDP</option><option value="tcp">TCP</option></select></div>
                <button v-if="host.publicIpSync?.supported" type="button" :class="menuItemClass" @click="closeHostMenu(); publicIpHost = host">{{ t('hostIpSync.title') }}</button>
                <button v-if="host.publicIpv6Sync?.supported" type="button" :class="menuItemClass" :disabled="syncingIpv6Host !== null" @click="closeHostMenu(); syncIpv6(host)">{{ t(syncingIpv6Host === host.id ? 'ipv6Delivery.checking' : 'ipv6Delivery.sync') }}</button>
                <button type="button" :class="menuItemClass" @click="closeHostMenu(); openSsh(host)">SSH</button>
                <div v-if="host.poolFaulted || host.instances.length === 1" class="my-1 border-t border-themed"></div>
                <button v-if="host.poolFaulted" type="button" :class="menuItemClass" @click="closeHostMenu(); recoveryHost = host">{{ t('hostPoolOps.recovery.title') }}</button>
                <button v-if="host.instances.length === 1" type="button" :class="menuItemClass" @click="closeHostMenu(); replacement = host.instances[0]">{{ t('dedicated.replacement.title') }}</button>
                <div class="my-1 border-t border-themed"></div>
                <button type="button" class="flex w-full items-center rounded-lg px-2 py-1.5 text-left text-xs transition-colors" :class="host.instanceCount > 0 ? 'cursor-not-allowed text-themed-muted' : 'text-red-600 hover:bg-gray-50 dark:text-red-400 dark:hover:bg-gray-800'" :disabled="host.instanceCount > 0" :title="host.instanceCount > 0 ? t('hostInventory.deleteBusy') : t('common.delete')" @click="closeHostMenu(); removeHost = host">{{ t('common.delete') }}</button>
              </div>
            </Teleport>
          </div>
        </div>
      </article>
    </div>
    <div v-if="pages > 1" class="flex flex-wrap items-center justify-end gap-3">
      <button class="btn-secondary" :disabled="page <= 1" @click="changePage(page - 1)">{{ t('common.prevPage') }}</button><span class="text-sm text-themed-muted">{{ page }} / {{ pages }}</span><button class="btn-secondary" :disabled="page >= pages" @click="changePage(page + 1)">{{ t('common.nextPage') }}</button>
    </div>

    <HostReplacementModal v-if="replacement" :instance-id="replacement.id" :instance-name="replacement.name" @close="replacement = null" @changed="refresh" />
    <HostHardeningDetails v-if="hardeningHost" :host-id="hardeningHost.id" :host-name="hardeningHost.name" :initial="hardeningHost.securityHardening" :heartbeat="hardeningHeartbeat" :readiness="hardeningReadiness" @close="hardeningHost = null" />
    <HostPublicIpModal v-if="publicIpHost" :host-id="publicIpHost.id" :host-name="publicIpHost.name" @close="publicIpHost = null" @changed="refresh" />
    <HostProtocolBatchModal v-if="protocolTargets.length" :hosts="protocolTargets" @close="protocolTargets = []" @submitted="protocolsSubmitted" />
    <HostRecoveryModal v-if="recoveryHost" :host-id="recoveryHost.id" :host-name="recoveryHost.name" @close="recoveryHost = null" @changed="refresh" />
    <HostRecoveryBatchModal v-if="recoveryTargets.length" :hosts="recoveryTargets" @close="recoveryTargets = []" @changed="refresh" />
    <Teleport to="body">
      <div v-if="groupTargets.length" class="modal-overlay" @keydown.esc="closeGroups">
        <div class="modal-backdrop" @click="closeGroups"></div>
        <form class="modal-content max-w-xl max-h-[90dvh] flex flex-col overflow-hidden" role="dialog" aria-modal="true" aria-labelledby="host-groups-title" @submit.prevent="saveGroups">
          <div class="modal-header"><h2 id="host-groups-title" class="modal-title">{{ t('hostInventory.editGroups') }}</h2></div>
          <div class="modal-body min-h-0 overflow-y-auto">
            <fieldset class="space-y-4 min-w-0" :disabled="saving">
              <p class="text-sm text-themed break-words">{{ groupTargets.length === 1 ? `${groupTargets[0].name} · ${groupTargets[0].publicIp || groupTargets[0].managementAddress}` : t('hostInventory.selectedCount', { count: groupTargets.length }) }}</p>
              <div>
                <label class="block text-sm text-themed" for="host-machine-action">{{ t('hostInventory.machineGroup') }}</label>
                <select id="host-machine-action" v-model="machineAction" class="input w-full mt-1"><option value="keep">{{ t('hostInventory.keepGroup') }}</option><option value="set">{{ t('hostInventory.setGroup') }}</option><option value="clear">{{ t('hostInventory.clearGroup') }}</option></select>
                <select v-if="machineAction === 'set'" v-model="newMachineGroup" required class="input w-full mt-2" :aria-label="t('hostInventory.machineGroup')" @change="newRegionGroup = ''; regionAction = 'clear'"><option value="" disabled>{{ t('hostInventory.selectGroup') }}</option><option v-for="group in groups" :key="group.id" :value="group.id">{{ group.name }}</option></select>
              </div>
              <div>
                <label class="block text-sm text-themed" for="host-region-action">{{ t('hostInventory.regionGroup') }}</label>
                <select id="host-region-action" v-model="regionAction" class="input w-full mt-1"><option value="keep">{{ t('hostInventory.keepGroup') }}</option><option value="set" :disabled="!targetMachine">{{ t('hostInventory.setGroup') }}</option><option value="clear">{{ t('hostInventory.clearGroup') }}</option></select>
                <select v-if="regionAction === 'set'" v-model="newRegionGroup" required class="input w-full mt-2" :aria-label="t('hostInventory.regionGroup')"><option value="" disabled>{{ t('hostInventory.selectGroup') }}</option><option v-for="region in targetRegions" :key="region.id" :value="region.id">{{ region.name }}</option></select>
              </div>
            </fieldset>
          </div>
          <div class="modal-footer gap-2"><button type="button" class="btn-secondary" :disabled="saving" @click="closeGroups">{{ t('common.cancel') }}</button><button class="btn-primary" type="submit" :disabled="saving || (machineAction === 'keep' && regionAction === 'keep')">{{ t(saving ? 'common.saving' : 'common.save') }}</button></div>
        </form>
      </div>
      <div v-if="specTargets.length" class="modal-overlay" @keydown.esc="closeSpec">
        <div class="modal-backdrop" @click="closeSpec"></div>
        <form ref="specDialog" tabindex="-1" class="modal-content inventory-spec max-w-xl max-h-[90dvh] flex flex-col overflow-hidden" role="dialog" aria-modal="true" aria-labelledby="host-spec-title" @submit.prevent="saveSpec">
          <div class="modal-header"><h2 id="host-spec-title" class="modal-title">{{ t('hostInventory.specTitle') }}</h2></div>
          <div class="modal-body min-h-0 overflow-y-auto">
            <fieldset class="space-y-4 min-w-0" :disabled="saving || !specAvailable">
              <p class="text-sm text-themed break-all">{{ specTargets.length === 1 ? `${specTargets[0].name} · ${specTargets[0].architecture}` : t('hostInventory.selectedCount', { count: specTargets.length }) }}</p>
              <p class="text-xs text-themed-muted">{{ t('hostInventory.specHint') }}</p>
              <div>
                <label class="block text-sm text-themed" for="host-spec-preset">{{ t('hostPools.specPreset') }}</label>
                <select id="host-spec-preset" v-model="specPreset" class="input w-full mt-1"><option v-for="preset in PRESETS" :key="preset" :value="preset">{{ presetLabel(preset) }}</option></select>
                <p v-if="specArchMismatch.length" class="mt-1 text-xs text-red-600 dark:text-red-400">{{ t('hostInventory.specArchMismatch', { names: specArchMismatch.map(host => host.name).join(', ') }) }}</p>
              </div>
              <div>
                <label class="block text-sm text-themed" for="host-spec-disk">{{ t('hostPools.specDisk') }}</label>
                <select id="host-spec-disk" v-model.number="specDisk" class="input w-full mt-1"><option v-for="tier in DISK_TIERS" :key="tier" :value="tier">{{ tier }} GiB</option></select>
              </div>
            </fieldset>
          </div>
          <p v-if="specError" class="px-6 pb-3 text-sm text-red-600 dark:text-red-400 break-words" role="alert">{{ specError }}</p>
          <div class="modal-footer gap-2"><button type="button" class="btn-secondary" :disabled="saving" @click="closeSpec">{{ t('common.cancel') }}</button><button class="btn-primary" type="submit" :disabled="saving || !specAvailable || specArchMismatch.length > 0">{{ t(saving ? 'common.saving' : 'common.save') }}</button></div>
        </form>
      </div>
      <div v-if="showGroupManager && !groupEditor && !removeGroup" class="modal-overlay" @keydown.esc="showGroupManager = false">
        <div class="modal-backdrop" @click="showGroupManager = false"></div>
        <section class="modal-content max-w-xl flex flex-col" role="dialog" aria-modal="true" aria-labelledby="inventory-group-manager-title">
          <div class="modal-header gap-2"><h2 id="inventory-group-manager-title" class="modal-title">{{ t('hostInventory.manageGroups') }}</h2><button class="btn-secondary text-xs whitespace-nowrap" @click="editMachine()">{{ t('hostInventory.addMachine') }}</button></div>
          <div class="modal-body overflow-y-auto space-y-3">
            <p v-if="!groups.length" class="text-sm text-themed-muted">{{ t('hostInventory.noGroups') }}</p>
            <section v-for="group in groups" :key="group.id" class="border border-themed rounded-lg p-3 space-y-2">
              <div class="flex flex-wrap items-center gap-2"><strong class="text-sm text-themed break-words mr-auto">{{ group.name }}</strong><button class="btn-secondary text-xs" @click="editMachine(group)">{{ t('common.edit') }}</button><button class="btn-secondary text-xs text-red-600 dark:text-red-400" @click="removeGroup = { kind: 'machine', id: group.id, name: group.name }">{{ t('common.delete') }}</button></div>
              <div v-for="region in group.regions" :key="region.id" class="flex flex-wrap items-center gap-2 border-t border-themed pt-2"><span class="text-sm text-themed break-words mr-auto">{{ region.name }}</span><button class="btn-secondary text-xs" @click="editRegion(group.id, region)">{{ t('common.edit') }}</button><button class="btn-secondary text-xs text-red-600 dark:text-red-400" @click="removeGroup = { kind: 'region', id: region.id, name: region.name }">{{ t('common.delete') }}</button></div>
              <button class="btn-secondary text-xs" @click="editRegion(group.id)">{{ t('hostInventory.addRegion') }}</button>
            </section>
          </div>
          <div class="modal-footer"><button class="btn-secondary" @click="showGroupManager = false">{{ t('common.close') }}</button></div>
        </section>
      </div>
      <div v-if="groupEditor" class="modal-overlay" @keydown.esc="!saving && (groupEditor = null)">
        <div class="modal-backdrop" @click="!saving && (groupEditor = null)"></div>
        <form class="modal-content" role="dialog" aria-modal="true" aria-labelledby="inventory-group-edit-title" @submit.prevent="saveGroupDefinition">
          <div class="modal-header"><h2 id="inventory-group-edit-title" class="modal-title">{{ t(groupEditor.kind === 'machine' ? 'hostInventory.machineGroup' : 'hostInventory.regionGroup') }}</h2></div>
          <div class="modal-body space-y-3"><label class="block text-sm text-themed">{{ t('common.name') }}<input v-model="groupEditor.name" required maxlength="60" :disabled="saving" class="input w-full mt-1" /></label><label v-if="groupEditor.kind === 'region'" class="block text-sm text-themed">{{ t('onboarding.country') }}<select v-model="groupEditor.countryCode" :disabled="saving" class="input w-full mt-1"><option value="">{{ t('common.notSet') }}</option><option v-for="code in availableFlagCountryCodes" :key="code" :value="code">{{ getLocalizedCountryName(code, locale) }}</option></select></label></div>
          <div class="modal-footer gap-2"><button type="button" class="btn-secondary" :disabled="saving" @click="groupEditor = null">{{ t('common.cancel') }}</button><button class="btn-primary" :disabled="saving">{{ t('common.save') }}</button></div>
        </form>
      </div>
      <div v-if="removeGroup" class="modal-overlay" @keydown.esc="!saving && (removeGroup = null)">
        <div class="modal-backdrop" @click="!saving && (removeGroup = null)"></div>
        <section class="modal-content" role="dialog" aria-modal="true" aria-labelledby="inventory-group-delete-title">
          <div class="modal-header"><h2 id="inventory-group-delete-title" class="modal-title">{{ t('hostInventory.deleteGroup') }}</h2></div>
          <div class="modal-body text-sm text-themed break-words">{{ t('hostInventory.deleteGroupHint', { name: removeGroup.name }) }}</div>
          <div class="modal-footer gap-2"><button class="btn-secondary" :disabled="saving" @click="removeGroup = null">{{ t('common.cancel') }}</button><button class="btn-danger" :disabled="saving" @click="deleteGroupDefinition">{{ t('common.delete') }}</button></div>
        </section>
      </div>
      <div v-if="sshHost" class="modal-overlay" @keydown.esc="!saving && (sshHost = null)">
        <div class="modal-backdrop" @click="!saving && (sshHost = null)"></div>
        <section class="modal-content" role="dialog" aria-modal="true" aria-labelledby="inventory-ssh-title">
          <div class="modal-header"><h2 id="inventory-ssh-title" class="modal-title">{{ t('hostInventory.sshTitle') }} · {{ sshHost.name }}</h2></div>
          <div class="modal-body space-y-4">
            <p v-if="sshLoading" class="text-sm text-themed-muted">{{ t('common.loading') }}</p>
            <template v-else-if="sshConnection">
              <p class="text-xs text-themed-muted">{{ t(sshConnection.viaGateway ? 'hostInventory.sshGatewayHint' : 'hostInventory.sshHint') }}</p>
              <div v-if="sshConnection.gatewayCommand" class="space-y-2">
                <p class="text-xs text-themed-muted">1. {{ t('hostInventory.sshGatewayStep') }}</p>
                <code class="block text-xs break-all p-3 rounded-lg bg-themed-secondary text-themed">{{ sshConnection.gatewayCommand }}</code>
                <button type="button" class="btn-secondary text-xs" @click="copySsh(sshConnection.gatewayCommand)">{{ t('hostInventory.sshCopy') }}</button>
              </div>
              <div v-if="sshConnection.command" class="space-y-2">
                <p class="text-xs text-themed-muted">{{ sshConnection.viaGateway ? '2. ' : '' }}{{ t('hostInventory.sshHostStep') }}</p>
                <code class="block text-xs break-all p-3 rounded-lg bg-themed-secondary text-themed">{{ sshConnection.command }}</code>
                <button type="button" class="btn-secondary text-xs" @click="copySsh(sshConnection.command)">{{ t('hostInventory.sshCopy') }}</button>
              </div>
              <p v-else class="text-sm text-amber-600 dark:text-amber-400">{{ t('hostInventory.sshUnavailable') }}</p>
              <form v-if="!sshConnection.viaGateway" class="space-y-3 border-t border-themed pt-3" @submit.prevent="saveSsh">
                <label class="block text-sm text-themed">{{ t('hostInventory.sshAddress') }}<input v-model.trim="sshForm.host" class="input w-full mt-1" required maxlength="253" autocomplete="off" /></label>
                <div class="grid grid-cols-2 gap-3">
                  <label class="block text-sm text-themed">{{ t('onboarding.sshPort') }}<input v-model.number="sshForm.port" class="input w-full mt-1" required type="number" min="1" max="65535" /></label>
                  <label class="block text-sm text-themed">{{ t('hostInventory.sshUser') }}<input v-model.trim="sshForm.username" class="input w-full mt-1" required maxlength="32" /></label>
                </div>
                <button class="btn-secondary" :disabled="saving">{{ t('common.save') }}</button>
              </form>
            </template>
          </div>
          <div class="modal-footer"><button class="btn-secondary" :disabled="saving" @click="sshHost = null">{{ t('common.close') }}</button></div>
        </section>
      </div>
      <div v-if="removeHost" class="modal-overlay" @keydown.esc="!saving && (removeHost = null)">
        <div class="modal-backdrop" @click="!saving && (removeHost = null)"></div>
        <section class="modal-content" role="dialog" aria-modal="true" aria-labelledby="inventory-remove-title">
          <div class="modal-header"><h2 id="inventory-remove-title" class="modal-title">{{ t('hostInventory.deleteTitle') }}</h2></div>
          <div class="modal-body text-sm text-themed">{{ t('hostInventory.deleteHint', { name: removeHost.name }) }}</div>
          <div class="modal-footer gap-2"><button class="btn-secondary" :disabled="saving" @click="removeHost = null">{{ t('common.cancel') }}</button><button class="btn-danger" :disabled="saving" @click="deleteMachine">{{ t('common.delete') }}</button></div>
        </section>
      </div>
    </Teleport>
  </section>
</template>

<style scoped>
.host-actions-popup { animation: none; transition: none; }
.host-actions-popup button:focus-visible, .host-actions-popup select:focus-visible { outline: 2px solid currentColor; outline-offset: 2px; }
@media (max-width: 639px) {
  .host-actions-popup button, .host-actions-popup select { min-height: 44px; }
}
.text-themed-muted { color: #525252 !important; }
.dark .text-themed-muted { color: #bdbdbd !important; }
.text-amber-600 { color: #92400e !important; }
.dark .text-amber-600 { color: #fbbf24 !important; }
.text-green-600 { color: #166534 !important; }
.dark .text-green-600 { color: #4ade80 !important; }
.modal-content { max-width: 36rem; max-height: 90dvh; overflow: hidden; }
.modal-header, .modal-footer { flex-shrink: 0; }
.modal-body { min-height: 0; overflow-y: auto; }
.inventory-spec { animation: none !important; transform: none !important; background-image: none !important; backdrop-filter: none !important; background-color: #fff !important; }
.dark .inventory-spec { background-color: #171717 !important; }
.inventory-spec select, .inventory-spec button { min-height: 44px; }
.inventory-spec .text-themed-muted { color: #525252 !important; }
.dark .inventory-spec .text-themed-muted { color: #bdbdbd !important; }
.inventory-spec .btn-primary { background: #171717 !important; color: #fff !important; box-shadow: none !important; }
.dark .inventory-spec .btn-primary { background: #f5f5f5 !important; color: #171717 !important; }
.inventory-spec button:focus-visible, .inventory-spec select:focus-visible { outline: 2px solid currentColor; outline-offset: 3px; }
.inventory-spec select:focus { border-color: currentColor !important; box-shadow: none !important; }
</style>
